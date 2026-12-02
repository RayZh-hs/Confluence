//! Seam 4 exit-node endpoints for dynamic TCP/UDP internet egress and diagnostics.
//!
//! - [`EgressStreamEndpoint`]: implements [`StreamEndpointHandler`] for arbitrary target TCP
//!   connections gated by [`EgressAcl`].
//! - [`EgressDatagramEndpoint`]: implements [`DatagramEndpointHandler`] for arbitrary target UDP
//!   datagrams gated by [`EgressAcl`] over Confluence's Datagram Plane.
//! - [`HealthInfoEndpoint`]: lightweight read-only diagnostic [`StreamEndpointHandler`] returning
//!   JSON session metadata (server label, verified client `ScopeKid`, and egress counters).

use core::fmt;
use core::pin::pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use confluence_core::auth::SessionAuth;
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramLink, DatagramLinkExt, IntoStreamHalves, MtuWatch,
    StreamReadExt, StreamWriteExt, TrySendError,
};
use confluence_core::constants::DATAGRAM_MTU;
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe};
use confluence_std_util::tag::canonicalize_addr;
use confluence_std_util::time::with_clock_timeout;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::acl::EgressAcl;
use crate::proto::{
    EgressReplyStatus, EgressTarget, decode_egress_datagram, encode_egress_datagram,
    read_egress_request_any, write_egress_reply,
};

/// Default timeout for reading the client egress target header (`60 s`, accommodating
/// authenticated pre-warmed client `E2eStream` pools).
pub const DEFAULT_EGRESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum concurrent authenticated streams parked waiting for their egress target
/// header (`64`, bounding idle pre-warmed streams independently of active connections).
pub const DEFAULT_EGRESS_MAX_PRE_HEADER_STREAMS: usize = 64;
/// Default timeout for DNS lookup + outbound target TCP connect (`10 s`).
pub const DEFAULT_EGRESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum concurrent egress TCP connections (`512`).
pub const DEFAULT_EGRESS_MAX_STREAMS: usize = 512;
/// Default maximum concurrent egress UDP sessions (`256`).
pub const DEFAULT_EGRESS_MAX_UDP_SESSIONS: usize = 256;
/// Default egress UDP session inactivity timeout (`120 s`).
pub const DEFAULT_EGRESS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

const PIPE_BUFFER_BYTES: usize = 524_288;
const COPY_BUF_BYTES: usize = 65_536;
const UDP_QUEUE_CAP: usize = 64;
const MAX_CANDIDATE_IPS: usize = 4;

/// Immutable telemetry snapshot for an egress exit endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EgressEndpointStatsSnapshot {
    /// Total TCP egress streams accepted.
    pub tcp_total: u64,
    /// Currently active TCP egress streams.
    pub tcp_active: usize,
    /// Total TCP egress streams that completed cleanly in 0-RTT early-data mode (`v2`).
    pub tcp_early_data_total: u64,
    /// Total authenticated pre-warmed streams cleanly retired by clients before sending a header.
    pub tcp_prewarm_retired: u64,
    /// Total TCP egress streams rejected by [`EgressAcl`].
    pub tcp_acl_denied: u64,
    /// Total TCP egress target connect/DNS failures.
    pub tcp_connect_failed: u64,
    /// Total bytes forwarded from client -> internet target over TCP.
    pub tcp_bytes_tx: u64,
    /// Total bytes forwarded from internet target -> client over TCP.
    pub tcp_bytes_rx: u64,
    /// Total UDP egress sessions accepted.
    pub udp_sessions_total: u64,
    /// Currently active UDP egress sessions.
    pub udp_sessions_active: usize,
    /// Total UDP packets sent to internet targets.
    pub udp_packets_tx: u64,
    /// Total UDP packets received from internet targets.
    pub udp_packets_rx: u64,
    /// Total UDP packets dropped by [`EgressAcl`].
    pub udp_acl_denied: u64,
}

/// Lock-free atomic operational counters shared by [`EgressStreamEndpoint`] and
/// [`EgressDatagramEndpoint`].
#[derive(Debug, Default)]
pub struct EgressEndpointStats {
    tcp_total: AtomicU64,
    tcp_active: AtomicUsize,
    tcp_early_data_total: AtomicU64,
    tcp_prewarm_retired: AtomicU64,
    tcp_acl_denied: AtomicU64,
    tcp_connect_failed: AtomicU64,
    tcp_bytes_tx: AtomicU64,
    tcp_bytes_rx: AtomicU64,
    udp_sessions_total: AtomicU64,
    udp_sessions_active: AtomicUsize,
    udp_packets_tx: AtomicU64,
    udp_packets_rx: AtomicU64,
    udp_acl_denied: AtomicU64,
}

impl EgressEndpointStats {
    /// Creates zero-initialized shared stats.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Captures a lock-free snapshot.
    #[must_use]
    pub fn snapshot(&self) -> EgressEndpointStatsSnapshot {
        EgressEndpointStatsSnapshot {
            tcp_total: self.tcp_total.load(Ordering::Relaxed),
            tcp_active: self.tcp_active.load(Ordering::Relaxed),
            tcp_early_data_total: self.tcp_early_data_total.load(Ordering::Relaxed),
            tcp_prewarm_retired: self.tcp_prewarm_retired.load(Ordering::Relaxed),
            tcp_acl_denied: self.tcp_acl_denied.load(Ordering::Relaxed),
            tcp_connect_failed: self.tcp_connect_failed.load(Ordering::Relaxed),
            tcp_bytes_tx: self.tcp_bytes_tx.load(Ordering::Relaxed),
            tcp_bytes_rx: self.tcp_bytes_rx.load(Ordering::Relaxed),
            udp_sessions_total: self.udp_sessions_total.load(Ordering::Relaxed),
            udp_sessions_active: self.udp_sessions_active.load(Ordering::Relaxed),
            udp_packets_tx: self.udp_packets_tx.load(Ordering::Relaxed),
            udp_packets_rx: self.udp_packets_rx.load(Ordering::Relaxed),
            udp_acl_denied: self.udp_acl_denied.load(Ordering::Relaxed),
        }
    }
}

/// Configuration for [`EgressStreamEndpoint`] and [`EgressDatagramEndpoint`].
#[derive(Debug, Clone)]
pub struct EgressConfig {
    /// Destination IP/port allow/block policy (default: [`EgressAcl::public_internet_only`]).
    pub acl: EgressAcl,
    /// Timeout for reading the initial egress target header (default: `60 s`).
    pub handshake_timeout: Duration,
    /// Timeout for DNS resolution and target TCP connect (default: `10 s`).
    pub connect_timeout: Duration,
    /// Maximum concurrent TCP egress connections (default: `512`).
    pub max_streams: usize,
    /// Maximum concurrent authenticated streams waiting for their egress target header
    /// (bounds idle pre-warmed streams, default: `64`).
    pub max_pre_header_streams: usize,
    /// Maximum concurrent UDP egress sessions (default: `256`).
    pub max_udp_sessions: usize,
    /// Idle timeout for UDP egress sessions (default: `120 s`).
    pub udp_idle_timeout: Duration,
    /// Prefer IPv4 addresses ahead of IPv6 when resolving dual-stack hostnames (default: `true`).
    pub prefer_ipv4: bool,
    /// Enable `TCP_NODELAY` on outbound target TCP sockets (default: `true`).
    pub nodelay: bool,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            acl: EgressAcl::public_internet_only(),
            handshake_timeout: DEFAULT_EGRESS_HANDSHAKE_TIMEOUT,
            connect_timeout: DEFAULT_EGRESS_CONNECT_TIMEOUT,
            max_streams: DEFAULT_EGRESS_MAX_STREAMS,
            max_pre_header_streams: DEFAULT_EGRESS_MAX_PRE_HEADER_STREAMS,
            max_udp_sessions: DEFAULT_EGRESS_MAX_UDP_SESSIONS,
            udp_idle_timeout: DEFAULT_EGRESS_UDP_IDLE_TIMEOUT,
            prefer_ipv4: true,
            nodelay: true,
        }
    }
}

impl EgressConfig {
    /// Overrides the [`EgressAcl`].
    #[must_use]
    pub fn with_acl(mut self, acl: EgressAcl) -> Self {
        self.acl = acl;
        self
    }

    /// Sets whether IPv4 candidates are tried before IPv6 when resolving dual-stack hostnames.
    #[must_use]
    pub const fn with_prefer_ipv4(mut self, prefer_ipv4: bool) -> Self {
        self.prefer_ipv4 = prefer_ipv4;
        self
    }

    /// Overrides the maximum concurrent streams waiting for their initial egress header.
    #[must_use]
    pub const fn with_max_pre_header_streams(mut self, max_pre_header: usize) -> Self {
        self.max_pre_header_streams = max_pre_header;
        self
    }

    /// Overrides the initial egress header read timeout (must exceed client pool `max_idle_age`).
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the target connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

struct ActiveTcpGuard(Arc<EgressEndpointStats>);
impl ActiveTcpGuard {
    fn enter(stats: Arc<EgressEndpointStats>) -> Self {
        stats.tcp_total.fetch_add(1, Ordering::Relaxed);
        stats.tcp_active.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}
impl Drop for ActiveTcpGuard {
    fn drop(&mut self) {
        self.0.tcp_active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ActiveUdpGuard(Arc<EgressEndpointStats>);
impl ActiveUdpGuard {
    fn enter(stats: Arc<EgressEndpointStats>) -> Self {
        stats.udp_sessions_total.fetch_add(1, Ordering::Relaxed);
        stats.udp_sessions_active.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}
impl Drop for ActiveUdpGuard {
    fn drop(&mut self) {
        self.0.udp_sessions_active.fetch_sub(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// EgressStreamEndpoint (Seam 4 StreamEndpointHandler)
// ---------------------------------------------------------------------------

/// Seam 4 [`StreamEndpointHandler`] accepting dynamic TCP egress requests over Confluence
/// Core's E2E-encrypted Stream Plane and enforcing [`EgressAcl`] before and after DNS resolution.
pub struct EgressStreamEndpoint {
    runtime: Runtime,
    config: Arc<EgressConfig>,
    stats: Arc<EgressEndpointStats>,
    sem: Arc<Semaphore>,
    pre_header_sem: Arc<Semaphore>,
}

impl fmt::Debug for EgressStreamEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressStreamEndpoint")
            .field("config", &self.config)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl EgressStreamEndpoint {
    /// Creates a new [`EgressStreamEndpoint`] with shared [`EgressEndpointStats`].
    #[must_use]
    pub fn new(runtime: Runtime, config: EgressConfig, stats: Arc<EgressEndpointStats>) -> Self {
        let max_streams = config.max_streams.max(1);
        let max_pre_header = config.max_pre_header_streams.max(1);
        Self {
            runtime,
            config: Arc::new(config),
            stats,
            sem: Arc::new(Semaphore::new(max_streams)),
            pre_header_sem: Arc::new(Semaphore::new(max_pre_header)),
        }
    }

    /// Borrows the shared [`EgressEndpointStats`].
    #[must_use]
    pub fn stats(&self) -> &Arc<EgressEndpointStats> {
        &self.stats
    }
}

impl StreamEndpointHandler for EgressStreamEndpoint {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let permit = match Arc::clone(&self.sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Box::pin(async { Err(CoreError::Busy) }),
        };
        let pre_header_permit = match Arc::clone(&self.pre_header_sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Box::pin(async { Err(CoreError::Busy) }),
        };

        let runtime = self.runtime.clone();
        let config = Arc::clone(&self.config);
        let stats = Arc::clone(&self.stats);
        let peer_kid = auth.peer().scope_kid();

        Box::pin(async move {
            let (core_side, handler_side) = ByteRingPipe::pair(PIPE_BUFFER_BYTES);
            let runtime_for_task = runtime.clone();
            runtime.spawner.spawn(Box::pin(async move {
                let _permit = permit;
                let _active = ActiveTcpGuard::enter(Arc::clone(&stats));
                run_tcp_egress_session(
                    handler_side,
                    pre_header_permit,
                    runtime_for_task,
                    config,
                    stats,
                    peer_kid,
                )
                .await;
            }));
            Ok(BoxedStream::from_stream(core_side))
        })
    }
}

async fn resolve_allowed_addrs(
    target: &EgressTarget,
    config: &EgressConfig,
    runtime: &Runtime,
) -> Result<Vec<SocketAddr>, EgressReplyStatus> {
    let port = target.port();
    if port == 0 {
        return Err(EgressReplyStatus::DeniedByAcl);
    }

    let raw_addrs: Vec<SocketAddr> = match target {
        EgressTarget::Ipv4(ip, p) => {
            let addr = SocketAddr::new(IpAddr::V4(*ip), *p);
            if !config.acl.is_allowed(addr.ip(), *p) {
                return Err(EgressReplyStatus::DeniedByAcl);
            }
            vec![addr]
        }
        EgressTarget::Ipv6(ip, p) => {
            let addr = canonicalize_addr(SocketAddr::new(IpAddr::V6(*ip), *p));
            if !config.acl.is_allowed(addr.ip(), *p) {
                return Err(EgressReplyStatus::DeniedByAcl);
            }
            vec![addr]
        }
        EgressTarget::Domain(host, p) => {
            // If the client passed an IP literal inside ATYP_DOMAIN, enforce ACL directly.
            if let Ok(ip) = host.parse::<IpAddr>() {
                let addr = canonicalize_addr(SocketAddr::new(ip, *p));
                if !config.acl.is_allowed(addr.ip(), *p) {
                    return Err(EgressReplyStatus::DeniedByAcl);
                }
                vec![addr]
            } else {
                let lookup_res = with_clock_timeout(
                    runtime.clock.as_ref(),
                    config.connect_timeout,
                    tokio::net::lookup_host((host.as_str(), *p)),
                )
                .await;
                let iter = match lookup_res {
                    Ok(Ok(iter)) => iter,
                    Ok(Err(_)) => return Err(EgressReplyStatus::HostUnreachable),
                    Err(_) => return Err(EgressReplyStatus::TimedOut),
                };
                let mut resolved: Vec<SocketAddr> = iter.map(canonicalize_addr).collect();
                if resolved.is_empty() {
                    return Err(EgressReplyStatus::HostUnreachable);
                }
                if config.prefer_ipv4 {
                    resolved.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
                }
                let allowed: Vec<SocketAddr> = resolved
                    .into_iter()
                    .filter(|a| config.acl.is_allowed(a.ip(), a.port()))
                    .collect();
                if allowed.is_empty() {
                    return Err(EgressReplyStatus::DeniedByAcl);
                }
                allowed
            }
        }
    };

    Ok(raw_addrs)
}

fn map_connect_io_error(err: &io::Error) -> EgressReplyStatus {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => EgressReplyStatus::ConnectionRefused,
        io::ErrorKind::TimedOut => EgressReplyStatus::TimedOut,
        io::ErrorKind::NetworkUnreachable => EgressReplyStatus::NetworkUnreachable,
        io::ErrorKind::HostUnreachable | io::ErrorKind::AddrNotAvailable => {
            EgressReplyStatus::HostUnreachable
        }
        io::ErrorKind::PermissionDenied => EgressReplyStatus::DeniedByAcl,
        _ => EgressReplyStatus::GeneralFailure,
    }
}

async fn run_tcp_egress_session(
    pipe: confluence_std_util::queue::PipeStream,
    pre_header_permit: tokio::sync::OwnedSemaphorePermit,
    runtime: Runtime,
    config: Arc<EgressConfig>,
    stats: Arc<EgressEndpointStats>,
    peer_kid: confluence_core::ScopeKid,
) {
    let (mut pipe_r, mut pipe_w) = pipe.into_halves();

    let req = match with_clock_timeout(
        runtime.clock.as_ref(),
        config.handshake_timeout,
        read_egress_request_any(&mut pipe_r),
    )
    .await
    {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => {
            // Client cleanly closed an idle pre-warmed stream before using it.
            stats.tcp_prewarm_retired.fetch_add(1, Ordering::Relaxed);
            drop(pre_header_permit);
            let _ = pipe_w.shutdown().await;
            return;
        }
        _ => {
            drop(pre_header_permit);
            let _ = pipe_w.shutdown().await;
            return;
        }
    };
    // Release the pre-header slot immediately once the egress target header arrives.
    drop(pre_header_permit);

    let target = req.target;
    let expect_reply = req.expect_reply;
    if !expect_reply {
        stats.tcp_early_data_total.fetch_add(1, Ordering::Relaxed);
    }

    let addrs = match resolve_allowed_addrs(&target, &config, &runtime).await {
        Ok(addrs) => addrs,
        Err(status) => {
            if status == EgressReplyStatus::DeniedByAcl {
                stats.tcp_acl_denied.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %peer_kid, target = %target, "egress TCP denied by ACL");
            } else {
                stats.tcp_connect_failed.fetch_add(1, Ordering::Relaxed);
            }
            if expect_reply {
                let _ = write_egress_reply(&mut pipe_w, status).await;
            }
            let _ = pipe_w.shutdown().await;
            return;
        }
    };

    let mut last_status = EgressReplyStatus::HostUnreachable;
    let mut connected: Option<TcpStream> = None;
    for addr in addrs.into_iter().take(MAX_CANDIDATE_IPS) {
        match with_clock_timeout(
            runtime.clock.as_ref(),
            config.connect_timeout,
            TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                if config.nodelay {
                    let _ = stream.set_nodelay(true);
                }
                connected = Some(stream);
                break;
            }
            Ok(Err(err)) => {
                last_status = map_connect_io_error(&err);
            }
            Err(_) => {
                last_status = EgressReplyStatus::TimedOut;
            }
        }
    }

    let Some(tcp) = connected else {
        stats.tcp_connect_failed.fetch_add(1, Ordering::Relaxed);
        if expect_reply {
            let _ = write_egress_reply(&mut pipe_w, last_status).await;
        }
        let _ = pipe_w.shutdown().await;
        return;
    };

    if expect_reply
        && write_egress_reply(&mut pipe_w, EgressReplyStatus::Succeeded)
            .await
            .is_err()
    {
        return;
    }

    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let tx_stats = Arc::clone(&stats);
    let rx_stats = Arc::clone(&stats);

    let c2s = async move {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            match pipe_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if tcp_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    tx_stats.tcp_bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
    };

    let s2c = async move {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = pipe_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if pipe_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    rx_stats.tcp_bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => {
                    let _ = pipe_w.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(c2s, s2c);
}

// ---------------------------------------------------------------------------
// EgressDatagramEndpoint (Seam 4 DatagramEndpointHandler)
// ---------------------------------------------------------------------------

struct QueueDatagramLink {
    id: LinkId,
    mtu: u16,
    tx: Arc<BoundedPacketQueue>,
    rx: Arc<BoundedPacketQueue>,
    closed: AtomicBool,
}

impl QueueDatagramLink {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.tx.close();
            self.rx.close();
        }
    }
}

impl DatagramLink for QueueDatagramLink {
    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(self.mtu, false)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.tx.poll_push_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.tx.try_push(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.rx.poll_pop(cx)
    }

    fn link_id(&self) -> LinkId {
        self.id
    }
}

/// Seam 4 [`DatagramEndpointHandler`] forwarding framed `[0x01 | atyp | addr | port | payload]`
/// UDP packets between Confluence Core's Datagram Plane and public internet UDP destinations
/// gated by [`EgressAcl`].
pub struct EgressDatagramEndpoint {
    runtime: Runtime,
    config: Arc<EgressConfig>,
    stats: Arc<EgressEndpointStats>,
    sem: Arc<Semaphore>,
}

impl fmt::Debug for EgressDatagramEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressDatagramEndpoint")
            .field("config", &self.config)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl EgressDatagramEndpoint {
    /// Creates a new [`EgressDatagramEndpoint`].
    #[must_use]
    pub fn new(runtime: Runtime, config: EgressConfig, stats: Arc<EgressEndpointStats>) -> Self {
        let max_udp = config.max_udp_sessions.max(1);
        Self {
            runtime,
            config: Arc::new(config),
            stats,
            sem: Arc::new(Semaphore::new(max_udp)),
        }
    }
}

impl DatagramEndpointHandler for EgressDatagramEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        let permit = match Arc::clone(&self.sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Box::pin(async { Err(CoreError::Busy) }),
        };

        let runtime = self.runtime.clone();
        let config = Arc::clone(&self.config);
        let stats = Arc::clone(&self.stats);

        Box::pin(async move {
            let sock_v4 = UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|_| CoreError::TargetUnreachable)?;
            let sock_v6 = UdpSocket::bind("[::]:0").await.ok();

            let c2s_q = Arc::new(BoundedPacketQueue::new(UDP_QUEUE_CAP));
            let s2c_q = Arc::new(BoundedPacketQueue::new(UDP_QUEUE_CAP));

            let core_link = Arc::new(QueueDatagramLink {
                id: LinkId::allocate(),
                mtu: DATAGRAM_MTU,
                tx: Arc::clone(&c2s_q),
                rx: Arc::clone(&s2c_q),
                closed: AtomicBool::new(false),
            });
            let handler_link = Arc::new(QueueDatagramLink {
                id: LinkId::allocate(),
                mtu: DATAGRAM_MTU,
                tx: s2c_q,
                rx: c2s_q,
                closed: AtomicBool::new(false),
            });

            let rt_for_task = runtime.clone();
            runtime.spawner.spawn(Box::pin(async move {
                let _permit = permit;
                let _active = ActiveUdpGuard::enter(Arc::clone(&stats));
                run_udp_egress_session(
                    handler_link,
                    Arc::new(sock_v4),
                    sock_v6.map(Arc::new),
                    payload_mtu,
                    rt_for_task,
                    config,
                    stats,
                )
                .await;
            }));

            Ok(core_link as Arc<dyn DatagramLink>)
        })
    }
}

async fn run_udp_egress_session(
    link: Arc<QueueDatagramLink>,
    sock_v4: Arc<UdpSocket>,
    sock_v6: Option<Arc<UdpSocket>>,
    mut payload_mtu: MtuWatch,
    runtime: Runtime,
    config: Arc<EgressConfig>,
    stats: Arc<EgressEndpointStats>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let _ = payload_mtu.sample();
    let mut dns_cache: HashMap<
        (String, u16),
        (SocketAddr, confluence_core::runtime::MonotonicTime),
    > = HashMap::new();

    // Spawn RX pumps for V4 (and V6 if available).
    let rx_v4_link = Arc::clone(&link);
    let rx_v4_sock = Arc::clone(&sock_v4);
    let rx_v4_stats = Arc::clone(&stats);
    let rx_v4_stop = Arc::clone(&stop);
    let rx_v4_mtu = payload_mtu.clone();
    runtime.spawner.spawn(Box::pin(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            if rx_v4_stop.load(Ordering::Acquire) {
                break;
            }
            let Ok((n, src)) = rx_v4_sock.recv_from(&mut buf).await else {
                break;
            };
            let target = EgressTarget::from_socket_addr(canonicalize_addr(src));
            let Ok(encoded) = encode_egress_datagram(&target, &buf[..n]) else {
                continue;
            };
            let max_len = usize::from(rx_v4_mtu.current());
            if encoded.len() > max_len {
                continue;
            }
            if rx_v4_link.try_send(PacketBuf::from_vec(encoded)).is_ok() {
                rx_v4_stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));

    if let Some(ref s6) = sock_v6 {
        let rx_v6_link = Arc::clone(&link);
        let rx_v6_sock = Arc::clone(s6);
        let rx_v6_stats = Arc::clone(&stats);
        let rx_v6_stop = Arc::clone(&stop);
        let rx_v6_mtu = payload_mtu.clone();
        runtime.spawner.spawn(Box::pin(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                if rx_v6_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok((n, src)) = rx_v6_sock.recv_from(&mut buf).await else {
                    break;
                };
                let target = EgressTarget::from_socket_addr(canonicalize_addr(src));
                let Ok(encoded) = encode_egress_datagram(&target, &buf[..n]) else {
                    continue;
                };
                let max_len = usize::from(rx_v6_mtu.current());
                if encoded.len() > max_len {
                    continue;
                }
                if rx_v6_link.try_send(PacketBuf::from_vec(encoded)).is_ok() {
                    rx_v6_stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    // Drive TX loop until link closes, payload_mtu watch closes, or idle timeout expires.
    loop {
        let idle = pin!(runtime.clock.sleep(config.udp_idle_timeout));
        let recv = pin!(link.recv());
        let mtu_chg = pin!(payload_mtu.changed());

        enum Evt {
            Idle,
            Packet(Result<PacketBuf, CoreError>),
            Mtu(Option<u16>),
        }

        let evt = {
            let mut idle = idle;
            let mut recv = recv;
            let mut mtu_chg = mtu_chg;
            core::future::poll_fn(|cx| {
                if let Poll::Ready(r) = recv.as_mut().poll(cx) {
                    return Poll::Ready(Evt::Packet(r));
                }
                if let Poll::Ready(m) = mtu_chg.as_mut().poll(cx) {
                    return Poll::Ready(Evt::Mtu(m));
                }
                if let Poll::Ready(()) = idle.as_mut().poll(cx) {
                    return Poll::Ready(Evt::Idle);
                }
                Poll::Pending
            })
            .await
        };

        match evt {
            Evt::Idle | Evt::Mtu(None) => break,
            Evt::Mtu(Some(_new_mtu)) => {}
            Evt::Packet(Err(_)) => break,
            Evt::Packet(Ok(pkt)) => {
                let Ok((target, payload)) = decode_egress_datagram(pkt.payload()) else {
                    continue;
                };
                let dst_addr = match &target {
                    EgressTarget::Ipv4(ip, port) => {
                        if !config.acl.is_allowed(IpAddr::V4(*ip), *port) {
                            stats.udp_acl_denied.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        SocketAddr::new(IpAddr::V4(*ip), *port)
                    }
                    EgressTarget::Ipv6(ip, port) => {
                        let canon = canonicalize_addr(SocketAddr::new(IpAddr::V6(*ip), *port));
                        if !config.acl.is_allowed(canon.ip(), canon.port()) {
                            stats.udp_acl_denied.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        canon
                    }
                    EgressTarget::Domain(host, port) => {
                        let now = runtime.clock.now();
                        let cache_key = (host.clone(), *port);
                        if let Some((cached, expires)) = dns_cache.get(&cache_key)
                            && now < *expires
                        {
                            *cached
                        } else {
                            match resolve_allowed_addrs(&target, &config, &runtime).await {
                                Ok(addrs) if !addrs.is_empty() => {
                                    let chosen = addrs[0];
                                    if dns_cache.len() >= 128 {
                                        dns_cache.clear();
                                    }
                                    dns_cache.insert(
                                        cache_key,
                                        (chosen, now.saturating_add(Duration::from_secs(60))),
                                    );
                                    chosen
                                }
                                Err(EgressReplyStatus::DeniedByAcl) => {
                                    stats.udp_acl_denied.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                _ => continue,
                            }
                        }
                    }
                };

                let send_res = match dst_addr {
                    SocketAddr::V4(_) => sock_v4.send_to(payload, dst_addr).await,
                    SocketAddr::V6(_) => match &sock_v6 {
                        Some(s6) => s6.send_to(payload, dst_addr).await,
                        None => continue,
                    },
                };
                if send_res.is_ok() {
                    stats.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    stop.store(true, Ordering::Release);
    link.close();
}

// ---------------------------------------------------------------------------
// HealthInfoEndpoint (Read-Only Diagnostic Seam 4 Endpoint)
// ---------------------------------------------------------------------------

/// Lightweight read-only diagnostic [`StreamEndpointHandler`] returning a JSON summary of the
/// exit node's label, verified peer `ScopeKid`, and egress counters, then closing cleanly.
pub struct HealthInfoEndpoint {
    runtime: Runtime,
    node_label: String,
    stats: Arc<EgressEndpointStats>,
}

impl fmt::Debug for HealthInfoEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthInfoEndpoint")
            .field("node_label", &self.node_label)
            .finish()
    }
}

impl HealthInfoEndpoint {
    /// Creates a new [`HealthInfoEndpoint`] reporting `node_label` and `stats`.
    #[must_use]
    pub fn new(
        runtime: Runtime,
        node_label: impl Into<String>,
        stats: Arc<EgressEndpointStats>,
    ) -> Self {
        Self {
            runtime,
            node_label: node_label.into(),
            stats,
        }
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

impl StreamEndpointHandler for HealthInfoEndpoint {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let runtime = self.runtime.clone();
        let label = escape_json_str(&self.node_label);
        let snap = self.stats.snapshot();
        let peer_kid = auth.peer().scope_kid().to_string();
        let target_name = escape_json_str(auth.target().map_or("unknown", |t| t.name()));
        let body = format!(
            "{{\"node\":\"{}\",\"peer_kid\":\"{}\",\"endpoint\":\"{}\",\"tcp_total\":{},\"tcp_active\":{},\"tcp_acl_denied\":{},\"udp_sessions_total\":{},\"udp_packets_tx\":{},\"udp_packets_rx\":{}}}\n",
            label,
            peer_kid,
            target_name,
            snap.tcp_total,
            snap.tcp_active,
            snap.tcp_acl_denied,
            snap.udp_sessions_total,
            snap.udp_packets_tx,
            snap.udp_packets_rx,
        );

        Box::pin(async move {
            let (core_side, handler_side) = ByteRingPipe::pair(4096);
            let (_r, mut w) = handler_side.into_halves();
            runtime.spawner.spawn(Box::pin(async move {
                let _ = w.write_all(body.as_bytes()).await;
                let _ = w.shutdown().await;
            }));
            Ok(BoxedStream::from_stream(core_side))
        })
    }
}
