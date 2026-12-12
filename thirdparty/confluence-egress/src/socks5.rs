//! Originator-side Linux SOCKS5 gateway ([`Socks5EgressProxy`]) bridging RFC 1928 `CONNECT`
//! (TCP) and `UDP ASSOCIATE` (UDP) over Confluence Core streams & datagrams.
//!
//! Features:
//! - **Pre-warmed `E2eStream` pool** ([`crate::E2eStreamPool`]) eliminating 2-RTT Core setup
//!   latency on cold TCP connections while keeping 1:1 per-flow E2E isolation and zero HoL blocking.
//! - **0-RTT `v2` egress header pipelining** (coalescing `[0x02 | 0x00 | target]` with the
//!   client's initial TLS ClientHello / HTTP request in one flight, with a bounded early-data
//!   window so server-speaks-first protocols like SSH never stall).
//! - **Dynamic internet egress** via a destination peer's `"egress/tcp"` & `"egress/udp"` endpoints.
//! - **Direct Confluence service overrides** (e.g. `internal.confluence:22 -> (peer_pk, "ssh")`) so
//!   private overlay services and internet egress share one local SOCKS5 interface.
//! - **Automatic failover retries** on [`FailureClass::PathFailure`], pairing cleanly with
//!   `confluence_std_routing::FailoverPathSource`.
//! - **Native Seam 4 TLS-in-TLS padding** via `confluence_tls_padder` (`0x12 e2e::ST_PAD`).

use core::fmt;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use confluence_core::constants::{DATAGRAM_MIN_MTU, ST_OVERHEAD};
use confluence_core::runtime::Runtime;
use confluence_core::{
    CoreError, E2eDatagram, E2eStream, E2eStreamRead, E2eStreamWrite, FailureClass, PacketBuf,
    PublicKey, ScopeInstance, StagedStream,
};
use confluence_std_util::tag::{canonicalize_addr, canonicalize_ip};
use confluence_std_util::time::with_clock_timeout;
use confluence_tls_padder::{PadderConfig, StagedTlsPadder, TlsPaddedRead, TlsPaddedWrite};
use parking_lot::RwLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::acl::EgressAcl;
use crate::pool::{E2eStreamPool, StreamPoolConfig, StreamPoolStatsSnapshot};
use crate::proto::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, EgressReplyStatus, EgressTarget, decode_egress_datagram,
    encode_egress_datagram, encode_egress_request_v2, read_egress_reply, write_egress_request,
    write_egress_request_v2_unflushed,
};

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NO_AUTH: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

const COPY_BUF_BYTES: usize = 65_536;

/// Default SOCKS5 client handshake timeout (`5 s`).
pub const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default Confluence dial + remote egress connect timeout (`15 s`).
pub const DEFAULT_SOCKS5_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Default UDP association idle timeout (`90 s`).
pub const DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default early-data coalesce wait (`15 ms`) before flushing the egress header alone for
/// server-speaks-first protocols (SSH, SMTP, etc.).
pub const DEFAULT_EARLY_DATA_WAIT: Duration = Duration::from_millis(15);

/// Immutable telemetry snapshot of [`EgressProxyStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EgressProxyStatsSnapshot {
    /// Total accepted SOCKS5 TCP `CONNECT` requests.
    pub tcp_connections_total: u64,
    /// Currently active SOCKS5 TCP flows.
    pub tcp_active: usize,
    /// Total TCP egress flows that connected successfully.
    pub tcp_succeeded: u64,
    /// Total TCP egress flows launched in 0-RTT `v2` early-data mode.
    pub tcp_early_data_flows: u64,
    /// Total TCP egress flows rejected by ACL (client fast-fail or exit-node `v1` denial).
    pub tcp_acl_denied: u64,
    /// Total TCP flows routed to direct private Confluence endpoints (no egress framing).
    pub direct_service_flows: u64,
    /// Total TCP/UDP Confluence dial retries triggered on `FailureClass::PathFailure` or stale pool.
    pub failover_retries: u64,
    /// Total TCP bytes sent to remote targets.
    pub tcp_bytes_tx: u64,
    /// Total TCP bytes received from remote targets.
    pub tcp_bytes_rx: u64,
    /// Total TCP streams where `confluence-tls-padder` detected TLS and emitted `e2e::ST_PAD`.
    pub tls_padded_streams: u64,
    /// Cumulative `e2e::ST_PAD` wire bytes emitted by `confluence-tls-padder`.
    pub tls_pad_bytes: u64,
    /// Total non-TLS TCP streams that ran in 0-byte passthrough.
    pub non_tls_passthrough_streams: u64,
    /// Total SOCKS5 `UDP ASSOCIATE` sessions opened.
    pub udp_associations_total: u64,
    /// Currently active SOCKS5 `UDP ASSOCIATE` sessions.
    pub udp_associations_active: usize,
    /// Total UDP packets forwarded to Confluence exit.
    pub udp_packets_tx: u64,
    /// Total UDP packets delivered back to local SOCKS5 clients.
    pub udp_packets_rx: u64,
}

/// Lock-free operational counters for [`Socks5EgressProxy`].
#[derive(Debug, Default)]
pub struct EgressProxyStats {
    tcp_connections_total: AtomicU64,
    tcp_active: AtomicUsize,
    tcp_succeeded: AtomicU64,
    tcp_early_data_flows: AtomicU64,
    tcp_acl_denied: AtomicU64,
    direct_service_flows: AtomicU64,
    failover_retries: AtomicU64,
    tcp_bytes_tx: AtomicU64,
    tcp_bytes_rx: AtomicU64,
    tls_padded_streams: AtomicU64,
    tls_pad_bytes: AtomicU64,
    non_tls_passthrough_streams: AtomicU64,
    udp_associations_total: AtomicU64,
    udp_associations_active: AtomicUsize,
    udp_packets_tx: AtomicU64,
    udp_packets_rx: AtomicU64,
}

impl EgressProxyStats {
    /// Creates zero-initialized shared stats.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Captures a lock-free snapshot.
    #[must_use]
    pub fn snapshot(&self) -> EgressProxyStatsSnapshot {
        EgressProxyStatsSnapshot {
            tcp_connections_total: self.tcp_connections_total.load(Ordering::Relaxed),
            tcp_active: self.tcp_active.load(Ordering::Relaxed),
            tcp_succeeded: self.tcp_succeeded.load(Ordering::Relaxed),
            tcp_early_data_flows: self.tcp_early_data_flows.load(Ordering::Relaxed),
            tcp_acl_denied: self.tcp_acl_denied.load(Ordering::Relaxed),
            direct_service_flows: self.direct_service_flows.load(Ordering::Relaxed),
            failover_retries: self.failover_retries.load(Ordering::Relaxed),
            tcp_bytes_tx: self.tcp_bytes_tx.load(Ordering::Relaxed),
            tcp_bytes_rx: self.tcp_bytes_rx.load(Ordering::Relaxed),
            tls_padded_streams: self.tls_padded_streams.load(Ordering::Relaxed),
            tls_pad_bytes: self.tls_pad_bytes.load(Ordering::Relaxed),
            non_tls_passthrough_streams: self.non_tls_passthrough_streams.load(Ordering::Relaxed),
            udp_associations_total: self.udp_associations_total.load(Ordering::Relaxed),
            udp_associations_active: self.udp_associations_active.load(Ordering::Relaxed),
            udp_packets_tx: self.udp_packets_tx.load(Ordering::Relaxed),
            udp_packets_rx: self.udp_packets_rx.load(Ordering::Relaxed),
        }
    }
}

/// A direct Confluence private-service route matched before general internet egress
/// (for example routing `internal.confluence:22` directly to `(peer_pk, "ssh")`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectServiceRoute {
    /// Destination Scope's static public key.
    pub peer: PublicKey,
    /// Named Stream Endpoint published on `peer`.
    pub endpoint: String,
    /// Whether to wrap the direct service stream with `confluence-tls-padder`.
    pub enable_tls_padder: bool,
}

/// Configuration for [`Socks5EgressProxy`].
#[derive(Debug, Clone)]
pub struct Socks5EgressConfig {
    /// Local TCP bind address (e.g. `127.0.0.1:1080`).
    pub listen_addr: SocketAddr,
    /// Default internet exit node's Confluence Scope public key.
    pub exit_peer: PublicKey,
    /// Named TCP egress endpoint on `exit_peer` (default: `"egress/tcp"`).
    pub tcp_endpoint: String,
    /// Optional named UDP egress endpoint on `exit_peer` (e.g. `Some("egress/udp")`).
    pub udp_endpoint: Option<String>,
    /// Minimum path MTU requested for UDP datagram dials (default: `DATAGRAM_MIN_MTU = 1152`).
    pub udp_min_mtu: u16,
    /// Maximum concurrent SOCKS5 flows (default: `256`).
    pub max_flows: usize,
    /// Maximum Confluence dial attempts per SOCKS5 request on `FailureClass::PathFailure`
    /// so `FailoverPathSource` can immediately switch to a healthy alternate path (default: `2`).
    pub max_dial_attempts: usize,
    /// Enable `confluence-tls-padder` (`0x12 e2e::ST_PAD`) on outbound TCP egress streams (default: `true`).
    pub enable_tls_padder: bool,
    /// Enable 0-RTT `v2` egress header pipelining (eliminates 1 full egress handshake RTT;
    /// default: `true`).
    pub early_data: bool,
    /// Maximum wait for initial client bytes before flushing the 0-RTT egress header alone
    /// (ensures server-speaks-first protocols like SSH never stall; default: `15 ms`).
    pub early_data_wait: Duration,
    /// Pre-warmed `E2eStream` pool configuration (`target_idle = 0` disables pooling;
    /// default: `target_idle = 4`, `max_idle_age = 40 s`).
    pub stream_pool: StreamPoolConfig,
    /// Optional client-side fast-fail ACL for literal IP targets (immediately returns SOCKS5
    /// `REP_NOT_ALLOWED (0x02)` in 0-RTT mode without burning a round trip; exit node always
    /// remains the authoritative enforcer for both IP literals and DNS results).
    pub client_acl: Option<EgressAcl>,
    /// Timeout for the local SOCKS5 greeting + request handshake (default: `5 s`).
    pub handshake_timeout: Duration,
    /// Timeout per Confluence dial + remote egress connect handshake (default: `15 s`).
    pub dial_timeout: Duration,
    /// Idle timeout for `UDP ASSOCIATE` sessions (default: `90 s`).
    pub udp_idle_timeout: Duration,
}

impl Socks5EgressConfig {
    /// Creates a [`Socks5EgressConfig`] pointing at `exit_peer`'s `"egress/tcp"` and `"egress/udp"`
    /// with 0-RTT early-data pipelining, pre-warmed `E2eStream` pooling, and fast-fail literal ACL
    /// enabled by default.
    #[must_use]
    pub fn new(listen_addr: SocketAddr, exit_peer: PublicKey) -> Self {
        Self {
            listen_addr,
            exit_peer,
            tcp_endpoint: "egress/tcp".to_owned(),
            udp_endpoint: Some("egress/udp".to_owned()),
            udp_min_mtu: DATAGRAM_MIN_MTU,
            max_flows: 256,
            max_dial_attempts: 2,
            enable_tls_padder: true,
            early_data: true,
            early_data_wait: DEFAULT_EARLY_DATA_WAIT,
            stream_pool: StreamPoolConfig::default(),
            client_acl: Some(EgressAcl::public_internet_only()),
            handshake_timeout: DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
            dial_timeout: DEFAULT_SOCKS5_DIAL_TIMEOUT,
            udp_idle_timeout: DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT,
        }
    }

    /// Configures whether `confluence-tls-padder` is enabled on TCP egress streams.
    #[must_use]
    pub const fn with_tls_padder(mut self, enabled: bool) -> Self {
        self.enable_tls_padder = enabled;
        self
    }

    /// Configures whether 0-RTT `v2` early-data pipelining is enabled.
    #[must_use]
    pub const fn with_early_data(mut self, enabled: bool) -> Self {
        self.early_data = enabled;
        self
    }

    /// Overrides the pre-warmed `E2eStream` pool configuration.
    #[must_use]
    pub fn with_stream_pool(mut self, pool: StreamPoolConfig) -> Self {
        self.stream_pool = pool;
        self
    }

    /// Overrides the optional client-side fast-fail ACL (e.g. `None` for loopback testing).
    #[must_use]
    pub fn with_client_acl(mut self, acl: Option<EgressAcl>) -> Self {
        self.client_acl = acl;
        self
    }

    /// Configures the optional UDP egress endpoint name.
    #[must_use]
    pub fn with_udp_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.udp_endpoint = endpoint;
        self
    }

    /// Configures maximum Confluence dial attempts on `PathFailure`.
    #[must_use]
    pub const fn with_max_dial_attempts(mut self, attempts: usize) -> Self {
        self.max_dial_attempts = attempts;
        self
    }
}

/// Running handle to a bound [`Socks5EgressProxy`].
pub struct Socks5EgressHandle {
    local_addr: SocketAddr,
    stats: Arc<EgressProxyStats>,
    pool: Arc<E2eStreamPool>,
    direct_routes: Arc<RwLock<HashMap<EgressTarget, DirectServiceRoute>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl fmt::Debug for Socks5EgressHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5EgressHandle")
            .field("local_addr", &self.local_addr)
            .field("stats", &self.stats.snapshot())
            .field("pool", &self.pool.stats().snapshot())
            .finish()
    }
}

impl Socks5EgressHandle {
    /// Returns the actual bound local TCP address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Borrows the shared [`EgressProxyStats`].
    #[must_use]
    pub fn stats(&self) -> &Arc<EgressProxyStats> {
        &self.stats
    }

    /// Captures a lock-free snapshot of the pre-warmed [`E2eStreamPool`] stats.
    #[must_use]
    pub fn pool_stats(&self) -> StreamPoolStatsSnapshot {
        self.pool.stats().snapshot()
    }

    /// Borrows the underlying [`E2eStreamPool`].
    #[must_use]
    pub fn pool(&self) -> &Arc<E2eStreamPool> {
        &self.pool
    }

    /// Adds or updates a direct private-service override route (e.g. `internal.confluence:22`).
    pub fn add_direct_route(&self, target: EgressTarget, route: DirectServiceRoute) {
        self.direct_routes.write().insert(target, route);
    }

    /// Signals the SOCKS5 listener, pre-warmed pool, and active associations to shut down.
    pub fn shutdown(&self) {
        self.pool.shutdown();
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for Socks5EgressHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Local Linux SOCKS5 gateway for Confluence dynamic egress + direct private services.
#[derive(Debug, Clone, Copy)]
pub struct Socks5EgressProxy;

impl Socks5EgressProxy {
    /// Binds and starts the SOCKS5 gateway driven by `runtime` and dialing through `scope`.
    pub async fn bind(
        config: Socks5EgressConfig,
        scope: Arc<ScopeInstance>,
        runtime: Runtime,
    ) -> Result<Socks5EgressHandle, CoreError> {
        let listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| CoreError::Carrier(format!("socks5 bind failed: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| CoreError::Carrier(format!("socks5 local_addr failed: {e}")))?;

        let stats = EgressProxyStats::new();
        let pool = E2eStreamPool::start(
            Arc::clone(&scope),
            runtime.clone(),
            config.exit_peer,
            config.tcp_endpoint.clone(),
            config.stream_pool.clone(),
        );
        let direct_routes = Arc::new(RwLock::new(
            HashMap::<EgressTarget, DirectServiceRoute>::new(),
        ));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let sem = Arc::new(Semaphore::new(config.max_flows.max(1)));
        let cfg = Arc::new(config);

        let drv_stats = Arc::clone(&stats);
        let drv_pool = Arc::clone(&pool);
        let drv_routes = Arc::clone(&direct_routes);
        let drv_rt = runtime.clone();
        runtime.spawner.spawn(Box::pin(async move {
            loop {
                let accept_res = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                    res = listener.accept() => res,
                };

                let (tcp, _peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(_) => {
                        drv_rt.clock.sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);

                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };

                let f_cfg = Arc::clone(&cfg);
                let f_scope = Arc::clone(&scope);
                let f_rt = drv_rt.clone();
                let f_stats = Arc::clone(&drv_stats);
                let f_pool = Arc::clone(&drv_pool);
                let f_routes = Arc::clone(&drv_routes);
                let f_sd = shutdown_rx.clone();

                drv_rt.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    handle_socks5_client(
                        tcp, f_cfg, f_scope, f_rt, f_stats, f_pool, f_routes, f_sd,
                    )
                    .await;
                }));
            }
        }));

        Ok(Socks5EgressHandle {
            local_addr,
            stats,
            pool,
            direct_routes,
            shutdown_tx,
        })
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

enum ParsedSocks5Req {
    UnsupportedAtyp,
    Request { cmd: u8, dst: EgressTarget },
}

async fn socks5_handshake(tcp: &mut TcpStream) -> io::Result<ParsedSocks5Req> {
    let mut header = [0u8; 2];
    tcp.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad socks5 version",
        ));
    }
    let nmethods = usize::from(header[1]);
    let mut methods = vec![0u8; nmethods];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&AUTH_NO_AUTH) {
        let _ = tcp.write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable auth",
        ));
    }
    tcp.write_all(&[SOCKS5_VERSION, AUTH_NO_AUTH]).await?;

    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION || req[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad socks5 request",
        ));
    }
    let cmd = req[1];
    let dst = match req[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            tcp.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            EgressTarget::Ipv4(ip, port)
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            tcp.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            EgressTarget::Ipv6(Ipv6Addr::from(octets), port)
        }
        ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            tcp.read_exact(&mut len_b).await?;
            let len = usize::from(len_b[0]);
            let mut buf = vec![0u8; len + 2];
            tcp.read_exact(&mut buf).await?;
            let host = core::str::from_utf8(&buf[..len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 domain"))?
                .to_owned();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            EgressTarget::Domain(host, port)
        }
        _ => return Ok(ParsedSocks5Req::UnsupportedAtyp),
    };

    Ok(ParsedSocks5Req::Request { cmd, dst })
}

async fn send_socks5_reply(tcp: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> io::Result<()> {
    let mut out = Vec::with_capacity(22);
    out.push(SOCKS5_VERSION);
    out.push(rep);
    out.push(0x00);
    match canonicalize_addr(bind_addr) {
        SocketAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    tcp.write_all(&out).await?;
    tcp.flush().await
}

fn core_error_to_socks5_rep(err: &CoreError) -> u8 {
    match err {
        CoreError::Denied | CoreError::Revoked | CoreError::Expired => REP_NOT_ALLOWED,
        CoreError::TargetRefused => REP_CONNECTION_REFUSED,
        CoreError::TargetUnreachable | CoreError::Unpublished | CoreError::NoPath => {
            REP_HOST_UNREACHABLE
        }
        _ => REP_GENERAL_FAILURE,
    }
}

fn target_literal_ip(target: &EgressTarget) -> Option<IpAddr> {
    match target {
        EgressTarget::Ipv4(ip, _) => Some(IpAddr::V4(*ip)),
        EgressTarget::Ipv6(ip, _) => Some(IpAddr::V6(*ip)),
        EgressTarget::Domain(host, _) => host.parse::<IpAddr>().ok(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_stream_with_failover(
    scope: &ScopeInstance,
    runtime: &Runtime,
    peer: PublicKey,
    endpoint: &str,
    max_attempts: usize,
    dial_timeout: Duration,
    stats: &EgressProxyStats,
    pool_to_invalidate: Option<&E2eStreamPool>,
) -> Result<E2eStream, CoreError> {
    let attempts = max_attempts.max(1);
    let mut last_err = CoreError::NoPath;
    for attempt in 0..attempts {
        match with_clock_timeout(
            runtime.clock.as_ref(),
            dial_timeout,
            scope.dial_stream(peer, endpoint),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => {
                let is_path = err.failure_class() == FailureClass::PathFailure;
                last_err = err;
                if is_path {
                    if let Some(pool) = pool_to_invalidate {
                        pool.invalidate();
                    }
                    if attempt + 1 < attempts {
                        stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            attempt = attempt + 1,
                            error_code = last_err.static_code(),
                            "retrying stream dial on alternate path after PathFailure"
                        );
                        continue;
                    }
                }
                return Err(last_err);
            }
            Err(_) => {
                last_err = CoreError::Timeout;
                if let Some(pool) = pool_to_invalidate {
                    pool.invalidate();
                }
                if attempt + 1 < attempts {
                    stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                return Err(last_err);
            }
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn dial_stream_staged_with_failover(
    scope: &ScopeInstance,
    runtime: &Runtime,
    peer: PublicKey,
    endpoint: &str,
    max_attempts: usize,
    dial_timeout: Duration,
    stats: &EgressProxyStats,
    pool_to_invalidate: Option<&E2eStreamPool>,
) -> Result<StagedStream, CoreError> {
    let attempts = max_attempts.max(1);
    let mut last_err = CoreError::NoPath;
    for attempt in 0..attempts {
        match with_clock_timeout(
            runtime.clock.as_ref(),
            dial_timeout,
            scope.dial_stream_staged(peer, endpoint),
        )
        .await
        {
            Ok(Ok(staged)) => return Ok(staged),
            Ok(Err(err)) => {
                let is_path = err.failure_class() == FailureClass::PathFailure;
                last_err = err;
                if is_path {
                    if let Some(pool) = pool_to_invalidate {
                        pool.invalidate();
                    }
                    if attempt + 1 < attempts {
                        stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            attempt = attempt + 1,
                            error_code = last_err.static_code(),
                            "retrying staged stream dial on alternate path after PathFailure"
                        );
                        continue;
                    }
                }
                return Err(last_err);
            }
            Err(_) => {
                last_err = CoreError::Timeout;
                if let Some(pool) = pool_to_invalidate {
                    pool.invalidate();
                }
                if attempt + 1 < attempts {
                    stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                return Err(last_err);
            }
        }
    }
    Err(last_err)
}

enum InitialEarlyRead {
    Data(Vec<u8>),
    Timeout,
    Closed,
}

async fn read_initial_early_data(
    tcp_r: &mut OwnedReadHalf,
    runtime: &Runtime,
    wait: Duration,
) -> InitialEarlyRead {
    let mut first_buf = vec![0u8; COPY_BUF_BYTES];
    match with_clock_timeout(runtime.clock.as_ref(), wait, tcp_r.read(&mut first_buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => InitialEarlyRead::Closed,
        Ok(Ok(n)) => {
            first_buf.truncate(n);
            InitialEarlyRead::Data(first_buf)
        }
        Err(_) => InitialEarlyRead::Timeout,
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_datagram_with_failover(
    scope: &ScopeInstance,
    runtime: &Runtime,
    peer: PublicKey,
    endpoint: &str,
    min_mtu: u16,
    max_attempts: usize,
    dial_timeout: Duration,
    stats: &EgressProxyStats,
) -> Result<E2eDatagram, CoreError> {
    let attempts = max_attempts.max(1);
    let mut last_err = CoreError::NoPath;
    for attempt in 0..attempts {
        match with_clock_timeout(
            runtime.clock.as_ref(),
            dial_timeout,
            scope.dial_datagram(peer, endpoint, min_mtu),
        )
        .await
        {
            Ok(Ok(dg)) => return Ok(dg),
            Ok(Err(err)) => {
                let is_path = err.failure_class() == FailureClass::PathFailure;
                last_err = err;
                if is_path && attempt + 1 < attempts {
                    stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                return Err(last_err);
            }
            Err(_) => {
                last_err = CoreError::Timeout;
                if attempt + 1 < attempts {
                    stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                return Err(last_err);
            }
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_client(
    mut tcp: TcpStream,
    config: Arc<Socks5EgressConfig>,
    scope: Arc<ScopeInstance>,
    runtime: Runtime,
    stats: Arc<EgressProxyStats>,
    pool: Arc<E2eStreamPool>,
    direct_routes: Arc<RwLock<HashMap<EgressTarget, DirectServiceRoute>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let zero_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

    let req = tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_rx) => return,
        res = with_clock_timeout(runtime.clock.as_ref(), config.handshake_timeout, socks5_handshake(&mut tcp)) => {
            match res {
                Ok(Ok(req)) => req,
                _ => return,
            }
        }
    };

    let (cmd, dst) = match req {
        ParsedSocks5Req::UnsupportedAtyp => {
            let _ = send_socks5_reply(&mut tcp, REP_ATYP_NOT_SUPPORTED, zero_addr).await;
            return;
        }
        ParsedSocks5Req::Request { cmd, dst } => (cmd, dst),
    };

    match cmd {
        CMD_CONNECT => {
            stats.tcp_connections_total.fetch_add(1, Ordering::Relaxed);

            // 1. Direct private Confluence service overrides (e.g. internal.confluence:22).
            let direct_override = direct_routes.read().get(&dst).cloned();
            if let Some(route) = direct_override {
                stats.direct_service_flows.fetch_add(1, Ordering::Relaxed);
                let e2e = match dial_stream_with_failover(
                    &scope,
                    &runtime,
                    route.peer,
                    &route.endpoint,
                    config.max_dial_attempts,
                    config.dial_timeout,
                    &stats,
                    None,
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        let _ =
                            send_socks5_reply(&mut tcp, core_error_to_socks5_rep(&err), zero_addr)
                                .await;
                        return;
                    }
                };
                if send_socks5_reply(&mut tcp, REP_SUCCEEDED, zero_addr)
                    .await
                    .is_err()
                {
                    return;
                }
                stats.tcp_succeeded.fetch_add(1, Ordering::Relaxed);
                let (tcp_r, tcp_w) = tcp.into_split();
                pump_stream_with_optional_tls_padder(
                    tcp_r,
                    tcp_w,
                    e2e,
                    None,
                    route.enable_tls_padder,
                    stats,
                    shutdown_rx,
                )
                .await;
                return;
            }

            // 2. Optional client-side fast-fail ACL for literal private/CGNAT IPs.
            if let Some(ref acl) = config.client_acl
                && let Some(ip) = target_literal_ip(&dst)
                && !acl.is_allowed(ip, dst.port())
            {
                stats.tcp_acl_denied.fetch_add(1, Ordering::Relaxed);
                let _ = send_socks5_reply(&mut tcp, REP_NOT_ALLOWED, zero_addr).await;
                return;
            }

            // 3. Checkout a pre-warmed E2eStream (0 RTTs) or use staged 1.0 RTT confirmation
            //    with early data on cold misses (PR-0013: cuts cold TLS setup from 3 RTT -> 2 RTT).
            if config.early_data {
                if let Some(mut active_e2e) = pool.try_checkout() {
                    if send_socks5_reply(&mut tcp, REP_SUCCEEDED, zero_addr)
                        .await
                        .is_err()
                    {
                        let _ = active_e2e.shutdown().await;
                        return;
                    }
                    let (mut tcp_r, tcp_w) = tcp.into_split();
                    let initial_data = match read_initial_early_data(
                        &mut tcp_r,
                        &runtime,
                        config.early_data_wait,
                    )
                    .await
                    {
                        InitialEarlyRead::Closed => {
                            let _ = active_e2e.shutdown().await;
                            return;
                        }
                        InitialEarlyRead::Data(buf) => Some(buf),
                        InitialEarlyRead::Timeout => None,
                    };

                    // Send v2 early-data header; if a pooled stream died silently in the meantime,
                    // transparently invalidate the pool and dial a fresh failover stream before
                    // the local app ever sees an error!
                    let hdr_res =
                        write_egress_request_v2_unflushed(&mut active_e2e, &dst, false).await;
                    let active_e2e = match hdr_res {
                        Ok(()) => active_e2e,
                        Err(_) => {
                            pool.invalidate();
                            stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                            let Ok(mut fresh) = dial_stream_with_failover(
                                &scope,
                                &runtime,
                                config.exit_peer,
                                &config.tcp_endpoint,
                                config.max_dial_attempts,
                                config.dial_timeout,
                                &stats,
                                Some(&pool),
                            )
                            .await
                            else {
                                return;
                            };
                            if write_egress_request_v2_unflushed(&mut fresh, &dst, false)
                                .await
                                .is_err()
                            {
                                return;
                            }
                            fresh
                        }
                    };

                    stats.tcp_succeeded.fetch_add(1, Ordering::Relaxed);
                    stats.tcp_early_data_flows.fetch_add(1, Ordering::Relaxed);
                    pump_stream_with_optional_tls_padder(
                        tcp_r,
                        tcp_w,
                        active_e2e,
                        initial_data,
                        config.enable_tls_padder,
                        stats,
                        shutdown_rx,
                    )
                    .await;
                    return;
                }

                // Cold pool miss with early_data enabled (PR-0013):
                handle_cold_early_data_connect_boxed(
                    tcp,
                    dst,
                    zero_addr,
                    config,
                    scope,
                    runtime,
                    stats,
                    pool,
                    shutdown_rx,
                )
                .await;
                return;
            }

            // 4b. Classic v1 explicit-reply path (awaits exit-node 1-byte status before REP).
            let (e2e, from_pool) = match pool.try_checkout() {
                Some(stream) => (stream, true),
                None => match dial_stream_with_failover(
                    &scope,
                    &runtime,
                    config.exit_peer,
                    &config.tcp_endpoint,
                    config.max_dial_attempts,
                    config.dial_timeout,
                    &stats,
                    Some(&pool),
                )
                .await
                {
                    Ok(s) => (s, false),
                    Err(err) => {
                        let _ =
                            send_socks5_reply(&mut tcp, core_error_to_socks5_rep(&err), zero_addr)
                                .await;
                        return;
                    }
                },
            };
            let mut active_e2e = e2e;
            let egress_res =
                with_clock_timeout(runtime.clock.as_ref(), config.dial_timeout, async {
                    write_egress_request(&mut active_e2e, &dst).await?;
                    read_egress_reply(&mut active_e2e).await
                })
                .await;

            let (status, active_e2e) = match egress_res {
                Ok(Ok(status)) => (status, active_e2e),
                _ if from_pool => {
                    pool.invalidate();
                    stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                    let Ok(mut fresh) = dial_stream_with_failover(
                        &scope,
                        &runtime,
                        config.exit_peer,
                        &config.tcp_endpoint,
                        config.max_dial_attempts,
                        config.dial_timeout,
                        &stats,
                        Some(&pool),
                    )
                    .await
                    else {
                        let _ = send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE, zero_addr).await;
                        return;
                    };
                    match with_clock_timeout(runtime.clock.as_ref(), config.dial_timeout, async {
                        write_egress_request(&mut fresh, &dst).await?;
                        read_egress_reply(&mut fresh).await
                    })
                    .await
                    {
                        Ok(Ok(st)) => (st, fresh),
                        _ => {
                            let _ =
                                send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE, zero_addr).await;
                            return;
                        }
                    }
                }
                _ => {
                    let _ = send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE, zero_addr).await;
                    return;
                }
            };

            if status != EgressReplyStatus::Succeeded {
                if status == EgressReplyStatus::DeniedByAcl {
                    stats.tcp_acl_denied.fetch_add(1, Ordering::Relaxed);
                }
                let _ = send_socks5_reply(&mut tcp, status.to_socks5_rep(), zero_addr).await;
                return;
            }

            if send_socks5_reply(&mut tcp, REP_SUCCEEDED, zero_addr)
                .await
                .is_err()
            {
                return;
            }

            stats.tcp_succeeded.fetch_add(1, Ordering::Relaxed);
            let (tcp_r, tcp_w) = tcp.into_split();
            pump_stream_with_optional_tls_padder(
                tcp_r,
                tcp_w,
                active_e2e,
                None,
                config.enable_tls_padder,
                stats,
                shutdown_rx,
            )
            .await;
        }
        CMD_UDP_ASSOCIATE => {
            let Some(ref udp_endpoint) = config.udp_endpoint else {
                let _ = send_socks5_reply(&mut tcp, REP_CMD_NOT_SUPPORTED, zero_addr).await;
                return;
            };
            let Ok(peer_addr) = tcp.peer_addr() else {
                return;
            };
            let expected_client_ip = canonicalize_ip(peer_addr.ip());

            let Ok(local_tcp) = tcp.local_addr() else {
                return;
            };
            let bind_udp_addr = match canonicalize_addr(local_tcp) {
                SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), 0),
                SocketAddr::V6(v6) => {
                    SocketAddr::V6(SocketAddrV6::new(*v6.ip(), 0, 0, v6.scope_id()))
                }
            };
            let Ok(udp_sock) = UdpSocket::bind(bind_udp_addr).await else {
                let _ = send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE, zero_addr).await;
                return;
            };
            let Ok(udp_local) = udp_sock.local_addr() else {
                return;
            };

            let dg = match dial_datagram_with_failover(
                &scope,
                &runtime,
                config.exit_peer,
                udp_endpoint,
                config.udp_min_mtu,
                config.max_dial_attempts,
                config.dial_timeout,
                &stats,
            )
            .await
            {
                Ok(dg) => dg,
                Err(err) => {
                    let _ = send_socks5_reply(&mut tcp, core_error_to_socks5_rep(&err), zero_addr)
                        .await;
                    return;
                }
            };

            if send_socks5_reply(&mut tcp, REP_SUCCEEDED, udp_local)
                .await
                .is_err()
            {
                dg.close();
                return;
            }

            run_socks5_udp_associate(
                tcp,
                udp_sock,
                expected_client_ip,
                dg,
                config.udp_idle_timeout,
                runtime,
                stats,
                shutdown_rx,
            )
            .await;
        }
        _ => {
            let _ = send_socks5_reply(&mut tcp, REP_CMD_NOT_SUPPORTED, zero_addr).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn handle_cold_early_data_connect_boxed(
    tcp: TcpStream,
    dst: EgressTarget,
    zero_addr: SocketAddr,
    config: Arc<Socks5EgressConfig>,
    scope: Arc<ScopeInstance>,
    runtime: Runtime,
    stats: Arc<EgressProxyStats>,
    pool: Arc<E2eStreamPool>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> {
    Box::pin(handle_cold_early_data_connect(
        tcp,
        dst,
        zero_addr,
        config,
        scope,
        runtime,
        stats,
        pool,
        shutdown_rx,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_cold_early_data_connect(
    mut tcp: TcpStream,
    dst: EgressTarget,
    zero_addr: SocketAddr,
    config: Arc<Socks5EgressConfig>,
    scope: Arc<ScopeInstance>,
    runtime: Runtime,
    stats: Arc<EgressProxyStats>,
    pool: Arc<E2eStreamPool>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(v2_hdr) = encode_egress_request_v2(&dst, false) else {
        let _ = send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE, zero_addr).await;
        return;
    };
    if send_socks5_reply(&mut tcp, REP_SUCCEEDED, zero_addr)
        .await
        .is_err()
    {
        return;
    }
    let (mut tcp_r, tcp_w) = tcp.into_split();

    let (stage_res, init_read) = tokio::join!(
        dial_stream_staged_with_failover(
            &scope,
            &runtime,
            config.exit_peer,
            &config.tcp_endpoint,
            config.max_dial_attempts,
            config.dial_timeout,
            &stats,
            Some(&pool),
        ),
        read_initial_early_data(&mut tcp_r, &runtime, config.early_data_wait),
    );
    let initial_data = match init_read {
        InitialEarlyRead::Closed => return,
        InitialEarlyRead::Data(buf) => Some(buf),
        InitialEarlyRead::Timeout => None,
    };
    let mut staged_opt = match stage_res {
        Ok(s) => Some(s),
        Err(_) => return,
    };

    enum ColdReady {
        Padded {
            e2e_r: TlsPaddedRead<E2eStreamRead>,
            e2e_w: Box<TlsPaddedWrite<E2eStreamWrite>>,
            rem: Option<Vec<u8>>,
            needs_flush: bool,
        },
        Raw {
            e2e_r: E2eStreamRead,
            e2e_w: E2eStreamWrite,
            rem: Option<Vec<u8>>,
            needs_flush: bool,
        },
    }

    let attempts = config.max_dial_attempts.max(1);
    let mut attempt = 0;
    let ready: ColdReady = loop {
        let staged = match staged_opt.take() {
            Some(s) => s,
            None => match dial_stream_staged_with_failover(
                &scope,
                &runtime,
                config.exit_peer,
                &config.tcp_endpoint,
                attempts - attempt,
                config.dial_timeout,
                &stats,
                Some(&pool),
            )
            .await
            {
                Ok(s) => s,
                Err(_) => return,
            },
        };

        let cap = staged.max_confirm_data_size();
        let app_slice = initial_data.as_deref().unwrap_or(&[]);
        let tiny_mtu = cap < v2_hdr.len();

        let (first_flight, pad_len, take, staged_padder) = if tiny_mtu {
            (Vec::new(), 0, 0, None)
        } else {
            let app_max = cap.saturating_sub(v2_hdr.len());
            if config.enable_tls_padder {
                let sp = StagedTlsPadder::plan_initial(
                    PadderConfig::tls_detect(),
                    app_slice,
                    app_max,
                    ST_OVERHEAD,
                );
                let take = sp.initial_slice_len();
                let pad_len = sp.pad_len();
                let mut flight = Vec::with_capacity(v2_hdr.len() + take);
                flight.extend_from_slice(&v2_hdr);
                flight.extend_from_slice(&app_slice[..take]);
                (flight, pad_len, take, Some(sp))
            } else {
                let take = app_slice.len().min(app_max);
                let mut flight = Vec::with_capacity(v2_hdr.len() + take);
                flight.extend_from_slice(&v2_hdr);
                flight.extend_from_slice(&app_slice[..take]);
                (flight, 0, take, None)
            }
        };

        let confirm_res = with_clock_timeout(
            runtime.clock.as_ref(),
            config.dial_timeout,
            staged.confirm_with_data_padded(&first_flight, pad_len),
        )
        .await;

        match confirm_res {
            Ok(Ok((e2e, consumed))) => {
                let (raw_r, mut raw_w) = e2e.split();
                let app_sent_len = if tiny_mtu {
                    if raw_w.write_all(&v2_hdr).await.is_err() {
                        return;
                    }
                    0
                } else if consumed < v2_hdr.len() {
                    if raw_w.write_all(&v2_hdr[consumed..]).await.is_err() {
                        return;
                    }
                    0
                } else {
                    (consumed - v2_hdr.len()).min(take)
                };

                if app_sent_len > 0 {
                    stats
                        .tcp_bytes_tx
                        .fetch_add(app_sent_len as u64, Ordering::Relaxed);
                }

                if config.enable_tls_padder {
                    let (e2e_w, handled_offset) = match staged_padder {
                        Some(sp) => sp.commit_into_write(raw_w, &app_slice[..app_sent_len]),
                        None => (TlsPaddedWrite::new(raw_w, PadderConfig::tls_detect()), 0),
                    };
                    let rem = (handled_offset < app_slice.len())
                        .then(|| app_slice[handled_offset..].to_vec());
                    let needs_flush = tiny_mtu
                        || rem.is_some()
                        || handled_offset > app_sent_len
                        || consumed < v2_hdr.len();
                    break ColdReady::Padded {
                        e2e_r: TlsPaddedRead::new(raw_r),
                        e2e_w: Box::new(e2e_w),
                        rem,
                        needs_flush,
                    };
                }

                let rem = (app_sent_len < app_slice.len())
                    .then(|| app_slice[app_sent_len..].to_vec());
                let needs_flush = tiny_mtu || rem.is_some() || consumed < v2_hdr.len();
                break ColdReady::Raw {
                    e2e_r: raw_r,
                    e2e_w: raw_w,
                    rem,
                    needs_flush,
                };
            }
            Ok(Err(err))
                if err.failure_class() == FailureClass::PathFailure && attempt + 1 < attempts =>
            {
                pool.invalidate();
                stats.failover_retries.fetch_add(1, Ordering::Relaxed);
                attempt += 1;
                continue;
            }
            _ => return,
        }
    };

    stats.tcp_succeeded.fetch_add(1, Ordering::Relaxed);
    stats.tcp_early_data_flows.fetch_add(1, Ordering::Relaxed);
    match ready {
        ColdReady::Padded {
            e2e_r,
            e2e_w,
            rem,
            needs_flush,
        } => {
            pump_tls_padded_stream_boxed(
                tcp_r,
                tcp_w,
                e2e_r,
                *e2e_w,
                rem,
                needs_flush,
                stats,
                shutdown_rx,
            )
            .await;
        }
        ColdReady::Raw {
            e2e_r,
            e2e_w,
            rem,
            needs_flush,
        } => {
            pump_raw_stream_boxed(
                tcp_r,
                tcp_w,
                e2e_r,
                e2e_w,
                rem,
                needs_flush,
                stats,
                shutdown_rx,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn pump_tls_padded_stream_boxed(
    tcp_r: OwnedReadHalf,
    tcp_w: OwnedWriteHalf,
    e2e_r: TlsPaddedRead<E2eStreamRead>,
    e2e_w: TlsPaddedWrite<E2eStreamWrite>,
    initial_data: Option<Vec<u8>>,
    flush_initial: bool,
    stats: Arc<EgressProxyStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> {
    Box::pin(pump_tls_padded_stream(
        tcp_r,
        tcp_w,
        e2e_r,
        e2e_w,
        initial_data,
        flush_initial,
        stats,
        shutdown_rx,
    ))
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn pump_raw_stream_boxed(
    tcp_r: OwnedReadHalf,
    tcp_w: OwnedWriteHalf,
    e2e_r: E2eStreamRead,
    e2e_w: E2eStreamWrite,
    initial_data: Option<Vec<u8>>,
    flush_initial: bool,
    stats: Arc<EgressProxyStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> {
    Box::pin(pump_raw_stream(
        tcp_r,
        tcp_w,
        e2e_r,
        e2e_w,
        initial_data,
        flush_initial,
        stats,
        shutdown_rx,
    ))
}

async fn pump_stream_with_optional_tls_padder(
    tcp_r: OwnedReadHalf,
    tcp_w: OwnedWriteHalf,
    e2e: E2eStream,
    initial_data: Option<Vec<u8>>,
    enable_tls_padder: bool,
    stats: Arc<EgressProxyStats>,
    shutdown_rx: watch::Receiver<bool>,
) {
    if enable_tls_padder {
        let (raw_r, raw_w) = e2e.split();
        pump_tls_padded_stream_boxed(
            tcp_r,
            tcp_w,
            TlsPaddedRead::new(raw_r),
            TlsPaddedWrite::new(raw_w, PadderConfig::tls_detect()),
            initial_data,
            true,
            stats,
            shutdown_rx,
        )
        .await;
    } else {
        let (e2e_r, e2e_w) = e2e.split();
        pump_raw_stream_boxed(
            tcp_r,
            tcp_w,
            e2e_r,
            e2e_w,
            initial_data,
            true,
            stats,
            shutdown_rx,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_tls_padded_stream(
    mut tcp_r: OwnedReadHalf,
    mut tcp_w: OwnedWriteHalf,
    mut e2e_r: TlsPaddedRead<E2eStreamRead>,
    mut e2e_w: TlsPaddedWrite<E2eStreamWrite>,
    initial_data: Option<Vec<u8>>,
    flush_initial: bool,
    stats: Arc<EgressProxyStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    stats.tcp_active.fetch_add(1, Ordering::Relaxed);

    let tx_stats = Arc::clone(&stats);
    let rx_stats = Arc::clone(&stats);

    let c2s = async move {
        if let Some(first) = initial_data {
            if AsyncWriteExt::write_all(&mut e2e_w, &first).await.is_err()
                || AsyncWriteExt::flush(&mut e2e_w).await.is_err()
            {
                return;
            }
            tx_stats
                .tcp_bytes_tx
                .fetch_add(first.len() as u64, Ordering::Relaxed);
        } else if flush_initial && AsyncWriteExt::flush(&mut e2e_w).await.is_err() {
            return;
        }

        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = AsyncWriteExt::shutdown(&mut e2e_w).await;
                    break;
                }
                Ok(n) => {
                    if AsyncWriteExt::write_all(&mut e2e_w, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
                    }
                    tx_stats.tcp_bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
        let pstats = e2e_w.stats();
        if pstats.tls_detected {
            tx_stats.tls_padded_streams.fetch_add(1, Ordering::Relaxed);
            tx_stats
                .tls_pad_bytes
                .fetch_add(pstats.pad_bytes, Ordering::Relaxed);
        } else if pstats.app_bytes > 0 {
            tx_stats
                .non_tls_passthrough_streams
                .fetch_add(1, Ordering::Relaxed);
        }
    };

    let s2c = async move {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            match AsyncReadExt::read(&mut e2e_r, &mut buf).await {
                Ok(0) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if tcp_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    rx_stats.tcp_bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = async { tokio::join!(c2s, s2c); } => {}
        _ = wait_shutdown(&mut shutdown_rx) => {}
    }

    stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
async fn pump_raw_stream(
    mut tcp_r: OwnedReadHalf,
    mut tcp_w: OwnedWriteHalf,
    mut e2e_r: E2eStreamRead,
    mut e2e_w: E2eStreamWrite,
    initial_data: Option<Vec<u8>>,
    flush_initial: bool,
    stats: Arc<EgressProxyStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    stats.tcp_active.fetch_add(1, Ordering::Relaxed);

    let tx_stats = Arc::clone(&stats);
    let rx_stats = Arc::clone(&stats);

    let c2s = async move {
        if let Some(first) = initial_data {
            if e2e_w.write_all(&first).await.is_err() || e2e_w.flush().await.is_err() {
                return;
            }
            tx_stats
                .tcp_bytes_tx
                .fetch_add(first.len() as u64, Ordering::Relaxed);
        } else if flush_initial && e2e_w.flush().await.is_err() {
            return;
        }

        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = e2e_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if e2e_w.write_all(&buf[..n]).await.is_err() {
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
            match e2e_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if tcp_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    rx_stats.tcp_bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = async { tokio::join!(c2s, s2c); } => {}
        _ = wait_shutdown(&mut shutdown_rx) => {}
    }

    stats.tcp_active.fetch_sub(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: UdpSocket,
    expected_client_ip: IpAddr,
    dg: E2eDatagram,
    idle_timeout: Duration,
    runtime: Runtime,
    stats: Arc<EgressProxyStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    stats.udp_associations_total.fetch_add(1, Ordering::Relaxed);
    stats
        .udp_associations_active
        .fetch_add(1, Ordering::Relaxed);

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut udp_buf = vec![0u8; 4096];
    let mut ctrl_buf = [0u8; 64];

    loop {
        let idle = pin!(runtime.clock.sleep(idle_timeout));
        enum Evt {
            Shutdown,
            CtrlClosed,
            CtrlData,
            Idle,
            LocalUdp(io::Result<(usize, SocketAddr)>),
            RemoteDg(Result<PacketBuf, CoreError>),
        }

        let evt = {
            let mut idle = idle;
            let mut sd = pin!(wait_shutdown(&mut shutdown_rx));
            let mut ctrl = pin!(ctrl_tcp.read(&mut ctrl_buf));
            let mut l_udp = pin!(udp_sock.recv_from(&mut udp_buf));
            let mut r_dg = pin!(dg.recv());
            core::future::poll_fn(|cx| {
                if sd.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Evt::Shutdown);
                }
                if let Poll::Ready(res) = ctrl.as_mut().poll(cx) {
                    return match res {
                        Ok(0) | Err(_) => Poll::Ready(Evt::CtrlClosed),
                        Ok(_) => Poll::Ready(Evt::CtrlData),
                    };
                }
                if let Poll::Ready(res) = l_udp.as_mut().poll(cx) {
                    return Poll::Ready(Evt::LocalUdp(res));
                }
                if let Poll::Ready(res) = r_dg.as_mut().poll(cx) {
                    return Poll::Ready(Evt::RemoteDg(res));
                }
                if idle.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Evt::Idle);
                }
                Poll::Pending
            })
            .await
        };

        match evt {
            Evt::Shutdown | Evt::CtrlClosed | Evt::Idle => break,
            Evt::CtrlData => continue,
            Evt::LocalUdp(Ok((n, src))) => {
                if canonicalize_ip(src.ip()) != expected_client_ip {
                    continue;
                }
                match client_udp_addr {
                    Some(prev) if prev == src => {}
                    Some(_) => continue,
                    None => client_udp_addr = Some(src),
                }
                // RFC 1928 UDP header: [RSV:2B (0,0) | FRAG:1B (0) | ATYP | DST.ADDR | DST.PORT | DATA]
                if n < 4 || udp_buf[0] != 0 || udp_buf[1] != 0 || udp_buf[2] != 0 {
                    continue;
                }
                let Ok((target, addr_len)) =
                    EgressTarget::decode_addr_only_from_slice(&udp_buf[3..n])
                else {
                    continue;
                };
                let payload = &udp_buf[3 + addr_len..n];
                let Ok(encoded) = encode_egress_datagram(&target, payload) else {
                    continue;
                };
                if encoded.len() > dg.max_payload() {
                    continue;
                }
                if dg.send_wait(PacketBuf::from_vec(encoded)).await.is_ok() {
                    stats.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
                }
            }
            Evt::LocalUdp(Err(_)) => break,
            Evt::RemoteDg(Ok(pkt)) => {
                let Some(client_addr) = client_udp_addr else {
                    continue;
                };
                let Ok((src_target, payload)) = decode_egress_datagram(pkt.payload()) else {
                    continue;
                };
                let mut reply = Vec::with_capacity(32 + payload.len());
                reply.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG=0
                if src_target.encode_addr_only_into(&mut reply).is_err() {
                    continue;
                }
                reply.extend_from_slice(payload);
                if udp_sock.send_to(&reply, client_addr).await.is_ok() {
                    stats.udp_packets_rx.fetch_add(1, Ordering::Relaxed);
                }
            }
            Evt::RemoteDg(Err(_)) => break,
        }
    }

    dg.close();
    stats
        .udp_associations_active
        .fetch_sub(1, Ordering::Relaxed);
}
