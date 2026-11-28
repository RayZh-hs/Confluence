//! Local SOCKS5 Originator proxy (`Socks5OriginProxy`, `serve_socks5`) supporting RFC 1928
//! No-Auth `CONNECT` (TCP over [`StreamDialer`]) and `UDP ASSOCIATE` (over [`DatagramDialer`]).
//!
//! All handshake timeouts, dial timeouts, UDP idle eviction, and background tasks are driven
//! strictly through Core's injected [`Clock`] and [`TaskSpawner`].

use core::fmt;
use core::future::Future;
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::runtime::{BoxFuture, Clock, TaskSpawner};
use confluence_core::{CoreError, E2eDatagram, Plane, PublicKey};
use confluence_std_util::time::with_clock_timeout;
use parking_lot::RwLock;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::error::EdgeError;
use crate::forward::{
    ActiveFlowGuard, BoundForward, DEFAULT_MAX_FLOWS, DrainGuard, Either2, Either3,
    ForwardCounters, pump_tcp_flow, race2_biased, race3_biased, wait_shutdown_signal,
};
use crate::io::E2eStreamIo;
use crate::policy::{DatagramDialer, StreamDialer};

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NO_AUTH: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Default SOCKS5 client handshake timeout (`5 s`).
pub const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default SOCKS5 remote dial timeout (`10 s`).
pub const DEFAULT_SOCKS5_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default SOCKS5 UDP association idle timeout (`60 s`).
pub const DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Target Addressing & Resolution / Allowlist
// ---------------------------------------------------------------------------

/// Target address parsed from a SOCKS5 `CONNECT` / `UDP ASSOCIATE` request or UDP header.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Socks5Addr {
    /// IPv4 address and TCP/UDP port.
    Ipv4(Ipv4Addr, u16),
    /// IPv6 address and TCP/UDP port.
    Ipv6(Ipv6Addr, u16),
    /// Symbolic domain name and TCP/UDP port.
    Domain(String, u16),
}

impl Socks5Addr {
    /// Returns the port number of this target address.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EdgeError> {
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                let len = u8::try_from(host.len())
                    .map_err(|_| EdgeError::Socks5("domain exceeds 255 bytes"))?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }
}

impl fmt::Display for Socks5Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Resolved Confluence target `(peer, endpoint, min_mtu)` returned by [`TargetResolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Target {
    /// Destination Scope's 32-byte static public key.
    pub peer: PublicKey,
    /// Destination endpoint name published on `peer`.
    pub endpoint: String,
    /// Minimum path MTU (used for `UDP ASSOCIATE` datagram dials; defaults to `1152 B`).
    pub min_mtu: u16,
}

impl Socks5Target {
    /// Creates a `Socks5Target` for `(peer, endpoint)` with `min_mtu = DATAGRAM_MIN_MTU`.
    #[must_use]
    pub fn new(peer: PublicKey, endpoint: impl Into<String>) -> Self {
        Self {
            peer,
            endpoint: endpoint.into(),
            min_mtu: DATAGRAM_MIN_MTU,
        }
    }

    /// Overrides the minimum path MTU required for datagram dials.
    #[must_use]
    pub const fn with_min_mtu(mut self, min_mtu: u16) -> Self {
        self.min_mtu = min_mtu;
        self
    }
}

/// Pluggable SOCKS5 target mapper / allowlist resolving [`Socks5Addr`] + [`Plane`] into a
/// Confluence [`Socks5Target`].
///
/// Returning `Err(CoreError::Denied)` rejects the SOCKS5 request with reply `0x02` (Connection Not
/// Allowed by Ruleset).
pub trait TargetResolver: Send + Sync + 'static {
    /// Resolves `addr` on `plane` to a [`Socks5Target`].
    fn resolve<'a>(
        &'a self,
        addr: &'a Socks5Addr,
        plane: Plane,
    ) -> BoxFuture<'a, Result<Socks5Target, CoreError>>;
}

impl<T: TargetResolver + ?Sized> TargetResolver for Arc<T> {
    fn resolve<'a>(
        &'a self,
        addr: &'a Socks5Addr,
        plane: Plane,
    ) -> BoxFuture<'a, Result<Socks5Target, CoreError>> {
        (**self).resolve(addr, plane)
    }
}

/// Closure adapter implementing [`TargetResolver`].
pub struct TargetResolverFn<F>(pub F);

impl<F, Fut> TargetResolver for TargetResolverFn<F>
where
    F: Fn(Socks5Addr, Plane) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Socks5Target, CoreError>> + Send + 'static,
{
    fn resolve<'a>(
        &'a self,
        addr: &'a Socks5Addr,
        plane: Plane,
    ) -> BoxFuture<'a, Result<Socks5Target, CoreError>> {
        let owned = addr.clone();
        Box::pin((self.0)(owned, plane))
    }
}

/// Wraps an async closure `(Socks5Addr, Plane) -> Future<Output = Result<Socks5Target, CoreError>>`
/// into an `Arc<dyn TargetResolver>`.
#[must_use]
pub fn target_resolver<F, Fut>(f: F) -> Arc<dyn TargetResolver>
where
    F: Fn(Socks5Addr, Plane) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Socks5Target, CoreError>> + Send + 'static,
{
    Arc::new(TargetResolverFn(f))
}

/// Fail-closed static allowlist mapping explicit `(Socks5Addr, Plane)` entries (or a fallback
/// default target) to [`Socks5Target`]s.
#[derive(Default)]
pub struct StaticTargetMapper {
    entries: RwLock<HashMap<(Socks5Addr, Plane), Socks5Target>>,
    fallback: RwLock<Option<Socks5Target>>,
}

impl StaticTargetMapper {
    /// Creates an empty fail-closed [`StaticTargetMapper`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an exact `(addr, plane) -> target` allowlist entry.
    pub fn insert(&self, addr: Socks5Addr, plane: Plane, target: Socks5Target) {
        self.entries.write().insert((addr, plane), target);
    }

    /// Sets an optional fallback target when no exact `(addr, plane)` match exists.
    pub fn set_fallback(&self, target: Option<Socks5Target>) {
        *self.fallback.write() = target;
    }
}

impl TargetResolver for StaticTargetMapper {
    fn resolve<'a>(
        &'a self,
        addr: &'a Socks5Addr,
        plane: Plane,
    ) -> BoxFuture<'a, Result<Socks5Target, CoreError>> {
        Box::pin(async move {
            if let Some(found) = self.entries.read().get(&(addr.clone(), plane)).cloned() {
                return Ok(found);
            }
            if let Some(fb) = self.fallback.read().clone() {
                return Ok(fb);
            }
            Err(CoreError::Denied)
        })
    }
}

impl fmt::Debug for StaticTargetMapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTargetMapper")
            .field("entries", &self.entries.read().len())
            .field("has_fallback", &self.fallback.read().is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Socks5Config & Socks5OriginProxy
// ---------------------------------------------------------------------------

/// Configuration for [`Socks5OriginProxy`] and [`serve_socks5`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Config {
    /// Local TCP address for the SOCKS5 listener.
    pub listen_addr: SocketAddr,
    /// Maximum concurrent active SOCKS5 client flows (default `256`).
    pub max_flows: usize,
    /// Enable `TCP_NODELAY` on accepted SOCKS5 client TCP connections (default `true`).
    pub nodelay: bool,
    /// Timeout for the SOCKS5 greeting + request handshake (default `5 s`).
    pub handshake_timeout: Duration,
    /// Timeout for resolving targets and dialing Confluence sessions (default `10 s`).
    pub dial_timeout: Duration,
    /// Idle timeout for `UDP ASSOCIATE` associations (default `60 s`).
    pub udp_idle_timeout: Duration,
    /// Maximum UDP datagram payload size for `UDP ASSOCIATE` (default `2048 B`).
    pub max_datagram_bytes: usize,
    /// Permit SOCKS5 `CONNECT` (default `true`).
    pub allow_connect: bool,
    /// Permit SOCKS5 `UDP ASSOCIATE` (default `true`).
    pub allow_udp_associate: bool,
}

impl Socks5Config {
    /// Creates a `Socks5Config` listening on `listen_addr` with normative defaults.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_flows: DEFAULT_MAX_FLOWS,
            nodelay: true,
            handshake_timeout: DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
            dial_timeout: DEFAULT_SOCKS5_DIAL_TIMEOUT,
            udp_idle_timeout: DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT,
            max_datagram_bytes: 2048,
            allow_connect: true,
            allow_udp_associate: true,
        }
    }

    /// Overrides the maximum concurrent flows.
    #[must_use]
    pub const fn with_max_flows(mut self, max_flows: usize) -> Self {
        self.max_flows = max_flows;
        self
    }

    /// Configures whether `TCP_NODELAY` is enabled on client connections.
    #[must_use]
    pub const fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }

    /// Overrides the handshake timeout.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Overrides the remote dial timeout.
    #[must_use]
    pub const fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    /// Overrides the `UDP ASSOCIATE` idle timeout.
    #[must_use]
    pub const fn with_udp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_idle_timeout = timeout;
        self
    }

    /// Configures whether `CONNECT` and `UDP ASSOCIATE` are allowed.
    #[must_use]
    pub const fn with_commands(mut self, allow_connect: bool, allow_udp_associate: bool) -> Self {
        self.allow_connect = allow_connect;
        self.allow_udp_associate = allow_udp_associate;
        self
    }

    fn validate(&self) -> Result<(), EdgeError> {
        if self.max_flows == 0 || self.max_flows > Semaphore::MAX_PERMITS {
            return Err(EdgeError::InvalidConfig("invalid max_flows"));
        }
        if self.handshake_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig(
                "handshake_timeout must be non-zero",
            ));
        }
        if self.dial_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig("dial_timeout must be non-zero"));
        }
        if self.udp_idle_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig(
                "udp_idle_timeout must be non-zero",
            ));
        }
        if self.max_datagram_bytes == 0 || self.max_datagram_bytes > 65_535 {
            return Err(EdgeError::InvalidConfig(
                "max_datagram_bytes must be within 1..=65535",
            ));
        }
        Ok(())
    }
}

/// Originator SOCKS5 proxy supporting No-Auth `CONNECT` and `UDP ASSOCIATE`.
#[derive(Debug, Clone, Copy)]
pub struct Socks5OriginProxy;

impl Socks5OriginProxy {
    /// Binds and starts a SOCKS5 proxy server driven strictly by `clock` and `spawner`.
    pub async fn bind(
        config: Socks5Config,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
        stream_dialer: Arc<dyn StreamDialer>,
        datagram_dialer: Arc<dyn DatagramDialer>,
        resolver: Arc<dyn TargetResolver>,
    ) -> Result<BoundForward, EdgeError> {
        serve_socks5(
            config,
            clock,
            spawner,
            stream_dialer,
            datagram_dialer,
            resolver,
        )
        .await
    }
}

/// Binds and starts a SOCKS5 proxy server supporting No-Auth `CONNECT` (over `stream_dialer`) and
/// `UDP ASSOCIATE` (over `datagram_dialer`), driving all timers and tasks through `clock` and
/// `spawner`.
pub async fn serve_socks5(
    config: Socks5Config,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    stream_dialer: Arc<dyn StreamDialer>,
    datagram_dialer: Arc<dyn DatagramDialer>,
    resolver: Arc<dyn TargetResolver>,
) -> Result<BoundForward, EdgeError> {
    config.validate()?;

    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|source| EdgeError::Bind {
            addr: config.listen_addr,
            source,
        })?;
    let local_addr = listener.local_addr()?;

    let counters = Arc::new(ForwardCounters::default());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (drain_guard, drained_rx) = DrainGuard::new();
    let flow_sem = Arc::new(Semaphore::new(config.max_flows));

    let driver_counters = Arc::clone(&counters);
    let driver_spawner = Arc::clone(&spawner);

    spawner.spawn(Box::pin(async move {
        let _driver_drain = drain_guard;
        loop {
            let accept_res =
                match race2_biased(wait_shutdown_signal(&mut shutdown_rx), listener.accept()).await
                {
                    Either2::First(()) => break,
                    Either2::Second(res) => res,
                };

            let (tcp_stream, _client_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::debug!(
                        listen_addr = %local_addr,
                        error_kind = ?err.kind(),
                        "socks5 accept error"
                    );
                    match race2_biased(
                        wait_shutdown_signal(&mut shutdown_rx),
                        clock.sleep(Duration::from_millis(10)),
                    )
                    .await
                    {
                        Either2::First(()) => break,
                        Either2::Second(()) => continue,
                    }
                }
            };

            if config.nodelay {
                let _ = tcp_stream.set_nodelay(true);
            }

            let permit = match Arc::clone(&flow_sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    driver_counters
                        .queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    drop(tcp_stream);
                    continue;
                }
            };

            let cfg = config.clone();
            let flow_counters = Arc::clone(&driver_counters);
            let flow_clock = Arc::clone(&clock);
            let flow_spawner = Arc::clone(&driver_spawner);
            let flow_stream_dialer = Arc::clone(&stream_dialer);
            let flow_dgram_dialer = Arc::clone(&datagram_dialer);
            let flow_resolver = Arc::clone(&resolver);
            let flow_shutdown = shutdown_rx.clone();
            let flow_drain = _driver_drain.clone_guard();

            driver_spawner.spawn(Box::pin(async move {
                let _drain = flow_drain;
                let _permit = permit;
                handle_socks5_client(
                    tcp_stream,
                    local_addr,
                    cfg,
                    flow_clock,
                    flow_spawner,
                    flow_stream_dialer,
                    flow_dgram_dialer,
                    flow_resolver,
                    flow_counters,
                    flow_shutdown,
                )
                .await;
            }));
        }
    }));

    Ok(BoundForward::new(
        local_addr,
        counters,
        shutdown_tx,
        drained_rx,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_client(
    mut tcp: TcpStream,
    listen_addr: SocketAddr,
    config: Socks5Config,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    stream_dialer: Arc<dyn StreamDialer>,
    datagram_dialer: Arc<dyn DatagramDialer>,
    resolver: Arc<dyn TargetResolver>,
    counters: Arc<ForwardCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let handshake_res = match race2_biased(
        wait_shutdown_signal(&mut shutdown_rx),
        with_clock_timeout(
            clock.as_ref(),
            config.handshake_timeout,
            socks5_negotiate_and_read_req(&mut tcp),
        ),
    )
    .await
    {
        Either2::First(()) => return,
        Either2::Second(Ok(Ok(req))) => req,
        Either2::Second(Ok(Err(err))) => {
            tracing::debug!(error_kind = ?err.kind(), "socks5 client handshake failed");
            return;
        }
        Either2::Second(Err(_)) => return,
    };

    match handshake_res {
        Socks5ReqResult::UnsupportedAtyp => {
            let _ = send_socks5_reply(
                &mut tcp,
                REP_ATYP_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
        }
        Socks5ReqResult::Request { cmd, dst } => match cmd {
            CMD_CONNECT => {
                if !config.allow_connect {
                    let _ = send_socks5_reply(
                        &mut tcp,
                        REP_CMD_NOT_SUPPORTED,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    return;
                }

                let resolve_res = match race3_biased(
                    wait_shutdown_signal(&mut shutdown_rx),
                    clock.sleep(config.dial_timeout),
                    resolver.resolve(&dst, Plane::Stream),
                )
                .await
                {
                    Either3::First(()) => return,
                    Either3::Second(()) => Err(CoreError::Timeout),
                    Either3::Third(res) => res,
                };

                let target = match resolve_res {
                    Ok(t) => t,
                    Err(err) => {
                        counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                        let _ = send_socks5_reply(
                            &mut tcp,
                            core_error_to_socks5_rep(&err),
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        )
                        .await;
                        return;
                    }
                };

                let dial_res = match race3_biased(
                    wait_shutdown_signal(&mut shutdown_rx),
                    clock.sleep(config.dial_timeout),
                    stream_dialer.dial_stream(target.peer, &target.endpoint),
                )
                .await
                {
                    Either3::First(()) => return,
                    Either3::Second(()) => Err(CoreError::Timeout),
                    Either3::Third(res) => res,
                };

                let e2e = match dial_res {
                    Ok(s) => s,
                    Err(err) => {
                        counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                        let _ = send_socks5_reply(
                            &mut tcp,
                            core_error_to_socks5_rep(&err),
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        )
                        .await;
                        return;
                    }
                };

                if send_socks5_reply(
                    &mut tcp,
                    REP_SUCCEEDED,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await
                .is_err()
                {
                    return;
                }

                let _active = ActiveFlowGuard::enter(Arc::clone(&counters));
                let _ =
                    pump_tcp_flow(tcp, E2eStreamIo::new(e2e), &counters, &clock, shutdown_rx).await;
            }
            CMD_UDP_ASSOCIATE => {
                if !config.allow_udp_associate {
                    let _ = send_socks5_reply(
                        &mut tcp,
                        REP_CMD_NOT_SUPPORTED,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    return;
                }

                let bind_ip = listen_addr.ip();
                let udp_sock = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = send_socks5_reply(
                            &mut tcp,
                            REP_GENERAL_FAILURE,
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        )
                        .await;
                        return;
                    }
                };
                let udp_addr = match udp_sock.local_addr() {
                    Ok(a) => a,
                    Err(_) => return,
                };

                if send_socks5_reply(&mut tcp, REP_SUCCEEDED, udp_addr)
                    .await
                    .is_err()
                {
                    return;
                }

                let _active = ActiveFlowGuard::enter(Arc::clone(&counters));
                run_socks5_udp_associate(
                    tcp,
                    Arc::new(udp_sock),
                    config,
                    clock,
                    spawner,
                    datagram_dialer,
                    resolver,
                    counters,
                    shutdown_rx,
                )
                .await;
            }
            _ => {
                let _ = send_socks5_reply(
                    &mut tcp,
                    REP_CMD_NOT_SUPPORTED,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await;
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: Arc<UdpSocket>,
    config: Socks5Config,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    datagram_dialer: Arc<dyn DatagramDialer>,
    resolver: Arc<dyn TargetResolver>,
    counters: Arc<ForwardCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ctrl_buf = [0u8; 64];
    let mut rx_buf = vec![0u8; config.max_datagram_bytes.saturating_add(512).min(65_535)];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut sessions: HashMap<Socks5Addr, E2eDatagram> = HashMap::new();
    let (assoc_cancel_tx, _) = watch::channel(false);

    loop {
        let idle_deadline = clock.now().saturating_add(config.udp_idle_timeout);
        let outcome = race3_biased(
            wait_shutdown_signal(&mut shutdown_rx),
            clock.sleep_until(idle_deadline),
            race2_biased(
                ctrl_tcp.read(&mut ctrl_buf),
                udp_sock.recv_from(&mut rx_buf),
            ),
        )
        .await;

        match outcome {
            Either3::First(()) | Either3::Second(()) => break,
            Either3::Third(Either2::First(Ok(0) | Err(_))) => {
                // RFC 1928: UDP association terminates when the TCP control connection closes.
                break;
            }
            Either3::Third(Either2::First(Ok(_))) => {
                // Ignore spurious bytes on TCP control stream until EOF.
                continue;
            }
            Either3::Third(Either2::Second(Err(_))) => break,
            Either3::Third(Either2::Second(Ok((n, src_addr)))) => {
                let expected_client = match client_udp_addr {
                    Some(addr) => addr,
                    None => {
                        client_udp_addr = Some(src_addr);
                        src_addr
                    }
                };
                if src_addr != expected_client {
                    continue;
                }

                let Ok((dst, payload)) = parse_socks5_udp_packet(&rx_buf[..n]) else {
                    continue;
                };
                if payload.len() > config.max_datagram_bytes {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let session = if let Some(existing) = sessions.get(&dst) {
                    existing.clone()
                } else {
                    let target = match with_clock_timeout(
                        clock.as_ref(),
                        config.dial_timeout,
                        resolver.resolve(&dst, Plane::Datagram),
                    )
                    .await
                    {
                        Ok(Ok(t)) => t,
                        _ => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                    };
                    let min_mtu = target.min_mtu.max(DATAGRAM_MIN_MTU);
                    let e2e = match with_clock_timeout(
                        clock.as_ref(),
                        config.dial_timeout,
                        datagram_dialer.dial_datagram(target.peer, &target.endpoint, min_mtu),
                    )
                    .await
                    {
                        Ok(Ok(d)) => d,
                        _ => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                    };

                    // Spawn RX pump returning replies wrapped in SOCKS5 UDP headers.
                    let rx_e2e = e2e.clone();
                    let rx_sock = Arc::clone(&udp_sock);
                    let rx_dst = dst.clone();
                    let rx_counters = Arc::clone(&counters);
                    let mut rx_cancel = assoc_cancel_tx.subscribe();
                    let mut rx_shut = shutdown_rx.clone();

                    spawner.spawn(Box::pin(async move {
                        let mut hdr = Vec::with_capacity(32);
                        let _ = hdr.try_reserve(32);
                        loop {
                            let pkt = match race3_biased(
                                wait_shutdown_signal(&mut rx_shut),
                                wait_shutdown_signal(&mut rx_cancel),
                                rx_e2e.recv(),
                            )
                            .await
                            {
                                Either3::First(()) | Either3::Second(()) => return,
                                Either3::Third(Ok(p)) => p,
                                Either3::Third(Err(_)) => return,
                            };

                            hdr.clear();
                            hdr.extend_from_slice(&[0x00, 0x00, 0x00]);
                            if rx_dst.encode_into(&mut hdr).is_err() {
                                return;
                            }
                            let payload_len = pkt.payload().len();
                            hdr.extend_from_slice(pkt.payload());

                            if rx_sock.send_to(&hdr, expected_client).await.is_ok() {
                                rx_counters
                                    .bytes_out
                                    .fetch_add(payload_len as u64, Ordering::Release);
                            }
                        }
                    }));

                    sessions.insert(dst.clone(), e2e.clone());
                    e2e
                };

                if payload.len() > session.max_payload() {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let pkt = confluence_core::PacketBuf::from_payload(payload);
                match session.send_wait(pkt).await {
                    Ok(()) => {
                        counters
                            .bytes_in
                            .fetch_add(payload.len() as u64, Ordering::Release);
                    }
                    Err(CoreError::MessageTooLarge(_)) => {
                        counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        sessions.remove(&dst);
                    }
                }
            }
        }
    }

    let _ = assoc_cancel_tx.send(true);
    for (_, s) in sessions.drain() {
        s.close();
    }
}

enum Socks5ReqResult {
    Request { cmd: u8, dst: Socks5Addr },
    UnsupportedAtyp,
}

async fn socks5_negotiate_and_read_req(tcp: &mut TcpStream) -> io::Result<Socks5ReqResult> {
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socks version",
        ));
    }
    let nmethods = usize::from(head[1]);
    if nmethods == 0 {
        tcp.write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no auth methods",
        ));
    }
    let mut methods = vec![0u8; nmethods];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&AUTH_NO_AUTH) {
        tcp.write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no supported auth method",
        ));
    }
    tcp.write_all(&[SOCKS5_VERSION, AUTH_NO_AUTH]).await?;

    let mut req_head = [0u8; 4];
    tcp.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socks request version",
        ));
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let dst = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            tcp.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Socks5Addr::Ipv4(ip, port)
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            tcp.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Socks5Addr::Ipv6(ip, port)
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            tcp.read_exact(&mut len_buf).await?;
            let len = usize::from(len_buf[0]);
            let mut buf = vec![0u8; len + 2];
            tcp.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf-8"))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Socks5Addr::Domain(host, port)
        }
        _ => return Ok(Socks5ReqResult::UnsupportedAtyp),
    };

    Ok(Socks5ReqResult::Request { cmd, dst })
}

async fn send_socks5_reply(tcp: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> io::Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS5_VERSION);
    buf.push(rep);
    buf.push(0x00);
    match bind_addr {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    tcp.write_all(&buf).await
}

fn parse_socks5_udp_packet(buf: &[u8]) -> Result<(Socks5Addr, &[u8]), EdgeError> {
    if buf.len() < 4 {
        return Err(EdgeError::Socks5("udp header too short"));
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(EdgeError::Socks5("non-zero udp RSV"));
    }
    if buf[2] != 0 {
        return Err(EdgeError::Socks5("udp fragmentation unsupported"));
    }
    let atyp = buf[3];
    let rest = &buf[4..];
    match atyp {
        ATYP_IPV4 => {
            if rest.len() < 6 {
                return Err(EdgeError::Socks5("udp ipv4 header too short"));
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((Socks5Addr::Ipv4(ip, port), &rest[6..]))
        }
        ATYP_IPV6 => {
            if rest.len() < 18 {
                return Err(EdgeError::Socks5("udp ipv6 header too short"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((Socks5Addr::Ipv6(ip, port), &rest[18..]))
        }
        ATYP_DOMAIN => {
            if rest.is_empty() {
                return Err(EdgeError::Socks5("udp domain len missing"));
            }
            let len = usize::from(rest[0]);
            if rest.len() < 1 + len + 2 {
                return Err(EdgeError::Socks5("udp domain header too short"));
            }
            let host = core::str::from_utf8(&rest[1..1 + len])
                .map_err(|_| EdgeError::Socks5("udp domain invalid utf-8"))?
                .to_owned();
            let port = u16::from_be_bytes([rest[1 + len], rest[1 + len + 1]]);
            Ok((Socks5Addr::Domain(host, port), &rest[1 + len + 2..]))
        }
        _ => Err(EdgeError::Socks5("unsupported udp ATYP")),
    }
}

const fn core_error_to_socks5_rep(err: &CoreError) -> u8 {
    match err {
        CoreError::Denied | CoreError::Revoked | CoreError::Expired => REP_NOT_ALLOWED,
        CoreError::TargetRefused => REP_CONNECTION_REFUSED,
        CoreError::TargetUnreachable | CoreError::Timeout | CoreError::NoPath => {
            REP_HOST_UNREACHABLE
        }
        _ => REP_GENERAL_FAILURE,
    }
}
