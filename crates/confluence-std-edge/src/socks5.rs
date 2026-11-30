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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, TaskSpawner};
use confluence_core::{CoreError, E2eDatagram, Plane, PublicKey};
use confluence_std_util::tag::{canonicalize_addr, canonicalize_ip};
use confluence_std_util::time::with_clock_timeout;
use parking_lot::RwLock;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::error::{EdgeError, is_msg_too_long};
use crate::forward::{
    ActiveFlowGuard, BoundForward, DEFAULT_MAX_FLOWS, DrainGuard, Either2, Either3, Either4,
    ForwardCounters, pump_tcp_flow, race2_biased, race3_biased, race4_biased, wait_shutdown_signal,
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
/// Default maximum concurrent distinct UDP targets per SOCKS5 `UDP ASSOCIATE` session (`64`).
pub const DEFAULT_SOCKS5_MAX_UDP_TARGETS_PER_ASSOC: usize = 64;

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
    /// Maximum concurrent distinct UDP targets per `UDP ASSOCIATE` session (default `64`).
    pub max_udp_targets_per_assoc: usize,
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
            max_udp_targets_per_assoc: DEFAULT_SOCKS5_MAX_UDP_TARGETS_PER_ASSOC,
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

    /// Overrides the maximum concurrent distinct UDP targets per `UDP ASSOCIATE` session.
    #[must_use]
    pub const fn with_max_udp_targets_per_assoc(mut self, max_targets: usize) -> Self {
        self.max_udp_targets_per_assoc = max_targets;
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
        if self.max_udp_targets_per_assoc == 0
            || self.max_udp_targets_per_assoc > Semaphore::MAX_PERMITS
        {
            return Err(EdgeError::InvalidConfig(
                "invalid max_udp_targets_per_assoc",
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
                let _permit = permit;
                handle_socks5_client(
                    tcp_stream,
                    cfg,
                    flow_clock,
                    flow_spawner,
                    flow_stream_dialer,
                    flow_dgram_dialer,
                    flow_resolver,
                    flow_counters,
                    flow_shutdown,
                    flow_drain,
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
    config: Socks5Config,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    stream_dialer: Arc<dyn StreamDialer>,
    datagram_dialer: Arc<dyn DatagramDialer>,
    resolver: Arc<dyn TargetResolver>,
    counters: Arc<ForwardCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_guard: DrainGuard,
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

                let Ok(peer_addr) = tcp.peer_addr() else {
                    return;
                };
                let client_filter =
                    match UdpClientFilter::from_associate_request(peer_addr.ip(), &dst) {
                        Ok(filter) => filter,
                        Err(rep) => {
                            let _ = send_socks5_reply(
                                &mut tcp,
                                rep,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            )
                            .await;
                            return;
                        }
                    };

                let Ok(local_tcp_addr) = tcp.local_addr() else {
                    return;
                };
                let bind_addr = udp_bind_addr_for_tcp_local(local_tcp_addr);
                let udp_sock = match UdpSocket::bind(bind_addr).await {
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
                    Ok(a) => canonicalize_addr(a),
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
                    client_filter,
                    config,
                    clock,
                    spawner,
                    datagram_dialer,
                    resolver,
                    counters,
                    shutdown_rx,
                    drain_guard,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpClientFilter {
    expected_ip: IpAddr,
    expected_port: Option<u16>,
    latched_addr: Option<SocketAddr>,
}

impl UdpClientFilter {
    fn from_associate_request(peer_ip: IpAddr, req_dst: &Socks5Addr) -> Result<Self, u8> {
        let expected_ip = canonicalize_ip(peer_ip);
        let expected_port = match req_dst {
            Socks5Addr::Ipv4(ip, port) => {
                if !ip.is_unspecified() && IpAddr::V4(*ip) != expected_ip {
                    return Err(REP_NOT_ALLOWED);
                }
                (*port != 0).then_some(*port)
            }
            Socks5Addr::Ipv6(ip, port) => {
                let canon = canonicalize_ip(IpAddr::V6(*ip));
                if !canon.is_unspecified() && canon != expected_ip {
                    return Err(REP_NOT_ALLOWED);
                }
                (*port != 0).then_some(*port)
            }
            Socks5Addr::Domain(host, port) => {
                if !host.is_empty() {
                    match host.parse::<IpAddr>() {
                        Ok(parsed) => {
                            let canon = canonicalize_ip(parsed);
                            if !canon.is_unspecified() && canon != expected_ip {
                                return Err(REP_NOT_ALLOWED);
                            }
                        }
                        Err(_) => return Err(REP_NOT_ALLOWED),
                    }
                }
                (*port != 0).then_some(*port)
            }
        };
        Ok(Self {
            expected_ip,
            expected_port,
            latched_addr: None,
        })
    }

    /// Validates `src_addr` against the authenticated control-connection peer IP and optional
    /// pinned port, latching the client's UDP `SocketAddr` strictly on the first valid packet.
    fn accept_or_latch(&mut self, src_addr: SocketAddr) -> Option<SocketAddr> {
        if canonicalize_ip(src_addr.ip()) != self.expected_ip {
            return None;
        }
        if let Some(port) = self.expected_port {
            if src_addr.port() != port {
                return None;
            }
        }
        match self.latched_addr {
            Some(latched) => (latched == src_addr).then_some(latched),
            None => {
                self.latched_addr = Some(src_addr);
                Some(src_addr)
            }
        }
    }
}

fn udp_bind_addr_for_tcp_local(local_tcp_addr: SocketAddr) -> SocketAddr {
    match local_tcp_addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), 0),
        SocketAddr::V6(v6) => match canonicalize_ip(IpAddr::V6(*v6.ip())) {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), 0),
            IpAddr::V6(ip6) => SocketAddr::V6(SocketAddrV6::new(ip6, 0, 0, v6.scope_id())),
        },
    }
}

async fn wait_ctrl_tcp_closed(ctrl_tcp: &mut TcpStream, ctrl_buf: &mut [u8]) {
    loop {
        match ctrl_tcp.read(ctrl_buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => continue,
        }
    }
}

struct UdpAssocSession {
    id: u64,
    session: E2eDatagram,
}

fn prune_dead_session(
    sessions: &mut HashMap<Socks5Addr, UdpAssocSession>,
    dead_dst: &Socks5Addr,
    dead_id: u64,
) {
    let matches = matches!(sessions.get(dead_dst), Some(entry) if entry.id == dead_id);
    if matches {
        if let Some(removed) = sessions.remove(dead_dst) {
            removed.session.close();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: Arc<UdpSocket>,
    mut client_filter: UdpClientFilter,
    config: Socks5Config,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    datagram_dialer: Arc<dyn DatagramDialer>,
    resolver: Arc<dyn TargetResolver>,
    counters: Arc<ForwardCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_guard: DrainGuard,
) {
    let _assoc_drain = drain_guard;
    let mut ctrl_buf = [0u8; 64];
    let mut rx_buf = vec![0u8; config.max_datagram_bytes.saturating_add(512).min(65_535)];
    let mut sessions: HashMap<Socks5Addr, UdpAssocSession> = HashMap::new();
    let mut next_session_id: u64 = 1;
    let last_activity = Arc::new(AtomicU64::new(clock.now().as_nanos()));
    let (closed_tx, mut closed_rx) =
        mpsc::channel::<(Socks5Addr, u64)>(config.max_udp_targets_per_assoc.max(16));
    let (assoc_cancel_tx, _) = watch::channel(false);

    loop {
        let last = MonotonicTime::from_nanos(last_activity.load(Ordering::Acquire));
        let idle_deadline = last.saturating_add(config.udp_idle_timeout);
        let outcome = race4_biased(
            wait_shutdown_signal(&mut shutdown_rx),
            clock.sleep_until(idle_deadline),
            closed_rx.recv(),
            race2_biased(
                wait_ctrl_tcp_closed(&mut ctrl_tcp, &mut ctrl_buf),
                udp_sock.recv_from(&mut rx_buf),
            ),
        )
        .await;

        match outcome {
            Either4::First(()) => break,
            Either4::Second(()) => {
                let now = clock.now();
                let latest = MonotonicTime::from_nanos(last_activity.load(Ordering::Acquire));
                if now >= latest.saturating_add(config.udp_idle_timeout) {
                    break;
                }
                continue;
            }
            Either4::Third(Some((dead_dst, dead_id))) => {
                prune_dead_session(&mut sessions, &dead_dst, dead_id);
            }
            Either4::Third(None) => break,
            Either4::Fourth(Either2::First(())) => {
                // RFC 1928: UDP association terminates when the TCP control connection closes.
                break;
            }
            Either4::Fourth(Either2::Second(Err(err))) => {
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if is_msg_too_long(&err) {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                break;
            }
            Either4::Fourth(Either2::Second(Ok((n, src_addr)))) => {
                let Some(client_addr) = client_filter.accept_or_latch(src_addr) else {
                    continue;
                };

                let Ok((dst, payload)) = parse_socks5_udp_packet(&rx_buf[..n]) else {
                    continue;
                };

                last_activity.fetch_max(clock.now().as_nanos(), Ordering::AcqRel);

                if payload.len() > config.max_datagram_bytes {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                while let Ok((dead_dst, dead_id)) = closed_rx.try_recv() {
                    prune_dead_session(&mut sessions, &dead_dst, dead_id);
                }

                let session = if let Some(existing) = sessions.get(&dst) {
                    existing.session.clone()
                } else {
                    if sessions.len() >= config.max_udp_targets_per_assoc {
                        counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    let target = match race4_biased(
                        wait_shutdown_signal(&mut shutdown_rx),
                        wait_ctrl_tcp_closed(&mut ctrl_tcp, &mut ctrl_buf),
                        clock.sleep(config.dial_timeout),
                        resolver.resolve(&dst, Plane::Datagram),
                    )
                    .await
                    {
                        Either4::First(()) | Either4::Second(()) => break,
                        Either4::Third(()) => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                        Either4::Fourth(Ok(t)) => t,
                        Either4::Fourth(Err(_)) => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                    };
                    let min_mtu = target.min_mtu.max(DATAGRAM_MIN_MTU);
                    let e2e = match race4_biased(
                        wait_shutdown_signal(&mut shutdown_rx),
                        wait_ctrl_tcp_closed(&mut ctrl_tcp, &mut ctrl_buf),
                        clock.sleep(config.dial_timeout),
                        datagram_dialer.dial_datagram(target.peer, &target.endpoint, min_mtu),
                    )
                    .await
                    {
                        Either4::First(()) | Either4::Second(()) => break,
                        Either4::Third(()) => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                        Either4::Fourth(Ok(d)) => d,
                        Either4::Fourth(Err(_)) => {
                            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                    };

                    last_activity.fetch_max(clock.now().as_nanos(), Ordering::AcqRel);

                    let session_id = next_session_id;
                    next_session_id = next_session_id.wrapping_add(1);
                    if next_session_id == 0 {
                        next_session_id = 1;
                    }

                    // Spawn RX pump returning replies wrapped in SOCKS5 UDP headers.
                    let rx_e2e = e2e.clone();
                    let rx_sock = Arc::clone(&udp_sock);
                    let rx_dst = dst.clone();
                    let rx_counters = Arc::clone(&counters);
                    let rx_clock = Arc::clone(&clock);
                    let rx_last_activity = Arc::clone(&last_activity);
                    let rx_closed_tx = closed_tx.clone();
                    let mut rx_cancel = assoc_cancel_tx.subscribe();
                    let mut rx_shut = shutdown_rx.clone();
                    let rx_drain = _assoc_drain.clone_guard();

                    spawner.spawn(Box::pin(async move {
                        let _drain = rx_drain;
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
                                Either3::Third(Err(_)) => break,
                            };

                            rx_last_activity.fetch_max(rx_clock.now().as_nanos(), Ordering::AcqRel);

                            hdr.clear();
                            hdr.extend_from_slice(&[0x00, 0x00, 0x00]);
                            if rx_dst.encode_into(&mut hdr).is_err() {
                                break;
                            }
                            let payload_len = pkt.payload().len();
                            hdr.extend_from_slice(pkt.payload());

                            let send_res = match race3_biased(
                                wait_shutdown_signal(&mut rx_shut),
                                wait_shutdown_signal(&mut rx_cancel),
                                rx_sock.send_to(&hdr, client_addr),
                            )
                            .await
                            {
                                Either3::First(()) | Either3::Second(()) => return,
                                Either3::Third(res) => res,
                            };
                            if send_res.is_ok() {
                                rx_counters
                                    .bytes_out
                                    .fetch_add(payload_len as u64, Ordering::Release);
                            }
                        }

                        let _ = race3_biased(
                            wait_shutdown_signal(&mut rx_shut),
                            wait_shutdown_signal(&mut rx_cancel),
                            rx_closed_tx.send((rx_dst, session_id)),
                        )
                        .await;
                    }));

                    sessions.insert(
                        dst.clone(),
                        UdpAssocSession {
                            id: session_id,
                            session: e2e.clone(),
                        },
                    );
                    e2e
                };

                if payload.len() > session.max_payload() {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let pkt = confluence_core::PacketBuf::from_payload(payload);
                match session.send(pkt) {
                    Ok(()) => {
                        counters
                            .bytes_in
                            .fetch_add(payload.len() as u64, Ordering::Release);
                    }
                    Err(CoreError::WouldBlock) => {
                        counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(CoreError::MessageTooLarge(_)) => {
                        counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        if let Some(removed) = sessions.remove(&dst) {
                            removed.session.close();
                        }
                    }
                }
            }
        }
    }

    let _ = assoc_cancel_tx.send(true);
    for (_, entry) in sessions.drain() {
        entry.session.close();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn se02_udp_client_filter_authenticates_ip_and_optional_dst_constraints() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let mut filter = UdpClientFilter::from_associate_request(
            client_ip,
            &Socks5Addr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        )
        .expect("0.0.0.0:0 associate request must be allowed");

        // Spoofed/other-IP packet before first real client packet MUST be rejected and NOT latch.
        let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 40000);
        assert_eq!(filter.accept_or_latch(attacker), None);
        assert_eq!(filter.latched_addr, None);

        // First packet from authenticated IP latches concrete (ip, port).
        let client_a = SocketAddr::new(client_ip, 50001);
        assert_eq!(filter.accept_or_latch(client_a), Some(client_a));
        assert_eq!(filter.accept_or_latch(client_a), Some(client_a));

        // Different port from same IP or different IP rejected after latching.
        let client_other_port = SocketAddr::new(client_ip, 50002);
        assert_eq!(filter.accept_or_latch(client_other_port), None);
        assert_eq!(filter.accept_or_latch(attacker), None);

        // Concrete mismatched DST.ADDR in UDP ASSOCIATE must fail closed with REP_NOT_ALLOWED.
        assert_eq!(
            UdpClientFilter::from_associate_request(
                client_ip,
                &Socks5Addr::Ipv4(Ipv4Addr::new(127, 0, 0, 2), 0),
            ),
            Err(REP_NOT_ALLOWED)
        );

        // Non-zero DST.PORT pins the client UDP port.
        let mut pinned = UdpClientFilter::from_associate_request(
            client_ip,
            &Socks5Addr::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 5555),
        )
        .expect("matching IP + concrete port must succeed");
        assert_eq!(
            pinned.accept_or_latch(SocketAddr::new(client_ip, 5556)),
            None
        );
        assert_eq!(pinned.latched_addr, None);
        let pinned_addr = SocketAddr::new(client_ip, 5555);
        assert_eq!(pinned.accept_or_latch(pinned_addr), Some(pinned_addr));

        // Dual-stack IPv4-mapped IPv6 control peer canonicalizes cleanly against IPv4 DST/packets.
        let mapped_peer = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped());
        let mut dual = UdpClientFilter::from_associate_request(
            mapped_peer,
            &Socks5Addr::Ipv4(Ipv4Addr::new(192, 0, 2, 9), 0),
        )
        .expect("canonicalized IPv4-mapped peer must match IPv4 DST.ADDR");
        let v4_pkt_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 7777);
        assert_eq!(dual.accept_or_latch(v4_pkt_src), Some(v4_pkt_src));

        // Wildcard dual-stack local TCP addr canonicalizes to concrete IPv4 for UDP bind.
        let mapped_local = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            1080,
            0,
            0,
        ));
        assert_eq!(
            udp_bind_addr_for_tcp_local(mapped_local),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        );
        let native_v6_local = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1080, 0, 3));
        assert_eq!(
            udp_bind_addr_for_tcp_local(native_v6_local),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 3))
        );
    }
}
