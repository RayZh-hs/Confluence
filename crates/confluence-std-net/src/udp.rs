//! Native OS UDP Seam 1 carrier, shared-socket byte-0 demuxer, virtual sub-multiplexers, and
//! janitor-tracked `DatagramIngress` drivers.
//!
//! [`UdpSocketMux`] owns a single physical non-blocking UDP socket, a single shared RX pump
//! spawned on Core's injected [`confluence_core::runtime::TaskSpawner`], a bounded
//! [`PacketPool`], and zero-`unsafe` [`BoundedPacketQueue`] per-peer RX mailboxes.
//!
//! # Two Cleanly Separated Composition Modes
//!
//! 1. **Pattern B — Shared-Socket Core Demux ([`UdpSocketMux::bind`] / [`CoreUdpDemux`]):**
//!    - Routes Core Datagram bytes (`wire::outer::is_datagram(b0)`) to the primary Core domain,
//!      gating unknown peer creation strictly by
//!      `(b0 == SETUP_FWD || b0 == SETUP_FRAG || b0 == DG_PADDED)` plus
//!      stack-only `precheck_datagram_setup` (wired automatically by [`UdpSocketMux::serve_on_node`]
//!      and [`UdpSocketMux::serve_on_scope`]).
//!    - Supports stateless [`NonCoreDatagramHandler`]s (e.g., STUN `0x00..=0x03`, or collision-free
//!      `0xFF` extension handlers such as passive-relay control) claiming disjoint non-Core bytes
//!      verified `!wire::outer::is_core(b) && b != EXTENSION_ESCAPE` at registration time, or
//!      named extensions under [`EXTENSION_ESCAPE`] (`0xFF`).
//!    - Supports byte-0-scoped and `0xFF` extension-scoped virtual `(DatagramCarrier, DatagramListener)`
//!      sub-multiplexers ([`UdpSubMux`]) sharing the exact same physical UDP socket.
//!    - Consumes `0xFF` [`NAT_KEEPALIVE_EXTENSION`] keepalive envelopes (`9 B`) with zero allocation.
//! 2. **Pattern A — Opaque Wrapped Listener Mode ([`UdpSocketMux::bind_opaque`]):**
//!    - Routes all non-empty packets on a dedicated UDP socket to the primary peer table, gating
//!      unknown peer creation strictly by a caller-supplied stack-only `opening_predicate(&[u8]) -> bool`
//!      without inspecting Core headers.

#![forbid(unsafe_code)]

use core::fmt;
use core::future::{Future, poll_fn};
use core::ops::RangeInclusive;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use confluence_core::channel::{
    ChannelCaps, DatagramAdmission, DatagramCarrier, DatagramIngress, DatagramLink,
    DatagramListener, MtuSender, MtuWatch, PadPolicy, TrySendError,
};
use confluence_core::constants::DATAGRAM_MTU;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime};
use confluence_core::wire::outer::{DG_PADDED, SETUP_FRAG, SETUP_FWD, is_core, is_datagram};
use confluence_core::{CoreError, LinkId, Node, PacketBuf, ScopeInstance};
use confluence_std_util::opcodes::{EXTENSION_ESCAPE, EXTENSION_HEADER_LEN, ExtensionId};
use confluence_std_util::pool::{PacketPool, PacketPoolStats};
use confluence_std_util::queue::BoundedPacketQueue;
use confluence_std_util::tag::{canonicalize_addr, derive_addr_source_tag, ip_to_source_tag};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::addr::parse_socket_addr_locator;
use crate::sync::{NotifyFlag, lock_unpoisoned};
use crate::sys::sockopts::{
    bind_udp_socket, configure_udp_buffers, configure_udp_df, configure_udp_recverr,
    drain_udp_errqueue, extract_udp_path_mtu, is_emsgsize, is_only_v6, is_transient_udp_recv_error,
    is_would_block_or_nobufs,
};

/// Default Ethernet IPv4 UDP payload base MTU (`1500 - 20 - 8`).
pub const DEFAULT_IPV4_UDP_BASE_MTU: u16 = 1472;

/// Extension name reserved for zero-allocation UDP NAT pinhole keepalives over `0xFF`.
pub const NAT_KEEPALIVE_EXTENSION: &str = "confluence-std-net-keepalive-v1";

/// Returns the 9-byte `0xFF` NAT keepalive wire envelope (`[0xFF | ext_id: 8B]`).
#[must_use]
pub fn nat_keepalive_frame() -> [u8; EXTENSION_HEADER_LEN] {
    ExtensionId::from_name(NAT_KEEPALIVE_EXTENSION).wire_header()
}

/// Default Ethernet IPv6 UDP payload base MTU (`1500 - 40 - 8`).
pub const DEFAULT_IPV6_UDP_BASE_MTU: u16 = 1452;

const DEFAULT_MAX_PEERS: usize = 4096;
const DEFAULT_MAX_PROVISIONAL_PEERS: usize = 512;
const DEFAULT_PER_PEER_QUEUE_CAP: usize = 64;
const DEFAULT_PROVISIONAL_TTL: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(120);
const DEFAULT_POOL_MAX_PER_BUCKET: usize = 64;
const PROVISIONAL_SWEEP_CAP: Duration = Duration::from_millis(50);
const ADMITTED_SWEEP_CAP: Duration = Duration::from_secs(1);
const MAX_UDP_RECV_BUF: usize = 65_535;
const MAX_SEND_WAITERS: usize = 256;

const UDP_SOURCE_TAG_DOMAIN: &str = "confluence-std-udp-source-tag";

/// Alias emphasizing [`UdpSocketMux`]'s default Pattern B shared-socket Core demux role.
pub type CoreUdpDemux = UdpSocketMux;

/// Returns the default UDP payload ceiling for `local_addr`'s address family
/// (`1472` B for IPv4, `1452` B for IPv6).
#[must_use]
pub const fn default_udp_base_mtu(local_addr: SocketAddr) -> u16 {
    if local_addr.is_ipv4() {
        DEFAULT_IPV4_UDP_BASE_MTU
    } else {
        DEFAULT_IPV6_UDP_BASE_MTU
    }
}

// ---------------------------------------------------------------------------
// Configuration Types
// ---------------------------------------------------------------------------

/// Controls how [`UdpSocketMux`] and [`UdpSubMux`] initialize each peer link's [`MtuWatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpMtuMode {
    /// Initializes `MtuWatch` at `min(base_mtu, DATAGRAM_MTU (1232))` for bare Core UDP links.
    #[default]
    ConservativeBase,
    /// Initializes `MtuWatch` at `base_mtu` (`1472 B` IPv4 / `1452 B` IPv6, or operator-configured
    /// ceiling) so upper DPLPMTUD wrappers (including stacked `PmtuCarrier<NoiseLink<UdpSocketMux>>`)
    /// discover PMTU above `1232 B` cleanly via `inner.caps().mtu()` with zero Core changes.
    InterfaceCeiling,
}

/// Controls how [`UdpPeerLink::source_tag`] derives its 16-byte flood-cookie tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceTagMode {
    /// Canonical IP-only 16-byte tag (default; survives port-symmetric NAT rebinding).
    #[default]
    IpOnly,
    /// Domain-separated 16-byte tag over `(canonical_ip, port)` for dense shared CGNATs.
    IpAndPort,
}

/// Bounded peer capacity and TTL eviction limits for [`UdpSocketMux`] and [`UdpSubMux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpIngressLimits {
    /// Maximum total concurrently tracked remote peers (provisional + admitted; default: `4096`).
    pub max_peers: usize,
    /// Maximum simultaneously tracked unadmitted provisional peers (default: `512`).
    pub max_provisional_peers: usize,
    /// Bounded per-peer inbound [`BoundedPacketQueue`] capacity (default: `64`).
    pub per_peer_queue_cap: usize,
    /// Maximum lifetime for a peer that remains `Idle`, `Pending`, or `Rejected` without reaching
    /// `DatagramAdmission::Admitted` (default: `10 s`).
    pub provisional_ttl: Duration,
    /// Maximum inactivity duration before an `Admitted` peer is detached (default: `120 s`).
    pub idle_ttl: Duration,
}

impl Default for UdpIngressLimits {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_MAX_PEERS,
            max_provisional_peers: DEFAULT_MAX_PROVISIONAL_PEERS,
            per_peer_queue_cap: DEFAULT_PER_PEER_QUEUE_CAP,
            provisional_ttl: DEFAULT_PROVISIONAL_TTL,
            idle_ttl: DEFAULT_IDLE_TTL,
        }
    }
}

impl UdpIngressLimits {
    /// Returns a copy with all limits clamped to valid positive minimums.
    #[must_use]
    pub fn clamped(self) -> Self {
        let max_peers = self.max_peers.max(1);
        let max_provisional_peers = self.max_provisional_peers.clamp(1, max_peers);
        Self {
            max_peers,
            max_provisional_peers,
            per_peer_queue_cap: self.per_peer_queue_cap.max(1),
            provisional_ttl: self.provisional_ttl.max(Duration::from_millis(1)),
            idle_ttl: self.idle_ttl.max(Duration::from_millis(1)),
        }
    }
}

/// Configuration options for [`UdpSocketMux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpConfig {
    /// Controls initial per-link [`MtuWatch`] value (default: [`UdpMtuMode::ConservativeBase`]).
    pub mtu_mode: UdpMtuMode,
    /// Optional explicit UDP payload base MTU (`None` uses `1472 B` IPv4 / `1452 B` IPv6).
    pub base_mtu: Option<u16>,
    /// Controls `source_tag()` derivation (default: [`SourceTagMode::IpOnly`]).
    pub source_tag_mode: SourceTagMode,
    /// Peer table capacities and provisional/idle TTL limits.
    pub limits: UdpIngressLimits,
    /// Enables OS Don't-Fragment / PMTU discovery enforcement (default: `true`).
    pub enable_df: bool,
    /// Enables Linux/Android `IP_RECVERR` / `IPV6_RECVERR` kernel PMTU extraction (default: `true`).
    pub enable_recverr: bool,
    /// Optional explicit `IPV6_V6ONLY` setting when binding an IPv6 socket (`None` uses OS default).
    pub only_v6: Option<bool>,
    /// Optional OS socket receive buffer size (`SO_RCVBUF`).
    pub socket_recv_buf: Option<usize>,
    /// Optional OS socket send buffer size (`SO_SNDBUF`).
    pub socket_send_buf: Option<usize>,
    /// Maximum cached buffers per size class in the shared [`PacketPool`] (default: `64`).
    pub pool_max_per_bucket: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            mtu_mode: UdpMtuMode::ConservativeBase,
            base_mtu: None,
            source_tag_mode: SourceTagMode::IpOnly,
            limits: UdpIngressLimits::default(),
            enable_df: true,
            enable_recverr: true,
            only_v6: None,
            socket_recv_buf: None,
            socket_send_buf: None,
            pool_max_per_bucket: DEFAULT_POOL_MAX_PER_BUCKET,
        }
    }
}

impl UdpConfig {
    /// Sets the [`UdpMtuMode`] controlling initial per-link `MtuWatch` values.
    #[must_use]
    pub const fn with_mtu_mode(mut self, mode: UdpMtuMode) -> Self {
        self.mtu_mode = mode;
        self
    }

    /// Sets an explicit UDP payload base MTU ceiling.
    #[must_use]
    pub const fn with_base_mtu(mut self, base_mtu: u16) -> Self {
        self.base_mtu = Some(base_mtu);
        self
    }

    /// Sets the [`SourceTagMode`] for peer links.
    #[must_use]
    pub const fn with_source_tag_mode(mut self, mode: SourceTagMode) -> Self {
        self.source_tag_mode = mode;
        self
    }

    /// Sets the [`UdpIngressLimits`].
    #[must_use]
    pub const fn with_limits(mut self, limits: UdpIngressLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Enables or disables OS Don't-Fragment socket options.
    #[must_use]
    pub const fn with_enable_df(mut self, enable_df: bool) -> Self {
        self.enable_df = enable_df;
        self
    }

    /// Enables or disables Linux/Android `IP_RECVERR` / `IPV6_RECVERR`.
    #[must_use]
    pub const fn with_enable_recverr(mut self, enable_recverr: bool) -> Self {
        self.enable_recverr = enable_recverr;
        self
    }

    /// Explicitly sets `IPV6_V6ONLY` when binding an IPv6 socket.
    #[must_use]
    pub const fn with_only_v6(mut self, only_v6: bool) -> Self {
        self.only_v6 = Some(only_v6);
        self
    }

    /// Sets the OS `SO_RCVBUF` size.
    #[must_use]
    pub const fn with_socket_recv_buf(mut self, bytes: usize) -> Self {
        self.socket_recv_buf = Some(bytes);
        self
    }

    /// Sets the OS `SO_SNDBUF` size.
    #[must_use]
    pub const fn with_socket_send_buf(mut self, bytes: usize) -> Self {
        self.socket_send_buf = Some(bytes);
        self
    }

    /// Sets the per-bucket capacity of the shared [`PacketPool`].
    #[must_use]
    pub const fn with_pool_max_per_bucket(mut self, max_per_bucket: usize) -> Self {
        self.pool_max_per_bucket = max_per_bucket;
        self
    }

    /// Returns the effective interface UDP payload ceiling for `local_addr` (clamped to `>= 1`).
    #[must_use]
    pub fn effective_base_mtu(&self, local_addr: SocketAddr) -> u16 {
        self.base_mtu
            .unwrap_or_else(|| default_udp_base_mtu(local_addr))
            .max(1)
    }

    /// Returns the initial live MTU value for `local_addr` under `mode`.
    #[must_use]
    pub fn initial_mtu_for_mode(&self, local_addr: SocketAddr, mode: UdpMtuMode) -> u16 {
        let base = self.effective_base_mtu(local_addr);
        match mode {
            UdpMtuMode::ConservativeBase => base.min(DATAGRAM_MTU),
            UdpMtuMode::InterfaceCeiling => base,
        }
    }

    /// Returns the initial live MTU value for `local_addr` under `self.mtu_mode`.
    #[must_use]
    pub fn initial_mtu(&self, local_addr: SocketAddr) -> u16 {
        self.initial_mtu_for_mode(local_addr, self.mtu_mode)
    }
}

// ---------------------------------------------------------------------------
// Socket Mode, Canonicalization, Error Mapping & Source Tags
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpSocketMode {
    V4Only,
    V6Only,
    DualStack,
}

fn detect_socket_mode(socket: &UdpSocket, local_addr: SocketAddr) -> UdpSocketMode {
    if local_addr.is_ipv4() {
        UdpSocketMode::V4Only
    } else {
        match is_only_v6(socket) {
            Ok(false) => UdpSocketMode::DualStack,
            Ok(true) | Err(_) => UdpSocketMode::V6Only,
        }
    }
}

fn canonicalize_peer_addr(addr: SocketAddr, mode: UdpSocketMode) -> Result<SocketAddr, CoreError> {
    let canonical = canonicalize_addr(addr);
    match (mode, canonical) {
        (UdpSocketMode::V4Only, SocketAddr::V4(_)) => Ok(canonical),
        (UdpSocketMode::V4Only, SocketAddr::V6(_)) => Err(CoreError::InvalidParameter),
        (UdpSocketMode::V6Only, SocketAddr::V4(_)) => Err(CoreError::InvalidParameter),
        (UdpSocketMode::V6Only, SocketAddr::V6(_)) => Ok(canonical),
        (UdpSocketMode::DualStack, _) => Ok(canonical),
    }
}

fn send_target_addr(canonical: SocketAddr, mode: UdpSocketMode) -> SocketAddr {
    match (mode, canonical) {
        (UdpSocketMode::DualStack, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => canonical,
    }
}

fn compute_source_tag(canonical_peer: SocketAddr, mode: SourceTagMode) -> [u8; 16] {
    match mode {
        SourceTagMode::IpOnly => ip_to_source_tag(canonical_peer.ip()),
        SourceTagMode::IpAndPort => derive_addr_source_tag(UDP_SOURCE_TAG_DOMAIN, canonical_peer),
    }
}

fn map_udp_io_error(err: &io::Error, current_mtu: u16) -> CoreError {
    if is_emsgsize(err) {
        return CoreError::MtuTooSmall(current_mtu);
    }
    if is_would_block_or_nobufs(err) {
        return CoreError::WouldBlock;
    }
    match err.kind() {
        io::ErrorKind::TimedOut => CoreError::Timeout,
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable => CoreError::TargetUnreachable,
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => CoreError::CarrierFailure {
            message: format!("udp io error: {:?}", err.kind()),
            transient: true,
        },
        kind => CoreError::CarrierFailure {
            message: format!("udp io error: {kind:?}"),
            transient: false,
        },
    }
}

fn configure_udp_socket(
    socket: &UdpSocket,
    local_addr: SocketAddr,
    config: &UdpConfig,
) -> Result<(), CoreError> {
    let base_mtu = config.effective_base_mtu(local_addr);
    if config.enable_df {
        if let Err(err) = configure_udp_df(socket, local_addr) {
            if err.kind() == io::ErrorKind::Unsupported {
                tracing::debug!("udp DF/PMTU socket option unsupported on this platform");
            } else {
                return Err(map_udp_io_error(&err, base_mtu));
            }
        }
    }
    if config.enable_recverr {
        if let Err(err) = configure_udp_recverr(socket, local_addr) {
            if err.kind() == io::ErrorKind::Unsupported {
                tracing::debug!("udp IP_RECVERR socket option unsupported on this platform");
            } else {
                tracing::debug!(
                    error_kind = ?err.kind(),
                    raw_os_error = ?err.raw_os_error(),
                    "failed to enable optional IP_RECVERR; continuing without kernel errqueue PMTU"
                );
            }
        }
    }
    configure_udp_buffers(socket, config.socket_recv_buf, config.socket_send_buf)
        .map_err(|err| map_udp_io_error(&err, base_mtu))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Multi-Waiter Socket Send-Readiness Fan-Out
// ---------------------------------------------------------------------------

struct SendWaiterEntry {
    link_id: LinkId,
    waker: Waker,
}

struct SendWaiterState {
    waiters: VecDeque<SendWaiterEntry>,
    generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterOutcome {
    Closed,
    Retry,
    Registered,
}

struct SendWaiterTable {
    cap: usize,
    state: Mutex<SendWaiterState>,
}

impl SendWaiterTable {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            state: Mutex::new(SendWaiterState {
                waiters: VecDeque::new(),
                generation: 0,
            }),
        }
    }

    fn generation(&self) -> u64 {
        lock_unpoisoned(&self.state).generation
    }

    fn register_waiter(
        &self,
        link_id: LinkId,
        closed: &AtomicBool,
        gen_before: u64,
        waker: &Waker,
    ) -> RegisterOutcome {
        let evicted = {
            let mut st = lock_unpoisoned(&self.state);
            if closed.load(Ordering::Acquire) {
                return RegisterOutcome::Closed;
            }
            if st.generation != gen_before {
                return RegisterOutcome::Retry;
            }
            if st
                .waiters
                .iter()
                .any(|e| e.link_id == link_id && e.waker.will_wake(waker))
            {
                None
            } else {
                let evicted = if st.waiters.len() >= self.cap {
                    st.waiters.pop_front().map(|e| e.waker)
                } else {
                    None
                };
                st.waiters.push_back(SendWaiterEntry {
                    link_id,
                    waker: waker.clone(),
                });
                evicted
            }
        };
        if let Some(w) = evicted {
            w.wake();
        }
        RegisterOutcome::Registered
    }

    fn wake_all(&self) {
        let to_wake: Vec<Waker> = {
            let mut st = lock_unpoisoned(&self.state);
            st.generation = st.generation.wrapping_add(1);
            if st.waiters.is_empty() {
                return;
            }
            st.waiters.drain(..).map(|e| e.waker).collect()
        };
        for w in to_wake {
            w.wake();
        }
    }

    fn wake_link(&self, link_id: LinkId) {
        let to_wake: Vec<Waker> = {
            let mut st = lock_unpoisoned(&self.state);
            if st.waiters.is_empty() {
                return;
            }
            let mut extracted = Vec::new();
            let mut remaining = VecDeque::with_capacity(st.waiters.len());
            while let Some(entry) = st.waiters.pop_front() {
                if entry.link_id == link_id {
                    extracted.push(entry.waker);
                } else {
                    remaining.push_back(entry);
                }
            }
            st.waiters = remaining;
            extracted
        };
        for w in to_wake {
            w.wake();
        }
    }
}

struct SendReadiness {
    table: SendWaiterTable,
}

impl SendReadiness {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            table: SendWaiterTable::new(MAX_SEND_WAITERS),
        })
    }

    fn poll_ready(
        self: &Arc<Self>,
        socket: &UdpSocket,
        link_id: LinkId,
        closed: &AtomicBool,
        current_mtu: u16,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        loop {
            if closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(CoreError::Closed));
            }

            let gen_before = self.table.generation();
            let dispatch_waker = Waker::from(Arc::clone(self));
            let mut dispatch_cx = Context::from_waker(&dispatch_waker);

            match socket.poll_send_ready(&mut dispatch_cx) {
                Poll::Ready(Ok(())) => {
                    self.table.wake_all();
                    if closed.load(Ordering::Acquire) {
                        return Poll::Ready(Err(CoreError::Closed));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err)) => {
                    self.table.wake_all();
                    return Poll::Ready(Err(map_udp_io_error(&err, current_mtu)));
                }
                Poll::Pending => {
                    match self
                        .table
                        .register_waiter(link_id, closed, gen_before, cx.waker())
                    {
                        RegisterOutcome::Closed => return Poll::Ready(Err(CoreError::Closed)),
                        RegisterOutcome::Retry => continue,
                        RegisterOutcome::Registered => return Poll::Pending,
                    }
                }
            }
        }
    }

    fn wake_link(&self, link_id: LinkId) {
        self.table.wake_link(link_id);
    }

    fn wake_all(&self) {
        self.table.wake_all();
    }
}

impl std::task::Wake for SendReadiness {
    fn wake(self: Arc<Self>) {
        self.table.wake_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.table.wake_all();
    }
}

// ---------------------------------------------------------------------------
// Stateless Non-Core Datagram Handler Interface
// ---------------------------------------------------------------------------

/// Lightweight reply handle handed to [`NonCoreDatagramHandler::handle`] for emitting replies
/// over the shared physical UDP socket.
#[derive(Clone)]
pub struct UdpReplySocket {
    socket: Arc<UdpSocket>,
    socket_mode: UdpSocketMode,
    local_addr: SocketAddr,
    base_mtu: u16,
    ext_prefix: Option<[u8; EXTENSION_HEADER_LEN]>,
}

impl UdpReplySocket {
    /// Returns the local bound socket address of the shared physical UDP socket.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the effective interface UDP payload base MTU of the shared physical socket.
    #[must_use]
    pub const fn base_mtu(&self) -> u16 {
        self.base_mtu
    }

    /// Returns the `0xFF` [`ExtensionId`] attached to this reply handle, if any.
    #[must_use]
    pub fn extension_id(&self) -> Option<ExtensionId> {
        self.ext_prefix.map(|hdr| {
            let mut id = [0u8; EXTENSION_HEADER_LEN - 1];
            id.copy_from_slice(&hdr[1..]);
            ExtensionId::from_bytes(id)
        })
    }

    fn send_buf_with_prefix<R>(
        prefix: Option<[u8; EXTENSION_HEADER_LEN]>,
        payload: &[u8],
        send: impl FnOnce(&[u8]) -> R,
    ) -> R {
        let Some(hdr) = prefix else {
            return send(payload);
        };
        let total = EXTENSION_HEADER_LEN + payload.len();
        if total <= 2048 {
            let mut stack_buf = [0u8; 2048];
            stack_buf[..EXTENSION_HEADER_LEN].copy_from_slice(&hdr);
            stack_buf[EXTENSION_HEADER_LEN..total].copy_from_slice(payload);
            send(&stack_buf[..total])
        } else {
            let mut heap_buf = Vec::with_capacity(total);
            heap_buf.extend_from_slice(&hdr);
            heap_buf.extend_from_slice(payload);
            send(&heap_buf)
        }
    }

    /// Attempts a non-blocking send of `payload` to `peer_addr` over the shared UDP socket.
    pub fn try_send_to(&self, peer_addr: SocketAddr, payload: &[u8]) -> Result<usize, CoreError> {
        let canonical = canonicalize_peer_addr(peer_addr, self.socket_mode)?;
        let target = send_target_addr(canonical, self.socket_mode);
        Self::send_buf_with_prefix(self.ext_prefix, payload, |wire| {
            self.socket
                .try_send_to(wire, target)
                .map_err(|err| map_udp_io_error(&err, self.base_mtu))
        })
    }

    /// Asynchronously sends `payload` to `peer_addr` over the shared UDP socket.
    pub async fn send_to(&self, peer_addr: SocketAddr, payload: &[u8]) -> Result<usize, CoreError> {
        let canonical = canonicalize_peer_addr(peer_addr, self.socket_mode)?;
        let target = send_target_addr(canonical, self.socket_mode);
        match self.ext_prefix {
            None => self
                .socket
                .send_to(payload, target)
                .await
                .map_err(|err| map_udp_io_error(&err, self.base_mtu)),
            Some(hdr) => {
                let mut wire = Vec::with_capacity(EXTENSION_HEADER_LEN + payload.len());
                wire.extend_from_slice(&hdr);
                wire.extend_from_slice(payload);
                self.socket
                    .send_to(&wire, target)
                    .await
                    .map_err(|err| map_udp_io_error(&err, self.base_mtu))
            }
        }
    }
}

impl fmt::Debug for UdpReplySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpReplySocket")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

/// Stateless non-Core UDP protocol handler sharing a physical [`UdpSocketMux`] socket
/// (Pattern B — e.g., raw STUN/ICE `0x00..=0x03`, `0xFF` passive-relay extension, or custom
/// diagnostics).
pub trait NonCoreDatagramHandler: Send + Sync + 'static {
    /// Processes a single incoming non-Core datagram from canonical peer `peer_addr`.
    ///
    /// Invoked synchronously on the shared UDP RX pump; implementations MUST NOT block.
    fn handle(&self, peer_addr: SocketAddr, payload: &[u8], reply: &UdpReplySocket);
}

// ---------------------------------------------------------------------------
// Telemetry & Peer Activity Tracking
// ---------------------------------------------------------------------------

/// Lock-free telemetry snapshot exported by [`UdpSocketMux::stats`] and [`UdpSubMux::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpMuxStats {
    /// Current tracked active peers in this domain (provisional + admitted).
    pub active_peers: usize,
    /// Current tracked provisional peers awaiting admission.
    pub provisional_peers: usize,
    /// Current tracked admitted (or outbound-opened) peers.
    pub admitted_peers: usize,
    /// Unknown-peer packets rejected by the domain's stack-only opening predicate.
    pub precheck_drops_total: u64,
    /// Packets dropped because byte 0 was empty or matched no Core, handler, or sub-mux route.
    pub unmatched_drops_total: u64,
    /// Minimal 9-byte `0xFF` [`NAT_KEEPALIVE_EXTENSION`] packets consumed with zero allocation.
    pub nat_keepalives_total: u64,
    /// Unknown-peer packets dropped because `max_peers`, `max_provisional_peers`, or accept
    /// backlog capacity was saturated.
    pub capacity_drops_total: u64,
    /// Inbound packets dropped because a peer's [`BoundedPacketQueue`] was full.
    pub queue_drops_total: u64,
    /// Inbound datagrams dropped because they exceeded the configured receive ceiling.
    pub oversized_drops_total: u64,
    /// Peers retired and evicted via janitor or closure.
    pub evictions_total: u64,
    /// Datagrams dispatched to registered stateless [`NonCoreDatagramHandler`]s.
    pub non_core_handled_total: u64,
    /// Snapshot of the shared [`PacketPool`] telemetry.
    pub pool_stats: PacketPoolStats,
}

#[derive(Default)]
struct DomainCounters {
    active_peers: AtomicUsize,
    provisional_peers: AtomicUsize,
    admitted_peers: AtomicUsize,
    precheck_drops_total: AtomicU64,
    capacity_drops_total: AtomicU64,
    queue_drops_total: AtomicU64,
    evictions_total: AtomicU64,
}

impl DomainCounters {
    fn set_counts(&self, provisional: usize, admitted: usize) {
        self.provisional_peers.store(provisional, Ordering::Release);
        self.admitted_peers.store(admitted, Ordering::Release);
        self.active_peers
            .store(provisional.saturating_add(admitted), Ordering::Release);
    }
}

#[derive(Default)]
struct SocketCounters {
    unmatched_drops_total: AtomicU64,
    nat_keepalives_total: AtomicU64,
    oversized_drops_total: AtomicU64,
    non_core_handled_total: AtomicU64,
}

struct PeerActivity {
    clock: Arc<dyn Clock>,
    last_activity_nanos: AtomicU64,
}

impl PeerActivity {
    fn new(clock: Arc<dyn Clock>, now: MonotonicTime) -> Arc<Self> {
        Arc::new(Self {
            clock,
            last_activity_nanos: AtomicU64::new(now.as_nanos()),
        })
    }

    fn record_now(&self) {
        let now_ns = self.clock.now().as_nanos();
        self.last_activity_nanos.fetch_max(now_ns, Ordering::AcqRel);
    }

    fn last_activity(&self) -> MonotonicTime {
        MonotonicTime::from_nanos(self.last_activity_nanos.load(Ordering::Acquire))
    }
}

// ---------------------------------------------------------------------------
// Shared Physical Socket Context & Peer Domain
// ---------------------------------------------------------------------------

struct SharedUdpSocket {
    socket: Arc<UdpSocket>,
    send_readiness: Arc<SendReadiness>,
    pool: Arc<PacketPool>,
    socket_mode: UdpSocketMode,
    local_addr: SocketAddr,
    base_mtu: u16,
    source_tag_mode: SourceTagMode,
    runtime: Runtime,
    socket_counters: Arc<SocketCounters>,
}

type OpeningPredicate = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

struct DomainAcceptState {
    buf: VecDeque<UdpPeerLink>,
    cap: usize,
    closed: bool,
    close_error: CoreError,
    waiters: Vec<Waker>,
}

struct DomainAcceptQueue {
    state: Mutex<DomainAcceptState>,
}

impl DomainAcceptQueue {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            state: Mutex::new(DomainAcceptState {
                buf: VecDeque::with_capacity(cap.min(64)),
                cap,
                closed: false,
                close_error: CoreError::Closed,
                waiters: Vec::new(),
            }),
        }
    }

    fn try_push(&self, link: UdpPeerLink) -> Result<(), UdpPeerLink> {
        let to_wake = {
            let mut st = lock_unpoisoned(&self.state);
            if st.closed || st.buf.len() >= st.cap {
                return Err(link);
            }
            st.buf.push_back(link);
            core::mem::take(&mut st.waiters)
        };
        for waker in to_wake {
            waker.wake();
        }
        Ok(())
    }

    async fn accept(&self) -> Result<UdpPeerLink, CoreError> {
        poll_fn(|cx| {
            let mut st = lock_unpoisoned(&self.state);
            while let Some(link) = st.buf.pop_front() {
                if !link.is_closed() {
                    return Poll::Ready(Ok(link));
                }
            }
            if st.closed {
                return Poll::Ready(Err(st.close_error.clone()));
            }
            for existing in st.waiters.iter_mut() {
                if existing.will_wake(cx.waker()) {
                    existing.clone_from(cx.waker());
                    return Poll::Pending;
                }
            }
            st.waiters.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    fn close_with_error(&self, err: CoreError) {
        let (discarded, to_wake) = {
            let mut st = lock_unpoisoned(&self.state);
            if !st.closed {
                st.closed = true;
                st.close_error = err;
            }
            (
                core::mem::take(&mut st.buf),
                core::mem::take(&mut st.waiters),
            )
        };
        for link in discarded {
            link.close();
        }
        for waker in to_wake {
            waker.wake();
        }
    }
}

struct DomainPeerEntry {
    link_id: LinkId,
    queue: Arc<BoundedPacketQueue>,
    closed: Arc<AtomicBool>,
    activity: Arc<PeerActivity>,
    weak_link: Weak<UdpPeerLinkInner>,
    admitted: bool,
    inbound_accepted: bool,
}

struct PeerTableState {
    entries: HashMap<SocketAddr, DomainPeerEntry>,
    retiring: HashMap<SocketAddr, Arc<NotifyFlag>>,
    provisional_count: usize,
    admitted_count: usize,
    closed: bool,
    close_error: CoreError,
}

impl PeerTableState {
    fn remove_entry(&mut self, addr: &SocketAddr) -> Option<DomainPeerEntry> {
        let removed = self.entries.remove(addr)?;
        if removed.admitted {
            self.admitted_count = self.admitted_count.saturating_sub(1);
        } else {
            self.provisional_count = self.provisional_count.saturating_sub(1);
        }
        Some(removed)
    }

    fn insert_entry(&mut self, addr: SocketAddr, entry: DomainPeerEntry) {
        let is_admitted = entry.admitted;
        if let Some(old) = self.entries.insert(addr, entry) {
            if old.admitted {
                self.admitted_count = self.admitted_count.saturating_sub(1);
            } else {
                self.provisional_count = self.provisional_count.saturating_sub(1);
            }
        }
        if is_admitted {
            self.admitted_count = self.admitted_count.saturating_add(1);
        } else {
            self.provisional_count = self.provisional_count.saturating_add(1);
        }
    }

    fn prune_dead(&mut self) {
        let dead: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter_map(|(&addr, e)| {
                if e.closed.load(Ordering::Acquire) || e.weak_link.strong_count() == 0 {
                    Some(addr)
                } else {
                    None
                }
            })
            .collect();
        for addr in dead {
            let _ = self.remove_entry(&addr);
        }
    }
}

struct PeerDomain {
    shared: Arc<SharedUdpSocket>,
    initial_mtu: u16,
    limits: UdpIngressLimits,
    is_core_domain: bool,
    ext_prefix: Option<[u8; EXTENSION_HEADER_LEN]>,
    pad_policy: Mutex<Option<Arc<dyn PadPolicy>>>,
    opening_predicate: Mutex<OpeningPredicate>,
    peers: Mutex<PeerTableState>,
    accept_queue: Arc<DomainAcceptQueue>,
    counters: Arc<DomainCounters>,
}

impl PeerDomain {
    fn new(
        shared: Arc<SharedUdpSocket>,
        mtu_mode: UdpMtuMode,
        limits: UdpIngressLimits,
        is_core_domain: bool,
        ext_prefix: Option<[u8; EXTENSION_HEADER_LEN]>,
        opening_predicate: OpeningPredicate,
    ) -> Arc<Self> {
        let limits = limits.clamped();
        let initial_mtu = match mtu_mode {
            UdpMtuMode::ConservativeBase => shared.base_mtu.min(DATAGRAM_MTU),
            UdpMtuMode::InterfaceCeiling => shared.base_mtu,
        };
        let accept_cap = limits.max_provisional_peers.clamp(1, 512);
        Arc::new(Self {
            shared,
            initial_mtu,
            limits,
            is_core_domain,
            ext_prefix,
            pad_policy: Mutex::new(None),
            opening_predicate: Mutex::new(opening_predicate),
            peers: Mutex::new(PeerTableState {
                entries: HashMap::new(),
                retiring: HashMap::new(),
                provisional_count: 0,
                admitted_count: 0,
                closed: false,
                close_error: CoreError::Closed,
            }),
            accept_queue: Arc::new(DomainAcceptQueue::new(accept_cap)),
            counters: Arc::new(DomainCounters::default()),
        })
    }

    fn set_pad_policy(&self, policy: Option<Arc<dyn PadPolicy>>) {
        *lock_unpoisoned(&self.pad_policy) = policy;
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        lock_unpoisoned(&self.pad_policy).clone()
    }

    fn caps(&self) -> ChannelCaps {
        let base = ChannelCaps::dynamic(
            self.shared.base_mtu,
            false,
            MtuWatch::fixed(self.initial_mtu),
        );
        if self.ext_prefix.is_some() {
            base.with_overhead(EXTENSION_HEADER_LEN as u16)
        } else {
            base
        }
    }

    fn set_opening_predicate(&self, predicate: OpeningPredicate) {
        *lock_unpoisoned(&self.opening_predicate) = predicate;
    }

    fn passes_opening_predicate(&self, wire: &[u8]) -> bool {
        if wire.is_empty() {
            return false;
        }
        if self.is_core_domain {
            let b0 = wire[0];
            if b0 != SETUP_FWD && b0 != SETUP_FRAG && b0 != DG_PADDED {
                return false;
            }
        }
        let pred = Arc::clone(&lock_unpoisoned(&self.opening_predicate));
        pred(wire)
    }

    fn touch_activity(&self, peer_addr: SocketAddr) {
        let activity = {
            let st = lock_unpoisoned(&self.peers);
            st.entries.get(&peer_addr).map(|e| Arc::clone(&e.activity))
        };
        if let Some(act) = activity {
            act.record_now();
        }
    }

    fn mark_peer_admitted(&self, peer_addr: SocketAddr, link_id: LinkId) {
        let mut st = lock_unpoisoned(&self.peers);
        let promoted = if let Some(entry) = st.entries.get_mut(&peer_addr) {
            if entry.link_id == link_id && !entry.admitted {
                entry.admitted = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if promoted {
            st.provisional_count = st.provisional_count.saturating_sub(1);
            st.admitted_count = st.admitted_count.saturating_add(1);
            self.counters
                .set_counts(st.provisional_count, st.admitted_count);
        }
    }

    fn begin_retiring_peer(&self, peer_addr: SocketAddr) -> Arc<NotifyFlag> {
        let mut st = lock_unpoisoned(&self.peers);
        let flag = Arc::new(NotifyFlag::new());
        if let Some(prev) = st.retiring.insert(peer_addr, Arc::clone(&flag)) {
            prev.trigger();
        }
        flag
    }

    fn finish_retiring_peer(&self, peer_addr: SocketAddr, link_id: LinkId, flag: &Arc<NotifyFlag>) {
        {
            let mut st = lock_unpoisoned(&self.peers);
            if st
                .entries
                .get(&peer_addr)
                .is_some_and(|e| e.link_id == link_id)
            {
                let _ = st.remove_entry(&peer_addr);
                self.counters
                    .set_counts(st.provisional_count, st.admitted_count);
            }
            if st
                .retiring
                .get(&peer_addr)
                .is_some_and(|cur| Arc::ptr_eq(cur, flag))
            {
                st.retiring.remove(&peer_addr);
            }
        }
        self.counters
            .evictions_total
            .fetch_add(1, Ordering::Relaxed);
        flag.trigger();
    }

    fn remove_if_matches(&self, peer_addr: SocketAddr, link_id: LinkId) {
        let mut st = lock_unpoisoned(&self.peers);
        if st
            .entries
            .get(&peer_addr)
            .is_some_and(|e| e.link_id == link_id)
        {
            let _ = st.remove_entry(&peer_addr);
            self.counters
                .set_counts(st.provisional_count, st.admitted_count);
        }
    }

    fn close_all(&self, err: CoreError) {
        let (entries, retiring_flags) = {
            let mut st = lock_unpoisoned(&self.peers);
            if !st.closed {
                st.closed = true;
                st.close_error = err.clone();
            }
            let entries: Vec<DomainPeerEntry> = st.entries.drain().map(|(_, e)| e).collect();
            let flags: Vec<Arc<NotifyFlag>> = st.retiring.drain().map(|(_, f)| f).collect();
            st.provisional_count = 0;
            st.admitted_count = 0;
            self.counters.set_counts(0, 0);
            (entries, flags)
        };
        for entry in entries {
            entry.closed.store(true, Ordering::Release);
            entry.queue.close_with_error(err.clone());
            self.shared.send_readiness.wake_link(entry.link_id);
        }
        for flag in retiring_flags {
            flag.trigger();
        }
        self.accept_queue.close_with_error(err);
    }

    fn stats(&self) -> UdpMuxStats {
        UdpMuxStats {
            active_peers: self.counters.active_peers.load(Ordering::Acquire),
            provisional_peers: self.counters.provisional_peers.load(Ordering::Acquire),
            admitted_peers: self.counters.admitted_peers.load(Ordering::Acquire),
            precheck_drops_total: self.counters.precheck_drops_total.load(Ordering::Relaxed),
            unmatched_drops_total: self
                .shared
                .socket_counters
                .unmatched_drops_total
                .load(Ordering::Relaxed),
            nat_keepalives_total: self
                .shared
                .socket_counters
                .nat_keepalives_total
                .load(Ordering::Relaxed),
            capacity_drops_total: self.counters.capacity_drops_total.load(Ordering::Relaxed),
            queue_drops_total: self.counters.queue_drops_total.load(Ordering::Relaxed),
            oversized_drops_total: self
                .shared
                .socket_counters
                .oversized_drops_total
                .load(Ordering::Relaxed),
            evictions_total: self.counters.evictions_total.load(Ordering::Relaxed),
            non_core_handled_total: self
                .shared
                .socket_counters
                .non_core_handled_total
                .load(Ordering::Relaxed),
            pool_stats: self.shared.pool.stats(),
        }
    }

    fn allocate_link(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        admitted: bool,
        inbound_accepted: bool,
    ) -> (UdpPeerLink, DomainPeerEntry) {
        let now = self.shared.runtime.clock.now();
        let queue = Arc::new(BoundedPacketQueue::new(self.limits.per_peer_queue_cap));
        let closed = Arc::new(AtomicBool::new(false));
        let (mtu_tx, mtu_watch) = MtuWatch::channel(self.initial_mtu);
        let link_id = LinkId::allocate();
        let activity = PeerActivity::new(Arc::clone(&self.shared.runtime.clock), now);
        let send_addr = send_target_addr(peer_addr, self.shared.socket_mode);
        let source_tag = compute_source_tag(peer_addr, self.shared.source_tag_mode);

        let caps = {
            let base = ChannelCaps::dynamic(self.shared.base_mtu, false, mtu_watch);
            if self.ext_prefix.is_some() {
                base.with_overhead(EXTENSION_HEADER_LEN as u16)
            } else {
                base
            }
        };

        let inner = Arc::new(UdpPeerLinkInner {
            shared: Arc::clone(&self.shared),
            domain: Arc::downgrade(self),
            peer_addr,
            send_addr,
            source_tag,
            link_id,
            mtu_tx: Mutex::new(mtu_tx),
            caps,
            ext_prefix: self.ext_prefix,
            pad_policy: self.pad_policy(),
            queue: Arc::clone(&queue),
            closed: Arc::clone(&closed),
            activity: Arc::clone(&activity),
        });

        let entry = DomainPeerEntry {
            link_id,
            queue,
            closed,
            activity,
            weak_link: Arc::downgrade(&inner),
            admitted,
            inbound_accepted,
        };

        (UdpPeerLink { inner }, entry)
    }

    async fn open_link(self: &Arc<Self>, locator: &[u8]) -> Result<UdpPeerLink, CoreError> {
        let raw_addr = parse_socket_addr_locator(locator)?;
        let peer_addr = canonicalize_peer_addr(raw_addr, self.shared.socket_mode)?;

        loop {
            // Keep any stale link alive until AFTER releasing `self.peers` lock.
            let mut stale_link: Option<Arc<UdpPeerLinkInner>> = None;
            let mut wait_retire: Option<Arc<NotifyFlag>> = None;

            let outcome: Option<Result<UdpPeerLink, CoreError>> = {
                let mut st = lock_unpoisoned(&self.peers);
                if st.closed {
                    Some(Err(st.close_error.clone()))
                } else if let Some(flag) = st.retiring.get(&peer_addr).cloned() {
                    wait_retire = Some(flag);
                    None
                } else {
                    let mut reuse: Option<Arc<UdpPeerLinkInner>> = None;
                    let mut remove_existing = false;
                    if let Some(existing) = st.entries.get(&peer_addr) {
                        if let Some(live) = existing.weak_link.upgrade() {
                            if !live.closed.load(Ordering::Acquire) {
                                reuse = Some(live);
                            } else {
                                stale_link = Some(live);
                                remove_existing = true;
                            }
                        } else {
                            remove_existing = true;
                        }
                    }

                    if let Some(live) = reuse {
                        Some(Ok(UdpPeerLink { inner: live }))
                    } else {
                        if remove_existing {
                            let _ = st.remove_entry(&peer_addr);
                        }
                        if st.entries.len() >= self.limits.max_peers {
                            st.prune_dead();
                        }
                        if st.entries.len() >= self.limits.max_peers {
                            Some(Err(CoreError::Busy))
                        } else {
                            let (link, entry) = self.allocate_link(peer_addr, true, false);
                            st.insert_entry(peer_addr, entry);
                            self.counters
                                .set_counts(st.provisional_count, st.admitted_count);
                            Some(Ok(link))
                        }
                    }
                }
            };

            drop(stale_link);

            if let Some(flag) = wait_retire {
                flag.wait().await;
                continue;
            }
            if let Some(res) = outcome {
                return res;
            }
        }
    }

    /// Delivers an inbound datagram from canonical `peer_addr` into this domain.
    ///
    /// Returns `None` if `pkt` was enqueued into a peer's [`BoundedPacketQueue`] (caller must
    /// acquire a fresh buffer from [`PacketPool`]), or `Some(pkt)` if dropped so the caller can
    /// reset and reuse `pkt` with zero heap allocation.
    fn deliver_inbound(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        pkt: PacketBuf,
    ) -> Option<PacketBuf> {
        // Fast path: check existing live peer entry.
        let mut stale_link: Option<Arc<UdpPeerLinkInner>> = None;
        let existing_target = {
            let mut st = lock_unpoisoned(&self.peers);
            if st.closed {
                return Some(pkt);
            }
            if let Some(entry) = st.entries.get(&peer_addr) {
                if !entry.closed.load(Ordering::Acquire) && entry.weak_link.strong_count() > 0 {
                    entry.activity.record_now();
                    Some((
                        entry.link_id,
                        Arc::clone(&entry.queue),
                        entry.inbound_accepted,
                        entry.weak_link.clone(),
                    ))
                } else {
                    stale_link = entry.weak_link.upgrade();
                    let _ = st.remove_entry(&peer_addr);
                    self.counters
                        .set_counts(st.provisional_count, st.admitted_count);
                    None
                }
            } else if st.retiring.contains_key(&peer_addr) {
                // Mid-retirement peer (already detached, awaiting `closed()`): drop without
                // re-creating so we never collide with a retiring LinkId.
                return Some(pkt);
            } else {
                None
            }
        };
        drop(stale_link);

        if let Some((link_id, queue, inbound_accepted, weak_link)) = existing_target {
            // If this link was originally opened outbound (`inbound_accepted == false`) and the
            // peer now sends a valid opening packet (e.g. reverse dial on the same UDP socket),
            // also surface it through `accept_queue` so Core deduplicates inbound ownership onto
            // the exact same `LinkId`.
            if !inbound_accepted && self.passes_opening_predicate(pkt.payload()) {
                if let Some(live) = weak_link.upgrade() {
                    let should_push = {
                        let mut st = lock_unpoisoned(&self.peers);
                        if let Some(entry) = st.entries.get_mut(&peer_addr) {
                            if entry.link_id == link_id && !entry.inbound_accepted {
                                entry.inbound_accepted = true;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_push {
                        if let Err(unaccepted) =
                            self.accept_queue.try_push(UdpPeerLink { inner: live })
                        {
                            drop(unaccepted);
                            let mut st = lock_unpoisoned(&self.peers);
                            if let Some(entry) = st.entries.get_mut(&peer_addr) {
                                if entry.link_id == link_id {
                                    entry.inbound_accepted = false;
                                }
                            }
                        }
                    }
                }
            }

            return match queue.try_push(pkt) {
                Ok(()) => None,
                Err(TrySendError {
                    error: CoreError::WouldBlock,
                    packet,
                }) => {
                    self.counters
                        .queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    Some(packet)
                }
                Err(TrySendError { packet, .. }) => {
                    self.remove_if_matches(peer_addr, link_id);
                    Some(packet)
                }
            };
        }

        // Unknown peer: evaluate stack-only zero-allocation opening predicate FIRST.
        if !self.passes_opening_predicate(pkt.payload()) {
            self.counters
                .precheck_drops_total
                .fetch_add(1, Ordering::Relaxed);
            return Some(pkt);
        }

        // Admit new provisional peer link under capacity bounds.
        let mut rejected_pkt: Option<PacketBuf> = None;
        let created_link: Option<(LinkId, UdpPeerLink)> = {
            let mut st = lock_unpoisoned(&self.peers);
            if st.closed || st.retiring.contains_key(&peer_addr) {
                rejected_pkt = Some(pkt);
                None
            } else if let Some(existing) = st.entries.get(&peer_addr) {
                // Concurrent `open_link` inserted this peer while we checked the predicate.
                if let Err(err) = existing.queue.try_push(pkt) {
                    if err.error == CoreError::WouldBlock {
                        self.counters
                            .queue_drops_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    rejected_pkt = Some(err.packet);
                }
                None
            } else {
                if st.entries.len() >= self.limits.max_peers
                    || st.provisional_count >= self.limits.max_provisional_peers
                {
                    st.prune_dead();
                }

                if st.entries.len() >= self.limits.max_peers
                    || st.provisional_count >= self.limits.max_provisional_peers
                {
                    self.counters
                        .capacity_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    rejected_pkt = Some(pkt);
                    None
                } else {
                    let (link, entry) = self.allocate_link(peer_addr, false, true);
                    let link_id = entry.link_id;
                    if let Err(err) = entry.queue.try_push(pkt) {
                        rejected_pkt = Some(err.packet);
                        None
                    } else {
                        st.insert_entry(peer_addr, entry);
                        self.counters
                            .set_counts(st.provisional_count, st.admitted_count);
                        Some((link_id, link))
                    }
                }
            }
        };

        if let Some((link_id, link)) = created_link {
            if let Err(unaccepted) = self.accept_queue.try_push(link) {
                self.counters
                    .capacity_drops_total
                    .fetch_add(1, Ordering::Relaxed);
                unaccepted.close();
                self.remove_if_matches(peer_addr, link_id);
                drop(unaccepted);
            }
        }

        rejected_pkt
    }
}

// ---------------------------------------------------------------------------
// UdpPeerLink (`impl DatagramLink`)
// ---------------------------------------------------------------------------

struct UdpPeerLinkInner {
    shared: Arc<SharedUdpSocket>,
    domain: Weak<PeerDomain>,
    peer_addr: SocketAddr,
    send_addr: SocketAddr,
    source_tag: [u8; 16],
    link_id: LinkId,
    mtu_tx: Mutex<MtuSender>,
    caps: ChannelCaps,
    ext_prefix: Option<[u8; EXTENSION_HEADER_LEN]>,
    pad_policy: Option<Arc<dyn PadPolicy>>,
    queue: Arc<BoundedPacketQueue>,
    closed: Arc<AtomicBool>,
    activity: Arc<PeerActivity>,
}

impl Drop for UdpPeerLinkInner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.queue.close();
        self.shared.send_readiness.wake_link(self.link_id);
        if let Some(domain) = self.domain.upgrade() {
            domain.remove_if_matches(self.peer_addr, self.link_id);
            drop(domain);
        }
    }
}

/// Pure Seam 1 [`DatagramLink`] bound to a single canonical peer [`SocketAddr`] over a shared
/// [`UdpSocketMux`] (or [`UdpSubMux`]).
///
/// Cloning a `UdpPeerLink` shares the exact same [`LinkId`], live [`MtuWatch`], and bounded
/// [`BoundedPacketQueue`], enabling Core's `DatagramPort` to deduplicate up to 4096 circuits per
/// peer link.
#[derive(Clone)]
pub struct UdpPeerLink {
    inner: Arc<UdpPeerLinkInner>,
}

impl UdpPeerLink {
    /// Returns the remote peer's canonical [`SocketAddr`] (IPv4-mapped IPv6 collapsed to IPv4).
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr
    }

    /// Returns the local bound [`SocketAddr`] of the underlying physical UDP socket.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.shared.local_addr
    }

    /// Returns a cloned [`MtuSender`] controlling this link's live [`MtuWatch`].
    #[must_use]
    pub fn mtu_sender(&self) -> MtuSender {
        lock_unpoisoned(&self.inner.mtu_tx).clone()
    }

    /// Closes this peer link locally so subsequent sends and receives return [`CoreError::Closed`].
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.queue.close();
        self.inner
            .shared
            .send_readiness
            .wake_link(self.inner.link_id);
    }

    /// Returns `true` if this link has been closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    fn handle_emsgsize(&self, packet: PacketBuf) -> TrySendError {
        let base_mtu = self.inner.shared.base_mtu;
        let overhead = if self.inner.ext_prefix.is_some() {
            EXTENSION_HEADER_LEN as u16
        } else {
            0
        };
        if let Some(kernel_mtu) =
            extract_udp_path_mtu(&self.inner.shared.socket, self.inner.peer_addr)
        {
            let bound = kernel_mtu.min(base_mtu).max(1);
            let mtu_tx = lock_unpoisoned(&self.inner.mtu_tx);
            if bound < mtu_tx.current() {
                mtu_tx.set(bound);
            }
            drop(mtu_tx);
            TrySendError::new(
                CoreError::MtuTooSmall(bound.saturating_sub(overhead)),
                packet,
            )
        } else {
            // No kernel PMTU bound reported: report `packet.len() - 1` WITHOUT collapsing
            // `MtuSender` down to `1232 B`, so speculative DPLPMTUD probes above the path MTU
            // never poison steady-state MTU.
            let bound = u16::try_from(packet.len().saturating_sub(1))
                .unwrap_or(u16::MAX)
                .min(base_mtu);
            TrySendError::new(
                CoreError::MtuTooSmall(bound.saturating_sub(overhead)),
                packet,
            )
        }
    }
}

impl DatagramLink for UdpPeerLink {
    fn caps(&self) -> ChannelCaps {
        self.inner.caps.clone()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.inner.shared.send_readiness.poll_ready(
            &self.inner.shared.socket,
            self.inner.link_id,
            &self.inner.closed,
            self.inner.caps.mtu(),
            cx,
        )
    }

    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }

        let live_mtu = self.inner.caps.mtu();
        if packet.len() > usize::from(live_mtu) {
            return Err(TrySendError::new(CoreError::MtuTooSmall(live_mtu), packet));
        }

        let mut prepended = false;
        let mut fallback_wire: Option<Vec<u8>> = None;
        if let Some(prefix) = self.inner.ext_prefix {
            if packet.prepend_header(&prefix).is_ok() {
                prepended = true;
            } else {
                let mut buf = Vec::with_capacity(EXTENSION_HEADER_LEN + packet.len());
                buf.extend_from_slice(&prefix);
                buf.extend_from_slice(packet.payload());
                fallback_wire = Some(buf);
            }
        }

        let wire_slice: &[u8] = match fallback_wire.as_deref() {
            Some(buf) => buf,
            None => packet.payload(),
        };

        let send_res = self
            .inner
            .shared
            .socket
            .try_send_to(wire_slice, self.inner.send_addr);

        let finalize_err = |mut pkt: PacketBuf, err: CoreError| -> TrySendError {
            if prepended {
                let _ = pkt.strip_header(EXTENSION_HEADER_LEN);
            }
            TrySendError::new(err, pkt)
        };

        match send_res {
            Ok(_) => {
                self.inner.activity.record_now();
                self.inner.shared.pool.recycle(packet);
                Ok(())
            }
            Err(err) if is_would_block_or_nobufs(&err) => {
                Err(finalize_err(packet, CoreError::WouldBlock))
            }
            Err(err) if is_emsgsize(&err) => {
                if prepended {
                    let _ = packet.strip_header(EXTENSION_HEADER_LEN);
                }
                Err(self.handle_emsgsize(packet))
            }
            Err(err) if is_transient_udp_recv_error(&err) => {
                // On Linux with `IP_RECVERR` enabled, a stale queued ICMP error (e.g.,
                // `ECONNREFUSED`) can surface on `sendto()`. Drain `MSG_ERRQUEUE` and retry once.
                drain_udp_errqueue(&self.inner.shared.socket);
                let retry_slice: &[u8] = match fallback_wire.as_deref() {
                    Some(buf) => buf,
                    None => packet.payload(),
                };
                match self
                    .inner
                    .shared
                    .socket
                    .try_send_to(retry_slice, self.inner.send_addr)
                {
                    Ok(_) => {
                        self.inner.activity.record_now();
                        self.inner.shared.pool.recycle(packet);
                        Ok(())
                    }
                    Err(retry_err) if is_would_block_or_nobufs(&retry_err) => {
                        Err(finalize_err(packet, CoreError::WouldBlock))
                    }
                    Err(retry_err) if is_emsgsize(&retry_err) => {
                        if prepended {
                            let _ = packet.strip_header(EXTENSION_HEADER_LEN);
                        }
                        Err(self.handle_emsgsize(packet))
                    }
                    Err(retry_err) if is_transient_udp_recv_error(&retry_err) => Err(finalize_err(
                        packet,
                        CoreError::CarrierFailure {
                            message: format!("udp transient icmp error: {:?}", retry_err.kind()),
                            transient: true,
                        },
                    )),
                    Err(retry_err) => {
                        Err(finalize_err(packet, map_udp_io_error(&retry_err, live_mtu)))
                    }
                }
            }
            Err(err) => Err(finalize_err(packet, map_udp_io_error(&err, live_mtu))),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.inner.queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.inner.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.inner.pad_policy.clone()
    }
}

impl fmt::Debug for UdpPeerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpPeerLink")
            .field("link_id", &self.inner.link_id)
            .field("local_addr", &self.inner.shared.local_addr)
            .field("peer_addr", &self.inner.peer_addr)
            .field("mtu", &self.inner.caps.mtu())
            .field("base_mtu", &self.inner.shared.base_mtu)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Dispatch Table & Shared RX Pump
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum DispatchSlot {
    Unclaimed,
    Core,
    Handler(Arc<dyn NonCoreDatagramHandler>),
    SubMux(Arc<PeerDomain>),
}

enum ExtDispatchEntry {
    All(DispatchSlot),
    ByOpcode(Box<[DispatchSlot; 256]>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MuxMode {
    PatternBCoreDemux,
    PatternAOpaque,
}

struct UdpMuxInner {
    shared: Arc<SharedUdpSocket>,
    config: UdpConfig,
    mode: MuxMode,
    primary: Arc<PeerDomain>,
    dispatch: Mutex<Box<[DispatchSlot; 256]>>,
    ext_routes: Mutex<HashMap<ExtensionId, ExtDispatchEntry>>,
    nat_keepalive_id: ExtensionId,
    sub_domains: Mutex<Vec<Arc<PeerDomain>>>,
    shutdown: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
}

impl UdpMuxInner {
    fn close_everything(&self, err: CoreError) {
        self.primary.close_all(err.clone());
        let subs: Vec<Arc<PeerDomain>> = lock_unpoisoned(&self.sub_domains).clone();
        for sub in subs {
            sub.close_all(err.clone());
        }
        self.shared.send_readiness.wake_all();
    }
}

impl Drop for UdpMuxInner {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.close_everything(CoreError::Closed);
    }
}

enum UdpRecvPoll {
    Packet(SocketAddr),
    Dropped,
    Fatal(io::Error),
}

fn recv_buffer_capacity(receive_ceiling: usize) -> usize {
    receive_ceiling.saturating_add(1).min(MAX_UDP_RECV_BUF)
}

fn poll_recv_udp_packet(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    pkt: &mut PacketBuf,
    receive_ceiling: usize,
    oversized_drops: &AtomicU64,
) -> Poll<UdpRecvPoll> {
    let spare = pkt.spare_payload();
    let mut read_buf = ReadBuf::new(spare);
    match socket.poll_recv_from(cx, &mut read_buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(src)) => {
            let n = read_buf.filled().len();
            if n > receive_ceiling {
                oversized_drops.fetch_add(1, Ordering::Relaxed);
                pkt.reset();
                return Poll::Ready(UdpRecvPoll::Dropped);
            }
            if pkt.advance_payload(n).is_err() {
                oversized_drops.fetch_add(1, Ordering::Relaxed);
                pkt.reset();
                return Poll::Ready(UdpRecvPoll::Dropped);
            }
            Poll::Ready(UdpRecvPoll::Packet(src))
        }
        Poll::Ready(Err(err)) if is_emsgsize(&err) => {
            drain_udp_errqueue(socket);
            oversized_drops.fetch_add(1, Ordering::Relaxed);
            pkt.reset();
            Poll::Ready(UdpRecvPoll::Dropped)
        }
        Poll::Ready(Err(err)) if is_transient_udp_recv_error(&err) => {
            // Swallow transient unconnected-UDP ICMP errors (such as `ECONNREFUSED` /
            // `WSAECONNRESET`) and flush Linux `MSG_ERRQUEUE` so epoll never spins.
            drain_udp_errqueue(socket);
            pkt.reset();
            Poll::Ready(UdpRecvPoll::Dropped)
        }
        Poll::Ready(Err(err)) => {
            pkt.reset();
            Poll::Ready(UdpRecvPoll::Fatal(err))
        }
    }
}

async fn run_shared_udp_rx_pump(
    shared: Arc<SharedUdpSocket>,
    mode: MuxMode,
    shutdown: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
    weak_mux: Weak<UdpMuxInner>,
) {
    struct StopGuard(Arc<NotifyFlag>);
    impl Drop for StopGuard {
        fn drop(&mut self) {
            self.0.trigger();
        }
    }
    let _stop_guard = StopGuard(stopped);

    let receive_ceiling = usize::from(shared.base_mtu).max(usize::from(DATAGRAM_MTU));
    let recv_buf_cap = recv_buffer_capacity(receive_ceiling);
    let reply_socket = UdpReplySocket {
        socket: Arc::clone(&shared.socket),
        socket_mode: shared.socket_mode,
        local_addr: shared.local_addr,
        base_mtu: shared.base_mtu,
        ext_prefix: None,
    };

    let mut pkt = shared.pool.acquire(recv_buf_cap);

    loop {
        if shutdown.is_triggered() {
            break;
        }

        enum RxEvent {
            Shutdown,
            Recv(UdpRecvPoll),
        }

        let oversized = &shared.socket_counters.oversized_drops_total;
        let event = poll_fn(|cx| {
            if shutdown.poll_triggered(cx).is_ready() {
                return Poll::Ready(RxEvent::Shutdown);
            }
            match poll_recv_udp_packet(&shared.socket, cx, &mut pkt, receive_ceiling, oversized) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(outcome) => Poll::Ready(RxEvent::Recv(outcome)),
            }
        })
        .await;

        match event {
            RxEvent::Shutdown => break,
            RxEvent::Recv(UdpRecvPoll::Dropped) => continue,
            RxEvent::Recv(UdpRecvPoll::Fatal(err)) => {
                if let Some(mux) = weak_mux.upgrade() {
                    mux.close_everything(map_udp_io_error(&err, shared.base_mtu));
                }
                break;
            }
            RxEvent::Recv(UdpRecvPoll::Packet(raw_src)) => {
                let Some(mux) = weak_mux.upgrade() else {
                    break;
                };
                let Ok(peer_addr) = canonicalize_peer_addr(raw_src, shared.socket_mode) else {
                    pkt.reset();
                    continue;
                };
                if pkt.is_empty() {
                    shared
                        .socket_counters
                        .unmatched_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    pkt.reset();
                    continue;
                }

                match mode {
                    MuxMode::PatternAOpaque => match mux.primary.deliver_inbound(peer_addr, pkt) {
                        None => pkt = shared.pool.acquire(recv_buf_cap),
                        Some(returned) => {
                            pkt = returned;
                            pkt.reset();
                        }
                    },
                    MuxMode::PatternBCoreDemux => {
                        let b0 = pkt.payload()[0];
                        if b0 == EXTENSION_ESCAPE {
                            let Some((ext_id, rest)) =
                                ExtensionId::parse_wire_header(pkt.payload())
                            else {
                                shared
                                    .socket_counters
                                    .unmatched_drops_total
                                    .fetch_add(1, Ordering::Relaxed);
                                pkt.reset();
                                continue;
                            };
                            let inner_op = rest.first().copied();
                            let slot = {
                                let ext_map = lock_unpoisoned(&mux.ext_routes);
                                match ext_map.get(&ext_id) {
                                    Some(ExtDispatchEntry::All(slot)) => slot.clone(),
                                    Some(ExtDispatchEntry::ByOpcode(table)) => match inner_op {
                                        Some(op) => table[usize::from(op)].clone(),
                                        None => DispatchSlot::Unclaimed,
                                    },
                                    None => DispatchSlot::Unclaimed,
                                }
                            };
                            match slot {
                                DispatchSlot::Handler(handler) => {
                                    let ext_reply = UdpReplySocket {
                                        socket: Arc::clone(&shared.socket),
                                        socket_mode: shared.socket_mode,
                                        local_addr: shared.local_addr,
                                        base_mtu: shared.base_mtu,
                                        ext_prefix: Some(ext_id.wire_header()),
                                    };
                                    handler.handle(peer_addr, rest, &ext_reply);
                                    shared
                                        .socket_counters
                                        .non_core_handled_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    pkt.reset();
                                }
                                DispatchSlot::SubMux(sub_domain) => {
                                    let _ = pkt.strip_header(EXTENSION_HEADER_LEN);
                                    match sub_domain.deliver_inbound(peer_addr, pkt) {
                                        None => pkt = shared.pool.acquire(recv_buf_cap),
                                        Some(returned) => {
                                            pkt = returned;
                                            pkt.reset();
                                        }
                                    }
                                }
                                DispatchSlot::Unclaimed | DispatchSlot::Core => {
                                    if ext_id == mux.nat_keepalive_id && rest.is_empty() {
                                        mux.primary.touch_activity(peer_addr);
                                        shared
                                            .socket_counters
                                            .nat_keepalives_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        shared
                                            .socket_counters
                                            .unmatched_drops_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    pkt.reset();
                                }
                            }
                            continue;
                        }

                        let slot = {
                            let table = lock_unpoisoned(&mux.dispatch);
                            table[usize::from(b0)].clone()
                        };
                        match slot {
                            DispatchSlot::Core => {
                                match mux.primary.deliver_inbound(peer_addr, pkt) {
                                    None => pkt = shared.pool.acquire(recv_buf_cap),
                                    Some(returned) => {
                                        pkt = returned;
                                        pkt.reset();
                                    }
                                }
                            }
                            DispatchSlot::Handler(handler) => {
                                handler.handle(peer_addr, pkt.payload(), &reply_socket);
                                shared
                                    .socket_counters
                                    .non_core_handled_total
                                    .fetch_add(1, Ordering::Relaxed);
                                pkt.reset();
                            }
                            DispatchSlot::SubMux(sub_domain) => {
                                match sub_domain.deliver_inbound(peer_addr, pkt) {
                                    None => pkt = shared.pool.acquire(recv_buf_cap),
                                    Some(returned) => {
                                        pkt = returned;
                                        pkt.reset();
                                    }
                                }
                            }
                            DispatchSlot::Unclaimed => {
                                shared
                                    .socket_counters
                                    .unmatched_drops_total
                                    .fetch_add(1, Ordering::Relaxed);
                                pkt.reset();
                            }
                        }
                    }
                }
            }
        }
    }

    shared.pool.recycle(pkt);
}

// ---------------------------------------------------------------------------
// Virtual Byte-0-Scoped Sub-Multiplexer (`UdpSubMux`)
// ---------------------------------------------------------------------------

/// Byte-0- or `0xFF`-extension-scoped virtual `(DatagramCarrier, DatagramListener)` sharing a
/// physical [`UdpSocketMux`] socket (Pattern B — e.g., `NoiseLink`, `StreamOverDgram`, `Pmtu`, or
/// custom raw byte-0 protocols).
///
/// Owns an independent peer table, [`LinkId`] namespace, opening predicate, and optional
/// [`UdpMtuMode`] while sharing the parent socket's OS descriptor, [`PacketPool`], and single RX
/// pump.
#[derive(Clone)]
pub struct UdpSubMux {
    domain: Arc<PeerDomain>,
    _mux_keepalive: Arc<UdpMuxInner>,
}

impl UdpSubMux {
    /// Returns the local bound [`SocketAddr`] of the shared physical UDP socket.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.domain.shared.local_addr
    }

    /// Captures a lock-free [`UdpMuxStats`] snapshot for this virtual sub-mux domain.
    #[must_use]
    pub fn stats(&self) -> UdpMuxStats {
        self.domain.stats()
    }

    /// Returns the `0xFF` [`ExtensionId`] of this virtual sub-mux if registered as an extension,
    /// or `None` for raw byte-0 sub-muxes.
    #[must_use]
    pub fn extension_id(&self) -> Option<ExtensionId> {
        self.domain.ext_prefix.map(|hdr| {
            let mut id = [0u8; EXTENSION_HEADER_LEN - 1];
            id.copy_from_slice(&hdr[1..]);
            ExtensionId::from_bytes(id)
        })
    }

    /// Returns a [`UdpReplySocket`] sharing the physical socket (automatically prepending this
    /// sub-mux's `0xFF | ext_id` envelope if registered as an extension).
    #[must_use]
    pub fn reply_socket(&self) -> UdpReplySocket {
        UdpReplySocket {
            socket: Arc::clone(&self.domain.shared.socket),
            socket_mode: self.domain.shared.socket_mode,
            local_addr: self.domain.shared.local_addr,
            base_mtu: self.domain.shared.base_mtu,
            ext_prefix: self.domain.ext_prefix,
        }
    }

    /// Configures an optional Core [`PadPolicy`] attached to newly created [`UdpPeerLink`]s in
    /// this sub-mux domain.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.domain.set_pad_policy(policy);
        self
    }

    /// Updates the optional Core [`PadPolicy`] attached to newly created [`UdpPeerLink`]s in this
    /// sub-mux domain.
    pub fn set_pad_policy(&self, policy: Option<Arc<dyn PadPolicy>>) {
        self.domain.set_pad_policy(policy);
    }

    /// Returns the currently configured [`PadPolicy`] for this sub-mux domain, if any.
    #[must_use]
    pub fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.domain.pad_policy()
    }
}

impl DatagramCarrier for UdpSubMux {
    type Link = UdpPeerLink;

    fn caps(&self) -> ChannelCaps {
        self.domain.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        self.domain.open_link(locator).await
    }
}

impl DatagramListener for UdpSubMux {
    type Link = UdpPeerLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.domain.accept_queue.accept().await
    }
}

impl fmt::Debug for UdpSubMux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSubMux")
            .field("local_addr", &self.local_addr())
            .field("initial_mtu", &self.domain.initial_mtu)
            .field("stats", &self.stats())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Explicit Janitor Accept-and-Track Driver (`serve_on_node` / `serve_on_scope`)
// ---------------------------------------------------------------------------

struct ServeControl {
    stop_accepting: Arc<NotifyFlag>,
    stop_all: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
    _mux_keepalive: Arc<UdpMuxInner>,
}

impl Drop for ServeControl {
    fn drop(&mut self) {
        self.stop_accepting.trigger();
        self.stop_all.trigger();
    }
}

/// Stoppable handle managing an explicit janitor accept-and-track driver started by
/// [`UdpSocketMux::serve_on_node`] or [`UdpSocketMux::serve_on_scope`].
///
/// Dropping the final clone of `UdpServeHandle` triggers clean shutdown of the driver task and
/// detaches remaining tracked `DatagramIngress` handles.
#[derive(Clone)]
pub struct UdpServeHandle {
    control: Arc<ServeControl>,
}

impl UdpServeHandle {
    /// Stops accepting new inbound peer links while keeping active `UdpPeerLink`s and the shared
    /// UDP RX/TX pump alive (supporting graceful `Node::begin_shutdown_all` drain so best-effort
    /// `DG_CLOSE` frames flush onto the wire).
    pub fn stop_accepting(&self) {
        self.control.stop_accepting.trigger();
    }

    /// Stops the janitor driver, detaches remaining tracked `DatagramIngress` handles, and exits
    /// the background loop cleanly.
    pub fn stop(&self) {
        self.control.stop_accepting.trigger();
        self.control.stop_all.trigger();
    }

    /// Waits until the janitor driver task has fully exited.
    pub async fn wait_stopped(&self) {
        self.control.stopped.wait().await;
    }
}

impl fmt::Debug for UdpServeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpServeHandle")
            .field("stopped", &self.control.stopped.is_triggered())
            .finish()
    }
}

struct TrackedIngress {
    link_id: LinkId,
    peer_addr: SocketAddr,
    ingress: DatagramIngress,
    activity: Arc<PeerActivity>,
    closed_flag: Arc<AtomicBool>,
    queue: Arc<BoundedPacketQueue>,
    created_at: MonotonicTime,
    admitted: bool,
}

fn is_ingress_already_closed(ingress: &DatagramIngress) -> bool {
    let mut fut = pin!(ingress.closed());
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    fut.as_mut().poll(&mut cx).is_ready()
}

fn sync_sleep<'a>(
    clock: &'a dyn Clock,
    deadline: Option<MonotonicTime>,
    active: &mut Option<(MonotonicTime, BoxFuture<'a, ()>)>,
) {
    match deadline {
        None => *active = None,
        Some(dl) => {
            let needs_new = match active {
                Some((cur_dl, _)) => *cur_dl != dl,
                None => true,
            };
            if needs_new {
                *active = Some((dl, clock.sleep_until(dl)));
            }
        }
    }
}

fn next_sweep_interval(
    tracked: &HashMap<SocketAddr, TrackedIngress>,
    limits: UdpIngressLimits,
) -> Option<Duration> {
    if tracked.is_empty() {
        return None;
    }
    let has_provisional = tracked.values().any(|p| !p.admitted);
    if has_provisional {
        Some(limits.provisional_ttl.min(PROVISIONAL_SWEEP_CAP))
    } else {
        Some(limits.idle_ttl.min(ADMITTED_SWEEP_CAP))
    }
}

fn retire_tracked_peer(domain: &Arc<PeerDomain>, peer: TrackedIngress) {
    let retire_flag = domain.begin_retiring_peer(peer.peer_addr);
    // Explicitly detach from Core FIRST so idle/rejected/expired DatagramPorts retire cleanly.
    peer.ingress.detach();

    let domain_clone = Arc::clone(domain);
    let spawner = Arc::clone(&domain.shared.runtime.spawner);
    spawner.spawn(Box::pin(async move {
        // Strictly await `DatagramIngress::closed().await` BEFORE releasing/re-attaching the
        // peer slot so Core's receive pump has exited and same-tick `CoreError::Busy` is
        // structurally impossible.
        let _ = peer.ingress.closed().await;
        peer.closed_flag.store(true, Ordering::Release);
        peer.queue.close();
        domain_clone.shared.send_readiness.wake_link(peer.link_id);
        domain_clone.finish_retiring_peer(peer.peer_addr, peer.link_id, &retire_flag);
    }));
}

fn sweep_tracked_peers(
    domain: &Arc<PeerDomain>,
    tracked: &mut HashMap<SocketAddr, TrackedIngress>,
    now: MonotonicTime,
    limits: UdpIngressLimits,
) {
    let mut to_evict = Vec::new();
    for (&addr, peer) in tracked.iter_mut() {
        if peer.closed_flag.load(Ordering::Acquire) || is_ingress_already_closed(&peer.ingress) {
            to_evict.push(addr);
            continue;
        }
        match peer.ingress.admission() {
            DatagramAdmission::Admitted => {
                if !peer.admitted {
                    peer.admitted = true;
                    domain.mark_peer_admitted(addr, peer.link_id);
                }
                if now.saturating_duration_since(peer.activity.last_activity()) >= limits.idle_ttl {
                    to_evict.push(addr);
                }
            }
            DatagramAdmission::Idle | DatagramAdmission::Pending | DatagramAdmission::Rejected => {
                let expired = if peer.admitted {
                    now.saturating_duration_since(peer.activity.last_activity()) >= limits.idle_ttl
                } else {
                    now.saturating_duration_since(peer.created_at) >= limits.provisional_ttl
                };
                if expired {
                    to_evict.push(addr);
                }
            }
        }
    }

    for addr in to_evict {
        if let Some(peer) = tracked.remove(&addr) {
            retire_tracked_peer(domain, peer);
        }
    }
}

async fn run_janitor_driver<A>(
    domain: Arc<PeerDomain>,
    stop_accepting: Arc<NotifyFlag>,
    stop_all: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
    mut attach_fn: A,
) where
    A: FnMut(UdpPeerLink) -> Option<Result<DatagramIngress, CoreError>> + Send + 'static,
{
    struct StopGuard(Arc<NotifyFlag>);
    impl Drop for StopGuard {
        fn drop(&mut self) {
            self.0.trigger();
        }
    }
    let _stop_guard = StopGuard(stopped);

    let clock = Arc::clone(&domain.shared.runtime.clock);
    let limits = domain.limits;
    let mut tracked: HashMap<SocketAddr, TrackedIngress> = HashMap::new();
    let mut next_sweep: Option<MonotonicTime> = None;
    let mut active_sleep: Option<(MonotonicTime, BoxFuture<'_, ()>)> = None;

    loop {
        if stop_all.is_triggered() {
            break;
        }

        if let Some(dl) = next_sweep {
            let now = clock.now();
            if now >= dl {
                active_sleep = None;
                sweep_tracked_peers(&domain, &mut tracked, now, limits);
                next_sweep = next_sweep_interval(&tracked, limits).map(|iv| now.saturating_add(iv));
                continue;
            }
        }

        sync_sleep(clock.as_ref(), next_sweep, &mut active_sleep);

        enum DriverEvent {
            StopAll,
            Sweep,
            Accepted(Result<UdpPeerLink, CoreError>),
        }

        let accepting_open = !stop_accepting.is_triggered();
        let event = if accepting_open {
            let mut accept_fut = pin!(domain.accept_queue.accept());
            poll_fn(|cx| {
                if stop_all.poll_triggered(cx).is_ready() {
                    return Poll::Ready(DriverEvent::StopAll);
                }
                if let Some((_, fut)) = active_sleep.as_mut() {
                    if fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(DriverEvent::Sweep);
                    }
                }
                if stop_accepting.poll_triggered(cx).is_ready() {
                    // Transition cleanly into drain-only sweep mode on next loop iteration.
                    return Poll::Ready(DriverEvent::Sweep);
                }
                match accept_fut.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(res) => Poll::Ready(DriverEvent::Accepted(res)),
                }
            })
            .await
        } else {
            poll_fn(|cx| {
                if stop_all.poll_triggered(cx).is_ready() {
                    return Poll::Ready(DriverEvent::StopAll);
                }
                if let Some((_, fut)) = active_sleep.as_mut() {
                    if fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(DriverEvent::Sweep);
                    }
                }
                Poll::Pending
            })
            .await
        };

        match event {
            DriverEvent::StopAll => break,
            DriverEvent::Sweep => {
                active_sleep = None;
                let now = clock.now();
                sweep_tracked_peers(&domain, &mut tracked, now, limits);
                next_sweep = next_sweep_interval(&tracked, limits).map(|iv| now.saturating_add(iv));
            }
            DriverEvent::Accepted(Err(_)) => {
                // Underlying mux closed; exit and detach remaining peers.
                break;
            }
            DriverEvent::Accepted(Ok(link)) => {
                let peer_addr = link.inner.peer_addr;
                let link_id = link.inner.link_id;
                let activity = Arc::clone(&link.inner.activity);
                let closed_flag = Arc::clone(&link.inner.closed);
                let queue = Arc::clone(&link.inner.queue);

                let Some(attach_res) = attach_fn(link) else {
                    // Target `Node` / `ScopeInstance` has been dropped.
                    closed_flag.store(true, Ordering::Release);
                    queue.close();
                    domain.remove_if_matches(peer_addr, link_id);
                    break;
                };

                match attach_res {
                    Ok(ingress) => {
                        let now = clock.now();
                        let admitted = ingress.admission() == DatagramAdmission::Admitted;
                        if admitted {
                            domain.mark_peer_admitted(peer_addr, link_id);
                        }
                        if let Some(prev) = tracked.insert(
                            peer_addr,
                            TrackedIngress {
                                link_id,
                                peer_addr,
                                ingress,
                                activity,
                                closed_flag,
                                queue,
                                created_at: now,
                                admitted,
                            },
                        ) {
                            if prev.link_id != link_id {
                                retire_tracked_peer(&domain, prev);
                            }
                        }

                        // Pull `next_sweep` earlier (never push later).
                        let desired_iv = if admitted {
                            limits.idle_ttl.min(ADMITTED_SWEEP_CAP)
                        } else {
                            limits.provisional_ttl.min(PROVISIONAL_SWEEP_CAP)
                        };
                        let desired_dl = now.saturating_add(desired_iv);
                        next_sweep = Some(match next_sweep {
                            Some(cur) => cur.min(desired_dl),
                            None => desired_dl,
                        });
                    }
                    Err(err) => {
                        tracing::debug!(
                            error_code = err.static_code(),
                            "udp janitor failed to attach accepted link"
                        );
                        closed_flag.store(true, Ordering::Release);
                        queue.close();
                        domain.shared.send_readiness.wake_link(link_id);
                        domain.remove_if_matches(peer_addr, link_id);
                    }
                }
            }
        }
    }

    drop(active_sleep);
    for (_, peer) in tracked.drain() {
        retire_tracked_peer(&domain, peer);
    }
}

// ---------------------------------------------------------------------------
// UdpSocketMux (`impl DatagramCarrier + DatagramListener`)
// ---------------------------------------------------------------------------

/// Shared-socket native OS UDP Seam 1 multiplexer implementing both [`DatagramCarrier`] and
/// [`DatagramListener`].
///
/// Supports both:
/// - **Pattern B** ([`Self::bind`] / [`Self::from_socket`]): Core Datagram demuxing alongside
///   stateless [`NonCoreDatagramHandler`]s and byte-0-scoped virtual [`UdpSubMux`]es on a single
///   physical socket.
/// - **Pattern A** ([`Self::bind_opaque`] / [`Self::from_socket_opaque`]): Opaque wrapped
///   listener mode gating unknown peers strictly by a stack-only `opening_predicate(&[u8]) -> bool`.
#[derive(Clone)]
pub struct UdpSocketMux {
    inner: Arc<UdpMuxInner>,
}

impl UdpSocketMux {
    /// Binds a new UDP socket on `addr` in **Pattern B** (`CoreUdpDemux`) mode and spawns the
    /// single shared RX pump on `runtime.spawner`.
    pub async fn bind(
        addr: SocketAddr,
        config: UdpConfig,
        runtime: Runtime,
    ) -> Result<Self, CoreError> {
        let socket = bind_udp_socket(addr, config.only_v6)
            .map_err(|err| map_udp_io_error(&err, config.base_mtu.unwrap_or(DATAGRAM_MTU)))?;
        Self::from_socket(Arc::new(socket), config, runtime)
    }

    /// Binds a new UDP socket on `addr` in **Pattern A** (opaque wrapped listener) mode with a
    /// stack-only `opening_predicate(&[u8]) -> bool` and spawns the shared RX pump on
    /// `runtime.spawner`.
    pub async fn bind_opaque<P>(
        addr: SocketAddr,
        config: UdpConfig,
        runtime: Runtime,
        opening_predicate: P,
    ) -> Result<Self, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        let socket = bind_udp_socket(addr, config.only_v6)
            .map_err(|err| map_udp_io_error(&err, config.base_mtu.unwrap_or(DATAGRAM_MTU)))?;
        Self::from_socket_opaque(Arc::new(socket), config, runtime, opening_predicate)
    }

    /// Wraps an already-bound `Arc<UdpSocket>` in **Pattern B** (`CoreUdpDemux`) mode.
    pub fn from_socket(
        socket: Arc<UdpSocket>,
        config: UdpConfig,
        runtime: Runtime,
    ) -> Result<Self, CoreError> {
        // Default Core precheck accepts `SETUP_FWD`/`SETUP_FRAG`/`DG_PADDED` (already checked by
        // `is_core_domain`); `serve_on_node` / `serve_on_scope` install `precheck_datagram_setup`
        // automatically.
        Self::build(
            socket,
            config,
            runtime,
            MuxMode::PatternBCoreDemux,
            Arc::new(|wire: &[u8]| !wire.is_empty()),
        )
    }

    /// Wraps an already-bound `Arc<UdpSocket>` in **Pattern A** (opaque wrapped listener) mode
    /// using stack-only `opening_predicate(&[u8]) -> bool`.
    pub fn from_socket_opaque<P>(
        socket: Arc<UdpSocket>,
        config: UdpConfig,
        runtime: Runtime,
        opening_predicate: P,
    ) -> Result<Self, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        Self::build(
            socket,
            config,
            runtime,
            MuxMode::PatternAOpaque,
            Arc::new(opening_predicate),
        )
    }

    fn build(
        socket: Arc<UdpSocket>,
        config: UdpConfig,
        runtime: Runtime,
        mode: MuxMode,
        opening_predicate: OpeningPredicate,
    ) -> Result<Self, CoreError> {
        let raw_local_addr = socket
            .local_addr()
            .map_err(|err| map_udp_io_error(&err, config.base_mtu.unwrap_or(DATAGRAM_MTU)))?;
        configure_udp_socket(&socket, raw_local_addr, &config)?;

        let socket_mode = detect_socket_mode(&socket, raw_local_addr);
        let local_addr = canonicalize_addr(raw_local_addr);
        let base_mtu = config.effective_base_mtu(raw_local_addr);
        let receive_ceiling = usize::from(base_mtu).max(usize::from(DATAGRAM_MTU));
        let recv_buf_cap = recv_buffer_capacity(receive_ceiling);
        let pool = Arc::new(PacketPool::with_buckets(
            &[256, recv_buf_cap.max(1536), 4096],
            config.pool_max_per_bucket,
        ));
        let send_readiness = SendReadiness::new();
        let socket_counters = Arc::new(SocketCounters::default());

        let shared = Arc::new(SharedUdpSocket {
            socket,
            send_readiness,
            pool,
            socket_mode,
            local_addr,
            base_mtu,
            source_tag_mode: config.source_tag_mode,
            runtime: runtime.clone(),
            socket_counters,
        });

        let is_core_domain = mode == MuxMode::PatternBCoreDemux;
        let primary = PeerDomain::new(
            Arc::clone(&shared),
            config.mtu_mode,
            config.limits,
            is_core_domain,
            None,
            opening_predicate,
        );

        let mut dispatch_arr: [DispatchSlot; 256] = [const { DispatchSlot::Unclaimed }; 256];
        if mode == MuxMode::PatternBCoreDemux {
            for (b, slot) in dispatch_arr.iter_mut().enumerate() {
                if is_datagram(b as u8) {
                    *slot = DispatchSlot::Core;
                }
            }
        }

        let shutdown = Arc::new(NotifyFlag::new());
        let stopped = Arc::new(NotifyFlag::new());

        let inner = Arc::new(UdpMuxInner {
            shared: Arc::clone(&shared),
            config,
            mode,
            primary,
            dispatch: Mutex::new(Box::new(dispatch_arr)),
            ext_routes: Mutex::new(HashMap::new()),
            nat_keepalive_id: ExtensionId::from_name(NAT_KEEPALIVE_EXTENSION),
            sub_domains: Mutex::new(Vec::new()),
            shutdown: Arc::clone(&shutdown),
            stopped: Arc::clone(&stopped),
        });

        let weak_mux = Arc::downgrade(&inner);
        runtime.spawner.spawn(Box::pin(async move {
            run_shared_udp_rx_pump(shared, mode, shutdown, stopped, weak_mux).await;
        }));

        Ok(Self { inner })
    }

    /// Returns the local bound [`SocketAddr`] of the physical UDP socket.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.shared.local_addr
    }

    /// Returns the [`UdpConfig`] used to create this mux.
    #[must_use]
    pub fn config(&self) -> UdpConfig {
        self.inner.config
    }

    /// Returns a [`UdpReplySocket`] sharing the underlying physical socket.
    #[must_use]
    pub fn reply_socket(&self) -> UdpReplySocket {
        UdpReplySocket {
            socket: Arc::clone(&self.inner.shared.socket),
            socket_mode: self.inner.shared.socket_mode,
            local_addr: self.inner.shared.local_addr,
            base_mtu: self.inner.shared.base_mtu,
            ext_prefix: None,
        }
    }

    /// Captures a lock-free [`UdpMuxStats`] telemetry snapshot for the primary domain and shared
    /// socket.
    #[must_use]
    pub fn stats(&self) -> UdpMuxStats {
        self.inner.primary.stats()
    }

    /// Configures an optional Core [`PadPolicy`] attached to newly created [`UdpPeerLink`]s in
    /// the primary domain.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.inner.primary.set_pad_policy(policy);
        self
    }

    /// Updates the optional Core [`PadPolicy`] attached to newly created [`UdpPeerLink`]s in the
    /// primary domain.
    pub fn set_pad_policy(&self, policy: Option<Arc<dyn PadPolicy>>) {
        self.inner.primary.set_pad_policy(policy);
    }

    /// Returns the currently configured [`PadPolicy`] for the primary domain, if any.
    #[must_use]
    pub fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.inner.primary.pad_policy()
    }

    /// Installs or replaces the stack-only unknown-peer precheck predicate on the primary domain.
    pub fn set_opening_predicate<P>(&self, predicate: P)
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.inner
            .primary
            .set_opening_predicate(Arc::new(predicate));
    }

    /// Registers a stateless [`NonCoreDatagramHandler`] for every byte matching `byte_predicate`
    /// (Pattern B only).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if this mux is in Pattern A opaque mode, if
    /// `byte_predicate` matches zero bytes, if any matched byte satisfies
    /// `wire::outer::is_core(b)`, or if any matched byte is already claimed.
    pub fn register_non_core_handler(
        &self,
        byte_predicate: impl Fn(u8) -> bool,
        handler: Arc<dyn NonCoreDatagramHandler>,
    ) -> Result<(), CoreError> {
        if self.inner.mode != MuxMode::PatternBCoreDemux {
            return Err(CoreError::InvalidParameter);
        }

        let matched = validate_non_core_bytes(byte_predicate)?;
        let mut table = lock_unpoisoned(&self.inner.dispatch);
        for &b in &matched {
            if !matches!(table[usize::from(b)], DispatchSlot::Unclaimed) {
                return Err(CoreError::InvalidParameter);
            }
        }
        for &b in &matched {
            table[usize::from(b)] = DispatchSlot::Handler(Arc::clone(&handler));
        }
        Ok(())
    }

    /// Convenience helper registering a stateless [`NonCoreDatagramHandler`] over an inclusive
    /// byte-0 range (e.g., STUN `0x00..=0x03`).
    pub fn register_non_core_range(
        &self,
        range: RangeInclusive<u8>,
        handler: Arc<dyn NonCoreDatagramHandler>,
    ) -> Result<(), CoreError> {
        self.register_non_core_handler(|b| range.contains(&b), handler)
    }

    /// Registers a byte-0-scoped virtual `(DatagramCarrier, DatagramListener)` sub-multiplexer
    /// ([`UdpSubMux`]) sharing this physical UDP socket (Pattern B only), inheriting this mux's
    /// [`UdpMtuMode`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if this mux is in Pattern A opaque mode, if
    /// `byte_predicate` matches zero bytes, if any matched byte satisfies
    /// `wire::outer::is_core(b)`, or if any matched byte is already claimed.
    pub fn register_sub_mux<F, P>(
        &self,
        byte_predicate: F,
        opening_predicate: P,
    ) -> Result<UdpSubMux, CoreError>
    where
        F: Fn(u8) -> bool,
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_sub_mux_with_mtu_mode(
            byte_predicate,
            opening_predicate,
            self.inner.config.mtu_mode,
        )
    }

    /// Convenience helper registering a virtual [`UdpSubMux`] over an inclusive raw byte-0 range
    /// (for raw non-Core external protocols in `0x40..=0xFE` or `0x00..=0x03`; for `0xFF`
    /// extensions use [`Self::register_extension_sub_mux`]).
    pub fn register_sub_mux_range<P>(
        &self,
        range: RangeInclusive<u8>,
        opening_predicate: P,
    ) -> Result<UdpSubMux, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_sub_mux(|b| range.contains(&b), opening_predicate)
    }

    /// Registers a virtual [`UdpSubMux`] with an explicit per-sub-mux [`UdpMtuMode`] (allowing,
    /// for example, a `Pmtu` sub-mux using [`UdpMtuMode::InterfaceCeiling`] to share a physical
    /// UDP socket with bare Core using [`UdpMtuMode::ConservativeBase`]).
    pub fn register_sub_mux_with_mtu_mode<F, P>(
        &self,
        byte_predicate: F,
        opening_predicate: P,
        mtu_mode: UdpMtuMode,
    ) -> Result<UdpSubMux, CoreError>
    where
        F: Fn(u8) -> bool,
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        if self.inner.mode != MuxMode::PatternBCoreDemux {
            return Err(CoreError::InvalidParameter);
        }

        let matched = validate_non_core_bytes(byte_predicate)?;
        let domain = PeerDomain::new(
            Arc::clone(&self.inner.shared),
            mtu_mode,
            self.inner.config.limits,
            false,
            None,
            Arc::new(opening_predicate),
        );

        {
            let mut table = lock_unpoisoned(&self.inner.dispatch);
            for &b in &matched {
                if !matches!(table[usize::from(b)], DispatchSlot::Unclaimed) {
                    return Err(CoreError::InvalidParameter);
                }
            }
            for &b in &matched {
                table[usize::from(b)] = DispatchSlot::SubMux(Arc::clone(&domain));
            }
        }

        lock_unpoisoned(&self.inner.sub_domains).push(Arc::clone(&domain));

        Ok(UdpSubMux {
            domain,
            _mux_keepalive: Arc::clone(&self.inner),
        })
    }

    fn insert_extension_slot(
        &self,
        ext_id: ExtensionId,
        op_predicate: Option<&dyn Fn(u8) -> bool>,
        slot: DispatchSlot,
    ) -> Result<(), CoreError> {
        if self.inner.mode != MuxMode::PatternBCoreDemux {
            return Err(CoreError::InvalidParameter);
        }
        if ext_id == self.inner.nat_keepalive_id {
            return Err(CoreError::InvalidParameter);
        }

        let mut ext_routes = lock_unpoisoned(&self.inner.ext_routes);
        match op_predicate {
            None => {
                if ext_routes.contains_key(&ext_id) {
                    return Err(CoreError::InvalidParameter);
                }
                ext_routes.insert(ext_id, ExtDispatchEntry::All(slot));
                Ok(())
            }
            Some(pred) => {
                let mut matched = Vec::new();
                for op in 0u8..=255u8 {
                    if pred(op) {
                        matched.push(op);
                    }
                }
                if matched.is_empty() {
                    return Err(CoreError::InvalidParameter);
                }
                let entry = ext_routes.entry(ext_id).or_insert_with(|| {
                    ExtDispatchEntry::ByOpcode(Box::new([const { DispatchSlot::Unclaimed }; 256]))
                });
                let ExtDispatchEntry::ByOpcode(table) = entry else {
                    return Err(CoreError::InvalidParameter);
                };
                for &op in &matched {
                    if !matches!(table[usize::from(op)], DispatchSlot::Unclaimed) {
                        return Err(CoreError::InvalidParameter);
                    }
                }
                for &op in &matched {
                    table[usize::from(op)] = slot.clone();
                }
                Ok(())
            }
        }
    }

    /// Registers a stateless [`NonCoreDatagramHandler`] for all frames belonging to extension
    /// `ext_name` under the `0xFF` extension demuxer (Pattern B only).
    ///
    /// Inbound payloads passed to `handler.handle` have the 9-byte `[0xFF | ext_id]` envelope
    /// stripped, and replies sent through the provided [`UdpReplySocket`] automatically prepend it.
    pub fn register_extension_handler(
        &self,
        ext_name: &str,
        handler: Arc<dyn NonCoreDatagramHandler>,
    ) -> Result<ExtensionId, CoreError> {
        let ext_id = ExtensionId::derive(ext_name)?;
        self.insert_extension_slot(ext_id, None, DispatchSlot::Handler(handler))?;
        Ok(ext_id)
    }

    /// Registers a stateless [`NonCoreDatagramHandler`] for extension `ext_name` matching inner
    /// opcode predicate `op_predicate` under the `0xFF` extension demuxer (Pattern B only).
    pub fn register_extension_op_handler(
        &self,
        ext_name: &str,
        op_predicate: impl Fn(u8) -> bool,
        handler: Arc<dyn NonCoreDatagramHandler>,
    ) -> Result<ExtensionId, CoreError> {
        let ext_id = ExtensionId::derive(ext_name)?;
        self.insert_extension_slot(ext_id, Some(&op_predicate), DispatchSlot::Handler(handler))?;
        Ok(ext_id)
    }

    /// Registers an extension-scoped virtual `(DatagramCarrier, DatagramListener)` sub-multiplexer
    /// ([`UdpSubMux`]) sharing this physical UDP socket under `[0xFF | ext_id]` (Pattern B only).
    ///
    /// Outbound packets automatically prepend `[0xFF | ext_id]` (accounting for the 9-byte
    /// overhead in `caps()`), and inbound packets strip `[0xFF | ext_id]` before evaluating
    /// `opening_predicate` or delivering to `UdpPeerLink::recv`.
    pub fn register_extension_sub_mux<P>(
        &self,
        ext_name: &str,
        opening_predicate: P,
    ) -> Result<UdpSubMux, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_extension_sub_mux_with_mtu_mode(
            ext_name,
            opening_predicate,
            self.inner.config.mtu_mode,
        )
    }

    /// Registers an extension-scoped virtual [`UdpSubMux`] with an explicit [`UdpMtuMode`].
    pub fn register_extension_sub_mux_with_mtu_mode<P>(
        &self,
        ext_name: &str,
        opening_predicate: P,
        mtu_mode: UdpMtuMode,
    ) -> Result<UdpSubMux, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_extension_sub_mux_inner(ext_name, None, opening_predicate, mtu_mode)
    }

    /// Registers an extension-scoped virtual [`UdpSubMux`] matching specific inner opcodes under
    /// `ext_name`.
    pub fn register_extension_op_sub_mux<F, P>(
        &self,
        ext_name: &str,
        op_predicate: F,
        opening_predicate: P,
        mtu_mode: UdpMtuMode,
    ) -> Result<UdpSubMux, CoreError>
    where
        F: Fn(u8) -> bool,
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.register_extension_sub_mux_inner(
            ext_name,
            Some(&op_predicate),
            opening_predicate,
            mtu_mode,
        )
    }

    fn register_extension_sub_mux_inner<P>(
        &self,
        ext_name: &str,
        op_predicate: Option<&dyn Fn(u8) -> bool>,
        opening_predicate: P,
        mtu_mode: UdpMtuMode,
    ) -> Result<UdpSubMux, CoreError>
    where
        P: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        if self.inner.mode != MuxMode::PatternBCoreDemux {
            return Err(CoreError::InvalidParameter);
        }
        let ext_id = ExtensionId::derive(ext_name)?;
        let domain = PeerDomain::new(
            Arc::clone(&self.inner.shared),
            mtu_mode,
            self.inner.config.limits,
            false,
            Some(ext_id.wire_header()),
            Arc::new(opening_predicate),
        );
        self.insert_extension_slot(
            ext_id,
            op_predicate,
            DispatchSlot::SubMux(Arc::clone(&domain)),
        )?;
        lock_unpoisoned(&self.inner.sub_domains).push(Arc::clone(&domain));
        Ok(UdpSubMux {
            domain,
            _mux_keepalive: Arc::clone(&self.inner),
        })
    }

    /// Starts an explicit accept-and-track janitor driver bound to `node`, installing
    /// `node.precheck_datagram_setup` as the zero-allocation front door (via `WeakNode` to avoid
    /// `Arc` cycles), calling `accept_link()` + `node.attach_datagram(link)` directly, sweeping
    /// `Idle` / `Rejected` / expired-provisional and idle-`Admitted` peers via
    /// [`DatagramIngress::detach`], and awaiting [`DatagramIngress::closed`] before reclaiming
    /// peer slots.
    #[must_use]
    pub fn serve_on_node(&self, node: Arc<Node>) -> UdpServeHandle {
        if self.inner.mode == MuxMode::PatternBCoreDemux {
            let weak_precheck = node.downgrade();
            self.inner
                .primary
                .set_opening_predicate(Arc::new(move |wire: &[u8]| {
                    weak_precheck
                        .upgrade()
                        .is_some_and(|n| n.precheck_datagram_setup(wire))
                }));
        }

        let weak_node = node.downgrade();
        self.spawn_janitor_driver(move |link| weak_node.upgrade().map(|n| n.attach_datagram(link)))
    }

    /// Starts an explicit accept-and-track janitor driver bound to a standalone `scope`,
    /// installing `scope.precheck_datagram_setup` as the zero-allocation front door (via
    /// `WeakScope` to avoid `Arc` cycles), calling `accept_link()` + `scope.attach_datagram(link)`
    /// directly, sweeping `Idle` / `Rejected` / expired-provisional and idle-`Admitted` peers via
    /// [`DatagramIngress::detach`], and awaiting [`DatagramIngress::closed`] before reclaiming
    /// peer slots.
    #[must_use]
    pub fn serve_on_scope(&self, scope: Arc<ScopeInstance>) -> UdpServeHandle {
        if self.inner.mode == MuxMode::PatternBCoreDemux {
            let weak_precheck = scope.downgrade();
            self.inner
                .primary
                .set_opening_predicate(Arc::new(move |wire: &[u8]| {
                    weak_precheck
                        .upgrade()
                        .is_some_and(|s| s.precheck_datagram_setup(wire))
                }));
        }

        let weak_scope = scope.downgrade();
        self.spawn_janitor_driver(move |link| weak_scope.upgrade().map(|s| s.attach_datagram(link)))
    }

    fn spawn_janitor_driver<A>(&self, attach_fn: A) -> UdpServeHandle
    where
        A: FnMut(UdpPeerLink) -> Option<Result<DatagramIngress, CoreError>> + Send + 'static,
    {
        let stop_accepting = Arc::new(NotifyFlag::new());
        let stop_all = Arc::new(NotifyFlag::new());
        let stopped = Arc::new(NotifyFlag::new());

        let domain = Arc::clone(&self.inner.primary);
        let task_stop_accepting = Arc::clone(&stop_accepting);
        let task_stop_all = Arc::clone(&stop_all);
        let task_stopped = Arc::clone(&stopped);

        self.inner
            .shared
            .runtime
            .spawner
            .spawn(Box::pin(async move {
                run_janitor_driver(
                    domain,
                    task_stop_accepting,
                    task_stop_all,
                    task_stopped,
                    attach_fn,
                )
                .await;
            }));

        UdpServeHandle {
            control: Arc::new(ServeControl {
                stop_accepting,
                stop_all,
                stopped,
                _mux_keepalive: Arc::clone(&self.inner),
            }),
        }
    }

    /// Shuts down the shared UDP RX pump and closes all tracked links and sub-muxes with
    /// [`CoreError::Closed`].
    pub fn shutdown(&self) {
        self.inner.shutdown.trigger();
        self.inner.close_everything(CoreError::Closed);
    }

    /// Waits until the shared UDP RX pump has fully exited.
    pub async fn wait_stopped(&self) {
        self.inner.stopped.wait().await;
    }
}

fn validate_non_core_bytes(byte_predicate: impl Fn(u8) -> bool) -> Result<Vec<u8>, CoreError> {
    let mut matched = Vec::new();
    for b in 0u8..=255u8 {
        if byte_predicate(b) {
            if is_core(b) || b == EXTENSION_ESCAPE {
                return Err(CoreError::InvalidParameter);
            }
            matched.push(b);
        }
    }
    if matched.is_empty() {
        return Err(CoreError::InvalidParameter);
    }
    Ok(matched)
}

impl DatagramCarrier for UdpSocketMux {
    type Link = UdpPeerLink;

    fn caps(&self) -> ChannelCaps {
        self.inner.primary.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        self.inner.primary.open_link(locator).await
    }
}

impl DatagramListener for UdpSocketMux {
    type Link = UdpPeerLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.inner.primary.accept_queue.accept().await
    }
}

impl fmt::Debug for UdpSocketMux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocketMux")
            .field("local_addr", &self.local_addr())
            .field("config", &self.inner.config)
            .field("stats", &self.stats())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_and_send_target_cover_v4_v6only_and_dual_stack() {
        let v4: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let v4_mapped: SocketAddr = "[::ffff:127.0.0.1]:4433".parse().unwrap();
        let v6: SocketAddr = "[::1]:4433".parse().unwrap();

        assert_eq!(canonicalize_peer_addr(v4, UdpSocketMode::V4Only), Ok(v4));
        assert_eq!(
            canonicalize_peer_addr(v4_mapped, UdpSocketMode::V4Only),
            Ok(v4)
        );
        assert_eq!(
            canonicalize_peer_addr(v6, UdpSocketMode::V4Only),
            Err(CoreError::InvalidParameter)
        );

        assert_eq!(
            canonicalize_peer_addr(v4, UdpSocketMode::V6Only),
            Err(CoreError::InvalidParameter)
        );
        assert_eq!(
            canonicalize_peer_addr(v4_mapped, UdpSocketMode::V6Only),
            Err(CoreError::InvalidParameter)
        );
        assert_eq!(canonicalize_peer_addr(v6, UdpSocketMode::V6Only), Ok(v6));

        assert_eq!(canonicalize_peer_addr(v4, UdpSocketMode::DualStack), Ok(v4));
        assert_eq!(
            canonicalize_peer_addr(v4_mapped, UdpSocketMode::DualStack),
            Ok(v4)
        );
        assert_eq!(canonicalize_peer_addr(v6, UdpSocketMode::DualStack), Ok(v6));
        assert_eq!(send_target_addr(v4, UdpSocketMode::DualStack), v4_mapped);
        assert_eq!(send_target_addr(v6, UdpSocketMode::DualStack), v6);
    }

    #[test]
    fn source_tag_mode_ip_only_vs_ip_and_port() {
        let a1: SocketAddr = "198.51.100.7:4433".parse().unwrap();
        let a2: SocketAddr = "198.51.100.7:5555".parse().unwrap();
        let a1_mapped: SocketAddr = "[::ffff:198.51.100.7]:4433".parse().unwrap();

        // IpOnly ignores port and canonicalizes IPv4-mapped IPv6 identically.
        assert_eq!(
            compute_source_tag(canonicalize_addr(a1), SourceTagMode::IpOnly),
            compute_source_tag(canonicalize_addr(a2), SourceTagMode::IpOnly)
        );
        assert_eq!(
            compute_source_tag(canonicalize_addr(a1), SourceTagMode::IpOnly),
            compute_source_tag(canonicalize_addr(a1_mapped), SourceTagMode::IpOnly)
        );

        // IpAndPort distinguishes ports while still collapsing IPv4-mapped IPv6 identically.
        assert_ne!(
            compute_source_tag(canonicalize_addr(a1), SourceTagMode::IpAndPort),
            compute_source_tag(canonicalize_addr(a2), SourceTagMode::IpAndPort)
        );
        assert_eq!(
            compute_source_tag(canonicalize_addr(a1), SourceTagMode::IpAndPort),
            compute_source_tag(canonicalize_addr(a1_mapped), SourceTagMode::IpAndPort)
        );
    }

    #[test]
    fn mtu_mode_initializes_conservative_vs_interface_ceiling() {
        let lo4: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let lo6: SocketAddr = "[::1]:0".parse().unwrap();

        let conservative = UdpConfig::default();
        assert_eq!(conservative.mtu_mode, UdpMtuMode::ConservativeBase);
        assert_eq!(conservative.initial_mtu(lo4), DATAGRAM_MTU);
        assert_eq!(conservative.initial_mtu(lo6), DATAGRAM_MTU);

        let ceiling = UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling);
        assert_eq!(ceiling.initial_mtu(lo4), DEFAULT_IPV4_UDP_BASE_MTU);
        assert_eq!(ceiling.initial_mtu(lo6), DEFAULT_IPV6_UDP_BASE_MTU);

        let custom = UdpConfig::default()
            .with_base_mtu(1400)
            .with_mtu_mode(UdpMtuMode::InterfaceCeiling);
        assert_eq!(custom.initial_mtu(lo4), 1400);
    }

    #[test]
    fn send_waiter_table_fans_out_dedups_evicts_and_wakes_on_close() {
        struct CountingWake(AtomicUsize);
        impl std::task::Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let table = SendWaiterTable::new(4);
        let closed_a = AtomicBool::new(false);
        let closed_b = AtomicBool::new(false);
        let link_a = LinkId::allocate();
        let link_b = LinkId::allocate();

        let w1 = Arc::new(CountingWake(AtomicUsize::new(0)));
        let w2 = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker1 = Waker::from(Arc::clone(&w1));
        let waker2 = Waker::from(Arc::clone(&w2));

        let g = table.generation();
        assert_eq!(
            table.register_waiter(link_a, &closed_a, g, &waker1),
            RegisterOutcome::Registered
        );
        assert_eq!(
            table.register_waiter(link_a, &closed_a, g, &waker1),
            RegisterOutcome::Registered
        );
        assert_eq!(
            table.register_waiter(link_b, &closed_b, g, &waker2),
            RegisterOutcome::Registered
        );

        closed_a.store(true, Ordering::Release);
        table.wake_link(link_a);
        assert_eq!(w1.0.load(Ordering::Acquire), 1);
        assert_eq!(w2.0.load(Ordering::Acquire), 0);
        assert_eq!(
            table.register_waiter(link_a, &closed_a, g, &waker1),
            RegisterOutcome::Closed
        );

        table.wake_all();
        assert_eq!(w2.0.load(Ordering::Acquire), 1);
        assert_eq!(
            table.register_waiter(link_b, &closed_b, g, &waker2),
            RegisterOutcome::Retry
        );
    }
}
