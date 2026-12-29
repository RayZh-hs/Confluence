//! Zero-dialing blind passive relay server (`RelayServer`), Seam 4 transit handlers, and
//! optional `confluence-std-net` demux hooks.
//!
//! # Core Invariant 5 (Structurally Zero Outbound Dialing)
//!
//! `RelayServer` holds **zero** `StreamCarrier`s, **zero** `DatagramCarrier`s, and **zero**
//! outbound dial logic. Presences enter strictly inbound and are exposed to Confluence Core solely
//! as Seam 4 [`StreamTransitHandler`] and [`DatagramTransitHandler`] prefix services wired with
//! [`TransitRevoker`].

use core::fmt;
#[cfg(feature = "datagram")]
use core::task::{Context, Poll};
use core::time::Duration;
#[cfg(any(feature = "stream", feature = "datagram"))]
use std::collections::HashMap;
#[cfg(feature = "stream")]
use std::collections::VecDeque;
#[cfg(all(feature = "net", feature = "datagram"))]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[cfg(feature = "datagram")]
use confluence_core::PacketBuf;
use confluence_core::auth::{
    AuthRequest, Authorizer, DenyAllAuthorizer, NoPsk, PskProvider, Revocation, RevocationReceiver,
    RevocationRecvError, SessionAuth, SessionGuard,
};
use confluence_core::channel::{ChannelCaps, PadPolicy};
#[cfg(any(feature = "stream", feature = "datagram"))]
use confluence_core::channel::PadFrameKind;
#[cfg(all(feature = "net", feature = "stream"))]
use confluence_core::channel::StreamListener as CoreStreamListener;
#[cfg(feature = "stream")]
use confluence_core::channel::{
    BoxedStream, IntoStreamHalves, StreamListener, StreamRead, StreamReadExt, StreamWrite,
};
#[cfg(feature = "datagram")]
use confluence_core::channel::{DatagramLink, DatagramLinkExt, DatagramListener, TrySendError};
#[cfg(feature = "datagram")]
use confluence_core::constants::DATAGRAM_MTU;
#[cfg(feature = "stream")]
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::constants::{LOAD_HYSTERESIS_DURATION, NAME_MAX_LEN};
#[cfg(feature = "datagram")]
use confluence_core::handler::DatagramTransitHandler;
#[cfg(feature = "stream")]
use confluence_core::handler::StreamTransitHandler;
use confluence_core::runtime::{BoxFuture, MonotonicTime, Runtime};
use confluence_core::{
    CoreError, Plane, PublicKey, PublicationId, ScopeInstance, SessionId, TargetRef, TransitRevoker,
};
#[cfg(all(feature = "net", feature = "datagram"))]
use confluence_std_net::{NonCoreDatagramHandler, UdpReplySocket, UdpSocketMux};
#[cfg(all(feature = "net", feature = "stream"))]
use confluence_std_net::{SharedStreamDemuxListener, StreamSubListener};
#[cfg(all(feature = "net", feature = "datagram"))]
use confluence_std_util::opcodes::EXTENSION_HEADER_LEN;
#[cfg(feature = "stream")]
use confluence_std_util::opcodes::EXT_PAD_HEADER_LEN;
#[cfg(any(feature = "stream", feature = "datagram"))]
use confluence_std_util::opcodes::{EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
use confluence_std_util::pad::ExtPadPolicy;
#[cfg(feature = "stream")]
use confluence_std_util::pad::append_ext_pad_frame;
#[cfg(all(feature = "net", feature = "datagram"))]
use confluence_std_util::pad::wrap_ext_datagram_pad_vec;
#[cfg(feature = "datagram")]
use confluence_std_util::pad::{
    strip_ext_datagram_pad, strip_ext_datagram_pad_slice, wrap_ext_datagram_pad_alloc,
};
#[cfg(feature = "datagram")]
use confluence_std_util::queue::BoundedPacketQueue;
#[cfg(feature = "datagram")]
use confluence_std_util::tag::derive_source_tag;
#[cfg(all(feature = "net", feature = "datagram"))]
use confluence_std_util::tag::ip_to_source_tag;
use parking_lot::Mutex;
#[cfg(feature = "datagram")]
use rand_core::{OsRng, RngCore};
#[cfg(feature = "stream")]
use zeroize::Zeroizing;

#[cfg(feature = "datagram")]
use crate::config::{NatRebindPolicy, RelayDgMode};
use crate::config::{RelayServerConfig, RelayServiceStats};
#[cfg(feature = "datagram")]
use crate::crypto::RelaySessionKeys;
#[cfg(feature = "stream")]
use crate::crypto::compute_stream_activate_mac;
use crate::crypto::{
    PeerPoP, RegisterOkPayload, RelayKeypair, RelayNoiseResponder, RelayReplay,
    check_wall_clock_freshness, verify_deregister_mac, verify_mac1_with_key,
};
#[cfg(feature = "datagram")]
use crate::crypto::{
    RelayCookieProtector, compute_dg_bind_mac, compute_keepalive_mac, verify_dg_bind_mac,
    verify_keepalive_mac,
};
use crate::error::RelayError;
use crate::sync::{NotifyFlag, sleep_or_shutdown, with_deadline_or_shutdown};
#[cfg(feature = "stream")]
use crate::sync::{
    OneShotExtPadStripRead, OneShotReceiver, OneShotSender, drain_ext_pad_deadline_or_shutdown,
    oneshot, read_exact_deadline_or_shutdown, write_all_flush_deadline_or_shutdown,
};
#[cfg(feature = "datagram")]
use crate::wire::RegPlaintext;
#[cfg(feature = "datagram")]
use crate::wire::{
    RELAY_CHALLENGE_LEN, RELAY_DG_BIND, RELAY_DG_FORWARD, RELAY_DG_FORWARD_HEADER_LEN,
    RELAY_FLAG_DIRECT_DG, RELAY_HELLO, RELAY_KEEPALIVE, RELAY_REGISTER, encode_challenge,
    encode_dg_bind, encode_keepalive, parse_datagram_reg_frame, parse_dg_bind,
    parse_dg_forward_slice, parse_keepalive, prepend_dg_forward_header, strip_dg_forward_header,
};
use crate::wire::{
    RELAY_DEREGISTER, RELAY_FLAG_PROBE_ONLY, decode_reg_plaintext, parse_deregister,
};
#[cfg(feature = "stream")]
use crate::wire::{
    RELAY_DEREGISTER_LEN, RELAY_FLAG_REPLACE, RELAY_ST_FRAME_MAX, RELAY_ST_FRAME_MIN,
    RELAY_STREAM_CLAIM, encode_stream_activate, is_relay_stream_reg_opcode,
};

const MAX_BOUND_REVOKERS_PER_PLANE: usize = 64;

// ---------------------------------------------------------------------------
// Telemetry & Pending Permit Guard
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ServerMetrics {
    active_stream_targets: AtomicUsize,
    active_standby_streams: AtomicUsize,
    active_datagram_targets: AtomicUsize,
    stream_regs_accepted_total: AtomicU64,
    stream_regs_rejected_total: AtomicU64,
    datagram_regs_accepted_total: AtomicU64,
    datagram_regs_rejected_total: AtomicU64,
    cookie_challenges_total: AtomicU64,
    cookie_drops_total: AtomicU64,
    stream_wakes_total: AtomicU64,
    target_revocations_total: AtomicU64,
    nat_rebinds_total: AtomicU64,
    mux_queue_drops_total: AtomicU64,
    ownership_conflicts_total: AtomicU64,
    non_core_drops_total: AtomicU64,
}

impl ServerMetrics {
    fn snapshot(&self) -> RelayServiceStats {
        RelayServiceStats {
            active_stream_targets: self.active_stream_targets.load(Ordering::Acquire),
            active_standby_streams: self.active_standby_streams.load(Ordering::Acquire),
            active_datagram_targets: self.active_datagram_targets.load(Ordering::Acquire),
            stream_regs_accepted_total: self.stream_regs_accepted_total.load(Ordering::Relaxed),
            stream_regs_rejected_total: self.stream_regs_rejected_total.load(Ordering::Relaxed),
            datagram_regs_accepted_total: self.datagram_regs_accepted_total.load(Ordering::Relaxed),
            datagram_regs_rejected_total: self.datagram_regs_rejected_total.load(Ordering::Relaxed),
            cookie_challenges_total: self.cookie_challenges_total.load(Ordering::Relaxed),
            cookie_drops_total: self.cookie_drops_total.load(Ordering::Relaxed),
            stream_wakes_total: self.stream_wakes_total.load(Ordering::Relaxed),
            target_revocations_total: self.target_revocations_total.load(Ordering::Relaxed),
            nat_rebinds_total: self.nat_rebinds_total.load(Ordering::Relaxed),
            mux_queue_drops_total: self.mux_queue_drops_total.load(Ordering::Relaxed),
            ownership_conflicts_total: self.ownership_conflicts_total.load(Ordering::Relaxed),
            non_core_drops_total: self.non_core_drops_total.load(Ordering::Relaxed),
        }
    }
}

const FAILED_MSG1_WINDOW: Duration = Duration::from_secs(1);

struct LoadTrackerState {
    manual_override: Option<bool>,
    auto_under_load: bool,
    below_since: Option<MonotonicTime>,
    last_high_at: MonotonicTime,
    failed_window_start: MonotonicTime,
    failed_in_window: usize,
}

impl LoadTrackerState {
    #[inline]
    fn high_pending_threshold(max_pending: usize) -> usize {
        let cap = max_pending.max(1);
        if cap == 1 { 1 } else { cap.div_ceil(2) }
    }

    #[inline]
    fn failed_high_threshold(max_pending: usize) -> usize {
        (max_pending.max(1) / 16).clamp(8, 32)
    }

    fn evaluate(&mut self, used: usize, max_pending: usize, now: MonotonicTime) -> bool {
        if now.saturating_duration_since(self.failed_window_start) >= FAILED_MSG1_WINDOW {
            self.failed_window_start = now;
            self.failed_in_window = 0;
        }
        let cap = max_pending.max(1);
        let high_pending = Self::high_pending_threshold(cap);
        let low_pending = cap / 4;
        let failed_high = Self::failed_high_threshold(cap);
        let failed_low = failed_high / 2;

        if used >= high_pending || self.failed_in_window >= failed_high {
            self.auto_under_load = true;
            self.below_since = None;
            self.last_high_at = now;
        } else if self.auto_under_load {
            if used <= low_pending && self.failed_in_window <= failed_low {
                match self.below_since {
                    None => {
                        if now.saturating_duration_since(self.last_high_at)
                            >= FAILED_MSG1_WINDOW.saturating_add(LOAD_HYSTERESIS_DURATION)
                        {
                            self.auto_under_load = false;
                        } else {
                            self.below_since = Some(now);
                        }
                    }
                    Some(since)
                        if now.saturating_duration_since(since) >= LOAD_HYSTERESIS_DURATION =>
                    {
                        self.auto_under_load = false;
                        self.below_since = None;
                    }
                    Some(_) => {}
                }
            } else {
                self.below_since = None;
            }
        }
        self.manual_override.unwrap_or(self.auto_under_load)
    }
}

struct RelayLoadTracker {
    cached: AtomicBool,
    state: Mutex<LoadTrackerState>,
}

impl RelayLoadTracker {
    fn new(initial_override: Option<bool>, now: MonotonicTime) -> Self {
        Self {
            cached: AtomicBool::new(initial_override.unwrap_or(false)),
            state: Mutex::new(LoadTrackerState {
                manual_override: initial_override,
                auto_under_load: false,
                below_since: None,
                last_high_at: now,
                failed_window_start: now,
                failed_in_window: 0,
            }),
        }
    }

    fn set_override(&self, override_load: Option<bool>) {
        let mut st = self.state.lock();
        st.manual_override = override_load;
        let active = st.manual_override.unwrap_or(st.auto_under_load);
        self.cached.store(active, Ordering::Release);
    }

    fn update_pending(&self, used: usize, max_pending: usize, now: MonotonicTime) -> bool {
        let high = LoadTrackerState::high_pending_threshold(max_pending);
        if !self.cached.load(Ordering::Acquire) && used < high {
            return false;
        }
        let mut st = self.state.lock();
        let active = st.evaluate(used, max_pending, now);
        self.cached.store(active, Ordering::Release);
        active
    }

    #[cfg(feature = "datagram")]
    fn record_msg1_failure(&self, used: usize, max_pending: usize, now: MonotonicTime) -> bool {
        let mut st = self.state.lock();
        if now.saturating_duration_since(st.failed_window_start) >= FAILED_MSG1_WINDOW {
            st.failed_window_start = now;
            st.failed_in_window = 0;
        }
        st.failed_in_window = st.failed_in_window.saturating_add(1);
        let active = st.evaluate(used, max_pending, now);
        self.cached.store(active, Ordering::Release);
        active
    }

    fn is_under_load(&self, used: usize, max_pending: usize, now: MonotonicTime) -> bool {
        if !self.cached.load(Ordering::Acquire) {
            return false;
        }
        let mut st = self.state.lock();
        if let Some(ov) = st.manual_override {
            return ov;
        }
        let active = st.evaluate(used, max_pending, now);
        self.cached.store(active, Ordering::Release);
        active
    }
}

struct PendingRegPermit {
    counter: Arc<AtomicUsize>,
    max: usize,
    load_tracker: Arc<RelayLoadTracker>,
    clock: Arc<dyn confluence_core::runtime::Clock>,
}

impl PendingRegPermit {
    fn try_acquire(
        counter: &Arc<AtomicUsize>,
        max: usize,
        load_tracker: &Arc<RelayLoadTracker>,
        clock: &Arc<dyn confluence_core::runtime::Clock>,
    ) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                load_tracker.update_pending(cur, max, clock.now());
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    let used = cur + 1;
                    load_tracker.update_pending(used, max, clock.now());
                    return Some(Self {
                        counter: Arc::clone(counter),
                        max,
                        load_tracker: Arc::clone(load_tracker),
                        clock: Arc::clone(clock),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for PendingRegPermit {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        let used = prev.saturating_sub(1);
        self.load_tracker
            .update_pending(used, self.max, self.clock.now());
    }
}

// ---------------------------------------------------------------------------
// Stream Standby Pool State (feature = "stream")
// ---------------------------------------------------------------------------

#[cfg(feature = "stream")]
type ClaimReadReply = OneShotSender<(Box<dyn StreamRead>, bool)>;

#[cfg(feature = "stream")]
struct StandbySlot {
    id: u64,
    claim_nonce: [u8; 16],
    wake_key: Zeroizing<[u8; 32]>,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    write: Box<dyn StreamWrite>,
    claim_tx: Option<OneShotSender<ClaimReadReply>>,
    expires_at: MonotonicTime,
    guards: Vec<Box<dyn SessionGuard>>,
}

#[cfg(feature = "stream")]
struct StreamTargetEntry {
    owner: PublicKey,
    standbys: VecDeque<StandbySlot>,
    pending_reservations: usize,
    had_live_standby: bool,
    presence_expires_at: MonotonicTime,
    unreg_tokens: VecDeque<(u64, Zeroizing<[u8; 32]>)>,
}

// ---------------------------------------------------------------------------
// Datagram Binding State & `RelayMuxLink` (feature = "datagram")
// ---------------------------------------------------------------------------

#[cfg(feature = "datagram")]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum EndpointId {
    Link(confluence_core::LinkId),
    #[cfg(feature = "net")]
    Socket(SocketAddr),
}

#[cfg(feature = "datagram")]
impl EndpointId {
    const fn as_link_id(self) -> Option<confluence_core::LinkId> {
        match self {
            Self::Link(id) => Some(id),
            #[cfg(feature = "net")]
            Self::Socket(_) => None,
        }
    }
}

#[cfg(feature = "datagram")]
#[derive(Clone)]
enum DatagramReturnSink {
    Link(Arc<dyn DatagramLink>),
    #[cfg(feature = "net")]
    Udp {
        reply: UdpReplySocket,
        addr: SocketAddr,
    },
}

#[cfg(feature = "datagram")]
impl DatagramReturnSink {
    fn endpoint_id(&self) -> EndpointId {
        match self {
            Self::Link(l) => EndpointId::Link(l.link_id()),
            #[cfg(feature = "net")]
            Self::Udp { addr, .. } => EndpointId::Socket(*addr),
        }
    }

    fn caps(&self) -> ChannelCaps {
        match self {
            Self::Link(l) => l.caps(),
            #[cfg(feature = "net")]
            Self::Udp { reply, .. } => {
                let base = ChannelCaps::fixed(DATAGRAM_MTU.min(reply.base_mtu()), false);
                if reply.extension_id().is_some() {
                    base.with_overhead(EXTENSION_HEADER_LEN as u16)
                } else {
                    base
                }
            }
        }
    }

    fn source_tag(&self) -> [u8; 16] {
        match self {
            Self::Link(l) => l.source_tag(),
            #[cfg(feature = "net")]
            Self::Udp { addr, .. } => ip_to_source_tag(addr.ip()),
        }
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        match self {
            Self::Link(l) => l.pad_policy(),
            #[cfg(feature = "net")]
            Self::Udp { .. } => None,
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        match self {
            Self::Link(l) => l.poll_send_ready(cx),
            #[cfg(feature = "net")]
            Self::Udp { .. } => Poll::Ready(Ok(())),
        }
    }

    fn try_send(&self, pkt: PacketBuf) -> Result<(), TrySendError> {
        match self {
            Self::Link(l) => l.try_send(pkt),
            #[cfg(feature = "net")]
            Self::Udp { reply, addr } => match reply.try_send_to(*addr, pkt.payload()) {
                Ok(_) => Ok(()),
                Err(err) => {
                    let mapped = match err {
                        CoreError::MtuTooSmall(m) if reply.extension_id().is_some() => {
                            CoreError::MtuTooSmall(m.saturating_sub(EXTENSION_HEADER_LEN as u16))
                        }
                        other => other,
                    };
                    Err(TrySendError::new(mapped, pkt))
                }
            },
        }
    }

    fn try_send_control(&self, ext_pad: Option<&ExtPadPolicy>, kind: PadFrameKind, bytes: &[u8]) {
        let max_mtu = self.caps().mtu();
        let pad_len = ext_pad.and_then(|ext| ext.next_datagram_pad_len(kind, bytes.len(), max_mtu));
        match self {
            Self::Link(l) => {
                let pkt = pad_len
                    .and_then(|p| wrap_ext_datagram_pad_alloc(bytes, p, max_mtu).ok())
                    .unwrap_or_else(|| PacketBuf::from_payload(bytes));
                let _ = l.try_send(pkt);
            }
            #[cfg(feature = "net")]
            Self::Udp { reply, addr } => {
                if let Some(wrapped) =
                    pad_len.and_then(|p| wrap_ext_datagram_pad_vec(bytes, p, max_mtu).ok())
                {
                    let _ = reply.try_send_to(*addr, &wrapped);
                } else {
                    let _ = reply.try_send_to(*addr, bytes);
                }
            }
        }
    }
}

#[cfg(feature = "datagram")]
struct MuxLinkState {
    sink: DatagramReturnSink,
    binding_id: u32,
    mode: RelayDgMode,
    closed: bool,
}

/// Outbound `DatagramLink` returned by [`PassiveDatagramTransit::open`] for forwarding
/// opaque Core datagrams to a registered passive peer.
#[cfg(feature = "datagram")]
pub struct RelayMuxLink {
    link_id: confluence_core::LinkId,
    source_tag: [u8; 16],
    rx_queue: BoundedPacketQueue,
    state: Mutex<MuxLinkState>,
    metrics: Arc<ServerMetrics>,
}

#[cfg(feature = "datagram")]
impl RelayMuxLink {
    fn new(
        sink: DatagramReturnSink,
        binding_id: u32,
        mode: RelayDgMode,
        queue_cap: usize,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        let source_tag =
            derive_source_tag("confluence-relay-v1-mux-tag", &binding_id.to_be_bytes());
        Self {
            link_id: confluence_core::LinkId::allocate(),
            source_tag,
            rx_queue: BoundedPacketQueue::new(queue_cap),
            state: Mutex::new(MuxLinkState {
                sink,
                binding_id,
                mode,
                closed: false,
            }),
            metrics,
        }
    }

    fn update_sink(&self, new_sink: DatagramReturnSink, new_binding_id: u32, new_mode: RelayDgMode) {
        let mut st = self.state.lock();
        st.sink = new_sink;
        st.binding_id = new_binding_id;
        st.mode = new_mode;
    }

    fn push_rx(&self, pkt: PacketBuf) {
        if self.rx_queue.try_push(pkt).is_err() {
            self.metrics
                .mux_queue_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn close(&self) {
        {
            let mut st = self.state.lock();
            st.closed = true;
        }
        self.rx_queue.close_discard();
    }
}

#[cfg(feature = "datagram")]
impl DatagramLink for RelayMuxLink {
    fn caps(&self) -> ChannelCaps {
        let st = self.state.lock();
        let base = st.sink.caps();
        let overhead = st.mode.overhead_bytes();
        if overhead > 0 {
            base.with_overhead(overhead)
        } else {
            base
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let sink = {
            let st = self.state.lock();
            if st.closed {
                return Poll::Ready(Err(CoreError::Closed));
            }
            st.sink.clone()
        };
        sink.poll_send_ready(cx)
    }

    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        let (sink, binding_id, mode) = {
            let st = self.state.lock();
            if st.closed {
                return Err(TrySendError::new(CoreError::Closed, packet));
            }
            (st.sink.clone(), st.binding_id, st.mode)
        };

        match mode {
            RelayDgMode::Multiplexed => {
                if prepend_dg_forward_header(&mut packet, binding_id).is_err() {
                    return Err(TrySendError::new(CoreError::InvalidParameter, packet));
                }
                match sink.try_send(packet) {
                    Ok(()) => Ok(()),
                    Err(TrySendError { error, mut packet }) => {
                        let _ = strip_dg_forward_header(&mut packet);
                        let mapped = match error {
                            CoreError::MtuTooSmall(m) => CoreError::MtuTooSmall(
                                m.saturating_sub(RELAY_DG_FORWARD_HEADER_LEN as u16),
                            ),
                            other => other,
                        };
                        Err(TrySendError::new(mapped, packet))
                    }
                }
            }
            RelayDgMode::DirectZeroOverhead => sink.try_send(packet),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.rx_queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn link_id(&self) -> confluence_core::LinkId {
        self.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.state.lock().sink.pad_policy()
    }
}

#[cfg(feature = "datagram")]
struct DatagramTargetEntry {
    owner: PublicKey,
    session_id: SessionId,
    session_token: u64,
    binding_id: u32,
    mode: RelayDgMode,
    endpoint: EndpointId,
    mux_link: Arc<RelayMuxLink>,
    keys: RelaySessionKeys,
    last_ctrl_seq: u64,
    lease_expires_at: MonotonicTime,
    guards: Vec<Box<dyn SessionGuard>>,
    lease_guards: Vec<Box<dyn SessionGuard>>,
}

// ---------------------------------------------------------------------------
// Unified Server Tables & Deferred Revocation Batch
// ---------------------------------------------------------------------------

struct RelayTables {
    #[cfg(feature = "stream")]
    stream_targets: HashMap<String, StreamTargetEntry>,
    #[cfg(feature = "stream")]
    stream_tokens: HashMap<u64, String>,
    #[cfg(feature = "datagram")]
    datagram_targets: HashMap<String, DatagramTargetEntry>,
    #[cfg(feature = "datagram")]
    bindings: HashMap<u32, String>,
    #[cfg(feature = "datagram")]
    tokens: HashMap<u64, String>,
    #[cfg(feature = "datagram")]
    direct_links: HashMap<confluence_core::LinkId, String>,
    stream_revokers: Vec<TransitRevoker>,
    datagram_revokers: Vec<TransitRevoker>,
}

impl RelayTables {
    fn new() -> Self {
        Self {
            #[cfg(feature = "stream")]
            stream_targets: HashMap::new(),
            #[cfg(feature = "stream")]
            stream_tokens: HashMap::new(),
            #[cfg(feature = "datagram")]
            datagram_targets: HashMap::new(),
            #[cfg(feature = "datagram")]
            bindings: HashMap::new(),
            #[cfg(feature = "datagram")]
            tokens: HashMap::new(),
            #[cfg(feature = "datagram")]
            direct_links: HashMap::new(),
            stream_revokers: Vec::new(),
            datagram_revokers: Vec::new(),
        }
    }

    #[cfg(feature = "stream")]
    fn remove_stream_target(&mut self, target: &str) -> Option<StreamTargetEntry> {
        let entry = self.stream_targets.remove(target)?;
        for (tok, _) in &entry.unreg_tokens {
            self.stream_tokens.remove(tok);
        }
        Some(entry)
    }

    #[cfg(feature = "stream")]
    fn clear_all_stream_targets(&mut self) -> Vec<(String, StreamTargetEntry)> {
        self.stream_tokens.clear();
        self.stream_targets.drain().collect()
    }

    #[cfg(feature = "datagram")]
    fn allocate_binding_id(&self) -> u32 {
        loop {
            let id = OsRng.next_u32();
            if id != 0 && !self.bindings.contains_key(&id) {
                return id;
            }
        }
    }

    #[cfg(feature = "datagram")]
    fn allocate_session_token(&self) -> u64 {
        loop {
            let tok = OsRng.next_u64();
            if tok != 0 && !self.tokens.contains_key(&tok) {
                return tok;
            }
        }
    }

    #[cfg(feature = "datagram")]
    fn remove_datagram_target(&mut self, target: &str) -> Option<DatagramTargetEntry> {
        let entry = self.datagram_targets.remove(target)?;
        self.bindings.remove(&entry.binding_id);
        self.tokens.remove(&entry.session_token);
        if let Some(lid) = entry.endpoint.as_link_id() {
            if self.direct_links.get(&lid).is_some_and(|t| t == target) {
                self.direct_links.remove(&lid);
            }
        }
        Some(entry)
    }
}

struct PendingCleanup {
    stream_revokers: Vec<TransitRevoker>,
    stream_targets: Vec<String>,
    datagram_revokers: Vec<TransitRevoker>,
    datagram_targets: Vec<String>,
    #[cfg(feature = "stream")]
    dropped_slots: Vec<StandbySlot>,
    #[cfg(feature = "datagram")]
    close_muxes: Vec<Arc<RelayMuxLink>>,
    dropped_guards: Vec<Box<dyn SessionGuard>>,
    metrics: Arc<ServerMetrics>,
}

impl PendingCleanup {
    fn execute(mut self) {
        #[cfg(feature = "stream")]
        self.dropped_slots.clear();
        self.dropped_guards.clear();

        #[cfg(feature = "datagram")]
        for mux in self.close_muxes.drain(..) {
            mux.close();
        }

        for target in &self.stream_targets {
            for rev in &self.stream_revokers {
                let _ = rev.revoke_target(target);
            }
            if !self.stream_revokers.is_empty() {
                self.metrics
                    .target_revocations_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        for target in &self.datagram_targets {
            for rev in &self.datagram_revokers {
                let _ = rev.revoke_target(target);
            }
            if !self.datagram_revokers.is_empty() {
                self.metrics
                    .target_revocations_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// `RelayInner` & `RelayServerBuilder`
// ---------------------------------------------------------------------------

struct RelayInner {
    keypair: RelayKeypair,
    psk_provider: Arc<dyn PskProvider>,
    runtime: Runtime,
    authorizer: Arc<dyn Authorizer>,
    config: RelayServerConfig,
    reg_pub_id: PublicationId,
    replay: RelayReplay,
    #[cfg(feature = "datagram")]
    cookie_protector: RelayCookieProtector,
    tables: Mutex<RelayTables>,
    metrics: Arc<ServerMetrics>,
    pending_regs: Arc<AtomicUsize>,
    #[cfg(feature = "stream")]
    next_id: AtomicU64,
    ext_pad: Mutex<Option<Arc<ExtPadPolicy>>>,
    load_tracker: Arc<RelayLoadTracker>,
    shutdown: NotifyFlag,
}

impl RelayInner {
    #[cfg(feature = "stream")]
    fn allocate_id(&self) -> u64 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    #[cfg(feature = "datagram")]
    fn is_under_load(&self, now: MonotonicTime) -> bool {
        self.load_tracker.is_under_load(
            self.pending_regs.load(Ordering::Acquire),
            self.config.max_pending_regs,
            now,
        )
    }

    fn sync_gauges_locked(&self, tables: &RelayTables) {
        #[cfg(feature = "stream")]
        {
            self.metrics
                .active_stream_targets
                .store(tables.stream_targets.len(), Ordering::Release);
            let st_count: usize = tables
                .stream_targets
                .values()
                .map(|e| e.standbys.len())
                .sum();
            self.metrics
                .active_standby_streams
                .store(st_count, Ordering::Release);
        }
        #[cfg(feature = "datagram")]
        {
            self.metrics
                .active_datagram_targets
                .store(tables.datagram_targets.len(), Ordering::Release);
        }
        #[cfg(not(any(feature = "stream", feature = "datagram")))]
        let _ = tables;
    }

    fn validate_pop_target(&self, pop: &PeerPoP, target: &str) -> Result<(), RelayError> {
        if self.config.require_scope_kid_target && target != pop.scope_kid.to_string() {
            return Err(RelayError::Denied);
        }
        Ok(())
    }

    async fn authorize_registration(
        &self,
        pop: &PeerPoP,
        target: &str,
        plane: Plane,
        credential: &[u8],
        is_renewal: bool,
        session_id: SessionId,
    ) -> Result<confluence_core::auth::Lease, RelayError> {
        let full_target = format!("{}{}", self.config.transit_prefix, target);
        let req = AuthRequest::new(
            pop.peer_public_key,
            TargetRef::Transit {
                name: &full_target,
                plane,
            },
            credential,
            is_renewal,
            session_id,
            self.reg_pub_id,
        );
        let deadline = self
            .runtime
            .clock
            .now()
            .saturating_add(self.config.reg_timeout);
        let res = with_deadline_or_shutdown(
            self.runtime.clock.as_ref(),
            deadline,
            &self.shutdown,
            self.authorizer.authorize(req),
        )
        .await?;
        res.map_err(RelayError::from)
    }

    fn handle_revocation(&self, rev: Revocation) {
        let cleanup = {
            let mut tables = self.tables.lock();
            #[cfg(feature = "stream")]
            let mut dropped_slots = Vec::new();
            #[cfg(feature = "datagram")]
            let mut close_muxes = Vec::new();
            #[cfg(feature = "datagram")]
            let mut dropped_guards = Vec::new();
            #[cfg(not(feature = "datagram"))]
            let dropped_guards = Vec::new();
            #[cfg(feature = "stream")]
            let mut stream_targets = Vec::new();
            #[cfg(not(feature = "stream"))]
            let stream_targets = Vec::new();
            #[cfg(feature = "datagram")]
            let mut datagram_targets = Vec::new();
            #[cfg(not(feature = "datagram"))]
            let datagram_targets = Vec::new();

            match rev {
                Revocation::Peer(pk) => {
                    #[cfg(feature = "stream")]
                    {
                        let keys: Vec<String> = tables
                            .stream_targets
                            .iter()
                            .filter(|(_, e)| e.owner == pk)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in keys {
                            if let Some(mut entry) = tables.remove_stream_target(&k) {
                                for s in entry.standbys.drain(..) {
                                    dropped_slots.push(s);
                                }
                                if entry.had_live_standby {
                                    stream_targets.push(k);
                                }
                            }
                        }
                    }
                    #[cfg(feature = "datagram")]
                    {
                        let keys: Vec<String> = tables
                            .datagram_targets
                            .iter()
                            .filter(|(_, e)| e.owner == pk)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in keys {
                            if let Some(entry) = tables.remove_datagram_target(&k) {
                                close_muxes.push(entry.mux_link);
                                dropped_guards.extend(entry.guards);
                                dropped_guards.extend(entry.lease_guards);
                                datagram_targets.push(k);
                            }
                        }
                    }
                    #[cfg(not(any(feature = "stream", feature = "datagram")))]
                    let _ = pk;
                }
                Revocation::Transit(name) => {
                    if name == self.config.transit_prefix {
                        #[cfg(feature = "stream")]
                        for (k, mut entry) in tables.clear_all_stream_targets() {
                            for s in entry.standbys.drain(..) {
                                dropped_slots.push(s);
                            }
                            if entry.had_live_standby {
                                stream_targets.push(k);
                            }
                        }
                        #[cfg(feature = "datagram")]
                        {
                            let keys: Vec<String> =
                                tables.datagram_targets.keys().cloned().collect();
                            for k in keys {
                                if let Some(entry) = tables.remove_datagram_target(&k) {
                                    close_muxes.push(entry.mux_link);
                                    dropped_guards.extend(entry.guards);
                                    dropped_guards.extend(entry.lease_guards);
                                    datagram_targets.push(k);
                                }
                            }
                        }
                    } else if let Some(suffix) = name.strip_prefix(&self.config.transit_prefix) {
                        if !suffix.is_empty() {
                            #[cfg(feature = "stream")]
                            if let Some(mut entry) = tables.remove_stream_target(suffix) {
                                for s in entry.standbys.drain(..) {
                                    dropped_slots.push(s);
                                }
                                if entry.had_live_standby {
                                    stream_targets.push(suffix.to_owned());
                                }
                            }
                            #[cfg(feature = "datagram")]
                            if let Some(entry) = tables.remove_datagram_target(suffix) {
                                close_muxes.push(entry.mux_link);
                                dropped_guards.extend(entry.guards);
                                dropped_guards.extend(entry.lease_guards);
                                datagram_targets.push(suffix.to_owned());
                            }
                        }
                    }
                }
                Revocation::All => {
                    #[cfg(feature = "stream")]
                    for (k, mut entry) in tables.clear_all_stream_targets() {
                        for s in entry.standbys.drain(..) {
                            dropped_slots.push(s);
                        }
                        if entry.had_live_standby {
                            stream_targets.push(k);
                        }
                    }
                    #[cfg(feature = "datagram")]
                    {
                        let keys: Vec<String> = tables.datagram_targets.keys().cloned().collect();
                        for k in keys {
                            if let Some(entry) = tables.remove_datagram_target(&k) {
                                close_muxes.push(entry.mux_link);
                                dropped_guards.extend(entry.guards);
                                dropped_guards.extend(entry.lease_guards);
                                datagram_targets.push(k);
                            }
                        }
                    }
                }
                Revocation::Endpoint(_) => {}
            }

            self.sync_gauges_locked(&tables);
            PendingCleanup {
                stream_revokers: tables.stream_revokers.clone(),
                stream_targets,
                datagram_revokers: tables.datagram_revokers.clone(),
                datagram_targets,
                #[cfg(feature = "stream")]
                dropped_slots,
                #[cfg(feature = "datagram")]
                close_muxes,
                dropped_guards,
                metrics: Arc::clone(&self.metrics),
            }
        };
        cleanup.execute();
    }

    fn sweep_expired(&self, now: MonotonicTime) {
        let _ = self.load_tracker.is_under_load(
            self.pending_regs.load(Ordering::Acquire),
            self.config.max_pending_regs,
            now,
        );
        let cleanup = {
            let mut tables = self.tables.lock();
            #[cfg(feature = "stream")]
            let mut dropped_slots = Vec::new();
            #[cfg(feature = "datagram")]
            let mut close_muxes = Vec::new();
            #[cfg(feature = "datagram")]
            let mut dropped_guards = Vec::new();
            #[cfg(not(feature = "datagram"))]
            let dropped_guards = Vec::new();
            #[cfg(feature = "stream")]
            let mut stream_targets = Vec::new();
            #[cfg(not(feature = "stream"))]
            let stream_targets = Vec::new();
            #[cfg(feature = "datagram")]
            let mut datagram_targets = Vec::new();
            #[cfg(not(feature = "datagram"))]
            let datagram_targets = Vec::new();

            #[cfg(feature = "stream")]
            {
                let mut expired_keys = Vec::new();
                for (target, entry) in &mut tables.stream_targets {
                    let mut i = 0;
                    while i < entry.standbys.len() {
                        if now >= entry.standbys[i].expires_at {
                            if let Some(slot) = entry.standbys.remove(i) {
                                dropped_slots.push(slot);
                            }
                        } else {
                            i += 1;
                        }
                    }
                    if entry.standbys.is_empty()
                        && entry.pending_reservations == 0
                        && now >= entry.presence_expires_at
                    {
                        expired_keys.push(target.clone());
                    }
                }
                for target in expired_keys {
                    if let Some(entry) = tables.remove_stream_target(&target) {
                        if entry.had_live_standby {
                            stream_targets.push(target);
                        }
                    }
                }
            }

            #[cfg(feature = "datagram")]
            {
                let expired_dg: Vec<String> = tables
                    .datagram_targets
                    .iter()
                    .filter(|(_, e)| now >= e.lease_expires_at)
                    .map(|(k, _)| k.clone())
                    .collect();
                for target in expired_dg {
                    if let Some(entry) = tables.remove_datagram_target(&target) {
                        close_muxes.push(entry.mux_link);
                        dropped_guards.extend(entry.guards);
                        dropped_guards.extend(entry.lease_guards);
                        datagram_targets.push(target);
                    }
                }
            }

            self.sync_gauges_locked(&tables);
            PendingCleanup {
                stream_revokers: tables.stream_revokers.clone(),
                stream_targets,
                datagram_revokers: tables.datagram_revokers.clone(),
                datagram_targets,
                #[cfg(feature = "stream")]
                dropped_slots,
                #[cfg(feature = "datagram")]
                close_muxes,
                dropped_guards,
                metrics: Arc::clone(&self.metrics),
            }
        };
        cleanup.execute();
    }

    fn spawn_revocation_listener(self: &Arc<Self>, mut rx: RevocationReceiver) {
        let weak = Arc::downgrade(self);
        self.runtime.spawner.spawn(Box::pin(async move {
            loop {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if inner.shutdown.is_triggered() {
                    break;
                }
                match crate::sync::race2(inner.shutdown.wait(), rx.recv()).await {
                    crate::sync::Either::Left(()) => break,
                    crate::sync::Either::Right(Ok(rev)) => inner.handle_revocation(rev),
                    crate::sync::Either::Right(Err(RevocationRecvError::Lagged(_))) => {
                        inner.handle_revocation(Revocation::All);
                    }
                    crate::sync::Either::Right(Err(RevocationRecvError::Closed)) => break,
                }
            }
        }));
    }

    fn spawn_sweep_loop(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let interval = self.config.sweep_interval;
        self.runtime.spawner.spawn(Box::pin(async move {
            loop {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let clock = Arc::clone(&inner.runtime.clock);
                if sleep_or_shutdown(clock.as_ref(), interval, &inner.shutdown).await {
                    break;
                }
                inner.sweep_expired(clock.now());
            }
        }));
    }
}

/// Builder for [`RelayServer`].
pub struct RelayServerBuilder {
    keypair: RelayKeypair,
    psk_provider: Arc<dyn PskProvider>,
    runtime: Runtime,
    authorizer: Arc<dyn Authorizer>,
    config: RelayServerConfig,
    pad_policy: Option<Arc<dyn PadPolicy>>,
}

impl RelayServerBuilder {
    /// Creates a new [`RelayServerBuilder`] failing closed by default (`DenyAllAuthorizer`, `NoPsk`).
    #[must_use]
    pub fn new(keypair: RelayKeypair, runtime: Runtime) -> Self {
        Self {
            keypair,
            psk_provider: Arc::new(NoPsk),
            runtime,
            authorizer: Arc::new(DenyAllAuthorizer),
            config: RelayServerConfig::default(),
            pad_policy: None,
        }
    }

    /// Installs the pairwise [`PskProvider`] for `Noise_IKpsk1` (v2) registration handshakes.
    #[must_use]
    pub fn with_psk_provider(mut self, psk_provider: Arc<dyn PskProvider>) -> Self {
        self.psk_provider = psk_provider;
        self
    }

    /// Installs the mandatory separate registration [`Authorizer`].
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: Arc<dyn Authorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    /// Sets the server [`RelayServerConfig`].
    #[must_use]
    pub fn with_config(mut self, config: RelayServerConfig) -> Self {
        self.config = config;
        self
    }

    /// Configures an optional [`PadPolicy`] enabling `EXT_PAD (0xFE)` padding on outbound passive
    /// relay control frames (default: `None`, zero padding, 100% backwards-compatible).
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Builds and starts background revocation and sweep tasks on `runtime.spawner`.
    pub fn build(self) -> Result<Arc<RelayServer>, RelayError> {
        let srv = RelayServer::new(
            self.keypair,
            self.psk_provider,
            self.runtime,
            self.authorizer,
            self.config,
        )?;
        if let Some(policy) = self.pad_policy {
            srv.set_pad_policy(Some(policy));
        }
        Ok(srv)
    }
}

/// RAII handle holding Scope publication guards created by [`RelayServer::publish_on_scope`].
pub struct RelayPublishGuards {
    #[cfg(feature = "stream")]
    _stream_guard: confluence_core::PublishGuard,
    #[cfg(feature = "datagram")]
    _datagram_guard: confluence_core::PublishGuard,
}

/// Zero-dialing blind passive relay server.
///
/// Accepts inbound passive client registrations/links, authenticates PoP ownership + a dedicated
/// registration [`Authorizer`], and exposes presences solely via Seam 4 transit handlers.
pub struct RelayServer {
    inner: Arc<RelayInner>,
}

impl RelayServer {
    /// Returns a [`RelayServerBuilder`] failing closed with `DenyAllAuthorizer` by default.
    #[must_use]
    pub fn builder(keypair: RelayKeypair, runtime: Runtime) -> RelayServerBuilder {
        RelayServerBuilder::new(keypair, runtime)
    }

    /// Constructs a new [`RelayServer`] with an explicit pairwise [`PskProvider`] and registration
    /// [`Authorizer`].
    pub fn new(
        keypair: RelayKeypair,
        psk_provider: Arc<dyn PskProvider>,
        runtime: Runtime,
        authorizer: Arc<dyn Authorizer>,
        config: RelayServerConfig,
    ) -> Result<Arc<Self>, RelayError> {
        let config = config.validated()?;
        let now = runtime.clock.now();
        let replay = RelayReplay::new(Duration::from_millis(config.replay_window_ms));
        #[cfg(feature = "datagram")]
        let cookie_protector =
            RelayCookieProtector::new(&keypair, config.cookie_rotation_interval, now);
        let load_tracker = Arc::new(RelayLoadTracker::new(config.under_load_override, now));

        let rev_streams = authorizer.revocation_streams();
        let inner = Arc::new(RelayInner {
            keypair,
            psk_provider,
            runtime,
            authorizer,
            load_tracker,
            config,
            reg_pub_id: PublicationId::next(),
            replay,
            #[cfg(feature = "datagram")]
            cookie_protector,
            tables: Mutex::new(RelayTables::new()),
            metrics: Arc::new(ServerMetrics::default()),
            pending_regs: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "stream")]
            next_id: AtomicU64::new(1),
            ext_pad: Mutex::new(None),
            shutdown: NotifyFlag::new(),
        });

        for rx in rev_streams {
            inner.spawn_revocation_listener(rx);
        }
        inner.spawn_sweep_loop();

        Ok(Arc::new(Self { inner }))
    }

    /// Returns the relay server's public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.inner.keypair.public_key()
    }

    /// Returns the relay server's `ScopeKid`.
    #[must_use]
    pub fn scope_kid(&self) -> confluence_core::ScopeKid {
        self.inner.keypair.scope_kid()
    }

    /// Returns a lock-free telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> RelayServiceStats {
        self.inner.metrics.snapshot()
    }

    /// Overrides flood-cookie challenge load mode (`Some(true)` forces cookies, `None` auto).
    pub fn set_under_load(&self, override_load: Option<bool>) {
        self.inner.load_tracker.set_override(override_load);
    }

    /// Configures or clears the optional [`PadPolicy`] controlling `EXT_PAD (0xFE)` padding on
    /// outbound passive relay control frames.
    pub fn set_pad_policy(&self, policy: Option<Arc<dyn PadPolicy>>) {
        *self.inner.ext_pad.lock() = policy.map(|p| Arc::new(ExtPadPolicy::new(p)));
    }

    /// Returns the currently configured control-frame [`PadPolicy`], if any.
    #[must_use]
    pub fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.inner
            .ext_pad
            .lock()
            .as_ref()
            .map(|ext| Arc::clone(ext.policy()))
    }

    /// Attaches an external revocation receiver to the relay registration registry.
    pub fn add_revocation_stream(&self, rx: RevocationReceiver) {
        self.inner.spawn_revocation_listener(rx);
    }

    /// Binds a Core [`TransitRevoker`] for Stream-plane presence evictions.
    pub fn bind_stream_revoker(&self, revoker: TransitRevoker) {
        let mut tables = self.inner.tables.lock();
        if tables.stream_revokers.len() < MAX_BOUND_REVOKERS_PER_PLANE {
            tables.stream_revokers.push(revoker);
        }
    }

    /// Binds a Core [`TransitRevoker`] for Datagram-plane presence evictions.
    pub fn bind_datagram_revoker(&self, revoker: TransitRevoker) {
        let mut tables = self.inner.tables.lock();
        if tables.datagram_revokers.len() < MAX_BOUND_REVOKERS_PER_PLANE {
            tables.datagram_revokers.push(revoker);
        }
    }

    /// Publishes passive relay prefix transit handlers onto `scope` using `config.transit_prefix`
    /// and automatically binds their [`TransitRevoker`] handles.
    pub fn publish_on_scope(&self, scope: &ScopeInstance) -> Result<RelayPublishGuards, CoreError> {
        let prefix = &self.inner.config.transit_prefix;
        #[cfg(feature = "stream")]
        let stream_guard = {
            let g = scope.publish_stream_transit_prefix(prefix, self.stream_transit_handler())?;
            if let Some(rev) = g.revoker() {
                self.bind_stream_revoker(rev);
            }
            g
        };
        #[cfg(feature = "datagram")]
        let datagram_guard = {
            let g =
                scope.publish_datagram_transit_prefix(prefix, self.datagram_transit_handler())?;
            if let Some(rev) = g.revoker() {
                self.bind_datagram_revoker(rev);
            }
            g
        };
        #[cfg(not(any(feature = "stream", feature = "datagram")))]
        let _ = (scope, prefix);

        Ok(RelayPublishGuards {
            #[cfg(feature = "stream")]
            _stream_guard: stream_guard,
            #[cfg(feature = "datagram")]
            _datagram_guard: datagram_guard,
        })
    }

    /// Shuts down the relay server, closing all pooled standby streams and datagram links and
    /// invoking all bound [`TransitRevoker`]s.
    pub fn shutdown(&self) {
        self.inner.shutdown.trigger();
        self.inner.handle_revocation(Revocation::All);
    }

    // -----------------------------------------------------------------------
    // Stream Plane API (`feature = "stream"`)
    // -----------------------------------------------------------------------

    /// Returns a Seam 4 [`StreamTransitHandler`] dispatching into this relay's standby pool.
    #[cfg(feature = "stream")]
    #[must_use]
    pub fn stream_transit_handler(&self) -> Arc<PassiveStreamTransit> {
        Arc::new(PassiveStreamTransit {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Accepts a single inbound passive client stream (`RELAY_STREAM_CLAIM 0x07`, `0x01`, `0x03`,
    /// or `RELAY_DEREGISTER 0x06`).
    #[cfg(feature = "stream")]
    pub fn accept_stream<S: IntoStreamHalves>(&self, stream: S) {
        if self.inner.shutdown.is_triggered() {
            return;
        }
        let Some(permit) = PendingRegPermit::try_acquire(
            &self.inner.pending_regs,
            self.inner.config.max_pending_regs,
            &self.inner.load_tracker,
            &self.inner.runtime.clock,
        ) else {
            self.inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let inner = Arc::clone(&self.inner);
        let boxed = BoxedStream::from_stream(stream);
        self.inner.runtime.spawner.spawn(Box::pin(async move {
            let _permit = permit;
            handle_inbound_stream(inner, boxed).await;
        }));
    }

    /// Serves a Seam 1 [`StreamListener`] until shutdown or terminal listener failure.
    #[cfg(feature = "stream")]
    pub async fn serve_stream_listener<L: StreamListener>(&self, listener: L) -> CoreError {
        loop {
            if self.inner.shutdown.is_triggered() {
                return CoreError::Closed;
            }
            match crate::sync::race2(self.inner.shutdown.wait(), listener.accept()).await {
                crate::sync::Either::Left(()) => return CoreError::Closed,
                crate::sync::Either::Right(Ok(stream)) => self.accept_stream(stream),
                crate::sync::Either::Right(Err(err)) => return err,
            }
        }
    }

    /// Returns the passive relay stream opcodes (`RELAY_HELLO`, `RELAY_REGISTER`,
    /// `RELAY_STREAM_CLAIM`, `RELAY_DEREGISTER`).
    #[cfg(feature = "stream")]
    #[must_use]
    pub const fn non_core_stream_bytes() -> &'static [u8] {
        &[
            crate::wire::RELAY_HELLO,
            crate::wire::RELAY_REGISTER,
            RELAY_STREAM_CLAIM,
            RELAY_DEREGISTER,
        ]
    }

    /// Registers passive relay `0xFF` extension stream routes on a [`SharedStreamDemuxListener`],
    /// returning the [`StreamSubListener`] feeding [`Self::serve_stream_listener`].
    #[cfg(all(feature = "net", feature = "stream"))]
    pub fn non_core_stream_route<L: CoreStreamListener>(
        &self,
        demux: &SharedStreamDemuxListener<L>,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        demux.register_extension_ops_route(
            crate::wire::RELAY_EXTENSION,
            Self::non_core_stream_bytes(),
        )
    }

    /// Registers passive relay stream routes on `demux` and spawns [`Self::serve_stream_listener`]
    /// on the relay's `TaskSpawner`.
    #[cfg(all(feature = "net", feature = "stream"))]
    pub fn attach_stream_demux<L: CoreStreamListener>(
        &self,
        demux: &SharedStreamDemuxListener<L>,
    ) -> Result<(), CoreError> {
        let sub = self.non_core_stream_route(demux)?;
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawner.spawn(Box::pin(async move {
            let srv = RelayServer { inner };
            let _ = srv.serve_stream_listener(sub).await;
        }));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Datagram Plane API (`feature = "datagram"`)
    // -----------------------------------------------------------------------

    /// Returns a Seam 4 [`DatagramTransitHandler`] dispatching into bound passive datagram links.
    #[cfg(feature = "datagram")]
    #[must_use]
    pub fn datagram_transit_handler(&self) -> Arc<PassiveDatagramTransit> {
        Arc::new(PassiveDatagramTransit {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Zero-allocation stack precheck for datagram registration frames (`0x01` / `0x03`).
    #[cfg(feature = "datagram")]
    #[must_use]
    pub fn precheck_datagram_reg(&self, wire: &[u8]) -> bool {
        crate::wire::precheck_datagram_reg(wire, self.inner.keypair.mac1_key())
    }

    /// Attaches an inbound Seam 1 [`DatagramLink`] (e.g., `MemoryDatagramCarrier` or custom link)
    /// and pumps relay control + forwarded datagrams on `runtime.spawner`.
    #[cfg(feature = "datagram")]
    pub fn attach_datagram_link<L: DatagramLink>(&self, link: L) {
        let link: Arc<dyn DatagramLink> = Arc::new(link);
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawner.spawn(Box::pin(async move {
            run_datagram_link_pump(inner, link).await;
        }));
    }

    /// Serves a Seam 1 [`DatagramListener`] until shutdown or terminal listener failure.
    #[cfg(feature = "datagram")]
    pub async fn serve_datagram_listener<L: DatagramListener>(&self, listener: L) -> CoreError {
        loop {
            if self.inner.shutdown.is_triggered() {
                return CoreError::Closed;
            }
            match crate::sync::race2(self.inner.shutdown.wait(), listener.accept_link()).await {
                crate::sync::Either::Left(()) => return CoreError::Closed,
                crate::sync::Either::Right(Ok(link)) => self.attach_datagram_link(link),
                crate::sync::Either::Right(Err(err)) => return err,
            }
        }
    }

    /// Returns a [`NonCoreDatagramHandler`] plugging passive relay datagram control and
    /// `0x0A` forwarding cleanly into [`UdpSocketMux`].
    #[cfg(all(feature = "net", feature = "datagram"))]
    #[must_use]
    pub fn non_core_datagram_handler(&self) -> Arc<dyn NonCoreDatagramHandler> {
        Arc::new(RelayUdpNonCoreHandler {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Registers the passive relay `0xFF` extension handler on a shared [`UdpSocketMux`].
    #[cfg(all(feature = "net", feature = "datagram"))]
    pub fn attach_udp_mux(&self, mux: &UdpSocketMux) -> Result<(), CoreError> {
        mux.register_extension_handler(
            crate::wire::RELAY_EXTENSION,
            self.non_core_datagram_handler(),
        )
        .map(|_| ())
    }
}

impl fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayServer")
            .field("public_key", &self.inner.keypair.public_key())
            .field("scope_kid", &self.inner.keypair.scope_kid())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Stream Plane Implementation
// ---------------------------------------------------------------------------

#[cfg(feature = "stream")]
/// Seam 4 [`StreamTransitHandler`] backed by [`RelayServer`]'s passive standby stream pool.
pub struct PassiveStreamTransit {
    inner: Arc<RelayInner>,
}

#[cfg(feature = "stream")]
impl StreamTransitHandler for PassiveStreamTransit {
    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            loop {
                if self.inner.shutdown.is_triggered() {
                    return Err(CoreError::Closed);
                }
                let (chosen, expired_slots) = {
                    let mut tables = self.inner.tables.lock();
                    let Some(entry) = tables.stream_targets.get_mut(target) else {
                        return Err(CoreError::TargetUnreachable);
                    };
                    let now = self.inner.runtime.clock.now();
                    let mut chosen: Option<StandbySlot> = None;
                    let mut expired_slots = Vec::new();
                    while let Some(slot) = entry.standbys.pop_front() {
                        if now < slot.expires_at {
                            chosen = Some(slot);
                            break;
                        }
                        expired_slots.push(slot);
                    }
                    self.inner.sync_gauges_locked(&tables);
                    (chosen, expired_slots)
                };
                // Drop any expired standby slots (and their SessionGuards) strictly outside locks.
                drop(expired_slots);

                // Never remove `StreamTargetEntry` or revoke active sessions merely because the
                // idle standby pool is temporarily empty; presence expiry/deregister/revocation
                // govern target revocation.
                let Some(mut slot) = chosen else {
                    return Err(CoreError::TargetUnreachable);
                };

                let Some(claim_tx) = slot.claim_tx.take() else {
                    continue;
                };
                let (read_tx, read_rx) = oneshot();
                if claim_tx.send(read_tx).is_err() {
                    continue;
                }
                let Some((read, pad_consumed)) = read_rx.recv().await else {
                    continue;
                };

                let mac = compute_stream_activate_mac(
                    &slot.wake_key,
                    &slot.claim_nonce,
                    target.as_bytes(),
                );
                let wake_frame = encode_stream_activate(&mac);
                let deadline = self
                    .inner
                    .runtime
                    .clock
                    .now()
                    .saturating_add(self.inner.config.reg_timeout);
                if write_padded_stream_control(
                    &self.inner,
                    &mut *slot.write,
                    PadFrameKind::HopControl,
                    &wake_frame,
                    deadline,
                )
                .await
                .is_err()
                {
                    continue;
                }

                self.inner
                    .metrics
                    .stream_wakes_total
                    .fetch_add(1, Ordering::Relaxed);

                // Note: `slot.guards` drop once stream activates while Core's own Scope transit
                // SessionAuth/guards enforce active transit policy.
                drop(slot.guards);

                let wrapped_read: Box<dyn StreamRead> =
                    Box::new(OneShotExtPadStripRead::new(read, pad_consumed));
                return Ok(BoxedStream::from_parts(
                    slot.caps,
                    slot.source_tag,
                    wrapped_read,
                    slot.write,
                )
                .with_pad_policy(slot.pad_policy));
            }
        })
    }
}

#[cfg(feature = "stream")]
async fn write_padded_stream_control(
    inner: &RelayInner,
    write: &mut dyn StreamWrite,
    kind: PadFrameKind,
    raw: &[u8],
    deadline: MonotonicTime,
) -> Result<(), RelayError> {
    let ext_pad = inner.ext_pad.lock().clone();
    let pad_len = ext_pad
        .as_ref()
        .and_then(|ext| ext.next_stream_pad_len(kind, raw.len()));
    if let Some(pad_len) = pad_len {
        let mut buf = Vec::with_capacity(raw.len() + EXT_PAD_HEADER_LEN + pad_len);
        buf.extend_from_slice(raw);
        append_ext_pad_frame(&mut buf, pad_len).map_err(RelayError::Core)?;
        write_all_flush_deadline_or_shutdown(
            write,
            &buf,
            inner.runtime.clock.as_ref(),
            deadline,
            &inner.shutdown,
        )
        .await
    } else {
        write_all_flush_deadline_or_shutdown(
            write,
            raw,
            inner.runtime.clock.as_ref(),
            deadline,
            &inner.shutdown,
        )
        .await
    }
}

#[cfg(feature = "stream")]
fn handle_stream_deregister(inner: &Arc<RelayInner>, wire: &[u8]) -> bool {
    let Ok((token, mac)) = parse_deregister(wire) else {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let cleanup = {
        let mut tables = inner.tables.lock();
        let Some(target) = tables.stream_tokens.get(&token).cloned() else {
            return false;
        };
        let valid = tables.stream_targets.get(&target).is_some_and(|entry| {
            entry
                .unreg_tokens
                .iter()
                .find(|(t, _)| *t == token)
                .is_some_and(|(_, unreg_key)| verify_deregister_mac(unreg_key, token, &mac))
        });
        if !valid {
            inner
                .metrics
                .ownership_conflicts_total
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let Some(mut entry) = tables.remove_stream_target(&target) else {
            return false;
        };
        let dropped_slots: Vec<StandbySlot> = entry.standbys.drain(..).collect();
        let stream_targets = if entry.had_live_standby {
            vec![target]
        } else {
            Vec::new()
        };
        inner.sync_gauges_locked(&tables);
        PendingCleanup {
            stream_revokers: tables.stream_revokers.clone(),
            stream_targets,
            datagram_revokers: Vec::new(),
            datagram_targets: Vec::new(),
            dropped_slots,
            #[cfg(feature = "datagram")]
            close_muxes: Vec::new(),
            dropped_guards: Vec::new(),
            metrics: Arc::clone(&inner.metrics),
        }
    };
    cleanup.execute();
    true
}

#[cfg(feature = "stream")]
fn rollback_stream_reservation(
    inner: &Arc<RelayInner>,
    target: &str,
    owner: PublicKey,
    evicted_slot: Option<StandbySlot>,
) -> Option<StandbySlot> {
    let mut tables = inner.tables.lock();
    let mut leftover = evicted_slot;
    if let Some(existing) = tables.stream_targets.get_mut(target) {
        if existing.owner == owner {
            existing.pending_reservations = existing.pending_reservations.saturating_sub(1);
            if let Some(evicted) = leftover.take() {
                existing.standbys.push_front(evicted);
            }
            if existing.standbys.is_empty()
                && existing.pending_reservations == 0
                && !existing.had_live_standby
            {
                let _ = tables.remove_stream_target(target);
            }
        }
    }
    inner.sync_gauges_locked(&tables);
    leftover
}

#[cfg(feature = "stream")]
async fn handle_inbound_stream(inner: Arc<RelayInner>, stream: BoxedStream) {
    let caps = stream.caps();
    let source_tag = stream.source_tag();
    let pad_policy = stream.pad_policy();
    let (mut read, mut write) = stream.into_halves();
    let deadline = inner
        .runtime
        .clock
        .now()
        .saturating_add(inner.config.reg_timeout);

    let mut hdr = [0u8; 3];
    if read_exact_deadline_or_shutdown(
        &mut *read,
        &mut hdr,
        inner.runtime.clock.as_ref(),
        deadline,
        &inner.shutdown,
    )
    .await
    .is_err()
    {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let op = hdr[0];
    if op == RELAY_DEREGISTER {
        let mut frame = [0u8; RELAY_DEREGISTER_LEN];
        frame[..3].copy_from_slice(&hdr);
        if read_exact_deadline_or_shutdown(
            &mut *read,
            &mut frame[3..],
            inner.runtime.clock.as_ref(),
            deadline,
            &inner.shutdown,
        )
        .await
        .is_ok()
        {
            let _ = handle_stream_deregister(&inner, &frame);
        } else {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    if !is_relay_stream_reg_opcode(op) {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let frame_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
    if !(RELAY_ST_FRAME_MIN..=RELAY_ST_FRAME_MAX).contains(&frame_len) {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let mut body = vec![0u8; frame_len];
    if read_exact_deadline_or_shutdown(
        &mut *read,
        &mut body,
        inner.runtime.clock.as_ref(),
        deadline,
        &inner.shutdown,
    )
    .await
    .is_err()
    {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let flags = body[0];
    let mac1_off = body.len() - confluence_core::constants::MAC_LEN;
    let msg1 = &body[1..mac1_off];
    let sent_mac1: &[u8; confluence_core::constants::MAC_LEN] = match body[mac1_off..].try_into() {
        Ok(m) => m,
        Err(_) => {
            inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let mut mac1_input = Vec::with_capacity(2 + msg1.len());
    mac1_input.push(op);
    mac1_input.push(flags);
    mac1_input.extend_from_slice(msg1);
    if !verify_mac1_with_key(inner.keypair.mac1_key(), &mac1_input, sent_mac1) {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let Ok((responder, pop, e_i, pt_bytes)) =
        RelayNoiseResponder::open_msg1(&inner.keypair, &*inner.psk_provider, msg1)
    else {
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    let Ok(pt) = decode_reg_plaintext(&pt_bytes) else {
        let _ = send_stream_err(
            &inner,
            responder,
            &mut *write,
            &RelayError::Malformed,
            deadline,
        )
        .await;
        return;
    };

    if pt.plane != Plane::Stream {
        let _ = send_stream_err(
            &inner,
            responder,
            &mut *write,
            &RelayError::Malformed,
            deadline,
        )
        .await;
        return;
    }

    if inner
        .config
        .transit_prefix
        .len()
        .saturating_add(pt.target.as_str().len())
        > NAME_MAX_LEN
    {
        let _ = send_stream_err(
            &inner,
            responder,
            &mut *write,
            &RelayError::Malformed,
            deadline,
        )
        .await;
        return;
    }

    if !check_wall_clock_freshness(
        inner.runtime.wall_time_ms(),
        pt.timestamp_ms,
        inner.config.clock_skew_ms,
    ) {
        let _ = send_stream_err(
            &inner,
            responder,
            &mut *write,
            &RelayError::ClockSkew,
            deadline,
        )
        .await;
        return;
    }

    let now = inner.runtime.clock.now();
    if !inner.replay.check_and_insert(&e_i, now) {
        let _ = send_stream_err(
            &inner,
            responder,
            &mut *write,
            &RelayError::Replay,
            deadline,
        )
        .await;
        return;
    }

    let target = pt.target.as_str().to_owned();
    if let Err(err) = inner.validate_pop_target(&pop, &target) {
        let _ = send_stream_err(&inner, responder, &mut *write, &err, deadline).await;
        return;
    }

    // Pre-check ownership & capacity before invoking authorizer.
    let probe_only = (pt.flags & RELAY_FLAG_PROBE_ONLY) != 0;
    let replace = (pt.flags & RELAY_FLAG_REPLACE) != 0;
    {
        let pre_err = {
            let tables = inner.tables.lock();
            if inner.shutdown.is_triggered() {
                Some(RelayError::Closed)
            } else if let Some(existing) = tables.stream_targets.get(&target) {
                if existing.owner != pop.peer_public_key {
                    Some(RelayError::OwnershipConflict)
                } else if !probe_only {
                    let occupied = existing
                        .standbys
                        .len()
                        .saturating_add(existing.pending_reservations);
                    if occupied >= inner.config.max_standby_per_target
                        && (!replace || existing.standbys.is_empty())
                    {
                        Some(RelayError::Busy)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else if !probe_only && tables.stream_targets.len() >= inner.config.max_targets {
                Some(RelayError::Busy)
            } else {
                None
            }
        };
        if let Some(err) = pre_err {
            if err == RelayError::OwnershipConflict {
                inner
                    .metrics
                    .ownership_conflicts_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            if err == RelayError::Closed {
                inner
                    .metrics
                    .stream_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                let _ = send_stream_err(&inner, responder, &mut *write, &err, deadline).await;
            }
            return;
        }
    }

    let lease = match inner
        .authorize_registration(
            &pop,
            &target,
            Plane::Stream,
            pt.credential.as_bytes(),
            false,
            SessionId::next(),
        )
        .await
    {
        Ok(lease) => lease,
        Err(err) => {
            if err == RelayError::Closed {
                inner
                    .metrics
                    .stream_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                let _ = send_stream_err(&inner, responder, &mut *write, &err, deadline).await;
            }
            return;
        }
    };

    let ttl = lease.ttl.min(inner.config.max_lease_ttl);
    let ttl_ms = ttl.as_millis().min(u128::from(u64::MAX)) as u64;
    let session_token = if probe_only { 0 } else { inner.allocate_id() };

    if probe_only {
        if inner.shutdown.is_triggered() {
            drop(lease);
            inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok((ok_wire, _)) = responder.seal_ok_reply(RegisterOkPayload {
            lease_ttl_ms: ttl_ms,
            session_token: 0,
            binding_id: 0,
        }) else {
            drop(lease);
            inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if write_padded_stream_control(&inner, &mut *write, PadFrameKind::Setup, &ok_wire, deadline)
            .await
            .is_ok()
        {
            inner
                .metrics
                .stream_regs_accepted_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
        }
        drop(lease);
        return;
    }

    // Phase 1: Atomically reserve ownership and standby capacity BEFORE writing RELAY_REGISTER_OK
    // so concurrent racers never receive a false-positive OK followed by silent TCP close.
    let expires_at = inner.runtime.clock.now().saturating_add(ttl);
    let reserve_res: Result<Option<StandbySlot>, RelayError> = {
        let mut tables = inner.tables.lock();
        if inner.shutdown.is_triggered() {
            Err(RelayError::Closed)
        } else if let Some(existing) = tables.stream_targets.get_mut(&target) {
            if existing.owner != pop.peer_public_key {
                Err(RelayError::OwnershipConflict)
            } else {
                let occupied = existing
                    .standbys
                    .len()
                    .saturating_add(existing.pending_reservations);
                if occupied >= inner.config.max_standby_per_target {
                    if replace && !existing.standbys.is_empty() {
                        let evicted = existing.standbys.pop_front();
                        existing.pending_reservations =
                            existing.pending_reservations.saturating_add(1);
                        inner.sync_gauges_locked(&tables);
                        Ok(evicted)
                    } else {
                        Err(RelayError::Busy)
                    }
                } else {
                    existing.pending_reservations = existing.pending_reservations.saturating_add(1);
                    inner.sync_gauges_locked(&tables);
                    Ok(None)
                }
            }
        } else if tables.stream_targets.len() >= inner.config.max_targets {
            Err(RelayError::Busy)
        } else {
            tables.stream_targets.insert(
                target.clone(),
                StreamTargetEntry {
                    owner: pop.peer_public_key,
                    standbys: VecDeque::new(),
                    pending_reservations: 1,
                    had_live_standby: false,
                    presence_expires_at: expires_at,
                    unreg_tokens: VecDeque::new(),
                },
            );
            inner.sync_gauges_locked(&tables);
            Ok(None)
        }
    };

    let evicted_slot = match reserve_res {
        Ok(evicted) => evicted,
        Err(err) => {
            drop(lease);
            if err == RelayError::OwnershipConflict {
                inner
                    .metrics
                    .ownership_conflicts_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            if err == RelayError::Closed {
                inner
                    .metrics
                    .stream_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                let _ = send_stream_err(&inner, responder, &mut *write, &err, deadline).await;
            }
            return;
        }
    };

    let Ok((ok_wire, keys)) = responder.seal_ok_reply(RegisterOkPayload {
        lease_ttl_ms: ttl_ms,
        session_token,
        binding_id: 0,
    }) else {
        let leftover =
            rollback_stream_reservation(&inner, &target, pop.peer_public_key, evicted_slot);
        drop(leftover);
        drop(lease);
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    if write_padded_stream_control(&inner, &mut *write, PadFrameKind::Setup, &ok_wire, deadline)
        .await
        .is_err()
    {
        let leftover =
            rollback_stream_reservation(&inner, &target, pop.peer_public_key, evicted_slot);
        drop(leftover);
        drop(lease);
        inner
            .metrics
            .stream_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    // Phase 2: Commit the reserved standby slot into the pool.
    let (claim_tx, claim_rx) = oneshot();
    let slot_id = inner.allocate_id();
    let mut all_guards = lease.guards;
    all_guards.extend(lease.lease_guards);

    let slot = StandbySlot {
        id: slot_id,
        claim_nonce: pt.claim_nonce,
        wake_key: Zeroizing::new(*keys.wake_key),
        caps,
        source_tag,
        pad_policy,
        write,
        claim_tx: Some(claim_tx),
        expires_at,
        guards: all_guards,
    };
    let unreg_key = Zeroizing::new(*keys.unreg_key);

    let commit_res: Result<(), StandbySlot> = {
        let mut tables = inner.tables.lock();
        if inner.shutdown.is_triggered() {
            Err(slot)
        } else if let Some(existing) = tables.stream_targets.get_mut(&target) {
            if existing.owner != pop.peer_public_key || existing.pending_reservations == 0 {
                Err(slot)
            } else {
                existing.pending_reservations -= 1;
                existing.standbys.push_back(slot);
                existing.had_live_standby = true;
                if expires_at > existing.presence_expires_at {
                    existing.presence_expires_at = expires_at;
                }
                let max_tokens = inner.config.max_standby_per_target.saturating_add(4);
                let mut evicted_tokens = Vec::new();
                while existing.unreg_tokens.len() >= max_tokens {
                    if let Some((old_tok, _)) = existing.unreg_tokens.pop_front() {
                        evicted_tokens.push(old_tok);
                    }
                }
                existing.unreg_tokens.push_back((session_token, unreg_key));
                for old_tok in evicted_tokens {
                    tables.stream_tokens.remove(&old_tok);
                }
                tables.stream_tokens.insert(session_token, target.clone());
                inner.sync_gauges_locked(&tables);
                Ok(())
            }
        } else {
            // Target was revoked concurrently while RELAY_REGISTER_OK was flushing.
            Err(slot)
        }
    };

    // Drop any evicted slot strictly outside locks.
    drop(evicted_slot);

    match commit_res {
        Ok(()) => {
            inner
                .metrics
                .stream_regs_accepted_total
                .fetch_add(1, Ordering::Relaxed);
            spawn_standby_read_watcher(inner, target, slot_id, read, claim_rx);
        }
        Err(slot) => {
            drop(slot);
            inner
                .metrics
                .stream_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "stream")]
fn spawn_standby_read_watcher(
    inner: Arc<RelayInner>,
    target: String,
    slot_id: u64,
    mut read: Box<dyn StreamRead>,
    claim_rx: OneShotReceiver<ClaimReadReply>,
) {
    let spawner = Arc::clone(&inner.runtime.spawner);
    spawner.spawn(Box::pin(async move {
        if inner.shutdown.is_triggered() {
            return;
        }
        let mut consumed_pad = false;
        let mut claim_fut = core::pin::pin!(claim_rx.recv());
        loop {
            let mut byte = [0u8; 1];
            let outcome = crate::sync::race2(
                inner.shutdown.wait(),
                crate::sync::race2(claim_fut.as_mut(), read.read(&mut byte)),
            )
            .await;
            match outcome {
                crate::sync::Either::Left(()) => {
                    // Server shutdown triggered: exit watcher cleanly without leaking tasks.
                    return;
                }
                crate::sync::Either::Right(crate::sync::Either::Left(Some(reply_tx))) => {
                    let _ = reply_tx.send((read, consumed_pad));
                    return;
                }
                crate::sync::Either::Right(crate::sync::Either::Left(None)) => {
                    // Slot was dropped/evicted without claiming.
                    return;
                }
                crate::sync::Either::Right(crate::sync::Either::Right(Ok(1)))
                    if byte[0] == EXT_PAD_OPCODE && !consumed_pad =>
                {
                    // Drain at most ONE trailing `EXT_PAD (0xFE)` frame coalesced after
                    // `RELAY_STREAM_CLAIM` (`len <= MAX_EXT_PAD_LEN = 2048`), evicting immediately
                    // on timeout, oversized pad, or subsequent bytes.
                    let deadline = inner
                        .runtime
                        .clock
                        .now()
                        .saturating_add(inner.config.reg_timeout);
                    let mut len_buf = [0u8; 2];
                    let pad_ok = match read_exact_deadline_or_shutdown(
                        &mut *read,
                        &mut len_buf,
                        inner.runtime.clock.as_ref(),
                        deadline,
                        &inner.shutdown,
                    )
                    .await
                    {
                        Ok(()) => {
                            let pad_len = usize::from(u16::from_be_bytes(len_buf));
                            if pad_len > MAX_EXT_PAD_LEN {
                                false
                            } else {
                                drain_ext_pad_deadline_or_shutdown(
                                    &mut *read,
                                    pad_len,
                                    inner.runtime.clock.as_ref(),
                                    deadline,
                                    &inner.shutdown,
                                )
                                .await
                                .is_ok()
                            }
                        }
                        Err(_) => false,
                    };
                    if pad_ok {
                        consumed_pad = true;
                        continue;
                    }
                }
                crate::sync::Either::Right(crate::sync::Either::Right(Ok(1)))
                    if byte[0] == RELAY_DEREGISTER =>
                {
                    // Check for explicit authenticated RELAY_DEREGISTER on an idle standby stream.
                    let mut frame = [0u8; RELAY_DEREGISTER_LEN];
                    frame[0] = RELAY_DEREGISTER;
                    let deadline = inner
                        .runtime
                        .clock
                        .now()
                        .saturating_add(inner.config.reg_timeout);
                    if read_exact_deadline_or_shutdown(
                        &mut *read,
                        &mut frame[1..],
                        inner.runtime.clock.as_ref(),
                        deadline,
                        &inner.shutdown,
                    )
                    .await
                    .is_ok()
                        && handle_stream_deregister(&inner, &frame)
                    {
                        return;
                    }
                }
                crate::sync::Either::Right(crate::sync::Either::Right(_)) => {}
            }

            // Idle standby stream hit EOF, error, abusive pad, or unexpected pre-wake bytes:
            // evict ONLY this idle standby slot (dropping outside locks) without revoking active
            // Core sessions while the presence lease remains valid.
            let removed = {
                let mut tables = inner.tables.lock();
                let removed = tables.stream_targets.get_mut(&target).and_then(|entry| {
                    let pos = entry.standbys.iter().position(|s| s.id == slot_id)?;
                    entry.standbys.remove(pos)
                });
                inner.sync_gauges_locked(&tables);
                removed
            };
            drop(removed);
            return;
        }
    }));
}

#[cfg(feature = "stream")]
async fn send_stream_err(
    inner: &RelayInner,
    responder: RelayNoiseResponder,
    write: &mut dyn StreamWrite,
    err: &RelayError,
    deadline: MonotonicTime,
) {
    inner
        .metrics
        .stream_regs_rejected_total
        .fetch_add(1, Ordering::Relaxed);
    if let Ok(frame) = responder.seal_err_reply(err) {
        let _ =
            write_padded_stream_control(inner, write, PadFrameKind::Setup, &frame, deadline).await;
    }
}

// ---------------------------------------------------------------------------
// Datagram Plane Implementation (`feature = "datagram"`)
// ---------------------------------------------------------------------------

#[cfg(feature = "datagram")]
/// Seam 4 [`DatagramTransitHandler`] backed by [`RelayServer`]'s passive datagram bindings.
pub struct PassiveDatagramTransit {
    inner: Arc<RelayInner>,
}

#[cfg(feature = "datagram")]
impl DatagramTransitHandler for PassiveDatagramTransit {
    fn caps(&self) -> ChannelCaps {
        let base = ChannelCaps::fixed(DATAGRAM_MTU, false);
        let overhead = self.inner.config.dg_mode.overhead_bytes();
        if overhead > 0 {
            base.with_overhead(overhead)
        } else {
            base
        }
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            if self.inner.shutdown.is_triggered() {
                return Err(CoreError::Closed);
            }
            let tables = self.inner.tables.lock();
            let entry = tables
                .datagram_targets
                .get(target)
                .ok_or(CoreError::TargetUnreachable)?;
            Ok(Arc::clone(&entry.mux_link) as Arc<dyn DatagramLink>)
        })
    }
}

#[cfg(all(feature = "net", feature = "datagram"))]
struct RelayUdpNonCoreHandler {
    inner: Arc<RelayInner>,
}

#[cfg(all(feature = "net", feature = "datagram"))]
impl NonCoreDatagramHandler for RelayUdpNonCoreHandler {
    fn handle(&self, peer_addr: SocketAddr, payload: &[u8], reply: &UdpReplySocket) {
        let sink = DatagramReturnSink::Udp {
            reply: reply.clone(),
            addr: peer_addr,
        };
        handle_inbound_datagram_slice(&self.inner, sink, payload);
    }
}

#[cfg(feature = "datagram")]
async fn run_datagram_link_pump(inner: Arc<RelayInner>, link: Arc<dyn DatagramLink>) {
    let lid = link.link_id();
    loop {
        if inner.shutdown.is_triggered() {
            break;
        }
        match crate::sync::race2(inner.shutdown.wait(), link.recv()).await {
            crate::sync::Either::Left(()) => break,
            crate::sync::Either::Right(Ok(pkt)) => {
                let sink = DatagramReturnSink::Link(Arc::clone(&link));
                handle_inbound_datagram_packet(&inner, sink, pkt);
            }
            crate::sync::Either::Right(Err(_)) => {
                retire_datagram_endpoint(&inner, EndpointId::Link(lid));
                break;
            }
        }
    }
}

#[cfg(feature = "datagram")]
fn retire_datagram_endpoint(inner: &RelayInner, endpoint: EndpointId) {
    let cleanup = {
        let mut tables = inner.tables.lock();
        let targets: Vec<String> = tables
            .datagram_targets
            .iter()
            .filter(|(_, e)| e.endpoint == endpoint)
            .map(|(k, _)| k.clone())
            .collect();
        let mut close_muxes = Vec::new();
        let mut dropped_guards = Vec::new();
        let mut datagram_targets = Vec::new();
        for t in targets {
            if let Some(entry) = tables.remove_datagram_target(&t) {
                close_muxes.push(entry.mux_link);
                dropped_guards.extend(entry.guards);
                dropped_guards.extend(entry.lease_guards);
                datagram_targets.push(t);
            }
        }
        inner.sync_gauges_locked(&tables);
        PendingCleanup {
            stream_revokers: Vec::new(),
            stream_targets: Vec::new(),
            datagram_revokers: tables.datagram_revokers.clone(),
            datagram_targets,
            #[cfg(feature = "stream")]
            dropped_slots: Vec::new(),
            close_muxes,
            dropped_guards,
            metrics: Arc::clone(&inner.metrics),
        }
    };
    cleanup.execute();
}

#[cfg(feature = "datagram")]
fn handle_inbound_datagram_packet(
    inner: &Arc<RelayInner>,
    sink: DatagramReturnSink,
    mut pkt: PacketBuf,
) {
    let payload = pkt.payload();
    if payload.is_empty() {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    let b0 = payload[0];
    if b0 == EXT_PAD_OPCODE {
        if strip_ext_datagram_pad(&mut pkt, MAX_EXT_PAD_LEN).is_err() {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let unwrapped = pkt.payload();
        if matches!(
            unwrapped.first().copied(),
            Some(RELAY_HELLO | RELAY_REGISTER | RELAY_KEEPALIVE | RELAY_DEREGISTER | RELAY_DG_BIND)
        ) {
            handle_inbound_datagram_control_slice(inner, sink, unwrapped);
        } else {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    if b0 == RELAY_DG_FORWARD {
        let endpoint = sink.endpoint_id();
        let Ok(binding_id) = strip_dg_forward_header(&mut pkt) else {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mux = {
            let tables = inner.tables.lock();
            tables.bindings.get(&binding_id).and_then(|t| {
                let entry = tables.datagram_targets.get(t)?;
                if entry.endpoint == endpoint && entry.mode == RelayDgMode::Multiplexed {
                    Some(Arc::clone(&entry.mux_link))
                } else {
                    None
                }
            })
        };
        if let Some(mux) = mux {
            mux.push_rx(pkt);
        } else {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    if confluence_core::wire::outer::is_core(b0) {
        if inner.config.dg_mode == RelayDgMode::DirectZeroOverhead {
            if let Some(lid) = sink.endpoint_id().as_link_id() {
                let mux = {
                    let tables = inner.tables.lock();
                    tables.direct_links.get(&lid).and_then(|t| {
                        let entry = tables.datagram_targets.get(t)?;
                        if entry.mode == RelayDgMode::DirectZeroOverhead {
                            Some(Arc::clone(&entry.mux_link))
                        } else {
                            None
                        }
                    })
                };
                if let Some(mux) = mux {
                    mux.push_rx(pkt);
                    return;
                }
            }
        }
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    handle_inbound_datagram_slice(inner, sink, pkt.payload());
}

#[cfg(feature = "datagram")]
fn handle_inbound_datagram_control_slice(
    inner: &Arc<RelayInner>,
    sink: DatagramReturnSink,
    wire: &[u8],
) {
    match wire[0] {
        RELAY_HELLO | RELAY_REGISTER => handle_dg_reg(inner, sink, wire),
        RELAY_KEEPALIVE => handle_dg_keepalive(inner, sink, wire),
        RELAY_DEREGISTER => handle_dg_deregister(inner, wire),
        RELAY_DG_BIND => handle_dg_bind(inner, sink, wire),
        _ => {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "datagram")]
fn handle_inbound_datagram_slice(inner: &Arc<RelayInner>, sink: DatagramReturnSink, wire: &[u8]) {
    if wire.is_empty() {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    if wire[0] == EXT_PAD_OPCODE {
        let Ok((unwrapped, true)) = strip_ext_datagram_pad_slice(wire, MAX_EXT_PAD_LEN) else {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        handle_inbound_datagram_control_slice(inner, sink, unwrapped);
        return;
    }
    match wire[0] {
        RELAY_HELLO | RELAY_REGISTER => handle_dg_reg(inner, sink, wire),
        RELAY_KEEPALIVE => handle_dg_keepalive(inner, sink, wire),
        RELAY_DEREGISTER => handle_dg_deregister(inner, wire),
        RELAY_DG_BIND => handle_dg_bind(inner, sink, wire),
        RELAY_DG_FORWARD => {
            let Ok((binding_id, inner_slice)) = parse_dg_forward_slice(wire) else {
                inner
                    .metrics
                    .non_core_drops_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            let endpoint = sink.endpoint_id();
            let mux = {
                let tables = inner.tables.lock();
                tables.bindings.get(&binding_id).and_then(|t| {
                    let entry = tables.datagram_targets.get(t)?;
                    if entry.endpoint == endpoint && entry.mode == RelayDgMode::Multiplexed {
                        Some(Arc::clone(&entry.mux_link))
                    } else {
                        None
                    }
                })
            };
            if let Some(mux) = mux {
                mux.push_rx(PacketBuf::from_payload(inner_slice));
            } else {
                inner
                    .metrics
                    .non_core_drops_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {
            inner
                .metrics
                .non_core_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "datagram")]
fn handle_dg_reg(inner: &Arc<RelayInner>, sink: DatagramReturnSink, wire: &[u8]) {
    if inner.shutdown.is_triggered() {
        return;
    }
    let Ok(parsed) = parse_datagram_reg_frame(wire) else {
        inner
            .metrics
            .datagram_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    if !verify_mac1_with_key(inner.keypair.mac1_key(), parsed.mac1_input, parsed.mac1) {
        inner
            .metrics
            .datagram_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let now = inner.runtime.clock.now();
    let source_tag = sink.source_tag();
    let under_load = inner.is_under_load(now);

    match parsed.mac2 {
        None => {
            if under_load {
                if let Ok(challenge) =
                    inner
                        .cookie_protector
                        .issue_challenge(&source_tag, parsed.mac1, now)
                {
                    let frame: [u8; RELAY_CHALLENGE_LEN] = encode_challenge(&challenge);
                    let ext_pad = inner.ext_pad.lock().clone();
                    sink.try_send_control(ext_pad.as_deref(), PadFrameKind::Setup, &frame);
                    inner
                        .metrics
                        .cookie_challenges_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        }
        Some(mac2) => {
            if !inner
                .cookie_protector
                .verify_mac2(&source_tag, parsed.mac2_input, mac2, now)
            {
                inner
                    .metrics
                    .cookie_drops_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    let Some(permit) = PendingRegPermit::try_acquire(
        &inner.pending_regs,
        inner.config.max_pending_regs,
        &inner.load_tracker,
        &inner.runtime.clock,
    ) else {
        inner
            .metrics
            .datagram_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    // Offload all X25519 DH, AEAD, replay filtering, authorization, and state commit off the
    // shared UDP RX pump while holding `permit` so flood load accurately drives `is_under_load`.
    let msg1 = parsed.msg1.to_vec();
    let inner_clone = Arc::clone(inner);
    inner.runtime.spawner.spawn(Box::pin(async move {
        let _permit = permit;
        process_dg_reg_msg1(inner_clone, sink, msg1, now).await;
    }));
}

#[cfg(feature = "datagram")]
async fn process_dg_reg_msg1(
    inner: Arc<RelayInner>,
    sink: DatagramReturnSink,
    msg1: Vec<u8>,
    received_at: MonotonicTime,
) {
    if inner.shutdown.is_triggered() {
        return;
    }

    let Ok((responder, pop, e_i, pt_bytes)) =
        RelayNoiseResponder::open_msg1(&inner.keypair, &*inner.psk_provider, &msg1)
    else {
        inner.load_tracker.record_msg1_failure(
            inner.pending_regs.load(Ordering::Acquire),
            inner.config.max_pending_regs,
            inner.runtime.clock.now(),
        );
        inner
            .metrics
            .datagram_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    let Ok(pt) = decode_reg_plaintext(&pt_bytes) else {
        send_dg_err(&inner, responder, &sink, &RelayError::Malformed);
        return;
    };
    if pt.plane != Plane::Datagram {
        send_dg_err(&inner, responder, &sink, &RelayError::Malformed);
        return;
    }
    if inner
        .config
        .transit_prefix
        .len()
        .saturating_add(pt.target.as_str().len())
        > NAME_MAX_LEN
    {
        send_dg_err(&inner, responder, &sink, &RelayError::Malformed);
        return;
    }
    if !check_wall_clock_freshness(
        inner.runtime.wall_time_ms(),
        pt.timestamp_ms,
        inner.config.clock_skew_ms,
    ) {
        send_dg_err(&inner, responder, &sink, &RelayError::ClockSkew);
        return;
    }
    if !inner.replay.check_and_insert(&e_i, received_at) {
        send_dg_err(&inner, responder, &sink, &RelayError::Replay);
        return;
    }
    let target = pt.target.as_str().to_owned();
    if let Err(err) = inner.validate_pop_target(&pop, &target) {
        send_dg_err(&inner, responder, &sink, &err);
        return;
    }

    let endpoint = sink.endpoint_id();
    let requested_direct = (pt.flags & RELAY_FLAG_DIRECT_DG) != 0;
    let mode = if requested_direct {
        if inner.config.dg_mode != RelayDgMode::DirectZeroOverhead
            || endpoint.as_link_id().is_none()
        {
            send_dg_err(&inner, responder, &sink, &RelayError::Denied);
            return;
        }
        RelayDgMode::DirectZeroOverhead
    } else {
        RelayDgMode::Multiplexed
    };
    let probe_only = (pt.flags & RELAY_FLAG_PROBE_ONLY) != 0;

    let precheck: Result<(bool, SessionId), RelayError> = {
        let tables = inner.tables.lock();
        if inner.shutdown.is_triggered() {
            Err(RelayError::Closed)
        } else if !probe_only
            && mode == RelayDgMode::DirectZeroOverhead
            && endpoint.as_link_id().is_some_and(|lid| {
                tables
                    .direct_links
                    .get(&lid)
                    .is_some_and(|other| other != &target)
            })
        {
            let conflict_other_owner = endpoint
                .as_link_id()
                .and_then(|lid| tables.direct_links.get(&lid))
                .and_then(|other| tables.datagram_targets.get(other))
                .is_some_and(|entry| entry.owner != pop.peer_public_key);
            if conflict_other_owner {
                Err(RelayError::OwnershipConflict)
            } else {
                Err(RelayError::Denied)
            }
        } else if let Some(existing) = tables.datagram_targets.get(&target) {
            if existing.owner != pop.peer_public_key {
                Err(RelayError::OwnershipConflict)
            } else {
                Ok((true, existing.session_id))
            }
        } else if !probe_only && tables.datagram_targets.len() >= inner.config.max_targets {
            Err(RelayError::Busy)
        } else {
            Ok((false, SessionId::next()))
        }
    };

    let (is_renewal, session_id) = match precheck {
        Ok(pair) => pair,
        Err(err) => {
            if err == RelayError::OwnershipConflict {
                inner
                    .metrics
                    .ownership_conflicts_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            if err == RelayError::Closed {
                inner
                    .metrics
                    .datagram_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                send_dg_err(&inner, responder, &sink, &err);
            }
            return;
        }
    };

    finalize_datagram_reg(
        inner, sink, responder, pop, pt, target, mode, is_renewal, session_id,
    )
    .await;
}

#[cfg(feature = "datagram")]
#[allow(clippy::too_many_arguments)]
async fn finalize_datagram_reg(
    inner: Arc<RelayInner>,
    sink: DatagramReturnSink,
    responder: RelayNoiseResponder,
    pop: PeerPoP,
    pt: RegPlaintext,
    target: String,
    mode: RelayDgMode,
    is_renewal: bool,
    session_id: SessionId,
) {
    let lease = match inner
        .authorize_registration(
            &pop,
            &target,
            Plane::Datagram,
            pt.credential.as_bytes(),
            is_renewal,
            session_id,
        )
        .await
    {
        Ok(l) => l,
        Err(err) => {
            if err == RelayError::Closed {
                inner
                    .metrics
                    .datagram_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                send_dg_err(&inner, responder, &sink, &err);
            }
            return;
        }
    };

    let ttl = lease.ttl.min(inner.config.max_lease_ttl);
    let ttl_ms = ttl.as_millis().min(u128::from(u64::MAX)) as u64;
    let probe_only = (pt.flags & RELAY_FLAG_PROBE_ONLY) != 0;

    if probe_only {
        if !inner.shutdown.is_triggered() {
            if let Ok((ok_wire, _)) = responder.seal_ok_reply(RegisterOkPayload {
                lease_ttl_ms: ttl_ms,
                session_token: 0,
                binding_id: 0,
            }) {
                let ext_pad = inner.ext_pad.lock().clone();
                sink.try_send_control(ext_pad.as_deref(), PadFrameKind::Setup, &ok_wire);
                inner
                    .metrics
                    .datagram_regs_accepted_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(lease);
        return;
    }

    let endpoint = sink.endpoint_id();
    let expires_at = inner.runtime.clock.now().saturating_add(ttl);

    // Pre-allocate token & binding_id under lock if creating or renewing.
    let alloc_res: Result<(u64, u32), RelayError> = {
        let tables = inner.tables.lock();
        if inner.shutdown.is_triggered() {
            Err(RelayError::Closed)
        } else if mode == RelayDgMode::DirectZeroOverhead
            && endpoint.as_link_id().is_none_or(|lid| {
                tables
                    .direct_links
                    .get(&lid)
                    .is_some_and(|other| other != &target)
            })
        {
            let conflict_other_owner = endpoint
                .as_link_id()
                .and_then(|lid| tables.direct_links.get(&lid))
                .and_then(|other| tables.datagram_targets.get(other))
                .is_some_and(|entry| entry.owner != pop.peer_public_key);
            if conflict_other_owner {
                Err(RelayError::OwnershipConflict)
            } else {
                Err(RelayError::Denied)
            }
        } else if let Some(existing) = tables.datagram_targets.get(&target) {
            if existing.owner != pop.peer_public_key {
                Err(RelayError::OwnershipConflict)
            } else {
                Ok((existing.session_token, existing.binding_id))
            }
        } else if tables.datagram_targets.len() >= inner.config.max_targets {
            Err(RelayError::Busy)
        } else {
            Ok((
                tables.allocate_session_token(),
                tables.allocate_binding_id(),
            ))
        }
    };

    let (session_token, binding_id) = match alloc_res {
        Ok(pair) => pair,
        Err(err) => {
            drop(lease);
            if err == RelayError::OwnershipConflict {
                inner
                    .metrics
                    .ownership_conflicts_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            if err == RelayError::Closed {
                inner
                    .metrics
                    .datagram_regs_rejected_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                send_dg_err(&inner, responder, &sink, &err);
            }
            return;
        }
    };

    let Ok((ok_wire, keys)) = responder.seal_ok_reply(RegisterOkPayload {
        lease_ttl_ms: ttl_ms,
        session_token,
        binding_id,
    }) else {
        drop(lease);
        inner
            .metrics
            .datagram_regs_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    type GuardVec = Vec<Box<dyn SessionGuard>>;
    let commit_res: Result<GuardVec, (GuardVec, bool)> = {
        let mut tables = inner.tables.lock();
        let mut incoming_guards = lease.guards;
        let mut incoming_lease_guards = lease.lease_guards;

        let reject = |g: &mut GuardVec, lg: &mut GuardVec, conflict: bool| {
            let mut out = core::mem::take(g);
            out.extend(core::mem::take(lg));
            Err((out, conflict))
        };

        let direct_conflict = mode == RelayDgMode::DirectZeroOverhead
            && endpoint.as_link_id().is_none_or(|lid| {
                tables
                    .direct_links
                    .get(&lid)
                    .is_some_and(|other| other != &target)
            });

        if inner.shutdown.is_triggered() || direct_conflict {
            reject(&mut incoming_guards, &mut incoming_lease_guards, false)
        } else if tables.datagram_targets.contains_key(&target) {
            let validation = tables.datagram_targets.get(&target).map(|existing| {
                let owner_ok = existing.owner == pop.peer_public_key;
                let token_ok = existing.session_token == session_token
                    || !tables.tokens.contains_key(&session_token);
                let bid_ok = existing.binding_id == binding_id
                    || !tables.bindings.contains_key(&binding_id);
                (
                    owner_ok,
                    token_ok && bid_ok,
                    existing.session_token,
                    existing.binding_id,
                    existing.endpoint,
                    existing.mode,
                )
            });
            match validation {
                Some((false, _, _, _, _, _)) => {
                    reject(&mut incoming_guards, &mut incoming_lease_guards, true)
                }
                Some((true, false, _, _, _, _)) | None => {
                    reject(&mut incoming_guards, &mut incoming_lease_guards, false)
                }
                Some((true, true, old_token, old_bid, old_endpoint, old_mode)) => {
                    if old_token != session_token {
                        tables.tokens.remove(&old_token);
                        tables.tokens.insert(session_token, target.clone());
                    }
                    if old_bid != binding_id {
                        tables.bindings.remove(&old_bid);
                        tables.bindings.insert(binding_id, target.clone());
                    }
                    if old_endpoint != endpoint || old_mode != mode {
                        if let Some(old_lid) = old_endpoint.as_link_id() {
                            if tables
                                .direct_links
                                .get(&old_lid)
                                .is_some_and(|t| t == &target)
                            {
                                tables.direct_links.remove(&old_lid);
                            }
                        }
                        if mode == RelayDgMode::DirectZeroOverhead {
                            if let Some(new_lid) = endpoint.as_link_id() {
                                tables.direct_links.insert(new_lid, target.clone());
                            }
                        }
                    }
                    let mut retired = Vec::new();
                    if let Some(existing) = tables.datagram_targets.get_mut(&target) {
                        existing.session_token = session_token;
                        existing.binding_id = binding_id;
                        existing.mode = mode;
                        existing.endpoint = endpoint;
                        existing.mux_link.update_sink(sink.clone(), binding_id, mode);
                        existing.keys = keys;
                        // Fresh keys always reset the control sequence counter so restarted
                        // clients or concurrent initial setups are never locked out.
                        existing.last_ctrl_seq = 0;
                        existing.lease_expires_at = expires_at;
                        if !is_renewal || existing.session_id != session_id {
                            retired.extend(core::mem::replace(
                                &mut existing.guards,
                                incoming_guards,
                            ));
                            existing.session_id = session_id;
                        } else {
                            existing.guards.extend(incoming_guards);
                        }
                        retired.extend(core::mem::replace(
                            &mut existing.lease_guards,
                            incoming_lease_guards,
                        ));
                    }
                    inner.sync_gauges_locked(&tables);
                    Ok(retired)
                }
            }
        } else if tables.datagram_targets.len() >= inner.config.max_targets
            || tables.tokens.contains_key(&session_token)
            || tables.bindings.contains_key(&binding_id)
        {
            reject(&mut incoming_guards, &mut incoming_lease_guards, false)
        } else {
            let mux_link = Arc::new(RelayMuxLink::new(
                sink.clone(),
                binding_id,
                mode,
                inner.config.mux_queue_cap,
                Arc::clone(&inner.metrics),
            ));
            let entry = DatagramTargetEntry {
                owner: pop.peer_public_key,
                session_id,
                session_token,
                binding_id,
                mode,
                endpoint,
                mux_link,
                keys,
                last_ctrl_seq: 0,
                lease_expires_at: expires_at,
                guards: incoming_guards,
                lease_guards: incoming_lease_guards,
            };
            tables.bindings.insert(binding_id, target.clone());
            tables.tokens.insert(session_token, target.clone());
            if mode == RelayDgMode::DirectZeroOverhead {
                if let Some(lid) = endpoint.as_link_id() {
                    tables.direct_links.insert(lid, target.clone());
                }
            }
            tables.datagram_targets.insert(target, entry);
            inner.sync_gauges_locked(&tables);
            Ok(Vec::new())
        }
    };

    match commit_res {
        Ok(retired_guards) => {
            drop(retired_guards);
            let ext_pad = inner.ext_pad.lock().clone();
            sink.try_send_control(ext_pad.as_deref(), PadFrameKind::Setup, &ok_wire);
            inner
                .metrics
                .datagram_regs_accepted_total
                .fetch_add(1, Ordering::Relaxed);
        }
        Err((aborted_guards, conflict)) => {
            drop(aborted_guards);
            if conflict {
                inner
                    .metrics
                    .ownership_conflicts_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            inner
                .metrics
                .datagram_regs_rejected_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "datagram")]
fn send_dg_err(
    inner: &RelayInner,
    responder: RelayNoiseResponder,
    sink: &DatagramReturnSink,
    err: &RelayError,
) {
    inner
        .metrics
        .datagram_regs_rejected_total
        .fetch_add(1, Ordering::Relaxed);
    if let Ok(frame) = responder.seal_err_reply(err) {
        let ext_pad = inner.ext_pad.lock().clone();
        sink.try_send_control(ext_pad.as_deref(), PadFrameKind::Setup, &frame);
    }
}

#[cfg(feature = "datagram")]
fn handle_dg_keepalive(inner: &Arc<RelayInner>, sink: DatagramReturnSink, wire: &[u8]) {
    let Ok((token, seq, mac)) = parse_keepalive(wire) else {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    let endpoint = sink.endpoint_id();
    let ack = {
        let mut tables = inner.tables.lock();
        let Some(target) = tables.tokens.get(&token).cloned() else {
            return;
        };
        let Some(entry) = tables.datagram_targets.get_mut(&target) else {
            return;
        };
        if entry.endpoint != endpoint
            || seq <= entry.last_ctrl_seq
            || !verify_keepalive_mac(&entry.keys.ctrl_key, token, seq, false, &mac)
        {
            return;
        }
        entry.last_ctrl_seq = seq;
        let ack_mac = compute_keepalive_mac(&entry.keys.ctrl_key, token, seq, true);
        encode_keepalive(token, seq, &ack_mac)
    };
    let ext_pad = inner.ext_pad.lock().clone();
    sink.try_send_control(ext_pad.as_deref(), PadFrameKind::HopControl, &ack);
}

#[cfg(feature = "datagram")]
fn handle_dg_deregister(inner: &Arc<RelayInner>, wire: &[u8]) {
    let Ok((token, mac)) = parse_deregister(wire) else {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    let cleanup = {
        let mut tables = inner.tables.lock();
        let Some(target) = tables.tokens.get(&token).cloned() else {
            return;
        };
        let valid = tables
            .datagram_targets
            .get(&target)
            .is_some_and(|e| verify_deregister_mac(&e.keys.unreg_key, token, &mac));
        if !valid {
            inner
                .metrics
                .ownership_conflicts_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(entry) = tables.remove_datagram_target(&target) else {
            return;
        };
        inner.sync_gauges_locked(&tables);
        let mut guards = entry.guards;
        guards.extend(entry.lease_guards);
        PendingCleanup {
            stream_revokers: Vec::new(),
            stream_targets: Vec::new(),
            datagram_revokers: tables.datagram_revokers.clone(),
            datagram_targets: vec![target],
            #[cfg(feature = "stream")]
            dropped_slots: Vec::new(),
            close_muxes: vec![entry.mux_link],
            dropped_guards: guards,
            metrics: Arc::clone(&inner.metrics),
        }
    };
    cleanup.execute();
}

#[cfg(feature = "datagram")]
fn handle_dg_bind(inner: &Arc<RelayInner>, sink: DatagramReturnSink, wire: &[u8]) {
    let Ok((token, binding_id, seq, mac)) = parse_dg_bind(wire) else {
        inner
            .metrics
            .non_core_drops_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    let new_endpoint = sink.endpoint_id();

    let (ack_opt, cleanup_opt) = {
        let mut tables = inner.tables.lock();
        let Some(target) = tables.tokens.get(&token).cloned() else {
            return;
        };
        let valid = tables.datagram_targets.get(&target).is_some_and(|e| {
            e.binding_id == binding_id
                && seq > e.last_ctrl_seq
                && verify_dg_bind_mac(&e.keys.ctrl_key, token, binding_id, seq, false, &mac)
        });
        if !valid {
            inner
                .metrics
                .ownership_conflicts_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        let same_endpoint = tables
            .datagram_targets
            .get(&target)
            .is_some_and(|e| e.endpoint == new_endpoint);

        if !same_endpoint && inner.config.nat_rebind_policy == NatRebindPolicy::RevokeCircuit {
            let Some(entry) = tables.remove_datagram_target(&target) else {
                return;
            };
            inner.sync_gauges_locked(&tables);
            let mut guards = entry.guards;
            guards.extend(entry.lease_guards);
            (
                None,
                Some(PendingCleanup {
                    stream_revokers: Vec::new(),
                    stream_targets: Vec::new(),
                    datagram_revokers: tables.datagram_revokers.clone(),
                    datagram_targets: vec![target],
                    #[cfg(feature = "stream")]
                    dropped_slots: Vec::new(),
                    close_muxes: vec![entry.mux_link],
                    dropped_guards: guards,
                    metrics: Arc::clone(&inner.metrics),
                }),
            )
        } else {
            if !same_endpoint {
                let entry_mode = tables
                    .datagram_targets
                    .get(&target)
                    .map(|e| e.mode)
                    .unwrap_or(RelayDgMode::Multiplexed);
                if entry_mode == RelayDgMode::DirectZeroOverhead {
                    let Some(new_lid) = new_endpoint.as_link_id() else {
                        return;
                    };
                    if tables
                        .direct_links
                        .get(&new_lid)
                        .is_some_and(|other| other != &target)
                    {
                        inner
                            .metrics
                            .ownership_conflicts_total
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
            }
            let old_endpoint = {
                let Some(entry) = tables.datagram_targets.get_mut(&target) else {
                    return;
                };
                let old = entry.endpoint;
                entry.last_ctrl_seq = seq;
                entry.endpoint = new_endpoint;
                entry
                    .mux_link
                    .update_sink(sink.clone(), binding_id, entry.mode);
                old
            };
            if !same_endpoint {
                if let Some(old_lid) = old_endpoint.as_link_id() {
                    if tables
                        .direct_links
                        .get(&old_lid)
                        .is_some_and(|t| t == &target)
                    {
                        tables.direct_links.remove(&old_lid);
                    }
                }
                if let Some(entry) = tables.datagram_targets.get(&target) {
                    if entry.mode == RelayDgMode::DirectZeroOverhead {
                        if let Some(new_lid) = new_endpoint.as_link_id() {
                            tables.direct_links.insert(new_lid, target.clone());
                        }
                    }
                }
                inner
                    .metrics
                    .nat_rebinds_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let ack = tables.datagram_targets.get(&target).map(|entry| {
                let ack_mac =
                    compute_dg_bind_mac(&entry.keys.ctrl_key, token, binding_id, seq, true);
                encode_dg_bind(token, binding_id, seq, &ack_mac)
            });
            (ack, None)
        }
    };

    if let Some(cleanup) = cleanup_opt {
        cleanup.execute();
    }
    if let Some(ack) = ack_opt {
        let ext_pad = inner.ext_pad.lock().clone();
        sink.try_send_control(ext_pad.as_deref(), PadFrameKind::HopControl, &ack);
    }
}

#[cfg(all(test, feature = "stream"))]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use confluence_core::auth::DenyAllAuthorizer;
    use confluence_core::channel::StreamWriteExt;
    use confluence_core::testing::TestRuntime;
    use confluence_std_util::queue::ByteRingPipe;

    use super::*;

    #[test]
    fn sp01_relay_server_2000_rejected_accept_stream_waiters_return_to_baseline() {
        let tr = TestRuntime::new();
        let relay = RelayServer::builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(DenyAllAuthorizer))
            .with_config(RelayServerConfig::default().with_reg_timeout(Duration::from_millis(50)))
            .build()
            .unwrap();

        tr.spawner.drive_until_idle();
        let baseline = relay.inner.shutdown.waiter_count();

        // Drive 2,100 short-lived rejected inbound streams through `accept_stream`:
        // half close immediately after sending invalid opcodes, half hit timeout.
        for batch in 0..70usize {
            let mut held_writers = Vec::new();
            for i in 0..30usize {
                let (mut client_end, server_end) = ByteRingPipe::pair(256);
                relay.accept_stream(server_end);
                if (batch + i) % 2 == 0 {
                    // Send invalid opcode and drop immediately so server reads & rejects.
                    tr.spawner
                        .try_block_on(client_end.write_all(&[0x55, 0x00, 0x00]))
                        .unwrap()
                        .unwrap();
                    drop(client_end);
                } else {
                    // Hold open until reg_timeout forces `with_deadline_or_shutdown` to register
                    // on `inner.shutdown` and then cancel on timeout!
                    held_writers.push(client_end);
                }
            }
            tr.spawner.drive_until_idle();
            tr.clock.advance(Duration::from_millis(60));
            tr.spawner.drive_until_idle();
            drop(held_writers);
        }

        assert!(
            relay.stats().stream_regs_rejected_total >= 2_100,
            "expected >= 2100 rejected stream registrations, got {}",
            relay.stats().stream_regs_rejected_total
        );
        assert_eq!(
            relay.inner.shutdown.waiter_count(),
            baseline,
            "shutdown waiter count must return to baseline after 2,100 rejected connections"
        );

        relay.shutdown();
    }
}
