//! Datagram link multiplexing (`DatagramPort`, `Binding`, `PortRegistry`, `PortSlot`,
//! `SetupReplies`, `hold_for_cookie_retry`, Spec §5.6, §6.2, §6.5, §8.2).
//!
//! Strictly acyclic: NEVER imports `engine::admission` (hands off inbound setups through
//! the [`DatagramSetupHandler`] trait implemented by `engine::datagram::inbound`).
//!
//! # Lock Hierarchy
//! - Level 1: `Node::membership` (in `host::node`)
//! - Level 1.5: `PortSlot::state`
//! - Level 2: `PortRegistry::inner` (in `adopt_from`: Node `dst` first, standalone `src` second)
//! - Level 2.5 (standalone leaf, NEVER nested with `inner`): `PortRegistry::prior_registries`
//! - Level 3: `DatagramPort::state`
//! - Level 4: `DatagramPort::slab` (leaf lock)
//!
//! Never invoke `TaskSpawner::spawn`, `ScopeResolver`, or drop `PortPermit`/`Arc<ScopeCore>`
//! while holding registry or port locks.

use core::cmp::Reverse;
use core::future::{Future, poll_fn};
use core::task::Poll;
use core::time::Duration;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::constants::{CLOSE_SEND_TIMEOUT, DATAGRAM_MAILBOX_CAP, FWD_HEADER, MAX_SEGMENT};
use crate::crypto::cookie::CookieDecision;
use crate::engine::context::{
    Either, NodePendingGate, NodePendingPermit, PendingPermit, ScopeCore, ScopeResolver, race2,
    sleep_optional, wait_signal, with_deadline,
};
use crate::error::CoreError;
use crate::packet::PacketBuf;
use crate::protocol::fragment::{
    FeedOutcome, FragmentBurst, FragmentKey, FragmentReassembler, FragmentReceipt, OpeningVerdict,
    PreparedFlight,
};
use crate::protocol::slab::{SlabHistory, SlabTable};
use crate::runtime::sync::{CloseableSemaphore, SemaphorePermit, Watch, WatchReceiver};
use crate::runtime::{Clock, MonotonicTime, TaskSpawner};
use crate::seam::channel::{
    AdmissionAttempt, AdmissionTracker, DatagramIngress, DatagramLink, DatagramLinkExt,
    IngressDetacher, MtuWatch, PadFrameKind, PadPolicy, TrySendError,
};
use crate::stats::{NodeMetrics, ScopeMetrics, should_warn_pow2};
use crate::types::{Cid, LinkId, Plane, ScopeKid};
use crate::wire::datagram::{try_wrap_dg_padded, unwrap_dg_padded_in_place};
use crate::wire::opcodes::outer;
use crate::wire::setup::{
    ForwardHeader, ParsedSegment, SetupCookieFrame, SetupFragAck, route_cid,
};

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RAII guard moved into `DatagramPort::run_pump` ensuring `pump_alive` transitions to `false`
/// (`Ordering::Release`) only after the pump exits `recv()`, completes teardown, and drops its
/// `Arc<DatagramPort>` (or if an executor drops the unpolled task before its first poll).
struct PumpAliveGuard(Arc<AtomicBool>);

impl PumpAliveGuard {
    fn new() -> (Arc<AtomicBool>, Self) {
        let alive = Arc::new(AtomicBool::new(true));
        let guard = Self(Arc::clone(&alive));
        (alive, guard)
    }
}

impl Drop for PumpAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

type SpawnPump = (Arc<dyn TaskSpawner>, Arc<DatagramPort>, PumpAliveGuard);
type OutboundAttachment = (Arc<DatagramPort>, OutboundPortHold);

/// Target owner for inbound detachment on a [`DatagramPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DetachTarget {
    NodeWide,
    Scope(ScopeKid),
}

struct PortIngressDetacher {
    port: Weak<DatagramPort>,
    target: DetachTarget,
    expected_gen: u64,
}

impl IngressDetacher for PortIngressDetacher {
    fn detach(&self) {
        if let Some(port) = self.port.upgrade() {
            let _ = port.detach_inbound(self.target, Some(self.expected_gen));
        }
    }
}

#[cfg(test)]
struct NoopIngressDetacher;

#[cfg(test)]
impl IngressDetacher for NoopIngressDetacher {
    fn detach(&self) {}
}

struct FallbackHistoryDelivery {
    fallbacks: Vec<Arc<PortRegistry>>,
    link_id: LinkId,
    history: SlabHistory,
    now: MonotonicTime,
    pump_alive: Arc<AtomicBool>,
}

impl FallbackHistoryDelivery {
    fn deliver(self) {
        if self.fallbacks.is_empty() {
            return;
        }
        let has_history = !self.history.is_empty() && !self.history.is_expired(self.now);
        let pump_running = self.pump_alive.load(Ordering::Acquire);
        if !has_history && !pump_running {
            return;
        }
        for reg in self.fallbacks {
            reg.receive_fallback_retirement(
                self.link_id,
                has_history.then(|| self.history.clone()),
                self.now,
                pump_running.then(|| Arc::clone(&self.pump_alive)),
            );
        }
    }
}

#[derive(Default)]
struct DeferredDrops {
    permits: Vec<PortPermit>,
    scopes: Vec<Arc<ScopeCore>>,
    fallback_histories: Vec<FallbackHistoryDelivery>,
}

impl DeferredDrops {
    fn finish(self) {
        let Self {
            permits,
            scopes,
            fallback_histories,
        } = self;
        drop(permits);
        drop(scopes);
        for delivery in fallback_histories {
            delivery.deliver();
        }
    }
}

#[derive(Default)]
struct DeferredDetach {
    permits: Vec<PortPermit>,
    scopes: Vec<Arc<ScopeCore>>,
    to_wake: Vec<Arc<DatagramPort>>,
    fallback_histories: Vec<FallbackHistoryDelivery>,
}

impl DeferredDetach {
    fn finish(self) {
        let Self {
            permits,
            scopes,
            to_wake,
            fallback_histories,
        } = self;
        drop(permits);
        drop(scopes);
        for delivery in fallback_histories {
            delivery.deliver();
        }
        for port in to_wake {
            port.wake_pump();
        }
    }
}

// ---------------------------------------------------------------------------
// Acyclic Setup Handoff Trait (implemented by `datagram::inbound`)
// ---------------------------------------------------------------------------

/// Decouples [`DatagramPort`] packet pumping from inbound setup admission (`datagram::inbound`).
pub(crate) trait DatagramSetupHandler: Send + Sync + 'static {
    #[allow(clippy::too_many_arguments)]
    fn spawn_setup(
        &self,
        scope: Arc<ScopeCore>,
        port: Arc<DatagramPort>,
        wire: Vec<u8>,
        receipt: Option<FragmentReceipt>,
        attempt: AdmissionAttempt,
        pending_permit: PendingPermit,
        node_pending_permit: Option<NodePendingPermit>,
    );
}

// ---------------------------------------------------------------------------
// PortPermit & Metric Accounting
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) enum PortMetricOwner {
    Scope(Arc<ScopeMetrics>),
    Node(Arc<NodeMetrics>),
}

impl PortMetricOwner {
    fn inc_ports(&self) {
        match self {
            Self::Scope(m) => {
                m.active_datagram_ports.fetch_add(1, Ordering::Relaxed);
            }
            Self::Node(m) => {
                m.active_datagram_ports.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn dec_ports(&self) {
        match self {
            Self::Scope(m) => {
                m.active_datagram_ports.fetch_sub(1, Ordering::Relaxed);
            }
            Self::Node(m) => {
                m.active_datagram_ports.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn record_capacity_drop(&self) {
        let count = match self {
            Self::Scope(m) => m.record_capacity_drop(),
            Self::Node(m) => m
                .capacity_drops_total
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1),
        };
        if should_warn_pow2(count) {
            tracing::warn!(
                count,
                error = CoreError::Busy.static_code(),
                "datagram port capacity saturated"
            );
        }
    }
}

pub(crate) struct PortPermit {
    owner: PortMetricOwner,
    _permit: SemaphorePermit,
}

impl PortPermit {
    fn acquire(sem: &Arc<CloseableSemaphore>, owner: &PortMetricOwner) -> Result<Self, CoreError> {
        match sem.try_acquire() {
            Ok(permit) => {
                owner.inc_ports();
                Ok(Self {
                    owner: owner.clone(),
                    _permit: permit,
                })
            }
            Err(CoreError::Busy) => {
                owner.record_capacity_drop();
                Err(CoreError::Busy)
            }
            Err(err) => Err(err),
        }
    }
}

impl Drop for PortPermit {
    fn drop(&mut self) {
        self.owner.dec_ports();
    }
}

// ---------------------------------------------------------------------------
// DatagramPort & Per-Circuit Mailbox Entry
// ---------------------------------------------------------------------------

struct MailboxEntry {
    tx: async_channel::Sender<PacketBuf>,
    metrics: Option<Arc<ScopeMetrics>>,
}

struct PortState {
    node_wide_gen: Option<u64>,
    scopes: HashMap<ScopeKid, (Arc<ScopeCore>, u64)>,
    next_attach_gen: u64,
    resolver: Arc<dyn ScopeResolver>,
    setup_handler: Arc<dyn DatagramSetupHandler>,
    owner: Weak<PortRegistry>,
    /// Weak fallback registries (e.g., standalone registries of scopes unmounted from this port's
    /// former hosting `Node`) that inherit this port's `SlabHistory` if it retires after its
    /// owning `PortRegistry` drops or shuts down (CE-04).
    history_fallbacks: Vec<Weak<PortRegistry>>,
    node_pending: Option<Arc<NodePendingGate>>,
    closing: bool,
    close_reason: Option<CoreError>,
    port_permit: Option<PortPermit>,
}

impl PortState {
    fn has_inbound_ownership(&self) -> bool {
        self.node_wide_gen.is_some() || !self.scopes.is_empty()
    }

    fn register_history_fallback(&mut self, reg: &Arc<PortRegistry>) {
        self.history_fallbacks.retain(|w| w.strong_count() > 0);
        if !self
            .history_fallbacks
            .iter()
            .any(|w| w.upgrade().is_some_and(|cur| Arc::ptr_eq(&cur, reg)))
        {
            self.history_fallbacks.push(Arc::downgrade(reg));
        }
    }

    fn take_live_history_fallbacks(&mut self) -> Vec<Arc<PortRegistry>> {
        self.history_fallbacks
            .drain(..)
            .filter_map(|w| w.upgrade())
            .collect()
    }

    fn alloc_attach_gen(&mut self) -> u64 {
        let g = self.next_attach_gen;
        let next = g.wrapping_add(1);
        self.next_attach_gen = if next == 0 { 1 } else { next };
        g
    }

    fn matches_detach_target(&self, target: DetachTarget, expected_gen: Option<u64>) -> bool {
        match (target, expected_gen) {
            (DetachTarget::NodeWide, None) => self.node_wide_gen.is_some(),
            (DetachTarget::NodeWide, Some(g)) => self.node_wide_gen == Some(g),
            (DetachTarget::Scope(kid), None) => self.scopes.contains_key(&kid),
            (DetachTarget::Scope(kid), Some(g)) => {
                self.scopes.get(&kid).is_some_and(|(_, cur)| *cur == g)
            }
        }
    }

    fn remove_detach_target(&mut self, target: DetachTarget) -> Option<Arc<ScopeCore>> {
        match target {
            DetachTarget::NodeWide => {
                self.node_wide_gen = None;
                None
            }
            DetachTarget::Scope(kid) => self.scopes.remove(&kid).map(|(sc, _)| sc),
        }
    }
}

/// Shared per-`DatagramLink` multiplexer owning one generational [`SlabTable`] (`4096` cap),
/// one [`FragmentReassembler`], one [`AdmissionTracker`], and one background receive pump.
pub(crate) struct DatagramPort {
    link: Arc<dyn DatagramLink>,
    link_id: LinkId,
    clock: Arc<dyn Clock>,
    slab: Mutex<SlabTable<MailboxEntry>>,
    reassembler: Arc<Mutex<FragmentReassembler>>,
    admission: Arc<AdmissionTracker>,
    closed_tx: Watch<Option<CoreError>>,
    /// Lock-free SeqCst mirror of `state.has_inbound_ownership()`, paired with `outbound_refs`.
    has_inbound: AtomicBool,
    outbound_refs: AtomicUsize,
    /// Single-pump liveness flag cleared (`Ordering::Release`) by `PumpAliveGuard` strictly after
    /// `run_pump()` completes teardown and drops `Arc<DatagramPort>`.
    pump_alive: Arc<AtomicBool>,
    /// Monotonic wakeup generation counter (pump never writes back -> zero lost wakeups).
    stop_tx: Watch<u64>,
    state: Mutex<PortState>,
}

/// RAII keep-alive reference for outbound-only [`DatagramPort`] usage (bindings and cookie-retry holds).
pub(crate) struct OutboundPortHold {
    port: Arc<DatagramPort>,
}

impl Drop for OutboundPortHold {
    fn drop(&mut self) {
        let prev = self.port.outbound_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && !self.port.has_inbound.load(Ordering::SeqCst) {
            self.port.wake_pump();
        }
    }
}

impl DatagramPort {
    /// Returns this port's stable logical [`LinkId`].
    #[must_use]
    pub const fn link_id(&self) -> LinkId {
        self.link_id
    }

    /// Returns the link's current live effective MTU.
    pub fn mtu(&self) -> u16 {
        self.link.current_mtu()
    }

    /// Returns a cloned live [`MtuWatch`] for this link.
    pub fn mtu_watch(&self) -> MtuWatch {
        self.link.caps().mtu_watch()
    }

    /// Returns this link's 16-byte peer source tag for flood-cookie binding.
    pub fn source_tag(&self) -> [u8; 16] {
        self.link.source_tag()
    }

    /// Creates a generation-scoped [`DatagramIngress`] lifecycle handle for `target`.
    pub fn ingress_for(
        self: &Arc<Self>,
        target: DetachTarget,
        expected_gen: u64,
    ) -> DatagramIngress {
        let detacher = Arc::new(PortIngressDetacher {
            port: Arc::downgrade(self),
            target,
            expected_gen,
        });
        DatagramIngress::new(
            Arc::clone(&self.admission),
            self.closed_tx.subscribe(),
            detacher,
        )
    }

    #[cfg(test)]
    pub fn ingress_readonly(&self) -> DatagramIngress {
        DatagramIngress::new(
            Arc::clone(&self.admission),
            self.closed_tx.subscribe(),
            Arc::new(NoopIngressDetacher),
        )
    }

    /// Detaches inbound ownership matching `(target, expected_gen)` on this port, retrying cleanly
    /// across concurrent `adopt_from` owner-registry handoffs.
    ///
    /// Returns `false` without mutating `st.close_reason` if the port is already closing or if
    /// `target` / `expected_gen` no longer matches.
    pub(crate) fn detach_inbound(
        self: &Arc<Self>,
        target: DetachTarget,
        expected_gen: Option<u64>,
    ) -> bool {
        let mut dropped_permit: Option<PortPermit> = None;
        let mut dropped_scope: Option<Arc<ScopeCore>> = None;
        let mut fallback_delivery: Option<FallbackHistoryDelivery> = None;
        let mut should_wake = false;

        let detached = loop {
            let owner_opt = {
                let st = lock_unpoisoned(&self.state);
                if st.closing || !st.matches_detach_target(target, expected_gen) {
                    break false;
                }
                st.owner.upgrade()
            };

            let Some(reg) = owner_opt else {
                let mut st = lock_unpoisoned(&self.state);
                if st.closing || !st.matches_detach_target(target, expected_gen) {
                    break false;
                }
                dropped_scope = st.remove_detach_target(target);
                let has_inbound_now = st.has_inbound_ownership();
                self.has_inbound.store(has_inbound_now, Ordering::SeqCst);
                if !has_inbound_now && self.outbound_refs.load(Ordering::SeqCst) == 0 {
                    let now = self.clock.now();
                    let history = lock_unpoisoned(&self.slab).drain_to_history(now);
                    let fallbacks = st.take_live_history_fallbacks();
                    if !fallbacks.is_empty() {
                        fallback_delivery = Some(FallbackHistoryDelivery {
                            fallbacks,
                            link_id: self.link_id,
                            history,
                            now,
                            pump_alive: Arc::clone(&self.pump_alive),
                        });
                    }
                    st.closing = true;
                    if st.close_reason.is_none() {
                        st.close_reason = Some(CoreError::Closed);
                    }
                    dropped_permit = st.port_permit.take();
                    should_wake = true;
                }
                break true;
            };

            // Strict lock order: Level 2 (`reg.inner`) -> Level 3 (`self.state`) -> Level 4 (`self.slab`).
            let mut reg_inner = lock_unpoisoned(&reg.inner);
            let mut st = lock_unpoisoned(&self.state);
            if st.closing {
                break false;
            }
            let still_owned = st
                .owner
                .upgrade()
                .is_some_and(|cur| Arc::ptr_eq(&cur, &reg));
            if !still_owned {
                drop(st);
                drop(reg_inner);
                continue;
            }
            if !st.matches_detach_target(target, expected_gen) {
                break false;
            }
            dropped_scope = st.remove_detach_target(target);
            let has_inbound_now = st.has_inbound_ownership();
            self.has_inbound.store(has_inbound_now, Ordering::SeqCst);

            if !has_inbound_now && self.outbound_refs.load(Ordering::SeqCst) == 0 {
                let now = self.clock.now();
                let history = lock_unpoisoned(&self.slab).drain_to_history(now);
                let fallbacks: Vec<Arc<PortRegistry>> = st
                    .take_live_history_fallbacks()
                    .into_iter()
                    .filter(|fb| !Arc::ptr_eq(fb, &reg))
                    .collect();
                if !fallbacks.is_empty() {
                    fallback_delivery = Some(FallbackHistoryDelivery {
                        fallbacks,
                        link_id: self.link_id,
                        history: history.clone(),
                        now,
                        pump_alive: Arc::clone(&self.pump_alive),
                    });
                }
                if reg_inner
                    .ports
                    .get(&self.link_id)
                    .is_some_and(|existing| Arc::ptr_eq(existing, self))
                {
                    reg_inner.ports.remove(&self.link_id);
                    reg_inner.retired_slabs.insert(self.link_id, history, now);
                }
                reg_inner.record_draining_pump(self.link_id, Arc::clone(&self.pump_alive));
                st.closing = true;
                if st.close_reason.is_none() {
                    st.close_reason = Some(CoreError::Closed);
                }
                st.owner = Weak::new();
                dropped_permit = st.port_permit.take();
                should_wake = true;
            }
            break true;
        };

        drop(dropped_permit);
        drop(dropped_scope);
        if let Some(delivery) = fallback_delivery {
            delivery.deliver();
        }
        if should_wake {
            self.wake_pump();
        }
        detached
    }

    /// Returns the currently owning [`PortRegistry`], if still alive.
    pub fn owner_registry(&self) -> Option<Arc<PortRegistry>> {
        lock_unpoisoned(&self.state).owner.upgrade()
    }

    /// Returns the port's recorded terminal error (or [`CoreError::Closed`] if closed cleanly).
    pub(crate) fn terminal_err(&self) -> CoreError {
        if let Some(err) = lock_unpoisoned(&self.state).close_reason.clone() {
            return err;
        }
        self.closed_tx.borrow_cloned().unwrap_or(CoreError::Closed)
    }

    fn is_closing(&self) -> bool {
        lock_unpoisoned(&self.state).closing
    }

    fn wake_pump(&self) {
        self.stop_tx.send_if_modified(|v| {
            *v = v.wrapping_add(1);
            true
        });
    }

    /// Acquires an RAII keep-alive hold on this port unless it is already closing.
    pub fn try_acquire_outbound_hold(self: &Arc<Self>) -> Result<OutboundPortHold, CoreError> {
        let st = lock_unpoisoned(&self.state);
        if st.closing {
            return Err(st.close_reason.clone().unwrap_or(CoreError::Closed));
        }
        self.outbound_refs.fetch_add(1, Ordering::SeqCst);
        Ok(OutboundPortHold {
            port: Arc::clone(self),
        })
    }

    /// Allocates a unique bound [`Cid`] and 32-slot circuit mailbox on this port's [`SlabTable`].
    #[allow(dead_code)]
    pub fn bind(
        self: &Arc<Self>,
        metrics: Option<Arc<ScopeMetrics>>,
    ) -> Result<Binding, CoreError> {
        self.bind_with_pad_policy(metrics, None)
    }

    /// Allocates a unique bound [`Cid`] and 32-slot circuit mailbox on this port's [`SlabTable`],
    /// resolving the effective hop-local [`PadPolicy`] (channel override > scope fallback).
    ///
    /// Acquires locks strictly in monotonic hierarchy order: Level 3 (`self.state`) -> Level 4
    /// (`self.slab`) so `bind()` can never invert locks against teardown (R2-DG-01).
    pub fn bind_with_pad_policy(
        self: &Arc<Self>,
        metrics: Option<Arc<ScopeMetrics>>,
        scope_pad_policy: Option<Arc<dyn PadPolicy>>,
    ) -> Result<Binding, CoreError> {
        let pad_policy = self.link.pad_policy().or(scope_pad_policy);
        let (tx, rx) = async_channel::bounded::<PacketBuf>(DATAGRAM_MAILBOX_CAP);
        let (cid, hold) = {
            let st = lock_unpoisoned(&self.state);
            if st.closing {
                return Err(st.close_reason.clone().unwrap_or(CoreError::Closed));
            }
            let cid = {
                let mut slab = lock_unpoisoned(&self.slab);
                slab.insert(MailboxEntry { tx, metrics }, self.clock.now())?
            };
            self.outbound_refs.fetch_add(1, Ordering::SeqCst);
            let hold = OutboundPortHold {
                port: Arc::clone(self),
            };
            (cid, hold)
        };
        Ok(Binding {
            port: Arc::clone(self),
            cid,
            rx,
            pad_policy,
            tx_frame_index: AtomicU64::new(0),
            _hold: hold,
        })
    }

    /// Best-effort bounded send (`50 ms`) directly on the underlying link with optional
    /// hop-local `DG_PADDED` (`0x21`) wrapping (`frame_index = 0`) and in-place `0x21` peel
    /// recovery if `try_send` returns `MtuTooSmall(bound)` with `inner_len <= bound`.
    pub async fn send_best_effort_padded(
        &self,
        mut packet: PacketBuf,
        scope_pad_policy: Option<&Arc<dyn PadPolicy>>,
        kind: PadFrameKind,
    ) {
        let inner_len = packet.len();
        let policy = self.link.pad_policy().or_else(|| scope_pad_policy.cloned());
        let is_wrapped = if let Some(p) = policy.as_deref() {
            let req = p.pad_len(kind, 0, inner_len);
            try_wrap_dg_padded(&mut packet, req, self.link.current_mtu())
        } else {
            false
        };
        self.send_best_effort_with_peel(packet, inner_len, is_wrapped)
            .await;
    }

    /// Bounded `send_ready` + `try_send` best-effort loop (`CLOSE_SEND_TIMEOUT = 50 ms`)
    /// preserving `TrySendError::packet` for in-place `0x21` peel recovery on `MtuTooSmall`.
    async fn send_best_effort_with_peel(
        &self,
        mut packet: PacketBuf,
        inner_len: usize,
        mut is_wrapped: bool,
    ) {
        let deadline = self.clock.now().saturating_add(CLOSE_SEND_TIMEOUT);
        let _ = with_deadline(&*self.clock, deadline, async {
            let mut consecutive_would_block = 0u32;
            loop {
                if self.link.send_ready().await.is_err() {
                    return Ok::<(), CoreError>(());
                }
                match self.link.try_send(packet) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(bound),
                        packet: mut returned,
                    }) if is_wrapped && inner_len <= usize::from(bound) => {
                        if unwrap_dg_padded_in_place(&mut returned).is_ok() {
                            is_wrapped = false;
                            packet = returned;
                            continue;
                        }
                        return Ok(());
                    }
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        packet: returned,
                    }) => {
                        packet = returned;
                        consecutive_would_block = consecutive_would_block.saturating_add(1);
                        if consecutive_would_block < 4 {
                            yield_once().await;
                        } else {
                            self.clock.sleep(Duration::from_millis(10)).await;
                        }
                    }
                    Err(_) => return Ok(()),
                }
            }
        })
        .await;
    }

    /// Non-blocking stateless setup reply transmit (`SETUP_COOKIE` / `SETUP_FRAG_ACK`) with
    /// hop-local `DG_PADDED (0x21)` wrapping and one-shot `MtuTooSmall` in-place peel recovery.
    fn try_send_stateless_setup(&self, mut packet: PacketBuf, policy: Option<&dyn PadPolicy>) {
        let inner_len = packet.len();
        let is_wrapped = if let Some(p) = policy {
            let req = p.pad_len(PadFrameKind::Setup, 0, inner_len);
            try_wrap_dg_padded(&mut packet, req, self.link.current_mtu())
        } else {
            false
        };
        if let Err(TrySendError {
            error: CoreError::MtuTooSmall(bound),
            packet: mut returned,
        }) = self.link.try_send(packet)
        {
            if is_wrapped
                && inner_len <= usize::from(bound)
                && unwrap_dg_padded_in_place(&mut returned).is_ok()
            {
                let _ = self.link.try_send(returned);
            }
        }
    }

    /// Resolves `kid` according to this port's explicit scope list / `node_wide` policy.
    fn resolve_scope_for_setup(&self, kid: ScopeKid) -> Option<Arc<ScopeCore>> {
        let lookup = {
            let st = lock_unpoisoned(&self.state);
            if st.closing {
                return None;
            }
            if st.node_wide_gen.is_some() {
                Ok(Arc::clone(&st.resolver))
            } else {
                Err(st.scopes.get(&kid).map(|(sc, _)| Arc::clone(sc)))
            }
        };
        match lookup {
            Ok(resolver) => resolver.resolve(kid),
            Err(scope) => scope,
        }
    }

    fn record_unknown_scope(&self) {
        let resolver = Arc::clone(&lock_unpoisoned(&self.state).resolver);
        resolver.record_unknown_scope();
    }

    fn record_mac1_drop(&self, matched: Option<&ScopeCore>) {
        let resolver = Arc::clone(&lock_unpoisoned(&self.state).resolver);
        resolver.record_mac1_drop(matched);
    }

    /// Background receive pump driving O(1) CID dispatch, fragment reassembly, and setup handoff.
    async fn run_pump(self: Arc<Self>, pump_guard: PumpAliveGuard) {
        let mut stop_rx = self.stop_tx.subscribe();
        let close_reason = loop {
            let _ = stop_rx.borrow_and_mark_seen();
            if self.is_closing() {
                break self.terminal_err();
            }
            if !self.has_inbound.load(Ordering::SeqCst)
                && self.outbound_refs.load(Ordering::SeqCst) == 0
                && self.try_retire_if_idle()
            {
                break CoreError::Closed;
            }
            let pkt = match race2(stop_rx.changed(), self.link.recv()).await {
                Either::Left(_) => continue,
                Either::Right(Ok(p)) => p,
                Either::Right(Err(err)) => break err,
            };
            self.dispatch_inbound_packet(pkt);
        };

        // Synchronized teardown (DG-04, DG-07, DG-16, PR-0004):
        // 1. Mark `closing = true` and record `close_reason` BEFORE closing circuit mailboxes so
        //    every `Binding::recv()` immediately sees the real carrier error.
        // 2. Synchronize registry removal with any concurrent `adopt_from` owner transfer.
        // 3. Extract `SlabHistory` into the owning registry's quarantine cache and track `pump_alive`.
        // 4. Drop `PortPermit` and scope references strictly outside locks.
        // 5. Capture `final_reason` & `closed_tx` clone -> `drop(stop_rx); drop(self)` ->
        //    `drop(pump_guard)` (`Ordering::Release`) -> `closed_tx.send(Some(final_reason))`.
        let mut dropped_permit: Option<PortPermit> = None;
        let mut dropped_scopes: Vec<Arc<ScopeCore>> = Vec::new();
        let mut fallback_delivery: Option<FallbackHistoryDelivery> = None;
        loop {
            let owner_opt = {
                let mut st = lock_unpoisoned(&self.state);
                st.closing = true;
                if st.close_reason.is_none() {
                    st.close_reason = Some(close_reason.clone());
                }
                st.owner.upgrade()
            };

            let Some(reg) = owner_opt else {
                // Strict lock order: Level 3 (`self.state`) -> Level 4 (`self.slab`).
                let mut st = lock_unpoisoned(&self.state);
                let now = self.clock.now();
                let history = lock_unpoisoned(&self.slab).drain_to_history(now);
                let fallbacks = st.take_live_history_fallbacks();
                if !fallbacks.is_empty() {
                    fallback_delivery = Some(FallbackHistoryDelivery {
                        fallbacks,
                        link_id: self.link_id,
                        history,
                        now,
                        pump_alive: Arc::clone(&self.pump_alive),
                    });
                }
                st.node_wide_gen = None;
                dropped_scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                self.has_inbound.store(false, Ordering::SeqCst);
                if dropped_permit.is_none() {
                    dropped_permit = st.port_permit.take();
                }
                break;
            };

            let mut reg_inner = lock_unpoisoned(&reg.inner);
            let mut st = lock_unpoisoned(&self.state);
            let still_owned = st
                .owner
                .upgrade()
                .is_some_and(|cur| Arc::ptr_eq(&cur, &reg));
            if !still_owned {
                drop(st);
                drop(reg_inner);
                continue;
            }
            let now = self.clock.now();
            let history = lock_unpoisoned(&self.slab).drain_to_history(now);
            let fallbacks: Vec<Arc<PortRegistry>> = st
                .take_live_history_fallbacks()
                .into_iter()
                .filter(|fb| !Arc::ptr_eq(fb, &reg))
                .collect();
            if !fallbacks.is_empty() {
                fallback_delivery = Some(FallbackHistoryDelivery {
                    fallbacks,
                    link_id: self.link_id,
                    history: history.clone(),
                    now,
                    pump_alive: Arc::clone(&self.pump_alive),
                });
            }
            if reg_inner
                .ports
                .get(&self.link_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self))
            {
                reg_inner.ports.remove(&self.link_id);
                reg_inner.retired_slabs.insert(self.link_id, history, now);
            }
            reg_inner.record_draining_pump(self.link_id, Arc::clone(&self.pump_alive));
            st.owner = Weak::new();
            st.node_wide_gen = None;
            dropped_scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
            self.has_inbound.store(false, Ordering::SeqCst);
            if dropped_permit.is_none() {
                dropped_permit = st.port_permit.take();
            }
            break;
        }

        drop(dropped_permit);
        drop(dropped_scopes);
        if let Some(delivery) = fallback_delivery {
            delivery.deliver();
        }
        let final_reason = self.terminal_err();
        let closed_tx = self.closed_tx.clone();
        drop(stop_rx);
        drop(self);
        drop(pump_guard);
        closed_tx.send(Some(final_reason));
    }

    /// Atomically removes this port from its owner registry iff still idle
    /// (`!has_inbound_ownership && outbound_refs == 0`), preserving CID generation history.
    fn try_retire_if_idle(self: &Arc<Self>) -> bool {
        let mut dropped_permit: Option<PortPermit> = None;
        let mut fallback_delivery: Option<FallbackHistoryDelivery> = None;
        let retired = loop {
            let owner_opt = {
                let st = lock_unpoisoned(&self.state);
                if st.closing {
                    break true;
                }
                if st.has_inbound_ownership() || self.outbound_refs.load(Ordering::SeqCst) > 0 {
                    break false;
                }
                st.owner.upgrade()
            };

            let Some(reg) = owner_opt else {
                let mut st = lock_unpoisoned(&self.state);
                if st.closing {
                    break true;
                }
                if st.has_inbound_ownership() || self.outbound_refs.load(Ordering::SeqCst) > 0 {
                    break false;
                }
                let now = self.clock.now();
                let history = lock_unpoisoned(&self.slab).drain_to_history(now);
                let fallbacks = st.take_live_history_fallbacks();
                if !fallbacks.is_empty() {
                    fallback_delivery = Some(FallbackHistoryDelivery {
                        fallbacks,
                        link_id: self.link_id,
                        history,
                        now,
                        pump_alive: Arc::clone(&self.pump_alive),
                    });
                }
                st.closing = true;
                if st.close_reason.is_none() {
                    st.close_reason = Some(CoreError::Closed);
                }
                dropped_permit = st.port_permit.take();
                break true;
            };

            let mut reg_inner = lock_unpoisoned(&reg.inner);
            let mut st = lock_unpoisoned(&self.state);
            if st.closing {
                break true;
            }
            let still_owned = st
                .owner
                .upgrade()
                .is_some_and(|cur| Arc::ptr_eq(&cur, &reg));
            if !still_owned {
                drop(st);
                drop(reg_inner);
                continue;
            }
            if st.has_inbound_ownership() || self.outbound_refs.load(Ordering::SeqCst) > 0 {
                break false;
            }
            let now = self.clock.now();
            let history = lock_unpoisoned(&self.slab).drain_to_history(now);
            let fallbacks: Vec<Arc<PortRegistry>> = st
                .take_live_history_fallbacks()
                .into_iter()
                .filter(|fb| !Arc::ptr_eq(fb, &reg))
                .collect();
            if !fallbacks.is_empty() {
                fallback_delivery = Some(FallbackHistoryDelivery {
                    fallbacks,
                    link_id: self.link_id,
                    history: history.clone(),
                    now,
                    pump_alive: Arc::clone(&self.pump_alive),
                });
            }
            if reg_inner
                .ports
                .get(&self.link_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, self))
            {
                reg_inner.ports.remove(&self.link_id);
                reg_inner.retired_slabs.insert(self.link_id, history, now);
            }
            reg_inner.record_draining_pump(self.link_id, Arc::clone(&self.pump_alive));
            st.closing = true;
            if st.close_reason.is_none() {
                st.close_reason = Some(CoreError::Closed);
            }
            st.owner = Weak::new();
            dropped_permit = st.port_permit.take();
            break true;
        };
        drop(dropped_permit);
        if let Some(delivery) = fallback_delivery {
            delivery.deliver();
        }
        retired
    }

    fn dispatch_inbound_packet(self: &Arc<Self>, mut pkt: PacketBuf) {
        // Hop-local `DG_PADDED` (`0x21`): peel strictly once in place at ingress (0 heap
        // allocations, 0 copies) before `route_cid`, `SlabTable`, `FragmentReassembler`,
        // Transit `TrafficGate`, or session handlers ever inspect the packet.
        if unwrap_dg_padded_in_place(&mut pkt).is_err() {
            return;
        }
        let bytes = pkt.payload();
        let Some(cid) = route_cid(bytes) else {
            return;
        };

        if !cid.is_unbound() {
            // O(1) SlabTable lookup & non-blocking 32-slot mailbox enqueue (Spec §6.2).
            let send_res = {
                let slab = lock_unpoisoned(&self.slab);
                slab.get(cid)
                    .map(|entry| (entry.tx.clone(), entry.metrics.clone()))
            };
            if let Some((tx, metrics)) = send_res {
                if let Err(async_channel::TrySendError::Full(_)) = tx.try_send(pkt) {
                    if let Some(m) = metrics {
                        m.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                        m.datagram_mailbox_drops_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return;
        }

        // Ignore inbound setups on outbound-only / detached ports.
        if !self.has_inbound.load(Ordering::Acquire) {
            return;
        }

        // Cid::UNBOUND: SETUP_FWD (0x11) or SETUP_FRAG (0x15).
        let Some(&op) = bytes.first() else {
            return;
        };
        match op {
            outer::SETUP_FRAG => self.handle_setup_frag(bytes),
            outer::SETUP_FWD => self.handle_setup_fwd(bytes, None),
            _ => {}
        }
    }

    fn handle_setup_frag(self: &Arc<Self>, packet: &[u8]) {
        let now = self.clock.now();
        let source_tag = self.link.source_tag();
        let mut challenge_scope_pad: Option<Arc<dyn PadPolicy>> = None;
        let (outcome, reack_kid) = {
            let mut reasm = lock_unpoisoned(&self.reassembler);
            let outcome = reasm.feed(packet, now, |kid, seg, has_mac2| {
                let Some(scope) = self.resolve_scope_for_setup(kid) else {
                    self.record_unknown_scope();
                    return OpeningVerdict::DropMac1;
                };
                if scope.pending.is_closed() {
                    return OpeningVerdict::NotAccepting;
                }
                let _ = scope.update_load();
                match scope.cookies.verify_segment(&source_tag, seg, has_mac2, now) {
                    CookieDecision::Drop => {
                        self.record_mac1_drop(Some(&scope));
                        OpeningVerdict::DropMac1
                    }
                    CookieDecision::Challenge(challenge) => {
                        scope
                            .metrics
                            .mac2_challenges_total
                            .fetch_add(1, Ordering::Relaxed);
                        challenge_scope_pad = scope.pad_policy.clone();
                        OpeningVerdict::Challenge(challenge)
                    }
                    CookieDecision::Verified(_) => OpeningVerdict::Verified,
                }
            });
            let reack_kid = if let FeedOutcome::ReAck(ack) = outcome {
                reasm.completed_scope_kid(FragmentKey {
                    upstream_cid: ack.upstream_cid,
                    message_id: ack.message_id,
                })
            } else {
                None
            };
            (outcome, reack_kid)
        };

        // `self.reassembler` is dropped; resolve fallback `PadPolicy` strictly outside all locks.
        match outcome {
            FeedOutcome::Ignore | FeedOutcome::NeedMore | FeedOutcome::DropMac1 => {}
            FeedOutcome::ReAck(ack) => {
                let scope_pad = reack_kid
                    .and_then(|kid| self.resolve_scope_for_setup(kid))
                    .and_then(|sc| sc.pad_policy.clone());
                let policy = self.link.pad_policy().or(scope_pad);
                self.try_send_stateless_setup(
                    PacketBuf::from_payload(&ack.encode()),
                    policy.as_deref(),
                );
            }
            FeedOutcome::Challenge {
                upstream_cid,
                challenge,
            } => {
                let frame = SetupCookieFrame {
                    distance: 0,
                    target_cid: upstream_cid,
                    challenge,
                }
                .encode();
                let policy = self.link.pad_policy().or(challenge_scope_pad);
                self.try_send_stateless_setup(PacketBuf::from_payload(&frame), policy.as_deref());
            }
            FeedOutcome::Complete { wire, key } => {
                let receipt = FragmentReceipt::new(Arc::clone(&self.reassembler), key);
                self.handle_setup_fwd(&wire, Some(receipt));
            }
        }
    }

    fn handle_setup_fwd(self: &Arc<Self>, wire: &[u8], receipt: Option<FragmentReceipt>) {
        // Zero-allocation pre-validation on `&[u8]` before allocating `Vec<u8>` or spawning!
        let Ok(hdr) = ForwardHeader::parse(wire) else {
            return;
        };
        if hdr.upstream.is_unbound() {
            return;
        }
        let Ok(seg) = ParsedSegment::parse_full(&wire[FWD_HEADER..]) else {
            return;
        };
        if seg.prefix.plane != Plane::Datagram || seg.encrypted.len() > MAX_SEGMENT {
            return;
        }
        let Some(scope) = self.resolve_scope_for_setup(seg.scope_kid()) else {
            self.record_unknown_scope();
            return;
        };
        if !scope
            .cookies
            .verify_mac1_only(seg.encrypted, seg.prefix.has_mac2)
        {
            self.record_mac1_drop(Some(&scope));
            return;
        }

        // Track AdmissionAttempt (Idle/Rejected -> Pending; sticky Admitted unaffected).
        let attempt = self.admission.begin_attempt();

        let (setup_handler, node_pending_gate) = {
            let st = lock_unpoisoned(&self.state);
            if st.closing {
                return;
            }
            (Arc::clone(&st.setup_handler), st.node_pending.clone())
        };

        let node_pending_permit = match node_pending_gate {
            Some(ref gate) => match gate.try_acquire() {
                Ok(p) => Some(p),
                Err(_) => return,
            },
            None => None,
        };

        let Ok(pending_permit) = scope.try_acquire_pending() else {
            return;
        };

        setup_handler.spawn_setup(
            scope,
            Arc::clone(self),
            wire.to_vec(),
            receipt,
            attempt,
            pending_permit,
            node_pending_permit,
        );
    }
}

// ---------------------------------------------------------------------------
// Binding RAII Guard
// ---------------------------------------------------------------------------

/// RAII circuit CID binding on a [`DatagramPort`] with a 32-slot inbound mailbox.
pub(crate) struct Binding {
    port: Arc<DatagramPort>,
    cid: Cid,
    rx: async_channel::Receiver<PacketBuf>,
    pad_policy: Option<Arc<dyn PadPolicy>>,
    tx_frame_index: AtomicU64,
    _hold: OutboundPortHold,
}

impl Binding {
    #[must_use]
    pub const fn cid(&self) -> Cid {
        self.cid
    }

    #[must_use]
    pub fn port_arc(&self) -> Arc<DatagramPort> {
        Arc::clone(&self.port)
    }

    #[must_use]
    pub fn is_port_closing(&self) -> bool {
        self.port.is_closing()
    }

    /// Resets per-circuit outbound `PadPolicy` `frame_index` back to `0` for cookie-retry attempts.
    #[inline]
    pub fn reset_tx_frame_index(&self) {
        self.tx_frame_index.store(0, Ordering::Relaxed);
    }

    /// Discards any queued stale packets from this binding's mailbox before reusing it on retry
    /// and resets `tx_frame_index` to `0` for deterministic cookie-retry indexing.
    pub fn drain_rx(&self) {
        while self.rx.try_recv().is_ok() {}
        self.reset_tx_frame_index();
    }

    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.port.mtu()
    }

    #[must_use]
    pub fn mtu_watch(&self) -> MtuWatch {
        self.port.mtu_watch()
    }

    /// Receives the next packet routed to this binding's CID, propagating the port's real
    /// terminal carrier error if the underlying link failed (DG-16).
    pub async fn recv(&self) -> Result<PacketBuf, CoreError> {
        self.rx
            .recv()
            .await
            .map_err(|_| self.port.terminal_err())
    }

    #[inline]
    fn maybe_wrap_padded(
        &self,
        pkt: &mut PacketBuf,
        kind: PadFrameKind,
        effective_mtu: u16,
    ) -> bool {
        let Some(policy) = self.pad_policy.as_ref() else {
            return false;
        };
        let idx = self.tx_frame_index.fetch_add(1, Ordering::Relaxed);
        let req = policy.pad_len(kind, idx, pkt.len());
        try_wrap_dg_padded(pkt, req, effective_mtu)
    }

    /// Non-blocking transmit with hop-local `DG_PADDED` (`0x21`) wrapping clamped to
    /// `effective_mtu`, plus one-shot in-place `0x21` peel-and-retry if `try_send` returns
    /// `MtuTooSmall(bound)` and `inner_len <= bound`.
    pub fn send_now_kind(
        &self,
        mut packet: PacketBuf,
        kind: PadFrameKind,
        effective_mtu: u16,
    ) -> Result<(), CoreError> {
        let inner_len = packet.len();
        let is_wrapped = self.maybe_wrap_padded(&mut packet, kind, effective_mtu);
        match self.port.link.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError {
                error: CoreError::MtuTooSmall(bound),
                packet: mut returned,
            }) if is_wrapped && inner_len <= usize::from(bound) => {
                if unwrap_dg_padded_in_place(&mut returned).is_ok() {
                    self.port.link.try_send(returned).map_err(CoreError::from)
                } else {
                    Err(CoreError::MtuTooSmall(bound))
                }
            }
            Err(err) => Err(err.error),
        }
    }

    /// Waits for link send readiness and retries transient [`CoreError::WouldBlock`] until
    /// accepted, a fatal error occurs, or `deadline` expires (DG-09), wrapping `DG_PADDED`
    /// (`0x21`) at most once before the retry loop and recovering from `MtuTooSmall(bound)`
    /// via in-place `0x21` peel whenever `inner_len <= bound`.
    pub async fn send_reliable_until_kind(
        &self,
        mut packet: PacketBuf,
        kind: PadFrameKind,
        clock: &dyn Clock,
        deadline: MonotonicTime,
    ) -> Result<(), CoreError> {
        let inner_len = packet.len();
        let mut is_wrapped = self.maybe_wrap_padded(&mut packet, kind, self.mtu());
        with_deadline(clock, deadline, async {
            let mut consecutive_would_block = 0u32;
            loop {
                self.port.link.send_ready().await?;
                match self.port.link.try_send(packet) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(bound),
                        packet: mut returned,
                    }) if is_wrapped && inner_len <= usize::from(bound) => {
                        if unwrap_dg_padded_in_place(&mut returned).is_ok() {
                            is_wrapped = false;
                            packet = returned;
                            continue;
                        }
                        return Err(CoreError::MtuTooSmall(bound));
                    }
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        packet: returned,
                    }) => {
                        packet = returned;
                        consecutive_would_block = consecutive_would_block.saturating_add(1);
                        if consecutive_would_block < 4 {
                            yield_once().await;
                        } else {
                            clock.sleep(Duration::from_millis(10)).await;
                        }
                    }
                    Err(err) => return Err(err.error),
                }
            }
        })
        .await
    }

    /// Best-effort bounded send (`50 ms`) with hop-local `DG_PADDED` (`0x21`) wrapping clamped
    /// to `effective_mtu` and in-place `0x21` peel recovery on `MtuTooSmall`.
    pub async fn send_best_effort_kind(
        &self,
        mut packet: PacketBuf,
        kind: PadFrameKind,
        effective_mtu: u16,
    ) {
        let inner_len = packet.len();
        let is_wrapped = self.maybe_wrap_padded(&mut packet, kind, effective_mtu);
        self.port
            .send_best_effort_with_peel(packet, inner_len, is_wrapped)
            .await;
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        let mut slab = lock_unpoisoned(&self.port.slab);
        let _ = slab.remove(self.cid, self.port.clock.now());
    }
}

async fn yield_once() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// hold_for_cookie_retry (Spec §6.2 Datagram Step 4)
// ---------------------------------------------------------------------------

/// Retains an outbound [`DatagramPort`] alive until `expires_at` (matching the scope's
/// configured `setup_timeout`, default `3 s`) after forwarding a `SETUP_COOKIE` upstream so
/// the link's `source_tag` remains stable across Origin's retry, releasing immediately on scope
/// shutdown OR `ScopeInstance` drop via [`wait_signal`].
pub(crate) fn hold_for_cookie_retry(
    port: Arc<DatagramPort>,
    expires_at: MonotonicTime,
    mut shutdown_rx: WatchReceiver<bool>,
    clock: Arc<dyn Clock>,
    spawner: &dyn TaskSpawner,
) {
    let Ok(hold) = port.try_acquire_outbound_hold() else {
        return;
    };
    spawner.spawn(Box::pin(async move {
        let _ = race2(wait_signal(&mut shutdown_rx), clock.sleep_until(expires_at)).await;
        drop(hold);
    }));
}

// ---------------------------------------------------------------------------
// SetupReplies — Auto-Fragmenting Datagram Setup Sender/Receiver (Spec §5.6 & §6.1)
// ---------------------------------------------------------------------------

/// Sends a datagram `SETUP_FWD` flight (automatically fragmenting into `2..=8` `SETUP_FRAG`
/// packets if `wire.len() > binding.mtu()`), drives `[150, 300, 600]` ms burst retries until
/// `SETUP_FRAG_ACK`, and yields raw candidate setup reply packets for caller verification.
pub(crate) struct SetupReplies<'a> {
    binding: &'a Binding,
    clock: &'a dyn Clock,
    burst: Option<FragmentBurst>,
    next_retry: Option<MonotonicTime>,
}

impl<'a> SetupReplies<'a> {
    /// Transmits a datagram setup flight:
    /// - Single-packet unfragmented `SETUP_FWD`: waits for link readiness and retries `WouldBlock`
    ///   within `deadline` (DG-09).
    /// - Fragmented `SETUP_FRAG` burst: transmits all fragments ignoring per-fragment `WouldBlock`
    ///   and schedules `[150, 300, 600]` ms retries (Spec §5.6).
    pub async fn send(
        binding: &'a Binding,
        wire: &[u8],
        clock: &'a dyn Clock,
        deadline: MonotonicTime,
    ) -> Result<Self, CoreError> {
        let prepared = FragmentBurst::prepare(wire, binding.mtu(), binding.cid())?;
        match prepared {
            PreparedFlight::Single(pkt) => {
                binding
                    .send_reliable_until_kind(pkt, PadFrameKind::Setup, clock, deadline)
                    .await?;
                Ok(Self {
                    binding,
                    clock,
                    burst: None,
                    next_retry: None,
                })
            }
            PreparedFlight::Fragmented(burst) => {
                for frame in burst.frames() {
                    send_ignoring_would_block(binding, frame.clone(), PadFrameKind::Setup)?;
                }
                let next_retry = burst.next_retry_deadline(clock.now());
                Ok(Self {
                    binding,
                    clock,
                    burst: Some(burst),
                    next_retry,
                })
            }
        }
    }

    /// Waits for the next non-`SETUP_FRAG_ACK` packet on `binding` within `deadline`,
    /// automatically retransmitting unacknowledged fragment bursts along `[150, 300, 600]` ms.
    pub async fn next_reply(&mut self, deadline: MonotonicTime) -> Result<PacketBuf, CoreError> {
        loop {
            if self.clock.now() >= deadline {
                return Err(CoreError::Timeout);
            }

            let retry_at = self.next_retry;
            enum Ev {
                Recv(Result<PacketBuf, CoreError>),
                Retry,
                Deadline,
            }

            let ev = {
                let mut recv_fut = Box::pin(self.binding.recv());
                let mut retry_fut = Box::pin(sleep_optional(self.clock, retry_at));
                let mut dl_fut = Box::pin(self.clock.sleep_until(deadline));
                poll_fn(|cx| {
                    if let Poll::Ready(res) = recv_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::Recv(res));
                    }
                    if let Poll::Ready(()) = dl_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::Deadline);
                    }
                    if let Poll::Ready(()) = retry_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::Retry);
                    }
                    Poll::Pending
                })
                .await
            };

            match ev {
                Ev::Deadline => return Err(CoreError::Timeout),
                Ev::Retry => {
                    if let Some(ref mut burst) = self.burst {
                        if !burst.is_acked() {
                            for frame in burst.frames() {
                                send_ignoring_would_block(
                                    self.binding,
                                    frame.clone(),
                                    PadFrameKind::Setup,
                                )?;
                            }
                            burst.mark_retry_sent();
                            self.next_retry = burst.next_retry_deadline(self.clock.now());
                        } else {
                            self.next_retry = None;
                        }
                    } else {
                        self.next_retry = None;
                    }
                }
                Ev::Recv(Err(err)) => return Err(err),
                Ev::Recv(Ok(pkt)) => {
                    if pkt.payload().first() == Some(&outer::SETUP_FRAG_ACK) {
                        if let (Some(burst), Ok(ack)) =
                            (self.burst.as_mut(), SetupFragAck::parse(pkt.payload()))
                        {
                            if burst.on_ack(&ack) {
                                self.next_retry = None;
                            }
                        }
                        continue;
                    }
                    return Ok(pkt);
                }
            }
        }
    }
}

fn send_ignoring_would_block(
    binding: &Binding,
    pkt: PacketBuf,
    kind: PadFrameKind,
) -> Result<(), CoreError> {
    match binding.send_now_kind(pkt, kind, binding.mtu()) {
        Ok(()) | Err(CoreError::WouldBlock) => Ok(()),
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Bounded Per-LinkId Retired Slab Generation Cache (DG-07, R2-DG-03, Spec §6.5)
// ---------------------------------------------------------------------------

struct RetiredCacheEntry {
    history: SlabHistory,
    seq: u64,
}

struct RetiredSlabCache {
    entries: HashMap<LinkId, RetiredCacheEntry>,
    expiry_heap: BinaryHeap<Reverse<(MonotonicTime, u64, LinkId)>>,
    next_seq: u64,
    max_entries: usize,
}

impl RetiredSlabCache {
    fn new(max_ports: usize) -> Self {
        Self {
            entries: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
            next_seq: 1,
            max_entries: max_ports.saturating_mul(4).clamp(64, 16_384),
        }
    }

    fn prune(&mut self, now: MonotonicTime) {
        while let Some(&Reverse((_, seq, id))) = self.expiry_heap.peek() {
            match self.entries.get(&id) {
                None => {
                    self.expiry_heap.pop();
                }
                Some(entry) if entry.seq != seq => {
                    self.expiry_heap.pop();
                }
                Some(entry) if entry.history.is_expired(now) => {
                    self.expiry_heap.pop();
                    self.entries.remove(&id);
                }
                Some(_) => break,
            }
        }
    }

    /// Returns `true` if attaching a brand-new unrelated `link_id` would exceed the quarantine
    /// history budget (applying `CoreError::Busy` backpressure instead of evicting unexpired
    /// 60-second CID wrap quarantine histories, R2-DG-03).
    ///
    /// Reattaching a `link_id` that already has an entry in this cache is ALWAYS allowed because
    /// it consumes its existing entry rather than increasing cache occupancy.
    fn is_saturated_for(&mut self, link_id: LinkId, now: MonotonicTime) -> bool {
        self.prune(now);
        if self.entries.contains_key(&link_id) {
            return false;
        }
        self.entries.len() >= self.max_entries
    }

    /// Inserts a non-empty, unexpired `SlabHistory`, NEVER evicting any unexpired entry (R2-DG-03).
    fn insert(&mut self, link_id: LinkId, history: SlabHistory, now: MonotonicTime) {
        if history.is_empty() || history.is_expired(now) {
            return;
        }
        self.prune(now);
        if let Some(existing) = self.entries.get(&link_id) {
            if !existing.history.is_expired(now)
                && existing.history.retired_at() > history.retired_at()
            {
                return;
            }
        }
        let retired_at = history.retired_at();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.entries
            .insert(link_id, RetiredCacheEntry { history, seq });
        self.expiry_heap.push(Reverse((retired_at, seq, link_id)));

        // Compact superseded/removed heap tombstones only (never evict live unexpired entries).
        let compact_threshold = self.entries.len().saturating_mul(2).max(64);
        if self.expiry_heap.len() > compact_threshold {
            self.expiry_heap.clear();
            for (&id, entry) in &self.entries {
                self.expiry_heap
                    .push(Reverse((entry.history.retired_at(), entry.seq, id)));
            }
        }
    }

    fn take(&mut self, link_id: LinkId, now: MonotonicTime) -> Option<SlabHistory> {
        self.prune(now);
        self.entries
            .remove(&link_id)
            .map(|e| e.history)
            .filter(|h| !h.is_expired(now))
    }

    fn snapshot_unexpired(&mut self, now: MonotonicTime) -> Vec<(LinkId, SlabHistory)> {
        self.prune(now);
        self.entries
            .iter()
            .filter(|(_, e)| !e.history.is_expired(now))
            .map(|(&id, e)| (id, e.history.clone()))
            .collect()
    }

    fn drain_into(
        &mut self,
        dst: &mut Self,
        active_in_dst: &HashMap<LinkId, Arc<DatagramPort>>,
        now: MonotonicTime,
    ) {
        self.prune(now);
        dst.prune(now);
        self.expiry_heap.clear();
        for (link_id, entry) in self.entries.drain() {
            if !entry.history.is_expired(now) && !active_in_dst.contains_key(&link_id) {
                dst.insert(link_id, entry.history, now);
            }
        }
    }
}

fn pick_newer_history(a: Option<SlabHistory>, b: Option<SlabHistory>) -> Option<SlabHistory> {
    match (a, b) {
        (Some(ha), Some(hb)) => {
            if ha.retired_at() >= hb.retired_at() {
                Some(ha)
            } else {
                Some(hb)
            }
        }
        (Some(h), None) | (None, Some(h)) => Some(h),
        (None, None) => None,
    }
}

// ---------------------------------------------------------------------------
// PortRegistry & PortSlot (Deduplication & Atomic Node Adoption, Spec §8.2)
// ---------------------------------------------------------------------------

const DRAINING_PRUNE_MIN: usize = 64;

struct RegistryInner {
    ports: HashMap<LinkId, Arc<DatagramPort>>,
    retired_slabs: RetiredSlabCache,
    /// Weak references to ports still owned/kept alive by a prior Node across unmount or Node
    /// drop (R2-DG-02), ensuring one logical `LinkId` never runs two concurrent receive pumps.
    observed_live_ports: HashMap<LinkId, Weak<DatagramPort>>,
    /// Single-pump guard tracking retired/closing ports whose woken `run_pump` tasks have not yet
    /// finished exiting and dropping `Arc<dyn DatagramLink>` (PR-0004).
    draining_pumps: HashMap<LinkId, Arc<AtomicBool>>,
    draining_prune_at: usize,
    adopted_by: Option<Weak<PortRegistry>>,
    ingress_closed: bool,
}

impl RegistryInner {
    fn is_pump_draining(&mut self, link_id: LinkId) -> bool {
        let Some(alive) = self.draining_pumps.get(&link_id) else {
            return false;
        };
        if alive.load(Ordering::Acquire) {
            true
        } else {
            self.draining_pumps.remove(&link_id);
            false
        }
    }

    fn record_draining_pump(&mut self, link_id: LinkId, pump_alive: Arc<AtomicBool>) {
        if !pump_alive.load(Ordering::Acquire) {
            if self
                .draining_pumps
                .get(&link_id)
                .is_some_and(|existing| !existing.load(Ordering::Acquire))
            {
                self.draining_pumps.remove(&link_id);
            }
            return;
        }
        if self.draining_pumps.len() >= self.draining_prune_at {
            self.draining_pumps
                .retain(|_, alive| alive.load(Ordering::Acquire));
            self.draining_prune_at = self
                .draining_pumps
                .len()
                .saturating_mul(2)
                .max(DRAINING_PRUNE_MIN);
        }
        self.draining_pumps.insert(link_id, pump_alive);
    }

    fn prune_dead_draining_pumps(&mut self) {
        self.draining_pumps
            .retain(|_, alive| alive.load(Ordering::Acquire));
        self.draining_prune_at = self
            .draining_pumps
            .len()
            .saturating_mul(2)
            .max(DRAINING_PRUNE_MIN);
    }

    /// Prunes any `closing` ports still sitting in `self.ports`, preserving their `SlabHistory`,
    /// recording their `pump_alive` flag in `draining_pumps`, and returning any `PortPermit`s so
    /// the caller can drop them immediately outside locks.
    fn prune_closing_ports(
        &mut self,
        now: MonotonicTime,
        owner: Option<&Arc<PortRegistry>>,
        dropped_permits: &mut Vec<PortPermit>,
        dropped_scopes: &mut Vec<Arc<ScopeCore>>,
        fallback_histories: &mut Vec<FallbackHistoryDelivery>,
    ) {
        let closing_ids: Vec<LinkId> = self
            .ports
            .iter()
            .filter_map(|(&id, port)| lock_unpoisoned(&port.state).closing.then_some(id))
            .collect();
        for id in closing_ids {
            if let Some(port) = self.ports.remove(&id) {
                let mut st = lock_unpoisoned(&port.state);
                let hist = lock_unpoisoned(&port.slab).drain_to_history(now);
                let fallbacks: Vec<Arc<PortRegistry>> = st
                    .take_live_history_fallbacks()
                    .into_iter()
                    .filter(|fb| owner.is_none_or(|o| !Arc::ptr_eq(fb, o)))
                    .collect();
                if !fallbacks.is_empty() {
                    fallback_histories.push(FallbackHistoryDelivery {
                        fallbacks,
                        link_id: id,
                        history: hist.clone(),
                        now,
                        pump_alive: Arc::clone(&port.pump_alive),
                    });
                }
                self.retired_slabs.insert(id, hist, now);
                st.owner = Weak::new();
                st.node_wide_gen = None;
                dropped_scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                port.has_inbound.store(false, Ordering::SeqCst);
                if let Some(p) = st.port_permit.take() {
                    dropped_permits.push(p);
                }
                drop(st);
                self.record_draining_pump(id, Arc::clone(&port.pump_alive));
            }
        }
    }

    /// Checks whether a port recorded across unmount is still live (`!closing`), lazily pruning
    /// dead or already-closing entries (recording closing pumps in `draining_pumps`, Lock 2 -> 3).
    fn find_observed_live_port(&mut self, link_id: LinkId) -> Option<Arc<DatagramPort>> {
        let weak = self.observed_live_ports.get(&link_id)?;
        let Some(port) = weak.upgrade() else {
            self.observed_live_ports.remove(&link_id);
            return None;
        };
        if lock_unpoisoned(&port.state).closing {
            self.observed_live_ports.remove(&link_id);
            self.record_draining_pump(link_id, Arc::clone(&port.pump_alive));
            return None;
        }
        Some(port)
    }

    fn prune_dead_observed_ports(&mut self) {
        self.observed_live_ports
            .retain(|_, weak| weak.strong_count() > 0);
    }
}

pub(crate) struct DropHandoffSnapshot {
    live_ports: Vec<(LinkId, Weak<DatagramPort>)>,
    retired_slabs: Vec<(LinkId, SlabHistory)>,
    draining_pumps: Vec<(LinkId, Arc<AtomicBool>)>,
}

enum PriorLookup {
    None(Option<(Arc<PortRegistry>, SlabHistory)>),
    LivePort(Arc<DatagramPort>, Option<(Arc<PortRegistry>, SlabHistory)>),
    DrainingPump(Option<(Arc<PortRegistry>, SlabHistory)>),
}

/// Registry deduplicating active [`DatagramPort`]s by [`LinkId`] (Lock Level 2).
pub(crate) struct PortRegistry {
    inner: Mutex<RegistryInner>,
    /// Weak references to former hosting `Node` registries seen across unmount transitions
    /// (independent leaf mutex; NEVER locked while holding `inner`, R2-DG-02).
    prior_registries: Mutex<Vec<Weak<PortRegistry>>>,
    port_sem: Arc<CloseableSemaphore>,
    metric_owner: PortMetricOwner,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    resolver: Arc<dyn ScopeResolver>,
    setup_handler: Arc<dyn DatagramSetupHandler>,
    node_pending: Option<Arc<NodePendingGate>>,
}

impl PortRegistry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_ports: usize,
        metric_owner: PortMetricOwner,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
        resolver: Arc<dyn ScopeResolver>,
        setup_handler: Arc<dyn DatagramSetupHandler>,
        node_pending: Option<Arc<NodePendingGate>>,
    ) -> Arc<Self> {
        let cap = max_ports.max(1);
        Arc::new(Self {
            inner: Mutex::new(RegistryInner {
                ports: HashMap::new(),
                retired_slabs: RetiredSlabCache::new(cap),
                observed_live_ports: HashMap::new(),
                draining_pumps: HashMap::new(),
                draining_prune_at: DRAINING_PRUNE_MIN,
                adopted_by: None,
                ingress_closed: false,
            }),
            prior_registries: Mutex::new(Vec::new()),
            port_sem: CloseableSemaphore::new(cap),
            metric_owner,
            clock,
            spawner,
            resolver,
            setup_handler,
            node_pending,
        })
    }

    fn live_prior_registries(self: &Arc<Self>) -> Vec<Arc<PortRegistry>> {
        let mut priors = lock_unpoisoned(&self.prior_registries);
        let mut live = Vec::new();
        priors.retain(|w| match w.upgrade() {
            Some(arc) if !Arc::ptr_eq(&arc, self) => {
                live.push(arc);
                true
            }
            _ => false,
        });
        live
    }

    fn record_prior_registry(self: &Arc<Self>, prior: &Arc<PortRegistry>) {
        if Arc::ptr_eq(self, prior) {
            return;
        }
        let mut priors = lock_unpoisoned(&self.prior_registries);
        priors.retain(|w| w.strong_count() > 0);
        if !priors
            .iter()
            .any(|w| w.upgrade().is_some_and(|p| Arc::ptr_eq(&p, prior)))
        {
            priors.push(Arc::downgrade(prior));
        }
    }

    fn record_observed_live_ports(&self, live_ports: Vec<(LinkId, Weak<DatagramPort>)>) {
        if live_ports.is_empty() {
            return;
        }
        let mut reg = lock_unpoisoned(&self.inner);
        reg.prune_dead_observed_ports();
        for (link_id, weak) in live_ports {
            if !reg.ports.contains_key(&link_id) {
                reg.observed_live_ports.insert(link_id, weak);
            }
        }
    }

    fn merge_retired_slabs(&self, slabs: Vec<(LinkId, SlabHistory)>, now: MonotonicTime) {
        if slabs.is_empty() {
            return;
        }
        let mut reg = lock_unpoisoned(&self.inner);
        for (link_id, hist) in slabs {
            if !reg.ports.contains_key(&link_id) {
                reg.retired_slabs.insert(link_id, hist, now);
            }
        }
    }

    fn merge_draining_pumps(&self, pumps: Vec<(LinkId, Arc<AtomicBool>)>) {
        if pumps.is_empty() {
            return;
        }
        let mut reg = lock_unpoisoned(&self.inner);
        for (link_id, pump_alive) in pumps {
            if pump_alive.load(Ordering::Acquire) && !reg.ports.contains_key(&link_id) {
                reg.record_draining_pump(link_id, pump_alive);
            }
        }
    }

    /// Receives a retired port's `SlabHistory` and draining-pump guard from a port whose primary
    /// owner registry was dropped or shut down after this registry observed the live port (CE-04).
    ///
    /// Follows an active `adopted_by` redirect without ever nesting two Level 2 registry locks.
    fn receive_fallback_retirement(
        &self,
        link_id: LinkId,
        mut history: Option<SlabHistory>,
        now: MonotonicTime,
        mut pump_alive: Option<Arc<AtomicBool>>,
    ) {
        let redirect = {
            let mut reg = lock_unpoisoned(&self.inner);
            if let Some(adopted) = reg.adopted_by.as_ref().and_then(Weak::upgrade) {
                Some(adopted)
            } else {
                if !reg.ports.contains_key(&link_id) {
                    if let Some(hist) = history.take() {
                        reg.retired_slabs.insert(link_id, hist, now);
                    }
                    if let Some(alive) = pump_alive.take() {
                        reg.record_draining_pump(link_id, alive);
                    }
                }
                None
            }
        };
        if let Some(adopted) = redirect {
            let mut reg = lock_unpoisoned(&adopted.inner);
            if !reg.ports.contains_key(&link_id) {
                if let Some(hist) = history.take() {
                    reg.retired_slabs.insert(link_id, hist, now);
                }
                if let Some(alive) = pump_alive.take() {
                    reg.record_draining_pump(link_id, alive);
                }
            }
        }
    }

    /// Inspects prior hosting registries ONE AT A TIME (never nesting Level 2 locks) to detect
    /// a still-live port or live draining pump for `link_id`, or inherit its unexpired retired
    /// `SlabHistory` (R2-DG-02, PR-0004).
    fn check_prior_registries(
        self: &Arc<Self>,
        link_id: LinkId,
        now: MonotonicTime,
        deferred: &mut DeferredDrops,
    ) -> PriorLookup {
        let mut inherited: Option<(Arc<PortRegistry>, SlabHistory)> = None;
        for prior in self.live_prior_registries() {
            let mut dropped_permits = Vec::new();
            let mut dropped_scopes = Vec::new();
            let (live_port, draining) = {
                let mut preg = lock_unpoisoned(&prior.inner);
                let live_port = if let Some(existing) = preg.ports.get(&link_id).cloned() {
                    let mut st = lock_unpoisoned(&existing.state);
                    if st.closing {
                        let hist = lock_unpoisoned(&existing.slab).drain_to_history(now);
                        let fallbacks: Vec<Arc<PortRegistry>> = st
                            .take_live_history_fallbacks()
                            .into_iter()
                            .filter(|fb| !Arc::ptr_eq(fb, &prior))
                            .collect();
                        if !fallbacks.is_empty() {
                            deferred.fallback_histories.push(FallbackHistoryDelivery {
                                fallbacks,
                                link_id,
                                history: hist.clone(),
                                now,
                                pump_alive: Arc::clone(&existing.pump_alive),
                            });
                        }
                        preg.ports.remove(&link_id);
                        preg.retired_slabs.insert(link_id, hist, now);
                        st.owner = Weak::new();
                        st.node_wide_gen = None;
                        dropped_scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                        existing.has_inbound.store(false, Ordering::SeqCst);
                        if let Some(p) = st.port_permit.take() {
                            dropped_permits.push(p);
                        }
                        drop(st);
                        preg.record_draining_pump(link_id, Arc::clone(&existing.pump_alive));
                        None
                    } else {
                        drop(st);
                        Some(existing)
                    }
                } else {
                    None
                };
                let draining = live_port.is_none() && preg.is_pump_draining(link_id);
                (live_port, draining)
            };
            drop(dropped_permits);
            drop(dropped_scopes);

            if let Some(port) = live_port {
                return PriorLookup::LivePort(port, inherited);
            }
            if draining {
                return PriorLookup::DrainingPump(inherited);
            }

            if inherited.is_none() {
                let hist = lock_unpoisoned(&prior.inner)
                    .retired_slabs
                    .take(link_id, now);
                if let Some(hist) = hist {
                    inherited = Some((prior, hist));
                }
            }
        }
        PriorLookup::None(inherited)
    }

    fn restore_inherited_history(
        inherited: Option<(Arc<PortRegistry>, SlabHistory)>,
        link_id: LinkId,
        now: MonotonicTime,
    ) {
        if let Some((prior, hist)) = inherited {
            lock_unpoisoned(&prior.inner)
                .retired_slabs
                .insert(link_id, hist, now);
        }
    }

    /// Detaches inbound ownership matching `(target, expected_gen)` on `link_id`, deferring
    /// permit/scope drops and pump wakeups into `deferred` so callers (such as `PortSlot`) can
    /// release outer locks strictly before dropping or waking.
    fn detach_inbound_prepared(
        &self,
        link_id: LinkId,
        target: DetachTarget,
        expected_gen: Option<u64>,
        deferred: &mut DeferredDetach,
    ) -> bool {
        if let Some(target_reg) = {
            let reg = lock_unpoisoned(&self.inner);
            reg.adopted_by.as_ref().and_then(Weak::upgrade)
        } {
            return target_reg.detach_inbound_prepared(link_id, target, expected_gen, deferred);
        }

        let (detached, redirect) = {
            let mut reg = lock_unpoisoned(&self.inner);
            if let Some(target_reg) = reg.adopted_by.as_ref().and_then(Weak::upgrade) {
                (false, Some(target_reg))
            } else if let Some(port) = reg.ports.get(&link_id).cloned() {
                let mut st = lock_unpoisoned(&port.state);
                if st.closing || !st.matches_detach_target(target, expected_gen) {
                    (false, None)
                } else {
                    if let Some(removed_scope) = st.remove_detach_target(target) {
                        deferred.scopes.push(removed_scope);
                    }
                    let has_inbound_now = st.has_inbound_ownership();
                    port.has_inbound.store(has_inbound_now, Ordering::SeqCst);

                    if !has_inbound_now && port.outbound_refs.load(Ordering::SeqCst) == 0 {
                        let now = self.clock.now();
                        let history = lock_unpoisoned(&port.slab).drain_to_history(now);
                        let fallbacks = st.take_live_history_fallbacks();
                        if !fallbacks.is_empty() {
                            deferred.fallback_histories.push(FallbackHistoryDelivery {
                                fallbacks,
                                link_id,
                                history: history.clone(),
                                now,
                                pump_alive: Arc::clone(&port.pump_alive),
                            });
                        }
                        reg.ports.remove(&link_id);
                        reg.retired_slabs.insert(link_id, history, now);
                        reg.record_draining_pump(link_id, Arc::clone(&port.pump_alive));
                        st.closing = true;
                        if st.close_reason.is_none() {
                            st.close_reason = Some(CoreError::Closed);
                        }
                        st.owner = Weak::new();
                        if let Some(p) = st.port_permit.take() {
                            deferred.permits.push(p);
                        }
                        drop(st);
                        deferred.to_wake.push(port);
                    }
                    (true, None)
                }
            } else {
                (false, None)
            }
        };

        if let Some(target_reg) = redirect {
            return target_reg.detach_inbound_prepared(link_id, target, expected_gen, deferred);
        }
        detached
    }

    /// Detaches inbound ownership for `target` on `link_id`, dropping deferred resources and
    /// waking any retiring receive pump strictly after releasing all locks.
    pub fn detach_inbound(
        &self,
        link_id: LinkId,
        target: DetachTarget,
        expected_gen: Option<u64>,
    ) -> bool {
        let mut deferred = DeferredDetach::default();
        let detached = self.detach_inbound_prepared(link_id, target, expected_gen, &mut deferred);
        deferred.finish();
        detached
    }

    /// Attaches an inbound `DatagramLink` (deduplicating by `LinkId` into one `DatagramPort`/`SlabTable`),
    /// spawning any new pump task strictly AFTER releasing all locks.
    pub fn attach_inbound(
        self: &Arc<Self>,
        link: Arc<dyn DatagramLink>,
        scope: Option<Arc<ScopeCore>>,
        node_wide: bool,
    ) -> Result<DatagramIngress, CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = self.attach_inbound_prepared(link, scope, node_wide, &mut deferred);
        deferred.finish();
        let (ingress, to_spawn) = res?;
        if let Some((spawner, port, pump_guard)) = to_spawn {
            spawner.spawn(Box::pin(port.run_pump(pump_guard)));
        }
        Ok(ingress)
    }

    fn attach_inbound_prepared(
        self: &Arc<Self>,
        link: Arc<dyn DatagramLink>,
        scope: Option<Arc<ScopeCore>>,
        node_wide: bool,
        deferred: &mut DeferredDrops,
    ) -> Result<(DatagramIngress, Option<SpawnPump>), CoreError> {
        let link_id = link.link_id();
        let now = self.clock.now();

        // Fast redirect check when already adopted by a Node.
        if let Some(target) = {
            let reg = lock_unpoisoned(&self.inner);
            reg.adopted_by.as_ref().and_then(Weak::upgrade)
        } {
            return target.attach_inbound_prepared(link, scope, node_wide, deferred);
        }

        // Coordinate live `LinkId` ownership across unmount transitions (R2-DG-02, PR-0004):
        // never spawn a second receive pump while a prior Node registry still holds a live or
        // draining port.
        let mut inherited = match self.check_prior_registries(link_id, now, deferred) {
            PriorLookup::LivePort(_, inh) | PriorLookup::DrainingPump(inh) => {
                Self::restore_inherited_history(inh, link_id, now);
                return Err(CoreError::Busy);
            }
            PriorLookup::None(inh) => inh,
        };

        enum InboundStep {
            Done(Result<(DatagramIngress, Option<SpawnPump>), CoreError>),
            Redirect(Arc<PortRegistry>),
        }

        let step = {
            let mut reg = lock_unpoisoned(&self.inner);
            if let Some(target) = reg.adopted_by.as_ref().and_then(Weak::upgrade) {
                InboundStep::Redirect(target)
            } else if reg.ingress_closed {
                InboundStep::Done(Err(CoreError::Closed))
            } else {
                let mut existing_res = None;
                if let Some(existing) = reg.ports.get(&link_id).cloned() {
                    let mut st = lock_unpoisoned(&existing.state);
                    if st.closing {
                        let hist = lock_unpoisoned(&existing.slab).drain_to_history(now);
                        let fallbacks: Vec<Arc<PortRegistry>> = st
                            .take_live_history_fallbacks()
                            .into_iter()
                            .filter(|fb| !Arc::ptr_eq(fb, self))
                            .collect();
                        if !fallbacks.is_empty() {
                            deferred.fallback_histories.push(FallbackHistoryDelivery {
                                fallbacks,
                                link_id,
                                history: hist.clone(),
                                now,
                                pump_alive: Arc::clone(&existing.pump_alive),
                            });
                        }
                        reg.ports.remove(&link_id);
                        reg.retired_slabs.insert(link_id, hist, now);
                        st.owner = Weak::new();
                        st.node_wide_gen = None;
                        deferred.scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                        existing.has_inbound.store(false, Ordering::SeqCst);
                        if let Some(p) = st.port_permit.take() {
                            deferred.permits.push(p);
                        }
                        drop(st);
                        reg.record_draining_pump(link_id, Arc::clone(&existing.pump_alive));
                    } else {
                        let mut target_and_gen: Option<(DetachTarget, u64)> = None;
                        if node_wide {
                            let g = match st.node_wide_gen {
                                Some(existing_g) => existing_g,
                                None => {
                                    let new_g = st.alloc_attach_gen();
                                    st.node_wide_gen = Some(new_g);
                                    new_g
                                }
                            };
                            target_and_gen = Some((DetachTarget::NodeWide, g));
                        }
                        if let Some(sc) = scope.as_ref() {
                            let kid = sc.keypair.scope_kid();
                            let g = match st.scopes.get(&kid) {
                                Some((_, existing_g)) => *existing_g,
                                None => {
                                    let new_g = st.alloc_attach_gen();
                                    st.scopes.insert(kid, (Arc::clone(sc), new_g));
                                    new_g
                                }
                            };
                            if target_and_gen.is_none() {
                                target_and_gen = Some((DetachTarget::Scope(kid), g));
                            }
                        }
                        existing
                            .has_inbound
                            .store(st.has_inbound_ownership(), Ordering::SeqCst);
                        drop(st);
                        let (target, expected_gen) =
                            target_and_gen.unwrap_or((DetachTarget::NodeWide, 0));
                        existing_res = Some(Ok((existing.ingress_for(target, expected_gen), None)));
                    }
                }

                if let Some(res) = existing_res {
                    InboundStep::Done(res)
                } else if reg.find_observed_live_port(link_id).is_some() {
                    // Live port from an unmounted/dropped Node is still running its receive pump!
                    InboundStep::Done(Err(CoreError::Busy))
                } else if reg.is_pump_draining(link_id) {
                    // Woken receive pump for this exact LinkId has not finished exiting yet (PR-0004).
                    InboundStep::Done(Err(CoreError::Busy))
                } else if reg.retired_slabs.is_saturated_for(link_id, now) {
                    // Quarantine history budget saturated: apply Busy backpressure instead of
                    // evicting unexpired 60 s CID wrap histories (R2-DG-03).
                    self.metric_owner.record_capacity_drop();
                    InboundStep::Done(Err(CoreError::Busy))
                } else {
                    match PortPermit::acquire(&self.port_sem, &self.metric_owner) {
                        Err(err) => InboundStep::Done(Err(err)),
                        Ok(permit) => {
                            let mut next_attach_gen = 1u64;
                            let mut alloc_gen = || {
                                let g = next_attach_gen;
                                let next = g.wrapping_add(1);
                                next_attach_gen = if next == 0 { 1 } else { next };
                                g
                            };
                            let mut target_and_gen: Option<(DetachTarget, u64)> = None;
                            let node_wide_gen = if node_wide {
                                let g = alloc_gen();
                                target_and_gen = Some((DetachTarget::NodeWide, g));
                                Some(g)
                            } else {
                                None
                            };
                            let mut scopes = HashMap::new();
                            if let Some(sc) = scope.as_ref() {
                                let kid = sc.keypair.scope_kid();
                                let g = alloc_gen();
                                scopes.insert(kid, (Arc::clone(sc), g));
                                if target_and_gen.is_none() {
                                    target_and_gen = Some((DetachTarget::Scope(kid), g));
                                }
                            }
                            let has_inbound_now = node_wide_gen.is_some() || !scopes.is_empty();
                            let local_hist = reg.retired_slabs.take(link_id, now);
                            let prior_hist = inherited.take().map(|(_, h)| h);
                            let slab = match pick_newer_history(local_hist, prior_hist) {
                                Some(hist) => SlabTable::from_history(hist),
                                None => SlabTable::new(),
                            };

                            let (closed_tx, _) = Watch::new(None::<CoreError>);
                            let (stop_tx, _) = Watch::new(0u64);
                            let (pump_alive, pump_guard) = PumpAliveGuard::new();
                            let port = Arc::new(DatagramPort {
                                link: Arc::clone(&link),
                                link_id,
                                clock: Arc::clone(&self.clock),
                                slab: Mutex::new(slab),
                                reassembler: Arc::new(Mutex::new(FragmentReassembler::new())),
                                admission: Arc::new(AdmissionTracker::new()),
                                closed_tx,
                                has_inbound: AtomicBool::new(has_inbound_now),
                                outbound_refs: AtomicUsize::new(0),
                                pump_alive,
                                stop_tx,
                                state: Mutex::new(PortState {
                                    node_wide_gen,
                                    scopes,
                                    next_attach_gen,
                                    resolver: Arc::clone(&self.resolver),
                                    setup_handler: Arc::clone(&self.setup_handler),
                                    owner: Arc::downgrade(self),
                                    history_fallbacks: Vec::new(),
                                    node_pending: self.node_pending.clone(),
                                    closing: false,
                                    close_reason: None,
                                    port_permit: Some(permit),
                                }),
                            });
                            let (target, expected_gen) =
                                target_and_gen.unwrap_or((DetachTarget::NodeWide, 0));
                            let ingress = port.ingress_for(target, expected_gen);
                            reg.observed_live_ports.remove(&link_id);
                            reg.ports.insert(link_id, Arc::clone(&port));
                            InboundStep::Done(Ok((
                                ingress,
                                Some((Arc::clone(&self.spawner), port, pump_guard)),
                            )))
                        }
                    }
                }
            }
        };

        Self::restore_inherited_history(inherited, link_id, now);

        match step {
            InboundStep::Done(res) => res,
            InboundStep::Redirect(target) => {
                target.attach_inbound_prepared(link, scope, node_wide, deferred)
            }
        }
    }

    /// Attaches an outbound `DatagramLink` (sharing an existing `DatagramPort` if `LinkId` matches),
    /// spawning any new pump task strictly AFTER releasing all locks.
    pub fn attach_outbound(
        self: &Arc<Self>,
        link: Arc<dyn DatagramLink>,
    ) -> Result<(Arc<DatagramPort>, OutboundPortHold), CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = self.attach_outbound_prepared(link, &mut deferred);
        deferred.finish();
        let (res, to_spawn) = res?;
        if let Some((spawner, port, pump_guard)) = to_spawn {
            spawner.spawn(Box::pin(port.run_pump(pump_guard)));
        }
        Ok(res)
    }

    fn attach_outbound_prepared(
        self: &Arc<Self>,
        link: Arc<dyn DatagramLink>,
        deferred: &mut DeferredDrops,
    ) -> Result<(OutboundAttachment, Option<SpawnPump>), CoreError> {
        let link_id = link.link_id();
        let now = self.clock.now();

        if let Some(target) = {
            let reg = lock_unpoisoned(&self.inner);
            reg.adopted_by.as_ref().and_then(Weak::upgrade)
        } {
            return target.attach_outbound_prepared(link, deferred);
        }

        // Coordinate live `LinkId` ownership across unmount transitions (R2-DG-02, PR-0004):
        // reuse any still-live port owned by a prior Node registry instead of spawning a duplicate
        // pump, and fail with `Busy` if a prior registry still has a draining pump for `link_id`.
        let mut inherited = match self.check_prior_registries(link_id, now, deferred) {
            PriorLookup::LivePort(live_port, inh) => {
                Self::restore_inherited_history(inh, link_id, now);
                if let Ok(hold) = live_port.try_acquire_outbound_hold() {
                    return Ok(((live_port, hold), None));
                }
                // `live_port` entered closing concurrently; re-run once so its retired history and
                // draining pump guard are observed cleanly.
                return self.attach_outbound_prepared(link, deferred);
            }
            PriorLookup::DrainingPump(inh) => {
                Self::restore_inherited_history(inh, link_id, now);
                return Err(CoreError::Busy);
            }
            PriorLookup::None(inh) => inh,
        };

        enum OutboundStep {
            Done(Result<(OutboundAttachment, Option<SpawnPump>), CoreError>),
            Redirect(Arc<PortRegistry>),
        }

        let step = {
            let mut reg = lock_unpoisoned(&self.inner);
            if let Some(target) = reg.adopted_by.as_ref().and_then(Weak::upgrade) {
                OutboundStep::Redirect(target)
            } else if reg.ingress_closed {
                OutboundStep::Done(Err(CoreError::Closed))
            } else {
                let mut existing_res = None;
                if let Some(existing) = reg.ports.get(&link_id).cloned() {
                    let mut st = lock_unpoisoned(&existing.state);
                    if st.closing {
                        let hist = lock_unpoisoned(&existing.slab).drain_to_history(now);
                        let fallbacks: Vec<Arc<PortRegistry>> = st
                            .take_live_history_fallbacks()
                            .into_iter()
                            .filter(|fb| !Arc::ptr_eq(fb, self))
                            .collect();
                        if !fallbacks.is_empty() {
                            deferred.fallback_histories.push(FallbackHistoryDelivery {
                                fallbacks,
                                link_id,
                                history: hist.clone(),
                                now,
                                pump_alive: Arc::clone(&existing.pump_alive),
                            });
                        }
                        reg.ports.remove(&link_id);
                        reg.retired_slabs.insert(link_id, hist, now);
                        st.owner = Weak::new();
                        st.node_wide_gen = None;
                        deferred.scopes.extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                        existing.has_inbound.store(false, Ordering::SeqCst);
                        if let Some(p) = st.port_permit.take() {
                            deferred.permits.push(p);
                        }
                        drop(st);
                        reg.record_draining_pump(link_id, Arc::clone(&existing.pump_alive));
                    } else {
                        existing.outbound_refs.fetch_add(1, Ordering::SeqCst);
                        let hold = OutboundPortHold {
                            port: Arc::clone(&existing),
                        };
                        drop(st);
                        existing_res = Some(Ok(((existing, hold), None)));
                    }
                }

                if let Some(res) = existing_res {
                    OutboundStep::Done(res)
                } else if let Some(observed) = reg.find_observed_live_port(link_id) {
                    // Reuse live port kept alive across unmount / Node drop (Lock Level 2 -> Level 3).
                    if let Ok(hold) = observed.try_acquire_outbound_hold() {
                        OutboundStep::Done(Ok(((observed, hold), None)))
                    } else {
                        reg.observed_live_ports.remove(&link_id);
                        reg.record_draining_pump(link_id, Arc::clone(&observed.pump_alive));
                        OutboundStep::Done(Err(CoreError::Busy))
                    }
                } else if reg.is_pump_draining(link_id) {
                    // Woken receive pump for this exact LinkId has not finished exiting yet (PR-0004).
                    OutboundStep::Done(Err(CoreError::Busy))
                } else if reg.retired_slabs.is_saturated_for(link_id, now) {
                    // Quarantine history budget saturated (R2-DG-03).
                    self.metric_owner.record_capacity_drop();
                    OutboundStep::Done(Err(CoreError::Busy))
                } else {
                    match PortPermit::acquire(&self.port_sem, &self.metric_owner) {
                        Err(err) => OutboundStep::Done(Err(err)),
                        Ok(permit) => {
                            let local_hist = reg.retired_slabs.take(link_id, now);
                            let prior_hist = inherited.take().map(|(_, h)| h);
                            let slab = match pick_newer_history(local_hist, prior_hist) {
                                Some(hist) => SlabTable::from_history(hist),
                                None => SlabTable::new(),
                            };
                            let (closed_tx, _) = Watch::new(None::<CoreError>);
                            let (stop_tx, _) = Watch::new(0u64);
                            let (pump_alive, pump_guard) = PumpAliveGuard::new();
                            let port = Arc::new(DatagramPort {
                                link: Arc::clone(&link),
                                link_id,
                                clock: Arc::clone(&self.clock),
                                slab: Mutex::new(slab),
                                reassembler: Arc::new(Mutex::new(FragmentReassembler::new())),
                                admission: Arc::new(AdmissionTracker::new()),
                                closed_tx,
                                has_inbound: AtomicBool::new(false),
                                outbound_refs: AtomicUsize::new(1),
                                pump_alive,
                                stop_tx,
                                state: Mutex::new(PortState {
                                    node_wide_gen: None,
                                    scopes: HashMap::new(),
                                    next_attach_gen: 1,
                                    resolver: Arc::clone(&self.resolver),
                                    setup_handler: Arc::clone(&self.setup_handler),
                                    owner: Arc::downgrade(self),
                                    history_fallbacks: Vec::new(),
                                    node_pending: self.node_pending.clone(),
                                    closing: false,
                                    close_reason: None,
                                    port_permit: Some(permit),
                                }),
                            });
                            let hold = OutboundPortHold {
                                port: Arc::clone(&port),
                            };
                            reg.observed_live_ports.remove(&link_id);
                            reg.ports.insert(link_id, Arc::clone(&port));
                            OutboundStep::Done(Ok((
                                (Arc::clone(&port), hold),
                                Some((Arc::clone(&self.spawner), port, pump_guard)),
                            )))
                        }
                    }
                }
            }
        };

        Self::restore_inherited_history(inherited, link_id, now);

        match step {
            OutboundStep::Done(res) => res,
            OutboundStep::Redirect(target) => target.attach_outbound_prepared(link, deferred),
        }
    }

    /// Atomically adopts all live ports from a standalone scope's `PortRegistry` into `self`
    /// (`Node`'s `PortRegistry`, Spec §8.2 Rule 4, DG-04, DG-07, R2-DG-02, PR-0004).
    ///
    /// Prunes closing ports, validates non-conflicting `LinkId`s (`AlreadyPublished`), live
    /// draining pumps (`Busy`), and `max_datagram_ports` capacity (`Busy`) BEFORE mutating either
    /// registry, ensuring zero partial mutation on error.
    #[cfg(test)]
    pub fn adopt_from(self: &Arc<Self>, source: &Arc<PortRegistry>) -> Result<(), CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = self.adopt_from_prepared(source, &mut deferred);
        deferred.finish();
        res
    }

    fn adopt_from_prepared(
        self: &Arc<Self>,
        source: &Arc<PortRegistry>,
        deferred: &mut DeferredDrops,
    ) -> Result<(), CoreError> {
        let now = self.clock.now();
        let mut pruned_permits: Vec<PortPermit> = Vec::new();

        let res = {
            // Lock order: Node's `self.inner` (2a) FIRST, standalone `source.inner` (2b) SECOND.
            let mut dst = lock_unpoisoned(&self.inner);
            let mut src = lock_unpoisoned(&source.inner);

            if dst.ingress_closed {
                Err(CoreError::Closed)
            } else {
                // Prune any closing ports from both registries before conflict/capacity checks (DG-04).
                dst.prune_closing_ports(
                    now,
                    Some(self),
                    &mut pruned_permits,
                    &mut deferred.scopes,
                    &mut deferred.fallback_histories,
                );
                src.prune_closing_ports(
                    now,
                    Some(source),
                    &mut pruned_permits,
                    &mut deferred.scopes,
                    &mut deferred.fallback_histories,
                );
                // Release pruned permits immediately so semaphore capacity is up to date!
                pruned_permits.clear();

                // Step 1: Validate conflicting live LinkIds (`AlreadyPublished`) and live draining
                // pumps (`Busy`) symmetrically across both registries before mutating either.
                let mut validation_err = None;
                for &link_id in src.ports.keys() {
                    if dst.ports.contains_key(&link_id) {
                        validation_err = Some(CoreError::AlreadyPublished);
                        break;
                    }
                    if dst.is_pump_draining(link_id) {
                        validation_err = Some(CoreError::Busy);
                        break;
                    }
                }
                if validation_err.is_none() {
                    for &link_id in dst.ports.keys() {
                        if src.is_pump_draining(link_id) {
                            validation_err = Some(CoreError::Busy);
                            break;
                        }
                    }
                }

                if let Some(err) = validation_err {
                    Err(err)
                } else {
                    // Step 2: Atomically acquire all required node port permits BEFORE moving any port.
                    let mut new_permits = Vec::with_capacity(src.ports.len());
                    let mut permit_err = None;
                    for _ in 0..src.ports.len() {
                        match PortPermit::acquire(&self.port_sem, &self.metric_owner) {
                            Ok(p) => new_permits.push(p),
                            Err(err) => {
                                permit_err = Some(err);
                                break;
                            }
                        }
                    }

                    if let Some(err) = permit_err {
                        drop(new_permits);
                        Err(err)
                    } else {
                        // Step 3: Commit adoption (rejecting any port whose pump entered closing concurrently).
                        for ((link_id, port), new_permit) in src.ports.drain().zip(new_permits) {
                            let mut st = lock_unpoisoned(&port.state);
                            if st.closing {
                                let hist = lock_unpoisoned(&port.slab).drain_to_history(now);
                                let fallbacks: Vec<Arc<PortRegistry>> = st
                                    .take_live_history_fallbacks()
                                    .into_iter()
                                    .filter(|fb| !Arc::ptr_eq(fb, self) && !Arc::ptr_eq(fb, source))
                                    .collect();
                                if !fallbacks.is_empty() {
                                    deferred.fallback_histories.push(FallbackHistoryDelivery {
                                        fallbacks,
                                        link_id,
                                        history: hist.clone(),
                                        now,
                                        pump_alive: Arc::clone(&port.pump_alive),
                                    });
                                }
                                dst.retired_slabs.insert(link_id, hist, now);
                                st.owner = Weak::new();
                                st.node_wide_gen = None;
                                deferred
                                    .scopes
                                    .extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                                port.has_inbound.store(false, Ordering::SeqCst);
                                if let Some(old) = st.port_permit.take() {
                                    deferred.permits.push(old);
                                }
                                deferred.permits.push(new_permit);
                                drop(st);
                                dst.record_draining_pump(link_id, Arc::clone(&port.pump_alive));
                                continue;
                            }
                            // Adopted ports clear `node_wide_gen` while preserving explicit `scopes`
                            // and their exact per-attachment generations intact (PR-0004)!
                            st.node_wide_gen = None;
                            port.has_inbound
                                .store(st.has_inbound_ownership(), Ordering::SeqCst);
                            st.resolver = Arc::clone(&self.resolver);
                            st.setup_handler = Arc::clone(&self.setup_handler);
                            st.owner = Arc::downgrade(self);
                            st.node_pending = self.node_pending.clone();
                            if let Some(old_permit) = st.port_permit.replace(new_permit) {
                                deferred.permits.push(old_permit);
                            }
                            drop(st);
                            dst.observed_live_ports.remove(&link_id);
                            dst.ports.insert(link_id, port);
                        }

                        // Preserve recent retired-CID histories, unmount-observed live ports, and
                        // live draining pump guards (DG-07, R2-DG-02, PR-0004).
                        let dst_inner = &mut *dst;
                        src.retired_slabs.drain_into(
                            &mut dst_inner.retired_slabs,
                            &dst_inner.ports,
                            now,
                        );
                        dst_inner.prune_dead_observed_ports();
                        for (link_id, weak) in src.observed_live_ports.drain() {
                            if weak.strong_count() > 0 && !dst_inner.ports.contains_key(&link_id) {
                                dst_inner.observed_live_ports.insert(link_id, weak);
                            }
                        }
                        // Live-preserving merge of `draining_pumps`: never overwrite a live entry
                        // in `dst` with a dead entry from `src`.
                        for (link_id, pump_alive) in src.draining_pumps.drain() {
                            if pump_alive.load(Ordering::Acquire) {
                                dst_inner.record_draining_pump(link_id, pump_alive);
                            }
                        }
                        src.adopted_by = Some(Arc::downgrade(self));
                        Ok(())
                    }
                }
            }
        };

        if res.is_ok() {
            // Propagate prior-Node coordination references strictly OUTSIDE Level 2 locks.
            for prior in source.live_prior_registries() {
                self.record_prior_registry(&prior);
            }
        }
        res
    }

    /// Clears the standalone registry's adoption redirect (called on unmount / `Node` drop).
    pub fn clear_adopted_by(&self) {
        lock_unpoisoned(&self.inner).adopted_by = None;
    }

    /// Removes `kid` from every port's explicit scope list (called by `Node::remove_scope`,
    /// Spec §8.2), immediately retires any unowned idle port (DG-06), registers `fallback` as a
    /// weak `SlabHistory` sink on every remaining live port (CE-04), records all newly retired/
    /// pruned pumps in `draining_pumps`, and snapshots remaining live ports, unexpired retired
    /// histories, and live draining pumps so the unmounted scope preserves single-pump and
    /// 60-second CID quarantine invariants even if the `Node` drops immediately afterwards
    /// (R2-DG-02, PR-0004, CE-04).
    fn detach_scope_and_snapshot_prepared(
        &self,
        kid: ScopeKid,
        fallback: &Arc<PortRegistry>,
        deferred: &mut DeferredDetach,
    ) -> DropHandoffSnapshot {
        let now = self.clock.now();
        let mut remaining_live: Vec<(LinkId, Weak<DatagramPort>)> = Vec::new();
        let retired_slabs: Vec<(LinkId, SlabHistory)>;
        let draining_pumps: Vec<(LinkId, Arc<AtomicBool>)>;

        {
            let mut reg = lock_unpoisoned(&self.inner);
            let mut to_remove: Vec<(LinkId, Vec<Arc<PortRegistry>>)> = Vec::new();

            for (&link_id, port) in &reg.ports {
                let mut st = lock_unpoisoned(&port.state);
                if let Some((removed, _)) = st.scopes.remove(&kid) {
                    deferred.scopes.push(removed);
                }
                let has_inbound_now = st.has_inbound_ownership();
                port.has_inbound.store(has_inbound_now, Ordering::SeqCst);

                if st.closing {
                    let fallbacks = st.take_live_history_fallbacks();
                    to_remove.push((link_id, fallbacks));
                    st.owner = Weak::new();
                    if let Some(p) = st.port_permit.take() {
                        deferred.permits.push(p);
                    }
                    continue;
                }

                if !has_inbound_now && port.outbound_refs.load(Ordering::SeqCst) == 0 {
                    let fallbacks = st.take_live_history_fallbacks();
                    st.closing = true;
                    if st.close_reason.is_none() {
                        st.close_reason = Some(CoreError::Closed);
                    }
                    st.owner = Weak::new();
                    if let Some(p) = st.port_permit.take() {
                        deferred.permits.push(p);
                    }
                    to_remove.push((link_id, fallbacks));
                    deferred.to_wake.push(Arc::clone(port));
                } else {
                    st.register_history_fallback(fallback);
                    remaining_live.push((link_id, Arc::downgrade(port)));
                }
            }

            for (link_id, fallbacks) in to_remove {
                if let Some(port) = reg.ports.remove(&link_id) {
                    let hist = lock_unpoisoned(&port.slab).drain_to_history(now);
                    if !fallbacks.is_empty() {
                        deferred.fallback_histories.push(FallbackHistoryDelivery {
                            fallbacks,
                            link_id,
                            history: hist.clone(),
                            now,
                            pump_alive: Arc::clone(&port.pump_alive),
                        });
                    }
                    reg.retired_slabs.insert(link_id, hist, now);
                    reg.record_draining_pump(link_id, Arc::clone(&port.pump_alive));
                }
            }

            reg.prune_dead_observed_ports();
            let mut closing_observed: Vec<(LinkId, Arc<AtomicBool>)> = Vec::new();
            for (&link_id, weak) in &reg.observed_live_ports {
                if reg.ports.contains_key(&link_id) {
                    continue;
                }
                if let Some(port) = weak.upgrade() {
                    let mut st = lock_unpoisoned(&port.state);
                    if !st.closing {
                        st.register_history_fallback(fallback);
                        remaining_live.push((link_id, Arc::downgrade(&port)));
                    } else {
                        closing_observed.push((link_id, Arc::clone(&port.pump_alive)));
                    }
                }
            }
            for (link_id, pump_alive) in closing_observed {
                reg.record_draining_pump(link_id, pump_alive);
            }

            retired_slabs = reg.retired_slabs.snapshot_unexpired(now);
            reg.prune_dead_draining_pumps();
            draining_pumps = reg
                .draining_pumps
                .iter()
                .map(|(&id, alive)| (id, Arc::clone(alive)))
                .collect();
        }

        DropHandoffSnapshot {
            live_ports: remaining_live,
            retired_slabs,
            draining_pumps,
        }
    }

    /// Snapshots all currently live non-closing ports (registering `fallback` as a weak
    /// `SlabHistory` sink on each surviving port so retiring ports hand off CID generations and
    /// 60 s wrap quarantine even after this `PortRegistry` drops, CE-04), prunes any racing
    /// closing ports in the same pass, and snapshots unexpired retired CID histories and live
    /// draining pumps (R2-DG-02 / R2-DG-03 / PR-0004 / CE-04).
    fn snapshot_live_and_retired_prepared(
        &self,
        fallback: &Arc<PortRegistry>,
        deferred: &mut DeferredDrops,
    ) -> DropHandoffSnapshot {
        let now = self.clock.now();
        let mut reg = lock_unpoisoned(&self.inner);
        let mut live_ports = Vec::new();
        let mut closing_ids: Vec<(LinkId, Vec<Arc<PortRegistry>>)> = Vec::new();

        for (&id, port) in &reg.ports {
            let mut st = lock_unpoisoned(&port.state);
            if st.closing {
                let fallbacks = st.take_live_history_fallbacks();
                st.owner = Weak::new();
                st.node_wide_gen = None;
                deferred
                    .scopes
                    .extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                port.has_inbound.store(false, Ordering::SeqCst);
                if let Some(p) = st.port_permit.take() {
                    deferred.permits.push(p);
                }
                closing_ids.push((id, fallbacks));
            } else {
                st.register_history_fallback(fallback);
                live_ports.push((id, Arc::downgrade(port)));
            }
        }

        for (id, fallbacks) in closing_ids {
            if let Some(port) = reg.ports.remove(&id) {
                let hist = lock_unpoisoned(&port.slab).drain_to_history(now);
                if !fallbacks.is_empty() {
                    deferred.fallback_histories.push(FallbackHistoryDelivery {
                        fallbacks,
                        link_id: id,
                        history: hist.clone(),
                        now,
                        pump_alive: Arc::clone(&port.pump_alive),
                    });
                }
                reg.retired_slabs.insert(id, hist, now);
                reg.record_draining_pump(id, Arc::clone(&port.pump_alive));
            }
        }

        reg.prune_dead_observed_ports();
        let mut closing_observed: Vec<(LinkId, Arc<AtomicBool>)> = Vec::new();
        for (&id, weak) in &reg.observed_live_ports {
            if reg.ports.contains_key(&id) {
                continue;
            }
            if let Some(port) = weak.upgrade() {
                let mut st = lock_unpoisoned(&port.state);
                if !st.closing {
                    st.register_history_fallback(fallback);
                    live_ports.push((id, Arc::downgrade(&port)));
                } else {
                    closing_observed.push((id, Arc::clone(&port.pump_alive)));
                }
            }
        }
        for (id, pump_alive) in closing_observed {
            reg.record_draining_pump(id, pump_alive);
        }

        let retired_slabs = reg.retired_slabs.snapshot_unexpired(now);
        reg.prune_dead_draining_pumps();
        let draining_pumps = reg
            .draining_pumps
            .iter()
            .map(|(&id, alive)| (id, Arc::clone(alive)))
            .collect();
        DropHandoffSnapshot {
            live_ports,
            retired_slabs,
            draining_pumps,
        }
    }

    /// Disables all inbound ownership on every port in this registry and wakes/retires idle pumps.
    ///
    /// Called on final `Drop` of a standalone `ScopeInstance` or `Node` so background receive
    /// pumps never leak indefinitely in `link.recv()` (DG-05). Any retired port's `SlabHistory`
    /// is also handed off to registered weak fallback registries outside locks (CE-04).
    pub fn shutdown_ingress(&self) {
        let now = self.clock.now();
        let mut deferred = DeferredDetach::default();

        {
            let mut reg = lock_unpoisoned(&self.inner);
            reg.ingress_closed = true;
            reg.adopted_by = None;

            let mut to_remove: Vec<(LinkId, Vec<Arc<PortRegistry>>)> = Vec::new();
            for (&link_id, port) in &reg.ports {
                let mut st = lock_unpoisoned(&port.state);
                st.node_wide_gen = None;
                deferred
                    .scopes
                    .extend(st.scopes.drain().map(|(_, (sc, _))| sc));
                port.has_inbound.store(false, Ordering::SeqCst);

                if st.closing || port.outbound_refs.load(Ordering::SeqCst) == 0 {
                    let fallbacks = st.take_live_history_fallbacks();
                    st.closing = true;
                    if st.close_reason.is_none() {
                        st.close_reason = Some(CoreError::Closed);
                    }
                    st.owner = Weak::new();
                    if let Some(p) = st.port_permit.take() {
                        deferred.permits.push(p);
                    }
                    to_remove.push((link_id, fallbacks));
                    deferred.to_wake.push(Arc::clone(port));
                }
            }

            for (link_id, fallbacks) in to_remove {
                if let Some(port) = reg.ports.remove(&link_id) {
                    let hist = lock_unpoisoned(&port.slab).drain_to_history(now);
                    if !fallbacks.is_empty() {
                        deferred.fallback_histories.push(FallbackHistoryDelivery {
                            fallbacks,
                            link_id,
                            history: hist.clone(),
                            now,
                            pump_alive: Arc::clone(&port.pump_alive),
                        });
                    }
                    reg.retired_slabs.insert(link_id, hist, now);
                    reg.record_draining_pump(link_id, Arc::clone(&port.pump_alive));
                }
            }
        }

        deferred.finish();
    }
}

struct PortSlotState {
    owner_node: Option<u64>,
    registry: Arc<PortRegistry>,
}

/// Synchronized indirection slot pointing to a scope's currently active [`PortRegistry`]
/// (its own standalone registry when unmounted, or its hosting `Node`'s registry when mounted).
///
/// Lock Level 1.5: read-locked during `attach_inbound`/`attach_outbound`/`detach_inbound`,
/// write-locked during `mount_onto`/`unmount_from` so concurrent attachments can never land in
/// the wrong registry or reinsert an unmounted `ScopeKid` (DG-03).
pub(crate) struct PortSlot {
    standalone: Arc<PortRegistry>,
    state: RwLock<PortSlotState>,
}

impl PortSlot {
    pub fn new(standalone: Arc<PortRegistry>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(PortSlotState {
                owner_node: None,
                registry: Arc::clone(&standalone),
            }),
            standalone,
        })
    }

    pub fn standalone(&self) -> &Arc<PortRegistry> {
        &self.standalone
    }

    /// Serializes inbound attachment against concurrent mount/unmount transitions (DG-03),
    /// releasing Lock Level 1.5 strictly before dropping deferred resources or spawning pumps.
    pub fn attach_inbound(
        &self,
        link: Arc<dyn DatagramLink>,
        scope: Arc<ScopeCore>,
    ) -> Result<DatagramIngress, CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = {
            let st = read_unpoisoned(&self.state);
            if scope.pending.is_closed() {
                Err(CoreError::Closed)
            } else {
                st.registry
                    .attach_inbound_prepared(link, Some(scope), false, &mut deferred)
            }
        };
        deferred.finish();
        let (ingress, to_spawn) = res?;
        if let Some((spawner, port, pump_guard)) = to_spawn {
            spawner.spawn(Box::pin(port.run_pump(pump_guard)));
        }
        Ok(ingress)
    }

    /// Detaches `kid`'s current inbound attachment on `link_id`, releasing Lock Level 1.5
    /// (`PortSlot::state` read lock) strictly BEFORE dropping deferred `PortPermit`/`Arc<ScopeCore>`
    /// and waking any retiring receive pump (PR-0004).
    pub fn detach_inbound(&self, link_id: LinkId, kid: ScopeKid) -> bool {
        let mut deferred = DeferredDetach::default();
        let detached = {
            let st = read_unpoisoned(&self.state);
            st.registry.detach_inbound_prepared(
                link_id,
                DetachTarget::Scope(kid),
                None,
                &mut deferred,
            )
        };
        deferred.finish();
        detached
    }

    /// Serializes outbound attachment against concurrent mount/unmount transitions (DG-03),
    /// releasing Lock Level 1.5 strictly before dropping deferred resources or spawning pumps.
    pub fn attach_outbound(
        &self,
        link: Arc<dyn DatagramLink>,
    ) -> Result<(Arc<DatagramPort>, OutboundPortHold), CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = {
            let st = read_unpoisoned(&self.state);
            st.registry.attach_outbound_prepared(link, &mut deferred)
        };
        deferred.finish();
        let (res, to_spawn) = res?;
        if let Some((spawner, port, pump_guard)) = to_spawn {
            spawner.spawn(Box::pin(port.run_pump(pump_guard)));
        }
        Ok(res)
    }

    /// Atomically adopts standalone ports into `target`, switches this slot to `target`,
    /// and invokes `on_committed` under the exclusive write lock (DG-03).
    pub fn mount_onto(
        &self,
        node_id: u64,
        target: &Arc<PortRegistry>,
        on_committed: impl FnOnce(),
    ) -> Result<(), CoreError> {
        let mut deferred = DeferredDrops::default();
        let res = {
            let mut st = write_unpoisoned(&self.state);
            if st.owner_node.is_some() {
                Err(CoreError::AlreadyPublished)
            } else {
                target
                    .adopt_from_prepared(&self.standalone, &mut deferred)
                    .map(|()| {
                        st.owner_node = Some(node_id);
                        st.registry = Arc::clone(target);
                        on_committed();
                    })
            }
        };
        deferred.finish();
        res
    }

    /// Atomically detaches `kid` from `node_ports`, records weak ownership and `SlabHistory`
    /// fallback handoff for any still-live `Node` ports, unexpired retired histories, and live
    /// draining pumps (R2-DG-02, PR-0004, CE-04), clears the standalone adoption redirect, and
    /// restores standalone routing under the exclusive write lock (DG-03/05/06).
    pub fn unmount_from(&self, node_id: u64, kid: ScopeKid, node_ports: &Arc<PortRegistry>) {
        let mut deferred = DeferredDetach::default();
        {
            let mut st = write_unpoisoned(&self.state);
            if st.owner_node != Some(node_id) {
                return;
            }
            let snapshot = node_ports.detach_scope_and_snapshot_prepared(
                kid,
                &self.standalone,
                &mut deferred,
            );
            let now = self.standalone.clock.now();
            self.standalone.record_prior_registry(node_ports);
            self.standalone
                .record_observed_live_ports(snapshot.live_ports);
            self.standalone
                .merge_retired_slabs(snapshot.retired_slabs, now);
            self.standalone
                .merge_draining_pumps(snapshot.draining_pumps);
            self.standalone.clear_adopted_by();
            st.owner_node = None;
            st.registry = Arc::clone(&self.standalone);
        }
        deferred.finish();
    }

    /// Restores standalone routing during `Node::drop` (after `node_ports.shutdown_ingress()`),
    /// preserving live `outbound_refs > 0` port coordination, weak `SlabHistory` fallback handoff
    /// for surviving ports (CE-04), live draining pumps, and unexpired CID quarantine histories.
    pub fn unmount_from_dropped_node(&self, node_id: u64, node_ports: &Arc<PortRegistry>) {
        let mut deferred = DeferredDrops::default();
        {
            let mut st = write_unpoisoned(&self.state);
            if st.owner_node != Some(node_id) {
                return;
            }
            let snapshot =
                node_ports.snapshot_live_and_retired_prepared(&self.standalone, &mut deferred);
            let now = self.standalone.clock.now();
            self.standalone
                .record_observed_live_ports(snapshot.live_ports);
            self.standalone
                .merge_retired_slabs(snapshot.retired_slabs, now);
            self.standalone
                .merge_draining_pumps(snapshot.draining_pumps);
            self.standalone.clear_adopted_by();
            st.owner_node = None;
            st.registry = Arc::clone(&self.standalone);
        }
        deferred.finish();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core::task::Context;
    use std::sync::Barrier;
    use std::thread;

    use super::*;
    use crate::seam::channel::ChannelCaps;
    use crate::testing::{MemoryDatagramPair, TestRuntime};

    struct NoopResolver;
    impl ScopeResolver for NoopResolver {
        fn resolve(&self, _kid: ScopeKid) -> Option<Arc<ScopeCore>> {
            None
        }
        fn record_unknown_scope(&self) {}
        fn record_mac1_drop(&self, _matched_scope: Option<&ScopeCore>) {}
    }

    struct NoopSetupHandler;
    impl DatagramSetupHandler for NoopSetupHandler {
        fn spawn_setup(
            &self,
            _scope: Arc<ScopeCore>,
            _port: Arc<DatagramPort>,
            _wire: Vec<u8>,
            _receipt: Option<FragmentReceipt>,
            _attempt: AdmissionAttempt,
            _pending_permit: PendingPermit,
            _node_pending_permit: Option<NodePendingPermit>,
        ) {
        }
    }

    struct ThreadWaker(thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    fn thread_block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = core::pin::pin!(fut);
        let waker = std::task::Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::park(),
            }
        }
    }

    /// Minimal thread-safe spawner executing tasks on real OS threads for true parallel
    /// lock-contention stress testing (`R2-DG-01`).
    struct ThreadSpawner;
    impl TaskSpawner for ThreadSpawner {
        fn spawn(&self, fut: crate::runtime::BoxFuture<'static, ()>) {
            thread::spawn(move || {
                thread_block_on(fut);
            });
        }
    }

    struct TriggerFailLink {
        id: LinkId,
        state: Mutex<(Option<CoreError>, Option<core::task::Waker>)>,
    }

    impl TriggerFailLink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                id: LinkId::allocate(),
                state: Mutex::new((None, None)),
            })
        }

        fn trigger_fail(&self, err: CoreError) {
            let waker = {
                let mut st = lock_unpoisoned(&self.state);
                st.0 = Some(err);
                st.1.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    impl DatagramLink for TriggerFailLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1_500, false)
        }

        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Ok(()))
        }

        fn try_send(&self, _packet: PacketBuf) -> Result<(), TrySendError> {
            Ok(())
        }

        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            let mut st = lock_unpoisoned(&self.state);
            if let Some(err) = st.0.clone() {
                return Poll::Ready(Err(err));
            }
            st.1 = Some(cx.waker().clone());
            Poll::Pending
        }

        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    /// R2-DG-01: Racing `DatagramPort::bind()` against fatal carrier teardown across real OS
    /// threads MUST NEVER AB/BA deadlock (`state` Level 3 -> `slab` Level 4 everywhere!).
    #[test]
    fn regression_r2_dg01_bind_racing_carrier_teardown_never_deadlocks() {
        let tr = TestRuntime::new();
        let metrics = Arc::new(ScopeMetrics::new());
        let reg = PortRegistry::new(
            64,
            PortMetricOwner::Scope(metrics),
            Arc::clone(&tr.runtime.clock),
            Arc::new(ThreadSpawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );

        for iter in 0..150 {
            let link = TriggerFailLink::new();
            let (port, hold) = reg.attach_outbound(Arc::clone(&link) as Arc<dyn DatagramLink>).unwrap();
            let ing = port.ingress_readonly();
            let barrier = Arc::new(Barrier::new(2));

            let b1 = Arc::clone(&barrier);
            let p1 = Arc::clone(&port);
            let t_bind = thread::spawn(move || {
                b1.wait();
                let mut saw_fatal = false;
                for _ in 0..256 {
                    match p1.bind(None) {
                        Ok(binding) => drop(binding),
                        Err(err) => {
                            assert_eq!(err, CoreError::Carrier("r2-dg01-fail".into()));
                            saw_fatal = true;
                            break;
                        }
                    }
                }
                saw_fatal
            });

            let b2 = Arc::clone(&barrier);
            let l2 = Arc::clone(&link);
            let t_fail = thread::spawn(move || {
                b2.wait();
                if iter % 2 == 0 {
                    thread::yield_now();
                }
                l2.trigger_fail(CoreError::Carrier("r2-dg01-fail".into()));
            });

            t_fail.join().unwrap();
            let _ = t_bind.join().unwrap();
            let close_err = thread_block_on(ing.closed());
            drop(hold);
            assert_eq!(close_err, CoreError::Carrier("r2-dg01-fail".into()));
        }
    }

    /// R2-DG-03: With a 1-port limit (`max_entries = 64`), retiring 63+ other used links MUST
    /// NEVER evict a recently retired link's unexpired 60-second CID wrap quarantine history.
    /// Instead, new unrelated LinkIds experience `CoreError::Busy` backpressure until expired,
    /// while reattaching the original link restores its exact quarantined slab!
    #[test]
    fn regression_r2_dg03_retired_slab_cache_never_evicts_unexpired_quarantine() {
        let tr = TestRuntime::new();
        let metrics = Arc::new(ScopeMetrics::new());
        let reg = PortRegistry::new(
            1,
            PortMetricOwner::Scope(Arc::clone(&metrics)),
            Arc::clone(&tr.runtime.clock),
            Arc::clone(&tr.runtime.spawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );

        // 1. Attach `link_0`, wrap slot 0 through all 255 generations (1..=255 -> 60 s quarantine),
        //    and retire `link_0` at t = 0.
        let link_0 = MemoryDatagramPair::pair(1_500).a;
        {
            let (port0, hold0) = reg
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .unwrap();
            for generation in 1..=255u8 {
                let b = port0.bind(None).unwrap();
                assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
                drop(b);
            }
            drop(hold0);
        }
        tr.drive_until_idle();
        assert_eq!(metrics.snapshot().active_datagram_ports, 0);

        // 2. At t = 1 s, attach, bind once, and retire 63 other distinct links (filling all 64
        //    slots of the retired history budget without expiring `link_0`).
        tr.advance_and_drive(Duration::from_secs(1));
        for _ in 0..63 {
            let other = MemoryDatagramPair::pair(1_500).a;
            let (port, hold) = reg
                .attach_outbound(Arc::clone(&other) as Arc<dyn DatagramLink>)
                .unwrap();
            let b = port.bind(None).unwrap();
            drop(b);
            drop(hold);
            tr.drive_until_idle();
        }
        assert_eq!(metrics.snapshot().active_datagram_ports, 0);

        // 3. At t = 2 s, attaching a 65th brand-new unrelated LinkId MUST fail with `Busy`
        //    rather than evicting `link_0`'s unexpired 60 s quarantine history!
        tr.advance_and_drive(Duration::from_secs(1));
        let link_64 = MemoryDatagramPair::pair(1_500).a;
        let err = reg
            .attach_outbound(Arc::clone(&link_64) as Arc<dyn DatagramLink>)
            .err();
        assert_eq!(
            err,
            Some(CoreError::Busy),
            "R2-DG-03: saturated unexpired quarantine cache MUST return Busy instead of evicting"
        );

        // 4. At t = 30 s (still inside 60 s quarantine!), reattaching `link_0` MUST SUCCEED
        //    (consuming its own entry) AND allocate `slot = 1`, NEVER reissuing quarantined slot 0!
        tr.advance_and_drive(Duration::from_secs(28));
        {
            let (port0_reattached, hold0) = reg
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .expect("R2-DG-03: reattaching cached LinkId MUST succeed");
            let b = port0_reattached.bind(None).unwrap();
            assert_eq!(
                (b.cid().slot(), b.cid().generation()),
                (1, 1),
                "R2-DG-03: quarantined slot 0 MUST NOT be reissued before 60 s elapses!"
            );
            drop(b);
            drop(hold0);
        }
        tr.drive_until_idle();

        // 5. After t = 62 s (> 60 s after the 63 other links retired at t = 1 s), expired entries
        //    are pruned and brand-new `link_64` now attaches cleanly!
        tr.advance_and_drive(Duration::from_secs(32));
        let (_port64, hold64) = reg
            .attach_outbound(Arc::clone(&link_64) as Arc<dyn DatagramLink>)
            .expect("R2-DG-03: unrelated LinkId MUST succeed once prior quarantine histories expire");
        drop(hold64);
        tr.drive_until_idle();
    }

    /// PR-0004: Cycling 1,200 distinct ephemeral `LinkId`s through attach -> detach -> drive pump
    /// exit keeps `reg.inner.draining_pumps.len()` strictly bounded (`<= 64`, O(1) steady-state).
    #[test]
    fn pr0004_draining_pumps_stays_strictly_bounded_across_ephemeral_churn() {
        let tr = TestRuntime::new();
        let metrics = Arc::new(ScopeMetrics::new());
        let reg = PortRegistry::new(
            64,
            PortMetricOwner::Scope(Arc::clone(&metrics)),
            Arc::clone(&tr.runtime.clock),
            Arc::clone(&tr.runtime.spawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );

        for _ in 0..1_200 {
            let link = MemoryDatagramPair::pair(1_500).a;
            let ing = reg
                .attach_inbound(Arc::clone(&link) as Arc<dyn DatagramLink>, None, true)
                .unwrap();
            assert_eq!(metrics.snapshot().active_datagram_ports, 1);
            ing.detach();
            assert_eq!(metrics.snapshot().active_datagram_ports, 0);
            let len_mid = lock_unpoisoned(&reg.inner).draining_pumps.len();
            assert!(
                len_mid <= DRAINING_PRUNE_MIN,
                "draining_pumps exceeded bound during churn: {len_mid}"
            );
            assert_eq!(tr.spawner.try_block_on(ing.closed()), Some(CoreError::Closed));
            assert_eq!(
                Arc::strong_count(&link),
                1,
                "pump must have dropped Arc<dyn DatagramLink> strictly before closed() resolved"
            );
        }

        let final_len = lock_unpoisoned(&reg.inner).draining_pumps.len();
        assert!(
            final_len <= DRAINING_PRUNE_MIN,
            "final draining_pumps.len() must stay <= 64, got {final_len}"
        );
    }

    /// PR-0004: Same-tick inbound AND outbound re-attach on a detached `LinkId` both return
    /// `CoreError::Busy` until the woken pump exits; after `closed().await`, both succeed and
    /// preserve the 60-second CID wrap quarantine history. Also verifies `adopt_from` Step 1
    /// symmetric `Busy` rejection when either side has a live draining pump for a live LinkId.
    #[test]
    fn pr0004_same_tick_inbound_outbound_and_adopt_from_busy_with_quarantine_continuity() {
        let tr = TestRuntime::new();
        let metrics_a = Arc::new(ScopeMetrics::new());
        let reg_a = PortRegistry::new(
            1,
            PortMetricOwner::Scope(Arc::clone(&metrics_a)),
            Arc::clone(&tr.runtime.clock),
            Arc::clone(&tr.runtime.spawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );

        // 1. Wrap slot 0 through all 255 generations on `link_0`, then detach.
        let link_0 = MemoryDatagramPair::pair(1_500).a;
        let ing_0 = reg_a
            .attach_inbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>, None, true)
            .unwrap();
        tr.drive_until_idle();
        {
            let (port0, hold0) = reg_a
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .unwrap();
            for generation in 1..=255u8 {
                let b = port0.bind(None).unwrap();
                assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
                drop(b);
            }
            drop(hold0);
        }
        // Detach without driving the woken pump yet!
        ing_0.detach();
        // Permit is freed synchronously for unrelated LinkIds!
        assert_eq!(metrics_a.snapshot().active_datagram_ports, 0);

        // Same-tick inbound AND outbound re-attach of `link_0` MUST return `Busy`!
        assert_eq!(
            reg_a
                .attach_inbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>, None, true)
                .err(),
            Some(CoreError::Busy),
            "same-tick inbound re-attach while pump draining must return Busy"
        );
        assert_eq!(
            reg_a
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .err(),
            Some(CoreError::Busy),
            "same-tick outbound re-attach while pump draining must return Busy"
        );

        // Unrelated `link_other` CAN immediately reuse the freed permit on the exact same tick!
        let link_other = MemoryDatagramPair::pair(1_500).a;
        let ing_other = reg_a
            .attach_inbound(Arc::clone(&link_other) as Arc<dyn DatagramLink>, None, true)
            .expect("unrelated LinkId must immediately reuse freed PortPermit");
        ing_other.detach();

        // Drive woken pumps to exit.
        assert_eq!(
            tr.spawner.try_block_on(ing_0.closed()),
            Some(CoreError::Closed)
        );
        assert_eq!(
            tr.spawner.try_block_on(ing_other.closed()),
            Some(CoreError::Closed)
        );
        assert_eq!(Arc::strong_count(&link_0), 1);

        // Re-attach `link_0` inbound within 60 s -> succeeds and inherits quarantined slot 0!
        let ing_re = reg_a
            .attach_inbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>, None, true)
            .expect("re-attach after closed().await must succeed immediately");
        {
            let (port_re, hold_re) = reg_a
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .unwrap();
            let b = port_re.bind(None).unwrap();
            assert_eq!(
                (b.cid().slot(), b.cid().generation()),
                (1, 1),
                "quarantined slot 0 must stay quarantined after detach + re-attach"
            );
            drop(b);
            drop(hold_re);
        }
        ing_re.detach();
        assert_eq!(
            tr.spawner.try_block_on(ing_re.closed()),
            Some(CoreError::Closed)
        );

        // Also verify outbound-only re-attach after pump exit succeeds and inherits quarantine!
        {
            let (port_out, hold_out) = reg_a
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .unwrap();
            let b = port_out.bind(None).unwrap();
            assert_eq!((b.cid().slot(), b.cid().generation()), (1, 2));
            drop(b);
            drop(hold_out);
        }
        tr.drive_until_idle();

        // 2. Symmetric `adopt_from` Step 1 `Busy` checks:
        //    (a) `dst` has a live draining pump for `link_x`, `src` has `link_x` active -> Busy.
        //    (b) `src` has a live draining pump for `link_y`, `dst` has `link_y` active -> Busy.
        let dst = PortRegistry::new(
            8,
            PortMetricOwner::Scope(Arc::new(ScopeMetrics::new())),
            Arc::clone(&tr.runtime.clock),
            Arc::clone(&tr.runtime.spawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );
        let src = PortRegistry::new(
            8,
            PortMetricOwner::Scope(Arc::new(ScopeMetrics::new())),
            Arc::clone(&tr.runtime.clock),
            Arc::clone(&tr.runtime.spawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );
        let link_x = MemoryDatagramPair::pair(1_500).a;
        let ing_dst_x = dst
            .attach_inbound(Arc::clone(&link_x) as Arc<dyn DatagramLink>, None, true)
            .unwrap();
        tr.drive_until_idle();
        ing_dst_x.detach(); // `dst` now has live draining pump for `link_x` (pump not yet driven!).

        // Attach a separate mock link with the same LinkId? No, use same `link_x` on `src` before
        // driving `dst`'s pump to simulate independent registries racing adoption.
        let ing_src_x = src
            .attach_inbound(Arc::clone(&link_x) as Arc<dyn DatagramLink>, None, true)
            .unwrap();
        assert_eq!(
            dst.adopt_from(&src),
            Err(CoreError::Busy),
            "adopt_from must return Busy when dst has a live draining pump for src's LinkId"
        );
        // Clean up (a)
        ing_src_x.detach();
        assert_eq!(tr.spawner.try_block_on(ing_dst_x.closed()), Some(CoreError::Closed));
        assert_eq!(tr.spawner.try_block_on(ing_src_x.closed()), Some(CoreError::Closed));

        // (b) Symmetric: `src` has live draining pump for `link_y`, `dst` has `link_y` active.
        let link_y = MemoryDatagramPair::pair(1_500).a;
        let ing_src_y = src
            .attach_inbound(Arc::clone(&link_y) as Arc<dyn DatagramLink>, None, true)
            .unwrap();
        tr.drive_until_idle();
        ing_src_y.detach(); // `src` has live draining pump for `link_y`.
        let ing_dst_y = dst
            .attach_inbound(Arc::clone(&link_y) as Arc<dyn DatagramLink>, None, true)
            .unwrap();
        assert_eq!(
            dst.adopt_from(&src),
            Err(CoreError::Busy),
            "adopt_from must return Busy when src has a live draining pump for dst's LinkId"
        );
        ing_dst_y.detach();
        assert_eq!(tr.spawner.try_block_on(ing_src_y.closed()), Some(CoreError::Closed));
        assert_eq!(tr.spawner.try_block_on(ing_dst_y.closed()), Some(CoreError::Closed));
    }

    /// PR-0004: Multi-threaded race stress test verifying:
    /// 1. When `st.closing == true` (or `outbound_refs > 0`), `detach` / `detach_inbound`
    ///    deterministically preserves `CoreError::Carrier` and returns `false` once closing.
    /// 2. On an idle port, racing `detach` against a fatal `poll_recv` error linearizes cleanly to
    ///    either `CoreError::Closed` or `CoreError::Carrier`, with zero deadlocks/panics/leaks.
    #[test]
    fn pr0004_multithreaded_detach_race_linearization_and_carrier_preservation() {
        let tr = TestRuntime::new();
        let metrics = Arc::new(ScopeMetrics::new());
        let reg = PortRegistry::new(
            64,
            PortMetricOwner::Scope(Arc::clone(&metrics)),
            Arc::clone(&tr.runtime.clock),
            Arc::new(ThreadSpawner),
            Arc::new(NoopResolver),
            Arc::new(NoopSetupHandler),
            None,
        );

        // Part A: Deterministic `Carrier` preservation when `outbound_refs > 0` during detach,
        // and `detach_inbound` returning `false` without mutating `close_reason` once `st.closing`.
        for iter in 0..80 {
            let link = TriggerFailLink::new();
            let link_id = link.link_id();
            let ing = reg
                .attach_inbound(Arc::clone(&link) as Arc<dyn DatagramLink>, None, true)
                .unwrap();
            let (port, hold) = reg
                .attach_outbound(Arc::clone(&link) as Arc<dyn DatagramLink>)
                .unwrap();
            let barrier = Arc::new(Barrier::new(3));

            let b1 = Arc::clone(&barrier);
            let p1 = Arc::clone(&port);
            let t_bind = thread::spawn(move || {
                b1.wait();
                for _ in 0..64 {
                    match p1.bind(None) {
                        Ok(binding) => drop(binding),
                        Err(err) => {
                            assert_eq!(err, CoreError::Carrier("pr0004-carrier".into()));
                            break;
                        }
                    }
                }
            });

            let b2 = Arc::clone(&barrier);
            let ing2 = ing.clone();
            let reg2 = Arc::clone(&reg);
            let t_detach = thread::spawn(move || {
                b2.wait();
                if iter % 2 == 0 {
                    ing2.detach();
                } else {
                    let _ = reg2.detach_inbound(link_id, DetachTarget::NodeWide, None);
                }
            });

            let b3 = Arc::clone(&barrier);
            let l3 = Arc::clone(&link);
            let t_fail = thread::spawn(move || {
                b3.wait();
                l3.trigger_fail(CoreError::Carrier("pr0004-carrier".into()));
            });

            t_fail.join().unwrap();
            t_detach.join().unwrap();
            t_bind.join().unwrap();
            let close_err = thread_block_on(ing.closed());
            drop(hold);
            assert_eq!(
                close_err,
                CoreError::Carrier("pr0004-carrier".into()),
                "with outbound_refs > 0, Carrier error must NEVER be overwritten by Closed"
            );
            assert_eq!(port.terminal_err(), CoreError::Carrier("pr0004-carrier".into()));
            // Once closing, detach_inbound MUST return false without mutating close_reason.
            assert!(!port.detach_inbound(DetachTarget::NodeWide, None));
            assert!(!reg.detach_inbound(link_id, DetachTarget::NodeWide, None));
            assert_eq!(port.terminal_err(), CoreError::Carrier("pr0004-carrier".into()));
        }
        assert_eq!(metrics.snapshot().active_datagram_ports, 0);

        // Part B: Idle-port race linearization (`detach` vs fatal `poll_recv` error) ->
        // must legitimately linearize to either `Closed` or `Carrier` with zero leaked permits.
        for iter in 0..100 {
            let link = TriggerFailLink::new();
            let link_id = link.link_id();
            let ing = reg
                .attach_inbound(Arc::clone(&link) as Arc<dyn DatagramLink>, None, true)
                .unwrap();
            let barrier = Arc::new(Barrier::new(2));

            let b1 = Arc::clone(&barrier);
            let ing1 = ing.clone();
            let reg1 = Arc::clone(&reg);
            let t_detach = thread::spawn(move || {
                b1.wait();
                if iter % 2 == 0 {
                    ing1.detach();
                } else {
                    let _ = reg1.detach_inbound(link_id, DetachTarget::NodeWide, None);
                }
            });

            let b2 = Arc::clone(&barrier);
            let l2 = Arc::clone(&link);
            let t_fail = thread::spawn(move || {
                b2.wait();
                l2.trigger_fail(CoreError::Carrier("pr0004-idle-race".into()));
            });

            t_detach.join().unwrap();
            t_fail.join().unwrap();
            let close_err = thread_block_on(ing.closed());
            assert!(
                close_err == CoreError::Closed
                    || close_err == CoreError::Carrier("pr0004-idle-race".into()),
                "unexpected idle-port race result: {close_err:?}"
            );
        }
        assert_eq!(metrics.snapshot().active_datagram_ports, 0);
    }

    /// CE-04: `Node::drop` (and `Node::remove_scope` followed by `Node::drop`) MUST preserve
    /// `SlabHistory` (CID generations & 60 s wrap quarantine) for surviving `DatagramPort`s
    /// with `outbound_refs > 0` (and across re-mount onto a new `Node` before retirement).
    #[test]
    fn regression_ce04_node_drop_and_remove_scope_preserve_slab_history_for_surviving_ports() {
        use crate::crypto::identity::ScopeKeypair;
        use crate::host::node::Node;
        use crate::host::scope::ScopeInstance;

        let tr = TestRuntime::new();
        let scope = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();

        // Part A: `Node::drop` while `DatagramPort P` still has `outbound_refs > 0`.
        let link_0 = MemoryDatagramPair::pair(1_500).a;
        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&scope)).unwrap();
        let (port0, hold0) = scope
            .ports
            .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
            .unwrap();
        for generation in 1..=255u8 {
            let b = port0.bind(None).unwrap();
            assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
            drop(b);
        }
        // Slot 0 is now in 60 s wrap quarantine; hold an active outbound binding on slot 1.
        let slot1_binding = port0.bind(None).unwrap();
        assert_eq!((slot1_binding.cid().slot(), slot1_binding.cid().generation()), (1, 1));

        drop(node);
        tr.drive_until_idle();
        assert!(
            port0.owner_registry().is_none(),
            "Node drop must release Node's PortRegistry without leaking strong refs"
        );

        // Release slot 1 and let `P` retire cleanly with `owner.upgrade() == None`.
        drop(slot1_binding);
        drop(hold0);
        drop(port0);
        tr.drive_until_idle();

        // At t = 10 s (inside 60 s quarantine), re-attach `link_0` on `scope` and assert
        // quarantined slot 0 is NEVER reissued as `(slot = 0, gen = 1)`.
        tr.advance_and_drive(Duration::from_secs(10));
        {
            let (reattached, hold) = scope
                .ports
                .attach_outbound(Arc::clone(&link_0) as Arc<dyn DatagramLink>)
                .expect("CE-04 Part A: reattach must succeed after P retired");
            let b1 = reattached.bind(None).unwrap();
            let b2 = reattached.bind(None).unwrap();
            assert_ne!(
                (b1.cid().slot(), b1.cid().generation()),
                (0, 1),
                "CE-04 Part A: quarantined slot 0 MUST NOT be reissued at t = 10 s"
            );
            assert_eq!((b1.cid().slot(), b1.cid().generation()), (1, 2));
            assert_eq!(
                (b2.cid().slot(), b2.cid().generation()),
                (2, 1),
                "CE-04 Part A: quarantined slot 0 MUST remain skipped even when free_list empties"
            );
            drop(b2);
            drop(b1);
            drop(hold);
        }
        tr.drive_until_idle();

        // Part B: `Node::remove_scope` followed by `Node::drop` while `outbound_refs > 0`.
        let link_1 = MemoryDatagramPair::pair(1_500).a;
        let node2 = Node::builder(tr.runtime.clone()).build();
        node2.add_scope(Arc::clone(&scope)).unwrap();
        let (port1, hold1) = scope
            .ports
            .attach_outbound(Arc::clone(&link_1) as Arc<dyn DatagramLink>)
            .unwrap();
        for generation in 1..=255u8 {
            let b = port1.bind(None).unwrap();
            assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
            drop(b);
        }
        let slot1_b = port1.bind(None).unwrap();
        assert_eq!((slot1_b.cid().slot(), slot1_b.cid().generation()), (1, 1));

        assert!(node2.remove_scope(scope.scope_kid()).is_some());
        drop(node2);
        tr.drive_until_idle();
        assert!(port1.owner_registry().is_none());

        drop(slot1_b);
        drop(hold1);
        drop(port1);
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_secs(10));
        {
            let (reattached, hold) = scope
                .ports
                .attach_outbound(Arc::clone(&link_1) as Arc<dyn DatagramLink>)
                .expect("CE-04 Part B: reattach must succeed after P retired");
            let b1 = reattached.bind(None).unwrap();
            let b2 = reattached.bind(None).unwrap();
            assert_eq!((b1.cid().slot(), b1.cid().generation()), (1, 2));
            assert_eq!((b2.cid().slot(), b2.cid().generation()), (2, 1));
            drop(b2);
            drop(b1);
            drop(hold);
        }
        tr.drive_until_idle();

        // Part C: `Node::remove_scope` while `node_wide` keeps `P` alive, then `Node::drop`
        // retires `P` inside `shutdown_ingress()`.
        let link_2 = MemoryDatagramPair::pair(1_500).a;
        let node3 = Node::builder(tr.runtime.clone()).build();
        node3.add_scope(Arc::clone(&scope)).unwrap();
        let _ing2 = node3.attach_datagram(Arc::clone(&link_2)).unwrap();
        {
            let (port2, hold2) = scope
                .ports
                .attach_outbound(Arc::clone(&link_2) as Arc<dyn DatagramLink>)
                .unwrap();
            for generation in 1..=255u8 {
                let b = port2.bind(None).unwrap();
                assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
                drop(b);
            }
            drop(hold2);
        }
        assert!(node3.remove_scope(scope.scope_kid()).is_some());
        drop(node3);
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_secs(10));
        {
            let (reattached, hold) = scope
                .ports
                .attach_outbound(Arc::clone(&link_2) as Arc<dyn DatagramLink>)
                .expect("CE-04 Part C: reattach must succeed after Node drop retired P");
            let b1 = reattached.bind(None).unwrap();
            assert_eq!(
                (b1.cid().slot(), b1.cid().generation()),
                (1, 1),
                "CE-04 Part C: quarantined slot 0 MUST be preserved across remove_scope + Node::drop"
            );
            drop(b1);
            drop(hold);
        }
        tr.drive_until_idle();

        // Part D: `Node::drop` with `outbound_refs > 0`, then `scope` mounts onto a NEW `Node`
        // BEFORE `P` retires -> fallback delivery follows `adopted_by` to the new `Node`!
        let link_3 = MemoryDatagramPair::pair(1_500).a;
        let node4_old = Node::builder(tr.runtime.clone()).build();
        node4_old.add_scope(Arc::clone(&scope)).unwrap();
        let (port3, hold3) = scope
            .ports
            .attach_outbound(Arc::clone(&link_3) as Arc<dyn DatagramLink>)
            .unwrap();
        for generation in 1..=255u8 {
            let b = port3.bind(None).unwrap();
            assert_eq!((b.cid().slot(), b.cid().generation()), (0, generation));
            drop(b);
        }
        let slot1_b3 = port3.bind(None).unwrap();
        drop(node4_old);
        tr.drive_until_idle();

        let node4_new = Node::builder(tr.runtime.clone()).build();
        node4_new.add_scope(Arc::clone(&scope)).unwrap();

        drop(slot1_b3);
        drop(hold3);
        drop(port3);
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_secs(10));
        {
            let (reattached, hold) = scope
                .ports
                .attach_outbound(Arc::clone(&link_3) as Arc<dyn DatagramLink>)
                .expect("CE-04 Part D: reattach on new Node must succeed after P retired");
            let b1 = reattached.bind(None).unwrap();
            let b2 = reattached.bind(None).unwrap();
            assert_eq!((b1.cid().slot(), b1.cid().generation()), (1, 2));
            assert_eq!((b2.cid().slot(), b2.cid().generation()), (2, 1));
            drop(b2);
            drop(b1);
            drop(hold);
        }
        drop(node4_new);
        tr.drive_until_idle();
    }
}
