//! End-to-end encrypted Datagram session (`E2eDatagram`), zero-cost Seam 1 adapter
//! (`E2eDatagramLink`), and steady-state worker driving live Path MTU agreement,
//! idempotent in-band lease renewal, and `TrafficGate` (Spec §5.7.1, §5.8.1, §6.5–6.7).

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_core::Stream as FuturesStream;
use futures_util::stream::FuturesUnordered;
use rand_core::OsRng;

use crate::constants::{
    CREDENTIAL_MAX, DATAGRAM_SESSION_QUEUE_CAP, DG_E2E_PAD_HEADER, DG_OVERHEAD, MAX_WIRE_LEASE_TTL,
};
use crate::crypto::cipher::{ControlCipher, DatagramRx, DatagramTx};
use crate::engine::context::{
    CredFetchFut, RenewalAuthFut, ScopeCore, SessionPermit, poll_optional, sleep_optional,
    wait_mtu_change, wait_shutdown, with_deadline,
};
use crate::engine::datagram::port::Binding;
use crate::error::CoreError;
use crate::packet::PacketBuf;
use crate::protocol::mtu::{DestPathMtu, MtuChange, MtuReporter, OriginPathMtu};
use crate::protocol::renewal::{
    CredentialFetchOutcome, RenewalAction, RenewalDriver, RenewalSlot, RenewalVerifierState,
    VerifierRenewalAction,
};
use crate::runtime::sync::{Watch, WatchReceiver};
use crate::seam::auth::{AuthRequest, CredentialRequest, DatagramAction, Lease};
use crate::seam::channel::{
    ChannelCaps, DatagramLink, MtuSender, MtuWatch, PadFrameKind, TrySendError,
};
use crate::seam::path::PathOutcome;
use crate::trust::lease::{LeaseHandle, TrafficGateCache};
use crate::types::{Cid, Credential, Direction, LinkId, Plane, PublicKey, Role, TargetRef};
use crate::wire::datagram::{
    DG_E2E_PAD_MIN_HEADROOM, DgHopControlHeader, decode_mtu_ack_payload, decode_mtu_payload,
    decode_renew_ok_payload, decode_renew_payload, encode_mtu_ack_payload, encode_mtu_payload,
    encode_renew_ok_payload, encode_renew_payload, prepare_dg_data_padded, prepend_dg_data_header,
    strip_dg_data_header, unwrap_dg_data_padded_in_place,
};
use crate::wire::opcodes::{decode_wire_error_bytes, e2e_dg, encode_wire_error_bytes, outer};

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Zero-`unsafe`, Zero-Alloc Steady-State Bounded Poll Queue (PR-0008)
// ---------------------------------------------------------------------------

const WAKE_BATCH_CAP: usize = 8;

struct WakeBatch {
    wakers: [Option<Waker>; WAKE_BATCH_CAP],
    len: usize,
}

impl WakeBatch {
    const fn new() -> Self {
        Self {
            wakers: [const { None }; WAKE_BATCH_CAP],
            len: 0,
        }
    }

    fn pop_from(waiters: &mut VecDeque<Waker>, limit: &mut usize) -> Self {
        let mut batch = Self::new();
        while batch.len < WAKE_BATCH_CAP && *limit > 0 {
            let Some(w) = waiters.pop_front() else {
                *limit = 0;
                break;
            };
            batch.wakers[batch.len] = Some(w);
            batch.len += 1;
            *limit -= 1;
        }
        batch
    }

    fn wake_all(&mut self) {
        for slot in &mut self.wakers[..self.len] {
            if let Some(w) = slot.take() {
                w.wake();
            }
        }
        self.len = 0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueuePushError {
    Full,
    Closed,
}

struct OutboundDatagram {
    pkt: PacketBuf,
    pad_len: usize,
}

struct PacketQueueState<T> {
    buf: VecDeque<T>,
    space_waiters: VecDeque<Waker>,
    data_waiters: VecDeque<Waker>,
    closed: bool,
}

struct PacketQueue<T> {
    cap: usize,
    closed: AtomicBool,
    state: Mutex<PacketQueueState<T>>,
}

impl<T> PacketQueue<T> {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            closed: AtomicBool::new(false),
            state: Mutex::new(PacketQueueState {
                buf: VecDeque::with_capacity(cap),
                space_waiters: VecDeque::with_capacity(WAKE_BATCH_CAP),
                data_waiters: VecDeque::with_capacity(WAKE_BATCH_CAP),
                closed: false,
            }),
        }
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn register_waiter(waiters: &mut VecDeque<Waker>, waker: &Waker) {
        if !waiters.iter().any(|existing| existing.will_wake(waker)) {
            waiters.push_back(waker.clone());
        }
    }

    fn finish_wake(
        &self,
        mut first_batch: WakeBatch,
        mut remaining: usize,
        select: fn(&mut PacketQueueState<T>) -> &mut VecDeque<Waker>,
    ) {
        first_batch.wake_all();
        while remaining > 0 {
            let mut next_batch = {
                let mut st = lock_unpoisoned(&self.state);
                WakeBatch::pop_from(select(&mut st), &mut remaining)
            };
            if next_batch.len == 0 {
                break;
            }
            next_batch.wake_all();
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
        let mut st = lock_unpoisoned(&self.state);
        if st.closed {
            return Poll::Ready(Err(()));
        }
        if st.buf.len() < self.cap {
            return Poll::Ready(Ok(()));
        }
        Self::register_waiter(&mut st.space_waiters, cx.waker());
        Poll::Pending
    }

    fn try_push(&self, item: T) -> Result<(), (QueuePushError, T)> {
        let (batch, remaining) = {
            let mut st = lock_unpoisoned(&self.state);
            if st.closed {
                return Err((QueuePushError::Closed, item));
            }
            if st.buf.len() >= self.cap {
                return Err((QueuePushError::Full, item));
            }
            st.buf.push_back(item);
            let mut remaining = st.data_waiters.len();
            let batch = WakeBatch::pop_from(&mut st.data_waiters, &mut remaining);
            (batch, remaining)
        };
        self.finish_wake(batch, remaining, |st| &mut st.data_waiters);
        Ok(())
    }

    fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let (item, batch, remaining) = {
            let mut st = lock_unpoisoned(&self.state);
            if let Some(item) = st.buf.pop_front() {
                let mut remaining = st.space_waiters.len();
                let batch = WakeBatch::pop_from(&mut st.space_waiters, &mut remaining);
                (item, batch, remaining)
            } else if st.closed {
                return Poll::Ready(None);
            } else {
                Self::register_waiter(&mut st.data_waiters, cx.waker());
                return Poll::Pending;
            }
        };
        self.finish_wake(batch, remaining, |st| &mut st.space_waiters);
        Poll::Ready(Some(item))
    }

    fn close_internal(&self, discard_buffered: bool) {
        let mut discarded: [Option<T>; DATAGRAM_SESSION_QUEUE_CAP] =
            [const { None }; DATAGRAM_SESSION_QUEUE_CAP];
        let mut discarded_len = 0usize;

        let (space_batch, space_rem, data_batch, data_rem) = {
            let mut st = lock_unpoisoned(&self.state);
            st.closed = true;
            self.closed.store(true, Ordering::Release);
            if discard_buffered {
                while let Some(item) = st.buf.pop_front() {
                    if discarded_len < discarded.len() {
                        discarded[discarded_len] = Some(item);
                        discarded_len += 1;
                    } else {
                        drop(item);
                    }
                }
            }
            let mut space_rem = st.space_waiters.len();
            let space_batch = WakeBatch::pop_from(&mut st.space_waiters, &mut space_rem);
            let mut data_rem = st.data_waiters.len();
            let data_batch = WakeBatch::pop_from(&mut st.data_waiters, &mut data_rem);
            (space_batch, space_rem, data_batch, data_rem)
        };

        for slot in &mut discarded[..discarded_len] {
            drop(slot.take());
        }
        self.finish_wake(space_batch, space_rem, |st| &mut st.space_waiters);
        self.finish_wake(data_batch, data_rem, |st| &mut st.data_waiters);
    }

    fn close_discard(&self) {
        self.close_internal(true);
    }

    fn close_keep_buffered(&self) {
        self.close_internal(false);
    }
}

// ---------------------------------------------------------------------------
// Shared Session State, HandleGuard, Public `E2eDatagram` & `E2eDatagramLink`
// ---------------------------------------------------------------------------

const E2E_SOURCE_TAG_DOMAIN: &str = "confluence-v1-e2e-source-tag";

fn derive_e2e_source_tag(peer: PublicKey) -> [u8; 16] {
    let derived = blake3::derive_key(E2E_SOURCE_TAG_DOMAIN, peer.as_bytes());
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&derived[..16]);
    tag
}

struct SessionShared {
    tx_queue: PacketQueue<OutboundDatagram>,
    rx_queue: PacketQueue<PacketBuf>,
    current_mtu: AtomicU16,
    max_payload: AtomicUsize,
    initial_wire_mtu: u16,
    payload_mtu_watch: MtuWatch,
    closed_rx: WatchReceiver<Option<CoreError>>,
    close_req: Watch<Option<CoreError>>,
    link_id: LinkId,
    source_tag: [u8; 16],
}

impl SessionShared {
    #[inline]
    fn mtu(&self) -> u16 {
        self.current_mtu.load(Ordering::Acquire)
    }

    #[inline]
    fn max_payload(&self) -> usize {
        self.max_payload.load(Ordering::Acquire)
    }

    fn payload_mtu_watch(&self) -> MtuWatch {
        let mut watch = self.payload_mtu_watch.clone();
        let _ = watch.sample();
        watch
    }

    fn terminal_err(&self) -> CoreError {
        self.closed_rx
            .borrow_cloned()
            .or_else(|| self.close_req.borrow_cloned())
            .unwrap_or(CoreError::Closed)
    }

    fn poll_tx_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        match self.tx_queue.poll_send_ready(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(())) => Poll::Ready(Err(self.terminal_err())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        match self.rx_queue.poll_pop(cx) {
            Poll::Ready(Some(pkt)) => Poll::Ready(Ok(pkt)),
            Poll::Ready(None) => Poll::Ready(Err(self.terminal_err())),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Latches strictly the FIRST close error in `close_req` BEFORE closing `tx_queue` so the
    /// worker always observes the first recorded error (even on `Ev::Outbound(None)` or when
    /// `HandleGuard::drop` runs immediately after `close_with_error`, PR-0008).
    fn close_with_error(&self, err: CoreError) {
        let _ = self.close_req.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(err);
                true
            } else {
                false
            }
        });
        self.tx_queue.close_discard();
    }
}

/// RAII last-clone handle guard shared across all [`E2eDatagram`] and [`E2eDatagramLink`] handles
/// for a single session. Dropping the final application handle cleanly initiates teardown without
/// overwriting any earlier latched `close_with_error` reason.
struct HandleGuard {
    shared: Arc<SessionShared>,
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        self.shared.close_with_error(CoreError::Closed);
    }
}

/// Established end-to-end encrypted discrete datagram session (Datagram Plane).
///
/// Oversized outbound sends fail synchronously with [`CoreError::MessageTooLarge`] without
/// transmitting on the wire or closing the session (Spec §6.5).
#[derive(Clone)]
pub struct E2eDatagram {
    shared: Arc<SessionShared>,
    guard: Arc<HandleGuard>,
    peer: PublicKey,
}

impl E2eDatagram {
    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.peer
    }

    /// Returns the live authenticated wire path MTU across all legs.
    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.shared.mtu()
    }

    /// Returns the live maximum application payload bytes (`mtu.saturating_sub(30)`).
    #[must_use]
    pub fn max_payload(&self) -> usize {
        self.shared.max_payload()
    }

    /// Returns a live [`MtuWatch`] tracking this session's maximum end-to-end
    /// **application payload** size in bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`,
    /// matching [`Self::max_payload`]), pre-synchronized to the current payload MTU at call time.
    ///
    /// - Wakes [`MtuWatch::changed`] whenever the authenticated path payload MTU increases
    ///   or decreases while staying at or above the negotiated floor.
    /// - Resolves [`MtuWatch::changed`] to `None` immediately when the session enters teardown
    ///   (strictly before best-effort `DG_CLOSE` network sends).
    #[must_use]
    pub fn payload_mtu_watch(&self) -> MtuWatch {
        self.shared.payload_mtu_watch()
    }

    /// Converts this [`E2eDatagram`] handle into a zero-cost Seam 1 [`E2eDatagramLink`]
    /// adapter implementing [`DatagramLink`].
    ///
    /// Shares the exact same underlying session state, queues, `MtuWatch`, and `LinkId`
    /// with zero extra background tasks and zero packet copies. Callers needing both handles
    /// may call `e2e.clone().into_link()`, though a session attached to a `DatagramPort`
    /// should have a single receive consumer.
    #[must_use]
    pub fn into_link(self) -> E2eDatagramLink {
        E2eDatagramLink {
            shared: self.shared,
            guard: self.guard,
            peer: self.peer,
        }
    }

    /// Non-blocking datagram send (Spec §6.5).
    ///
    /// - Fails synchronously with [`CoreError::MessageTooLarge`] if `pkt.len() > max_payload`
    ///   without transmitting or closing the session.
    /// - Fails with [`CoreError::WouldBlock`] if the 16-packet outbound queue is full.
    pub fn send(&self, pkt: PacketBuf) -> Result<(), CoreError> {
        self.send_padded(pkt, 0)
    }

    /// Non-blocking padded datagram send using encrypted end-to-end `e2e::DG_DATA_PADDED` (`0x02`).
    ///
    /// - Fails synchronously with [`CoreError::MessageTooLarge`] if `pkt.len() > max_payload`
    ///   without transmitting or closing the session (identical to [`Self::send`]).
    /// - Fails with [`CoreError::WouldBlock`] if the 16-packet outbound queue is full.
    /// - Emits standard unpadded `e2e::DG_DATA` (`0x01`) when `pad_len == 0` or when
    ///   `max_payload.saturating_sub(pkt.len()) < DG_E2E_PAD_HEADER (2)`.
    /// - Otherwise requests `pad_len` additional encrypted E2E wire bytes (`2 B` `pad_len`
    ///   prefix + trailing zero-filled pad bytes) clamped strictly to live `max_payload`.
    pub fn send_padded(&self, pkt: PacketBuf, pad_len: usize) -> Result<(), CoreError> {
        let max = self.max_payload();
        if pkt.len() > max {
            return Err(CoreError::MessageTooLarge(max));
        }
        match self
            .shared
            .tx_queue
            .try_push(OutboundDatagram { pkt, pad_len })
        {
            Ok(()) => Ok(()),
            Err((QueuePushError::Full, _)) => Err(CoreError::WouldBlock),
            Err((QueuePushError::Closed, _)) => Err(self.shared.terminal_err()),
        }
    }

    /// Awaits outbound queue capacity, re-checks live `max_payload`, and enqueues `pkt` (Spec §6.5).
    pub async fn send_wait(&self, pkt: PacketBuf) -> Result<(), CoreError> {
        self.send_wait_padded(pkt, 0).await
    }

    /// Awaits outbound queue capacity, re-checks live `max_payload`, and enqueues `pkt` for
    /// encrypted end-to-end padded transmission (see [`Self::send_padded`]).
    pub async fn send_wait_padded(
        &self,
        mut pkt: PacketBuf,
        pad_len: usize,
    ) -> Result<(), CoreError> {
        loop {
            let max = self.max_payload();
            if pkt.len() > max {
                return Err(CoreError::MessageTooLarge(max));
            }
            match self
                .shared
                .tx_queue
                .try_push(OutboundDatagram { pkt, pad_len })
            {
                Ok(()) => return Ok(()),
                Err((QueuePushError::Closed, _)) => return Err(self.shared.terminal_err()),
                Err((QueuePushError::Full, returned)) => {
                    pkt = returned.pkt;
                    poll_fn(|cx| self.shared.poll_tx_ready(cx)).await?;
                }
            }
        }
    }

    /// Receives the next authenticated inbound application datagram, draining any buffered RX
    /// packets in FIFO order before returning the terminal session error on close.
    pub async fn recv(&self) -> Result<PacketBuf, CoreError> {
        poll_fn(|cx| self.shared.poll_recv(cx)).await
    }

    /// Cleanly initiates session teardown with [`CoreError::Closed`].
    pub fn close(&self) {
        self.close_with_error(CoreError::Closed);
    }

    /// Initiates session teardown carrying a specific terminal error (e.g. fatal Destination
    /// app-link failure propagated via authenticated `e2e::DG_CLOSE(err)`, R2-DG-07).
    ///
    /// Preserves the first close reason if called multiple times.
    pub(crate) fn close_with_error(&self, err: CoreError) {
        self.shared.close_with_error(err);
    }

    pub(crate) fn subscribe_closed(&self) -> WatchReceiver<Option<CoreError>> {
        self.shared.closed_rx.clone()
    }
}

impl fmt::Debug for E2eDatagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eDatagram")
            .field("peer", &self.peer)
            .field("mtu", &self.mtu())
            .field("max_payload", &self.max_payload())
            .finish()
    }
}

/// Zero-cost Seam 1 [`DatagramLink`] adapter over an established [`E2eDatagram`] session.
///
/// Created via [`E2eDatagram::into_link`]. Separates Seam 1 `DatagramLink` /
/// [`crate::channel::DatagramLinkExt`] semantics (live payload MTU caps, `MtuTooSmall` oversize
/// errors, `LinkId`, `source_tag`) cleanly from Seam 4 [`E2eDatagram`] (`MessageTooLarge` oversize
/// errors, inherent `send`), avoiding any method-resolution collision on `Arc<E2eDatagram>::send`.
#[derive(Clone)]
pub struct E2eDatagramLink {
    shared: Arc<SessionShared>,
    guard: Arc<HandleGuard>,
    peer: PublicKey,
}

impl E2eDatagramLink {
    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.peer
    }

    /// Cleanly initiates session teardown with [`CoreError::Closed`].
    pub fn close(&self) {
        let _ = &self.guard;
        self.shared.close_with_error(CoreError::Closed);
    }
}

impl fmt::Debug for E2eDatagramLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eDatagramLink")
            .field("peer", &self.peer)
            .field("link_id", &self.shared.link_id)
            .field("mtu", &self.current_mtu())
            .finish()
    }
}

impl DatagramLink for E2eDatagramLink {
    /// Returns live capabilities for this E2E datagram session as a Seam 1 link:
    /// - `base_mtu()` = initial negotiated wire path MTU,
    /// - `reliable_underlay()` = `false`,
    /// - `mtu()` / `mtu_watch()` = live maximum **application payload** bytes
    ///   (`path_mtu.saturating_sub(DG_OVERHEAD)`, identical to [`E2eDatagram::payload_mtu_watch`]).
    fn caps(&self) -> ChannelCaps {
        ChannelCaps::dynamic(
            self.shared.initial_wire_mtu,
            false,
            self.shared.payload_mtu_watch(),
        )
    }

    /// Lock-free read of live application payload MTU (`max_payload` clamped to `u16`).
    fn current_mtu(&self) -> u16 {
        u16::try_from(self.shared.max_payload()).unwrap_or(u16::MAX)
    }

    /// Polls until the 16-packet outbound session queue has capacity, or returns the terminal error.
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.shared.poll_tx_ready(cx)
    }

    /// Non-blocking send adhering to the Seam 1 [`DatagramLink::try_send`] contract:
    /// maps oversize payloads (`packet.len() > max_payload`) to [`CoreError::MtuTooSmall`],
    /// returns [`CoreError::WouldBlock`] when the 16-packet outbound queue is full, and preserves
    /// terminal session errors after close—returning `packet` untouched in [`TrySendError`].
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if self.shared.tx_queue.is_closed() {
            return Err(TrySendError::new(self.shared.terminal_err(), packet));
        }
        let max = self.shared.max_payload();
        if packet.len() > max {
            let max_u16 = u16::try_from(max).unwrap_or(u16::MAX);
            return Err(TrySendError::new(CoreError::MtuTooSmall(max_u16), packet));
        }
        match self.shared.tx_queue.try_push(OutboundDatagram {
            pkt: packet,
            pad_len: 0,
        }) {
            Ok(()) => Ok(()),
            Err((QueuePushError::Full, item)) => {
                Err(TrySendError::new(CoreError::WouldBlock, item.pkt))
            }
            Err((QueuePushError::Closed, item)) => {
                Err(TrySendError::new(self.shared.terminal_err(), item.pkt))
            }
        }
    }

    /// Polls for the next authenticated inbound application datagram, draining any buffered
    /// RX packets in FIFO order before returning the terminal session error on close.
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.shared.poll_recv(cx)
    }

    /// Stable, domain-separated per-peer 16-byte source tag computed once at session spawn via
    /// `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]`
    /// (isolating flood cookies per outer peer when nesting an inner `ScopeInstance`).
    fn source_tag(&self) -> [u8; 16] {
        self.shared.source_tag
    }

    /// Stable unique [`LinkId`] allocated once per session and shared across all clones of
    /// [`E2eDatagram`] / [`E2eDatagramLink`] (enabling `DatagramPort` deduplication per Spec §8.2 Rule 4).
    fn link_id(&self) -> LinkId {
        self.shared.link_id
    }
}

// ---------------------------------------------------------------------------
// Datagram Session Role Configuration & Spawner
// ---------------------------------------------------------------------------

pub(crate) struct OriginDatagramMeta {
    pub path_id: u64,
    pub endpoint: String,
    pub hops: Vec<(PublicKey, String, ControlCipher)>,
    pub renewals: RenewalDriver,
    pub path_mtu: OriginPathMtu,
}

pub(crate) struct DestDatagramMeta {
    pub endpoint: String,
    pub path_mtu: DestPathMtu,
    pub initial_local_mtu: u16,
    pub first_packet: Option<PacketBuf>,
}

pub(crate) enum DatagramSessionRole {
    Origin(OriginDatagramMeta),
    Destination(DestDatagramMeta),
}

pub(crate) struct DatagramSessionParams {
    pub scope: Arc<ScopeCore>,
    pub peer: PublicKey,
    pub binding: Binding,
    pub remote_cid: Cid,
    pub mtu_watch: MtuWatch,
    pub wire_mtu_channel: Option<(MtuSender, MtuWatch)>,
    pub tx: DatagramTx,
    pub rx: DatagramRx,
    pub lease: Arc<LeaseHandle>,
    pub session_permit: SessionPermit,
    pub role: DatagramSessionRole,
}

/// Spawns the steady-state E2E Datagram worker and returns the [`E2eDatagram`] handle.
pub(crate) fn spawn_datagram_session(mut params: DatagramSessionParams) -> E2eDatagram {
    let initial_mtu = match &params.role {
        DatagramSessionRole::Origin(o) => o.path_mtu.current_mtu(),
        DatagramSessionRole::Destination(d) => d.path_mtu.current_mtu(),
    };
    let initial_max_payload = usize::from(initial_mtu).saturating_sub(DG_OVERHEAD);

    let (wire_mtu_tx, wire_mtu_watch) = params
        .wire_mtu_channel
        .take()
        .unwrap_or_else(|| MtuWatch::channel(initial_mtu));
    let payload_mtu_watch = wire_mtu_watch.with_overhead(DG_OVERHEAD as u16);

    let (closed_tx, closed_rx) = Watch::new(None::<CoreError>);
    let (close_req, close_req_rx) = Watch::new(None::<CoreError>);

    let peer = params.peer;
    let spawner = Arc::clone(&params.scope.runtime.spawner);
    let shared = Arc::new(SessionShared {
        tx_queue: PacketQueue::new(DATAGRAM_SESSION_QUEUE_CAP),
        rx_queue: PacketQueue::new(DATAGRAM_SESSION_QUEUE_CAP),
        current_mtu: AtomicU16::new(initial_mtu),
        max_payload: AtomicUsize::new(initial_max_payload),
        initial_wire_mtu: initial_mtu,
        payload_mtu_watch,
        closed_rx,
        close_req,
        link_id: LinkId::allocate(),
        source_tag: derive_e2e_source_tag(peer),
    });
    let guard = Arc::new(HandleGuard {
        shared: Arc::clone(&shared),
    });
    let handle = E2eDatagram {
        shared: Arc::clone(&shared),
        guard,
        peer,
    };

    spawner.spawn(Box::pin(async move {
        run_datagram_session(params, shared, wire_mtu_tx, closed_tx, close_req_rx).await;
    }));

    handle
}

async fn run_datagram_session(
    params: DatagramSessionParams,
    shared: Arc<SessionShared>,
    wire_mtu_tx: MtuSender,
    closed_tx: Watch<Option<CoreError>>,
    mut close_req_rx: WatchReceiver<Option<CoreError>>,
) {
    let DatagramSessionParams {
        scope,
        peer,
        binding,
        remote_cid,
        mut mtu_watch,
        wire_mtu_channel: _,
        mut tx,
        mut rx,
        lease,
        session_permit: _session_permit,
        mut role,
    } = params;

    let clock = Arc::clone(&scope.runtime.clock);
    let role_enum = match &role {
        DatagramSessionRole::Origin(_) => Role::Origin,
        DatagramSessionRole::Destination(_) => Role::Destination,
    };
    let span = scope.session_span(Plane::Datagram, role_enum);

    // Pre-seed Destination's 1.0 RTT initial datagram (already TrafficGate-checked in serve.rs).
    if let DatagramSessionRole::Destination(ref mut dest) = role {
        if let Some(first) = dest.first_packet.take() {
            scope
                .metrics
                .record_rx(Plane::Datagram, first.len() as u64, true);
            if shared.rx_queue.try_push(first).is_err() {
                scope
                    .metrics
                    .queue_drops_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    // DG-12: Origin starts with an unadvertised `MtuReporter::new()` because Destination only
    // observed cleartext `ForwardHeader.max_mtu` on the forward flight, not the authenticated
    // reverse `SETUP_OK` hop trailers. Origin reliably advertises its authenticated path minimum
    // on startup (with `[150, 300, 600, 1200, 2400]` ms retries until ACKed).
    let mut e2e_mtu_reporter = match &role {
        DatagramSessionRole::Origin(_) => MtuReporter::new(),
        DatagramSessionRole::Destination(d) => MtuReporter::with_initial(d.initial_local_mtu),
    };

    let mut shutdown_rx = scope.subscribe_shutdown();
    let mut gate_cache = TrafficGateCache::new();
    let mut cred_futs: FuturesUnordered<CredFetchFut> = FuturesUnordered::new();
    let mut dest_verifier = RenewalVerifierState::new();
    let mut dest_auth_fut: Option<RenewalAuthFut> = None;

    // Startup live MtuWatch sample catching link shifts between SETUP_OK and confirm (Spec §6.6, DG-12/13).
    let startup_err: Option<CoreError> = {
        let now = clock.now();
        let live_local = mtu_watch.sample();
        match &mut role {
            DatagramSessionRole::Origin(orig) => {
                let change = orig.path_mtu.update_local(live_local);
                match change {
                    MtuChange::BelowFloor(m) => Some(CoreError::MtuTooSmall(m)),
                    MtuChange::Changed(m) => {
                        apply_effective_mtu(&shared, &wire_mtu_tx, m, &scope);
                        scope
                            .path_source
                            .report_outcome(orig.path_id, PathOutcome::MtuChanged { mtu: m });
                        if let Some((ep, advertised)) = e2e_mtu_reporter.publish(m, now) {
                            match send_e2e_control(
                                &binding,
                                remote_cid,
                                &mut tx,
                                e2e_dg::DG_MTU,
                                &encode_mtu_payload(ep, advertised),
                                binding.mtu().min(orig.path_mtu.local_mtu()),
                            ) {
                                Err(err) if !err.is_retryable() => Some(err),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    MtuChange::Unchanged => {
                        let effective = orig.path_mtu.current_mtu();
                        if let Some((ep, advertised)) = e2e_mtu_reporter.publish(effective, now) {
                            match send_e2e_control(
                                &binding,
                                remote_cid,
                                &mut tx,
                                e2e_dg::DG_MTU,
                                &encode_mtu_payload(ep, advertised),
                                binding.mtu().min(orig.path_mtu.local_mtu()),
                            ) {
                                Err(err) if !err.is_retryable() => Some(err),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                }
            }
            DatagramSessionRole::Destination(dest) => {
                let change = dest.path_mtu.update_local(live_local);
                let mut send_fatal = None;
                if let Some((ep, advertised)) = e2e_mtu_reporter.publish(live_local, now) {
                    if let Err(err) = send_e2e_control(
                        &binding,
                        remote_cid,
                        &mut tx,
                        e2e_dg::DG_MTU,
                        &encode_mtu_payload(ep, advertised),
                        binding.mtu().min(dest.path_mtu.local_mtu()),
                    ) {
                        if !err.is_retryable() {
                            send_fatal = Some(err);
                        }
                    }
                }
                match change {
                    MtuChange::BelowFloor(m) => Some(CoreError::MtuTooSmall(m)),
                    MtuChange::Changed(m) => {
                        apply_effective_mtu(&shared, &wire_mtu_tx, m, &scope);
                        send_fatal
                    }
                    MtuChange::Unchanged => send_fatal,
                }
            }
        }
    };

    let terminal_reason: CoreError = if let Some(err) = startup_err {
        err
    } else {
        let mut prefer_outbound = false;
        loop {
            let renewal_dl = match &role {
                DatagramSessionRole::Origin(o) => o.renewals.next_deadline(),
                DatagramSessionRole::Destination(_) => None,
            };
            let mtu_retry_dl = e2e_mtu_reporter.next_deadline();
            let next_timer = [renewal_dl, mtu_retry_dl].into_iter().flatten().min();

            enum Ev {
                LeaseCancelled(CoreError),
                Shutdown,
                LocalClose(CoreError),
                MtuChanged(u16),
                Inbound(Result<PacketBuf, CoreError>),
                Outbound(Option<OutboundDatagram>),
                CredFetched(RenewalSlot, Result<Credential, CoreError>),
                DestAuthDone(u64, Result<Lease, CoreError>),
                TimerFired,
            }

            let ev = {
                let mut l_fut = Box::pin(lease.cancelled());
                let mut sh_fut = Box::pin(wait_shutdown(&mut shutdown_rx));
                let mut cl_fut = Box::pin(wait_close_req(&mut close_req_rx));
                let mut mtu_fut = Box::pin(wait_mtu_change(&mut mtu_watch));
                let mut in_fut = Box::pin(binding.recv());
                let mut timer_fut = Box::pin(sleep_optional(&*clock, next_timer));

                poll_fn(|cx| {
                    if let Poll::Ready(err) = l_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::LeaseCancelled(err));
                    }
                    if let Poll::Ready(()) = sh_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::Shutdown);
                    }
                    if let Poll::Ready(err) = cl_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::LocalClose(err));
                    }
                    if let Poll::Ready((id, res)) = poll_optional(&mut dest_auth_fut, cx) {
                        return Poll::Ready(Ev::DestAuthDone(id, res));
                    }
                    if !cred_futs.is_empty() {
                        if let Poll::Ready(Some((slot, res))) =
                            Pin::new(&mut cred_futs).poll_next(cx)
                        {
                            return Poll::Ready(Ev::CredFetched(slot, res));
                        }
                    }
                    if let Poll::Ready(mtu) = mtu_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::MtuChanged(mtu));
                    }
                    if let Poll::Ready(()) = timer_fut.as_mut().poll(cx) {
                        return Poll::Ready(Ev::TimerFired);
                    }
                    // DG-15: Alternate inbound/outbound polling so continuous inbound traffic
                    // cannot starve the application outbound send queue (or vice versa).
                    if prefer_outbound {
                        if let Poll::Ready(item) = shared.tx_queue.poll_pop(cx) {
                            return Poll::Ready(Ev::Outbound(item));
                        }
                        if let Poll::Ready(pkt) = in_fut.as_mut().poll(cx) {
                            return Poll::Ready(Ev::Inbound(pkt));
                        }
                    } else {
                        if let Poll::Ready(pkt) = in_fut.as_mut().poll(cx) {
                            return Poll::Ready(Ev::Inbound(pkt));
                        }
                        if let Poll::Ready(item) = shared.tx_queue.poll_pop(cx) {
                            return Poll::Ready(Ev::Outbound(item));
                        }
                    }
                    Poll::Pending
                })
                .await
            };

            match &ev {
                Ev::Inbound(_) => prefer_outbound = true,
                Ev::Outbound(_) => prefer_outbound = false,
                _ => {}
            }

            match ev {
                Ev::LeaseCancelled(err) => break err,
                Ev::Shutdown => break CoreError::Closed,
                Ev::LocalClose(err) => break err,
                Ev::MtuChanged(new_local_mtu) => {
                    let now = clock.now();
                    match &mut role {
                        DatagramSessionRole::Origin(orig) => {
                            match orig.path_mtu.update_local(new_local_mtu) {
                                MtuChange::BelowFloor(m) => break CoreError::MtuTooSmall(m),
                                MtuChange::Changed(m) => {
                                    apply_effective_mtu(&shared, &wire_mtu_tx, m, &scope);
                                    scope.path_source.report_outcome(
                                        orig.path_id,
                                        PathOutcome::MtuChanged { mtu: m },
                                    );
                                    if let Some((ep, advertised)) =
                                        e2e_mtu_reporter.publish(m, now)
                                    {
                                        if let Err(err) = send_e2e_control(
                                            &binding,
                                            remote_cid,
                                            &mut tx,
                                            e2e_dg::DG_MTU,
                                            &encode_mtu_payload(ep, advertised),
                                            binding.mtu().min(orig.path_mtu.local_mtu()),
                                        ) {
                                            if !err.is_retryable() {
                                                break err;
                                            }
                                        }
                                    }
                                }
                                MtuChange::Unchanged => {}
                            }
                        }
                        DatagramSessionRole::Destination(dest) => {
                            let change = dest.path_mtu.update_local(new_local_mtu);
                            if let Some((ep, advertised)) =
                                e2e_mtu_reporter.publish(new_local_mtu, now)
                            {
                                if let Err(err) = send_e2e_control(
                                    &binding,
                                    remote_cid,
                                    &mut tx,
                                    e2e_dg::DG_MTU,
                                    &encode_mtu_payload(ep, advertised),
                                    binding.mtu().min(dest.path_mtu.local_mtu()),
                                ) {
                                    if !err.is_retryable() {
                                        break err;
                                    }
                                }
                            }
                            match change {
                                MtuChange::BelowFloor(m) => break CoreError::MtuTooSmall(m),
                                MtuChange::Changed(m) => {
                                    apply_effective_mtu(&shared, &wire_mtu_tx, m, &scope);
                                }
                                MtuChange::Unchanged => {}
                            }
                        }
                    }
                }
                Ev::Inbound(Err(err)) => break err,
                Ev::Inbound(Ok(mut pkt)) => {
                    let Some(&op) = pkt.payload().first() else {
                        continue;
                    };
                    if op == outer::DG_DATA {
                        if strip_dg_data_header(&mut pkt).is_err() {
                            continue;
                        }
                        let Ok((seq, e2e_op)) = rx.open(&mut pkt) else {
                            // Spec §5.8.1: Invalid length, replay, or bad AEAD silently discarded.
                            continue;
                        };
                        match e2e_op {
                            e2e_dg::DG_DATA | e2e_dg::DG_DATA_PADDED => {
                                if e2e_op == e2e_dg::DG_DATA_PADDED
                                    && unwrap_dg_data_padded_in_place(&mut pkt).is_err()
                                {
                                    // Malformed `0x02` silently discarded per Spec §5.8.1.
                                    continue;
                                }
                                // Spec §5.8.1: Destination suppresses originator `seq == 0 && body.is_empty()`
                                // in BOTH AwaitingConfirm AND steady state!
                                if matches!(role, DatagramSessionRole::Destination(_))
                                    && seq == 0
                                    && pkt.is_empty()
                                {
                                    continue;
                                }
                                if matches!(role, DatagramSessionRole::Destination(_)) {
                                    if let Some(gate) = gate_cache.get(&lease) {
                                        match gate.check_datagram(Direction::Ingress, pkt.len()) {
                                            DatagramAction::Allow => {}
                                            DatagramAction::Drop => {
                                                scope
                                                    .metrics
                                                    .traffic_gate_drops_total
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                            DatagramAction::Close(err) => break err,
                                        }
                                    }
                                }
                                scope
                                    .metrics
                                    .record_rx(Plane::Datagram, pkt.len() as u64, true);
                                if shared.rx_queue.try_push(pkt).is_err() {
                                    scope
                                        .metrics
                                        .queue_drops_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            e2e_dg::DG_CLOSE => {
                                let err = match decode_wire_error_bytes(pkt.payload()) {
                                    Ok(e) => e,
                                    Err(e) => e,
                                };
                                break err;
                            }
                            e2e_dg::DG_MTU => {
                                let Ok((epoch, mtu)) = decode_mtu_payload(pkt.payload()) else {
                                    continue;
                                };
                                // Always ACK even for stale/duplicate epochs (Spec §6.6).
                                let eff_mtu = binding.mtu().min(role_local_mtu(&role));
                                let _ = send_e2e_control(
                                    &binding,
                                    remote_cid,
                                    &mut tx,
                                    e2e_dg::DG_MTU_ACK,
                                    &encode_mtu_ack_payload(epoch),
                                    eff_mtu,
                                );
                                let now = clock.now();
                                match &mut role {
                                    DatagramSessionRole::Origin(orig) => {
                                        match orig.path_mtu.on_dest_mtu(epoch, mtu) {
                                            MtuChange::BelowFloor(m) => {
                                                break CoreError::MtuTooSmall(m);
                                            }
                                            MtuChange::Changed(m) => {
                                                apply_effective_mtu(
                                                    &shared,
                                                    &wire_mtu_tx,
                                                    m,
                                                    &scope,
                                                );
                                                scope.path_source.report_outcome(
                                                    orig.path_id,
                                                    PathOutcome::MtuChanged { mtu: m },
                                                );
                                                if let Some((ep, advertised)) =
                                                    e2e_mtu_reporter.publish(m, now)
                                                {
                                                    let _ = send_e2e_control(
                                                        &binding,
                                                        remote_cid,
                                                        &mut tx,
                                                        e2e_dg::DG_MTU,
                                                        &encode_mtu_payload(ep, advertised),
                                                        binding
                                                            .mtu()
                                                            .min(orig.path_mtu.local_mtu()),
                                                    );
                                                }
                                            }
                                            MtuChange::Unchanged => {}
                                        }
                                    }
                                    DatagramSessionRole::Destination(dest) => {
                                        match dest.path_mtu.on_origin_mtu(epoch, mtu) {
                                            MtuChange::BelowFloor(m) => {
                                                break CoreError::MtuTooSmall(m);
                                            }
                                            MtuChange::Changed(m) => {
                                                apply_effective_mtu(
                                                    &shared,
                                                    &wire_mtu_tx,
                                                    m,
                                                    &scope,
                                                );
                                            }
                                            MtuChange::Unchanged => {}
                                        }
                                    }
                                }
                            }
                            e2e_dg::DG_MTU_ACK => {
                                if let Ok(epoch) = decode_mtu_ack_payload(pkt.payload()) {
                                    e2e_mtu_reporter.on_ack(epoch);
                                }
                            }
                            e2e_dg::DG_RENEW => {
                                let renew_plan = if let DatagramSessionRole::Destination(dest) =
                                    &role
                                {
                                    match decode_renew_payload(pkt.payload()) {
                                        Ok((id, cred)) => match dest_verifier.classify(id) {
                                            VerifierRenewalAction::AuthorizeNew(new_id) => {
                                                Credential::from_slice(cred).ok().map(|c| {
                                                    (
                                                        VerifierRenewalAction::AuthorizeNew(new_id),
                                                        Some((c, dest.endpoint.clone())),
                                                    )
                                                })
                                            }
                                            other => Some((other, None)),
                                        },
                                        Err(_) => None,
                                    }
                                } else {
                                    None
                                };
                                // Wipe decrypted renewal credential bytes in place immediately
                                // before reuse or drop (Spec §1.4 & §6.7).
                                pkt.zeroize_payload();
                                if let Some((action, auth_args)) = renew_plan {
                                    match action {
                                        VerifierRenewalAction::Malformed
                                        | VerifierRenewalAction::Ignore => {}
                                        VerifierRenewalAction::ReplyIdempotent(ack_id) => {
                                            let rem = match lease.remaining() {
                                                Ok(d) => d,
                                                Err(err) => break err,
                                            };
                                            let rem_ms = u64::try_from(rem.as_millis())
                                                .unwrap_or(u64::MAX)
                                                .max(1);
                                            let eff_mtu = binding.mtu().min(role_local_mtu(&role));
                                            let _ = send_e2e_control(
                                                &binding,
                                                remote_cid,
                                                &mut tx,
                                                e2e_dg::DG_RENEW_OK,
                                                &encode_renew_ok_payload(ack_id, rem_ms),
                                                eff_mtu,
                                            );
                                        }
                                        VerifierRenewalAction::AuthorizeNew(new_id) => {
                                            if let Some((cred_owned, ep_name)) = auth_args {
                                                let Some((session_id, publication_id)) =
                                                    lease.verifier_ids()
                                                else {
                                                    break CoreError::Closed;
                                                };
                                                let scope_c = Arc::clone(&scope);
                                                dest_auth_fut = Some(Box::pin(async move {
                                                    let res = scope_c
                                                        .auth_gate
                                                        .authorize(AuthRequest {
                                                            peer,
                                                            target: TargetRef::Endpoint {
                                                                name: &ep_name,
                                                                plane: Plane::Datagram,
                                                            },
                                                            credential: cred_owned.as_bytes(),
                                                            is_renewal: true,
                                                            session_id,
                                                            publication_id,
                                                        })
                                                        .await;
                                                    (new_id, res)
                                                }));
                                            }
                                        }
                                    }
                                }
                            }
                            e2e_dg::DG_RENEW_OK => {
                                let DatagramSessionRole::Origin(orig) = &mut role else {
                                    continue;
                                };
                                let (id, ttl) = match decode_renew_ok_payload(pkt.payload()) {
                                    Ok(v) => v,
                                    Err(err) => break err,
                                };
                                match orig.renewals.on_ack(
                                    RenewalSlot::Endpoint,
                                    id,
                                    ttl,
                                    clock.now(),
                                    &mut OsRng,
                                ) {
                                    Ok(true) => {
                                        if let Err(err) =
                                            lease.renew_ttl_only(ttl, MAX_WIRE_LEASE_TTL)
                                        {
                                            break err;
                                        }
                                        scope
                                            .metrics
                                            .auth_endpoint
                                            .renewed
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        scope
                                            .metrics
                                            .auth_endpoint
                                            .renewal_failures
                                            .fetch_add(1, Ordering::Relaxed);
                                        break err;
                                    }
                                }
                            }
                            _ => {
                                // Unknown E2E opcodes in authenticated datagram records are ignored (Spec §5.8.1).
                            }
                        }
                    } else if outer::is_dg_control(op) {
                        // Spec §5.7.1: Destination silently ignores ALL 0x23..=0x27!
                        let DatagramSessionRole::Origin(orig) = &mut role else {
                            continue;
                        };
                        let Ok((hdr, body)) = DgHopControlHeader::parse(pkt.payload()) else {
                            continue;
                        };
                        let dist = usize::from(hdr.ttl_or_dist);
                        if dist >= orig.hops.len() {
                            continue;
                        }
                        if !matches!(hdr.kind, outer::DG_CLOSE | outer::DG_MTU | outer::DG_RENEW_OK)
                        {
                            continue;
                        }
                        let Ok(pt) = orig.hops[dist].2.open(hdr.kind, body) else {
                            continue;
                        };
                        match hdr.kind {
                            outer::DG_CLOSE => {
                                let err = match decode_wire_error_bytes(&pt) {
                                    Ok(e) => e,
                                    Err(e) => break e,
                                };
                                break CoreError::hop_rejected(hdr.ttl_or_dist, err);
                            }
                            outer::DG_MTU => {
                                let Ok((epoch, mtu)) = decode_mtu_payload(&pt) else {
                                    continue;
                                };
                                // Always reply hop::DG_MTU_ACK(ttl = dist, cid = remote_cid, epoch).
                                if let (Ok(ttl), Ok(sealed)) = (
                                    u8::try_from(dist),
                                    orig.hops[dist]
                                        .2
                                        .seal(outer::DG_MTU_ACK, &encode_mtu_ack_payload(epoch)),
                                ) {
                                    let ack_pkt = DgHopControlHeader {
                                        kind: outer::DG_MTU_ACK,
                                        ttl_or_dist: ttl,
                                        cid: remote_cid,
                                    }
                                    .encode_packet(&sealed);
                                    let eff_mtu = binding.mtu().min(orig.path_mtu.local_mtu());
                                    let _ = binding.send_now_kind(
                                        ack_pkt,
                                        PadFrameKind::HopControl,
                                        eff_mtu,
                                    );
                                }
                                let now = clock.now();
                                match orig.path_mtu.on_hop_mtu(dist, epoch, mtu) {
                                    MtuChange::BelowFloor(m) => break CoreError::MtuTooSmall(m),
                                    MtuChange::Changed(m) => {
                                        apply_effective_mtu(&shared, &wire_mtu_tx, m, &scope);
                                        scope.path_source.report_outcome(
                                            orig.path_id,
                                            PathOutcome::MtuChanged { mtu: m },
                                        );
                                        if let Some((ep, advertised)) =
                                            e2e_mtu_reporter.publish(m, now)
                                        {
                                            let _ = send_e2e_control(
                                                &binding,
                                                remote_cid,
                                                &mut tx,
                                                e2e_dg::DG_MTU,
                                                &encode_mtu_payload(ep, advertised),
                                                binding.mtu().min(orig.path_mtu.local_mtu()),
                                            );
                                        }
                                    }
                                    MtuChange::Unchanged => {}
                                }
                            }
                            outer::DG_RENEW_OK => {
                                let (id, ttl) = match decode_renew_ok_payload(&pt) {
                                    Ok(v) => v,
                                    Err(err) => break err,
                                };
                                match orig.renewals.on_ack(
                                    RenewalSlot::Hop(dist),
                                    id,
                                    ttl,
                                    clock.now(),
                                    &mut OsRng,
                                ) {
                                    Ok(true) => {
                                        scope
                                            .metrics
                                            .auth_transit
                                            .renewed
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        scope
                                            .metrics
                                            .auth_transit
                                            .renewal_failures
                                            .fetch_add(1, Ordering::Relaxed);
                                        break err;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Ev::Outbound(None) => {
                    break close_req_rx.borrow_cloned().unwrap_or(CoreError::Closed);
                }
                Ev::Outbound(Some(OutboundDatagram { mut pkt, pad_len })) => {
                    let max = shared.max_payload();
                    if pkt.len() > max {
                        continue;
                    }
                    if matches!(role, DatagramSessionRole::Destination(_)) {
                        if let Some(gate) = gate_cache.get(&lease) {
                            match gate.check_datagram(Direction::Egress, pkt.len()) {
                                DatagramAction::Allow => {}
                                DatagramAction::Drop => {
                                    scope
                                        .metrics
                                        .traffic_gate_drops_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                DatagramAction::Close(err) => break err,
                            }
                        }
                    }
                    let payload_len = pkt.len();
                    let avail = max.saturating_sub(payload_len);
                    let e2e_opcode = if pad_len > 0
                        && avail >= DG_E2E_PAD_HEADER
                        && pkt.headroom() >= DG_E2E_PAD_MIN_HEADROOM
                    {
                        let effective_extra = pad_len.max(DG_E2E_PAD_HEADER).min(avail);
                        let pad_bytes = effective_extra - DG_E2E_PAD_HEADER;
                        if let Err(err) = prepare_dg_data_padded(&mut pkt, pad_bytes) {
                            break err;
                        }
                        e2e_dg::DG_DATA_PADDED
                    } else {
                        e2e_dg::DG_DATA
                    };
                    if let Err(err) = tx.seal(e2e_opcode, &mut pkt) {
                        break err;
                    }
                    if let Err(err) = prepend_dg_data_header(&mut pkt, remote_cid) {
                        break err;
                    }
                    let eff_mtu = binding.mtu().min(role_local_mtu(&role));
                    match binding.send_now_kind(pkt, PadFrameKind::Data, eff_mtu) {
                        Ok(()) => {
                            scope
                                .metrics
                                .record_tx(Plane::Datagram, payload_len as u64, true);
                        }
                        Err(CoreError::MtuTooSmall(bound)) => {
                            mtu_watch.clamp_seen(bound);
                            let now = clock.now();
                            match &mut role {
                                DatagramSessionRole::Origin(orig) => {
                                    match orig.path_mtu.clamp_local(bound) {
                                        MtuChange::BelowFloor(m) => {
                                            break CoreError::MtuTooSmall(m);
                                        }
                                        MtuChange::Changed(m) => {
                                            apply_effective_mtu(
                                                &shared,
                                                &wire_mtu_tx,
                                                m,
                                                &scope,
                                            );
                                            scope.path_source.report_outcome(
                                                orig.path_id,
                                                PathOutcome::MtuChanged { mtu: m },
                                            );
                                            if let Some((ep, advertised)) =
                                                e2e_mtu_reporter.publish(m, now)
                                            {
                                                let _ = send_e2e_control(
                                                    &binding,
                                                    remote_cid,
                                                    &mut tx,
                                                    e2e_dg::DG_MTU,
                                                    &encode_mtu_payload(ep, advertised),
                                                    binding.mtu().min(orig.path_mtu.local_mtu()),
                                                );
                                            }
                                        }
                                        MtuChange::Unchanged => {
                                            if let Some((ep, advertised)) = e2e_mtu_reporter
                                                .reassert(orig.path_mtu.current_mtu(), now)
                                            {
                                                let _ = send_e2e_control(
                                                    &binding,
                                                    remote_cid,
                                                    &mut tx,
                                                    e2e_dg::DG_MTU,
                                                    &encode_mtu_payload(ep, advertised),
                                                    binding.mtu().min(orig.path_mtu.local_mtu()),
                                                );
                                            }
                                        }
                                    }
                                }
                                DatagramSessionRole::Destination(dest) => {
                                    let change = dest.path_mtu.clamp_local(bound);
                                    let advertised_local = dest.path_mtu.local_mtu();
                                    if let Some((ep, adv)) = e2e_mtu_reporter
                                        .publish(advertised_local, now)
                                        .or_else(|| {
                                            e2e_mtu_reporter.reassert(advertised_local, now)
                                        })
                                    {
                                        let _ = send_e2e_control(
                                            &binding,
                                            remote_cid,
                                            &mut tx,
                                            e2e_dg::DG_MTU,
                                            &encode_mtu_payload(ep, adv),
                                            binding.mtu().min(dest.path_mtu.local_mtu()),
                                        );
                                    }
                                    match change {
                                        MtuChange::BelowFloor(m) => {
                                            break CoreError::MtuTooSmall(m);
                                        }
                                        MtuChange::Changed(m) => {
                                            apply_effective_mtu(
                                                &shared,
                                                &wire_mtu_tx,
                                                m,
                                                &scope,
                                            );
                                        }
                                        MtuChange::Unchanged => {}
                                    }
                                }
                            }
                        }
                        Err(err) if err.is_retryable() => {
                            scope
                                .metrics
                                .queue_drops_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(fatal) => break fatal,
                    }
                }
                Ev::DestAuthDone(id, res) => match res {
                    Ok(new_lease) => {
                        if let Err(err) = lease
                            .renew_lease_with_max_ttl(new_lease, scope.auth_limits.max_lease_ttl)
                        {
                            scope
                                .metrics
                                .auth_endpoint
                                .renewal_failures
                                .fetch_add(1, Ordering::Relaxed);
                            break err;
                        }
                        dest_verifier.complete(id, true);
                        scope
                            .metrics
                            .auth_endpoint
                            .renewed
                            .fetch_add(1, Ordering::Relaxed);
                        let rem = match lease.remaining() {
                            Ok(d) => d,
                            Err(err) => break err,
                        };
                        let rem_ms = u64::try_from(rem.as_millis()).unwrap_or(u64::MAX).max(1);
                        let eff_mtu = binding.mtu().min(role_local_mtu(&role));
                        let _ = send_e2e_control(
                            &binding,
                            remote_cid,
                            &mut tx,
                            e2e_dg::DG_RENEW_OK,
                            &encode_renew_ok_payload(id, rem_ms),
                            eff_mtu,
                        );
                    }
                    Err(err) if err.is_retryable() => {
                        dest_verifier.complete(id, false);
                    }
                    Err(err) => {
                        dest_verifier.complete(id, false);
                        scope
                            .metrics
                            .auth_endpoint
                            .renewal_failures
                            .fetch_add(1, Ordering::Relaxed);
                        break err;
                    }
                },
                Ev::CredFetched(slot, res) => {
                    let DatagramSessionRole::Origin(orig) = &mut role else {
                        continue;
                    };
                    match orig
                        .renewals
                        .on_credential_fetched(slot, res, clock.now(), &mut OsRng)
                    {
                        CredentialFetchOutcome::Send {
                            slot,
                            renewal_id,
                            credential,
                        } => {
                            let eff_mtu = binding.mtu().min(orig.path_mtu.local_mtu());
                            if let Err(err) = send_origin_dg_renewal(
                                &binding,
                                remote_cid,
                                slot,
                                renewal_id,
                                &credential,
                                &mut tx,
                                &mut orig.hops,
                                eff_mtu,
                            ) {
                                if !err.is_retryable() {
                                    break err;
                                }
                            }
                        }
                        CredentialFetchOutcome::RetryScheduled => {}
                        CredentialFetchOutcome::Fatal(err) => {
                            let is_transit = matches!(slot, RenewalSlot::Hop(_));
                            scope
                                .metrics
                                .auth(is_transit)
                                .renewal_failures
                                .fetch_add(1, Ordering::Relaxed);
                            break err;
                        }
                    }
                }
                Ev::TimerFired => {
                    let now = clock.now();
                    // 1. Poll E2E MTU reporter retries.
                    if let Some((epoch, mtu)) = e2e_mtu_reporter.poll_retry(now) {
                        let eff_mtu = binding.mtu().min(role_local_mtu(&role));
                        let _ = send_e2e_control(
                            &binding,
                            remote_cid,
                            &mut tx,
                            e2e_dg::DG_MTU,
                            &encode_mtu_payload(epoch, mtu),
                            eff_mtu,
                        );
                    }
                    // 2. Poll Originator RenewalDriver actions.
                    if let DatagramSessionRole::Origin(orig) = &mut role {
                        let actions = orig.renewals.poll_actions(now, &mut OsRng);
                        let mut fatal_err: Option<CoreError> = None;
                        for act in actions {
                            match act {
                                RenewalAction::Expired(slot) => {
                                    let is_transit = matches!(slot, RenewalSlot::Hop(_));
                                    scope
                                        .metrics
                                        .auth(is_transit)
                                        .renewal_failures
                                        .fetch_add(1, Ordering::Relaxed);
                                    fatal_err = Some(RenewalDriver::expiry_error(slot));
                                    break;
                                }
                                RenewalAction::FetchCredential {
                                    slot,
                                    prior,
                                    remaining,
                                    is_retry,
                                } => {
                                    let is_transit = matches!(slot, RenewalSlot::Hop(_));
                                    if is_retry {
                                        scope
                                            .metrics
                                            .auth(is_transit)
                                            .renewal_retries
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    let (verifier, target_name) = match slot {
                                        RenewalSlot::Endpoint => (peer, orig.endpoint.clone()),
                                        RenewalSlot::Hop(i) => {
                                            (orig.hops[i].0, orig.hops[i].1.clone())
                                        }
                                    };
                                    let timeout =
                                        scope.auth_limits.auth_timeout.min(remaining / 2);
                                    let deadline = clock.now().saturating_add(timeout);
                                    let creds = Arc::clone(&scope.credentials);
                                    let clk = Arc::clone(&clock);
                                    let ep_name = orig.endpoint.clone();
                                    let path_id = orig.path_id;
                                    cred_futs.push(Box::pin(async move {
                                        let target = if is_transit {
                                            TargetRef::Transit {
                                                name: &target_name,
                                                plane: Plane::Datagram,
                                            }
                                        } else {
                                            TargetRef::Endpoint {
                                                name: &target_name,
                                                plane: Plane::Datagram,
                                            }
                                        };
                                        let fut = creds.credential(CredentialRequest {
                                            verifier,
                                            target,
                                            destination: peer,
                                            endpoint: &ep_name,
                                            path_id,
                                            is_refresh: true,
                                            prior: prior.as_bytes(),
                                        });
                                        let res = match with_deadline(&*clk, deadline, fut).await {
                                            Ok(c) if c.len() <= CREDENTIAL_MAX => Ok(c),
                                            Ok(_) => Err(CoreError::credential(
                                                CoreError::InvalidParameter,
                                            )),
                                            Err(e) => Err(CoreError::credential(e)),
                                        };
                                        (slot, res)
                                    }));
                                }
                                RenewalAction::Send {
                                    slot,
                                    renewal_id,
                                    credential,
                                    is_retry,
                                } => {
                                    if is_retry {
                                        let is_transit = matches!(slot, RenewalSlot::Hop(_));
                                        scope
                                            .metrics
                                            .auth(is_transit)
                                            .renewal_retries
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    let eff_mtu = binding.mtu().min(orig.path_mtu.local_mtu());
                                    if let Err(err) = send_origin_dg_renewal(
                                        &binding,
                                        remote_cid,
                                        slot,
                                        renewal_id,
                                        &credential,
                                        &mut tx,
                                        &mut orig.hops,
                                        eff_mtu,
                                    ) {
                                        if !err.is_retryable() {
                                            fatal_err = Some(err);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(err) = fatal_err {
                            break err;
                        }
                    }
                }
            }
        }
    };

    tracing::debug!(
        parent: &span,
        error = terminal_reason.static_code(),
        "datagram session terminating"
    );

    closed_tx.send(Some(terminal_reason.clone()));
    shared.tx_queue.close_discard();
    shared.rx_queue.close_keep_buffered();
    drop(wire_mtu_tx); // strictly BEFORE best-effort 50 ms e2e/hop DG_CLOSE sends (PR-0008)!

    // Teardown per Spec §6.5:
    // Best-effort (50 ms) e2e::DG_CLOSE(reason), plus (if Origin) hop::DG_CLOSE(reason) N-1..0.
    let eff_mtu = binding.mtu().min(role_local_mtu(&role));
    let err_bytes = encode_wire_error_bytes(&terminal_reason);
    if let Ok(close_pkt) = build_e2e_packet(&mut tx, e2e_dg::DG_CLOSE, &err_bytes, remote_cid) {
        binding
            .send_best_effort_kind(close_pkt, PadFrameKind::E2eControl, eff_mtu)
            .await;
    }

    if let DatagramSessionRole::Origin(orig) = &mut role {
        for i in (0..orig.hops.len()).rev() {
            if let (Ok(ttl), Ok(sealed)) = (
                u8::try_from(i),
                orig.hops[i].2.seal(outer::DG_CLOSE, &err_bytes),
            ) {
                let pkt = DgHopControlHeader {
                    kind: outer::DG_CLOSE,
                    ttl_or_dist: ttl,
                    cid: remote_cid,
                }
                .encode_packet(&sealed);
                binding
                    .send_best_effort_kind(pkt, PadFrameKind::HopControl, eff_mtu)
                    .await;
            }
        }
        let outcome = if terminal_reason == CoreError::Closed {
            PathOutcome::Closed
        } else {
            PathOutcome::Failed(terminal_reason)
        };
        scope.path_source.report_outcome(orig.path_id, outcome);
    }
}

#[inline]
fn role_local_mtu(role: &DatagramSessionRole) -> u16 {
    match role {
        DatagramSessionRole::Origin(orig) => orig.path_mtu.local_mtu(),
        DatagramSessionRole::Destination(dest) => dest.path_mtu.local_mtu(),
    }
}

async fn wait_close_req(rx: &mut WatchReceiver<Option<CoreError>>) -> CoreError {
    loop {
        if let Some(err) = rx.borrow_cloned() {
            return err;
        }
        if !rx.changed().await {
            if let Some(err) = rx.borrow_cloned() {
                return err;
            }
            core::future::pending::<()>().await;
        }
    }
}

fn apply_effective_mtu(
    shared: &SessionShared,
    wire_mtu_tx: &MtuSender,
    mtu: u16,
    scope: &ScopeCore,
) {
    shared.current_mtu.store(mtu, Ordering::Release);
    shared
        .max_payload
        .store(usize::from(mtu).saturating_sub(DG_OVERHEAD), Ordering::Release);
    wire_mtu_tx.set(mtu);
    scope
        .metrics
        .mtu_updates_total
        .fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn build_e2e_packet(
    tx: &mut DatagramTx,
    opcode: u8,
    body: &[u8],
    remote_cid: Cid,
) -> Result<PacketBuf, CoreError> {
    let mut pkt = PacketBuf::from_payload(body);
    if let Err(err) = tx.seal(opcode, &mut pkt) {
        pkt.zeroize_payload();
        return Err(err);
    }
    prepend_dg_data_header(&mut pkt, remote_cid)?;
    Ok(pkt)
}

fn send_e2e_control(
    binding: &Binding,
    remote_cid: Cid,
    tx: &mut DatagramTx,
    opcode: u8,
    body: &[u8],
    effective_mtu: u16,
) -> Result<(), CoreError> {
    let pkt = build_e2e_packet(tx, opcode, body, remote_cid)?;
    match binding.send_now_kind(pkt, PadFrameKind::E2eControl, effective_mtu) {
        Ok(()) | Err(CoreError::WouldBlock) => Ok(()),
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn send_origin_dg_renewal(
    binding: &Binding,
    remote_cid: Cid,
    slot: RenewalSlot,
    renewal_id: u64,
    credential: &Credential,
    tx: &mut DatagramTx,
    hops: &mut [(PublicKey, String, ControlCipher)],
    effective_mtu: u16,
) -> Result<(), CoreError> {
    let payload = encode_renew_payload(renewal_id, credential.as_bytes())?;
    match slot {
        RenewalSlot::Endpoint => send_e2e_control(
            binding,
            remote_cid,
            tx,
            e2e_dg::DG_RENEW,
            &payload,
            effective_mtu,
        ),
        RenewalSlot::Hop(i) => {
            let ttl = u8::try_from(i).map_err(|_| CoreError::Malformed)?;
            let sealed = hops
                .get_mut(i)
                .ok_or(CoreError::Malformed)?
                .2
                .seal(outer::DG_RENEW, &payload)?;
            let pkt = DgHopControlHeader {
                kind: outer::DG_RENEW,
                ttl_or_dist: ttl,
                cid: remote_cid,
            }
            .encode_packet(&sealed);
            match binding.send_now_kind(pkt, PadFrameKind::HopControl, effective_mtu) {
                Ok(()) | Err(CoreError::WouldBlock) => Ok(()),
                Err(err) => Err(err),
            }
        }
    }
}

/// Helper used by `StagedDatagram` drop-abort: sends best-effort `e2e::DG_CLOSE(Closed)`
/// followed by reverse `hop::DG_CLOSE(Closed)` (`N-1..0`).
pub(crate) async fn abort_datagram_staged(
    binding: Binding,
    remote_cid: Cid,
    mut tx: DatagramTx,
    mut hop_ctrls: Vec<ControlCipher>,
) {
    let err_bytes = encode_wire_error_bytes(&CoreError::Closed);
    let eff_mtu = binding.mtu();
    if let Ok(close_pkt) = build_e2e_packet(&mut tx, e2e_dg::DG_CLOSE, &err_bytes, remote_cid) {
        binding
            .send_best_effort_kind(close_pkt, PadFrameKind::E2eControl, eff_mtu)
            .await;
    }
    for (i, ctrl) in hop_ctrls.iter_mut().enumerate().rev() {
        if let (Ok(ttl), Ok(sealed)) = (u8::try_from(i), ctrl.seal(outer::DG_CLOSE, &err_bytes)) {
            let pkt = DgHopControlHeader {
                kind: outer::DG_CLOSE,
                ttl_or_dist: ttl,
                cid: remote_cid,
            }
            .encode_packet(&sealed);
            binding
                .send_best_effort_kind(pkt, PadFrameKind::HopControl, eff_mtu)
                .await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    struct FlagWaker {
        woken: AtomicUsize,
    }

    impl FlagWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                woken: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.woken.load(Ordering::SeqCst)
        }
    }

    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// PR-0008: Multi-waiter (> 8) + cancelled waiters + re-entrant waker anti-livelock +
    /// zero-reallocation capacity/pointer stability across 100 wake cycles.
    #[test]
    fn pr0008_packet_queue_multi_waiter_cancellation_reentrant_livelock_and_zero_realloc() {
        // 1. Multi-waiter (> 8: 12 waiters) on TX `poll_send_ready` + cancelled first 4 waiters.
        let q = Arc::new(PacketQueue::new(2));
        q.try_push(PacketBuf::from_payload(b"a")).unwrap();
        q.try_push(PacketBuf::from_payload(b"b")).unwrap();
        assert!(matches!(
            q.try_push(PacketBuf::from_payload(b"c")),
            Err((QueuePushError::Full, _))
        ));

        let flags: Vec<Arc<FlagWaker>> = (0..12).map(|_| FlagWaker::new()).collect();
        for f in &flags {
            let w = Waker::from(Arc::clone(f));
            let mut cx = Context::from_waker(&w);
            assert!(matches!(q.poll_send_ready(&mut cx), Poll::Pending));
            // Re-poll same waker -> deduplicated via `will_wake`!
            assert!(matches!(q.poll_send_ready(&mut cx), Poll::Pending));
        }
        assert_eq!(lock_unpoisoned(&q.state).space_waiters.len(), 12);

        // Simulate popping 1 item while waiters 0..4 are "cancelled" (never re-polled):
        // wake-all MUST wake all 12 waiters across two `[Option<Waker>; 8]` batches!
        let noop_w = Waker::noop();
        let mut noop_cx = Context::from_waker(noop_w);
        let popped = q.poll_pop(&mut noop_cx);
        assert!(matches!(popped, Poll::Ready(Some(ref p)) if p.payload() == b"a"));
        for (i, f) in flags.iter().enumerate() {
            assert_eq!(
                f.count(),
                1,
                "TX waiter {i} must be woken even with > 8 waiters and cancelled earlier waiters"
            );
        }

        // 2. Multi-waiter (> 8: 12 waiters) on RX `poll_pop` + wake-all on push & close.
        let rx_q = Arc::new(PacketQueue::new(4));
        let rx_flags: Vec<Arc<FlagWaker>> = (0..12).map(|_| FlagWaker::new()).collect();
        for f in &rx_flags {
            let w = Waker::from(Arc::clone(f));
            let mut cx = Context::from_waker(&w);
            assert!(matches!(rx_q.poll_pop(&mut cx), Poll::Pending));
        }
        rx_q.try_push(PacketBuf::from_payload(b"rx1")).unwrap();
        for (i, f) in rx_flags.iter().enumerate() {
            assert_eq!(f.count(), 1, "RX waiter {i} must wake on push");
        }
        // Drain rx1, re-register 12 waiters, close -> all 12 wake!
        assert!(matches!(
            rx_q.poll_pop(&mut noop_cx),
            Poll::Ready(Some(ref p)) if p.payload() == b"rx1"
        ));
        for f in &rx_flags {
            let w = Waker::from(Arc::clone(f));
            let mut cx = Context::from_waker(&w);
            assert!(matches!(rx_q.poll_pop(&mut cx), Poll::Pending));
        }
        rx_q.close_keep_buffered();
        for (i, f) in rx_flags.iter().enumerate() {
            assert_eq!(f.count(), 2, "RX waiter {i} must wake on close");
        }
        assert!(matches!(rx_q.poll_pop(&mut noop_cx), Poll::Ready(None)));

        // 3. Re-entrant waker anti-livelock: waker #0 re-registers itself on TX inside `wake()`
        //    while 11 other waiters are queued (> 8 batch boundary). Must wake ALL 12 original
        //    waiters and terminate cleanly without looping forever!
        struct ReentrantWaker {
            q: Arc<PacketQueue<PacketBuf>>,
            woken: AtomicUsize,
            reenter: AtomicBool,
        }
        impl Wake for ReentrantWaker {
            fn wake(self: Arc<Self>) {
                self.woken.fetch_add(1, Ordering::SeqCst);
                if self.reenter.load(Ordering::Acquire) {
                    // Fill slot again so `poll_send_ready` actually re-inserts us into `space_waiters`!
                    let _ = self.q.try_push(PacketBuf::from_payload(b"refill"));
                    let w = Waker::from(Arc::clone(&self));
                    let mut cx = Context::from_waker(&w);
                    let _ = self.q.poll_send_ready(&mut cx);
                }
            }
        }

        let rq = Arc::new(PacketQueue::new(1));
        rq.try_push(PacketBuf::from_payload(b"full")).unwrap();
        let rw = Arc::new(ReentrantWaker {
            q: Arc::clone(&rq),
            woken: AtomicUsize::new(0),
            reenter: AtomicBool::new(true),
        });
        {
            let w = Waker::from(Arc::clone(&rw));
            let mut cx = Context::from_waker(&w);
            assert!(matches!(rq.poll_send_ready(&mut cx), Poll::Pending));
        }
        let others: Vec<Arc<FlagWaker>> = (0..11).map(|_| FlagWaker::new()).collect();
        for f in &others {
            let w = Waker::from(Arc::clone(f));
            let mut cx = Context::from_waker(&w);
            assert!(matches!(rq.poll_send_ready(&mut cx), Poll::Pending));
        }
        // Pop triggers wake_all capped at initial count = 12.
        assert!(matches!(rq.poll_pop(&mut noop_cx), Poll::Ready(Some(_))));
        rw.reenter.store(false, Ordering::Release);
        assert_eq!(rw.woken.load(Ordering::SeqCst), 1);
        for (i, f) in others.iter().enumerate() {
            assert_eq!(
                f.count(),
                1,
                "original waiter {i} must still wake even when earlier waker re-entered"
            );
        }

        // 4. Steady-state capacity retention (no `mem::take` reallocation across 100 wake cycles).
        let sq = PacketQueue::new(2);
        let f_tx = FlagWaker::new();
        let w_tx = Waker::from(Arc::clone(&f_tx));
        let mut cx_tx = Context::from_waker(&w_tx);
        let f_rx = FlagWaker::new();
        let w_rx = Waker::from(Arc::clone(&f_rx));
        let mut cx_rx = Context::from_waker(&w_rx);

        let initial_space_cap = lock_unpoisoned(&sq.state).space_waiters.capacity();
        let initial_data_cap = lock_unpoisoned(&sq.state).data_waiters.capacity();
        assert!(initial_space_cap >= WAKE_BATCH_CAP);
        assert!(initial_data_cap >= WAKE_BATCH_CAP);

        for _ in 0..100 {
            assert!(matches!(sq.poll_pop(&mut cx_rx), Poll::Pending));
            sq.try_push(PacketBuf::from_payload(b"p1")).unwrap();
            sq.try_push(PacketBuf::from_payload(b"p2")).unwrap();
            assert!(matches!(sq.poll_send_ready(&mut cx_tx), Poll::Pending));
            assert!(matches!(sq.poll_pop(&mut cx_rx), Poll::Ready(Some(_))));
            assert!(matches!(sq.poll_send_ready(&mut cx_tx), Poll::Ready(Ok(()))));
            assert!(matches!(sq.poll_pop(&mut cx_rx), Poll::Ready(Some(_))));
        }
        assert_eq!(f_tx.count(), 100);
        assert_eq!(f_rx.count(), 100);
        let st = lock_unpoisoned(&sq.state);
        assert_eq!(st.space_waiters.capacity(), initial_space_cap);
        assert_eq!(st.data_waiters.capacity(), initial_data_cap);
    }

    /// PR-0008: RX FIFO draining on close before returning terminal error, AND `close_with_error`
    /// first-error precedence over `HandleGuard::drop`.
    #[test]
    fn pr0008_rx_fifo_drain_on_close_and_close_with_error_precedence() {
        let (_wire_tx, wire_watch) = MtuWatch::channel(1_500);
        let (closed_tx, closed_rx) = Watch::new(None::<CoreError>);
        let (close_req, close_req_rx) = Watch::new(None::<CoreError>);
        let peer = PublicKey::from_bytes([0xAB; 32]);
        let shared = Arc::new(SessionShared {
            tx_queue: PacketQueue::new(DATAGRAM_SESSION_QUEUE_CAP),
            rx_queue: PacketQueue::new(DATAGRAM_SESSION_QUEUE_CAP),
            current_mtu: AtomicU16::new(1_500),
            max_payload: AtomicUsize::new(1_500 - DG_OVERHEAD),
            initial_wire_mtu: 1_500,
            payload_mtu_watch: wire_watch.with_overhead(DG_OVERHEAD as u16),
            closed_rx,
            close_req,
            link_id: LinkId::allocate(),
            source_tag: derive_e2e_source_tag(peer),
        });
        let guard = Arc::new(HandleGuard {
            shared: Arc::clone(&shared),
        });
        let e2e = E2eDatagram {
            shared: Arc::clone(&shared),
            guard,
            peer,
        };
        let link = e2e.clone().into_link();

        // 1. Enqueue 3 RX packets, then terminate with `CoreError::Revoked` and close RX queue.
        shared.rx_queue.try_push(PacketBuf::from_payload(b"m1")).unwrap();
        shared.rx_queue.try_push(PacketBuf::from_payload(b"m2")).unwrap();
        shared.rx_queue.try_push(PacketBuf::from_payload(b"m3")).unwrap();
        closed_tx.send(Some(CoreError::Revoked));
        shared.rx_queue.close_keep_buffered();

        let noop_w = Waker::noop();
        let mut cx = Context::from_waker(noop_w);
        assert_eq!(
            match link.poll_recv(&mut cx) {
                Poll::Ready(Ok(p)) => p.payload().to_vec(),
                other => panic!("expected m1, got {other:?}"),
            },
            b"m1"
        );
        assert_eq!(
            match link.poll_recv(&mut cx) {
                Poll::Ready(Ok(p)) => p.payload().to_vec(),
                other => panic!("expected m2, got {other:?}"),
            },
            b"m2"
        );
        assert_eq!(
            match link.poll_recv(&mut cx) {
                Poll::Ready(Ok(p)) => p.payload().to_vec(),
                other => panic!("expected m3, got {other:?}"),
            },
            b"m3"
        );
        assert_eq!(
            link.poll_recv(&mut cx),
            Poll::Ready(Err(CoreError::Revoked)),
            "after draining buffered RX FIFO, poll_recv must return terminal error"
        );

        // 2. First-error precedence: `close_with_error(TargetRefused)` BEFORE dropping final handles
        //    must latch `TargetRefused` in `close_req` and NEVER be overwritten by `Closed`!
        e2e.close_with_error(CoreError::TargetRefused);
        drop(e2e);
        drop(link);
        assert_eq!(
            close_req_rx.borrow_cloned(),
            Some(CoreError::TargetRefused),
            "HandleGuard::drop must not overwrite earlier close_with_error reason"
        );
        assert!(shared.tx_queue.is_closed());
    }
}
