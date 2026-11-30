//! Runtime-agnostic explicit cross-plane `Stream -> Datagram` adapters (`0x01..=0x03`,
//! extension [`DGRAM_OVER_STREAM_EXTENSION`]).
//!
//! Provides two Seam 1 adapters obeying Core Invariants #2 and #3:
//!
//! 1. **Single-stream framing ([`DgramOverStreamCarrier`] / [`DgramOverStreamListener`]):**
//!    Frames discrete datagrams over a single underlying stream using `0x01`
//!    (`DG_OVER_ST_FRAME`): `[0x01 | len:u16 BE | payload]` (`3 B` header). Exports
//!    `ChannelCaps::fixed(max_dgram, !dropping_enabled)` (`max_dgram >= DATAGRAM_MIN_MTU`).
//! 2. **Multi-lane HoL-mitigated striping ([`StripedStreamDatagramCarrier`] /
//!    [`StripedStreamDatagramListener`]):**
//!    Opens $K \in 2..=6$ parallel lanes (default `4`, staggered ramp-up) bound via `0x02`
//!    (`STRIPE_BIND`: `[0x02 | pool_id:16B | lane_id:1B | generation:4B BE]`, `22 B`),
//!    transmitting datagrams with `0x01` (`[0x01 | len:u16 BE | tx_ts_ms:u16 BE | payload]`,
//!    `5 B` header) and liveness/RTT probes with `0x03` (`[0x03 | is_pong:1B | nonce:8B]`,
//!    `10 B`).
//!    - Bounded `64`-packet sender queue (`TrySendError::WouldBlock` on full);
//!    - `150 ms` pre-write freshness TTL dropping stale queued packets before lane transmission;
//!    - EWMA RTT / least-loaded idle-lane scheduler avoiding stalled lanes;
//!    - Clock-sync-free receiver relative-delay shedding across lanes;
//!    - `4 s` stalled-lane detection and automatic generation-incremented lane replacement;
//!    - Exports `ChannelCaps::fixed(max_dgram, !dropping_enabled)` (`reliable_underlay == false`
//!      whenever TTL shedding, relative-delay shedding, or lane replacement is active).

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, IntoStreamHalves, PadFrameKind,
    PadPolicy, StreamCarrier, StreamListener, StreamRead, StreamWrite, StreamWriteExt,
    TrySendError,
};
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::runtime::{Clock, MonotonicTime, Runtime};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
use confluence_std_util::pad::{ExtPadPolicy, ExtPadRxGuard, append_ext_pad_frame};
use confluence_std_util::queue::BoundedPacketQueue;
use confluence_std_util::time::with_clock_timeout;
use rand_core::{OsRng, RngCore};

use crate::sync::{
    BoundedQueue, NotifyFlag, PermitPool, QueuePushError, SharedPadPolicyOverride, WakeSignal,
    lock_unpoisoned, sleep_or_shutdown,
};

/// Extension name used when multiplexing `DgramOverStream` over a `0xFF` extension demuxer.
pub const DGRAM_OVER_STREAM_EXTENSION: &str = "confluence-std-dgram-over-stream-v1";
/// Local `DgramOverStream` opcode: framed opaque datagram.
pub const DG_OVER_ST_FRAME: u8 = 0x01;
/// Local `DgramOverStream` opcode: multi-lane association preamble.
pub const STRIPE_BIND: u8 = 0x02;
/// Local `DgramOverStream` opcode: per-lane liveness `PING`/`PONG`.
pub const DG_OVER_ST_PING_PONG: u8 = 0x03;
/// Alias for [`DG_OVER_ST_PING_PONG`].
pub const STRIPE_PING_PONG: u8 = DG_OVER_ST_PING_PONG;

const _: () = {
    assert!(DG_OVER_ST_FRAME != EXT_PAD_OPCODE);
    assert!(STRIPE_BIND != EXT_PAD_OPCODE);
    assert!(DG_OVER_ST_PING_PONG != EXT_PAD_OPCODE);
};

const SINGLE_HEADER_LEN: usize = 3; // [0x01 | len:2B]
const STRIPE_BIND_LEN: usize = 22; // [0x02 | pool_id:16B | lane_id:1B | generation:4B]
const STRIPE_DATA_HEADER_LEN: usize = 5; // [0x01 | len:2B | tx_ts_ms:2B]
const STRIPE_PING_PONG_LEN: usize = 10; // [0x03 | is_pong:1B | nonce:8B]

const STRIPE_MIN_LANES: usize = 2;
const STRIPE_MAX_LANES: usize = 6;
const DEFAULT_MAX_DATAGRAM_MTU: u16 = 1280;
const DEFAULT_QUEUE_CAP: usize = 64;
const DEFAULT_MAX_CACHED_LINKS: usize = 4096;
const DEFAULT_STRIPE_LANES: usize = 4;
const DEFAULT_MAX_QUEUE_TTL: Duration = Duration::from_millis(150);
const DEFAULT_MAX_RELATIVE_DELAY: Duration = Duration::from_millis(300);
const DEFAULT_LANE_STALL_TIMEOUT: Duration = Duration::from_secs(4);
const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_BIND_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_POOLS: usize = 1024;
const DEFAULT_ACCEPT_QUEUE_CAP: usize = 256;
const DEFAULT_MAX_PENDING_BINDS: usize = 256;
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const DOS_FLUSH_BATCH: usize = 16;
const DEFAULT_EWMA_RTT_NS: u64 = 50_000_000; // 50 ms initial tie-breaker
const REDIAL_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
const REDIAL_BACKOFF_MAX: Duration = Duration::from_secs(2);
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);
const RELATIVE_DELAY_HORIZON: Duration = Duration::from_secs(30);
const MAX_BASELINE_IMPROVEMENT_MS: i16 = 8_000;

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[inline]
fn mono_ms_u16(t: MonotonicTime) -> u16 {
    ((t.as_nanos() / 1_000_000) & 0xFFFF) as u16
}

// ---------------------------------------------------------------------------
// Cancellable Stream Read / Write Helpers
// ---------------------------------------------------------------------------

async fn write_all_cancellable<W: StreamWrite>(
    w: &mut W,
    data: &[u8],
    cancel: &NotifyFlag,
) -> Result<(), CoreError> {
    let mut cancel_waiter = cancel.subscribe();
    let mut offset = 0usize;
    while offset < data.len() {
        let n = poll_fn(|cx| {
            if cancel_waiter.poll_triggered(cx).is_ready() {
                return Poll::Ready(Err(CoreError::Closed));
            }
            Pin::new(&mut *w).poll_write(cx, &data[offset..])
        })
        .await?;
        if n == 0 {
            return Err(CoreError::UnexpectedEof);
        }
        offset += n;
    }
    Ok(())
}

async fn flush_cancellable<W: StreamWrite>(
    w: &mut W,
    cancel: &NotifyFlag,
) -> Result<(), CoreError> {
    let mut cancel_waiter = cancel.subscribe();
    poll_fn(|cx| {
        if cancel_waiter.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        Pin::new(&mut *w).poll_flush(cx)
    })
    .await
}

async fn shutdown_cancellable<W: StreamWrite>(
    w: &mut W,
    cancel: &NotifyFlag,
) -> Result<(), CoreError> {
    let mut cancel_waiter = cancel.subscribe();
    poll_fn(|cx| {
        if cancel_waiter.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        Pin::new(&mut *w).poll_shutdown(cx)
    })
    .await
}

async fn read_exact_cancellable<R: StreamRead>(
    r: &mut R,
    buf: &mut [u8],
    cancel: &NotifyFlag,
    eof_at_zero_is_clean: bool,
) -> Result<bool, CoreError> {
    let mut cancel_waiter = cancel.subscribe();
    let mut offset = 0usize;
    while offset < buf.len() {
        let n = poll_fn(|cx| {
            if cancel_waiter.poll_triggered(cx).is_ready() {
                return Poll::Ready(Err(CoreError::Closed));
            }
            Pin::new(&mut *r).poll_read(cx, &mut buf[offset..])
        })
        .await?;
        if n == 0 {
            if offset == 0 && eof_at_zero_is_clean {
                return Ok(false);
            }
            return Err(CoreError::UnexpectedEof);
        }
        offset += n;
    }
    Ok(true)
}

async fn drain_ext_pad_cancellable<R: StreamRead>(
    r: &mut R,
    pad_len: usize,
    cancel: &NotifyFlag,
) -> Result<(), CoreError> {
    let mut scratch = [0u8; 256];
    let mut rem = pad_len;
    while rem > 0 {
        let take = rem.min(scratch.len());
        read_exact_cancellable(r, &mut scratch[..take], cancel, false).await?;
        rem -= take;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Single-Flight Outbound Link Cache Helpers
// ---------------------------------------------------------------------------

enum OutboundSlot<H> {
    Connecting(Arc<NotifyFlag>),
    Established(Weak<H>),
}

struct ConnectingGuard<H> {
    cache: Arc<Mutex<HashMap<Vec<u8>, OutboundSlot<H>>>>,
    key: Vec<u8>,
    signal: Arc<NotifyFlag>,
    committed: bool,
}

impl<H> Drop for ConnectingGuard<H> {
    fn drop(&mut self) {
        if !self.committed {
            let mut cache = lock_unpoisoned(&self.cache);
            if let Some(OutboundSlot::Connecting(existing)) = cache.get(&self.key) {
                if Arc::ptr_eq(existing, &self.signal) {
                    cache.remove(&self.key);
                }
            }
            drop(cache);
            self.signal.trigger();
        }
    }
}

// ===========================================================================
// PART 1: Single-Stream `DgramOverStream` (`0x01`: `[0x01 | len:2B | body]`)
// ===========================================================================

/// Configuration for single-stream [`DgramOverStreamCarrier`] and [`DgramOverStreamListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DgramOverStreamConfig {
    /// Maximum discrete datagram payload size exported via `ChannelCaps::fixed`
    /// (clamped `>= DATAGRAM_MIN_MTU = 1152`; default: `1280`).
    pub max_datagram_mtu: u16,
    /// Bounded outbound/inbound packet queue capacity per link (default: `64`).
    pub queue_cap: usize,
    /// Optional pre-write freshness TTL. When `None` (default), strict non-dropping mode is used
    /// and `caps().reliable_underlay()` is `true`; when `Some(_)`, stale packets are shed and
    /// `caps().reliable_underlay()` is `false`.
    pub max_queue_ttl: Option<Duration>,
    /// Maximum cached active outbound links per carrier (default: `4096`).
    pub max_cached_links: usize,
    /// Bounded ready-link accept queue capacity on [`DgramOverStreamListener`] (default: `256`).
    pub accept_queue_cap: usize,
}

impl Default for DgramOverStreamConfig {
    fn default() -> Self {
        Self {
            max_datagram_mtu: DEFAULT_MAX_DATAGRAM_MTU,
            queue_cap: DEFAULT_QUEUE_CAP,
            max_queue_ttl: None,
            max_cached_links: DEFAULT_MAX_CACHED_LINKS,
            accept_queue_cap: DEFAULT_ACCEPT_QUEUE_CAP,
        }
    }
}

impl DgramOverStreamConfig {
    /// Returns a copy with all fields clamped to safe valid bounds (`max_datagram_mtu >= 1152`).
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_datagram_mtu: self.max_datagram_mtu.max(DATAGRAM_MIN_MTU),
            queue_cap: self.queue_cap.max(1),
            max_queue_ttl: self.max_queue_ttl.map(|d| d.max(Duration::from_millis(1))),
            max_cached_links: self.max_cached_links.max(1),
            accept_queue_cap: self.accept_queue_cap.max(1),
        }
    }

    /// Returns the exported [`ChannelCaps`] (`reliable_underlay == max_queue_ttl.is_none()`).
    #[must_use]
    pub fn caps(&self) -> ChannelCaps {
        let clamped = self.clamped();
        ChannelCaps::fixed(clamped.max_datagram_mtu, clamped.max_queue_ttl.is_none())
    }
}

struct QueuedPacket {
    pkt: PacketBuf,
    enqueued_at: MonotonicTime,
}

struct DosLinkInner {
    link_id: LinkId,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    ext_pad: Option<ExtPadPolicy>,
    max_dgram: u16,
    max_queue_ttl: Option<Duration>,
    clock: Arc<dyn Clock>,
    send_queue: BoundedQueue<QueuedPacket>,
    recv_queue: BoundedPacketQueue,
    cancel: NotifyFlag,
    closed: AtomicBool,
}

impl DosLinkInner {
    fn close_with(&self, err: CoreError) {
        self.closed.store(true, Ordering::Release);
        self.cancel.trigger();
        self.send_queue.close_with_error(err.clone());
        self.recv_queue.close_with_error(err);
    }
}

struct DosLinkHandle {
    inner: Arc<DosLinkInner>,
}

impl Drop for DosLinkHandle {
    fn drop(&mut self) {
        self.inner.close_with(CoreError::Closed);
    }
}

/// Single-stream framed [`DatagramLink`] produced by [`DgramOverStreamCarrier`] or
/// [`DgramOverStreamListener`].
#[derive(Clone)]
pub struct DgramOverStreamLink {
    handle: Arc<DosLinkHandle>,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
}

impl DgramOverStreamLink {
    fn spawn<S: IntoStreamHalves>(
        stream: S,
        config: DgramOverStreamConfig,
        pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
        ext_pad: Option<ExtPadPolicy>,
        runtime: &Runtime,
    ) -> Self {
        let caps = config.caps();
        let source_tag = stream.source_tag();
        let pad_policy = match &pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => stream.pad_policy(),
        };
        let (rd, wr) = stream.into_halves();

        let inner = Arc::new(DosLinkInner {
            link_id: LinkId::allocate(),
            caps,
            source_tag,
            pad_policy,
            ext_pad,
            max_dgram: config.max_datagram_mtu,
            max_queue_ttl: config.max_queue_ttl,
            clock: Arc::clone(&runtime.clock),
            send_queue: BoundedQueue::new(config.queue_cap),
            recv_queue: BoundedPacketQueue::new(config.queue_cap),
            cancel: NotifyFlag::new(),
            closed: AtomicBool::new(false),
        });

        let w_inner = Arc::clone(&inner);
        runtime.spawner.spawn(Box::pin(async move {
            run_dos_writer(w_inner, wr).await;
        }));
        let r_inner = Arc::clone(&inner);
        runtime.spawner.spawn(Box::pin(async move {
            run_dos_reader(r_inner, rd).await;
        }));

        Self {
            handle: Arc::new(DosLinkHandle { inner }),
            pad_policy_override,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by [`DatagramLink::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Explicitly closes this link and cancels background reader/writer tasks.
    pub fn close(&self) {
        self.handle.inner.close_with(CoreError::Closed);
    }
}

async fn run_dos_writer<W: StreamWrite>(inner: Arc<DosLinkInner>, mut writer: W) {
    let mut header = [0u8; SINGLE_HEADER_LEN];
    let mut coalesced: Vec<u8> = Vec::new();
    let mut frames_since_flush = 0usize;

    loop {
        // Always flush buffered frames whenever the queue has drained (including after a TTL
        // skip) so earlier frames are never stranded unflushed while blocked on `pop()`.
        if frames_since_flush > 0 && inner.send_queue.is_empty() {
            if let Err(err) = flush_cancellable(&mut writer, &inner.cancel).await {
                inner.close_with(err);
                return;
            }
            frames_since_flush = 0;
        }
        let Ok(item) = inner.send_queue.pop().await else {
            break;
        };
        if let Some(ttl) = inner.max_queue_ttl {
            if inner
                .clock
                .now()
                .saturating_duration_since(item.enqueued_at)
                > ttl
            {
                continue;
            }
        }
        let Ok(len) = u16::try_from(item.pkt.len()) else {
            continue;
        };
        header[0] = DG_OVER_ST_FRAME;
        header[1..3].copy_from_slice(&len.to_be_bytes());
        let pad_len = inner.ext_pad.as_ref().and_then(|ext| {
            ext.next_stream_pad_len(PadFrameKind::Data, SINGLE_HEADER_LEN + item.pkt.len())
        });

        if let Some(pad_len) = pad_len {
            coalesced.clear();
            coalesced.reserve(SINGLE_HEADER_LEN + item.pkt.len() + EXT_PAD_HEADER_LEN + pad_len);
            coalesced.extend_from_slice(&header);
            coalesced.extend_from_slice(item.pkt.payload());
            if append_ext_pad_frame(&mut coalesced, pad_len).is_err() {
                inner.close_with(CoreError::InvalidParameter);
                return;
            }
            if let Err(err) = write_all_cancellable(&mut writer, &coalesced, &inner.cancel).await {
                inner.close_with(err);
                return;
            }
        } else {
            if let Err(err) = write_all_cancellable(&mut writer, &header, &inner.cancel).await {
                inner.close_with(err);
                return;
            }
            if let Err(err) =
                write_all_cancellable(&mut writer, item.pkt.payload(), &inner.cancel).await
            {
                inner.close_with(err);
                return;
            }
        }
        frames_since_flush += 1;
        if inner.send_queue.is_empty() || frames_since_flush >= DOS_FLUSH_BATCH {
            if let Err(err) = flush_cancellable(&mut writer, &inner.cancel).await {
                inner.close_with(err);
                return;
            }
            frames_since_flush = 0;
        }
    }
    // Skip `writer.shutdown().await` on cancelled/aborted links so stalled streams drop promptly;
    // bound graceful shutdowns with a clock timeout.
    if !inner.cancel.is_triggered() {
        if frames_since_flush > 0 {
            let _ = flush_cancellable(&mut writer, &inner.cancel).await;
        }
        let _ = with_clock_timeout(
            inner.clock.as_ref(),
            DEFAULT_SHUTDOWN_TIMEOUT,
            shutdown_cancellable(&mut writer, &inner.cancel),
        )
        .await;
    }
}

async fn run_dos_reader<R: StreamRead>(inner: Arc<DosLinkInner>, mut reader: R) {
    let mut header = [0u8; SINGLE_HEADER_LEN];
    let mut pad_guard = ExtPadRxGuard::new(MAX_EXT_PAD_LEN);
    loop {
        match read_exact_cancellable(&mut reader, &mut header, &inner.cancel, true).await {
            Ok(false) => {
                inner.close_with(CoreError::Closed);
                return;
            }
            Ok(true) => {}
            Err(err) => {
                inner.close_with(err);
                return;
            }
        }

        match header[0] {
            EXT_PAD_OPCODE => {
                let pad_len = usize::from(u16::from_be_bytes([header[1], header[2]]));
                if let Err(err) = pad_guard.on_ext_pad(pad_len) {
                    inner.close_with(err);
                    return;
                }
                if let Err(err) =
                    drain_ext_pad_cancellable(&mut reader, pad_len, &inner.cancel).await
                {
                    inner.close_with(err);
                    return;
                }
                continue;
            }
            DG_OVER_ST_FRAME => {
                pad_guard.on_real_frame();
            }
            _ => {
                inner.close_with(CoreError::Malformed);
                return;
            }
        }

        let len = u16::from_be_bytes([header[1], header[2]]);
        if len > inner.max_dgram {
            inner.close_with(CoreError::Malformed);
            return;
        }
        let mut pkt = PacketBuf::with_payload_len(usize::from(len));
        if len > 0 {
            if let Err(err) =
                read_exact_cancellable(&mut reader, pkt.payload_mut(), &inner.cancel, false).await
            {
                inner.close_with(err);
                return;
            }
        }
        if inner.max_queue_ttl.is_some() {
            // In dropping mode, drop newest on saturated RX queue instead of stalling the reader.
            let _ = inner.recv_queue.try_push(pkt);
        } else if inner.recv_queue.push(pkt).await.is_err() {
            return;
        }
    }
}

impl DatagramLink for DgramOverStreamLink {
    fn caps(&self) -> ChannelCaps {
        self.handle.inner.caps.clone()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.handle.inner.send_queue.poll_push_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        let inner = &self.handle.inner;
        if inner.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }
        if packet.len() > usize::from(inner.max_dgram) {
            return Err(TrySendError::new(
                CoreError::MtuTooSmall(inner.max_dgram),
                packet,
            ));
        }
        let item = QueuedPacket {
            pkt: packet,
            enqueued_at: inner.clock.now(),
        };
        match inner.send_queue.try_push(item) {
            Ok(()) => Ok(()),
            Err(QueuePushError::Full(item)) => {
                Err(TrySendError::new(CoreError::WouldBlock, item.pkt))
            }
            Err(QueuePushError::Closed(item)) => {
                Err(TrySendError::new(CoreError::Closed, item.pkt))
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.handle.inner.recv_queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.handle.inner.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.handle.inner.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => self.handle.inner.pad_policy.clone(),
        }
    }
}

impl fmt::Debug for DgramOverStreamLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DgramOverStreamLink")
            .field("link_id", &self.handle.inner.link_id)
            .field("caps", &self.handle.inner.caps)
            .finish()
    }
}

/// Cross-plane Seam 1 [`DatagramCarrier`] framing discrete datagrams (`0x01`) over a single
/// underlying [`StreamCarrier`].
pub struct DgramOverStreamCarrier<C: StreamCarrier> {
    inner: C,
    config: DgramOverStreamConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    ext_pad: Option<ExtPadPolicy>,
    cache: Arc<Mutex<HashMap<Vec<u8>, OutboundSlot<DosLinkHandle>>>>,
}

impl<C: StreamCarrier + Clone> Clone for DgramOverStreamCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            ext_pad: self.ext_pad.clone(),
            cache: Arc::clone(&self.cache),
        }
    }
}

impl<C: StreamCarrier> DgramOverStreamCarrier<C> {
    /// Wraps `inner` with single-stream `0x01` datagram framing driven on `runtime`.
    #[must_use]
    pub fn new(inner: C, config: DgramOverStreamConfig, runtime: Runtime) -> Self {
        Self {
            inner,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            ext_pad: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by opened [`DgramOverStreamLink`]s instead of
    /// forwarding the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `DG_OVER_ST_FRAME`
    /// (`0x01`) frames driven by `policy`.
    #[must_use]
    pub fn with_ext_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.ext_pad = policy.map(ExtPadPolicy::new);
        self
    }

    /// Borrows the underlying [`StreamCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`DgramOverStreamConfig`].
    #[must_use]
    pub const fn config(&self) -> DgramOverStreamConfig {
        self.config
    }
}

impl<C: StreamCarrier> DatagramCarrier for DgramOverStreamCarrier<C> {
    type Link = DgramOverStreamLink;

    fn caps(&self) -> ChannelCaps {
        self.config.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let key = locator.to_vec();
        loop {
            let wait_sig = {
                let mut cache = lock_unpoisoned(&self.cache);
                if let Some(slot) = cache.get(&key) {
                    match slot {
                        OutboundSlot::Established(weak) => {
                            if let Some(handle) = weak.upgrade() {
                                if !handle.inner.closed.load(Ordering::Acquire) {
                                    return Ok(DgramOverStreamLink {
                                        handle,
                                        pad_policy_override: self.pad_policy_override.clone(),
                                    });
                                }
                            }
                            cache.remove(&key);
                            None
                        }
                        OutboundSlot::Connecting(sig) => Some(Arc::clone(sig)),
                    }
                } else {
                    None
                }
            };
            if let Some(sig) = wait_sig {
                sig.wait().await;
                continue;
            }

            let signal = Arc::new(NotifyFlag::new());
            let mut guard = {
                let mut cache = lock_unpoisoned(&self.cache);
                if cache.contains_key(&key) {
                    continue;
                }
                if cache.len() >= self.config.max_cached_links {
                    cache.retain(|_, v| match v {
                        OutboundSlot::Connecting(_) => true,
                        OutboundSlot::Established(w) => w
                            .upgrade()
                            .is_some_and(|h| !h.inner.closed.load(Ordering::Acquire)),
                    });
                }
                if cache.len() >= self.config.max_cached_links {
                    return Err(CoreError::Busy);
                }
                cache.insert(key.clone(), OutboundSlot::Connecting(Arc::clone(&signal)));
                ConnectingGuard {
                    cache: Arc::clone(&self.cache),
                    key: key.clone(),
                    signal: Arc::clone(&signal),
                    committed: false,
                }
            };

            let stream = self.inner.dial_stream(locator).await?;
            let link = DgramOverStreamLink::spawn(
                stream,
                self.config,
                self.pad_policy_override.clone(),
                self.ext_pad.clone(),
                &self.runtime,
            );

            {
                let mut cache = lock_unpoisoned(&self.cache);
                cache.insert(key, OutboundSlot::Established(Arc::downgrade(&link.handle)));
            }
            guard.committed = true;
            signal.trigger();
            return Ok(link);
        }
    }
}

impl<C: StreamCarrier> fmt::Debug for DgramOverStreamCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DgramOverStreamCarrier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct DosListenerShared<L: StreamListener> {
    inner: Arc<L>,
    config: DgramOverStreamConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ext_pad: Arc<Mutex<Option<ExtPadPolicy>>>,
    ready: Arc<BoundedQueue<DgramOverStreamLink>>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: StreamListener> Drop for DosListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Cross-plane Seam 1 [`DatagramListener`] accepting single-stream `0x01`-framed datagram links.
pub struct DgramOverStreamListener<L: StreamListener> {
    shared: Arc<DosListenerShared<L>>,
}

impl<L: StreamListener> Clone for DgramOverStreamListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: StreamListener> DgramOverStreamListener<L> {
    /// Wraps `inner` with a single-stream `0x01` datagram listener driven on `runtime`.
    #[must_use]
    pub fn new(inner: L, config: DgramOverStreamConfig, runtime: Runtime) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(DosListenerShared {
                inner: Arc::new(inner),
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ext_pad: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`DgramOverStreamLink`]s instead of
    /// forwarding the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `DG_OVER_ST_FRAME`
    /// (`0x01`) frames driven by `policy`.
    #[must_use]
    pub fn with_ext_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.ext_pad) = policy.map(ExtPadPolicy::new);
        self
    }

    /// Closes this listener and its ready queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);
        let ext_pad = Arc::clone(&self.shared.ext_pad);
        let ready = Arc::clone(&self.shared.ready);
        let shutdown = Arc::clone(&self.shared.shutdown);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<S> {
                    Closed,
                    Accepted(Result<S, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let stream = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(s)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        s
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let link = DgramOverStreamLink::spawn(
                    stream,
                    config,
                    lock_unpoisoned(&pad_policy_override).clone(),
                    lock_unpoisoned(&ext_pad).clone(),
                    &runtime,
                );
                if let Err(QueuePushError::Full(_) | QueuePushError::Closed(_)) =
                    ready.try_push(link)
                {
                    tracing::debug!("dgram-over-stream listener accept queue full");
                }
            }
            ready.close();
        }));
    }
}

impl<L: StreamListener> DatagramListener for DgramOverStreamListener<L> {
    type Link = DgramOverStreamLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: StreamListener> fmt::Debug for DgramOverStreamListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DgramOverStreamListener")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

// ===========================================================================
// PART 2: Multi-Lane HoL-Mitigated `StripedStreamDatagram` (`0x02`, `0x01`, `0x03`)
// ===========================================================================

/// Configuration for multi-lane HoL-mitigated [`StripedStreamDatagramCarrier`] and
/// [`StripedStreamDatagramListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripedConfig {
    /// Target number of parallel stream lanes per peer pool (clamped to `2..=6`; default: `4`).
    pub lanes: usize,
    /// Maximum discrete datagram payload size (clamped `>= DATAGRAM_MIN_MTU = 1152`; default: `1280`).
    pub max_datagram_mtu: u16,
    /// Bounded sender/receiver packet queue capacity per pool (default: `64`).
    pub queue_cap: usize,
    /// Pre-write freshness TTL dropping stale queued packets before lane transmission
    /// (default: `150 ms`).
    pub max_queue_ttl: Duration,
    /// Clock-sync-free receiver relative-delay shedding threshold across lanes (default: `300 ms`).
    pub max_relative_delay: Duration,
    /// Stall duration after which a blocked or unresponsive lane is replaced with an incremented
    /// `generation` (default: `4 s`).
    pub lane_stall_timeout: Duration,
    /// Per-lane `0x03` `PING`/`PONG` liveness & EWMA RTT probe interval (default: `1 s`).
    pub ping_interval: Duration,
    /// Maximum time permitted to read/write the initial `0x02` `STRIPE_BIND` preamble (default: `5 s`).
    pub bind_timeout: Duration,
    /// Maximum concurrent striped pools tracked by a carrier or listener (default: `1024`).
    pub max_pools: usize,
    /// Bounded ready-link accept queue capacity on [`StripedStreamDatagramListener`] (default: `256`).
    pub accept_queue_cap: usize,
    /// Enables TTL shedding, receiver relative-delay shedding, and stalled-lane replacement
    /// (default: `true`). Exports `ChannelCaps::fixed(max_datagram_mtu, !dropping_enabled)`.
    pub dropping_enabled: bool,
}

impl Default for StripedConfig {
    fn default() -> Self {
        Self {
            lanes: DEFAULT_STRIPE_LANES,
            max_datagram_mtu: DEFAULT_MAX_DATAGRAM_MTU,
            queue_cap: DEFAULT_QUEUE_CAP,
            max_queue_ttl: DEFAULT_MAX_QUEUE_TTL,
            max_relative_delay: DEFAULT_MAX_RELATIVE_DELAY,
            lane_stall_timeout: DEFAULT_LANE_STALL_TIMEOUT,
            ping_interval: DEFAULT_PING_INTERVAL,
            bind_timeout: DEFAULT_BIND_TIMEOUT,
            max_pools: DEFAULT_MAX_POOLS,
            accept_queue_cap: DEFAULT_ACCEPT_QUEUE_CAP,
            dropping_enabled: true,
        }
    }
}

impl StripedConfig {
    /// Returns a copy with all fields clamped to safe valid bounds (`lanes` in `2..=6`,
    /// `max_datagram_mtu >= 1152`).
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            lanes: self.lanes.clamp(STRIPE_MIN_LANES, STRIPE_MAX_LANES),
            max_datagram_mtu: self.max_datagram_mtu.max(DATAGRAM_MIN_MTU),
            queue_cap: self.queue_cap.max(1),
            max_queue_ttl: self.max_queue_ttl.max(Duration::from_millis(1)),
            max_relative_delay: self.max_relative_delay.max(Duration::from_millis(1)),
            lane_stall_timeout: self.lane_stall_timeout.max(Duration::from_millis(10)),
            ping_interval: self.ping_interval.max(Duration::from_millis(10)),
            bind_timeout: self.bind_timeout.max(Duration::from_millis(1)),
            max_pools: self.max_pools.max(1),
            accept_queue_cap: self.accept_queue_cap.max(1),
            dropping_enabled: self.dropping_enabled,
        }
    }

    /// Returns the exported [`ChannelCaps`] (`reliable_underlay == !dropping_enabled`).
    #[must_use]
    pub fn caps(&self) -> ChannelCaps {
        let c = self.clamped();
        ChannelCaps::fixed(c.max_datagram_mtu, !c.dropping_enabled)
    }
}

/// Lock-free telemetry snapshot exported by [`StripedDatagramLink::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StripedStats {
    /// Total datagrams transmitted onto lanes.
    pub tx_packets: u64,
    /// Total datagrams delivered to the upper RX consumer.
    pub rx_packets: u64,
    /// Outbound packets dropped prior to lane write because they exceeded `max_queue_ttl`.
    pub ttl_drops_total: u64,
    /// Inbound packets shed by the clock-sync-free relative-delay tracker.
    pub relative_delay_drops_total: u64,
    /// Total stalled or broken lanes replaced with an incremented `generation`.
    pub lane_replacements_total: u64,
    /// Total lanes currently connected and active.
    pub active_lanes: usize,
    /// Total datagrams dispatched to each lane index (`0..6`).
    pub per_lane_tx: [u64; STRIPE_MAX_LANES],
}

#[derive(Default)]
struct StripedCounters {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    ttl_drops_total: AtomicU64,
    relative_delay_drops_total: AtomicU64,
    lane_replacements_total: AtomicU64,
    active_lanes: AtomicUsize,
    per_lane_tx: [AtomicU64; STRIPE_MAX_LANES],
}

impl StripedCounters {
    fn snapshot(&self) -> StripedStats {
        let mut per_lane_tx = [0u64; STRIPE_MAX_LANES];
        for (dst, src) in per_lane_tx.iter_mut().zip(self.per_lane_tx.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        StripedStats {
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            ttl_drops_total: self.ttl_drops_total.load(Ordering::Relaxed),
            relative_delay_drops_total: self.relative_delay_drops_total.load(Ordering::Relaxed),
            lane_replacements_total: self.lane_replacements_total.load(Ordering::Relaxed),
            active_lanes: self.active_lanes.load(Ordering::Relaxed),
            per_lane_tx,
        }
    }
}

/// Clock-sync-free receiver relative-delay tracker.
///
/// Tracks the rolling minimum signed 16-bit wrapping offset `(rx_ms - tx_ts_ms)` across all
/// lanes of a striped pool without requiring any cross-node wall-clock synchronization.
struct RelativeDelayTracker {
    initialized: bool,
    min_offset_ms: i16,
    baseline_at: MonotonicTime,
}

impl RelativeDelayTracker {
    const fn new() -> Self {
        Self {
            initialized: false,
            min_offset_ms: 0,
            baseline_at: MonotonicTime::ZERO,
        }
    }

    /// Evaluates `tx_ts_ms` at `now` and returns `true` iff the packet exceeds `max_delay`
    /// relative to the fastest observed lane baseline and should be shed.
    fn should_shed(&mut self, tx_ts_ms: u16, now: MonotonicTime, max_delay: Duration) -> bool {
        let rx_ms = mono_ms_u16(now);
        let offset = rx_ms.wrapping_sub(tx_ts_ms) as i16;

        if !self.initialized
            || now.saturating_duration_since(self.baseline_at) >= RELATIVE_DELAY_HORIZON
        {
            self.initialized = true;
            self.min_offset_ms = offset;
            self.baseline_at = now;
            return false;
        }

        let delta = offset.wrapping_sub(self.min_offset_ms);
        if delta < 0 {
            // Faster packet observed; adopt new lower baseline if within plausible bound.
            if delta >= -MAX_BASELINE_IMPROVEMENT_MS {
                self.min_offset_ms = offset;
                self.baseline_at = now;
            } else {
                // Large discontinuity -> reset cleanly.
                self.min_offset_ms = offset;
                self.baseline_at = now;
            }
            return false;
        }

        let excess_ms = u64::from(delta as u16);
        let max_ms = u64::try_from(max_delay.as_millis()).unwrap_or(u64::MAX);
        excess_ms > max_ms
    }
}

// ---------------------------------------------------------------------------
// Per-Lane State & Scheduler
// ---------------------------------------------------------------------------

enum LaneCtrl {
    Ping(u64),
    Pong(u64),
}

enum LaneCmd {
    Data(QueuedPacket),
    Ping(u64),
    Pong(u64),
}

struct LaneInstance {
    lane_id: u8,
    generation: u32,
    cancel: Arc<NotifyFlag>,
    ctrl_queue: Arc<BoundedQueue<LaneCtrl>>,
    data_queue: Arc<BoundedQueue<QueuedPacket>>,
    busy: AtomicBool,
    alive: AtomicBool,
    ewma_rtt_ns: AtomicU64,
    write_started_at: Mutex<Option<MonotonicTime>>,
    pending_ping: Mutex<Option<(u64, MonotonicTime)>>,
    last_pong_at: Mutex<MonotonicTime>,
}

impl LaneInstance {
    fn new(lane_id: u8, generation: u32, now: MonotonicTime) -> Arc<Self> {
        Arc::new(Self {
            lane_id,
            generation,
            cancel: Arc::new(NotifyFlag::new()),
            ctrl_queue: Arc::new(BoundedQueue::new(8)),
            data_queue: Arc::new(BoundedQueue::new(2)),
            busy: AtomicBool::new(false),
            alive: AtomicBool::new(true),
            ewma_rtt_ns: AtomicU64::new(DEFAULT_EWMA_RTT_NS),
            write_started_at: Mutex::new(None),
            pending_ping: Mutex::new(None),
            last_pong_at: Mutex::new(now),
        })
    }

    fn kill(&self) {
        self.alive.store(false, Ordering::Release);
        self.cancel.trigger();
        self.ctrl_queue.close_discard();
        self.data_queue.close_discard();
    }

    fn is_stalled(&self, now: MonotonicTime, timeout: Duration) -> bool {
        if let Some(started) = *lock_unpoisoned(&self.write_started_at) {
            if now.saturating_duration_since(started) >= timeout {
                return true;
            }
        }
        if let Some((_, ping_sent)) = *lock_unpoisoned(&self.pending_ping) {
            if now.saturating_duration_since(ping_sent) >= timeout {
                return true;
            }
        }
        false
    }

    fn record_rtt(&self, sample_ns: u64) {
        let prev = self.ewma_rtt_ns.load(Ordering::Acquire);
        let next = prev.saturating_mul(7).saturating_add(sample_ns) / 8;
        self.ewma_rtt_ns.store(next.max(1), Ordering::Release);
    }
}

struct StripedPoolInner {
    pool_id: [u8; 16],
    link_id: LinkId,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    ext_pad: Option<ExtPadPolicy>,
    config: StripedConfig,
    runtime: Runtime,
    send_queue: BoundedQueue<QueuedPacket>,
    recv_queue: BoundedPacketQueue,
    lanes: Mutex<Vec<Option<Arc<LaneInstance>>>>,
    next_gen: [AtomicU32; STRIPE_MAX_LANES],
    dispatch_wake: WakeSignal,
    ramp_signal: WakeSignal,
    rel_delay: Mutex<RelativeDelayTracker>,
    counters: StripedCounters,
    cancel: NotifyFlag,
    closed: AtomicBool,
    enqueued_total: AtomicU64,
}

impl StripedPoolInner {
    fn new(
        pool_id: [u8; 16],
        source_tag: [u8; 16],
        pad_policy: Option<Arc<dyn PadPolicy>>,
        ext_pad: Option<ExtPadPolicy>,
        config: StripedConfig,
        runtime: Runtime,
    ) -> Arc<Self> {
        let lanes_vec = vec![None; config.lanes];
        Arc::new(Self {
            pool_id,
            link_id: LinkId::allocate(),
            caps: config.caps(),
            source_tag,
            pad_policy,
            ext_pad,
            config,
            runtime,
            send_queue: BoundedQueue::new(config.queue_cap),
            recv_queue: BoundedPacketQueue::new(config.queue_cap),
            lanes: Mutex::new(lanes_vec),
            next_gen: [
                AtomicU32::new(1),
                AtomicU32::new(1),
                AtomicU32::new(1),
                AtomicU32::new(1),
                AtomicU32::new(1),
                AtomicU32::new(1),
            ],
            dispatch_wake: WakeSignal::new(),
            ramp_signal: WakeSignal::new(),
            rel_delay: Mutex::new(RelativeDelayTracker::new()),
            counters: StripedCounters::default(),
            cancel: NotifyFlag::new(),
            closed: AtomicBool::new(false),
            enqueued_total: AtomicU64::new(0),
        })
    }

    fn close_with(&self, err: CoreError) {
        self.closed.store(true, Ordering::Release);
        self.cancel.trigger();
        self.dispatch_wake.notify();
        self.ramp_signal.notify();
        self.send_queue.close_with_error(err.clone());
        self.recv_queue.close_with_error(err);
        let old_lanes: Vec<Option<Arc<LaneInstance>>> = {
            let mut lanes = lock_unpoisoned(&self.lanes);
            lanes.iter_mut().map(Option::take).collect()
        };
        for lane in old_lanes.into_iter().flatten() {
            lane.kill();
        }
        self.counters.active_lanes.store(0, Ordering::Release);
    }

    fn install_lane<R: StreamRead, W: StreamWrite>(
        self: &Arc<Self>,
        lane_id: u8,
        generation: u32,
        rd: R,
        wr: W,
        require_newer_gen: bool,
        initial_seen_real_frame: bool,
    ) -> bool {
        let idx = usize::from(lane_id);
        if idx >= self.config.lanes || self.closed.load(Ordering::Acquire) {
            return false;
        }
        let now = self.runtime.clock.now();
        let new_lane = LaneInstance::new(lane_id, generation, now);

        let replaced = {
            let mut lanes = lock_unpoisoned(&self.lanes);
            if let Some(existing) = lanes[idx].as_ref() {
                if require_newer_gen && generation <= existing.generation {
                    return false;
                }
            }
            let prev = lanes[idx].replace(Arc::clone(&new_lane));
            let active = lanes
                .iter()
                .filter(|l| l.as_ref().is_some_and(|x| x.alive.load(Ordering::Acquire)))
                .count();
            self.counters.active_lanes.store(active, Ordering::Release);
            prev
        };

        if let Some(old) = replaced {
            old.kill();
            self.counters
                .lane_replacements_total
                .fetch_add(1, Ordering::Relaxed);
        } else if generation > 1 {
            self.counters
                .lane_replacements_total
                .fetch_add(1, Ordering::Relaxed);
        }

        let pool_w = Arc::clone(self);
        let lane_w = Arc::clone(&new_lane);
        self.runtime.spawner.spawn(Box::pin(async move {
            run_striped_lane_writer(pool_w, lane_w, wr).await;
        }));

        let pool_r = Arc::clone(self);
        let lane_r = Arc::clone(&new_lane);
        self.runtime.spawner.spawn(Box::pin(async move {
            run_striped_lane_reader(pool_r, lane_r, rd, initial_seen_real_frame).await;
        }));

        self.dispatch_wake.notify();
        true
    }

    fn remove_lane_if_matches(&self, lane: &Arc<LaneInstance>) {
        let idx = usize::from(lane.lane_id);
        let mut lanes = lock_unpoisoned(&self.lanes);
        if let Some(cur) = lanes.get(idx).and_then(|o| o.as_ref()) {
            if Arc::ptr_eq(cur, lane) {
                lanes[idx] = None;
            }
        }
        let active = lanes
            .iter()
            .filter(|l| l.as_ref().is_some_and(|x| x.alive.load(Ordering::Acquire)))
            .count();
        self.counters.active_lanes.store(active, Ordering::Release);
        drop(lanes);
        self.dispatch_wake.notify();
        self.ramp_signal.notify();
    }

    /// Selects the best idle healthy lane minimizing EWMA RTT (EWMA / least-loaded scheduler).
    fn pick_idle_lane(&self) -> Option<Arc<LaneInstance>> {
        let lanes = lock_unpoisoned(&self.lanes);
        let mut best: Option<(u64, Arc<LaneInstance>)> = None;
        for slot in lanes.iter().flatten() {
            if !slot.alive.load(Ordering::Acquire) || slot.busy.load(Ordering::Acquire) {
                continue;
            }
            let rtt = slot.ewma_rtt_ns.load(Ordering::Acquire);
            if best.as_ref().is_none_or(|(best_rtt, _)| rtt < *best_rtt) {
                best = Some((rtt, Arc::clone(slot)));
            }
        }
        best.map(|(_, lane)| lane)
    }

    fn spawn_dispatcher(self: &Arc<Self>) {
        let pool = Arc::clone(self);
        self.runtime.spawner.spawn(Box::pin(async move {
            let mut wake = pool.dispatch_wake.subscribe();
            let mut cancel_waiter = pool.cancel.subscribe();
            let mut pending: Option<QueuedPacket> = None;
            loop {
                if pool.closed.load(Ordering::Acquire) {
                    break;
                }

                // Wait until at least one lane is idle.
                let Some(lane) = pool.pick_idle_lane() else {
                    poll_fn(|cx| {
                        if cancel_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(());
                        }
                        if pool.pick_idle_lane().is_some() {
                            return Poll::Ready(());
                        }
                        wake.poll_changed(cx)
                    })
                    .await;
                    continue;
                };

                let item = match pending.take() {
                    Some(item) => item,
                    None => {
                        let popped = poll_fn(|cx| {
                            if cancel_waiter.poll_triggered(cx).is_ready() {
                                return Poll::Ready(Err(CoreError::Closed));
                            }
                            pool.send_queue.poll_pop(cx)
                        })
                        .await;
                        let Ok(item) = popped else {
                            break;
                        };
                        item
                    }
                };

                // Enforce pre-write freshness TTL (`150 ms` default) before committing to a lane.
                if pool.config.dropping_enabled
                    && pool
                        .runtime
                        .clock
                        .now()
                        .saturating_duration_since(item.enqueued_at)
                        > pool.config.max_queue_ttl
                {
                    pool.counters
                        .ttl_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                // Re-verify an idle lane (preferring lowest EWMA RTT right now).
                let chosen =
                    if lane.alive.load(Ordering::Acquire) && !lane.busy.load(Ordering::Acquire) {
                        Some(lane)
                    } else {
                        pool.pick_idle_lane()
                    };

                if let Some(target_lane) = chosen {
                    target_lane.busy.store(true, Ordering::Release);
                    match target_lane.data_queue.try_push(item) {
                        Ok(()) => {}
                        Err(QueuePushError::Full(returned)) => {
                            target_lane.busy.store(false, Ordering::Release);
                            pending = Some(returned);
                            poll_fn(|cx| {
                                if cancel_waiter.poll_triggered(cx).is_ready() {
                                    return Poll::Ready(());
                                }
                                wake.poll_changed(cx)
                            })
                            .await;
                        }
                        Err(QueuePushError::Closed(returned)) => {
                            target_lane.busy.store(false, Ordering::Release);
                            // Lane closed concurrently; retain packet and retry on a live lane
                            // (never silently drop in reliable mode!).
                            pending = Some(returned);
                        }
                    }
                } else {
                    // No lane currently available; retain packet in `pending` so reliable mode
                    // NEVER drops and dropping mode lets TTL govern expiry cleanly.
                    pending = Some(item);
                }
            }
        }));
    }
}

fn encode_stripe_bind(pool_id: &[u8; 16], lane_id: u8, generation: u32) -> [u8; STRIPE_BIND_LEN] {
    let mut buf = [0u8; STRIPE_BIND_LEN];
    buf[0] = STRIPE_BIND;
    buf[1..17].copy_from_slice(pool_id);
    buf[17] = lane_id;
    buf[18..22].copy_from_slice(&generation.to_be_bytes());
    buf
}

fn decode_stripe_bind(buf: &[u8; STRIPE_BIND_LEN]) -> Option<([u8; 16], u8, u32)> {
    if buf[0] != STRIPE_BIND {
        return None;
    }
    let mut pool_id = [0u8; 16];
    pool_id.copy_from_slice(&buf[1..17]);
    let lane_id = buf[17];
    let generation = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]);
    Some((pool_id, lane_id, generation))
}

async fn run_striped_lane_writer<W: StreamWrite>(
    pool: Arc<StripedPoolInner>,
    lane: Arc<LaneInstance>,
    mut writer: W,
) {
    let mut hdr = [0u8; STRIPE_DATA_HEADER_LEN];
    let mut ctrl = [0u8; STRIPE_PING_PONG_LEN];
    let mut coalesced: Vec<u8> = Vec::new();
    let mut lane_cancel_w = lane.cancel.subscribe();
    let mut pool_cancel_w = pool.cancel.subscribe();
    let mut aborted = false;

    loop {
        let cmd = poll_fn(|cx| {
            if lane_cancel_w.poll_triggered(cx).is_ready()
                || pool_cancel_w.poll_triggered(cx).is_ready()
            {
                return Poll::Ready(Err(CoreError::Closed));
            }
            match lane.ctrl_queue.poll_pop(cx) {
                Poll::Ready(Ok(LaneCtrl::Ping(nonce))) => return Poll::Ready(Ok(LaneCmd::Ping(nonce))),
                Poll::Ready(Ok(LaneCtrl::Pong(nonce))) => return Poll::Ready(Ok(LaneCmd::Pong(nonce))),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
            match lane.data_queue.poll_pop(cx) {
                Poll::Ready(Ok(item)) => Poll::Ready(Ok(LaneCmd::Data(item))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;

        let Ok(cmd) = cmd else {
            break;
        };

        let is_data = matches!(cmd, LaneCmd::Data(_));
        let now = pool.runtime.clock.now();
        *lock_unpoisoned(&lane.write_started_at) = Some(now);

        let write_res: Result<(), CoreError> = match cmd {
            LaneCmd::Data(item) => {
                if pool.config.dropping_enabled
                    && now.saturating_duration_since(item.enqueued_at) > pool.config.max_queue_ttl
                {
                    pool.counters
                        .ttl_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(())
                } else {
                    let Ok(len) = u16::try_from(item.pkt.len()) else {
                        *lock_unpoisoned(&lane.write_started_at) = None;
                        lane.busy.store(false, Ordering::Release);
                        pool.dispatch_wake.notify();
                        continue;
                    };
                    let tx_ts = mono_ms_u16(now);
                    hdr[0] = DG_OVER_ST_FRAME;
                    hdr[1..3].copy_from_slice(&len.to_be_bytes());
                    hdr[3..5].copy_from_slice(&tx_ts.to_be_bytes());
                    let pad_len = pool.ext_pad.as_ref().and_then(|ext| {
                        ext.next_stream_pad_len(
                            PadFrameKind::Data,
                            STRIPE_DATA_HEADER_LEN + item.pkt.len(),
                        )
                    });

                    let res = async {
                        if let Some(pad_len) = pad_len {
                            coalesced.clear();
                            coalesced.reserve(
                                STRIPE_DATA_HEADER_LEN
                                    + item.pkt.len()
                                    + EXT_PAD_HEADER_LEN
                                    + pad_len,
                            );
                            coalesced.extend_from_slice(&hdr);
                            coalesced.extend_from_slice(item.pkt.payload());
                            append_ext_pad_frame(&mut coalesced, pad_len)?;
                            write_all_cancellable(&mut writer, &coalesced, &lane.cancel).await?;
                        } else {
                            write_all_cancellable(&mut writer, &hdr, &lane.cancel).await?;
                            write_all_cancellable(&mut writer, item.pkt.payload(), &lane.cancel)
                                .await?;
                        }
                        flush_cancellable(&mut writer, &lane.cancel).await
                    }
                    .await;
                    if res.is_ok() {
                        pool.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                        if let Some(c) = pool.counters.per_lane_tx.get(usize::from(lane.lane_id)) {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    res
                }
            }
            LaneCmd::Ping(nonce) => {
                ctrl[0] = DG_OVER_ST_PING_PONG;
                ctrl[1] = 0;
                ctrl[2..10].copy_from_slice(&nonce.to_be_bytes());
                let pad_len = pool.ext_pad.as_ref().and_then(|ext| {
                    ext.next_stream_pad_len(PadFrameKind::HopControl, STRIPE_PING_PONG_LEN)
                });
                async {
                    if let Some(pad_len) = pad_len {
                        coalesced.clear();
                        coalesced.reserve(STRIPE_PING_PONG_LEN + EXT_PAD_HEADER_LEN + pad_len);
                        coalesced.extend_from_slice(&ctrl);
                        append_ext_pad_frame(&mut coalesced, pad_len)?;
                        write_all_cancellable(&mut writer, &coalesced, &lane.cancel).await?;
                    } else {
                        write_all_cancellable(&mut writer, &ctrl, &lane.cancel).await?;
                    }
                    flush_cancellable(&mut writer, &lane.cancel).await
                }
                .await
            }
            LaneCmd::Pong(nonce) => {
                ctrl[0] = DG_OVER_ST_PING_PONG;
                ctrl[1] = 1;
                ctrl[2..10].copy_from_slice(&nonce.to_be_bytes());
                let pad_len = pool.ext_pad.as_ref().and_then(|ext| {
                    ext.next_stream_pad_len(PadFrameKind::HopControl, STRIPE_PING_PONG_LEN)
                });
                async {
                    if let Some(pad_len) = pad_len {
                        coalesced.clear();
                        coalesced.reserve(STRIPE_PING_PONG_LEN + EXT_PAD_HEADER_LEN + pad_len);
                        coalesced.extend_from_slice(&ctrl);
                        append_ext_pad_frame(&mut coalesced, pad_len)?;
                        write_all_cancellable(&mut writer, &coalesced, &lane.cancel).await?;
                    } else {
                        write_all_cancellable(&mut writer, &ctrl, &lane.cancel).await?;
                    }
                    flush_cancellable(&mut writer, &lane.cancel).await
                }
                .await
            }
        };

        *lock_unpoisoned(&lane.write_started_at) = None;
        if is_data {
            lane.busy.store(false, Ordering::Release);
            pool.dispatch_wake.notify();
        }

        if write_res.is_err() {
            aborted = true;
            lane.kill();
            pool.remove_lane_if_matches(&lane);
            break;
        }
    }
    // Never hang awaiting `writer.shutdown()` on killed, cancelled, or errored lanes (ST-15).
    if !aborted && !lane.cancel.is_triggered() && !pool.cancel.is_triggered() {
        let _ = with_clock_timeout(
            pool.runtime.clock.as_ref(),
            DEFAULT_SHUTDOWN_TIMEOUT,
            shutdown_cancellable(&mut writer, &lane.cancel),
        )
        .await;
    }
}

async fn run_striped_lane_reader<R: StreamRead>(
    pool: Arc<StripedPoolInner>,
    lane: Arc<LaneInstance>,
    mut reader: R,
    initial_seen_real_frame: bool,
) {
    let mut op = [0u8; 1];
    let mut pad_guard = if initial_seen_real_frame {
        ExtPadRxGuard::after_real_frame(MAX_EXT_PAD_LEN)
    } else {
        ExtPadRxGuard::new(MAX_EXT_PAD_LEN)
    };
    loop {
        match read_exact_cancellable(&mut reader, &mut op, &lane.cancel, true).await {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                lane.kill();
                pool.remove_lane_if_matches(&lane);
                return;
            }
        }

        match op[0] {
            EXT_PAD_OPCODE => {
                let mut len_bytes = [0u8; 2];
                if read_exact_cancellable(&mut reader, &mut len_bytes, &lane.cancel, false)
                    .await
                    .is_err()
                {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }
                let pad_len = usize::from(u16::from_be_bytes(len_bytes));
                if pad_guard.on_ext_pad(pad_len).is_err() {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }
                if drain_ext_pad_cancellable(&mut reader, pad_len, &lane.cancel)
                    .await
                    .is_err()
                {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }
            }
            DG_OVER_ST_FRAME => {
                pad_guard.on_real_frame();
                let mut rest = [0u8; STRIPE_DATA_HEADER_LEN - 1];
                if read_exact_cancellable(&mut reader, &mut rest, &lane.cancel, false)
                    .await
                    .is_err()
                {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }
                let len = u16::from_be_bytes([rest[0], rest[1]]);
                let tx_ts_ms = u16::from_be_bytes([rest[2], rest[3]]);
                if len > pool.config.max_datagram_mtu {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }

                let mut pkt = PacketBuf::with_payload_len(usize::from(len));
                if len > 0
                    && read_exact_cancellable(&mut reader, pkt.payload_mut(), &lane.cancel, false)
                        .await
                        .is_err()
                {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }

                let now = pool.runtime.clock.now();
                let shed = pool.config.dropping_enabled
                    && lock_unpoisoned(&pool.rel_delay).should_shed(
                        tx_ts_ms,
                        now,
                        pool.config.max_relative_delay,
                    );
                if shed {
                    pool.counters
                        .relative_delay_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                if pool.config.dropping_enabled {
                    if pool.recv_queue.try_push(pkt).is_ok() {
                        pool.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                } else if pool.recv_queue.push(pkt).await.is_ok() {
                    pool.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                } else {
                    return;
                }
            }
            DG_OVER_ST_PING_PONG => {
                pad_guard.on_real_frame();
                let mut rest = [0u8; STRIPE_PING_PONG_LEN - 1];
                if read_exact_cancellable(&mut reader, &mut rest, &lane.cancel, false)
                    .await
                    .is_err()
                {
                    lane.kill();
                    pool.remove_lane_if_matches(&lane);
                    return;
                }
                let is_pong = rest[0] != 0;
                let nonce = u64::from_be_bytes([
                    rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7], rest[8],
                ]);
                if is_pong {
                    let now = pool.runtime.clock.now();
                    let sample = {
                        let mut pending = lock_unpoisoned(&lane.pending_ping);
                        if pending.is_some_and(|(n, _)| n == nonce) {
                            pending
                                .take()
                                .map(|(_, sent_at)| now.saturating_duration_since(sent_at))
                        } else {
                            None
                        }
                    };
                    if let Some(rtt) = sample {
                        lane.record_rtt(u64::try_from(rtt.as_nanos()).unwrap_or(u64::MAX));
                        *lock_unpoisoned(&lane.last_pong_at) = now;
                    }
                } else {
                    let _ = lane.ctrl_queue.try_push(LaneCtrl::Pong(nonce));
                }
            }
            _ => {
                lane.kill();
                pool.remove_lane_if_matches(&lane);
                return;
            }
        }
    }
}

struct StripedLinkHandle {
    inner: Arc<StripedPoolInner>,
}

impl Drop for StripedLinkHandle {
    fn drop(&mut self) {
        self.inner.close_with(CoreError::Closed);
    }
}

/// Multi-lane HoL-mitigated [`DatagramLink`] produced by [`StripedStreamDatagramCarrier`] or
/// [`StripedStreamDatagramListener`].
#[derive(Clone)]
pub struct StripedDatagramLink {
    handle: Arc<StripedLinkHandle>,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
}

impl StripedDatagramLink {
    /// Overrides the Core [`PadPolicy`] reported by [`DatagramLink::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Returns the 128-bit striped pool identifier.
    #[must_use]
    pub fn pool_id(&self) -> [u8; 16] {
        self.handle.inner.pool_id
    }

    /// Returns a lock-free [`StripedStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> StripedStats {
        self.handle.inner.counters.snapshot()
    }

    /// Returns the current generation number installed on `lane_id`, if active.
    #[must_use]
    pub fn lane_generation(&self, lane_id: usize) -> Option<u32> {
        lock_unpoisoned(&self.handle.inner.lanes)
            .get(lane_id)
            .and_then(|opt| opt.as_ref().map(|l| l.generation))
    }

    /// Explicitly closes this striped link and all underlying lanes.
    pub fn close(&self) {
        self.handle.inner.close_with(CoreError::Closed);
    }
}

impl DatagramLink for StripedDatagramLink {
    fn caps(&self) -> ChannelCaps {
        self.handle.inner.caps.clone()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.handle.inner.send_queue.poll_push_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        let inner = &self.handle.inner;
        if inner.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }
        if packet.len() > usize::from(inner.config.max_datagram_mtu) {
            return Err(TrySendError::new(
                CoreError::MtuTooSmall(inner.config.max_datagram_mtu),
                packet,
            ));
        }
        let item = QueuedPacket {
            pkt: packet,
            enqueued_at: inner.runtime.clock.now(),
        };
        match inner.send_queue.try_push(item) {
            Ok(()) => {
                inner.enqueued_total.fetch_add(1, Ordering::AcqRel);
                inner.ramp_signal.notify();
                Ok(())
            }
            Err(QueuePushError::Full(item)) => {
                Err(TrySendError::new(CoreError::WouldBlock, item.pkt))
            }
            Err(QueuePushError::Closed(item)) => {
                Err(TrySendError::new(CoreError::Closed, item.pkt))
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.handle.inner.recv_queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.handle.inner.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.handle.inner.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => self.handle.inner.pad_policy.clone(),
        }
    }
}

impl fmt::Debug for StripedDatagramLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripedDatagramLink")
            .field("link_id", &self.handle.inner.link_id)
            .field("caps", &self.handle.inner.caps)
            .field("stats", &self.stats())
            .finish()
    }
}

/// Multi-lane HoL-mitigated Seam 1 [`DatagramCarrier`] striping discrete datagrams across
/// $K \in 2..=6$ parallel underlying streams.
pub struct StripedStreamDatagramCarrier<C: StreamCarrier> {
    inner: Arc<C>,
    config: StripedConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    ext_pad: Option<ExtPadPolicy>,
    cache: Arc<Mutex<HashMap<Vec<u8>, OutboundSlot<StripedLinkHandle>>>>,
}

impl<C: StreamCarrier> Clone for StripedStreamDatagramCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            ext_pad: self.ext_pad.clone(),
            cache: Arc::clone(&self.cache),
        }
    }
}

impl<C: StreamCarrier> StripedStreamDatagramCarrier<C> {
    /// Wraps `inner` with a multi-lane HoL-mitigated striped datagram carrier driven on `runtime`.
    #[must_use]
    pub fn new(inner: C, config: StripedConfig, runtime: Runtime) -> Self {
        Self {
            inner: Arc::new(inner),
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            ext_pad: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by opened [`StripedDatagramLink`]s instead of
    /// forwarding the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `STRIPE_BIND`
    /// (`0x02`), `STRIPE_PING_PONG` (`0x03`), and `DG_OVER_ST_FRAME` (`0x01`) frames.
    #[must_use]
    pub fn with_ext_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.ext_pad = policy.map(ExtPadPolicy::new);
        self
    }

    /// Borrows the underlying [`StreamCarrier`].
    #[must_use]
    pub fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`StripedConfig`].
    #[must_use]
    pub const fn config(&self) -> StripedConfig {
        self.config
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_and_bind_lane<C: StreamCarrier>(
    inner: &C,
    locator: &[u8],
    pool_id: &[u8; 16],
    lane_id: u8,
    generation: u32,
    bind_timeout: Duration,
    clock: &dyn Clock,
    ext_pad: Option<&ExtPadPolicy>,
) -> Result<
    (
        [u8; 16],
        Option<Arc<dyn PadPolicy>>,
        <C::Stream as IntoStreamHalves>::Read,
        <C::Stream as IntoStreamHalves>::Write,
    ),
    CoreError,
> {
    let stream = inner.dial_stream(locator).await?;
    let source_tag = stream.source_tag();
    let stream_pad_policy = stream.pad_policy();
    let (rd, mut wr) = stream.into_halves();
    let bind_frame = encode_stripe_bind(pool_id, lane_id, generation);
    let pad_len = ext_pad.and_then(|ext| ext.next_stream_pad_len(PadFrameKind::Setup, STRIPE_BIND_LEN));
    with_clock_timeout(clock, bind_timeout, async {
        if let Some(pad_len) = pad_len {
            let mut buf = Vec::with_capacity(STRIPE_BIND_LEN + EXT_PAD_HEADER_LEN + pad_len);
            buf.extend_from_slice(&bind_frame);
            append_ext_pad_frame(&mut buf, pad_len)?;
            wr.write_all(&buf).await?;
        } else {
            wr.write_all(&bind_frame).await?;
        }
        wr.flush().await?;
        Ok::<(), CoreError>(())
    })
    .await??;
    Ok((source_tag, stream_pad_policy, rd, wr))
}

#[allow(clippy::too_many_arguments)]
async fn dial_and_bind_lane_cancellable<C: StreamCarrier>(
    inner: &C,
    locator: &[u8],
    pool_id: &[u8; 16],
    lane_id: u8,
    generation: u32,
    bind_timeout: Duration,
    clock: &dyn Clock,
    ext_pad: Option<&ExtPadPolicy>,
    cancel: &NotifyFlag,
) -> Result<
    (
        [u8; 16],
        Option<Arc<dyn PadPolicy>>,
        <C::Stream as IntoStreamHalves>::Read,
        <C::Stream as IntoStreamHalves>::Write,
    ),
    CoreError,
> {
    if cancel.is_triggered() {
        return Err(CoreError::Closed);
    }
    let mut cancel_waiter = cancel.subscribe();
    let mut fut = core::pin::pin!(dial_and_bind_lane(
        inner,
        locator,
        pool_id,
        lane_id,
        generation,
        bind_timeout,
        clock,
        ext_pad,
    ));
    poll_fn(|cx| {
        if cancel_waiter.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        fut.as_mut().poll(cx)
    })
    .await
}

#[derive(Clone, Copy)]
struct LaneRedialState {
    backoff: Duration,
    next_redial_at: Option<MonotonicTime>,
}

fn spawn_client_lane_supervisor<C: StreamCarrier>(
    carrier: Arc<C>,
    locator: Vec<u8>,
    pool: Arc<StripedPoolInner>,
) {
    let runtime = pool.runtime.clone();
    let config = pool.config;

    struct DialingReset {
        flag: Arc<AtomicBool>,
    }
    impl Drop for DialingReset {
        fn drop(&mut self) {
            self.flag.store(false, Ordering::Release);
        }
    }

    runtime.spawner.spawn(Box::pin(async move {
        let mut ramped_lanes: usize = 1; // Lane 0 is already open
        let dialing: [Arc<AtomicBool>; STRIPE_MAX_LANES] =
            core::array::from_fn(|_| Arc::new(AtomicBool::new(false)));
        let redial_states = Arc::new(Mutex::new(
            [LaneRedialState {
                backoff: REDIAL_BACKOFF_INITIAL,
                next_redial_at: None,
            }; STRIPE_MAX_LANES],
        ));
        let mut ramp_sub = pool.ramp_signal.subscribe();
        let mut cancel_waiter = pool.cancel.subscribe();
        let tick_interval = config
            .ping_interval
            .min(config.lane_stall_timeout / 4)
            .max(Duration::from_millis(10));

        loop {
            if pool.closed.load(Ordering::Acquire) {
                break;
            }

            // 1. Staggered ramp-up: open additional lanes up to `config.lanes` once traffic flows.
            let sent = pool.enqueued_total.load(Ordering::Acquire);
            while ramped_lanes < config.lanes && sent >= (ramped_lanes as u64) {
                let lane_idx = ramped_lanes;
                ramped_lanes += 1;
                if dialing[lane_idx].swap(true, Ordering::AcqRel) {
                    continue;
                }
                let gen_num = pool.next_gen[lane_idx].fetch_add(1, Ordering::AcqRel);
                let carrier_d = Arc::clone(&carrier);
                let loc_d = locator.clone();
                let pool_d = Arc::clone(&pool);
                let flag_d = Arc::clone(&dialing[lane_idx]);
                let redial_d = Arc::clone(&redial_states);
                pool.runtime.spawner.spawn(Box::pin(async move {
                    let _reset = DialingReset { flag: flag_d };
                    match dial_and_bind_lane_cancellable(
                        carrier_d.as_ref(),
                        &loc_d,
                        &pool_d.pool_id,
                        lane_idx as u8,
                        gen_num,
                        config.bind_timeout,
                        pool_d.runtime.clock.as_ref(),
                        pool_d.ext_pad.as_ref(),
                        &pool_d.cancel,
                    )
                    .await
                    {
                        Ok((_, _, rd, wr)) => {
                            let mut rs = lock_unpoisoned(&redial_d);
                            rs[lane_idx].backoff = REDIAL_BACKOFF_INITIAL;
                            rs[lane_idx].next_redial_at = None;
                            drop(rs);
                            pool_d.install_lane(lane_idx as u8, gen_num, rd, wr, false, false);
                        }
                        Err(_) if !pool_d.cancel.is_triggered() => {
                            let now = pool_d.runtime.clock.now();
                            let mut rs = lock_unpoisoned(&redial_d);
                            let bo = rs[lane_idx].backoff;
                            rs[lane_idx].next_redial_at = Some(now.saturating_add(bo));
                            rs[lane_idx].backoff = bo.saturating_mul(2).min(REDIAL_BACKOFF_MAX);
                        }
                        Err(_) => {}
                    }
                }));
            }

            // 2. Check existing lanes for stalls (`>= lane_stall_timeout`) or missing lanes, and
            //    emit periodic `0x03` liveness pings.
            let now = pool.runtime.clock.now();
            let mut lanes_to_replace: Vec<usize> = Vec::new();
            {
                let lanes = lock_unpoisoned(&pool.lanes);
                let rs = lock_unpoisoned(&redial_states);
                for (idx, slot) in lanes.iter().enumerate().take(ramped_lanes) {
                    if dialing[idx].load(Ordering::Acquire) {
                        continue;
                    }
                    let backoff_due = rs[idx].next_redial_at.is_none_or(|t| now >= t);
                    match slot {
                        None => {
                            if backoff_due {
                                lanes_to_replace.push(idx);
                            }
                        }
                        Some(lane) => {
                            if !lane.alive.load(Ordering::Acquire)
                                || (config.dropping_enabled
                                    && lane.is_stalled(now, config.lane_stall_timeout))
                            {
                                lane.kill();
                                if backoff_due {
                                    lanes_to_replace.push(idx);
                                }
                            } else if !lane.busy.load(Ordering::Acquire) {
                                let last_pong = *lock_unpoisoned(&lane.last_pong_at);
                                let has_pending = lock_unpoisoned(&lane.pending_ping).is_some();
                                if !has_pending
                                    && now.saturating_duration_since(last_pong)
                                        >= config.ping_interval
                                {
                                    let nonce = OsRng.next_u64();
                                    *lock_unpoisoned(&lane.pending_ping) = Some((nonce, now));
                                    let _ = lane.ctrl_queue.try_push(LaneCtrl::Ping(nonce));
                                }
                            }
                        }
                    }
                }
            }

            // 3. Replace any stalled or dead lanes asynchronously (raced with `pool.cancel` and
            //    gated by per-lane exponential backoff) so sibling lane pings/watchdog never stall.
            for idx in lanes_to_replace {
                if pool.closed.load(Ordering::Acquire) {
                    break;
                }
                if dialing[idx].swap(true, Ordering::AcqRel) {
                    continue;
                }
                let gen_num = pool.next_gen[idx].fetch_add(1, Ordering::AcqRel);
                let carrier_d = Arc::clone(&carrier);
                let loc_d = locator.clone();
                let pool_d = Arc::clone(&pool);
                let flag_d = Arc::clone(&dialing[idx]);
                let redial_d = Arc::clone(&redial_states);
                pool.runtime.spawner.spawn(Box::pin(async move {
                    let _reset = DialingReset { flag: flag_d };
                    match dial_and_bind_lane_cancellable(
                        carrier_d.as_ref(),
                        &loc_d,
                        &pool_d.pool_id,
                        idx as u8,
                        gen_num,
                        config.bind_timeout,
                        pool_d.runtime.clock.as_ref(),
                        pool_d.ext_pad.as_ref(),
                        &pool_d.cancel,
                    )
                    .await
                    {
                        Ok((_, _, rd, wr)) => {
                            let mut rs = lock_unpoisoned(&redial_d);
                            rs[idx].backoff = REDIAL_BACKOFF_INITIAL;
                            rs[idx].next_redial_at = None;
                            drop(rs);
                            pool_d.install_lane(idx as u8, gen_num, rd, wr, false, false);
                        }
                        Err(_) if !pool_d.cancel.is_triggered() => {
                            let now = pool_d.runtime.clock.now();
                            let mut rs = lock_unpoisoned(&redial_d);
                            let bo = rs[idx].backoff;
                            rs[idx].next_redial_at = Some(now.saturating_add(bo));
                            rs[idx].backoff = bo.saturating_mul(2).min(REDIAL_BACKOFF_MAX);
                        }
                        Err(_) => {}
                    }
                }));
            }

            // Sleep until next watchdog tick OR traffic ramp-up wakeup.
            let mut sleep = pool.runtime.clock.sleep(tick_interval);
            poll_fn(|cx| {
                if cancel_waiter.poll_triggered(cx).is_ready() {
                    return Poll::Ready(());
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                if ramped_lanes < config.lanes && ramp_sub.poll_changed(cx).is_ready() {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }));
}

impl<C: StreamCarrier> DatagramCarrier for StripedStreamDatagramCarrier<C> {
    type Link = StripedDatagramLink;

    fn caps(&self) -> ChannelCaps {
        self.config.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let key = locator.to_vec();
        loop {
            let wait_sig = {
                let mut cache = lock_unpoisoned(&self.cache);
                if let Some(slot) = cache.get(&key) {
                    match slot {
                        OutboundSlot::Established(weak) => {
                            if let Some(handle) = weak.upgrade() {
                                if !handle.inner.closed.load(Ordering::Acquire) {
                                    return Ok(StripedDatagramLink {
                                        handle,
                                        pad_policy_override: self.pad_policy_override.clone(),
                                    });
                                }
                            }
                            cache.remove(&key);
                            None
                        }
                        OutboundSlot::Connecting(sig) => Some(Arc::clone(sig)),
                    }
                } else {
                    None
                }
            };
            if let Some(sig) = wait_sig {
                sig.wait().await;
                continue;
            }

            let signal = Arc::new(NotifyFlag::new());
            let mut guard = {
                let mut cache = lock_unpoisoned(&self.cache);
                if cache.contains_key(&key) {
                    continue;
                }
                if cache.len() >= self.config.max_pools {
                    cache.retain(|_, v| match v {
                        OutboundSlot::Connecting(_) => true,
                        OutboundSlot::Established(w) => w
                            .upgrade()
                            .is_some_and(|h| !h.inner.closed.load(Ordering::Acquire)),
                    });
                }
                if cache.len() >= self.config.max_pools {
                    return Err(CoreError::Busy);
                }
                cache.insert(key.clone(), OutboundSlot::Connecting(Arc::clone(&signal)));
                ConnectingGuard {
                    cache: Arc::clone(&self.cache),
                    key: key.clone(),
                    signal: Arc::clone(&signal),
                    committed: false,
                }
            };

            let mut pool_id = [0u8; 16];
            OsRng.fill_bytes(&mut pool_id);

            let (source_tag, stream_pad_policy, rd0, wr0) = dial_and_bind_lane(
                self.inner.as_ref(),
                locator,
                &pool_id,
                0,
                1,
                self.config.bind_timeout,
                self.runtime.clock.as_ref(),
                self.ext_pad.as_ref(),
            )
            .await?;

            let pad_policy = match &self.pad_policy_override {
                Some(override_policy) => override_policy.clone(),
                None => stream_pad_policy,
            };
            let pool = StripedPoolInner::new(
                pool_id,
                source_tag,
                pad_policy,
                self.ext_pad.clone(),
                self.config,
                self.runtime.clone(),
            );
            // Lane 0 used generation 1; bump next_gen[0] to 2.
            pool.next_gen[0].store(2, Ordering::Release);
            pool.install_lane(0, 1, rd0, wr0, false, false);
            pool.spawn_dispatcher();
            spawn_client_lane_supervisor(Arc::clone(&self.inner), key.clone(), Arc::clone(&pool));

            let link = StripedDatagramLink {
                handle: Arc::new(StripedLinkHandle { inner: pool }),
                pad_policy_override: self.pad_policy_override.clone(),
            };

            {
                let mut cache = lock_unpoisoned(&self.cache);
                cache.insert(key, OutboundSlot::Established(Arc::downgrade(&link.handle)));
            }
            guard.committed = true;
            signal.trigger();
            return Ok(link);
        }
    }
}

impl<C: StreamCarrier> fmt::Debug for StripedStreamDatagramCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripedStreamDatagramCarrier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// StripedStreamDatagramListener<L>
// ---------------------------------------------------------------------------

struct StripedListenerShared<L: StreamListener> {
    inner: Arc<L>,
    config: StripedConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ext_pad: Arc<Mutex<Option<ExtPadPolicy>>>,
    ready: Arc<BoundedQueue<StripedDatagramLink>>,
    pools: Arc<Mutex<HashMap<[u8; 16], Weak<StripedPoolInner>>>>,
    bind_permits: Arc<PermitPool>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: StreamListener> Drop for StripedListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Multi-lane HoL-mitigated Seam 1 [`DatagramListener`] reassembling striped pools (`0x02`
/// `STRIPE_BIND` + `0x01` data + `0x03` ping/pong) across parallel inbound streams.
pub struct StripedStreamDatagramListener<L: StreamListener> {
    shared: Arc<StripedListenerShared<L>>,
}

impl<L: StreamListener> Clone for StripedStreamDatagramListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: StreamListener> StripedStreamDatagramListener<L> {
    /// Wraps `inner` with a striped datagram listener driven on `runtime`.
    #[must_use]
    pub fn new(inner: L, config: StripedConfig, runtime: Runtime) -> Self {
        let config = config.clamped();
        let max_pending_binds = config
            .max_pools
            .saturating_mul(config.lanes)
            .clamp(1, DEFAULT_MAX_PENDING_BINDS);
        Self {
            shared: Arc::new(StripedListenerShared {
                inner: Arc::new(inner),
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ext_pad: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                pools: Arc::new(Mutex::new(HashMap::new())),
                bind_permits: PermitPool::new(max_pending_binds),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`StripedDatagramLink`]s instead of
    /// forwarding the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `STRIPE_PING_PONG`
    /// (`0x03`) and `DG_OVER_ST_FRAME` (`0x01`) frames.
    #[must_use]
    pub fn with_ext_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.ext_pad) = policy.map(ExtPadPolicy::new);
        self
    }

    /// Closes this listener and its ready queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);
        let ext_pad = Arc::clone(&self.shared.ext_pad);
        let ready = Arc::clone(&self.shared.ready);
        let pools = Arc::clone(&self.shared.pools);
        let bind_permits = Arc::clone(&self.shared.bind_permits);
        let shutdown = Arc::clone(&self.shared.shutdown);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<S> {
                    Closed,
                    Accepted(Result<S, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let stream = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(s)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        s
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let Some(permit) = bind_permits.try_acquire() else {
                    tracing::debug!("striped datagram listener pending STRIPE_BIND cap reached");
                    continue;
                };

                let runtime_t = runtime.clone();
                let pools_t = Arc::clone(&pools);
                let ready_t = Arc::clone(&ready);
                let shutdown_t = Arc::clone(&shutdown);
                let policy_override_t = lock_unpoisoned(&pad_policy_override).clone();
                let ext_pad_t = lock_unpoisoned(&ext_pad).clone();

                runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    let source_tag = stream.source_tag();
                    let stream_pad_policy = stream.pad_policy();
                    let (mut rd, wr) = stream.into_halves();
                    let mut bind_buf = [0u8; STRIPE_BIND_LEN];
                    let read_res =
                        with_clock_timeout(runtime_t.clock.as_ref(), config.bind_timeout, async {
                            read_exact_cancellable(&mut rd, &mut bind_buf, &shutdown_t, false).await
                        })
                        .await;
                    if !matches!(read_res, Ok(Ok(true))) {
                        return;
                    }
                    let Some((pool_id, lane_id, generation)) = decode_stripe_bind(&bind_buf) else {
                        return;
                    };
                    if usize::from(lane_id) >= config.lanes || generation == 0 {
                        return;
                    }

                    let maybe_new_link: Option<StripedDatagramLink> = {
                        let mut table = lock_unpoisoned(&pools_t);
                        if let Some(existing) = table.get(&pool_id).and_then(Weak::upgrade) {
                            if existing.closed.load(Ordering::Acquire) {
                                table.remove(&pool_id);
                                None
                            } else if !ct_eq_16(&existing.source_tag, &source_tag) {
                                // Enforce identical `source_tag()` for every lane joining a pool.
                                return;
                            } else {
                                existing.install_lane(lane_id, generation, rd, wr, true, true);
                                return;
                            }
                        } else {
                            if table.len() >= config.max_pools {
                                table.retain(|_, w| {
                                    w.upgrade()
                                        .is_some_and(|p| !p.closed.load(Ordering::Acquire))
                                });
                            }
                            if table.len() >= config.max_pools {
                                return;
                            }
                            let pad_policy = match &policy_override_t {
                                Some(override_policy) => override_policy.clone(),
                                None => stream_pad_policy,
                            };
                            let pool = StripedPoolInner::new(
                                pool_id,
                                source_tag,
                                pad_policy,
                                ext_pad_t,
                                config,
                                runtime_t.clone(),
                            );
                            pool.install_lane(lane_id, generation, rd, wr, false, true);
                            pool.spawn_dispatcher();
                            table.insert(pool_id, Arc::downgrade(&pool));
                            Some(StripedDatagramLink {
                                handle: Arc::new(StripedLinkHandle { inner: pool }),
                                pad_policy_override: policy_override_t,
                            })
                        }
                    };

                    if let Some(link) = maybe_new_link {
                        if !shutdown_t.is_triggered() {
                            if let Err(QueuePushError::Full(_) | QueuePushError::Closed(_)) =
                                ready_t.try_push(link)
                            {
                                tracing::debug!("striped datagram listener accept queue full");
                            }
                        }
                    }
                }));
            }
            ready.close();
        }));
    }
}

impl<L: StreamListener> DatagramListener for StripedStreamDatagramListener<L> {
    type Link = StripedDatagramLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: StreamListener> fmt::Debug for StripedStreamDatagramListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripedStreamDatagramListener")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_delay_tracker_sheds_delayed_lanes_without_clock_sync() {
        let mut tracker = RelativeDelayTracker::new();
        let max_delay = Duration::from_millis(300);

        // Sender clock sits near `u16::MAX` (65_500 ms) while receiver clock starts at 10_000 ms
        // (totally unsynchronized clocks, wrapping across 65_536 ms!).
        let rx0 = MonotonicTime::from_nanos(10_000 * 1_000_000);
        assert!(!tracker.should_shed(65_500, rx0, max_delay));

        // 100 ms later, fast lane delivers packet timestamped 65_500 + 100 = 64 (wrapped!).
        let rx1 = MonotonicTime::from_nanos(10_100 * 1_000_000);
        assert!(!tracker.should_shed(64, rx1, max_delay));

        // 450 ms later (rx = 10_450 ms), stalled lane delivers ancient packet timestamped 65_500
        // (450 ms excess delay > 300 ms threshold -> MUST be shed!).
        let rx2 = MonotonicTime::from_nanos(10_450 * 1_000_000);
        assert!(tracker.should_shed(65_500, rx2, max_delay));

        // Fast lane packet timestamped 65_500 + 450 = 414 arrives on time -> accepted!
        assert!(!tracker.should_shed(414, rx2, max_delay));
    }
}
