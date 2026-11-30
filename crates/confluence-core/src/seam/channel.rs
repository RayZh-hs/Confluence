//! Seam 1: Pure composable Stream and Datagram transport channels, listeners, and live MTU watches.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::error::CoreError;
use crate::packet::PacketBuf;
use crate::runtime::BoxFuture;
use crate::runtime::sync::{Watch, WatchReceiver};
use crate::types::LinkId;

// ---------------------------------------------------------------------------
// Live Composable MtuWatch & ChannelCaps
// ---------------------------------------------------------------------------

/// Publisher half of a live [`MtuWatch`].
#[derive(Clone)]
pub struct MtuSender {
    tx: Watch<u16>,
}

impl MtuSender {
    /// Updates the underlying link MTU and wakes any observing [`MtuWatch`] handles.
    pub fn set(&self, mtu: u16) {
        self.tx.send(mtu);
    }

    /// Returns the most recently published raw MTU.
    #[must_use]
    pub fn current(&self) -> u16 {
        self.tx.borrow_cloned()
    }

    /// Subscribes a new [`MtuWatch`] starting at the current MTU value.
    #[must_use]
    pub fn subscribe(&self) -> MtuWatch {
        let (rx, current) = self.tx.subscribe_with_value();
        MtuWatch {
            source: MtuSource::Dynamic(rx),
            overhead: 0,
            cap: u16::MAX,
            seen: current,
        }
    }
}

impl fmt::Debug for MtuSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtuSender")
            .field("current", &self.current())
            .finish()
    }
}

#[derive(Clone)]
enum MtuSource {
    Fixed(u16),
    Dynamic(WatchReceiver<u16>),
}

/// Zero-task composable watch over a transport channel's live effective MTU.
///
/// Vertical transport wrappers compose overhead and caps via [`Self::with_overhead`] and
/// [`Self::with_cap`] with zero background tasks and zero allocations. Spurious notifications
/// whose transformed effective MTU equals the last observed value are suppressed automatically.
#[derive(Clone)]
pub struct MtuWatch {
    source: MtuSource,
    overhead: u16,
    cap: u16,
    seen: u16,
}

impl MtuWatch {
    /// Creates an immutable `MtuWatch` fixed at `mtu`.
    #[must_use]
    pub const fn fixed(mtu: u16) -> Self {
        Self {
            source: MtuSource::Fixed(mtu),
            overhead: 0,
            cap: u16::MAX,
            seen: mtu,
        }
    }

    /// Creates a dynamic `(MtuSender, MtuWatch)` pair initialized to `initial`.
    #[must_use]
    pub fn channel(initial: u16) -> (MtuSender, Self) {
        let (tx, rx) = Watch::new(initial);
        let watch = Self {
            source: MtuSource::Dynamic(rx),
            overhead: 0,
            cap: u16::MAX,
            seen: initial,
        };
        (MtuSender { tx }, watch)
    }

    #[inline]
    fn raw_current(&self) -> u16 {
        match &self.source {
            MtuSource::Fixed(v) => *v,
            MtuSource::Dynamic(rx) => rx.borrow_cloned(),
        }
    }

    #[inline]
    const fn apply(raw: u16, overhead: u16, cap: u16) -> u16 {
        let reduced = raw.saturating_sub(overhead);
        if reduced < cap { reduced } else { cap }
    }

    /// Returns the current transformed effective MTU without blocking or advancing this watch's
    /// observation cursor.
    ///
    /// Workers that read an initial MTU before awaiting [`Self::changed`] SHOULD use
    /// [`Self::sample`] so the watch cursor and baseline stay synchronized.
    #[must_use]
    pub fn current(&self) -> u16 {
        Self::apply(self.raw_current(), self.overhead, self.cap)
    }

    /// Atomically samples the current transformed effective MTU AND synchronizes this watch's
    /// observation baseline and underlying watch cursor.
    ///
    /// Subsequent updates away from the returned value (including drops back to an earlier value
    /// that was present before sampling) are guaranteed to wake [`Self::changed`].
    #[must_use]
    pub fn sample(&mut self) -> u16 {
        let raw = match &mut self.source {
            MtuSource::Fixed(v) => *v,
            MtuSource::Dynamic(rx) => rx.borrow_and_mark_seen(),
        };
        let effective = Self::apply(raw, self.overhead, self.cap);
        self.seen = effective;
        effective
    }

    /// Returns a derived `MtuWatch` subtracting `extra` wrapper framing bytes (saturating at `0`).
    ///
    /// Preserves exact composition semantics even when interleaved with [`Self::with_cap`]:
    /// `min(raw - o, c) - extra == min(raw - (o + extra), c - extra)`.
    #[must_use]
    pub fn with_overhead(&self, extra: u16) -> Self {
        let overhead = self.overhead.saturating_add(extra);
        let cap = self.cap.saturating_sub(extra);
        let (source, seen) = match &self.source {
            MtuSource::Fixed(v) => (MtuSource::Fixed(*v), Self::apply(*v, overhead, cap)),
            MtuSource::Dynamic(rx) => {
                let mut cloned = rx.clone();
                let raw = cloned.borrow_and_mark_seen();
                (MtuSource::Dynamic(cloned), Self::apply(raw, overhead, cap))
            }
        };
        Self {
            source,
            overhead,
            cap,
            seen,
        }
    }

    /// Returns a derived `MtuWatch` capping the effective MTU at `max`.
    #[must_use]
    pub fn with_cap(&self, max: u16) -> Self {
        let cap = self.cap.min(max);
        let (source, seen) = match &self.source {
            MtuSource::Fixed(v) => (MtuSource::Fixed(*v), Self::apply(*v, self.overhead, cap)),
            MtuSource::Dynamic(rx) => {
                let mut cloned = rx.clone();
                let raw = cloned.borrow_and_mark_seen();
                (
                    MtuSource::Dynamic(cloned),
                    Self::apply(raw, self.overhead, cap),
                )
            }
        };
        Self {
            source,
            overhead: self.overhead,
            cap,
            seen,
        }
    }

    /// Clamps the locally observed MTU bound (e.g., after an `MtuTooSmall` send error) so
    /// subsequent updates matching `bound` are suppressed while recoveries above `bound` wake.
    pub fn clamp_seen(&mut self, bound: u16) {
        self.seen = self.seen.min(bound);
    }

    /// Waits for the transformed effective MTU to change from the last observed value.
    ///
    /// Reads the watch value and consumes its version atomically so concurrent rapid updates
    /// cannot be missed. Returns `None` for fixed watches or once all [`MtuSender`] handles have
    /// been dropped.
    pub async fn changed(&mut self) -> Option<u16> {
        let rx = match &mut self.source {
            MtuSource::Fixed(_) => return None,
            MtuSource::Dynamic(rx) => rx,
        };
        loop {
            let raw = rx.changed_value().await?;
            let next = Self::apply(raw, self.overhead, self.cap);
            if next != self.seen {
                self.seen = next;
                return Some(next);
            }
        }
    }
}

impl fmt::Debug for MtuWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtuWatch")
            .field("current", &self.current())
            .field("overhead", &self.overhead)
            .field("cap", &self.cap)
            .field("seen", &self.seen)
            .finish()
    }
}

/// Capabilities and live payload-limit metadata exported by a pure transport channel.
#[derive(Clone)]
pub struct ChannelCaps {
    effective_mtu: u16,
    base_mtu: u16,
    reliable_underlay: bool,
    mtu_watch: MtuWatch,
}

impl ChannelCaps {
    /// Creates capabilities for a channel with a fixed payload MTU.
    #[must_use]
    pub const fn fixed(mtu: u16, reliable_underlay: bool) -> Self {
        Self {
            effective_mtu: mtu,
            base_mtu: mtu,
            reliable_underlay,
            mtu_watch: MtuWatch::fixed(mtu),
        }
    }

    /// Creates capabilities for a channel backed by a live [`MtuWatch`].
    #[must_use]
    pub fn dynamic(base_mtu: u16, reliable_underlay: bool, mut mtu_watch: MtuWatch) -> Self {
        let effective_mtu = mtu_watch.sample();
        Self {
            effective_mtu,
            base_mtu,
            reliable_underlay,
            mtu_watch,
        }
    }

    /// Returns the current live effective payload MTU in wire bytes.
    #[must_use]
    pub fn mtu(&self) -> u16 {
        let live = self.mtu_watch.current();
        // Fixed watches return `self.effective_mtu` directly; dynamic watches reflect live updates.
        let _ = self.effective_mtu;
        live
    }

    /// Returns the underlying base MTU prior to vertical wrapper overhead.
    #[must_use]
    pub const fn base_mtu(&self) -> u16 {
        self.base_mtu
    }

    /// Returns `true` if the underlay delivers ordered reliable bytes (e.g., TCP, QUIC stream).
    #[must_use]
    pub const fn reliable_underlay(&self) -> bool {
        self.reliable_underlay
    }

    /// Returns a cloned [`MtuWatch`] synchronized to the current effective MTU and observing live
    /// effective MTU updates for this channel.
    #[must_use]
    pub fn mtu_watch(&self) -> MtuWatch {
        let mut watch = self.mtu_watch.clone();
        let _ = watch.sample();
        watch
    }

    /// Derives wrapped capabilities subtracting `extra` wrapper framing overhead.
    #[must_use]
    pub fn with_overhead(&self, extra: u16) -> Self {
        let mut mtu_watch = self.mtu_watch.with_overhead(extra);
        let effective_mtu = mtu_watch.sample();
        Self {
            effective_mtu,
            base_mtu: self.base_mtu,
            reliable_underlay: self.reliable_underlay,
            mtu_watch,
        }
    }

    /// Derives wrapped capabilities capping the effective MTU at `max`.
    #[must_use]
    pub fn with_cap(&self, max: u16) -> Self {
        let mut mtu_watch = self.mtu_watch.with_cap(max);
        let effective_mtu = mtu_watch.sample();
        Self {
            effective_mtu,
            base_mtu: self.base_mtu,
            reliable_underlay: self.reliable_underlay,
            mtu_watch,
        }
    }
}

impl fmt::Debug for ChannelCaps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelCaps")
            .field("mtu", &self.mtu())
            .field("base_mtu", &self.base_mtu)
            .field("reliable_underlay", &self.reliable_underlay)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Stream Plane Traits & Zero-Alloc Extension Helpers
// ---------------------------------------------------------------------------

/// Object-safe poll-based byte stream read half.
pub trait StreamRead: Send + Unpin + 'static {
    /// Attempts to read available bytes into `buf`, returning `Ok(0)` on clean EOF.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>>;
}

impl StreamRead for Box<dyn StreamRead> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut **self).poll_read(cx, buf)
    }
}

/// Object-safe poll-based byte stream write half.
pub trait StreamWrite: Send + Unpin + 'static {
    /// Attempts to write bytes from `buf`, returning the number of bytes accepted.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>>;

    /// Flushes any buffered writes to the underlying transport.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;

    /// Half-closes the outbound write direction cleanly.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
}

impl StreamWrite for Box<dyn StreamWrite> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut **self).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut **self).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut **self).poll_shutdown(cx)
    }
}

/// Zero-allocation async convenience helpers for any [`StreamRead`].
pub trait StreamReadExt: StreamRead {
    /// Reads at least one byte (or returns `Ok(0)` on EOF) without heap allocation.
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, CoreError>> + Send + 'a {
        poll_fn(move |cx| Pin::new(&mut *self).poll_read(cx, buf))
    }

    /// Reads exact `buf.len()` bytes, returning [`CoreError::UnexpectedEof`] on premature EOF.
    fn read_exact<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<(), CoreError>> + Send + 'a {
        async move {
            let mut offset = 0usize;
            while offset < buf.len() {
                let n = self.read(&mut buf[offset..]).await?;
                if n == 0 {
                    return Err(CoreError::UnexpectedEof);
                }
                offset += n;
            }
            Ok(())
        }
    }
}

impl<R: StreamRead + ?Sized> StreamReadExt for R {}

/// Zero-allocation async convenience helpers for any [`StreamWrite`].
pub trait StreamWriteExt: StreamWrite {
    /// Writes some prefix of `buf` without heap allocation.
    fn write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<usize, CoreError>> + Send + 'a {
        poll_fn(move |cx| Pin::new(&mut *self).poll_write(cx, buf))
    }

    /// Writes the entire `buf`, returning [`CoreError::UnexpectedEof`] if `write` returns `Ok(0)`.
    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<(), CoreError>> + Send + 'a {
        async move {
            let mut offset = 0usize;
            while offset < buf.len() {
                let n = self.write(&buf[offset..]).await?;
                if n == 0 {
                    return Err(CoreError::UnexpectedEof);
                }
                offset += n;
            }
            Ok(())
        }
    }

    /// Flushes the write half without heap allocation.
    fn flush(&mut self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(move |cx| Pin::new(&mut *self).poll_flush(cx))
    }

    /// Half-closes the write half cleanly without heap allocation.
    fn shutdown(&mut self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(move |cx| Pin::new(&mut *self).poll_shutdown(cx))
    }
}

impl<W: StreamWrite + ?Sized> StreamWriteExt for W {}

/// Classification of an outer wire frame passed to [`PadPolicy::pad_len`].
///
/// Enables algorithm-agnostic out-of-core policies to differentiate latency-sensitive,
/// fixed-size setup and control frames from steady-state application data without
/// inspecting or parsing Core wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PadFrameKind {
    /// Setup handshake frame (`SETUP_FWD`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`,
    /// `SETUP_FRAG`, or `SETUP_FRAG_ACK`).
    Setup,
    /// Hop-scoped control frame (`ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`, `DG_CLOSE`,
    /// `DG_MTU`, `DG_RENEW`, `DG_RENEW_OK`, or `DG_MTU_ACK`).
    HopControl,
    /// End-to-end control frame carried inside `ST_DATA` or `DG_DATA`
    /// (1.0 RTT empty confirmation, `OPEN_OK`, `TARGET_*`, `ST_FIN`, `e2e::ST_RENEW*`,
    /// `e2e::DG_CLOSE`, `e2e::DG_MTU*`, `e2e::DG_RENEW*`).
    E2eControl,
    /// Application data frame (`ST_DATA` carrying application `e2e::ST_DATA` or
    /// transit-forwarded `ST_DATA`; `DG_DATA` carrying application `e2e::DG_DATA` /
    /// `e2e::DG_DATA_PADDED` or transit-forwarded `DG_DATA`).
    Data,
}

/// Algorithm-agnostic synchronous hop-local padding policy hook (Seam 1 / Scope fallback).
///
/// Analogous to [`crate::auth::TrafficGate`], Core contains zero RNG distributions,
/// shaping algorithms, or application-protocol heuristics. Implementations return the
/// desired number of **additional outer wire bytes** for the frame described by
/// `(kind, frame_index, wire_len)`, or `0` to emit the frame unmodified.
///
/// # Hot-Path Contract
/// Implementations MUST be fast, non-blocking, and panic-free. Core invokes `pad_len`
/// synchronously on the transmit path while holding zero internal locks.
pub trait PadPolicy: Send + Sync + 'static {
    /// Returns desired additional outer wire bytes for the frame about to be emitted,
    /// or `0` for no padding (100% unmodified unpadded wire bytes).
    ///
    /// `wire_len` is the exact unpadded outer wire byte length of the frame about to be
    /// transmitted, including its outer header (e.g., `4 + chunk_len` for `ST_DATA`,
    /// `4 + body_len` for Stream hop control, `5 + e2e_len` for `DG_DATA`, `6 + body_len`
    /// for Datagram hop control, or the full outer setup frame length).
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize;
}

impl<P: PadPolicy + ?Sized> PadPolicy for Arc<P> {
    #[inline]
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize {
        (**self).pad_len(kind, frame_index, wire_len)
    }
}

/// Default zero-overhead [`PadPolicy`] that never emits padding (`pad_len` always returns `0`).
///
/// Also used by per-channel overrides (`Some(Arc::new(NoPadding))`) to explicitly opt a
/// clean channel out of a scope-wide fallback configured via [`crate::ScopeBuilder::with_pad_policy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoPadding;

impl PadPolicy for NoPadding {
    #[inline]
    fn pad_len(&self, _kind: PadFrameKind, _frame_index: u64, _wire_len: usize) -> usize {
        0
    }
}

/// Pure bidirectional byte stream that splits into independent read and write halves.
pub trait IntoStreamHalves: Send + 'static {
    /// Read half type.
    type Read: StreamRead;
    /// Write half type.
    type Write: StreamWrite;

    /// Returns channel capabilities and live MTU watch.
    fn caps(&self) -> ChannelCaps;

    /// Optional 16-byte peer source tag used to bind flood cookies (`[0; 16]` default).
    fn source_tag(&self) -> [u8; 16] {
        [0u8; 16]
    }

    /// Optional hop-local outer [`PadPolicy`] for this stream (`None` by default).
    ///
    /// Takes precedence over [`crate::ScopeBuilder::with_pad_policy`]. Vertical Seam 1
    /// stream wrappers delegating to an inner stream MUST forward `pad_policy(&self)`
    /// (just like `source_tag()` and `caps()`) unless intentionally overriding it.
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        None
    }

    /// Splits this stream into independent read and write halves.
    fn into_halves(self) -> (Self::Read, Self::Write);
}

/// Type-erased pure stream handle used at the Core boundary.
pub struct BoxedStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    read: Box<dyn StreamRead>,
    write: Box<dyn StreamWrite>,
}

impl BoxedStream {
    /// Erases any [`IntoStreamHalves`] stream into a `BoxedStream`.
    #[must_use]
    pub fn from_stream<S: IntoStreamHalves>(stream: S) -> Self {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let pad_policy = stream.pad_policy();
        let (read, write) = stream.into_halves();
        Self {
            caps,
            source_tag,
            pad_policy,
            read: Box::new(read),
            write: Box::new(write),
        }
    }

    /// Constructs a `BoxedStream` directly from parts.
    #[must_use]
    pub fn from_parts(
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: Box<dyn StreamRead>,
        write: Box<dyn StreamWrite>,
    ) -> Self {
        Self {
            caps,
            source_tag,
            pad_policy: None,
            read,
            write,
        }
    }

    /// Attaches or clears an optional hop-local [`PadPolicy`] on this stream.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }
}

impl IntoStreamHalves for BoxedStream {
    type Read = Box<dyn StreamRead>;
    type Write = Box<dyn StreamWrite>;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl fmt::Debug for BoxedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxedStream")
            .field("caps", &self.caps)
            .field("has_pad_policy", &self.pad_policy.is_some())
            .finish_non_exhaustive()
    }
}

/// Pure outbound Stream transport carrier (Seam 1).
///
/// Uses Rust 2024 RPITIT with an associated `Stream` type so vertical transport wrappers
/// compose statically at compile time and erase once at the Core boundary.
pub trait StreamCarrier: Send + Sync + 'static {
    /// Stream type opened by this carrier.
    type Stream: IntoStreamHalves;

    /// Returns static/live capabilities for streams opened by this carrier.
    fn caps(&self) -> ChannelCaps;

    /// Opens an outbound stream to the carrier-specific opaque `locator`.
    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a;
}

impl<C: StreamCarrier + ?Sized> StreamCarrier for Arc<C> {
    type Stream = C::Stream;

    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a {
        (**self).dial_stream(locator)
    }
}

/// Pure inbound Stream transport listener (Seam 1).
pub trait StreamListener: Send + Sync + 'static {
    /// Accepted stream type.
    type Stream: IntoStreamHalves;

    /// Accepts the next inbound pure byte stream.
    fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_;
}

impl<L: StreamListener + ?Sized> StreamListener for Arc<L> {
    type Stream = L::Stream;

    fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_ {
        (**self).accept()
    }
}

/// Internal type-erased wrapper registered once at the Core boundary.
#[allow(dead_code)]
pub(crate) trait ErasedStreamCarrier: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn dial_stream<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}

impl<C: StreamCarrier> ErasedStreamCarrier for C {
    fn caps(&self) -> ChannelCaps {
        StreamCarrier::caps(self)
    }

    fn dial_stream<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let stream = StreamCarrier::dial_stream(self, locator).await?;
            Ok(BoxedStream::from_stream(stream))
        })
    }
}

// ---------------------------------------------------------------------------
// Datagram Plane Traits, TrySendError, Arc Blanket Impls, Zero-Alloc Helpers & Ingress Handle
// ---------------------------------------------------------------------------

/// Failure returned by [`DatagramLink::try_send`], returning ownership of the unsent
/// [`PacketBuf`] alongside the underlying [`CoreError`] cause so callers can retry or
/// recycle the buffer without cloning.
///
/// # Payload Restoration & `PartialEq` Semantics
///
/// On every [`DatagramLink::try_send`] failure, `packet.payload()`, `packet.headroom()`,
/// and `packet.tailroom()` are guaranteed to be restored to the exact values supplied by
/// the caller. Inactive bytes in headroom or tailroom outside `packet.payload()` are
/// **not** guaranteed to be zeroed or preserved identically after a mutating decorator
/// rolls back an attempted send. Because `TrySendError`'s derived [`PartialEq`] delegates
/// to [`PacketBuf::eq`] (which compares active payload bytes only, ignoring cursor offsets
/// and inactive headroom/tailroom residue), callers verifying cursor restoration across
/// mutating wrappers should assert `packet.headroom()` and `packet.tailroom()` directly
/// alongside `packet.payload()`.
///
/// # Transparent Error Chaining
///
/// [`fmt::Display`] delegates directly to `self.error`, and [`std::error::Error::source`]
/// delegates to `self.error.source()` rather than returning `Some(&self.error)`, avoiding
/// duplicate error printing in error-chain formatters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrySendError {
    /// Underlying failure cause (e.g., [`CoreError::WouldBlock`], [`CoreError::MtuTooSmall`],
    /// or a fatal carrier error).
    pub error: CoreError,
    /// Unsent [`PacketBuf`] returned to the caller with its active `payload()`,
    /// `headroom()`, and `tailroom()` restored.
    pub packet: PacketBuf,
}

impl TrySendError {
    /// Pairs a send failure `error` with the unsent `packet`.
    #[must_use]
    pub const fn new(error: CoreError, packet: PacketBuf) -> Self {
        Self { error, packet }
    }
}

impl fmt::Display for TrySendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for TrySendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl From<TrySendError> for CoreError {
    #[inline]
    fn from(err: TrySendError) -> Self {
        err.error
    }
}

/// Object-safe poll-based discrete datagram transport link (Seam 1).
///
/// Multiple circuits may share a single `DatagramLink` (deduplicated by [`Self::link_id`]).
pub trait DatagramLink: Send + Sync + 'static {
    /// Returns capabilities and live MTU watch for this link.
    fn caps(&self) -> ChannelCaps;

    /// Returns the link's current effective payload MTU in bytes.
    fn current_mtu(&self) -> u16 {
        self.caps().mtu()
    }

    /// Polls until the link can accept another outbound datagram via [`Self::try_send`].
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;

    /// Attempts to transmit `packet` without blocking.
    ///
    /// On failure, returns [`TrySendError`] carrying both the [`CoreError`] cause
    /// (e.g., [`CoreError::WouldBlock`] if the transmit queue is full, or
    /// [`CoreError::MtuTooSmall`] if the packet exceeds the link's live MTU) and the
    /// unsent [`PacketBuf`] so callers can retry idempotently or recycle the buffer via
    /// [`PacketBuf::reset`] with zero heap allocations.
    ///
    /// # Implementor Requirements
    ///
    /// 1. **Payload & Cursor Restoration:** On every `Err(TrySendError { error, packet })`,
    ///    the implementation **MUST** restore `packet.payload()`, `packet.headroom()`, and
    ///    `packet.tailroom()` to the exact values passed by the caller (undoing any in-place
    ///    header/tail framing or encryption). Inactive bytes in headroom/tailroom outside
    ///    `packet.payload()` are not guaranteed to be zeroed (note that `TrySendError::eq`
    ///    delegates to `PacketBuf::eq`).
    /// 2. **Mandatory `MtuTooSmall` Adjustment:** Vertical wrappers transforming capabilities
    ///    via [`ChannelCaps::with_overhead`] (`OVERHEAD`) and/or [`ChannelCaps::with_cap`]
    ///    (`CAP`) **MUST** transform any inner `CoreError::MtuTooSmall(m)` consistently with
    ///    their `caps()` composition order before propagating [`TrySendError`] upward:
    ///    - `inner.caps().with_overhead(OVERHEAD).with_cap(CAP)` transforms to
    ///      `CoreError::MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))`.
    ///    - `inner.caps().with_cap(CAP).with_overhead(OVERHEAD)` transforms to
    ///      `CoreError::MtuTooSmall(m.min(CAP).saturating_sub(OVERHEAD))`.
    /// 3. **Liveness / No Packet Stranding:** Because [`DatagramLink`] has no `poll_flush`,
    ///    an implementation **MUST NOT** absorb an inner [`CoreError::WouldBlock`] and return
    ///    `Ok(())` if delivering the buffered packet depends on a future caller
    ///    [`Self::poll_send_ready`] call. Absorbing `WouldBlock` and returning `Ok(())` is
    ///    permitted **ONLY** when an autonomous mechanism (e.g., a background flush task or
    ///    OS async TX submission queue) guarantees delivery or terminal failure without any
    ///    further caller `poll_send_ready()` calls; a zero-task wrapper **MUST** reverse any
    ///    in-place mutation (e.g., decrypt and strip framing) and propagate `Err(TrySendError)`.
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError>;

    /// Polls for the next inbound datagram.
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>>;

    /// Optional 16-byte peer source tag used to bind flood cookies (`[0; 16]` default).
    fn source_tag(&self) -> [u8; 16] {
        [0u8; 16]
    }

    /// Optional hop-local outer [`PadPolicy`] for this datagram link (`None` by default).
    ///
    /// Takes precedence over [`crate::ScopeBuilder::with_pad_policy`]. Vertical Seam 1
    /// datagram wrappers delegating to an inner link MUST forward `pad_policy(&self)`
    /// (just like `source_tag()` and `caps()`) unless intentionally overriding it.
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        None
    }

    /// Stable logical identifier deduplicating concurrent attachments of the same link.
    fn link_id(&self) -> LinkId;
}

impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L> {
    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn current_mtu(&self) -> u16 {
        (**self).current_mtu()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        (**self).poll_send_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        (**self).try_send(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        (**self).poll_recv(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        (**self).source_tag()
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        (**self).pad_policy()
    }

    fn link_id(&self) -> LinkId {
        (**self).link_id()
    }
}

/// Zero-allocation async convenience helpers for any [`DatagramLink`].
pub trait DatagramLinkExt: DatagramLink {
    /// Waits until the link reports transmit readiness.
    fn send_ready(&self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(move |cx| self.poll_send_ready(cx))
    }

    /// Waits until the link reports transmit readiness and transmits `packet`.
    fn send(
        &self,
        packet: PacketBuf,
    ) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        async move {
            self.send_ready().await?;
            self.try_send(packet).map_err(CoreError::from)
        }
    }

    /// Receives the next inbound datagram without per-packet future allocation.
    fn recv(&self) -> impl Future<Output = Result<PacketBuf, CoreError>> + Send + '_ {
        poll_fn(move |cx| self.poll_recv(cx))
    }
}

impl<L: DatagramLink + ?Sized> DatagramLinkExt for L {}

/// Pure outbound Datagram transport carrier (Seam 1).
pub trait DatagramCarrier: Send + Sync + 'static {
    /// Datagram link type opened by this carrier.
    type Link: DatagramLink;

    /// Returns static/live capabilities for links opened by this carrier.
    fn caps(&self) -> ChannelCaps;

    /// Opens or returns a shared outbound datagram link to `locator`.
    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a;
}

impl<C: DatagramCarrier + ?Sized> DatagramCarrier for Arc<C> {
    type Link = C::Link;

    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a {
        (**self).open_link(locator)
    }
}

/// Pure inbound Datagram transport listener (Seam 1).
pub trait DatagramListener: Send + Sync + 'static {
    /// Accepted datagram link type.
    type Link: DatagramLink;

    /// Accepts the next inbound datagram link.
    fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_;
}

impl<L: DatagramListener + ?Sized> DatagramListener for Arc<L> {
    type Link = L::Link;

    fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_ {
        (**self).accept_link()
    }
}

/// Internal type-erased wrapper registered once at the Core boundary.
#[allow(dead_code)]
pub(crate) trait ErasedDatagramCarrier: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
}

impl<C: DatagramCarrier> ErasedDatagramCarrier for C {
    fn caps(&self) -> ChannelCaps {
        DatagramCarrier::caps(self)
    }

    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let link = DatagramCarrier::open_link(self, locator).await?;
            Ok(Arc::new(link) as Arc<dyn DatagramLink>)
        })
    }
}

/// Admission lifecycle state observed on an attached inbound `DatagramPort` (Spec §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramAdmission {
    /// No complete setup flight has entered admission on this link yet.
    Idle,
    /// At least one setup attempt is currently in flight (and none has been admitted yet).
    Pending,
    /// Sticky terminal state: at least one transit or destination circuit was admitted.
    Admitted,
    /// All prior setup attempts dropped before admission; subsequent attempts may still succeed.
    Rejected,
}

/// Shared lock-free admission tracker owned by a `DatagramPort` and observed by [`DatagramIngress`].
#[allow(dead_code)]
pub(crate) struct AdmissionTracker {
    admitted: AtomicBool,
    rejected: AtomicBool,
    in_flight: AtomicUsize,
}

#[allow(dead_code)]
impl AdmissionTracker {
    pub fn new() -> Self {
        Self {
            admitted: AtomicBool::new(false),
            rejected: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
        }
    }

    pub fn status(&self) -> DatagramAdmission {
        if self.admitted.load(Ordering::Acquire) {
            DatagramAdmission::Admitted
        } else if self.in_flight.load(Ordering::Acquire) > 0 {
            DatagramAdmission::Pending
        } else if self.rejected.load(Ordering::Acquire) {
            DatagramAdmission::Rejected
        } else {
            DatagramAdmission::Idle
        }
    }

    pub fn begin_attempt(self: &Arc<Self>) -> AdmissionAttempt {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        AdmissionAttempt {
            tracker: Arc::clone(self),
            admitted: false,
        }
    }

    pub fn mark_admitted(&self) {
        self.admitted.store(true, Ordering::Release);
    }
}

/// RAII guard for one in-flight inbound datagram setup attempt.
#[allow(dead_code)]
pub(crate) struct AdmissionAttempt {
    tracker: Arc<AdmissionTracker>,
    admitted: bool,
}

#[allow(dead_code)]
impl AdmissionAttempt {
    /// Marks the link permanently [`DatagramAdmission::Admitted`].
    pub fn mark_admitted(&mut self) {
        self.admitted = true;
        self.tracker.mark_admitted();
    }
}

impl Drop for AdmissionAttempt {
    fn drop(&mut self) {
        if !self.admitted && !self.tracker.admitted.load(Ordering::Acquire) {
            self.tracker.rejected.store(true, Ordering::Release);
        }
        self.tracker.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Layer-1 detachment callback implemented by Layer 4 (`engine::datagram::port`) to avoid
/// upward module imports and prevent `Arc` reference cycles.
pub(crate) trait IngressDetacher: Send + Sync + 'static {
    fn detach(&self);
}

/// Lifecycle handle returned when attaching a [`DatagramLink`] via `ScopeInstance::attach_datagram`
/// or `Node::attach_datagram` (Spec §6.2).
///
/// Observing [`DatagramAdmission::Rejected`] takes no automatic action inside Core and never closes
/// the underlying link; embedding hosts decide whether to retain or drop rejected links.
#[derive(Clone)]
pub struct DatagramIngress {
    tracker: Arc<AdmissionTracker>,
    closed_rx: WatchReceiver<Option<CoreError>>,
    detacher: Arc<dyn IngressDetacher>,
}

#[allow(dead_code)]
impl DatagramIngress {
    pub(crate) fn new(
        tracker: Arc<AdmissionTracker>,
        closed_rx: WatchReceiver<Option<CoreError>>,
        detacher: Arc<dyn IngressDetacher>,
    ) -> Self {
        Self {
            tracker,
            closed_rx,
            detacher,
        }
    }

    /// Returns the current [`DatagramAdmission`] status without blocking.
    #[must_use]
    pub fn admission(&self) -> DatagramAdmission {
        self.tracker.status()
    }

    /// Detaches the inbound attachment associated with this [`DatagramIngress`] handle.
    ///
    /// - For a handle returned by [`crate::ScopeInstance::attach_datagram`], removes only that
    ///   scope's inbound ownership on the underlying `DatagramPort` (even if the scope was
    ///   subsequently mounted onto a [`crate::Node`]).
    /// - For a handle returned by [`crate::Node::attach_datagram`], clears node-wide inbound
    ///   ownership (`node_wide`) without disturbing explicit per-scope attachments.
    ///
    /// **Generation-scoped idempotency:** Detachment is scoped to the specific attachment
    /// generation created when this handle was returned. Calling `detach()` multiple times—or
    /// calling `detach()` on a stale handle after the same owner later detached and re-attached
    /// on a still-running shared port—is a strict no-op and never disturbs the newer attachment.
    /// (Duplicate active `attach_datagram` calls while the owner is already attached share the
    /// same attachment generation, preserving set semantics.)
    ///
    /// **Idle retirement vs. shared-port [`Self::closed`] semantics:**
    /// - If no inbound owners remain and no active circuits or cookie-retry holds exist on the
    ///   port (`outbound_refs == 0`), the `DatagramPort` retires cleanly: its `max_datagram_ports`
    ///   permit is released immediately for unrelated [`crate::LinkId`]s, its 60-second CID wrap
    ///   quarantine history is preserved under `LinkId`, its receive pump is woken to exit cleanly,
    ///   and [`Self::closed`] resolves with [`CoreError::Closed`] once the pump has exited and
    ///   dropped its `Arc<dyn DatagramLink>`.
    /// - If other inbound owners or active circuits (`outbound_refs > 0`) remain on the shared
    ///   port, inbound setups for the detached owner stop immediately while active circuits
    ///   continue uninterrupted. In this shared-port case, [`Self::closed`] does **not** resolve
    ///   until the underlying `DatagramPort` itself stops running (once all remaining inbound
    ///   owners detach and the final active circuit finishes, or the link fails with a carrier
    ///   error).
    ///
    /// **Same-tick re-attachment (`CoreError::Busy`):** When detachment initiates port retirement,
    /// attempting to re-attach the **exact same** [`crate::LinkId`]—either inbound via
    /// `attach_datagram` or outbound via [`DatagramCarrier::open_link`] / dialing—before the woken
    /// receive pump has finished exiting returns [`CoreError::Busy`] to uphold the single-pump
    /// invariant (never two concurrent `poll_recv` calls on one `LinkId`). Once [`Self::closed`]
    /// resolves, the pump has exited and re-attaching the same `LinkId` succeeds immediately and
    /// inherits its 60-second CID quarantine history.
    ///
    /// Non-blocking; safe to call multiple times or after port closure.
    pub fn detach(&self) {
        self.detacher.detach();
    }

    /// Resolves with the terminal [`CoreError`] once the attached `DatagramPort` stops running.
    pub async fn closed(&self) -> CoreError {
        let mut rx = self.closed_rx.clone();
        loop {
            if let Some(err) = rx.borrow_cloned() {
                return err;
            }
            if !rx.changed().await {
                return rx.borrow_cloned().unwrap_or(CoreError::Closed);
            }
        }
    }
}

impl fmt::Debug for DatagramIngress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramIngress")
            .field("admission", &self.admission())
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::runtime::TaskSpawner;
    use crate::testing::TestSpawner;

    #[test]
    fn mtu_watch_composition_and_spurious_suppression() {
        let spawner = TestSpawner::new();
        let (tx, base) = MtuWatch::channel(1500);
        // Apply cap(1400) THEN overhead(12) => effective = min(raw, 1400) - 12 = min(raw - 12, 1388).
        let mut wrapped = base.with_cap(1400).with_overhead(12);
        assert_eq!(wrapped.current(), 1388);

        // Changing 1500 -> 1450 stays above cap(1400), so transformed MTU is still 1388 -> suppressed!
        let mut w_clone = wrapped.clone();
        let (done_tx, done_rx) = Watch::new(None::<Option<u16>>);
        spawner.spawn(Box::pin(async move {
            let v = w_clone.changed().await;
            done_tx.send(Some(v));
        }));
        spawner.drive_until_idle();
        assert_eq!(done_rx.borrow_cloned(), None);

        tx.set(1450);
        spawner.drive_until_idle();
        // Still waiting because 1450 -> 1388 == seen!
        assert_eq!(done_rx.borrow_cloned(), None);

        // Dropping to 1300 -> 1288 != 1388 wakes the watcher!
        tx.set(1300);
        spawner.drive_until_idle();
        assert_eq!(done_rx.borrow_cloned(), Some(Some(1288)));
        assert_eq!(wrapped.current(), 1288);

        // clamp_seen suppresses identical update, allows recovery.
        wrapped.clamp_seen(1200);
        tx.set(1212); // 1212 - 12 = 1200 == seen
        let mut w2 = wrapped.clone();
        let (d2_tx, d2_rx) = Watch::new(None::<Option<u16>>);
        spawner.spawn(Box::pin(async move {
            d2_tx.send(Some(w2.changed().await));
        }));
        spawner.drive_until_idle();
        assert_eq!(d2_rx.borrow_cloned(), None);

        tx.set(1262); // 1262 - 12 = 1250 != 1200
        spawner.drive_until_idle();
        assert_eq!(d2_rx.borrow_cloned(), Some(Some(1250)));

        // Fixed watch returns None immediately.
        let mut fixed = MtuWatch::fixed(1232);
        assert_eq!(spawner.try_block_on(fixed.changed()), Some(None));
    }

    #[test]
    fn mtu_watch_sample_synchronizes_baseline_on_1100_1400_1100_drop() {
        let spawner = TestSpawner::new();

        // Exact L03-08 scenario: create at 1100, publish 1400, sample 1400 at startup
        // (against floor 1152), then drop back to 1100 before polling changed().
        let (tx, mut watch) = MtuWatch::channel(1100);
        tx.set(1400);
        assert_eq!(watch.sample(), 1400);

        // Drop back to original 1100 BEFORE changed() is polled -> MUST NOT be suppressed!
        tx.set(1100);
        assert_eq!(spawner.try_block_on(watch.changed()), Some(Some(1100)));

        // Verify with composed overhead/cap wrapper too.
        let (tx2, base2) = MtuWatch::channel(1120);
        tx2.set(1420);
        let mut wrapped = base2.with_overhead(20); // initialized at 1400
        assert_eq!(wrapped.sample(), 1400);
        tx2.set(1120); // effective 1100
        assert_eq!(spawner.try_block_on(wrapped.changed()), Some(Some(1100)));
    }

    #[test]
    fn datagram_admission_state_machine_transitions() {
        struct NoopDetacher;
        impl IngressDetacher for NoopDetacher {
            fn detach(&self) {}
        }

        let tracker = Arc::new(AdmissionTracker::new());
        let (close_tx, close_rx) = Watch::new(None);
        let ingress = DatagramIngress::new(Arc::clone(&tracker), close_rx, Arc::new(NoopDetacher));

        assert_eq!(ingress.admission(), DatagramAdmission::Idle);
        let attempt1 = tracker.begin_attempt();
        assert_eq!(ingress.admission(), DatagramAdmission::Pending);
        drop(attempt1);
        assert_eq!(ingress.admission(), DatagramAdmission::Rejected);

        // Subsequent attempt transitions Rejected -> Pending -> Admitted (sticky!).
        let mut attempt2 = tracker.begin_attempt();
        assert_eq!(ingress.admission(), DatagramAdmission::Pending);
        attempt2.mark_admitted();
        assert_eq!(ingress.admission(), DatagramAdmission::Admitted);
        drop(attempt2);
        assert_eq!(ingress.admission(), DatagramAdmission::Admitted);

        // Failed subsequent attempt does not clear sticky Admitted.
        let attempt3 = tracker.begin_attempt();
        assert_eq!(ingress.admission(), DatagramAdmission::Admitted);
        drop(attempt3);
        assert_eq!(ingress.admission(), DatagramAdmission::Admitted);

        let spawner = TestSpawner::new();
        close_tx.send(Some(CoreError::UnexpectedEof));
        assert_eq!(
            spawner.try_block_on(ingress.closed()),
            Some(CoreError::UnexpectedEof)
        );
    }

    #[test]
    fn try_send_error_display_source_from_and_sensitive_preservation() {
        use std::error::Error as StdError;

        // Leaf cause: transparent Display and source() == None (no double-printing).
        let leaf_pkt = PacketBuf::from_payload(b"leaf-payload");
        let leaf_err = TrySendError::new(CoreError::WouldBlock, leaf_pkt);
        assert_eq!(leaf_err.to_string(), CoreError::WouldBlock.to_string());
        assert!(leaf_err.source().is_none());

        let mtu_err = TrySendError::new(CoreError::MtuTooSmall(1232), PacketBuf::from_payload(b"m"));
        assert_eq!(mtu_err.to_string(), CoreError::MtuTooSmall(1232).to_string());
        assert!(mtu_err.source().is_none());
        let converted: CoreError = mtu_err.into();
        assert_eq!(converted, CoreError::MtuTooSmall(1232));

        // Nested cause: transparent Display and source() delegates to inner error (2-level chain).
        let cred_cause = CoreError::credential(CoreError::Timeout);
        let cred_err = TrySendError::new(cred_cause.clone(), PacketBuf::from_payload(b"cred"));
        assert_eq!(cred_err.to_string(), cred_cause.to_string());
        let cred_src = cred_err
            .source()
            .expect("nested Credential cause must expose inner source");
        assert_eq!(cred_src.to_string(), CoreError::Timeout.to_string());
        assert!(cred_src.source().is_none());

        let hop_cause = CoreError::hop_rejected(1, CoreError::Denied);
        let hop_err = TrySendError::new(hop_cause.clone(), PacketBuf::from_payload(b"hop"));
        assert_eq!(hop_err.to_string(), hop_cause.to_string());
        let hop_src = hop_err
            .source()
            .expect("nested HopRejected cause must expose inner source");
        assert_eq!(hop_src.to_string(), CoreError::Denied.to_string());
        assert!(hop_src.source().is_none());

        // Sensitive PacketBuf inside TrySendError preserves sensitivity and wipes on reset/drop.
        let mut sens = PacketBuf::from_payload(b"secret-try-send-payload");
        sens.mark_payload_sensitive();
        let mut sens_err = TrySendError::new(CoreError::WouldBlock, sens);
        assert!(sens_err.packet.is_sensitive());
        // Partial moves work because TrySendError has no custom Drop.
        let mut recovered = sens_err.packet;
        assert_eq!(sens_err.error, CoreError::WouldBlock);
        assert!(recovered.is_sensitive());
        assert_eq!(recovered.clone().into_vec(), Err(CoreError::InvalidParameter));
        recovered.reset();
        assert!(!recovered.is_sensitive());
        assert!(recovered.raw_backing_bytes().iter().all(|&b| b == 0));

        // Direct drop via CoreError::from compiles and runs PacketBuf::drop cleanly.
        let mut drop_sens = PacketBuf::from_payload(b"drop-on-from");
        drop_sens.mark_payload_sensitive();
        sens_err.packet = drop_sens;
        assert_eq!(CoreError::from(sens_err), CoreError::WouldBlock);
    }

    #[test]
    fn blanket_arc_seam1_non_clone_carriers_listeners_and_static_decorator() {
        use crate::testing::{MemoryDatagramPair, MemoryStreamPair};

        // Strictly non-Clone Stream and Datagram carriers & listeners.
        struct NonCloneStreamCarrier {
            caps: ChannelCaps,
            dials: AtomicUsize,
        }
        impl StreamCarrier for NonCloneStreamCarrier {
            type Stream = crate::testing::MemoryStream;
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
                self.dials.fetch_add(1, Ordering::SeqCst);
                Ok(MemoryStreamPair::pair(4096).a)
            }
        }

        struct NonCloneStreamListener {
            accepts: AtomicUsize,
        }
        impl StreamListener for NonCloneStreamListener {
            type Stream = crate::testing::MemoryStream;
            async fn accept(&self) -> Result<Self::Stream, CoreError> {
                self.accepts.fetch_add(1, Ordering::SeqCst);
                Ok(MemoryStreamPair::pair(4096).b)
            }
        }

        struct NonCloneDatagramCarrier {
            caps: ChannelCaps,
            opens: AtomicUsize,
        }
        impl DatagramCarrier for NonCloneDatagramCarrier {
            type Link = Arc<crate::testing::MemoryDatagramLink>;
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
                self.opens.fetch_add(1, Ordering::SeqCst);
                Ok(MemoryDatagramPair::pair(1400).a)
            }
        }

        struct NonCloneDatagramListener {
            accepts: AtomicUsize,
        }
        impl DatagramListener for NonCloneDatagramListener {
            type Link = Arc<crate::testing::MemoryDatagramLink>;
            async fn accept_link(&self) -> Result<Self::Link, CoreError> {
                self.accepts.fetch_add(1, Ordering::SeqCst);
                Ok(MemoryDatagramPair::pair(1400).b)
            }
        }

        // Generic static decorator composing over Arc<NonClone*Carrier>.
        struct DummyWrap<C>(C);
        impl<C: StreamCarrier> StreamCarrier for DummyWrap<C> {
            type Stream = C::Stream;
            fn caps(&self) -> ChannelCaps {
                self.0.caps().with_overhead(8)
            }
            fn dial_stream<'a>(
                &'a self,
                locator: &'a [u8],
            ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a {
                self.0.dial_stream(locator)
            }
        }
        impl<C: DatagramCarrier> DatagramCarrier for DummyWrap<C> {
            type Link = C::Link;
            fn caps(&self) -> ChannelCaps {
                self.0.caps().with_overhead(12)
            }
            fn open_link<'a>(
                &'a self,
                locator: &'a [u8],
            ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a {
                self.0.open_link(locator)
            }
        }

        let spawner = TestSpawner::new();

        let st_c = Arc::new(NonCloneStreamCarrier {
            caps: ChannelCaps::fixed(4096, true),
            dials: AtomicUsize::new(0),
        });
        let st_wrap_1 = DummyWrap(Arc::clone(&st_c));
        let st_wrap_2 = DummyWrap(Arc::clone(&st_c));
        assert_eq!(StreamCarrier::caps(&st_wrap_1).mtu(), 4088);
        assert_eq!(StreamCarrier::caps(&st_wrap_2).mtu(), 4088);
        let _ = spawner
            .try_block_on(StreamCarrier::dial_stream(&st_c, b"a"))
            .unwrap()
            .unwrap();
        let _ = spawner
            .try_block_on(StreamCarrier::dial_stream(&st_wrap_1, b"b"))
            .unwrap()
            .unwrap();
        assert_eq!(st_c.dials.load(Ordering::SeqCst), 2);

        let st_l = Arc::new(NonCloneStreamListener {
            accepts: AtomicUsize::new(0),
        });
        let st_l_ref = Arc::clone(&st_l);
        let _ = spawner.try_block_on(st_l_ref.accept()).unwrap().unwrap();
        assert_eq!(st_l.accepts.load(Ordering::SeqCst), 1);

        let dg_c = Arc::new(NonCloneDatagramCarrier {
            caps: ChannelCaps::fixed(1400, false),
            opens: AtomicUsize::new(0),
        });
        let dg_wrap = DummyWrap(Arc::clone(&dg_c));
        assert_eq!(DatagramCarrier::caps(&dg_wrap).mtu(), 1388);
        let _ = spawner
            .try_block_on(DatagramCarrier::open_link(&dg_c, b"a"))
            .unwrap()
            .unwrap();
        let _ = spawner
            .try_block_on(DatagramCarrier::open_link(&dg_wrap, b"b"))
            .unwrap()
            .unwrap();
        assert_eq!(dg_c.opens.load(Ordering::SeqCst), 2);

        let dg_l = Arc::new(NonCloneDatagramListener {
            accepts: AtomicUsize::new(0),
        });
        let dg_l_ref = Arc::clone(&dg_l);
        let _ = spawner.try_block_on(dg_l_ref.accept_link()).unwrap().unwrap();
        assert_eq!(dg_l.accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn regression_cf01_channel_caps_dynamic_and_mtu_watch_sync_cursor() {
        let spawner = TestSpawner::new();

        // Case 1: `ChannelCaps::dynamic` constructed from a pre-advanced `MtuWatch` (1232 -> 1400).
        let (tx1, pre_advanced) = MtuWatch::channel(1232);
        tx1.set(1400);
        let caps1 = ChannelCaps::dynamic(1400, false, pre_advanced);
        assert_eq!(caps1.mtu(), 1400);

        // Must NOT fire spuriously while MTU stays at 1400.
        let mut w1_stay = caps1.mtu_watch();
        assert_eq!(spawner.try_block_on(w1_stay.changed()), None);

        // Dropping 1400 -> 1232 BEFORE polling `changed()` MUST resolve `Some(1232)`.
        let mut w1_drop = caps1.mtu_watch();
        tx1.set(1232);
        assert_eq!(spawner.try_block_on(w1_drop.changed()), Some(Some(1232)));
        assert_eq!(spawner.try_block_on(w1_stay.changed()), Some(Some(1232)));

        // Case 2: Existing `ChannelCaps` constructed at 1232, then PMTU moves 1232 -> 1400.
        let (tx2, watch2) = MtuWatch::channel(1232);
        let caps2 = ChannelCaps::dynamic(1232, false, watch2);
        tx2.set(1400);
        let caps2_cloned = caps2.clone();
        assert_eq!(caps2_cloned.mtu(), 1400);

        // Consumer calling `caps.mtu_watch()` at 1400 must NOT get a spurious wakeup while at 1400.
        let mut w2_stay = caps2_cloned.mtu_watch();
        assert_eq!(spawner.try_block_on(w2_stay.changed()), None);

        // Dropping 1400 -> 1232 BEFORE polling `changed()` MUST NOT be suppressed!
        let mut w2_drop = caps2_cloned.mtu_watch();
        tx2.set(1232);
        assert_eq!(spawner.try_block_on(w2_drop.changed()), Some(Some(1232)));
        assert_eq!(spawner.try_block_on(w2_stay.changed()), Some(Some(1232)));
    }
}
