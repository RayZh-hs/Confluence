//! Runtime-agnostic bounded async queues and bidirectional in-memory byte pipes.
//!
//! Both [`BoundedPacketQueue`] and [`ByteRingPipe`] are 100% safe (`#![forbid(unsafe_code)]`),
//! executor-agnostic, and wake parked tasks strictly outside their internal locks using fixed
//! stack-allocated batches with sequence cutoffs so:
//!
//! - waiter storage never reallocates via `mem::take`;
//! - state transitions wake **all** registered waiters (preventing cancelled-waiter starvation);
//! - re-entrant wakers that re-register synchronously during `Waker::wake()` cannot trigger an
//!   unbounded drain loop.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, StreamRead, StreamWrite, TrySendError,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::{CoreError, PacketBuf};

const WAKE_BATCH_SIZE: usize = 16;

#[inline]
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Stack-Batched Sequence-Bounded Waiter Queue (Zero `mem::take` Realloc)
// ---------------------------------------------------------------------------

struct WaiterEntry {
    seq: u64,
    waker: Waker,
}

#[derive(Default)]
struct WaiterQueue {
    entries: VecDeque<WaiterEntry>,
    next_seq: u64,
}

type WakeBatch = ([Option<Waker>; WAKE_BATCH_SIZE], usize);

impl WaiterQueue {
    fn register(&mut self, waker: &Waker) {
        for entry in &mut self.entries {
            if entry.waker.will_wake(waker) {
                entry.waker.clone_from(waker);
                return;
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.push_back(WaiterEntry {
            seq,
            waker: waker.clone(),
        });
    }

    fn begin_drain(&mut self) -> Option<(u64, usize, WakeBatch)> {
        let mut remaining = self.entries.len();
        if remaining == 0 {
            return None;
        }
        let cutoff = self.next_seq;
        let batch = self.pop_batch_before(cutoff, &mut remaining);
        Some((cutoff, remaining, batch))
    }

    fn pop_batch_before(&mut self, cutoff: u64, remaining: &mut usize) -> WakeBatch {
        let mut batch: [Option<Waker>; WAKE_BATCH_SIZE] = [const { None }; WAKE_BATCH_SIZE];
        let mut count = 0usize;
        while count < WAKE_BATCH_SIZE && *remaining > 0 {
            let Some(front) = self.entries.front() else {
                break;
            };
            // Strictly registered prior to `cutoff` (wrapping-safe signed distance).
            if (front.seq.wrapping_sub(cutoff) as i64) >= 0 {
                break;
            }
            if let Some(entry) = self.entries.pop_front() {
                batch[count] = Some(entry.waker);
                count += 1;
                *remaining -= 1;
            }
        }
        (batch, count)
    }
}

fn wake_batch((mut batch, count): WakeBatch) {
    for slot in batch.iter_mut().take(count) {
        if let Some(waker) = slot.take() {
            waker.wake();
        }
    }
}

fn finish_wake_drain<S>(
    mutex: &Mutex<S>,
    initial: Option<(u64, usize, WakeBatch)>,
    mut select_queue: impl FnMut(&mut S) -> &mut WaiterQueue,
) {
    let Some((cutoff, mut remaining, first_batch)) = initial else {
        return;
    };
    wake_batch(first_batch);

    while remaining > 0 {
        let next_batch = {
            let mut state = lock_unpoisoned(mutex);
            select_queue(&mut state).pop_batch_before(cutoff, &mut remaining)
        };
        if next_batch.1 == 0 {
            break;
        }
        wake_batch(next_batch);
    }
}

// ---------------------------------------------------------------------------
// BoundedPacketQueue
// ---------------------------------------------------------------------------

struct PacketQueueState {
    buf: VecDeque<PacketBuf>,
    capacity: usize,
    closed: bool,
    close_error: CoreError,
    push_waiters: WaiterQueue,
    pop_waiters: WaiterQueue,
}

/// Zero-`unsafe` bounded FIFO [`PacketBuf`] queue with `&self` poll-based async operations.
///
/// Designed for `DatagramLink::poll_send_ready` / `try_send` / `poll_recv` implementations and
/// local datagram bridges:
///
/// - [`Self::try_push`] returns unsent [`PacketBuf`] ownership inside [`TrySendError`] on full
///   (`CoreError::WouldBlock`) or closed queues with zero cloning.
/// - [`Self::close`] performs a graceful close: new pushes fail immediately while [`Self::poll_pop`]
///   drains all previously queued packets in FIFO order before surfacing the terminal error.
/// - [`Self::close_discard`] discards all queued packets immediately (dropping them outside the
///   lock) so subsequent [`Self::poll_pop`] calls return the terminal error right away.
/// - State transitions wake all registered waiters outside the mutex using stack-allocated batches
///   with sequence cutoffs (zero `mem::take` waiter reallocation, bounded against re-entrant
///   wakers).
pub struct BoundedPacketQueue {
    state: Mutex<PacketQueueState>,
}

impl BoundedPacketQueue {
    /// Creates a new `BoundedPacketQueue` holding at most `capacity` packets (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            state: Mutex::new(PacketQueueState {
                buf: VecDeque::with_capacity(capacity),
                capacity,
                closed: false,
                close_error: CoreError::Closed,
                push_waiters: WaiterQueue::default(),
                pop_waiters: WaiterQueue::default(),
            }),
        }
    }

    /// Returns the maximum number of buffered packets permitted in this queue.
    #[must_use]
    pub fn capacity(&self) -> usize {
        lock_unpoisoned(&self.state).capacity
    }

    /// Returns the current number of buffered packets.
    #[must_use]
    pub fn len(&self) -> usize {
        lock_unpoisoned(&self.state).buf.len()
    }

    /// Returns `true` if no packets are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        lock_unpoisoned(&self.state).buf.is_empty()
    }

    /// Returns `true` if [`Self::close`] or [`Self::close_discard`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        lock_unpoisoned(&self.state).closed
    }

    /// Polls until the queue has capacity for at least one packet or is closed.
    pub fn poll_push_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let mut state = lock_unpoisoned(&self.state);
        if state.closed {
            return Poll::Ready(Err(state.close_error.clone()));
        }
        if state.buf.len() < state.capacity {
            return Poll::Ready(Ok(()));
        }
        state.push_waiters.register(cx.waker());
        Poll::Pending
    }

    /// Attempts to enqueue `packet` without blocking.
    ///
    /// Returns `Err(TrySendError { error: CoreError::WouldBlock, packet })` if the queue is full
    /// or `Err(TrySendError { error: close_error, packet })` if the queue is closed, returning
    /// `packet` untouched.
    pub fn try_push(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        let pop_drain = {
            let mut state = lock_unpoisoned(&self.state);
            if state.closed {
                return Err(TrySendError::new(state.close_error.clone(), packet));
            }
            if state.buf.len() >= state.capacity {
                return Err(TrySendError::new(CoreError::WouldBlock, packet));
            }
            state.buf.push_back(packet);
            state.pop_waiters.begin_drain()
        };
        finish_wake_drain(&self.state, pop_drain, |s| &mut s.pop_waiters);
        Ok(())
    }

    /// Polls for the next buffered packet in FIFO order.
    ///
    /// After [`Self::close`], continues yielding all previously queued packets in FIFO order
    /// before returning the terminal close error.
    pub fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        let (result, push_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(packet) = state.buf.pop_front() {
                let drain = state.push_waiters.begin_drain();
                (Poll::Ready(Ok(packet)), drain)
            } else if state.closed {
                (Poll::Ready(Err(state.close_error.clone())), None)
            } else {
                state.pop_waiters.register(cx.waker());
                (Poll::Pending, None)
            }
        };
        finish_wake_drain(&self.state, push_drain, |s| &mut s.push_waiters);
        result
    }

    /// Attempts to dequeue the next packet without blocking.
    ///
    /// Returns `Err(CoreError::WouldBlock)` when the queue is open and empty, or the terminal
    /// close error once closed and fully drained.
    pub fn try_pop(&self) -> Result<PacketBuf, CoreError> {
        let (result, push_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(packet) = state.buf.pop_front() {
                let drain = state.push_waiters.begin_drain();
                (Ok(packet), drain)
            } else if state.closed {
                (Err(state.close_error.clone()), None)
            } else {
                (Err(CoreError::WouldBlock), None)
            }
        };
        finish_wake_drain(&self.state, push_drain, |s| &mut s.push_waiters);
        result
    }

    /// Async convenience helper waiting until [`Self::poll_push_ready`] completes.
    pub fn push_ready(&self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(|cx| self.poll_push_ready(cx))
    }

    /// Async convenience helper waiting for capacity and pushing `packet`, retrying automatically
    /// if a concurrent producer takes the freed slot between readiness and [`Self::try_push`].
    pub async fn push(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        loop {
            if let Err(err) = self.push_ready().await {
                return Err(TrySendError::new(err, packet));
            }
            match self.try_push(packet) {
                Ok(()) => return Ok(()),
                Err(TrySendError {
                    error: CoreError::WouldBlock,
                    packet: returned,
                }) => {
                    packet = returned;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Async convenience helper waiting for [`Self::poll_pop`].
    pub fn pop(&self) -> impl Future<Output = Result<PacketBuf, CoreError>> + Send + '_ {
        poll_fn(|cx| self.poll_pop(cx))
    }

    /// Gracefully closes the queue with [`CoreError::Closed`], allowing consumers to drain any
    /// already-queued packets in FIFO order.
    pub fn close(&self) {
        self.close_with_error(CoreError::Closed);
    }

    /// Gracefully closes the queue with `err`, preserving already-queued packets for FIFO drain.
    ///
    /// If the queue was already closed, preserves the previously recorded terminal error while
    /// still ensuring any waiting tasks are woken.
    pub fn close_with_error(&self, err: CoreError) {
        let (push_drain, pop_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if !state.closed {
                state.closed = true;
                state.close_error = err;
            }
            (
                state.push_waiters.begin_drain(),
                state.pop_waiters.begin_drain(),
            )
        };
        finish_wake_drain(&self.state, push_drain, |s| &mut s.push_waiters);
        finish_wake_drain(&self.state, pop_drain, |s| &mut s.pop_waiters);
    }

    /// Immediately closes the queue with [`CoreError::Closed`] and discards all buffered packets.
    pub fn close_discard(&self) {
        self.close_discard_with_error(CoreError::Closed);
    }

    /// Immediately closes the queue with `err` and discards all buffered packets (dropping them
    /// outside the internal mutex).
    pub fn close_discard_with_error(&self, err: CoreError) {
        let (discarded, push_drain, pop_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if !state.closed {
                state.closed = true;
                state.close_error = err;
            }
            // Queue is permanently closed; moving the buffer out releases backing memory and drops
            // packets (including sensitive zeroization) outside the lock.
            let discarded = core::mem::take(&mut state.buf);
            (
                discarded,
                state.push_waiters.begin_drain(),
                state.pop_waiters.begin_drain(),
            )
        };
        drop(discarded);
        finish_wake_drain(&self.state, push_drain, |s| &mut s.push_waiters);
        finish_wake_drain(&self.state, pop_drain, |s| &mut s.pop_waiters);
    }
}

impl fmt::Debug for BoundedPacketQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.state);
        f.debug_struct("BoundedPacketQueue")
            .field("len", &state.buf.len())
            .field("capacity", &state.capacity)
            .field("closed", &state.closed)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// ByteRingPipe (Bidirectional Bounded Stream Pair)
// ---------------------------------------------------------------------------

struct ByteRingState {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
    write_shutdown: bool,
    read_dropped: bool,
    reset_error: Option<CoreError>,
    read_waiters: WaiterQueue,
    write_waiters: WaiterQueue,
}

impl ByteRingState {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            buf: vec![0u8; capacity].into_boxed_slice(),
            head: 0,
            len: 0,
            write_shutdown: false,
            read_dropped: false,
            reset_error: None,
            read_waiters: WaiterQueue::default(),
            write_waiters: WaiterQueue::default(),
        }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn free_space(&self) -> usize {
        self.capacity() - self.len
    }

    fn write_bytes(&mut self, src: &[u8]) -> usize {
        let to_write = src.len().min(self.free_space());
        if to_write == 0 {
            return 0;
        }
        let cap = self.capacity();
        let tail = (self.head + self.len) % cap;
        let first = to_write.min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        let second = to_write - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&src[first..to_write]);
        }
        self.len += to_write;
        to_write
    }

    fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        let to_read = dst.len().min(self.len);
        if to_read == 0 {
            return 0;
        }
        let cap = self.capacity();
        let first = to_read.min(cap - self.head);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = to_read - first;
        if second > 0 {
            dst[first..to_read].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + to_read) % cap;
        self.len -= to_read;
        if self.len == 0 {
            self.head = 0;
        }
        to_read
    }
}

struct ByteRing {
    state: Mutex<ByteRingState>,
}

impl ByteRing {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ByteRingState::new(capacity)),
        })
    }

    fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize, CoreError>> {
        let (result, write_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(ref err) = state.reset_error {
                (Poll::Ready(Err(err.clone())), None)
            } else if buf.is_empty() {
                (Poll::Ready(Ok(0)), None)
            } else if state.len > 0 {
                let n = state.read_bytes(buf);
                let drain = state.write_waiters.begin_drain();
                (Poll::Ready(Ok(n)), drain)
            } else if state.write_shutdown {
                (Poll::Ready(Ok(0)), None)
            } else {
                state.read_waiters.register(cx.waker());
                (Poll::Pending, None)
            }
        };
        finish_wake_drain(&self.state, write_drain, |s| &mut s.write_waiters);
        result
    }

    fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize, CoreError>> {
        let (result, read_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(ref err) = state.reset_error {
                (Poll::Ready(Err(err.clone())), None)
            } else if state.write_shutdown || state.read_dropped {
                (Poll::Ready(Err(CoreError::Closed)), None)
            } else if buf.is_empty() {
                (Poll::Ready(Ok(0)), None)
            } else if state.free_space() == 0 {
                state.write_waiters.register(cx.waker());
                (Poll::Pending, None)
            } else {
                let n = state.write_bytes(buf);
                let drain = state.read_waiters.begin_drain();
                (Poll::Ready(Ok(n)), drain)
            }
        };
        finish_wake_drain(&self.state, read_drain, |s| &mut s.read_waiters);
        result
    }

    fn poll_flush(&self) -> Poll<Result<(), CoreError>> {
        let state = lock_unpoisoned(&self.state);
        if let Some(ref err) = state.reset_error {
            return Poll::Ready(Err(err.clone()));
        }
        Poll::Ready(Ok(()))
    }

    fn shutdown_write(&self) -> Result<(), CoreError> {
        let (result, read_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if let Some(ref err) = state.reset_error {
                (Err(err.clone()), None)
            } else {
                state.write_shutdown = true;
                (Ok(()), state.read_waiters.begin_drain())
            }
        };
        finish_wake_drain(&self.state, read_drain, |s| &mut s.read_waiters);
        result
    }

    fn mark_read_dropped(&self) {
        let write_drain = {
            let mut state = lock_unpoisoned(&self.state);
            state.read_dropped = true;
            state.write_waiters.begin_drain()
        };
        finish_wake_drain(&self.state, write_drain, |s| &mut s.write_waiters);
    }

    fn reset(&self, err: CoreError) {
        let (read_drain, write_drain) = {
            let mut state = lock_unpoisoned(&self.state);
            if state.reset_error.is_none() {
                state.reset_error = Some(err);
            }
            state.head = 0;
            state.len = 0;
            (
                state.read_waiters.begin_drain(),
                state.write_waiters.begin_drain(),
            )
        };
        finish_wake_drain(&self.state, read_drain, |s| &mut s.read_waiters);
        finish_wake_drain(&self.state, write_drain, |s| &mut s.write_waiters);
    }
}

/// Read half of a [`PipeStream`] created by [`ByteRingPipe`].
///
/// Independent of the paired [`PipeWrite`] half (separate mutexes per direction).
pub struct PipeRead {
    inbound: Arc<ByteRing>,
}

impl PipeRead {
    /// Abruptly resets the inbound direction with `err`, discarding unread bytes and waking both
    /// local readers and the remote [`PipeWrite`] peer with `err`.
    pub fn reset(&self, err: CoreError) {
        self.inbound.reset(err);
    }

    /// Convenience helper calling [`Self::reset`] with [`CoreError::UnexpectedEof`].
    pub fn abort(&self) {
        self.reset(CoreError::UnexpectedEof);
    }
}

impl StreamRead for PipeRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        self.inbound.poll_read(cx, buf)
    }
}

impl Drop for PipeRead {
    fn drop(&mut self) {
        self.inbound.mark_read_dropped();
    }
}

impl fmt::Debug for PipeRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.inbound.state);
        f.debug_struct("PipeRead")
            .field("buffered", &state.len)
            .field("capacity", &state.capacity())
            .field("write_shutdown", &state.write_shutdown)
            .field("reset", &state.reset_error.is_some())
            .finish()
    }
}

/// Write half of a [`PipeStream`] created by [`ByteRingPipe`].
///
/// Independent of the paired [`PipeRead`] half (separate mutexes per direction). Calling
/// [`StreamWrite::poll_shutdown`] sends a clean half-close (`FIN`) so the peer drains buffered
/// bytes and observes `Ok(0)` while keeping the reverse direction open.
pub struct PipeWrite {
    outbound: Arc<ByteRing>,
}

impl PipeWrite {
    /// Abruptly resets the outbound direction with `err`, discarding unread bytes and causing the
    /// remote [`PipeRead`] peer to fail immediately with `err` instead of clean `Ok(0)` EOF.
    pub fn reset(&self, err: CoreError) {
        self.outbound.reset(err);
    }

    /// Convenience helper calling [`Self::reset`] with [`CoreError::UnexpectedEof`].
    pub fn abort(&self) {
        self.reset(CoreError::UnexpectedEof);
    }
}

impl StreamWrite for PipeWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        self.outbound.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.outbound.poll_flush()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(self.outbound.shutdown_write())
    }
}

impl Drop for PipeWrite {
    fn drop(&mut self) {
        let _ = self.outbound.shutdown_write();
    }
}

impl fmt::Debug for PipeWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.outbound.state);
        f.debug_struct("PipeWrite")
            .field("buffered", &state.len)
            .field("capacity", &state.capacity())
            .field("write_shutdown", &state.write_shutdown)
            .field("read_dropped", &state.read_dropped)
            .field("reset", &state.reset_error.is_some())
            .finish()
    }
}

/// One bidirectional end of a [`ByteRingPipe`], implementing [`IntoStreamHalves`],
/// [`StreamRead`], and [`StreamWrite`].
pub struct PipeStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    read: PipeRead,
    write: PipeWrite,
}

impl PipeStream {
    /// Replaces the [`ChannelCaps`] exported by this stream end.
    #[must_use]
    pub fn with_caps(mut self, caps: ChannelCaps) -> Self {
        self.caps = caps;
        self
    }

    /// Replaces the 16-byte peer `source_tag` exported by this stream end.
    #[must_use]
    pub const fn with_source_tag(mut self, source_tag: [u8; 16]) -> Self {
        self.source_tag = source_tag;
        self
    }

    /// Abruptly resets both directions of this pipe with `err`.
    pub fn reset(&self, err: CoreError) {
        self.read.reset(err.clone());
        self.write.reset(err);
    }

    /// Convenience helper resetting both directions with [`CoreError::UnexpectedEof`].
    pub fn abort(&self) {
        self.reset(CoreError::UnexpectedEof);
    }
}

impl IntoStreamHalves for PipeStream {
    type Read = PipeRead;
    type Write = PipeWrite;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl StreamRead for PipeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl StreamWrite for PipeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

impl fmt::Debug for PipeStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeStream")
            .field("caps", &self.caps)
            .field("source_tag", &self.source_tag)
            .field("read", &self.read)
            .field("write", &self.write)
            .finish()
    }
}

/// Factory for paired zero-`unsafe` bounded in-memory bidirectional byte pipes.
///
/// Each direction owns an independent fixed-size ring buffer (`capacity` bytes, clamped to `>= 1`)
/// with separate locks so concurrent [`PipeRead`] and [`PipeWrite`] tasks make independent forward
/// progress with zero lock contention.
#[derive(Debug, Clone, Copy)]
pub struct ByteRingPipe;

impl ByteRingPipe {
    /// Creates two paired [`PipeStream`] ends with `capacity` bytes buffered per direction,
    /// default [`ChannelCaps::fixed(STREAM_CHUNK as u16, true)`](ChannelCaps::fixed), and zero
    /// source tags.
    #[must_use]
    pub fn pair(capacity: usize) -> (PipeStream, PipeStream) {
        let caps = ChannelCaps::fixed(STREAM_CHUNK as u16, true);
        Self::with_config(capacity, caps.clone(), caps, [0u8; 16], [0u8; 16])
    }

    /// Creates two paired [`PipeStream`] ends sharing `caps` and zero source tags.
    #[must_use]
    pub fn with_caps(capacity: usize, caps: ChannelCaps) -> (PipeStream, PipeStream) {
        Self::with_config(capacity, caps.clone(), caps, [0u8; 16], [0u8; 16])
    }

    /// Creates two paired [`PipeStream`] ends with explicit per-end [`ChannelCaps`] and 16-byte
    /// `source_tag`s.
    #[must_use]
    pub fn with_config(
        capacity: usize,
        caps_a: ChannelCaps,
        caps_b: ChannelCaps,
        tag_a: [u8; 16],
        tag_b: [u8; 16],
    ) -> (PipeStream, PipeStream) {
        let a_to_b = ByteRing::new(capacity);
        let b_to_a = ByteRing::new(capacity);

        let a = PipeStream {
            caps: caps_a,
            source_tag: tag_a,
            read: PipeRead {
                inbound: Arc::clone(&b_to_a),
            },
            write: PipeWrite {
                outbound: Arc::clone(&a_to_b),
            },
        };
        let b = PipeStream {
            caps: caps_b,
            source_tag: tag_b,
            read: PipeRead { inbound: a_to_b },
            write: PipeWrite { outbound: b_to_a },
        };
        (a, b)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use confluence_core::channel::{StreamReadExt, StreamWriteExt};
    use confluence_core::testing::TestRuntime;

    use super::*;

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct ReentrantPopWaker {
        queue: Arc<BoundedPacketQueue>,
        wakes: AtomicUsize,
        reentered: AtomicUsize,
        max_reentries: usize,
    }

    impl Wake for ReentrantPopWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
            let n = self.reentered.fetch_add(1, Ordering::AcqRel);
            if n < self.max_reentries {
                let waker = Waker::from(Arc::clone(self));
                let mut cx = Context::from_waker(&waker);
                // Re-poll while queue is already drained -> re-registers this waker synchronously!
                let _ = self.queue.poll_pop(&mut cx);
            }
        }
    }

    #[test]
    fn bounded_packet_queue_fifo_backpressure_and_close_drain() {
        let q = BoundedPacketQueue::new(2);
        assert_eq!(q.capacity(), 2);
        assert!(q.is_empty());
        assert!(!q.is_closed());

        q.try_push(PacketBuf::from_payload(b"p1")).unwrap();
        q.try_push(PacketBuf::from_payload(b"p2")).unwrap();
        assert_eq!(q.len(), 2);

        // Full queue returns unsent PacketBuf intact inside TrySendError::WouldBlock.
        let err = q.try_push(PacketBuf::from_payload(b"p3")).unwrap_err();
        assert_eq!(err.error, CoreError::WouldBlock);
        assert_eq!(err.packet.payload(), b"p3");

        // Graceful close rejects new pushes but preserves buffered packets for FIFO drain.
        q.close();
        assert!(q.is_closed());
        let closed_err = q.try_push(err.packet).unwrap_err();
        assert_eq!(closed_err.error, CoreError::Closed);
        assert_eq!(closed_err.packet.payload(), b"p3");

        assert_eq!(q.try_pop().unwrap().payload(), b"p1");
        assert_eq!(q.try_pop().unwrap().payload(), b"p2");
        assert_eq!(q.try_pop(), Err(CoreError::Closed));
    }

    #[test]
    fn bounded_packet_queue_close_discard_drops_buffered_immediately() {
        let q = BoundedPacketQueue::new(4);
        let mut sensitive = PacketBuf::from_payload(b"secret");
        sensitive.mark_payload_sensitive();
        q.try_push(sensitive).unwrap();
        q.try_push(PacketBuf::from_payload(b"plain")).unwrap();
        assert_eq!(q.len(), 2);

        q.close_discard_with_error(CoreError::UnexpectedEof);
        assert!(q.is_closed());
        assert!(q.is_empty());
        assert_eq!(q.try_pop(), Err(CoreError::UnexpectedEof));
    }

    #[test]
    fn bounded_packet_queue_wakes_more_than_batch_size_and_handles_cancelled_waiters() {
        // Test > WAKE_BATCH_SIZE (16) waiters so multiple stack batches execute cleanly.
        let q = BoundedPacketQueue::new(1);
        q.try_push(PacketBuf::from_payload(b"fill")).unwrap();

        let counters: Vec<Arc<CountingWaker>> = (0..25)
            .map(|_| Arc::new(CountingWaker(AtomicUsize::new(0))))
            .collect();
        for c in &counters {
            let waker = Waker::from(Arc::clone(c));
            let mut cx = Context::from_waker(&waker);
            assert!(q.poll_push_ready(&mut cx).is_pending());
            // Re-polling same waiter deduplicates without inflating waiter count.
            assert!(q.poll_push_ready(&mut cx).is_pending());
        }

        // Pop wakes ALL 25 waiters across two stack batches (16 + 9).
        assert_eq!(q.try_pop().unwrap().payload(), b"fill");
        for (idx, c) in counters.iter().enumerate() {
            assert_eq!(
                c.0.load(Ordering::Acquire),
                1,
                "push waiter {idx} must be woken once"
            );
        }

        // Simulate waiter 0 cancelled while waiter 1 still waits on pop:
        let w0 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let w1 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        {
            let wk0 = Waker::from(Arc::clone(&w0));
            let mut cx0 = Context::from_waker(&wk0);
            assert!(q.poll_pop(&mut cx0).is_pending());
            let wk1 = Waker::from(Arc::clone(&w1));
            let mut cx1 = Context::from_waker(&wk1);
            assert!(q.poll_pop(&mut cx1).is_pending());
        }
        q.try_push(PacketBuf::from_payload(b"hello")).unwrap();
        // Both woken, so even if waiter 0 dropped without polling, waiter 1 makes progress!
        assert_eq!(w0.0.load(Ordering::Acquire), 1);
        assert_eq!(w1.0.load(Ordering::Acquire), 1);
    }

    #[test]
    fn bounded_packet_queue_reentrant_waker_cannot_livelock() {
        let q = Arc::new(BoundedPacketQueue::new(2));
        let reentrant = Arc::new(ReentrantPopWaker {
            queue: Arc::clone(&q),
            wakes: AtomicUsize::new(0),
            reentered: AtomicUsize::new(0),
            max_reentries: 100,
        });

        let waker = Waker::from(Arc::clone(&reentrant));
        let mut cx = Context::from_waker(&waker);
        assert!(q.poll_pop(&mut cx).is_pending());

        // Push a packet, then immediately pop before waking isn't needed: even if the re-entrant
        // waker polls an empty queue (after draining 1st packet), let's push 1 and also register 20
        // other waiters so multi-batch draining occurs.
        let others: Vec<Arc<CountingWaker>> = (0..20)
            .map(|_| Arc::new(CountingWaker(AtomicUsize::new(0))))
            .collect();
        for c in &others {
            let wk = Waker::from(Arc::clone(c));
            let mut ocx = Context::from_waker(&wk);
            assert!(q.poll_pop(&mut ocx).is_pending());
        }

        // Push wakes batch 1 (including reentrant which consumes the packet & re-registers itself
        // on the next wake if empty) — sequence cutoff guarantees termination after 1 wake of
        // `reentrant` during this transition!
        q.try_push(PacketBuf::from_payload(b"pkt")).unwrap();
        assert_eq!(reentrant.wakes.load(Ordering::Acquire), 1);
        for c in &others {
            assert_eq!(c.0.load(Ordering::Acquire), 1);
        }
    }

    #[test]
    fn bounded_packet_queue_multi_producer_async_push_and_pop() {
        let tr = TestRuntime::new();
        let q = Arc::new(BoundedPacketQueue::new(2));

        let q1 = Arc::clone(&q);
        let q2 = Arc::clone(&q);
        tr.runtime.spawner.spawn(Box::pin(async move {
            for i in 0..8u8 {
                q1.push(PacketBuf::from_payload(&[1, i])).await.unwrap();
            }
        }));
        tr.runtime.spawner.spawn(Box::pin(async move {
            for i in 0..8u8 {
                q2.push(PacketBuf::from_payload(&[2, i])).await.unwrap();
            }
        }));

        let q_rx = Arc::clone(&q);
        let received = tr.spawner.try_block_on(async move {
            let mut out = Vec::new();
            for _ in 0..16 {
                out.push(q_rx.pop().await.unwrap().into_vec().unwrap());
            }
            out
        });
        let received = received.unwrap();
        assert_eq!(received.len(), 16);
        // Each producer's own packets must arrive in strict FIFO order.
        let p1: Vec<u8> = received
            .iter()
            .filter(|p| p[0] == 1)
            .map(|p| p[1])
            .collect();
        let p2: Vec<u8> = received
            .iter()
            .filter(|p| p[0] == 2)
            .map(|p| p[1])
            .collect();
        assert_eq!(p1, (0..8).collect::<Vec<_>>());
        assert_eq!(p2, (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn byte_ring_pipe_wraparound_caps_tags_and_half_close_fin() {
        let tr = TestRuntime::new();
        let caps_a = ChannelCaps::fixed(4096, true);
        let caps_b = ChannelCaps::fixed(8192, true);
        let tag_a = [0xAA; 16];
        let tag_b = [0xBB; 16];

        let (a, b) = ByteRingPipe::with_config(16, caps_a, caps_b, tag_a, tag_b);
        assert_eq!(a.caps().mtu(), 4096);
        assert_eq!(b.caps().mtu(), 8192);
        assert_eq!(a.source_tag(), tag_a);
        assert_eq!(b.source_tag(), tag_b);

        let (mut a_read, mut a_write) = a.into_halves();
        let (mut b_read, mut b_write) = b.into_halves();

        // Spawn writer pushing > ring capacity (forcing multi-chunk backpressure and wraparound),
        // then half-closing with shutdown() (FIN) while reverse direction stays open!
        let payload: Vec<u8> = (0..100u8).collect();
        let expected = payload.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            a_write.write_all(&payload).await.unwrap();
            a_write.flush().await.unwrap();
            a_write.shutdown().await.unwrap();
            // Writing after shutdown fails with Closed.
            assert_eq!(a_write.write(b"x").await, Err(CoreError::Closed));
        }));

        tr.runtime.spawner.spawn(Box::pin(async move {
            let mut got = Vec::new();
            let mut chunk = [0u8; 7];
            loop {
                let n = b_read.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(got, expected);

            // Reverse direction MUST still work cleanly after A half-closed!
            b_write.write_all(b"reply-after-fin").await.unwrap();
            b_write.shutdown().await.unwrap();
        }));

        let reply = tr.spawner.try_block_on(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 5];
            loop {
                let n = a_read.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf
        });
        assert_eq!(reply.unwrap(), b"reply-after-fin");
    }

    #[test]
    fn byte_ring_pipe_reset_and_read_drop_behavior() {
        let tr = TestRuntime::new();
        let (a, b) = ByteRingPipe::pair(32);
        let (a_read, a_write) = a.into_halves();
        let (mut b_read, mut b_write) = b.into_halves();

        // Write some bytes then abruptly reset from writer side -> reader observes reset error,
        // NOT clean Ok(0) EOF.
        let res = tr.spawner.try_block_on(async move {
            let mut aw = a_write;
            aw.write_all(b"buffered-before-rst").await.unwrap();
            aw.abort();
            assert_eq!(
                b_read.read(&mut [0u8; 8]).await,
                Err(CoreError::UnexpectedEof)
            );

            // Dropping a_read wakes/rejects b_write with Closed.
            drop(a_read);
            assert_eq!(b_write.write(b"peer-gone").await, Err(CoreError::Closed));
        });
        assert_eq!(res, Some(()));

        // Reader-side reset wakes a blocked writer immediately with the exact custom error.
        let (c, d) = ByteRingPipe::pair(4);
        let (c_read, _c_write) = c.into_halves();
        let (_d_read, mut d_write) = d.into_halves();
        let writer_err = Arc::new(Mutex::new(None));
        let writer_err_clone = Arc::clone(&writer_err);
        tr.runtime.spawner.spawn(Box::pin(async move {
            // Fill the 4-byte ring completely, then block on the 5th byte.
            assert_eq!(d_write.write(b"1234").await, Ok(4));
            let res = d_write.write(b"5").await;
            *lock_unpoisoned(&writer_err_clone) = Some(res);
        }));
        tr.spawner.drive_until_idle();
        assert!(lock_unpoisoned(&writer_err).is_none());
        c_read.reset(CoreError::Revoked);
        tr.spawner.drive_until_idle();
        assert_eq!(*lock_unpoisoned(&writer_err), Some(Err(CoreError::Revoked)));
    }

    #[test]
    fn bounded_packet_queue_retains_waiter_capacity_without_mem_take_realloc_and_wakes_on_close() {
        let q = BoundedPacketQueue::new(1);
        let c1 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let w1 = Waker::from(Arc::clone(&c1));
        let mut cx1 = Context::from_waker(&w1);

        // Warm up pop_waiters once and capture its backing buffer pointer/capacity.
        assert!(q.poll_pop(&mut cx1).is_pending());
        let cap_before = lock_unpoisoned(&q.state).pop_waiters.entries.capacity();
        assert!(cap_before > 0);

        for _ in 0..10 {
            q.try_push(PacketBuf::from_payload(b"x")).unwrap();
            assert_eq!(q.try_pop().unwrap().payload(), b"x");
            assert!(q.poll_pop(&mut cx1).is_pending());
            let cap_now = lock_unpoisoned(&q.state).pop_waiters.entries.capacity();
            assert_eq!(
                cap_now, cap_before,
                "waiter queue capacity must stay intact across wake cycles (no mem::take realloc)"
            );
        }

        // Closing wakes parked waiters cleanly.
        let before = c1.0.load(Ordering::Acquire);
        q.close();
        assert_eq!(c1.0.load(Ordering::Acquire), before + 1);
        assert_eq!(q.poll_pop(&mut cx1), Poll::Ready(Err(CoreError::Closed)));
    }

    #[test]
    fn byte_ring_pipe_multi_task_backpressure_and_direct_stream_traits() {
        let tr = TestRuntime::new();
        let (a, b) = ByteRingPipe::pair(8);
        let mut a = a.with_source_tag([0x42; 16]);
        let mut b = b.with_caps(ChannelCaps::fixed(2048, true));
        assert_eq!(a.source_tag(), [0x42; 16]);
        assert_eq!(b.caps().mtu(), 2048);

        // Exercise StreamRead/StreamWrite directly on PipeStream (unsplit) with backpressure.
        tr.runtime.spawner.spawn(Box::pin(async move {
            a.write_all(b"0123456789abcdef").await.unwrap();
            a.shutdown().await.unwrap();
            let mut echo = [0u8; 16];
            a.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"0123456789abcdef");
        }));

        let done = tr.spawner.try_block_on(async move {
            let mut buf = [0u8; 16];
            b.read_exact(&mut buf).await.unwrap();
            assert_eq!(b.read(&mut [0u8; 4]).await.unwrap(), 0);
            b.write_all(&buf).await.unwrap();
            b.shutdown().await.unwrap();
        });
        assert_eq!(done, Some(()));
    }
}
