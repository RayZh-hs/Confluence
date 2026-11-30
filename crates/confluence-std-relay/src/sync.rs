//! Internal runtime-agnostic zero-`unsafe` synchronization and deadline combinators.
//!
//! Strictly uses `std::sync`, `parking_lot`, and `core::task::Waker` with zero dependency on
//! `tokio` or any async executor.

#![allow(dead_code)]

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::CoreError;
use confluence_core::channel::{StreamRead, StreamReadExt, StreamWrite, StreamWriteExt};
use confluence_core::runtime::{Clock, MonotonicTime};
use confluence_std_util::opcodes::{EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
use parking_lot::Mutex;

use crate::error::RelayError;

/// Two-way race outcome returning `Left` if the first future resolves first, or `Right`.
pub(crate) enum Either<L, R> {
    Left(L),
    Right(R),
}

/// Polls `left` then `right` without requiring `tokio::select!`.
pub(crate) async fn race2<L, R, FL, FR>(left: FL, right: FR) -> Either<L, R>
where
    FL: Future<Output = L>,
    FR: Future<Output = R>,
{
    let mut left = pin!(left);
    let mut right = pin!(right);
    poll_fn(|cx| {
        if let Poll::Ready(l) = left.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(l));
        }
        if let Poll::Ready(r) = right.as_mut().poll(cx) {
            return Poll::Ready(Either::Right(r));
        }
        Poll::Pending
    })
    .await
}

/// Cooperatively yields once to the active executor.
pub(crate) async fn yield_once() {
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

/// Runs `fut` until `deadline` on `clock`, returning `Err(RelayError::Timeout)` if `deadline` elapses first.
pub(crate) async fn with_deadline<T, F>(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    fut: F,
) -> Result<T, RelayError>
where
    F: Future<Output = T>,
{
    match race2(fut, clock.sleep_until(deadline)).await {
        Either::Left(val) => Ok(val),
        Either::Right(()) => Err(RelayError::Timeout),
    }
}

/// Runs `fut` raced against both `shutdown` and `deadline` on `clock`.
pub(crate) async fn with_deadline_or_shutdown<T, F>(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    shutdown: &NotifyFlag,
    fut: F,
) -> Result<T, RelayError>
where
    F: Future<Output = T>,
{
    if shutdown.is_triggered() {
        return Err(RelayError::Closed);
    }
    let mut fut = pin!(fut);
    let mut sleep = pin!(clock.sleep_until(deadline));
    let mut shutdown_wait = pin!(shutdown.wait());
    poll_fn(|cx| {
        if shutdown.is_triggered() {
            return Poll::Ready(Err(RelayError::Closed));
        }
        if let Poll::Ready(val) = fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if let Poll::Ready(()) = sleep.as_mut().poll(cx) {
            return Poll::Ready(Err(RelayError::Timeout));
        }
        if let Poll::Ready(()) = shutdown_wait.as_mut().poll(cx) {
            return Poll::Ready(Err(RelayError::Closed));
        }
        Poll::Pending
    })
    .await
}

/// Sleeps for `duration` on `clock`, returning `true` early if `shutdown` triggers.
pub(crate) async fn sleep_or_shutdown(
    clock: &dyn Clock,
    duration: Duration,
    shutdown: &NotifyFlag,
) -> bool {
    if shutdown.is_triggered() {
        return true;
    }
    match race2(shutdown.wait(), clock.sleep(duration)).await {
        Either::Left(()) => true,
        Either::Right(()) => false,
    }
}

/// Sleeps until `deadline` on `clock`, returning `true` early if `shutdown` triggers.
pub(crate) async fn sleep_until_or_shutdown(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    shutdown: &NotifyFlag,
) -> bool {
    if shutdown.is_triggered() {
        return true;
    }
    match race2(shutdown.wait(), clock.sleep_until(deadline)).await {
        Either::Left(()) => true,
        Either::Right(()) => false,
    }
}

/// Reads exact `buf.len()` bytes from `reader` bounded by `deadline` and `shutdown`.
pub(crate) async fn read_exact_deadline_or_shutdown<R: StreamRead + ?Sized>(
    reader: &mut R,
    buf: &mut [u8],
    clock: &dyn Clock,
    deadline: MonotonicTime,
    shutdown: &NotifyFlag,
) -> Result<(), RelayError> {
    match with_deadline_or_shutdown(clock, deadline, shutdown, reader.read_exact(buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RelayError::Core(err)),
        Err(err) => Err(err),
    }
}

/// Writes `buf` completely and flushes `writer`, bounded by `deadline` and `shutdown`.
pub(crate) async fn write_all_flush_deadline_or_shutdown<W: StreamWrite + ?Sized>(
    writer: &mut W,
    buf: &[u8],
    clock: &dyn Clock,
    deadline: MonotonicTime,
    shutdown: &NotifyFlag,
) -> Result<(), RelayError> {
    let io_fut = async {
        writer.write_all(buf).await?;
        writer.flush().await
    };
    match with_deadline_or_shutdown(clock, deadline, shutdown, io_fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RelayError::Core(err)),
        Err(err) => Err(err),
    }
}

/// Writes `buf` completely and flushes `writer`, bounded by `deadline`.
pub(crate) async fn write_all_flush_deadline<W: StreamWrite + ?Sized>(
    writer: &mut W,
    buf: &[u8],
    clock: &dyn Clock,
    deadline: MonotonicTime,
) -> Result<(), RelayError> {
    let io_fut = async {
        writer.write_all(buf).await?;
        writer.flush().await
    };
    match with_deadline(clock, deadline, io_fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(RelayError::Core(err)),
        Err(err) => Err(err),
    }
}

/// Drains `pad_len` bytes of an `EXT_PAD (0xFE)` payload from `reader` bounded by `deadline`
/// and `shutdown` using a fixed stack buffer (zero heap allocations).
pub(crate) async fn drain_ext_pad_deadline_or_shutdown<R: StreamRead + ?Sized>(
    reader: &mut R,
    mut pad_len: usize,
    clock: &dyn Clock,
    deadline: MonotonicTime,
    shutdown: &NotifyFlag,
) -> Result<(), RelayError> {
    let mut sink = [0u8; 256];
    while pad_len > 0 {
        let step = pad_len.min(sink.len());
        read_exact_deadline_or_shutdown(reader, &mut sink[..step], clock, deadline, shutdown)
            .await?;
        pad_len -= step;
    }
    Ok(())
}

/// Stream-read adapter placed at a relay-to-Core handoff boundary (`RELAY_STREAM_CLAIM` on the
/// server, `RELAY_STREAM_ACTIVATE` on the client) that transparently strips at most ONE trailing
/// `[0xFE | pad_len:u16 BE | zero_pad[pad_len]]` frame (`pad_len <= MAX_EXT_PAD_LEN = 2048`),
/// rejects a second consecutive `0xFE` or oversized `pad_len` with [`CoreError::Malformed`], and
/// switches to zero-overhead direct pass-through immediately upon the first Core byte.
pub(crate) struct OneShotExtPadStripRead {
    inner: Box<dyn StreamRead>,
    phase: OneShotPadPhase,
    failed: Option<CoreError>,
}

enum OneShotPadPhase {
    InspectFirstByte { consumed_pad: bool },
    ReadLen { buf: [u8; 2], pos: usize },
    DrainPad { rem: usize },
    PassThrough,
}

impl OneShotExtPadStripRead {
    pub(crate) fn new(inner: Box<dyn StreamRead>, already_consumed_pad: bool) -> Self {
        Self {
            inner,
            phase: OneShotPadPhase::InspectFirstByte {
                consumed_pad: already_consumed_pad,
            },
            failed: None,
        }
    }
}

impl StreamRead for OneShotExtPadStripRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if let Some(ref err) = this.failed {
            return Poll::Ready(Err(err.clone()));
        }
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match &mut this.phase {
                OneShotPadPhase::PassThrough => {
                    return Pin::new(&mut *this.inner).poll_read(cx, out);
                }
                OneShotPadPhase::InspectFirstByte { consumed_pad } => {
                    let mut b = [0u8; 1];
                    match Pin::new(&mut *this.inner).poll_read(cx, &mut b) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            if !err.is_retryable() {
                                this.failed = Some(err.clone());
                            }
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.phase = OneShotPadPhase::PassThrough;
                            return Poll::Ready(Ok(0));
                        }
                        Poll::Ready(Ok(_)) => {
                            if b[0] == EXT_PAD_OPCODE {
                                if *consumed_pad {
                                    this.failed = Some(CoreError::Malformed);
                                    return Poll::Ready(Err(CoreError::Malformed));
                                }
                                this.phase = OneShotPadPhase::ReadLen {
                                    buf: [0u8; 2],
                                    pos: 0,
                                };
                            } else {
                                out[0] = b[0];
                                this.phase = OneShotPadPhase::PassThrough;
                                return Poll::Ready(Ok(1));
                            }
                        }
                    }
                }
                OneShotPadPhase::ReadLen { buf, pos } => {
                    while *pos < 2 {
                        match Pin::new(&mut *this.inner).poll_read(cx, &mut buf[*pos..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    this.failed = Some(err.clone());
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.failed = Some(CoreError::UnexpectedEof);
                                return Poll::Ready(Err(CoreError::UnexpectedEof));
                            }
                            Poll::Ready(Ok(n)) => *pos += n,
                        }
                    }
                    let pad_len = usize::from(u16::from_be_bytes(*buf));
                    if pad_len > MAX_EXT_PAD_LEN {
                        this.failed = Some(CoreError::Malformed);
                        return Poll::Ready(Err(CoreError::Malformed));
                    }
                    if pad_len == 0 {
                        this.phase = OneShotPadPhase::InspectFirstByte { consumed_pad: true };
                    } else {
                        this.phase = OneShotPadPhase::DrainPad { rem: pad_len };
                    }
                }
                OneShotPadPhase::DrainPad { rem } => {
                    let mut sink = [0u8; 256];
                    while *rem > 0 {
                        let step = (*rem).min(sink.len());
                        match Pin::new(&mut *this.inner).poll_read(cx, &mut sink[..step]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    this.failed = Some(err.clone());
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.failed = Some(CoreError::UnexpectedEof);
                                return Poll::Ready(Err(CoreError::UnexpectedEof));
                            }
                            Poll::Ready(Ok(n)) => *rem -= n,
                        }
                    }
                    this.phase = OneShotPadPhase::InspectFirstByte { consumed_pad: true };
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// O(1) Drop-Deregistering Waiter Map (`WaiterSet`)
// ---------------------------------------------------------------------------

struct WaiterSet {
    next_id: u64,
    waiters: HashMap<u64, Waker>,
}

impl WaiterSet {
    fn new() -> Self {
        Self {
            next_id: 1,
            waiters: HashMap::new(),
        }
    }

    fn register(&mut self, slot: &mut Option<u64>, waker: &Waker) {
        if let Some(id) = *slot {
            if let Some(existing) = self.waiters.get_mut(&id) {
                if !existing.will_wake(waker) {
                    existing.clone_from(waker);
                }
                return;
            }
            self.waiters.insert(id, waker.clone());
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        *slot = Some(id);
        self.waiters.insert(id, waker.clone());
    }

    fn remove(&mut self, slot: &mut Option<u64>) {
        if let Some(id) = slot.take() {
            self.waiters.remove(&id);
            if self.waiters.is_empty() && self.waiters.capacity() > 64 {
                self.waiters.shrink_to(0);
            }
        }
    }

    fn drain_all(&mut self) -> Vec<Waker> {
        let out: Vec<Waker> = self.waiters.drain().map(|(_, w)| w).collect();
        if self.waiters.capacity() > 64 {
            self.waiters.shrink_to(0);
        }
        out
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.waiters.len()
    }
}

// ---------------------------------------------------------------------------
// One-Shot Broadcast Flag (`NotifyFlag`)
// ---------------------------------------------------------------------------

pub(crate) struct NotifyFlag {
    triggered: AtomicBool,
    waiters: Mutex<WaiterSet>,
}

pub(crate) struct NotifyWait<'a> {
    flag: &'a NotifyFlag,
    waiter_id: Option<u64>,
}

impl Future for NotifyWait<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.flag.triggered.load(Ordering::Acquire) {
            self.waiter_id = None;
            return Poll::Ready(());
        }
        let mut set = self.flag.waiters.lock();
        if self.flag.triggered.load(Ordering::Acquire) {
            set.remove(&mut self.waiter_id);
            return Poll::Ready(());
        }
        set.register(&mut self.waiter_id, cx.waker());
        Poll::Pending
    }
}

impl Drop for NotifyWait<'_> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let mut set = self.flag.waiters.lock();
            set.remove(&mut self.waiter_id);
        }
    }
}

impl NotifyFlag {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            waiters: Mutex::new(WaiterSet::new()),
        }
    }

    pub(crate) fn trigger(&self) {
        if self.triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let to_wake = {
            let mut set = self.waiters.lock();
            set.drain_all()
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    pub(crate) fn wait(&self) -> NotifyWait<'_> {
        NotifyWait {
            flag: self,
            waiter_id: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn waiter_count(&self) -> usize {
        self.waiters.lock().len()
    }
}

// ---------------------------------------------------------------------------
// Generation-Counted Notification Signal (`WakeSignal`)
// ---------------------------------------------------------------------------

struct WakeSignalInner {
    generation: u64,
    waiters: WaiterSet,
}

pub(crate) struct WakeSignal {
    inner: Mutex<WakeSignalInner>,
}

pub(crate) struct WakeSignalWait<'a> {
    signal: &'a WakeSignal,
    seen: &'a mut u64,
    waiter_id: Option<u64>,
}

impl Future for WakeSignalWait<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        let mut st = this.signal.inner.lock();
        if st.generation != *this.seen {
            *this.seen = st.generation;
            st.waiters.remove(&mut this.waiter_id);
            return Poll::Ready(());
        }
        st.waiters.register(&mut this.waiter_id, cx.waker());
        Poll::Pending
    }
}

impl Drop for WakeSignalWait<'_> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let mut st = self.signal.inner.lock();
            st.waiters.remove(&mut self.waiter_id);
        }
    }
}

impl WakeSignal {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(WakeSignalInner {
                generation: 0,
                waiters: WaiterSet::new(),
            }),
        }
    }

    pub(crate) fn notify(&self) {
        let to_wake = {
            let mut st = self.inner.lock();
            st.generation = st.generation.wrapping_add(1);
            st.waiters.drain_all()
        };
        for w in to_wake {
            w.wake();
        }
    }

    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.inner.lock().generation
    }

    pub(crate) fn wait_since<'a>(&'a self, seen: &'a mut u64) -> WakeSignalWait<'a> {
        WakeSignalWait {
            signal: self,
            seen,
            waiter_id: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn waiter_count(&self) -> usize {
        self.inner.lock().waiters.len()
    }
}

// ---------------------------------------------------------------------------
// Single-Producer Single-Consumer One-Shot Channel (`oneshot`)
// ---------------------------------------------------------------------------

struct OneShotState<T> {
    value: Option<T>,
    closed: bool,
    waker: Option<Waker>,
}

pub(crate) struct OneShotSender<T> {
    inner: Arc<Mutex<OneShotState<T>>>,
    sent: bool,
}

pub(crate) struct OneShotReceiver<T> {
    inner: Arc<Mutex<OneShotState<T>>>,
}

pub(crate) fn oneshot<T>() -> (OneShotSender<T>, OneShotReceiver<T>) {
    let inner = Arc::new(Mutex::new(OneShotState {
        value: None,
        closed: false,
        waker: None,
    }));
    (
        OneShotSender {
            inner: Arc::clone(&inner),
            sent: false,
        },
        OneShotReceiver { inner },
    )
}

impl<T> OneShotSender<T> {
    pub(crate) fn send(mut self, val: T) -> Result<(), T> {
        self.sent = true;
        let waker = {
            let mut st = self.inner.lock();
            if st.closed {
                return Err(val);
            }
            st.value = Some(val);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }
}

impl<T> Drop for OneShotSender<T> {
    fn drop(&mut self) {
        if !self.sent {
            let waker = {
                let mut st = self.inner.lock();
                st.closed = true;
                st.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }
}

impl<T> OneShotReceiver<T> {
    pub(crate) async fn recv(self) -> Option<T> {
        poll_fn(|cx| {
            let mut st = self.inner.lock();
            if let Some(val) = st.value.take() {
                return Poll::Ready(Some(val));
            }
            if st.closed {
                return Poll::Ready(None);
            }
            if !st.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                st.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

impl<T> Drop for OneShotReceiver<T> {
    fn drop(&mut self) {
        let mut st = self.inner.lock();
        st.closed = true;
        st.waker = None;
    }
}

// ---------------------------------------------------------------------------
// Bounded Generic Async Queue (`BoundedItemQueue<T>`)
// ---------------------------------------------------------------------------

struct ItemQueueState<T> {
    buf: VecDeque<T>,
    cap: usize,
    closed: bool,
    waiters: WaiterSet,
}

pub(crate) struct BoundedItemQueue<T> {
    state: Mutex<ItemQueueState<T>>,
}

pub(crate) struct BoundedItemQueueRecv<'a, T> {
    queue: &'a BoundedItemQueue<T>,
    waiter_id: Option<u64>,
}

impl<T> Future for BoundedItemQueueRecv<'_, T> {
    type Output = Result<T, CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut st = this.queue.state.lock();
        if let Some(item) = st.buf.pop_front() {
            st.waiters.remove(&mut this.waiter_id);
            return Poll::Ready(Ok(item));
        }
        if st.closed {
            st.waiters.remove(&mut this.waiter_id);
            return Poll::Ready(Err(CoreError::Closed));
        }
        st.waiters.register(&mut this.waiter_id, cx.waker());
        Poll::Pending
    }
}

impl<T> Drop for BoundedItemQueueRecv<'_, T> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let mut st = self.queue.state.lock();
            st.waiters.remove(&mut self.waiter_id);
        }
    }
}

impl<T> BoundedItemQueue<T> {
    #[must_use]
    pub(crate) fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            state: Mutex::new(ItemQueueState {
                buf: VecDeque::with_capacity(cap.min(64)),
                cap,
                closed: false,
                waiters: WaiterSet::new(),
            }),
        }
    }

    pub(crate) fn try_push(&self, item: T) -> Result<(), T> {
        let to_wake = {
            let mut st = self.state.lock();
            if st.closed || st.buf.len() >= st.cap {
                return Err(item);
            }
            st.buf.push_back(item);
            st.waiters.drain_all()
        };
        for w in to_wake {
            w.wake();
        }
        Ok(())
    }

    pub(crate) fn recv(&self) -> BoundedItemQueueRecv<'_, T> {
        BoundedItemQueueRecv {
            queue: self,
            waiter_id: None,
        }
    }

    pub(crate) fn close(&self) {
        let to_wake = {
            let mut st = self.state.lock();
            st.closed = true;
            st.waiters.drain_all()
        };
        for w in to_wake {
            w.wake();
        }
    }

    #[cfg(test)]
    pub(crate) fn waiter_count(&self) -> usize {
        self.state.lock().waiters.len()
    }
}

#[cfg(test)]
mod tests {
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn sp01_notify_flag_wake_signal_and_bounded_queue_drop_deregister() {
        // 1. NotifyFlag: 2,500 polled and cancelled waiters deregister cleanly to 0!
        let flag = NotifyFlag::new();
        for _ in 0..2_500 {
            let w = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
            let mut cx = Context::from_waker(&w);
            let mut fut = flag.wait();
            assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
            assert_eq!(flag.waiter_count(), 1);
            drop(fut);
            assert_eq!(flag.waiter_count(), 0);
        }
        // Concurrent burst then drop all.
        let mut futs: Vec<NotifyWait<'_>> = Vec::with_capacity(512);
        for _ in 0..512 {
            let w = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
            let mut cx = Context::from_waker(&w);
            let mut fut = flag.wait();
            assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
            futs.push(fut);
        }
        assert_eq!(flag.waiter_count(), 512);
        drop(futs);
        assert_eq!(flag.waiter_count(), 0);

        // 2. WakeSignal: 2,500 polled and cancelled waiters deregister cleanly to 0!
        let sig = WakeSignal::new();
        for _ in 0..2_500 {
            let mut seen = sig.generation();
            let w = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
            let mut cx = Context::from_waker(&w);
            let mut fut = sig.wait_since(&mut seen);
            assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
            assert_eq!(sig.waiter_count(), 1);
            drop(fut);
            assert_eq!(sig.waiter_count(), 0);
        }

        // 3. BoundedItemQueue: 2,500 polled and cancelled recv() futures deregister cleanly to 0!
        let queue: BoundedItemQueue<u32> = BoundedItemQueue::new(8);
        for _ in 0..2_500 {
            let w = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
            let mut cx = Context::from_waker(&w);
            let mut fut = queue.recv();
            assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
            assert_eq!(queue.waiter_count(), 1);
            drop(fut);
            assert_eq!(queue.waiter_count(), 0);
        }

        // Verify waking still works for live waiters after cancellations.
        let counter = Arc::new(CountWaker(AtomicUsize::new(0)));
        let w = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&w);
        let mut live_recv = queue.recv();
        assert_eq!(Pin::new(&mut live_recv).poll(&mut cx), Poll::Pending);
        assert_eq!(queue.waiter_count(), 1);
        queue.try_push(42).unwrap();
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(Pin::new(&mut live_recv).poll(&mut cx), Poll::Ready(Ok(42)));
        assert_eq!(queue.waiter_count(), 0);
    }
}
