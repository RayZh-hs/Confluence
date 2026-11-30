//! Internal runtime-agnostic zero-`unsafe` synchronization and deadline combinators.
//!
//! Strictly uses `std::sync`, `parking_lot`, and `core::task::Waker` with zero dependency on
//! `tokio` or any async executor.

#![allow(dead_code)]

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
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
    match race2(shutdown.wait(), with_deadline(clock, deadline, fut)).await {
        Either::Left(()) => Err(RelayError::Closed),
        Either::Right(res) => res,
    }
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
                            this.failed = Some(err.clone());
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
                                this.failed = Some(err.clone());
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
                                this.failed = Some(err.clone());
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
// One-Shot Broadcast Flag (`NotifyFlag`)
// ---------------------------------------------------------------------------

pub(crate) struct NotifyFlag {
    triggered: AtomicBool,
    waiters: Mutex<Vec<Waker>>,
}

impl NotifyFlag {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn trigger(&self) {
        if self.triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let to_wake = {
            let mut list = self.waiters.lock();
            core::mem::take(&mut *list)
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

    pub(crate) fn poll_triggered(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let mut list = self.waiters.lock();
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        for existing in list.iter_mut() {
            if existing.will_wake(cx.waker()) {
                existing.clone_from(cx.waker());
                return Poll::Pending;
            }
        }
        list.push(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn wait(&self) -> impl Future<Output = ()> + Send + '_ {
        poll_fn(|cx| self.poll_triggered(cx))
    }
}

// ---------------------------------------------------------------------------
// Generation-Counted Notification Signal (`WakeSignal`)
// ---------------------------------------------------------------------------

struct WakeSignalInner {
    generation: u64,
    waiters: Vec<Waker>,
}

pub(crate) struct WakeSignal {
    inner: Mutex<WakeSignalInner>,
}

impl WakeSignal {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(WakeSignalInner {
                generation: 0,
                waiters: Vec::new(),
            }),
        }
    }

    pub(crate) fn notify(&self) {
        let to_wake = {
            let mut st = self.inner.lock();
            st.generation = st.generation.wrapping_add(1);
            core::mem::take(&mut st.waiters)
        };
        for w in to_wake {
            w.wake();
        }
    }

    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.inner.lock().generation
    }

    pub(crate) async fn wait_since(&self, seen: &mut u64) {
        poll_fn(|cx| {
            let mut st = self.inner.lock();
            if st.generation != *seen {
                *seen = st.generation;
                return Poll::Ready(());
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
        .await;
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
    waiters: Vec<Waker>,
}

pub(crate) struct BoundedItemQueue<T> {
    state: Mutex<ItemQueueState<T>>,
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
                waiters: Vec::new(),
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
            core::mem::take(&mut st.waiters)
        };
        for w in to_wake {
            w.wake();
        }
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<T, CoreError> {
        poll_fn(|cx| {
            let mut st = self.state.lock();
            if let Some(item) = st.buf.pop_front() {
                return Poll::Ready(Ok(item));
            }
            if st.closed {
                return Poll::Ready(Err(CoreError::Closed));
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

    pub(crate) fn close(&self) {
        let to_wake = {
            let mut st = self.state.lock();
            st.closed = true;
            core::mem::take(&mut st.waiters)
        };
        for w in to_wake {
            w.wake();
        }
    }
}
