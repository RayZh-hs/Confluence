//! Internal runtime-agnostic zero-`unsafe` synchronization and async I/O plumbing.
//!
//! All primitives in this module depend strictly on `std::sync` + `core::task::Waker` (zero
//! `tokio`, zero `unsafe`) and wake waiters strictly outside internal mutex locks.

#![allow(dead_code)]

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Wake;

use confluence_core::CoreError;
use confluence_core::channel::PadPolicy;
use confluence_core::runtime::Clock;

pub(crate) type SharedPadPolicyOverride = Arc<Mutex<Option<Option<Arc<dyn PadPolicy>>>>>;

#[cfg(feature = "mux")]
use confluence_core::channel::{StreamRead, StreamWrite};

#[inline]
pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Cooperatively yields once to the host executor without starving sibling tasks.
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

/// Sleeps for `duration` on `clock`, resolving early as `true` if `shutdown` triggers first.
pub(crate) async fn sleep_or_shutdown(
    clock: &dyn Clock,
    duration: Duration,
    shutdown: &NotifyFlag,
) -> bool {
    if shutdown.is_triggered() {
        return true;
    }
    let mut shutdown_waiter = shutdown.subscribe();
    let mut sleep = clock.sleep(duration);
    poll_fn(|cx| {
        if shutdown_waiter.poll_triggered(cx).is_ready() {
            return Poll::Ready(true);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        Poll::Pending
    })
    .await
}

// ---------------------------------------------------------------------------
// One-Shot Broadcast Flag (`NotifyFlag`)
// ---------------------------------------------------------------------------

/// One-shot broadcast notification flag supporting multiple concurrent async waiters with O(1)
/// drop-deregistration via [`WaiterSlab`].
pub(crate) struct NotifyFlag {
    triggered: AtomicBool,
    waiters: Mutex<WaiterSlab>,
}

impl NotifyFlag {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            waiters: Mutex::new(WaiterSlab::new()),
        }
    }

    pub(crate) fn trigger(&self) {
        if self.triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let to_wake = {
            let mut slab = lock_unpoisoned(&self.waiters);
            slab.take_all()
        };
        for w in to_wake {
            w.wake();
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    #[must_use]
    pub(crate) fn subscribe(&self) -> NotifyWaiter<'_> {
        NotifyWaiter {
            flag: self,
            slot: None,
        }
    }

    #[must_use]
    pub(crate) fn wait(&self) -> NotifyWaiter<'_> {
        self.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn slab_allocated(&self) -> usize {
        lock_unpoisoned(&self.waiters).allocated
    }

    #[cfg(test)]
    pub(crate) fn slab_active(&self) -> usize {
        lock_unpoisoned(&self.waiters).active
    }

    #[cfg(test)]
    pub(crate) fn slab_len(&self) -> usize {
        lock_unpoisoned(&self.waiters).waiters.len()
    }
}

/// Drop-deregistering waiter handle / [`Future`] subscribed to a [`NotifyFlag`].
pub(crate) struct NotifyWaiter<'a> {
    flag: &'a NotifyFlag,
    slot: Option<usize>,
}

impl NotifyWaiter<'_> {
    pub(crate) fn poll_triggered(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.flag.triggered.load(Ordering::Acquire) {
            if self.slot.is_some() {
                lock_unpoisoned(&self.flag.waiters).deregister(&mut self.slot);
            }
            return Poll::Ready(());
        }
        let mut slab = lock_unpoisoned(&self.flag.waiters);
        if self.flag.triggered.load(Ordering::Acquire) {
            slab.deregister(&mut self.slot);
            return Poll::Ready(());
        }
        slab.register(&mut self.slot, cx.waker());
        Poll::Pending
    }
}

impl Future for NotifyWaiter<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_triggered(cx)
    }
}

impl Drop for NotifyWaiter<'_> {
    fn drop(&mut self) {
        if self.slot.is_some() {
            lock_unpoisoned(&self.flag.waiters).deregister(&mut self.slot);
        }
    }
}

// ---------------------------------------------------------------------------
// Generation-Counted Cancellation-Safe Multi-Waiter Signal (`WakeSignal`)
// ---------------------------------------------------------------------------

const WAITER_SLAB_SHRINK_THRESHOLD: usize = 64;

struct WaiterSlab {
    waiters: Vec<Option<Waker>>,
    free: Vec<usize>,
    active: usize,
    allocated: usize,
}

impl WaiterSlab {
    const fn new() -> Self {
        Self {
            waiters: Vec::new(),
            free: Vec::new(),
            active: 0,
            allocated: 0,
        }
    }

    fn register(&mut self, slot: &mut Option<usize>, waker: &Waker) {
        match *slot {
            Some(id) => {
                if let Some(entry) = self.waiters.get_mut(id) {
                    let was_empty = entry.is_none();
                    if !entry
                        .as_ref()
                        .is_some_and(|existing| existing.will_wake(waker))
                    {
                        *entry = Some(waker.clone());
                    }
                    if was_empty {
                        self.active += 1;
                    }
                }
            }
            None => {
                let id = if let Some(reused) = self.free.pop() {
                    self.waiters[reused] = Some(waker.clone());
                    reused
                } else {
                    let next = self.waiters.len();
                    self.waiters.push(Some(waker.clone()));
                    next
                };
                self.active += 1;
                self.allocated += 1;
                *slot = Some(id);
            }
        }
    }

    fn deregister(&mut self, slot: &mut Option<usize>) {
        if let Some(id) = slot.take() {
            if let Some(entry) = self.waiters.get_mut(id) {
                if entry.take().is_some() {
                    self.active = self.active.saturating_sub(1);
                }
            }
            self.allocated = self.allocated.saturating_sub(1);
            self.free.push(id);
            if self.allocated == 0 && self.waiters.len() >= WAITER_SLAB_SHRINK_THRESHOLD {
                self.waiters.clear();
                self.free.clear();
                if self.waiters.capacity() > WAITER_SLAB_SHRINK_THRESHOLD * 4 {
                    self.waiters.shrink_to(WAITER_SLAB_SHRINK_THRESHOLD);
                    self.free.shrink_to(WAITER_SLAB_SHRINK_THRESHOLD);
                }
            }
        }
    }

    fn take_all(&mut self) -> Vec<Waker> {
        let mut out = Vec::with_capacity(self.active);
        for entry in &mut self.waiters {
            if let Some(w) = entry.take() {
                out.push(w);
            }
        }
        self.active = 0;
        out
    }
}

struct WakeSignalInner {
    generation: u64,
    slab: WaiterSlab,
}

/// Generation-counted multi-waiter notification signal.
pub(crate) struct WakeSignal {
    inner: Mutex<WakeSignalInner>,
}

impl WakeSignal {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(WakeSignalInner {
                generation: 0,
                slab: WaiterSlab::new(),
            }),
        }
    }

    pub(crate) fn notify(&self) {
        let to_wake = {
            let mut st = lock_unpoisoned(&self.inner);
            st.generation = st.generation.wrapping_add(1);
            st.slab.take_all()
        };
        for w in to_wake {
            w.wake();
        }
    }

    pub(crate) fn subscribe(&self) -> WakeSubscription<'_> {
        let seen = lock_unpoisoned(&self.inner).generation;
        WakeSubscription {
            signal: self,
            seen,
            slot: None,
        }
    }

    pub(crate) fn subscribe_owned(self: &Arc<Self>) -> OwnedWakeListener {
        let seen = lock_unpoisoned(&self.inner).generation;
        OwnedWakeListener {
            signal: Arc::clone(self),
            seen,
            slot: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn slab_allocated(&self) -> usize {
        lock_unpoisoned(&self.inner).slab.allocated
    }

    #[cfg(test)]
    pub(crate) fn slab_active(&self) -> usize {
        lock_unpoisoned(&self.inner).slab.active
    }

    #[cfg(test)]
    pub(crate) fn slab_len(&self) -> usize {
        lock_unpoisoned(&self.inner).slab.waiters.len()
    }
}

pub(crate) struct WakeSubscription<'a> {
    signal: &'a WakeSignal,
    seen: u64,
    slot: Option<usize>,
}

impl WakeSubscription<'_> {
    pub(crate) fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = lock_unpoisoned(&self.signal.inner);
        if st.generation != self.seen {
            self.seen = st.generation;
            st.slab.deregister(&mut self.slot);
            return Poll::Ready(());
        }
        st.slab.register(&mut self.slot, cx.waker());
        Poll::Pending
    }

    pub(crate) async fn wait_changed(&mut self) {
        poll_fn(|cx| self.poll_changed(cx)).await;
    }
}

impl Drop for WakeSubscription<'_> {
    fn drop(&mut self) {
        if self.slot.is_some() {
            lock_unpoisoned(&self.signal.inner)
                .slab
                .deregister(&mut self.slot);
        }
    }
}

pub(crate) struct OwnedWakeListener {
    signal: Arc<WakeSignal>,
    seen: u64,
    slot: Option<usize>,
}

impl OwnedWakeListener {
    pub(crate) fn reset_to_current(&mut self) {
        let mut st = lock_unpoisoned(&self.signal.inner);
        self.seen = st.generation;
        st.slab.deregister(&mut self.slot);
    }

    pub(crate) fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = lock_unpoisoned(&self.signal.inner);
        if st.generation != self.seen {
            self.seen = st.generation;
            st.slab.deregister(&mut self.slot);
            return Poll::Ready(());
        }
        st.slab.register(&mut self.slot, cx.waker());
        Poll::Pending
    }
}

impl Drop for OwnedWakeListener {
    fn drop(&mut self) {
        if self.slot.is_some() {
            lock_unpoisoned(&self.signal.inner)
                .slab
                .deregister(&mut self.slot);
        }
    }
}

// ---------------------------------------------------------------------------
// Generic Bounded Async FIFO Queue (`BoundedQueue<T>`)
// ---------------------------------------------------------------------------

pub(crate) enum QueuePushError<T> {
    Full(T),
    Closed(T),
}

struct QueueState<T> {
    buf: VecDeque<T>,
    cap: usize,
    closed: bool,
    close_error: CoreError,
    push_waiters: VecDeque<Waker>,
    pop_waiters: VecDeque<Waker>,
}

/// Generic bounded FIFO async queue with wake-outside-lock semantics.
pub(crate) struct BoundedQueue<T> {
    state: Mutex<QueueState<T>>,
}

impl<T> BoundedQueue<T> {
    #[must_use]
    pub(crate) fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            state: Mutex::new(QueueState {
                buf: VecDeque::with_capacity(cap.min(64)),
                cap,
                closed: false,
                close_error: CoreError::Closed,
                push_waiters: VecDeque::new(),
                pop_waiters: VecDeque::new(),
            }),
        }
    }

    pub(crate) fn len(&self) -> usize {
        lock_unpoisoned(&self.state).buf.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        lock_unpoisoned(&self.state).buf.is_empty()
    }

    pub(crate) fn is_closed(&self) -> bool {
        lock_unpoisoned(&self.state).closed
    }

    pub(crate) fn poll_push_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let mut st = lock_unpoisoned(&self.state);
        if st.closed {
            return Poll::Ready(Err(st.close_error.clone()));
        }
        if st.buf.len() < st.cap {
            return Poll::Ready(Ok(()));
        }
        register_waker_dedup(&mut st.push_waiters, cx.waker());
        Poll::Pending
    }

    pub(crate) fn try_push(&self, item: T) -> Result<(), QueuePushError<T>> {
        let to_wake = {
            let mut st = lock_unpoisoned(&self.state);
            if st.closed {
                return Err(QueuePushError::Closed(item));
            }
            if st.buf.len() >= st.cap {
                return Err(QueuePushError::Full(item));
            }
            st.buf.push_back(item);
            drain_wakers(&mut st.pop_waiters)
        };
        for w in to_wake {
            w.wake();
        }
        Ok(())
    }

    pub(crate) async fn push(&self, mut item: T) -> Result<(), QueuePushError<T>> {
        loop {
            match self.try_push(item) {
                Ok(()) => return Ok(()),
                Err(QueuePushError::Closed(v)) => return Err(QueuePushError::Closed(v)),
                Err(QueuePushError::Full(v)) => {
                    item = v;
                    if poll_fn(|cx| self.poll_push_ready(cx)).await.is_err() {
                        return Err(QueuePushError::Closed(item));
                    }
                }
            }
        }
    }

    pub(crate) fn try_pop(&self) -> Result<T, CoreError> {
        let (res, to_wake) = {
            let mut st = lock_unpoisoned(&self.state);
            if let Some(item) = st.buf.pop_front() {
                (Ok(item), drain_wakers(&mut st.push_waiters))
            } else if st.closed {
                (Err(st.close_error.clone()), Vec::new())
            } else {
                (Err(CoreError::WouldBlock), Vec::new())
            }
        };
        for w in to_wake {
            w.wake();
        }
        res
    }

    pub(crate) fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Result<T, CoreError>> {
        let (res, to_wake) = {
            let mut st = lock_unpoisoned(&self.state);
            if let Some(item) = st.buf.pop_front() {
                (Poll::Ready(Ok(item)), drain_wakers(&mut st.push_waiters))
            } else if st.closed {
                (Poll::Ready(Err(st.close_error.clone())), Vec::new())
            } else {
                register_waker_dedup(&mut st.pop_waiters, cx.waker());
                (Poll::Pending, Vec::new())
            }
        };
        for w in to_wake {
            w.wake();
        }
        res
    }

    pub(crate) fn pop(&self) -> impl Future<Output = Result<T, CoreError>> + Send + '_
    where
        T: Send,
    {
        poll_fn(|cx| self.poll_pop(cx))
    }

    pub(crate) fn close(&self) {
        self.close_with_error(CoreError::Closed);
    }

    pub(crate) fn close_with_error(&self, err: CoreError) {
        let (pw, rw) = {
            let mut st = lock_unpoisoned(&self.state);
            if !st.closed {
                st.closed = true;
                st.close_error = err;
            }
            (
                drain_wakers(&mut st.push_waiters),
                drain_wakers(&mut st.pop_waiters),
            )
        };
        for w in pw {
            w.wake();
        }
        for w in rw {
            w.wake();
        }
    }

    pub(crate) fn close_discard(&self) {
        let (discarded, pw, rw) = {
            let mut st = lock_unpoisoned(&self.state);
            if !st.closed {
                st.closed = true;
            }
            let discarded = core::mem::take(&mut st.buf);
            (
                discarded,
                drain_wakers(&mut st.push_waiters),
                drain_wakers(&mut st.pop_waiters),
            )
        };
        drop(discarded);
        for w in pw {
            w.wake();
        }
        for w in rw {
            w.wake();
        }
    }
}

fn register_waker_dedup(list: &mut VecDeque<Waker>, waker: &Waker) {
    for existing in list.iter_mut() {
        if existing.will_wake(waker) {
            existing.clone_from(waker);
            return;
        }
    }
    list.push_back(waker.clone());
}

fn drain_wakers(list: &mut VecDeque<Waker>) -> Vec<Waker> {
    if list.is_empty() {
        return Vec::new();
    }
    list.drain(..).collect()
}

// ---------------------------------------------------------------------------
// Executor-Neutral Oneshot Channel (`oneshot_channel`)
// ---------------------------------------------------------------------------

struct OneshotState<T> {
    value: Option<T>,
    tx_dropped: bool,
    rx_dropped: bool,
    waker: Option<Waker>,
}

pub(crate) struct OneshotSender<T> {
    state: Arc<Mutex<OneshotState<T>>>,
    sent: bool,
}

pub(crate) struct OneshotReceiver<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

pub(crate) fn oneshot_channel<T>() -> (OneshotSender<T>, OneshotReceiver<T>) {
    let state = Arc::new(Mutex::new(OneshotState {
        value: None,
        tx_dropped: false,
        rx_dropped: false,
        waker: None,
    }));
    (
        OneshotSender {
            state: Arc::clone(&state),
            sent: false,
        },
        OneshotReceiver { state },
    )
}

impl<T> OneshotSender<T> {
    pub(crate) fn is_closed(&self) -> bool {
        lock_unpoisoned(&self.state).rx_dropped
    }

    pub(crate) fn send(mut self, value: T) -> Result<(), T> {
        self.sent = true;
        let waker = {
            let mut st = lock_unpoisoned(&self.state);
            if st.rx_dropped {
                return Err(value);
            }
            st.value = Some(value);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }
}

impl<T> Drop for OneshotReceiver<T> {
    fn drop(&mut self) {
        let mut st = lock_unpoisoned(&self.state);
        st.rx_dropped = true;
        st.waker = None;
    }
}

impl<T> Drop for OneshotSender<T> {
    fn drop(&mut self) {
        if !self.sent {
            let waker = {
                let mut st = lock_unpoisoned(&self.state);
                st.tx_dropped = true;
                st.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }
}

impl<T> Future for OneshotReceiver<T> {
    type Output = Result<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = lock_unpoisoned(&self.state);
        if let Some(val) = st.value.take() {
            return Poll::Ready(Ok(val));
        }
        if st.tx_dropped {
            return Poll::Ready(Err(()));
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

// ---------------------------------------------------------------------------
// Non-Blocking Bounded Permit Pool (`PermitPool` / `OwnedPermit`)
// ---------------------------------------------------------------------------

/// Atomic non-blocking bounded concurrency permit counter.
pub(crate) struct PermitPool {
    active: AtomicUsize,
    max: usize,
}

pub(crate) struct OwnedPermit {
    pool: Arc<PermitPool>,
}

impl PermitPool {
    #[must_use]
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            active: AtomicUsize::new(0),
            max: max.max(1),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<OwnedPermit> {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(OwnedPermit {
                        pool: Arc::clone(self),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for OwnedPermit {
    fn drop(&mut self) {
        self.pool.active.fetch_sub(1, Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// Executor-Neutral Async Lock (`AsyncLock<T>`)
// ---------------------------------------------------------------------------

struct AsyncLockState {
    locked: bool,
    waiters: VecDeque<Waker>,
}

/// Simple fair executor-neutral async mutex (zero `tokio`, zero `unsafe`).
pub(crate) struct AsyncLock<T> {
    state: Mutex<AsyncLockState>,
    value: Mutex<T>,
}

pub(crate) struct AsyncLockGuard<'a, T> {
    lock: &'a AsyncLock<T>,
}

impl<T> AsyncLock<T> {
    #[must_use]
    pub(crate) fn new(value: T) -> Self {
        Self {
            state: Mutex::new(AsyncLockState {
                locked: false,
                waiters: VecDeque::new(),
            }),
            value: Mutex::new(value),
        }
    }

    pub(crate) fn try_lock(&self) -> Option<AsyncLockGuard<'_, T>> {
        let mut st = lock_unpoisoned(&self.state);
        if st.locked {
            None
        } else {
            st.locked = true;
            Some(AsyncLockGuard { lock: self })
        }
    }

    pub(crate) async fn lock(&self) -> AsyncLockGuard<'_, T> {
        poll_fn(|cx| {
            let mut st = lock_unpoisoned(&self.state);
            if !st.locked {
                st.locked = true;
                return Poll::Ready(AsyncLockGuard { lock: self });
            }
            register_waker_dedup(&mut st.waiters, cx.waker());
            Poll::Pending
        })
        .await
    }
}

impl<T> AsyncLockGuard<'_, T> {
    pub(crate) fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.lock.value);
        f(&mut guard)
    }

    pub(crate) fn with_ref<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let guard = lock_unpoisoned(&self.lock.value);
        f(&guard)
    }
}

impl<T> Drop for AsyncLockGuard<'_, T> {
    fn drop(&mut self) {
        let to_wake = {
            let mut st = lock_unpoisoned(&self.lock.state);
            st.locked = false;
            drain_wakers(&mut st.waiters)
        };
        for w in to_wake {
            w.wake();
        }
    }
}

// ---------------------------------------------------------------------------
// Dual-Waker Shared-Writer Fan-Out (`DualWaker`)
// ---------------------------------------------------------------------------

/// Two-slot [`Wake`] fan-out so two concurrent tasks (e.g., `TlsStreamRead` flushing TLS 1.3
/// `KeyUpdate`/alerts and `TlsStreamWrite` writing application data) can share a single
/// underlying `StreamWrite` without ever clobbering each other's wakers.
pub(crate) struct DualWaker {
    slots: Mutex<[Option<Waker>; 2]>,
}

impl DualWaker {
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new([None, None]),
        })
    }

    /// Registers `waker` in slot `idx` (`0` or `1`) without disturbing the sibling slot.
    pub(crate) fn register(&self, idx: usize, waker: &Waker) {
        let mut slots = lock_unpoisoned(&self.slots);
        if let Some(slot) = slots.get_mut(idx) {
            if !slot.as_ref().is_some_and(|w| w.will_wake(waker)) {
                *slot = Some(waker.clone());
            }
        }
    }

    /// Takes the waker stored in slot `idx`, returning it for wake-outside-lock delivery.
    pub(crate) fn take(&self, idx: usize) -> Option<Waker> {
        let mut slots = lock_unpoisoned(&self.slots);
        slots.get_mut(idx).and_then(Option::take)
    }
}

impl Wake for DualWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let [w0, w1] = {
            let mut slots = lock_unpoisoned(&self.slots);
            [slots[0].take(), slots[1].take()]
        };
        if let Some(w) = w0 {
            w.wake();
        }
        if let Some(w) = w1 {
            w.wake();
        }
    }
}

// ---------------------------------------------------------------------------
// Core Stream <-> `futures-io` Bridge (used by `mux`)
// ---------------------------------------------------------------------------

#[cfg(feature = "mux")]
pub(crate) fn core_to_io_error(err: CoreError) -> std::io::Error {
    let kind = match &err {
        CoreError::WouldBlock => std::io::ErrorKind::WouldBlock,
        CoreError::Timeout => std::io::ErrorKind::TimedOut,
        CoreError::UnexpectedEof => std::io::ErrorKind::UnexpectedEof,
        CoreError::Closed => std::io::ErrorKind::BrokenPipe,
        CoreError::TargetRefused => std::io::ErrorKind::ConnectionRefused,
        CoreError::TargetUnreachable => std::io::ErrorKind::HostUnreachable,
        CoreError::InvalidParameter | CoreError::Malformed => std::io::ErrorKind::InvalidInput,
        CoreError::Authentication | CoreError::Denied | CoreError::Revoked => {
            std::io::ErrorKind::PermissionDenied
        }
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, err)
}

#[cfg(feature = "mux")]
pub(crate) fn io_to_core_error(err: std::io::Error, label: &str) -> CoreError {
    if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<CoreError>()) {
        return inner.clone();
    }
    match err.kind() {
        std::io::ErrorKind::WouldBlock => CoreError::WouldBlock,
        std::io::ErrorKind::TimedOut => CoreError::Timeout,
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset => {
            CoreError::UnexpectedEof
        }
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted => CoreError::Closed,
        std::io::ErrorKind::ConnectionRefused => CoreError::TargetRefused,
        std::io::ErrorKind::Interrupted => CoreError::CarrierFailure {
            message: format!("{label} interrupted"),
            transient: true,
        },
        kind => CoreError::CarrierFailure {
            message: format!("{label} io error: {kind:?}"),
            transient: false,
        },
    }
}

/// Bridges Core's split `(StreamRead, StreamWrite)` halves to `futures_io::AsyncRead` and
/// `futures_io::AsyncWrite` with zero `tokio` dependency.
#[cfg(feature = "mux")]
pub(crate) struct StreamHalvesIo<R: StreamRead, W: StreamWrite> {
    read: R,
    write: W,
}

#[cfg(feature = "mux")]
impl<R: StreamRead, W: StreamWrite> StreamHalvesIo<R, W> {
    pub(crate) fn new(read: R, write: W) -> Self {
        Self { read, write }
    }
}

#[cfg(feature = "mux")]
impl<R: StreamRead, W: StreamWrite> futures_io::AsyncRead for StreamHalvesIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.read).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_to_io_error(err))),
        }
    }
}

#[cfg(feature = "mux")]
impl<R: StreamRead, W: StreamWrite> futures_io::AsyncWrite for StreamHalvesIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.write).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_to_io_error(err))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.write).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_to_io_error(err))),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.write).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_to_io_error(err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountWaker {
        wakes: AtomicUsize,
    }

    impl CountWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::Acquire)
        }
    }

    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Regression test for `ST-01`: registering >= 64 waiters on `WakeSignal`, notifying,
    /// then interleaving deregistrations and re-registrations must never panic OOB or lose
    /// wakeups via slot aliasing.
    #[test]
    fn st01_waiter_slab_no_oob_or_slot_aliasing_after_take_all_above_threshold() {
        let signal = WakeSignal::new();
        let total = WAITER_SLAB_SHRINK_THRESHOLD + 32; // 96 >= 64

        let mut subs = Vec::with_capacity(total);
        let mut wakers = Vec::with_capacity(total);
        for _ in 0..total {
            let mut sub = signal.subscribe();
            let cw = CountWaker::new();
            let w = Waker::from(Arc::clone(&cw));
            let mut cx = Context::from_waker(&w);
            assert!(sub.poll_changed(&mut cx).is_pending());
            subs.push(sub);
            wakers.push(cw);
        }
        assert_eq!(signal.slab_allocated(), total);
        assert_eq!(signal.slab_active(), total);

        // Notify drains all active Wakers (`active` becomes 0 while `allocated` stays `total`).
        signal.notify();
        assert_eq!(signal.slab_active(), 0);
        assert_eq!(signal.slab_allocated(), total);
        for cw in &wakers {
            assert_eq!(cw.count(), 1);
        }

        // Deregister first batch of woken subscriptions (previously triggered clear at active==0
        // and caused subsequent drops to push stale IDs onto `free` -> OOB panic!).
        let half = subs.drain(..total / 2).collect::<Vec<_>>();
        drop(half);
        assert_eq!(signal.slab_allocated(), total - total / 2);

        // Interleave fresh registrations while remaining woken subscriptions still hold slot IDs!
        let mut fresh_subs = Vec::new();
        let mut fresh_wakers = Vec::new();
        for _ in 0..32 {
            let mut sub = signal.subscribe();
            let cw = CountWaker::new();
            let w = Waker::from(Arc::clone(&cw));
            let mut cx = Context::from_waker(&w);
            assert!(sub.poll_changed(&mut cx).is_pending());
            fresh_subs.push(sub);
            fresh_wakers.push(cw);
        }

        // Now drop all remaining original woken subscriptions (no stale IDs, no slot theft!).
        drop(subs);
        assert_eq!(signal.slab_allocated(), 32);
        assert_eq!(signal.slab_active(), 32);

        // Notify again: EVERY single fresh waiter MUST be woken (zero lost wakeups)!
        signal.notify();
        for cw in &fresh_wakers {
            assert_eq!(cw.count(), 1, "fresh waiter lost wakeup due to slot aliasing");
        }

        // Dropping all remaining waiters brings allocated back to 0 and shrinks backing vec.
        drop(fresh_subs);
        assert_eq!(signal.slab_allocated(), 0);
        assert_eq!(signal.slab_active(), 0);
        assert_eq!(signal.slab_len(), 0);
    }

    /// Regression test for `ST-04`: `NotifyFlag::subscribe()` and `NotifyFlag::wait()` must
    /// deregister their slab slot on `Drop`, keeping allocated/active counts O(active).
    #[test]
    fn st04_notify_flag_waiters_deregister_on_drop() {
        let flag = NotifyFlag::new();

        for _ in 0..600 {
            let cw = CountWaker::new();
            let w = Waker::from(Arc::clone(&cw));
            let mut cx = Context::from_waker(&w);

            let mut sub = flag.subscribe();
            assert!(sub.poll_triggered(&mut cx).is_pending());
            assert_eq!(flag.slab_allocated(), 1);
            assert_eq!(flag.slab_active(), 1);
            drop(sub);
            assert_eq!(flag.slab_allocated(), 0);
            assert_eq!(flag.slab_active(), 0);

            let mut fut = flag.wait();
            assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
            assert_eq!(flag.slab_allocated(), 1);
            drop(fut);
            assert_eq!(flag.slab_allocated(), 0);
        }

        // Also test burst of 200 concurrent waiters followed by drop of 150 and trigger of 50.
        let mut live = Vec::new();
        let mut live_wakers = Vec::new();
        for _ in 0..200 {
            let mut sub = flag.subscribe();
            let cw = CountWaker::new();
            let w = Waker::from(Arc::clone(&cw));
            let mut cx = Context::from_waker(&w);
            assert!(sub.poll_triggered(&mut cx).is_pending());
            live.push(sub);
            live_wakers.push(cw);
        }
        assert_eq!(flag.slab_allocated(), 200);
        live.truncate(50);
        live_wakers.truncate(50);
        assert_eq!(flag.slab_allocated(), 50);
        assert_eq!(flag.slab_active(), 50);

        flag.trigger();
        for cw in &live_wakers {
            assert_eq!(cw.count(), 1);
        }
        drop(live);
        assert_eq!(flag.slab_allocated(), 0);
        assert_eq!(flag.slab_active(), 0);
        assert_eq!(flag.slab_len(), 0);
    }
}
