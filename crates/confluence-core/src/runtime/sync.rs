//! Runtime-independent synchronization primitives owned by `confluence-core`.
//!
//! None of these wrappers leak third-party channel or lock types into public signatures.

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_broadcast::{InactiveReceiver, Receiver as BcReceiver, Sender as BcSender};
use async_lock::{Semaphore, SemaphoreGuardArc};
use event_listener::{Event, EventListener};

use crate::error::CoreError;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// CloseableSemaphore
// ---------------------------------------------------------------------------

/// Executor-agnostic bounded semaphore that supports atomic shutdown (`close()`),
/// immediately waking all waiting acquirers with [`CoreError::Closed`].
pub(crate) struct CloseableSemaphore {
    sem: Arc<Semaphore>,
    capacity: usize,
    in_use: AtomicUsize,
    closed: AtomicBool,
    close_event: Event,
    zero_event: Event,
}

/// RAII permit acquired from a [`CloseableSemaphore`].
pub(crate) struct SemaphorePermit {
    parent: Arc<CloseableSemaphore>,
    _guard: SemaphoreGuardArc,
}

impl Drop for SemaphorePermit {
    fn drop(&mut self) {
        self.parent.decrement_in_use();
    }
}

#[allow(dead_code)]
impl CloseableSemaphore {
    /// Creates a new open semaphore with `capacity` permits (clamped to at least 1).
    pub fn new(capacity: usize) -> Arc<Self> {
        let cap = capacity.max(1);
        Arc::new(Self {
            sem: Arc::new(Semaphore::new(cap)),
            capacity: cap,
            in_use: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            close_event: Event::new(),
            zero_event: Event::new(),
        })
    }

    #[inline]
    fn decrement_in_use(&self) {
        if self.in_use.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.zero_event.notify(usize::MAX);
        }
    }

    /// Closes the semaphore and immediately wakes all blocked [`Self::acquire`] callers.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_event.notify(usize::MAX);
    }

    /// Returns `true` after [`Self::close`] has been called.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Returns the total configured capacity.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently held permits.
    ///
    /// Uses `Ordering::SeqCst` to complete the four-way Dekker synchronization pair against
    /// [`Self::close`] and [`Self::try_acquire`] / [`Self::acquire`].
    pub fn in_use(&self) -> usize {
        self.in_use.load(Ordering::SeqCst)
    }

    /// Asynchronously waits until [`Self::in_use`] reaches `0`.
    ///
    /// Synchronizes with [`SemaphorePermit::drop`] and the Dekker rollback paths of
    /// [`Self::try_acquire`] / [`Self::acquire`] using `Ordering::SeqCst` check-listen-recheck
    /// so no `1 -> 0` transition wakeup can ever be lost (CE-01).
    pub async fn wait_in_use_zero(&self) {
        loop {
            if self.in_use.load(Ordering::SeqCst) == 0 {
                return;
            }
            let listener = self.zero_event.listen();
            if self.in_use.load(Ordering::SeqCst) == 0 {
                return;
            }
            listener.await;
        }
    }

    /// Returns the number of currently available permits.
    pub fn available(&self) -> usize {
        self.capacity.saturating_sub(self.in_use())
    }

    /// Non-blocking permit acquisition.
    ///
    /// Returns [`CoreError::Closed`] if closed, or [`CoreError::Busy`] if saturated.
    pub fn try_acquire(self: &Arc<Self>) -> Result<SemaphorePermit, CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }
        let Some(guard) = self.sem.try_acquire_arc() else {
            return if self.closed.load(Ordering::Acquire) {
                Err(CoreError::Closed)
            } else {
                Err(CoreError::Busy)
            };
        };
        // Dekker ordering against `close()` so `in_use == 0` after `close()` is never observed
        // prematurely while a permit is being handed out.
        self.in_use.fetch_add(1, Ordering::SeqCst);
        if self.closed.load(Ordering::SeqCst) {
            self.decrement_in_use();
            drop(guard);
            return Err(CoreError::Closed);
        }
        Ok(SemaphorePermit {
            parent: Arc::clone(self),
            _guard: guard,
        })
    }

    /// Asynchronously acquires a permit, aborting immediately with [`CoreError::Closed`]
    /// if the semaphore closes while waiting.
    pub async fn acquire(self: &Arc<Self>) -> Result<SemaphorePermit, CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }

        let mut acq_fut = Box::pin(self.sem.acquire_arc());
        let mut close_listener: Option<EventListener> = None;

        let guard = poll_fn(|cx: &mut Context<'_>| {
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(CoreError::Closed));
            }
            if let Poll::Ready(guard) = acq_fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(guard));
            }
            loop {
                let listener = close_listener.get_or_insert_with(|| self.close_event.listen());
                if self.closed.load(Ordering::Acquire) {
                    return Poll::Ready(Err(CoreError::Closed));
                }
                match Pin::new(listener).poll(cx) {
                    Poll::Ready(()) => {
                        close_listener = None;
                        if self.closed.load(Ordering::Acquire) {
                            return Poll::Ready(Err(CoreError::Closed));
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await?;

        self.in_use.fetch_add(1, Ordering::SeqCst);
        if self.closed.load(Ordering::SeqCst) {
            self.decrement_in_use();
            drop(guard);
            return Err(CoreError::Closed);
        }

        Ok(SemaphorePermit {
            parent: Arc::clone(self),
            _guard: guard,
        })
    }
}

// ---------------------------------------------------------------------------
// Watch<T> / WatchReceiver<T>
// ---------------------------------------------------------------------------

struct WatchState<T> {
    value: T,
    version: u64,
    senders: usize,
}

struct WatchInner<T> {
    state: Mutex<WatchState<T>>,
    /// Lock-free mirror of `state.version` updated with `Ordering::Release` under `state` lock.
    /// Starts at `1` and skips `0` on wrap so `0` is always an uninitialized sentinel for caches.
    version: AtomicU64,
    event: Event,
}

#[inline]
const fn next_watch_version(v: u64) -> u64 {
    let next = v.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Runtime-independent single-value watch publisher notifying all subscribers on update.
pub(crate) struct Watch<T> {
    inner: Arc<WatchInner<T>>,
}

/// Subscriber handle observing updates published through a [`Watch<T>`].
pub(crate) struct WatchReceiver<T> {
    inner: Arc<WatchInner<T>>,
    seen_version: u64,
}

#[allow(dead_code)]
impl<T> Watch<T> {
    /// Creates a watch pair initialized to `initial`.
    pub fn new(initial: T) -> (Self, WatchReceiver<T>) {
        let inner = Arc::new(WatchInner {
            state: Mutex::new(WatchState {
                value: initial,
                version: 1,
                senders: 1,
            }),
            version: AtomicU64::new(1),
            event: Event::new(),
        });
        let rx = WatchReceiver {
            inner: Arc::clone(&inner),
            seen_version: 1,
        };
        (Self { inner }, rx)
    }

    /// Publishes a new value, wakes all waiting receivers, and drops the retired value strictly
    /// after releasing the internal mutex (preventing re-entrant destructor deadlocks).
    pub fn send(&self, value: T) {
        let old = {
            let mut st = lock_unpoisoned(&self.inner.state);
            let old = core::mem::replace(&mut st.value, value);
            let next_ver = next_watch_version(st.version);
            st.version = next_ver;
            self.inner.version.store(next_ver, Ordering::Release);
            old
        };
        self.inner.event.notify(usize::MAX);
        drop(old);
    }

    /// Replaces the stored value atomically, advances the version, invokes `on_commit` while
    /// still holding the watch lock, and returns the retired value WITHOUT notifying or dropping
    /// it so the caller can release outer locks before notifying waiters and dropping `old`.
    pub fn replace_with_commit(&self, value: T, on_commit: impl FnOnce(u64)) -> T {
        let mut st = lock_unpoisoned(&self.inner.state);
        let old = core::mem::replace(&mut st.value, value);
        let next_ver = next_watch_version(st.version);
        st.version = next_ver;
        self.inner.version.store(next_ver, Ordering::Release);
        on_commit(next_ver);
        old
    }

    /// Wakes all receivers awaiting updates after a [`Self::replace_with_commit`].
    #[inline]
    pub fn notify_waiters(&self) {
        self.inner.event.notify(usize::MAX);
    }

    /// Conditionally replaces the stored value WITHOUT changing the version or notifying waiters,
    /// returning any retired value so the caller drops it outside the lock.
    pub fn replace_silent_if(&self, f: impl FnOnce(&T) -> Option<T>) -> Option<T> {
        let mut st = lock_unpoisoned(&self.inner.state);
        f(&st.value).map(|new_val| core::mem::replace(&mut st.value, new_val))
    }

    /// Lock-free load of the latest committed version (`>= 1`).
    #[inline]
    pub fn version(&self) -> u64 {
        self.inner.version.load(Ordering::Acquire)
    }

    /// Reads the current value and its exact committed version atomically under the watch lock.
    pub fn borrow_with_version<R>(&self, f: impl FnOnce(&T) -> R) -> (u64, R) {
        let st = lock_unpoisoned(&self.inner.state);
        (st.version, f(&st.value))
    }

    /// Mutates the value in place and notifies receivers iff `f` returns `true`.
    pub fn send_if_modified(&self, f: impl FnOnce(&mut T) -> bool) -> bool {
        let modified = {
            let mut st = lock_unpoisoned(&self.inner.state);
            if f(&mut st.value) {
                let next_ver = next_watch_version(st.version);
                st.version = next_ver;
                self.inner.version.store(next_ver, Ordering::Release);
                true
            } else {
                false
            }
        };
        if modified {
            self.inner.event.notify(usize::MAX);
        }
        modified
    }

    /// Reads the current value by closure without cloning.
    pub fn borrow_with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let st = lock_unpoisoned(&self.inner.state);
        f(&st.value)
    }

    /// Creates a new [`WatchReceiver`] positioned at the current version.
    pub fn subscribe(&self) -> WatchReceiver<T> {
        let version = lock_unpoisoned(&self.inner.state).version;
        WatchReceiver {
            inner: Arc::clone(&self.inner),
            seen_version: version,
        }
    }
}

#[allow(dead_code)]
impl<T: Clone> Watch<T> {
    /// Returns a clone of the current value.
    pub fn borrow_cloned(&self) -> T {
        lock_unpoisoned(&self.inner.state).value.clone()
    }

    /// Atomically creates a [`WatchReceiver`] positioned at the current version AND returns
    /// the corresponding value from that exact version.
    pub fn subscribe_with_value(&self) -> (WatchReceiver<T>, T) {
        let st = lock_unpoisoned(&self.inner.state);
        let rx = WatchReceiver {
            inner: Arc::clone(&self.inner),
            seen_version: st.version,
        };
        (rx, st.value.clone())
    }
}

impl<T> Clone for Watch<T> {
    fn clone(&self) -> Self {
        {
            let mut st = lock_unpoisoned(&self.inner.state);
            st.senders = st.senders.saturating_add(1);
        }
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Drop for Watch<T> {
    fn drop(&mut self) {
        let notify = {
            let mut st = lock_unpoisoned(&self.inner.state);
            st.senders = st.senders.saturating_sub(1);
            st.senders == 0
        };
        if notify {
            self.inner.event.notify(usize::MAX);
        }
    }
}

#[allow(dead_code)]
impl<T> WatchReceiver<T> {
    /// Reads the current value via closure.
    pub fn borrow_with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let st = lock_unpoisoned(&self.inner.state);
        f(&st.value)
    }

    /// Returns `true` if a newer value has been published since this receiver last marked seen.
    pub fn has_changed(&self) -> bool {
        lock_unpoisoned(&self.inner.state).version != self.seen_version
    }

    /// Marks the current version as seen.
    pub fn mark_seen(&mut self) {
        self.seen_version = lock_unpoisoned(&self.inner.state).version;
    }

    /// Waits for a newer value than last seen.
    ///
    /// Returns `true` when a new value is available (and marks it seen), or `false` if all
    /// [`Watch`] senders have been dropped with no unseen value remaining.
    pub async fn changed(&mut self) -> bool {
        loop {
            {
                let st = lock_unpoisoned(&self.inner.state);
                if st.version != self.seen_version {
                    self.seen_version = st.version;
                    return true;
                }
                if st.senders == 0 {
                    return false;
                }
            }
            let listener = self.inner.event.listen();
            {
                let st = lock_unpoisoned(&self.inner.state);
                if st.version != self.seen_version {
                    self.seen_version = st.version;
                    return true;
                }
                if st.senders == 0 {
                    return false;
                }
            }
            listener.await;
        }
    }
}

#[allow(dead_code)]
impl<T: Clone> WatchReceiver<T> {
    /// Returns a clone of the current value.
    pub fn borrow_cloned(&self) -> T {
        lock_unpoisoned(&self.inner.state).value.clone()
    }

    /// Atomically reads the current value and advances this receiver's cursor to its version.
    pub fn borrow_and_mark_seen(&mut self) -> T {
        let st = lock_unpoisoned(&self.inner.state);
        self.seen_version = st.version;
        st.value.clone()
    }

    /// Waits for a newer version than last seen and atomically returns that version's value
    /// while advancing the receiver's cursor, or `None` if all senders have been dropped.
    pub async fn changed_value(&mut self) -> Option<T> {
        loop {
            {
                let st = lock_unpoisoned(&self.inner.state);
                if st.version != self.seen_version {
                    self.seen_version = st.version;
                    return Some(st.value.clone());
                }
                if st.senders == 0 {
                    return None;
                }
            }
            let listener = self.inner.event.listen();
            {
                let st = lock_unpoisoned(&self.inner.state);
                if st.version != self.seen_version {
                    self.seen_version = st.version;
                    return Some(st.value.clone());
                }
                if st.senders == 0 {
                    return None;
                }
            }
            listener.await;
        }
    }
}

impl<T> Clone for WatchReceiver<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            seen_version: self.seen_version,
        }
    }
}

// ---------------------------------------------------------------------------
// Overflow-Reporting Broadcast Channel (backs RevocationSender / RevocationReceiver)
// ---------------------------------------------------------------------------

/// Error returned by [`BroadcastReceiver::recv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BroadcastRecvError {
    /// Receiver fell behind and missed exactly `u64` broadcast messages.
    Lagged(u64),
    /// All senders were dropped and no buffered messages remain.
    Closed,
}

/// Bounded overflow-mode broadcast publisher that never blocks senders and tracks exact receiver lag.
pub(crate) struct BroadcastSender<T> {
    tx: BcSender<T>,
    _keep_alive: InactiveReceiver<T>,
}

impl<T: Clone> Clone for BroadcastSender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            _keep_alive: self._keep_alive.clone(),
        }
    }
}

/// Subscriber handle for [`BroadcastSender<T>`].
pub(crate) struct BroadcastReceiver<T> {
    rx: BcReceiver<T>,
}

impl<T: Clone> BroadcastSender<T> {
    /// Creates an overflow-mode broadcast channel with `capacity` (clamped to at least 1).
    pub fn channel(capacity: usize) -> (Self, BroadcastReceiver<T>) {
        let cap = capacity.max(1);
        let (mut tx, rx) = async_broadcast::broadcast(cap);
        tx.set_overflow(true);
        tx.set_await_active(false);
        let keep_alive = tx.new_receiver().deactivate();
        let sender = Self {
            tx,
            _keep_alive: keep_alive,
        };
        (sender, BroadcastReceiver { rx })
    }

    /// Broadcasts `item` without blocking. If any receiver's buffer is full, oldest unread items
    /// are overwritten and that receiver will observe [`BroadcastRecvError::Lagged`].
    pub fn send(&self, item: T) {
        let _ = self.tx.try_broadcast(item);
    }

    /// Creates a new active subscriber starting from future broadcasts.
    pub fn subscribe(&self) -> BroadcastReceiver<T> {
        BroadcastReceiver {
            rx: self.tx.new_receiver(),
        }
    }
}

impl<T: Clone> BroadcastReceiver<T> {
    /// Receives the next broadcast item, reporting exact lag counts on overflow.
    pub async fn recv(&mut self) -> Result<T, BroadcastRecvError> {
        match self.rx.recv_direct().await {
            Ok(item) => Ok(item),
            Err(async_broadcast::RecvError::Overflowed(skipped)) => {
                Err(BroadcastRecvError::Lagged(skipped))
            }
            Err(async_broadcast::RecvError::Closed) => Err(BroadcastRecvError::Closed),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::runtime::TaskSpawner;
    use crate::testing::TestSpawner;

    #[test]
    fn closeable_semaphore_wakes_waiters_on_close() {
        let spawner = TestSpawner::new();
        let sem = CloseableSemaphore::new(1);
        let p1 = sem.try_acquire().unwrap();
        assert_eq!(sem.in_use(), 1);
        assert_eq!(sem.available(), 0);
        assert!(matches!(sem.try_acquire(), Err(CoreError::Busy)));

        let sem2 = Arc::clone(&sem);
        let (tx, mut rx) = Watch::new(None::<Result<(), CoreError>>);
        spawner.spawn(Box::pin(async move {
            let res = sem2.acquire().await.map(|_| ());
            tx.send(Some(res));
        }));
        spawner.drive_until_idle();
        assert!(rx.borrow_cloned().is_none());

        sem.close();
        assert!(sem.is_closed());
        spawner.drive_until_idle();
        assert_eq!(rx.borrow_cloned(), Some(Err(CoreError::Closed)));
        assert!(matches!(sem.try_acquire(), Err(CoreError::Closed)));

        drop(p1);
        assert_eq!(sem.in_use(), 0);
        assert!(rx.has_changed());
        rx.mark_seen();
        assert!(!rx.has_changed());
    }

    #[test]
    fn watch_notifies_and_closes_on_sender_drop() {
        let spawner = TestSpawner::new();
        let (tx, mut rx) = Watch::new(10u32);
        let tx2 = tx.clone();

        tx.send(20);
        assert!(rx.has_changed());
        assert_eq!(spawner.try_block_on(rx.changed()), Some(true));
        assert_eq!(rx.borrow_cloned(), 20);
        assert!(!rx.has_changed());

        drop(tx);
        tx2.send(30);
        assert_eq!(spawner.try_block_on(rx.changed()), Some(true));
        assert_eq!(rx.borrow_cloned(), 30);

        drop(tx2);
        assert_eq!(spawner.try_block_on(rx.changed()), Some(false));
    }

    #[test]
    fn watch_send_reentrant_drop_does_not_deadlock() {
        struct ReentrantVal {
            id: u32,
            rx: Option<WatchReceiver<Arc<ReentrantVal>>>,
            observed_on_drop: Arc<AtomicUsize>,
        }
        impl Drop for ReentrantVal {
            fn drop(&mut self) {
                if let Some(rx) = &self.rx {
                    let cur = rx.borrow_with(|v| v.id);
                    self.observed_on_drop.store(cur as usize, Ordering::SeqCst);
                }
            }
        }

        let observed = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = Watch::new(Arc::new(ReentrantVal {
            id: 1,
            rx: None,
            observed_on_drop: Arc::clone(&observed),
        }));
        tx.send(Arc::new(ReentrantVal {
            id: 2,
            rx: Some(rx.clone()),
            observed_on_drop: Arc::clone(&observed),
        }));
        // Replacing id=2 drops it OUTSIDE the Watch mutex -> reading `rx` inside Drop sees id=3!
        tx.send(Arc::new(ReentrantVal {
            id: 3,
            rx: None,
            observed_on_drop: Arc::clone(&observed),
        }));
        assert_eq!(observed.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn broadcast_reports_exact_lag_and_handles_zero_subscribers() {
        let spawner = TestSpawner::new();
        let (tx, mut rx) = BroadcastSender::<u32>::channel(2);

        // Overflow capacity 2 by sending 5 items: items 1, 2, 3 are overwritten (3 lagged).
        for i in 1..=5 {
            tx.send(i);
        }
        assert_eq!(
            spawner.try_block_on(rx.recv()),
            Some(Err(BroadcastRecvError::Lagged(3)))
        );
        assert_eq!(spawner.try_block_on(rx.recv()), Some(Ok(4)));
        assert_eq!(spawner.try_block_on(rx.recv()), Some(Ok(5)));

        // Dropping all active receivers must NOT prevent sending or later subscribing.
        drop(rx);
        tx.send(6);
        let mut rx2 = tx.subscribe();
        tx.send(7);
        assert_eq!(spawner.try_block_on(rx2.recv()), Some(Ok(7)));

        drop(tx);
        assert_eq!(
            spawner.try_block_on(rx2.recv()),
            Some(Err(BroadcastRecvError::Closed))
        );
    }

    #[test]
    fn closeable_semaphore_seqcst_dekker_close_in_use_vs_try_acquire() {
        use std::sync::Barrier;
        use std::thread;

        // PR-0003 3C: Race `close()` + `in_use()` (SeqCst) against `try_acquire()` across real
        // OS threads. Whenever the closer observes `in_use() == 0` after `close()`, no concurrent
        // `try_acquire()` may hold a live permit past that observation!
        for _ in 0..200 {
            let sem = CloseableSemaphore::new(4);
            let barrier = Arc::new(Barrier::new(3));
            let closer_saw_zero = Arc::new(AtomicBool::new(false));
            let held_when_zero = Arc::new(AtomicBool::new(false));

            let sem_c = Arc::clone(&sem);
            let bar_c = Arc::clone(&barrier);
            let zero_c = Arc::clone(&closer_saw_zero);
            let closer = thread::spawn(move || {
                bar_c.wait();
                sem_c.close();
                if sem_c.in_use() == 0 {
                    zero_c.store(true, Ordering::SeqCst);
                }
            });

            let mut acquirers = Vec::new();
            for _ in 0..2 {
                let sem_a = Arc::clone(&sem);
                let bar_a = Arc::clone(&barrier);
                let zero_a = Arc::clone(&closer_saw_zero);
                let bad_a = Arc::clone(&held_when_zero);
                acquirers.push(thread::spawn(move || {
                    bar_a.wait();
                    if let Ok(_permit) = sem_a.try_acquire() {
                        // While `_permit` is still live, `closer` MUST NOT have observed `in_use() == 0`!
                        if zero_a.load(Ordering::SeqCst) {
                            bad_a.store(true, Ordering::SeqCst);
                        }
                        thread::yield_now();
                        if zero_a.load(Ordering::SeqCst) {
                            bad_a.store(true, Ordering::SeqCst);
                        }
                    }
                }));
            }

            closer.join().unwrap();
            for h in acquirers {
                h.join().unwrap();
            }
            assert!(
                !held_when_zero.load(Ordering::SeqCst),
                "Dekker violation: closer saw in_use() == 0 while a permit was still held"
            );
            assert_eq!(sem.in_use(), 0);
        }
    }

    #[test]
    fn regression_ce01_closeable_semaphore_wait_in_use_zero_wakes_on_drop_and_dekker_rollback() {
        use core::task::{Context, Waker};
        use std::sync::Barrier;
        use std::thread;

        struct ThreadWaker(thread::Thread);
        impl std::task::Wake for ThreadWaker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.unpark();
            }
        }

        // Part 1: Deterministic permit drop wakes `wait_in_use_zero` after `close()`.
        let spawner = TestSpawner::new();
        let sem = CloseableSemaphore::new(2);
        let permit = sem.try_acquire().unwrap();
        sem.close();
        assert_eq!(sem.in_use(), 1);

        let woken = Arc::new(AtomicBool::new(false));
        let sem_w = Arc::clone(&sem);
        let woken_w = Arc::clone(&woken);
        spawner.spawn(Box::pin(async move {
            sem_w.wait_in_use_zero().await;
            woken_w.store(true, Ordering::SeqCst);
        }));
        spawner.drive_until_idle();
        assert!(!woken.load(Ordering::SeqCst));

        drop(permit);
        spawner.drive_until_idle();
        assert!(
            woken.load(Ordering::SeqCst),
            "CE-01: wait_in_use_zero MUST wake immediately when final permit drops"
        );

        // Part 2: Direct Dekker rollback path (`in_use` bumped 0 -> 1 after `close()`, then
        // rolled back via `decrement_in_use` without returning a permit) wakes `wait_in_use_zero`.
        let sem2 = CloseableSemaphore::new(2);
        sem2.close();
        sem2.in_use.fetch_add(1, Ordering::SeqCst);
        let woken2 = Arc::new(AtomicBool::new(false));
        let sem2_w = Arc::clone(&sem2);
        let woken2_w = Arc::clone(&woken2);
        spawner.spawn(Box::pin(async move {
            sem2_w.wait_in_use_zero().await;
            woken2_w.store(true, Ordering::SeqCst);
        }));
        spawner.drive_until_idle();
        assert!(!woken2.load(Ordering::SeqCst));
        sem2.decrement_in_use();
        spawner.drive_until_idle();
        assert!(
            woken2.load(Ordering::SeqCst),
            "CE-01: wait_in_use_zero MUST wake on Dekker rollback to 0"
        );

        // Part 3: Multi-threaded barrier stress racing `close()` + `wait_in_use_zero()` against
        // concurrent `try_acquire()` calls so any Dekker rollback wakeup loss would deadlock.
        for _ in 0..200 {
            let sem = CloseableSemaphore::new(4);
            let barrier = Arc::new(Barrier::new(3));

            let sem_c = Arc::clone(&sem);
            let bar_c = Arc::clone(&barrier);
            let waiter = thread::spawn(move || {
                bar_c.wait();
                sem_c.close();
                let mut fut = core::pin::pin!(sem_c.wait_in_use_zero());
                let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
                let mut cx = Context::from_waker(&waker);
                while fut.as_mut().poll(&mut cx).is_pending() {
                    thread::park();
                }
                assert_eq!(sem_c.in_use(), 0);
            });

            let mut acquirers = Vec::new();
            for _ in 0..2 {
                let sem_a = Arc::clone(&sem);
                let bar_a = Arc::clone(&barrier);
                acquirers.push(thread::spawn(move || {
                    bar_a.wait();
                    let _ = sem_a.try_acquire();
                }));
            }

            for h in acquirers {
                h.join().unwrap();
            }
            waiter.join().unwrap();
        }
    }
}
