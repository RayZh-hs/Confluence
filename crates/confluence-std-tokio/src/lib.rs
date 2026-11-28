//! Leaf Tokio runtime adapter bridging [`confluence_core::runtime`] (`Clock`, `TaskSpawner`,
//! and `Runtime`).
//!
//! `confluence-std-tokio` depends strictly on `confluence-core` (default features) and `tokio`
//! with only `rt` and `time` enabled (zero `net`, zero `fs`, zero `full`). No Layer 1–3
//! `confluence-std-*` crate depends on this crate; embedders may swap it out for any other
//! executor or [`confluence_core::runtime::Runtime`] implementation at process bootstrap.
//!
//! # Shared Clock Domain Guarantee
//!
//! [`confluence_core::Node::add_scope`] requires exact `Arc::ptr_eq` identity on
//! `Runtime::clock` between the [`confluence_core::Node`] and every mounted
//! [`confluence_core::ScopeInstance`]. Construct a single [`TokioRuntime`] (or clone one
//! [`Runtime`] returned by [`tokio_runtime`]) and pass [`TokioRuntime::runtime`] into both the
//! `Node` and every mounted `ScopeInstance`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use core::future::{Future, pending, ready};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime, TaskSpawner, WallClock};
use tokio::runtime::{Handle, TryCurrentError};
use tokio::time::{Instant, Sleep};

// ---------------------------------------------------------------------------
// TokioClock
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TokioClockInner {
    origin: Instant,
    handle: Option<Handle>,
    floor_nanos: AtomicU64,
}

/// Monotonic [`Clock`] backed by [`tokio::time::Instant`] and [`tokio::time::sleep_until`].
///
/// Captures a single monotonic origin instant at construction and optionally binds to an explicit
/// [`tokio::runtime::Handle`]:
///
/// - [`Clock::now`] is lock-free and strictly non-decreasing (enforcing an atomic high-water floor).
/// - [`Clock::sleep_until`] checks `deadline <= self.now()` synchronously and returns an
///   immediately ready future without registering a Tokio timer wheel entry.
/// - Pending deadlines instantiate [`tokio::time::sleep_until`] lazily on first poll within the
///   bound runtime handle's context, so creating a deadline future off-runtime never panics.
/// - Dropping the returned `BoxFuture` immediately drops the underlying [`tokio::time::Sleep`],
///   cancelling the timer wheel registration cleanly.
#[derive(Debug, Clone)]
pub struct TokioClock {
    inner: Arc<TokioClockInner>,
}

impl TokioClock {
    /// Creates a `TokioClock` anchored at `tokio::time::Instant::now()`.
    ///
    /// If invoked inside an active Tokio runtime, binds automatically to its [`Handle`].
    #[must_use]
    pub fn new() -> Self {
        match Handle::try_current() {
            Ok(handle) => Self::with_handle(handle),
            Err(_) => Self {
                inner: Arc::new(TokioClockInner {
                    origin: Instant::now(),
                    handle: None,
                    floor_nanos: AtomicU64::new(0),
                }),
            },
        }
    }

    /// Creates a `TokioClock` bound to the currently active Tokio runtime [`Handle`].
    ///
    /// # Panics
    ///
    /// Panics if called outside the context of a Tokio runtime. Use [`Self::try_current`],
    /// [`Self::with_handle`], or [`Self::new`] when no runtime may be active.
    #[must_use]
    pub fn current() -> Self {
        Self::with_handle(Handle::current())
    }

    /// Attempts to create a `TokioClock` bound to the currently active Tokio runtime [`Handle`].
    pub fn try_current() -> Result<Self, TryCurrentError> {
        Handle::try_current().map(Self::with_handle)
    }

    /// Creates a `TokioClock` explicitly bound to `handle`.
    ///
    /// The origin instant is captured inside `handle.enter()` so paused Tokio time on `handle`
    /// is respected consistently.
    #[must_use]
    pub fn with_handle(handle: Handle) -> Self {
        let origin = {
            let _enter = handle.enter();
            Instant::now()
        };
        Self {
            inner: Arc::new(TokioClockInner {
                origin,
                handle: Some(handle),
                floor_nanos: AtomicU64::new(0),
            }),
        }
    }

    /// Returns the captured monotonic origin instant.
    #[must_use]
    pub fn origin(&self) -> Instant {
        self.inner.origin
    }

    /// Returns the bound Tokio runtime [`Handle`], if captured at construction.
    #[must_use]
    pub fn handle(&self) -> Option<&Handle> {
        self.inner.handle.as_ref()
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

struct LazyTokioSleep<'a> {
    clock: &'a TokioClock,
    deadline: MonotonicTime,
    target: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Future for LazyTokioSleep<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.clock.now() >= self.deadline {
            return Poll::Ready(());
        }

        let _enter = self.clock.inner.handle.as_ref().map(Handle::enter);
        let target = self.target;
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
        sleep.as_mut().poll(cx)
    }
}

impl Clock for TokioClock {
    fn now(&self) -> MonotonicTime {
        let elapsed_ns = {
            let _enter = self.inner.handle.as_ref().map(Handle::enter);
            self.inner.origin.elapsed().as_nanos()
        };
        let raw = u64::try_from(elapsed_ns).unwrap_or(u64::MAX);
        let prev = self.inner.floor_nanos.fetch_max(raw, Ordering::AcqRel);
        MonotonicTime::from_nanos(prev.max(raw))
    }

    fn sleep_until(&self, deadline: MonotonicTime) -> BoxFuture<'_, ()> {
        if deadline <= self.now() {
            return Box::pin(ready(()));
        }

        let offset = Duration::from_nanos(deadline.as_nanos());
        match self.inner.origin.checked_add(offset) {
            Some(target) => Box::pin(LazyTokioSleep {
                clock: self,
                deadline,
                target,
                sleep: None,
            }),
            None => Box::pin(pending()),
        }
    }
}

// ---------------------------------------------------------------------------
// TokioSpawner
// ---------------------------------------------------------------------------

/// [`TaskSpawner`] delegating background task execution to a [`tokio::runtime::Handle`].
#[derive(Debug, Clone)]
pub struct TokioSpawner {
    handle: Handle,
}

impl TokioSpawner {
    /// Wraps an explicit Tokio runtime [`Handle`].
    #[must_use]
    pub const fn new(handle: Handle) -> Self {
        Self { handle }
    }

    /// Captures the currently active Tokio runtime [`Handle`].
    ///
    /// # Panics
    ///
    /// Panics if called outside the context of a Tokio runtime. Use [`Self::try_current`] or
    /// [`Self::new`] when a runtime may not be entered.
    #[must_use]
    pub fn current() -> Self {
        Self {
            handle: Handle::current(),
        }
    }

    /// Attempts to capture the currently active Tokio runtime [`Handle`].
    pub fn try_current() -> Result<Self, TryCurrentError> {
        Handle::try_current().map(|handle| Self { handle })
    }

    /// Returns a reference to the underlying Tokio runtime [`Handle`].
    #[must_use]
    pub const fn handle(&self) -> &Handle {
        &self.handle
    }
}

impl TaskSpawner for TokioSpawner {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        drop(self.handle.spawn(task));
    }
}

// ---------------------------------------------------------------------------
// TokioRuntime (Single Shared Clock Domain Factory)
// ---------------------------------------------------------------------------

/// Shared-clock-domain factory pairing one [`TokioClock`] and one [`TokioSpawner`] bound to a
/// single [`tokio::runtime::Handle`].
///
/// Every call to [`Self::runtime`] (including across clones of `TokioRuntime`) returns a
/// [`Runtime`] clone backed by the **exact same** `Arc<dyn Clock>` instance, guaranteeing that
/// multiple [`confluence_core::ScopeInstance`]s mount cleanly onto a shared
/// [`confluence_core::Node`] (`Arc::ptr_eq(&node.runtime.clock, &scope.runtime.clock)`).
#[derive(Debug, Clone)]
pub struct TokioRuntime {
    clock: Arc<TokioClock>,
    spawner: Arc<TokioSpawner>,
    core_runtime: Runtime,
}

impl TokioRuntime {
    /// Constructs a `TokioRuntime` bound explicitly to `handle` using
    /// [`confluence_core::runtime::SystemWallClock`].
    ///
    /// The underlying Tokio runtime must have its time driver enabled (`enable_time`).
    #[must_use]
    pub fn from_handle(handle: Handle) -> Self {
        let clock = Arc::new(TokioClock::with_handle(handle.clone()));
        let spawner = Arc::new(TokioSpawner::new(handle));
        let core_runtime = Runtime::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&spawner) as Arc<dyn TaskSpawner>,
        );
        Self {
            clock,
            spawner,
            core_runtime,
        }
    }

    /// Constructs a `TokioRuntime` bound to the currently active Tokio runtime [`Handle`].
    ///
    /// # Panics
    ///
    /// Panics if called outside the context of a Tokio runtime. Use [`Self::try_from_current`] or
    /// [`Self::from_handle`] when a runtime may not be entered.
    #[must_use]
    pub fn from_current() -> Self {
        Self::from_handle(Handle::current())
    }

    /// Attempts to construct a `TokioRuntime` bound to the currently active Tokio runtime
    /// [`Handle`].
    pub fn try_from_current() -> Result<Self, TryCurrentError> {
        Handle::try_current().map(Self::from_handle)
    }

    /// Replaces the [`WallClock`] used by [`Runtime`] handles produced by this `TokioRuntime`.
    #[must_use]
    pub fn with_wall_clock(mut self, wall_clock: Arc<dyn WallClock>) -> Self {
        self.core_runtime = self.core_runtime.with_wall_clock(wall_clock);
        self
    }

    /// Returns a cloned [`Runtime`] sharing this instance's single `Arc<dyn Clock>` and
    /// `Arc<dyn TaskSpawner>`.
    #[must_use]
    pub fn runtime(&self) -> Runtime {
        self.core_runtime.clone()
    }

    /// Consumes this `TokioRuntime` and returns its [`Runtime`].
    #[must_use]
    pub fn into_core_runtime(self) -> Runtime {
        self.core_runtime
    }

    /// Returns the shared [`TokioClock`] backing this runtime.
    #[must_use]
    pub fn clock(&self) -> &Arc<TokioClock> {
        &self.clock
    }

    /// Returns the shared [`TokioSpawner`] backing this runtime.
    #[must_use]
    pub fn spawner(&self) -> &Arc<TokioSpawner> {
        &self.spawner
    }

    /// Returns the bound Tokio runtime [`Handle`].
    #[must_use]
    pub fn handle(&self) -> &Handle {
        self.spawner.handle()
    }
}

impl From<TokioRuntime> for Runtime {
    fn from(rt: TokioRuntime) -> Self {
        rt.into_core_runtime()
    }
}

/// Convenience helper constructing a single-clock-domain [`Runtime`] bound to `handle`.
#[must_use]
pub fn tokio_runtime(handle: Handle) -> Runtime {
    TokioRuntime::from_handle(handle).into_core_runtime()
}

/// Convenience helper constructing a single-clock-domain [`Runtime`] bound to the active Tokio
/// runtime.
///
/// # Panics
///
/// Panics if called outside the context of a Tokio runtime.
#[must_use]
pub fn current_tokio_runtime() -> Runtime {
    TokioRuntime::from_current().into_core_runtime()
}

#[cfg(test)]
mod tests {
    use core::task::Waker;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use confluence_core::{CoreError, Node, ScopeInstance, ScopeKeypair};
    use tokio::sync::oneshot;

    use super::*;

    fn build_current_thread_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn clock_now_is_monotonic_and_past_deadlines_resolve_immediately() {
        let rt = build_current_thread_rt();
        rt.block_on(async {
            let tokio_rt = TokioRuntime::from_current();
            let clock = tokio_rt.clock();

            let mut prev = clock.now();
            for _ in 0..50 {
                let next = clock.now();
                assert!(next >= prev, "Clock::now() must be non-decreasing");
                prev = next;
            }

            // Past and current deadlines resolve synchronously on first poll without registering
            // a Tokio timer wheel entry.
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);

            let mut zero_sleep = clock.sleep_until(MonotonicTime::ZERO);
            assert!(zero_sleep.as_mut().poll(&mut cx).is_ready());

            let now = clock.now();
            let mut now_sleep = clock.sleep_until(now);
            assert!(now_sleep.as_mut().poll(&mut cx).is_ready());

            let mut zero_dur = clock.sleep(Duration::ZERO);
            assert!(zero_dur.as_mut().poll(&mut cx).is_ready());
        });
    }

    #[test]
    fn clock_sleep_wakes_after_duration_and_cancels_cleanly_on_drop() {
        let rt = build_current_thread_rt();
        rt.block_on(async {
            let clock = TokioClock::current();

            // Cancel a long sleep cleanly before firing.
            {
                let mut long_sleep = clock.sleep(Duration::from_secs(3600));
                let waker = Waker::noop();
                let mut cx = Context::from_waker(waker);
                assert!(long_sleep.as_mut().poll(&mut cx).is_pending());
            }

            // Short real sleep wakes promptly and advances monotonic time.
            let start = clock.now();
            let target = Duration::from_millis(20);
            clock.sleep(target).await;
            let elapsed = clock.now().saturating_duration_since(start);
            assert!(
                elapsed >= Duration::from_millis(15),
                "expected >= 15ms elapsed, got {elapsed:?}"
            );

            // Overflowing deadline stays pending cleanly without panicking.
            let mut huge = clock.sleep_until(MonotonicTime::from_nanos(u64::MAX));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(huge.as_mut().poll(&mut cx).is_pending());
        });
    }

    #[test]
    fn spawner_executes_tasks_across_current_and_multi_thread_runtimes() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_time()
            .build()
            .unwrap();

        let tokio_rt = TokioRuntime::from_handle(rt.handle().clone());
        let counter = Arc::new(AtomicUsize::new(0));
        let done_flag = Arc::new(AtomicBool::new(false));

        rt.block_on(async {
            let mut rxs = Vec::new();
            for _ in 0..8 {
                let (tx, rx) = oneshot::channel();
                let counter_clone = Arc::clone(&counter);
                let clock = Arc::clone(tokio_rt.clock());
                tokio_rt.spawner().spawn(Box::pin(async move {
                    clock.sleep(Duration::from_millis(5)).await;
                    counter_clone.fetch_add(1, Ordering::AcqRel);
                    let _ = tx.send(());
                }));
                rxs.push(rx);
            }
            for rx in rxs {
                rx.await.unwrap();
            }
            done_flag.store(true, Ordering::Release);
        });

        assert!(done_flag.load(Ordering::Acquire));
        assert_eq!(counter.load(Ordering::Acquire), 8);
    }

    #[test]
    fn single_tokio_runtime_mounts_multiple_scopes_onto_shared_node() {
        let rt = build_current_thread_rt();
        rt.block_on(async {
            let shared = TokioRuntime::from_current();
            let shared_clone = shared.clone();

            // All clones share the exact same `Arc<dyn Clock>` pointer.
            let core_a = shared.runtime();
            let core_b = shared_clone.runtime();
            let core_c = shared.into_core_runtime();
            assert!(Arc::ptr_eq(&core_a.clock, &core_b.clock));
            assert!(Arc::ptr_eq(&core_a.clock, &core_c.clock));

            let node = Node::builder(core_a).build();
            let scope_1 = ScopeInstance::builder(ScopeKeypair::generate(), core_b).build();
            let scope_2 = ScopeInstance::builder(ScopeKeypair::generate(), core_c).build();

            node.add_scope(Arc::clone(&scope_1)).unwrap();
            node.add_scope(Arc::clone(&scope_2)).unwrap();
            assert_eq!(node.scopes().len(), 2);

            // A scope built from a separate TokioRuntime (distinct Arc<dyn Clock>) MUST be
            // rejected by Node::add_scope with InvalidParameter.
            let distinct = tokio_runtime(Handle::current());
            let foreign_scope = ScopeInstance::builder(ScopeKeypair::generate(), distinct).build();
            assert_eq!(
                node.add_scope(foreign_scope),
                Err(CoreError::InvalidParameter)
            );
        });
    }

    #[test]
    fn off_runtime_try_constructors_return_err_and_clock_construction_is_safe() {
        // Executed on standard test thread (outside any Tokio runtime).
        assert!(TokioClock::try_current().is_err());
        assert!(TokioSpawner::try_current().is_err());
        assert!(TokioRuntime::try_from_current().is_err());

        // Constructing a deadline future via an explicit handle off-runtime never panics.
        let rt = build_current_thread_rt();
        let clock = TokioClock::with_handle(rt.handle().clone());
        let deadline = clock.now().saturating_add(Duration::from_millis(5));
        let fut = clock.sleep_until(deadline);
        rt.block_on(fut);

        // Custom WallClock propagates cleanly through TokioRuntime::with_wall_clock.
        struct FixedWall(u64);
        impl WallClock for FixedWall {
            fn unix_millis(&self) -> u64 {
                self.0
            }
        }
        let custom = TokioRuntime::from_handle(rt.handle().clone())
            .with_wall_clock(Arc::new(FixedWall(1_700_000_000_000)));
        assert_eq!(custom.runtime().wall_time_ms(), 1_700_000_000_000);
        assert_eq!(custom.into_core_runtime().wall_time_ms(), 1_700_000_000_000);
    }
}
