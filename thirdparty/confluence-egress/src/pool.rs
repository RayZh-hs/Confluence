//! Pre-warmed Confluence [`E2eStream`] pool ([`E2eStreamPool`]) eliminating 2-RTT Core setup
//! latency on cold SOCKS5 connections while preserving 1:1 per-flow E2E isolation, zero HoL
//! blocking, and native per-stream `confluence-tls-padder` (`0x12 e2e::ST_PAD`).
//!
//! All idle eviction timers, backoff sleeps, and background replenishment tasks execute strictly
//! on Confluence Core's injected [`Runtime`] (`Clock` + `TaskSpawner`).

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use confluence_core::channel::StreamRead;
use confluence_core::runtime::{MonotonicTime, Runtime};
use confluence_core::{E2eStream, FailureClass, PublicKey, ScopeInstance};
use confluence_std_util::time::{ExponentialBackoff, with_clock_timeout};
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore, watch};

/// Default target number of warm idle `E2eStream`s kept ready for instant 0-RTT checkout (`4`).
pub const DEFAULT_POOL_TARGET_IDLE: usize = 4;
/// Default maximum idle streams retained in the pool (`8`).
pub const DEFAULT_POOL_MAX_IDLE: usize = 8;
/// Default maximum age of an idle pre-warmed stream (`40 s`, strictly less than the exit
/// endpoint's default `60 s` pre-header timeout so aging streams are cleanly retired via `ST_FIN`).
pub const DEFAULT_POOL_MAX_IDLE_AGE: Duration = Duration::from_secs(40);
/// Default maximum concurrent background warm-up dials (`2`).
pub const DEFAULT_POOL_MAX_CONCURRENT_DIALS: usize = 2;
/// Default sweep cadence for retiring expired idle streams (`5 s`).
pub const DEFAULT_POOL_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Configuration for [`E2eStreamPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPoolConfig {
    /// Target number of warm idle streams maintained while active (`0` disables pooling).
    pub target_idle: usize,
    /// Lower target idle floor used when no checkouts occur for [`Self::idle_scale_down_after`].
    /// Defaults to `target_idle` (no scale-down).
    pub min_idle: usize,
    /// Inactivity window after which the pool stops replenishing above [`Self::min_idle`]
    /// (`Duration::ZERO` disables idle scale-down).
    pub idle_scale_down_after: Duration,
    /// Upper cap on idle streams stored in the pool.
    pub max_idle: usize,
    /// Maximum time an unused stream may remain parked before clean `ST_FIN` retirement.
    pub max_idle_age: Duration,
    /// Maximum concurrent background warm-up dials.
    pub max_concurrent_dials: usize,
    /// Timeout per background warm-up dial.
    pub dial_timeout: Duration,
    /// Initial backoff delay after a failed warm-up dial.
    pub retry_backoff_min: Duration,
    /// Maximum backoff delay cap after consecutive failed warm-up dials.
    pub retry_backoff_max: Duration,
    /// Background sweep interval for retiring expired streams.
    pub sweep_interval: Duration,
}

impl Default for StreamPoolConfig {
    fn default() -> Self {
        Self {
            target_idle: DEFAULT_POOL_TARGET_IDLE,
            min_idle: DEFAULT_POOL_TARGET_IDLE,
            idle_scale_down_after: Duration::ZERO,
            max_idle: DEFAULT_POOL_MAX_IDLE,
            max_idle_age: DEFAULT_POOL_MAX_IDLE_AGE,
            max_concurrent_dials: DEFAULT_POOL_MAX_CONCURRENT_DIALS,
            dial_timeout: Duration::from_secs(12),
            retry_backoff_min: Duration::from_millis(500),
            retry_backoff_max: Duration::from_secs(10),
            sweep_interval: DEFAULT_POOL_SWEEP_INTERVAL,
        }
    }
}

impl StreamPoolConfig {
    /// Creates a [`StreamPoolConfig`] with `target_idle` warm streams.
    #[must_use]
    pub fn with_target_idle(mut self, target_idle: usize) -> Self {
        self.target_idle = target_idle;
        if self.idle_scale_down_after.is_zero() {
            self.min_idle = target_idle;
        } else {
            self.min_idle = self.min_idle.min(target_idle);
        }
        if self.max_idle < target_idle {
            self.max_idle = target_idle;
        }
        self
    }

    /// Enables adaptive idle scale-down: after `idle_after` with no checkouts, the background
    /// driver stops replenishing above `min_idle` (letting excess warm streams expire cleanly via
    /// `ST_FIN`) and immediately bursts back up to `target_idle` on the next checkout.
    #[must_use]
    pub fn with_idle_scale_down(mut self, min_idle: usize, idle_after: Duration) -> Self {
        self.min_idle = min_idle.min(self.target_idle);
        self.idle_scale_down_after = idle_after;
        self
    }

    /// Overrides the maximum idle age of pre-warmed streams.
    #[must_use]
    pub const fn with_max_idle_age(mut self, age: Duration) -> Self {
        self.max_idle_age = age;
        self
    }

    /// Overrides the maximum concurrent background warm-up dials (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_concurrent_dials(mut self, max_dials: usize) -> Self {
        self.max_concurrent_dials = max_dials.max(1);
        self
    }

    /// Overrides the per-dial warm-up timeout.
    #[must_use]
    pub const fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }
}

/// Immutable telemetry snapshot of [`StreamPoolStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StreamPoolStatsSnapshot {
    /// Configured target idle pool size.
    pub target_idle: usize,
    /// Current number of warm idle streams waiting in the pool.
    pub idle_current: usize,
    /// Current number of background warm-up dials in flight.
    pub warming_in_flight: usize,
    /// Total checkouts served instantaneously from the warm pool (0 Core RTTs!).
    pub hits: u64,
    /// Total checkouts that found the pool empty and fell back to on-demand dial.
    pub misses: u64,
    /// Total pre-warmed streams successfully established in the background.
    pub warmed_total: u64,
    /// Total failed background warm-up dials.
    pub warm_failed: u64,
    /// Total idle streams cleanly retired via `ST_FIN` after reaching `max_idle_age`.
    pub evicted_expired: u64,
    /// Total idle streams discarded during liveness probe (EOF/error after link drop).
    pub evicted_dead: u64,
    /// Total full-pool invalidations triggered on `FailureClass::PathFailure`.
    pub invalidations: u64,
}

/// Lock-free operational counters for [`E2eStreamPool`].
#[derive(Debug, Default)]
pub struct StreamPoolStats {
    target_idle: AtomicUsize,
    idle_current: AtomicUsize,
    warming_in_flight: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    warmed_total: AtomicU64,
    warm_failed: AtomicU64,
    evicted_expired: AtomicU64,
    evicted_dead: AtomicU64,
    invalidations: AtomicU64,
}

impl StreamPoolStats {
    /// Captures a lock-free snapshot.
    #[must_use]
    pub fn snapshot(&self) -> StreamPoolStatsSnapshot {
        StreamPoolStatsSnapshot {
            target_idle: self.target_idle.load(Ordering::Relaxed),
            idle_current: self.idle_current.load(Ordering::Relaxed),
            warming_in_flight: self.warming_in_flight.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            warmed_total: self.warmed_total.load(Ordering::Relaxed),
            warm_failed: self.warm_failed.load(Ordering::Relaxed),
            evicted_expired: self.evicted_expired.load(Ordering::Relaxed),
            evicted_dead: self.evicted_dead.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
        }
    }
}

struct PooledStream {
    stream: E2eStream,
    created_at: MonotonicTime,
    generation: u64,
}

/// Non-blocking liveness probe for an idle pre-header [`E2eStream`].
///
/// Since the exit node never transmits bytes before receiving an egress header, a live idle
/// stream MUST return `Poll::Pending`. Clean EOF (`Ok(0)`), any error, or unexpected unsolicited
/// data marks the stream dead/unusable so it is never handed to a SOCKS5 client.
fn is_idle_stream_alive(stream: &mut E2eStream) -> bool {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut probe = [0u8; 1];
    matches!(
        Pin::new(stream).poll_read(&mut cx, &mut probe),
        Poll::Pending
    )
}

fn spawn_clean_retire(runtime: &Runtime, mut stream: E2eStream) {
    runtime.spawner.spawn(Box::pin(async move {
        let _ = stream.shutdown().await;
    }));
}

struct PoolInner {
    scope: Arc<ScopeInstance>,
    runtime: Runtime,
    peer: PublicKey,
    endpoint: String,
    config: StreamPoolConfig,
    started_at: MonotonicTime,
    last_checkout_ns: AtomicU64,
    idle: Mutex<VecDeque<PooledStream>>,
    generation: AtomicU64,
    shutdown_flag: AtomicBool,
    wake_replenish: Notify,
    dial_sem: Arc<Semaphore>,
    stats: Arc<StreamPoolStats>,
}

fn elapsed_ns_since(start: MonotonicTime, now: MonotonicTime) -> u64 {
    let ns = now.saturating_duration_since(start).as_nanos();
    u64::try_from(ns).unwrap_or(u64::MAX)
}

fn effective_target_idle(inner: &PoolInner, now: MonotonicTime) -> usize {
    if inner.config.idle_scale_down_after.is_zero()
        || inner.config.min_idle >= inner.config.target_idle
    {
        return inner.config.target_idle;
    }
    let now_ns = elapsed_ns_since(inner.started_at, now);
    let last_ns = inner.last_checkout_ns.load(Ordering::Relaxed);
    let since_checkout = Duration::from_nanos(now_ns.saturating_sub(last_ns));
    if since_checkout >= inner.config.idle_scale_down_after {
        inner.config.min_idle
    } else {
        inner.config.target_idle
    }
}

/// Client-side pool of pre-warmed [`E2eStream`]s targeting one `(peer, endpoint)` egress service.
///
/// Each checkout returns a dedicated, independent, liveness-verified `E2eStream` (preserving
/// Confluence's 1:1 per-flow isolation and native `confluence-tls-padder` compatibility) and
/// signals the background driver to replenish cleanly without blocking the caller.
pub struct E2eStreamPool {
    inner: Arc<PoolInner>,
    shutdown_tx: watch::Sender<bool>,
}

impl fmt::Debug for E2eStreamPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eStreamPool")
            .field("endpoint", &self.inner.endpoint)
            .field("stats", &self.inner.stats.snapshot())
            .finish()
    }
}

impl E2eStreamPool {
    /// Starts a new [`E2eStreamPool`] pre-warming streams to `(peer, endpoint)`.
    #[must_use]
    pub fn start(
        scope: Arc<ScopeInstance>,
        runtime: Runtime,
        peer: PublicKey,
        endpoint: impl Into<String>,
        config: StreamPoolConfig,
    ) -> Arc<Self> {
        let stats = Arc::new(StreamPoolStats::default());
        stats
            .target_idle
            .store(config.target_idle, Ordering::Relaxed);
        let max_dials = config.max_concurrent_dials.max(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let started_at = runtime.clock.now();
        let inner = Arc::new(PoolInner {
            scope,
            runtime: runtime.clone(),
            peer,
            endpoint: endpoint.into(),
            config,
            started_at,
            last_checkout_ns: AtomicU64::new(0),
            idle: Mutex::new(VecDeque::new()),
            generation: AtomicU64::new(1),
            shutdown_flag: AtomicBool::new(false),
            wake_replenish: Notify::new(),
            dial_sem: Arc::new(Semaphore::new(max_dials)),
            stats,
        });

        if inner.config.target_idle > 0 {
            let drv = Arc::clone(&inner);
            runtime.spawner.spawn(Box::pin(async move {
                run_pool_driver(drv, shutdown_rx).await;
            }));
        }

        Arc::new(Self { inner, shutdown_tx })
    }

    /// Attempts an instantaneous (0-RTT, non-blocking) checkout of a liveness-verified warm
    /// [`E2eStream`]. Returns `None` if the pool is empty or disabled.
    ///
    /// Automatically wakes the background replenisher whenever idle count drops below
    /// `target_idle`.
    #[must_use]
    pub fn try_checkout(&self) -> Option<E2eStream> {
        if self.inner.config.target_idle == 0 || self.inner.shutdown_flag.load(Ordering::Acquire) {
            return None;
        }

        let now = self.inner.runtime.clock.now();
        let now_ns = elapsed_ns_since(self.inner.started_at, now);
        self.inner
            .last_checkout_ns
            .fetch_max(now_ns, Ordering::Relaxed);
        let cur_gen = self.inner.generation.load(Ordering::Acquire);
        let mut chosen: Option<E2eStream> = None;
        let mut need_replenish = false;

        {
            let mut q = self.inner.idle.lock();
            while let Some(mut entry) = q.pop_front() {
                let age = now.saturating_duration_since(entry.created_at);
                if entry.generation != cur_gen || age >= self.inner.config.max_idle_age {
                    self.inner
                        .stats
                        .evicted_expired
                        .fetch_add(1, Ordering::Relaxed);
                    spawn_clean_retire(&self.inner.runtime, entry.stream);
                    continue;
                }
                if !is_idle_stream_alive(&mut entry.stream) {
                    self.inner
                        .stats
                        .evicted_dead
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                chosen = Some(entry.stream);
                break;
            }
            let remaining = q.len();
            self.inner
                .stats
                .idle_current
                .store(remaining, Ordering::Relaxed);
            if remaining < self.inner.config.target_idle {
                need_replenish = true;
            }
        }

        if need_replenish {
            self.inner.wake_replenish.notify_one();
        }

        if chosen.is_some() {
            self.inner.stats.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner.stats.misses.fetch_add(1, Ordering::Relaxed);
        }
        chosen
    }

    /// Invalidates and retires all currently parked idle streams (called when a
    /// [`FailureClass::PathFailure`] indicates the previously preferred hop degraded), bumping
    /// the pool generation so fresh streams are pre-warmed over the newly selected failover path.
    pub fn invalidate(&self) {
        self.inner.generation.fetch_add(1, Ordering::AcqRel);
        self.inner
            .stats
            .invalidations
            .fetch_add(1, Ordering::Relaxed);
        let drained: Vec<PooledStream> = {
            let mut q = self.inner.idle.lock();
            let v: Vec<_> = q.drain(..).collect();
            self.inner.stats.idle_current.store(0, Ordering::Relaxed);
            v
        };
        for entry in drained {
            spawn_clean_retire(&self.inner.runtime, entry.stream);
        }
        self.inner.wake_replenish.notify_one();
    }

    /// Borrows the shared lock-free [`StreamPoolStats`].
    #[must_use]
    pub fn stats(&self) -> &Arc<StreamPoolStats> {
        &self.inner.stats
    }

    /// Stops background replenishment and cleanly retires all parked idle streams via `ST_FIN`.
    pub fn shutdown(&self) {
        self.inner.shutdown_flag.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        self.inner.wake_replenish.notify_waiters();
        let drained: Vec<PooledStream> = {
            let mut q = self.inner.idle.lock();
            let v: Vec<_> = q.drain(..).collect();
            self.inner.stats.idle_current.store(0, Ordering::Relaxed);
            v
        };
        for entry in drained {
            spawn_clean_retire(&self.inner.runtime, entry.stream);
        }
    }
}

impl Drop for E2eStreamPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn sweep_idle(inner: &PoolInner) {
    let now = inner.runtime.clock.now();
    let cur_gen = inner.generation.load(Ordering::Acquire);
    let mut retired = Vec::new();
    {
        let mut q = inner.idle.lock();
        let mut kept = VecDeque::with_capacity(q.len());
        while let Some(mut entry) = q.pop_front() {
            let age = now.saturating_duration_since(entry.created_at);
            if entry.generation != cur_gen || age >= inner.config.max_idle_age {
                inner.stats.evicted_expired.fetch_add(1, Ordering::Relaxed);
                retired.push(entry.stream);
            } else if !is_idle_stream_alive(&mut entry.stream) {
                inner.stats.evicted_dead.fetch_add(1, Ordering::Relaxed);
            } else {
                kept.push_back(entry);
            }
        }
        *q = kept;
        inner.stats.idle_current.store(q.len(), Ordering::Relaxed);
    }
    for s in retired {
        spawn_clean_retire(&inner.runtime, s);
    }
}

async fn run_pool_driver(inner: Arc<PoolInner>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut backoff = ExponentialBackoff::new(
        inner.config.retry_backoff_min,
        inner.config.retry_backoff_max,
    );
    let consecutive_fail = Arc::new(AtomicUsize::new(0));

    loop {
        if inner.shutdown_flag.load(Ordering::Acquire) {
            break;
        }

        sweep_idle(&inner);

        let target = effective_target_idle(&inner, inner.runtime.clock.now());
        inner.stats.target_idle.store(target, Ordering::Relaxed);
        let idle_now = inner.idle.lock().len();
        let in_flight = inner.stats.warming_in_flight.load(Ordering::Acquire);
        let deficit = target.saturating_sub(idle_now.saturating_add(in_flight));

        if deficit > 0 {
            let fails = consecutive_fail.load(Ordering::Acquire);
            if fails > 0 {
                let delay = backoff.next_delay();
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                    _ = inner.runtime.clock.sleep(delay) => {}
                }
                if inner.shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
            }

            let to_spawn = deficit.min(inner.config.max_concurrent_dials.max(1));
            for _ in 0..to_spawn {
                let Ok(permit) = Arc::clone(&inner.dial_sem).try_acquire_owned() else {
                    break;
                };
                let task_inner = Arc::clone(&inner);
                let task_fails = Arc::clone(&consecutive_fail);
                task_inner
                    .stats
                    .warming_in_flight
                    .fetch_add(1, Ordering::AcqRel);

                inner.runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    let dial_gen = task_inner.generation.load(Ordering::Acquire);
                    let res = with_clock_timeout(
                        task_inner.runtime.clock.as_ref(),
                        task_inner.config.dial_timeout,
                        task_inner
                            .scope
                            .dial_stream(task_inner.peer, &task_inner.endpoint),
                    )
                    .await;

                    task_inner
                        .stats
                        .warming_in_flight
                        .fetch_sub(1, Ordering::AcqRel);

                    match res {
                        Ok(Ok(stream)) => {
                            task_fails.store(0, Ordering::Release);
                            if task_inner.shutdown_flag.load(Ordering::Acquire)
                                || task_inner.generation.load(Ordering::Acquire) != dial_gen
                            {
                                spawn_clean_retire(&task_inner.runtime, stream);
                                return;
                            }
                            let now = task_inner.runtime.clock.now();
                            let excess = {
                                let mut q = task_inner.idle.lock();
                                if q.len() < task_inner.config.max_idle {
                                    q.push_back(PooledStream {
                                        stream,
                                        created_at: now,
                                        generation: dial_gen,
                                    });
                                    task_inner
                                        .stats
                                        .idle_current
                                        .store(q.len(), Ordering::Relaxed);
                                    None
                                } else {
                                    Some(stream)
                                }
                            };
                            if let Some(extra) = excess {
                                spawn_clean_retire(&task_inner.runtime, extra);
                            } else {
                                task_inner
                                    .stats
                                    .warmed_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Ok(Err(err)) => {
                            task_fails.fetch_add(1, Ordering::AcqRel);
                            task_inner.stats.warm_failed.fetch_add(1, Ordering::Relaxed);
                            if err.failure_class() == FailureClass::PathFailure {
                                // Bump generation at most once per generation so concurrent failed
                                // warm-up dials do not cascade-invalidate streams already warmed on
                                // the newly selected failover path.
                                if task_inner
                                    .generation
                                    .compare_exchange(
                                        dial_gen,
                                        dial_gen.wrapping_add(1),
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    task_inner
                                        .stats
                                        .invalidations
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            tracing::debug!(
                                error_code = err.static_code(),
                                "e2e stream pool warm-up dial failed"
                            );
                        }
                        Err(_) => {
                            task_fails.fetch_add(1, Ordering::AcqRel);
                            task_inner.stats.warm_failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Wake driver to either continue replenishing or sleep cleanly.
                    task_inner.wake_replenish.notify_one();
                }));
            }
        } else {
            backoff.reset();
        }

        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            _ = inner.wake_replenish.notified() => {}
            _ = inner.runtime.clock.sleep(inner.config.sweep_interval) => {}
        }
    }
}
