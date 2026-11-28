//! `Clock`-driven async deadline combinators and deterministic exponential backoff.
//!
//! Every primitive in this module operates strictly against [`confluence_core::runtime::Clock`]
//! and [`confluence_core::runtime::MonotonicTime`] with zero wall-clock, OS-timer, or executor
//! assumptions.

use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use confluence_core::CoreError;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};

const NS_PER_SEC: u128 = 1_000_000_000;
const BPS_SCALE: u128 = 10_000;

/// Drives `future` to completion unless `duration` elapses on `clock` first.
///
/// The deadline is anchored to `clock.now().saturating_add(duration)` when the returned future
/// is first polled. On every poll, `future` is polled **before** the deadline timer so a future
/// that is already ready (including when `duration == Duration::ZERO`) succeeds cleanly without
/// allocating a timer future.
///
/// Dropping the returned future cancels any armed timer on `clock` immediately.
///
/// # Errors
///
/// Returns `Err(CoreError::Timeout)` if the deadline elapses before `future` completes.
pub async fn with_clock_timeout<F>(
    clock: &dyn Clock,
    duration: Duration,
    future: F,
) -> Result<F::Output, CoreError>
where
    F: Future,
{
    let deadline = clock.now().saturating_add(duration);
    with_clock_deadline(clock, deadline, future).await
}

/// Drives `future` to completion unless `clock.now()` reaches `deadline` first.
///
/// On every poll, `future` is polled **before** the timer so an immediately ready `future`
/// resolves as `Ok(output)` without registering a timer on `clock`. Dropping the returned future
/// drops both `future` and the underlying timer cleanly.
///
/// # Errors
///
/// Returns `Err(CoreError::Timeout)` if `deadline` elapses before `future` completes.
pub async fn with_clock_deadline<F>(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    future: F,
) -> Result<F::Output, CoreError>
where
    F: Future,
{
    let mut future = pin!(future);
    let mut sleep: Option<BoxFuture<'_, ()>> = None;

    poll_fn(|cx| {
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }

        let timer = sleep.get_or_insert_with(|| clock.sleep_until(deadline));
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Timeout));
        }

        Poll::Pending
    })
    .await
}

/// Deterministic jitter distribution applied by [`ExponentialBackoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JitterMode {
    /// No jitter: returns exact exponential base delays.
    #[default]
    None,
    /// Equal jitter: uniformly chooses a delay in `[base / 2, base]`.
    Equal,
    /// Full jitter: uniformly chooses a delay in `[0, base]`.
    Full,
    /// Symmetric jitter of `±bps` basis points (`0..=10_000`, where `2_500` = `±25%`),
    /// clamped to `[0, max]`.
    SymmetricBps(u16),
}

/// Deterministic exponential backoff generator with pure integer arithmetic and optional
/// seeded PRNG jitter.
///
/// Uses zero floating-point arithmetic, zero OS entropy, and zero wall-clock assumptions so
/// retry schedules are 100% reproducible under [`Clock`] and virtual time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExponentialBackoff {
    initial: Duration,
    max: Duration,
    current: Duration,
    multiplier_num: u32,
    multiplier_den: u32,
    jitter_mode: JitterMode,
    prng_state: u64,
    attempt: u32,
}

impl ExponentialBackoff {
    /// Creates a new exponential backoff starting at `initial`, doubling on each attempt up to
    /// `max` (clamped so `max >= initial`), with no jitter.
    #[must_use]
    pub fn new(initial: Duration, max: Duration) -> Self {
        let clamped_max = max.max(initial);
        Self {
            initial,
            max: clamped_max,
            current: initial,
            multiplier_num: 2,
            multiplier_den: 1,
            jitter_mode: JitterMode::None,
            prng_state: 0,
            attempt: 0,
        }
    }

    /// Configures a rational growth multiplier `num / den` (default `2 / 1`).
    ///
    /// Clamps `den` to `>= 1` and `num` to `>= den` so backoff delays are non-decreasing and
    /// never divide by zero.
    #[must_use]
    pub fn with_multiplier(mut self, num: u32, den: u32) -> Self {
        let den = den.max(1);
        let num = num.max(den);
        self.multiplier_num = num;
        self.multiplier_den = den;
        self
    }

    /// Enables deterministic [`JitterMode`] driven by a caller-supplied 64-bit `seed`.
    #[must_use]
    pub const fn with_jitter(mut self, mode: JitterMode, seed: u64) -> Self {
        self.jitter_mode = mode;
        self.prng_state = seed;
        self
    }

    /// Convenience helper enabling [`JitterMode::Equal`] (`[base / 2, base]`) with `seed`.
    #[must_use]
    pub const fn with_jitter_seed(self, seed: u64) -> Self {
        self.with_jitter(JitterMode::Equal, seed)
    }

    /// Returns the configured initial delay.
    #[must_use]
    pub const fn initial(&self) -> Duration {
        self.initial
    }

    /// Returns the configured maximum delay cap.
    #[must_use]
    pub const fn max(&self) -> Duration {
        self.max
    }

    /// Returns the number of delays emitted since construction or the last [`Self::reset`].
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Peeks at the next un-jittered base delay without advancing internal state.
    #[must_use]
    pub const fn peek_base(&self) -> Duration {
        self.current
    }

    /// Resets the backoff base delay to [`Self::initial`] and [`Self::attempt`] to `0`.
    ///
    /// Preserves the PRNG stream state so consecutive failure episodes do not lockstep on
    /// identical jitter sequences; use [`Self::reset_with_seed`] to replay a seed identically.
    pub fn reset(&mut self) {
        self.current = self.initial;
        self.attempt = 0;
    }

    /// Resets the backoff delay, attempt counter, and jitter PRNG seed.
    pub fn reset_with_seed(&mut self, seed: u64) {
        self.current = self.initial;
        self.attempt = 0;
        self.prng_state = seed;
    }

    /// Emits the next backoff [`Duration`] and advances the internal schedule toward [`Self::max`].
    pub fn next_delay(&mut self) -> Duration {
        let base = self.current;
        let delay = self.apply_jitter(base);

        // Advance base delay via overflow-safe u128 nanosecond math.
        let next_ns = base
            .as_nanos()
            .saturating_mul(u128::from(self.multiplier_num))
            / u128::from(self.multiplier_den);
        let max_ns = self.max.as_nanos();
        self.current = duration_from_nanos_u128(next_ns.min(max_ns));
        self.attempt = self.attempt.saturating_add(1);

        delay
    }

    /// Advances the backoff and returns the target [`MonotonicTime`] relative to `now`.
    pub fn next_deadline(&mut self, now: MonotonicTime) -> MonotonicTime {
        now.saturating_add(self.next_delay())
    }

    /// Advances the backoff and returns the target [`MonotonicTime`] relative to `clock.now()`.
    pub fn next_deadline_from_clock(&mut self, clock: &dyn Clock) -> MonotonicTime {
        self.next_deadline(clock.now())
    }

    /// Advances the backoff and returns a sleep future on `clock` for the emitted delay.
    pub fn sleep_next<'a>(&mut self, clock: &'a dyn Clock) -> BoxFuture<'a, ()> {
        let delay = self.next_delay();
        clock.sleep(delay)
    }

    /// Deterministic SplitMix64 PRNG step (zero OS entropy).
    fn next_u64(&mut self) -> u64 {
        self.prng_state = self.prng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.prng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn apply_jitter(&mut self, base: Duration) -> Duration {
        let base_ns = base.as_nanos();
        if base_ns == 0 {
            return Duration::ZERO;
        }
        match self.jitter_mode {
            JitterMode::None => base,
            JitterMode::Equal => {
                let half = base_ns / 2;
                let span = base_ns - half;
                let offset = self.uniform_inclusive(span);
                duration_from_nanos_u128(half.saturating_add(offset))
            }
            JitterMode::Full => {
                let sampled = self.uniform_inclusive(base_ns);
                duration_from_nanos_u128(sampled)
            }
            JitterMode::SymmetricBps(raw_bps) => {
                let bps = u128::from(raw_bps.min(10_000));
                if bps == 0 {
                    return base;
                }
                let delta = base_ns.saturating_mul(bps) / BPS_SCALE;
                let low = base_ns.saturating_sub(delta);
                let high = base_ns.saturating_add(delta).min(self.max.as_nanos());
                let span = high.saturating_sub(low);
                let sampled = low.saturating_add(self.uniform_inclusive(span));
                duration_from_nanos_u128(sampled)
            }
        }
    }

    /// Maps a SplitMix64 sample deterministically into `[0, max_inclusive]` via 128-bit scaling.
    fn uniform_inclusive(&mut self, max_inclusive: u128) -> u128 {
        if max_inclusive == 0 {
            return 0;
        }
        let r = u128::from(self.next_u64());
        // Multiply by `(max_inclusive + 1)` when representable, otherwise shift first to avoid overflow.
        if let Some(range) = max_inclusive.checked_add(1) {
            if let Some(prod) = r.checked_mul(range) {
                return prod >> 64;
            }
        }
        // Fallback for astronomically large durations (> 2^64 ns ~ 584 years):
        // split `max_inclusive` into high/low 64-bit halves.
        let r_lo = u128::from(self.next_u64());
        let sample_128 = (r << 64) | r_lo;
        match max_inclusive.checked_add(1) {
            Some(range) => sample_128 % range,
            None => sample_128,
        }
    }
}

fn duration_from_nanos_u128(ns: u128) -> Duration {
    let secs = ns / NS_PER_SEC;
    let subsec_nanos = (ns % NS_PER_SEC) as u32;
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, subsec_nanos),
        Err(_) => Duration::MAX,
    }
}

#[cfg(test)]
mod tests {
    use core::future::pending;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use confluence_core::testing::TestRuntime;

    use super::*;

    fn assert_send<F: Future + Send>(_: &F) {}

    #[test]
    fn with_clock_timeout_is_send_and_prefers_ready_future_even_at_zero_duration() {
        let tr = TestRuntime::new();
        let clock: &dyn Clock = tr.clock.as_ref();

        let fut = with_clock_timeout(clock, Duration::ZERO, async { 42u32 });
        assert_send(&fut);
        let res = tr.spawner.try_block_on(fut);
        assert_eq!(res, Some(Ok(42)));
        assert_eq!(
            tr.clock.pending_timers(),
            0,
            "immediately ready future must not register a timer"
        );
    }

    #[test]
    fn with_clock_timeout_expires_on_virtual_clock_and_cancels_on_drop() {
        let tr = TestRuntime::new();
        let done = Arc::new(AtomicBool::new(false));
        let done_clone = Arc::clone(&done);
        let clock = Arc::clone(&tr.clock);

        tr.runtime.spawner.spawn(Box::pin(async move {
            let res =
                with_clock_timeout(clock.as_ref(), Duration::from_millis(250), pending::<()>())
                    .await;
            assert_eq!(res, Err(CoreError::Timeout));
            done_clone.store(true, Ordering::Release);
        }));

        tr.spawner.drive_until_idle();
        assert!(!done.load(Ordering::Acquire));
        assert_eq!(tr.clock.pending_timers(), 1);

        tr.clock.advance(Duration::from_millis(249));
        tr.spawner.drive_until_idle();
        assert!(!done.load(Ordering::Acquire));

        tr.clock.advance(Duration::from_millis(1));
        tr.spawner.drive_until_idle();
        assert!(done.load(Ordering::Acquire));
        assert_eq!(tr.clock.pending_timers(), 0);
    }

    #[test]
    fn with_clock_timeout_drops_timer_cleanly_when_inner_completes_or_cancelled() {
        let tr = TestRuntime::new();

        // Cancel a pending timeout future before its deadline expires.
        {
            let mut fut = Box::pin(with_clock_timeout(
                tr.clock.as_ref(),
                Duration::from_secs(5),
                pending::<()>(),
            ));
            let waker = core::task::Waker::noop();
            let mut cx = core::task::Context::from_waker(waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(tr.clock.pending_timers(), 1);
        }
        assert_eq!(
            tr.clock.pending_timers(),
            0,
            "dropping with_clock_timeout must cancel its armed timer"
        );
    }

    #[test]
    fn exponential_backoff_exact_schedule_cap_multiplier_and_reset() {
        let mut bo = ExponentialBackoff::new(Duration::from_millis(10), Duration::from_millis(75));
        assert_eq!(bo.initial(), Duration::from_millis(10));
        assert_eq!(bo.max(), Duration::from_millis(75));
        assert_eq!(bo.attempt(), 0);
        assert_eq!(bo.peek_base(), Duration::from_millis(10));

        assert_eq!(bo.next_delay(), Duration::from_millis(10));
        assert_eq!(bo.next_delay(), Duration::from_millis(20));
        assert_eq!(bo.next_delay(), Duration::from_millis(40));
        assert_eq!(bo.next_delay(), Duration::from_millis(75));
        assert_eq!(bo.next_delay(), Duration::from_millis(75));
        assert_eq!(bo.attempt(), 5);

        bo.reset();
        assert_eq!(bo.attempt(), 0);
        assert_eq!(bo.next_delay(), Duration::from_millis(10));

        // 1.5x multiplier (3 / 2).
        let mut frac =
            ExponentialBackoff::new(Duration::from_millis(100), Duration::from_millis(300))
                .with_multiplier(3, 2);
        assert_eq!(frac.next_delay(), Duration::from_millis(100));
        assert_eq!(frac.next_delay(), Duration::from_millis(150));
        assert_eq!(frac.next_delay(), Duration::from_millis(225));
        assert_eq!(frac.next_delay(), Duration::from_millis(300));

        // Defensive clamp when max < initial or den == 0 or num < den.
        let mut clamped =
            ExponentialBackoff::new(Duration::from_millis(50), Duration::from_millis(10))
                .with_multiplier(0, 0);
        assert_eq!(clamped.max(), Duration::from_millis(50));
        assert_eq!(clamped.next_delay(), Duration::from_millis(50));
        assert_eq!(clamped.next_delay(), Duration::from_millis(50));
    }

    #[test]
    fn exponential_backoff_seeded_jitter_is_deterministic_and_bounded() {
        let mut a = ExponentialBackoff::new(Duration::from_millis(100), Duration::from_secs(10))
            .with_jitter(JitterMode::Equal, 0xCAFE_BABE);
        let mut b = ExponentialBackoff::new(Duration::from_millis(100), Duration::from_secs(10))
            .with_jitter(JitterMode::Equal, 0xCAFE_BABE);

        for _ in 0..20 {
            let base = a.peek_base();
            let da = a.next_delay();
            let db = b.next_delay();
            assert_eq!(da, db, "identical seeds must produce identical delays");
            assert!(
                da >= base / 2 && da <= base,
                "equal jitter out of bounds: {da:?} vs {base:?}"
            );
        }

        // Full jitter bounds: [0, base].
        let mut full = ExponentialBackoff::new(Duration::from_millis(100), Duration::from_secs(2))
            .with_jitter(JitterMode::Full, 12345);
        for _ in 0..20 {
            let base = full.peek_base();
            let d = full.next_delay();
            assert!(d <= base);
        }

        // Symmetric ±25% (2500 bps), clamped to max.
        let mut sym =
            ExponentialBackoff::new(Duration::from_millis(100), Duration::from_millis(500))
                .with_jitter(JitterMode::SymmetricBps(2_500), 999);
        for _ in 0..20 {
            let base = sym.peek_base();
            let d = sym.next_delay();
            let low = Duration::from_nanos((base.as_nanos() * 75 / 100) as u64);
            let high = Duration::from_nanos((base.as_nanos() * 125 / 100) as u64)
                .min(Duration::from_millis(500));
            assert!(
                d >= low && d <= high,
                "sym jitter out of [{low:?}, {high:?}]: {d:?}"
            );
        }

        // Reset with seed replays exact sequence.
        let mut replay = ExponentialBackoff::new(Duration::from_millis(50), Duration::from_secs(1))
            .with_jitter_seed(77);
        let first_run: Vec<Duration> = (0..5).map(|_| replay.next_delay()).collect();
        replay.reset_with_seed(77);
        let second_run: Vec<Duration> = (0..5).map(|_| replay.next_delay()).collect();
        assert_eq!(first_run, second_run);
    }

    #[test]
    fn exponential_backoff_sleep_next_integrates_with_virtual_clock() {
        let tr = TestRuntime::new();
        let mut bo = ExponentialBackoff::new(Duration::from_millis(50), Duration::from_millis(200));

        let target = bo.next_deadline_from_clock(tr.clock.as_ref());
        assert_eq!(target, MonotonicTime::from_nanos(50_000_000));

        let woke = Arc::new(AtomicBool::new(false));
        let woke_clone = Arc::clone(&woke);
        let clock = Arc::clone(&tr.clock);
        let sleep_fut = bo.sleep_next(clock.as_ref());
        drop(sleep_fut); // verify dropping before poll is clean

        // Attempt 2 was 100ms; attempt 3 is 200ms.
        let mut bo_task = bo;
        tr.runtime.spawner.spawn(Box::pin(async move {
            bo_task.sleep_next(clock.as_ref()).await;
            woke_clone.store(true, Ordering::Release);
        }));

        tr.spawner.drive_until_idle();
        assert!(!woke.load(Ordering::Acquire));

        tr.clock.advance(Duration::from_millis(199));
        tr.spawner.drive_until_idle();
        assert!(!woke.load(Ordering::Acquire));

        tr.clock.advance(Duration::from_millis(1));
        tr.spawner.drive_until_idle();
        assert!(woke.load(Ordering::Acquire));
    }
}
