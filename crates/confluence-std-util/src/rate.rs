//! Pure integer-nanosecond rate limiters keyed strictly off [`MonotonicTime`].
//!
//! Zero floating-point arithmetic, zero rounding drift over sub-millisecond ticks, and zero OS
//! clock calls:
//!
//! - [`TokenBucket`] — scaled-nanosecond token bucket supporting `try_take`, `delay_for`, and
//!   atomic dual-bucket checks via [`try_take_pair`] / [`delay_for_pair`] /
//!   [`try_take_pair_or_delay`] so neither bucket debits when either rejects.
//! - [`GcraLimiter`] — Generic Cell Rate Algorithm (virtual-scheduling) pacer/rate limiter over
//!   [`MonotonicTime`] supporting single-unit and multi-unit burst costs.

use core::time::Duration;

use confluence_core::runtime::MonotonicTime;

const NS_PER_SEC: u128 = 1_000_000_000;

fn duration_from_nanos_u128(ns: u128) -> Duration {
    let secs = ns / NS_PER_SEC;
    let subsec_nanos = (ns % NS_PER_SEC) as u32;
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, subsec_nanos),
        Err(_) => Duration::MAX,
    }
}

// ---------------------------------------------------------------------------
// TokenBucket
// ---------------------------------------------------------------------------

/// Integer-nanosecond token bucket driven strictly by [`MonotonicTime`].
///
/// Internally tracks tokens in fixed-point scaled units (`1 token == 1_000_000_000` scaled units),
/// so refilling over `elapsed_ns` nanoseconds at `rate_per_sec` tokens/sec adds exactly
/// `elapsed_ns * rate_per_sec` scaled units with **zero integer-division truncation drift**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    rate_per_sec: u64,
    burst: u64,
    scaled_tokens: u128,
    last_refill: MonotonicTime,
}

impl TokenBucket {
    /// Creates a new `TokenBucket` starting **full** (`burst` tokens available) at `initial_time`.
    #[must_use]
    pub const fn new(rate_per_sec: u64, burst: u64, initial_time: MonotonicTime) -> Self {
        Self {
            rate_per_sec,
            burst,
            scaled_tokens: (burst as u128) * NS_PER_SEC,
            last_refill: initial_time,
        }
    }

    /// Creates a new `TokenBucket` starting **empty** (`0` tokens available) at `initial_time`.
    #[must_use]
    pub const fn new_empty(rate_per_sec: u64, burst: u64, initial_time: MonotonicTime) -> Self {
        Self {
            rate_per_sec,
            burst,
            scaled_tokens: 0,
            last_refill: initial_time,
        }
    }

    /// Returns the configured sustained refill rate in tokens per second.
    #[must_use]
    pub const fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec
    }

    /// Returns the configured burst capacity in tokens.
    #[must_use]
    pub const fn burst(&self) -> u64 {
        self.burst
    }

    #[inline]
    const fn scaled_capacity(&self) -> u128 {
        (self.burst as u128) * NS_PER_SEC
    }

    /// Refills accrued tokens up to `now` (no-op if `now <= last_refill`).
    fn refill(&mut self, now: MonotonicTime) {
        if now <= self.last_refill {
            return;
        }
        let elapsed_ns = u128::from(now.as_nanos() - self.last_refill.as_nanos());
        self.last_refill = now;
        if self.rate_per_sec == 0 {
            return;
        }
        let added = elapsed_ns.saturating_mul(u128::from(self.rate_per_sec));
        self.scaled_tokens = self
            .scaled_tokens
            .saturating_add(added)
            .min(self.scaled_capacity());
    }

    /// Refills up to `now` and returns the number of whole tokens currently available.
    #[must_use]
    pub fn available(&mut self, now: MonotonicTime) -> u64 {
        self.refill(now);
        (self.scaled_tokens / NS_PER_SEC) as u64
    }

    /// Refills up to `now` and checks whether `cost` tokens are currently available without
    /// debiting the bucket.
    #[must_use]
    pub fn can_take(&mut self, now: MonotonicTime, cost: u64) -> bool {
        self.refill(now);
        self.scaled_tokens >= u128::from(cost) * NS_PER_SEC
    }

    /// Attempts to consume `cost` tokens at `now`.
    ///
    /// Returns `true` and debits `cost` tokens if sufficient capacity is available; otherwise
    /// leaves the bucket un-debited and returns `false`.
    pub fn try_take(&mut self, now: MonotonicTime, cost: u64) -> bool {
        self.refill(now);
        let needed = u128::from(cost) * NS_PER_SEC;
        if self.scaled_tokens < needed {
            return false;
        }
        self.scaled_tokens -= needed;
        true
    }

    /// Computes the minimum [`Duration`] after `now` until `cost` tokens will be available,
    /// without debiting the bucket.
    ///
    /// - Returns `Some(Duration::ZERO)` if `cost` tokens are available right now (including
    ///   `cost == 0`).
    /// - Returns `None` if `cost` can **never** be satisfied (i.e., `cost > burst`, or
    ///   `rate_per_sec == 0` while fewer than `cost` tokens remain).
    /// - Uses exact ceiling division so calling [`Self::try_take`] at `now.saturating_add(delay)`
    ///   is guaranteed to succeed (barring `MonotonicTime` saturation).
    #[must_use]
    pub fn delay_for(&mut self, now: MonotonicTime, cost: u64) -> Option<Duration> {
        self.refill(now);
        self.delay_for_refilled(cost)
    }

    /// Atomically attempts to take `cost` tokens at `now`, returning `Ok(())` on success or
    /// `Err(delay)` (via [`Self::delay_for`]) without debiting on insufficiency.
    pub fn try_take_or_delay(
        &mut self,
        now: MonotonicTime,
        cost: u64,
    ) -> Result<(), Option<Duration>> {
        self.refill(now);
        let needed = u128::from(cost) * NS_PER_SEC;
        if self.scaled_tokens >= needed {
            self.scaled_tokens -= needed;
            Ok(())
        } else {
            Err(self.delay_for_refilled(cost))
        }
    }

    fn delay_for_refilled(&self, cost: u64) -> Option<Duration> {
        let needed = u128::from(cost) * NS_PER_SEC;
        if self.scaled_tokens >= needed {
            return Some(Duration::ZERO);
        }
        if cost > self.burst || self.rate_per_sec == 0 {
            return None;
        }
        let deficit = needed - self.scaled_tokens;
        let wait_ns = deficit.div_ceil(u128::from(self.rate_per_sec));
        Some(duration_from_nanos_u128(wait_ns))
    }
}

/// Atomically checks and debits two [`TokenBucket`]s (for example, a byte-rate bucket and a
/// packet-rate bucket) at `now`.
///
/// **Zero Partial Debit Invariant:** If *either* bucket lacks sufficient tokens, **neither**
/// bucket is debited and this function returns `false`.
pub fn try_take_pair(
    first: &mut TokenBucket,
    first_cost: u64,
    second: &mut TokenBucket,
    second_cost: u64,
    now: MonotonicTime,
) -> bool {
    first.refill(now);
    second.refill(now);
    let first_needed = u128::from(first_cost) * NS_PER_SEC;
    let second_needed = u128::from(second_cost) * NS_PER_SEC;
    if first.scaled_tokens < first_needed || second.scaled_tokens < second_needed {
        return false;
    }
    first.scaled_tokens -= first_needed;
    second.scaled_tokens -= second_needed;
    true
}

/// Computes the combined minimum wait [`Duration`] until both buckets can satisfy their respective
/// costs at `now`, without debiting either bucket.
///
/// Returns `None` if either bucket can never satisfy its requested cost.
#[must_use]
pub fn delay_for_pair(
    first: &mut TokenBucket,
    first_cost: u64,
    second: &mut TokenBucket,
    second_cost: u64,
    now: MonotonicTime,
) -> Option<Duration> {
    let d1 = first.delay_for(now, first_cost)?;
    let d2 = second.delay_for(now, second_cost)?;
    Some(d1.max(d2))
}

/// Atomically debits both buckets at `now`, or returns `Err(delay)` without debiting either bucket.
pub fn try_take_pair_or_delay(
    first: &mut TokenBucket,
    first_cost: u64,
    second: &mut TokenBucket,
    second_cost: u64,
    now: MonotonicTime,
) -> Result<(), Option<Duration>> {
    first.refill(now);
    second.refill(now);
    let first_needed = u128::from(first_cost) * NS_PER_SEC;
    let second_needed = u128::from(second_cost) * NS_PER_SEC;
    if first.scaled_tokens >= first_needed && second.scaled_tokens >= second_needed {
        first.scaled_tokens -= first_needed;
        second.scaled_tokens -= second_needed;
        Ok(())
    } else {
        let delay = match (
            first.delay_for_refilled(first_cost),
            second.delay_for_refilled(second_cost),
        ) {
            (Some(d1), Some(d2)) => Some(d1.max(d2)),
            _ => None,
        };
        Err(delay)
    }
}

// ---------------------------------------------------------------------------
// GcraLimiter (Generic Cell Rate Algorithm)
// ---------------------------------------------------------------------------

/// Generic Cell Rate Algorithm (GCRA) virtual-scheduling rate limiter and pacer over
/// [`MonotonicTime`].
///
/// Maintains a single theoretical arrival time (`tat_ns`) with exact nanosecond integer math,
/// permitting bursts up to `burst` units and pacing sustained traffic at `1 / emission_interval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcraLimiter {
    /// Per-unit emission interval in nanoseconds (`None` means rate == 0, rejecting all `cost > 0`).
    emission_interval_ns: Option<u128>,
    burst: u64,
    tat_ns: u128,
}

impl GcraLimiter {
    /// Creates a `GcraLimiter` with an explicit per-unit `emission_interval` and `burst` capacity.
    ///
    /// A `burst` of `0` rejects all non-zero costs; an `emission_interval` of [`Duration::ZERO`]
    /// permits unlimited sustained rate for costs `<= burst`.
    #[must_use]
    pub const fn from_interval(emission_interval: Duration, burst: u64) -> Self {
        Self {
            emission_interval_ns: Some(emission_interval.as_nanos()),
            burst,
            tat_ns: 0,
        }
    }

    /// Creates a `GcraLimiter` from a sustained `rate_per_sec` (units/sec) and `burst` capacity.
    ///
    /// Uses ceiling division (`1_000_000_000.div_ceil(rate_per_sec)`) so the effective sustained
    /// rate never exceeds `rate_per_sec`. A `rate_per_sec` of `0` rejects all non-zero costs.
    #[must_use]
    pub const fn from_rate(rate_per_sec: u64, burst: u64) -> Self {
        let interval = if rate_per_sec == 0 {
            None
        } else {
            Some(NS_PER_SEC.div_ceil(rate_per_sec as u128))
        };
        Self {
            emission_interval_ns: interval,
            burst,
            tat_ns: 0,
        }
    }

    /// Returns the configured per-unit emission interval (`None` if created with rate `0`).
    #[must_use]
    pub fn emission_interval(&self) -> Option<Duration> {
        self.emission_interval_ns.map(duration_from_nanos_u128)
    }

    /// Returns the configured burst capacity in units.
    #[must_use]
    pub const fn burst(&self) -> u64 {
        self.burst
    }

    /// Resets the limiter's virtual schedule to idle.
    pub fn reset(&mut self) {
        self.tat_ns = 0;
    }

    /// Attempts to admit a single unit (`cost = 1`) at `now`.
    pub fn try_acquire(&mut self, now: MonotonicTime) -> bool {
        self.try_acquire_n(now, 1)
    }

    /// Attempts to admit `cost` units at `now`.
    ///
    /// Returns `true` and advances the theoretical arrival time if conformant; otherwise leaves
    /// internal state unchanged and returns `false`.
    pub fn try_acquire_n(&mut self, now: MonotonicTime, cost: u64) -> bool {
        self.check_n(now, cost).is_ok()
    }

    /// Checks and admits a single unit (`cost = 1`) at `now`, returning `Err(delay)` on
    /// non-conformance without mutating state.
    pub fn check(&mut self, now: MonotonicTime) -> Result<(), Option<Duration>> {
        self.check_n(now, 1)
    }

    /// Checks and admits `cost` units at `now`, returning `Ok(())` on conformance or `Err(delay)`
    /// without mutating state when non-conformant (`Err(None)` if `cost` can never be satisfied).
    pub fn check_n(&mut self, now: MonotonicTime, cost: u64) -> Result<(), Option<Duration>> {
        if cost == 0 {
            return Ok(());
        }
        let Some(interval_ns) = self.emission_interval_ns else {
            return Err(None);
        };
        if cost > self.burst {
            return Err(None);
        }

        let now_ns = u128::from(now.as_nanos());
        let increment = interval_ns.saturating_mul(u128::from(cost));
        let burst_window = interval_ns.saturating_mul(u128::from(self.burst));
        let new_tat = self.tat_ns.max(now_ns).saturating_add(increment);
        let allow_at = new_tat.saturating_sub(burst_window);

        if now_ns >= allow_at {
            self.tat_ns = new_tat;
            Ok(())
        } else {
            Err(Some(duration_from_nanos_u128(allow_at - now_ns)))
        }
    }

    /// Computes the minimum delay after `now` until `cost` units would be admitted, without
    /// mutating limiter state.
    ///
    /// Returns `Some(Duration::ZERO)` if conformant now, or `None` if `cost` can never be
    /// satisfied (`cost > burst` or rate `0`).
    #[must_use]
    pub fn delay_for(&self, now: MonotonicTime, cost: u64) -> Option<Duration> {
        if cost == 0 {
            return Some(Duration::ZERO);
        }
        let interval_ns = self.emission_interval_ns?;
        if cost > self.burst {
            return None;
        }
        let now_ns = u128::from(now.as_nanos());
        let increment = interval_ns.saturating_mul(u128::from(cost));
        let burst_window = interval_ns.saturating_mul(u128::from(self.burst));
        let new_tat = self.tat_ns.max(now_ns).saturating_add(increment);
        let allow_at = new_tat.saturating_sub(burst_window);
        if now_ns >= allow_at {
            Some(Duration::ZERO)
        } else {
            Some(duration_from_nanos_u128(allow_at - now_ns))
        }
    }

    /// Returns the earliest [`MonotonicTime`] at or after `now` when `cost` units will be admitted.
    #[must_use]
    pub fn next_allowed_at(&self, now: MonotonicTime, cost: u64) -> Option<MonotonicTime> {
        self.delay_for(now, cost).map(|d| now.saturating_add(d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t_ms(ms: u64) -> MonotonicTime {
        MonotonicTime::from_nanos(ms * 1_000_000)
    }

    #[test]
    fn token_bucket_exact_refill_zero_drift_and_ceiling_delay() {
        // 1000 tokens/sec (1 token/ms), burst 10.
        let mut tb = TokenBucket::new(1000, 10, MonotonicTime::ZERO);
        assert_eq!(tb.available(MonotonicTime::ZERO), 10);
        assert!(tb.try_take(MonotonicTime::ZERO, 10));
        assert!(!tb.try_take(MonotonicTime::ZERO, 1));

        // Sub-token ticks (500 µs + 500 µs = 1 ms) must accumulate with ZERO drift!
        let half_ms = MonotonicTime::from_nanos(500_000);
        assert!(!tb.try_take(half_ms, 1));
        assert_eq!(tb.delay_for(half_ms, 1), Some(Duration::from_micros(500)));

        let one_ms = MonotonicTime::from_nanos(1_000_000);
        assert!(tb.try_take(one_ms, 1));

        // Non-divisible rate (3 tokens/sec): ceiling division guarantees delay suffices!
        let mut odd = TokenBucket::new_empty(3, 5, MonotonicTime::ZERO);
        let delay = odd.delay_for(MonotonicTime::ZERO, 1).unwrap();
        assert_eq!(delay, Duration::from_nanos(333_333_334));
        // 1 ns earlier still fails; exact delay succeeds.
        assert!(!odd.try_take(MonotonicTime::from_nanos(333_333_333), 1));
        assert!(odd.try_take(MonotonicTime::ZERO.saturating_add(delay), 1));

        // Cost exceeding burst or zero rate returns None from delay_for.
        assert_eq!(odd.delay_for(t_ms(10_000), 6), None);
        let mut zero_rate = TokenBucket::new_empty(0, 5, MonotonicTime::ZERO);
        assert_eq!(zero_rate.delay_for(t_ms(100), 1), None);
        assert_eq!(zero_rate.delay_for(t_ms(100), 0), Some(Duration::ZERO));
    }

    #[test]
    fn try_take_pair_is_atomic_and_never_debits_on_rejection() {
        // Byte bucket: 1000 B/s, burst 1000 B. Packet bucket: 10 pps, burst 2 pkts.
        let mut bytes = TokenBucket::new(1000, 1000, MonotonicTime::ZERO);
        let mut packets = TokenBucket::new(10, 2, MonotonicTime::ZERO);

        assert!(try_take_pair(
            &mut bytes,
            300,
            &mut packets,
            1,
            MonotonicTime::ZERO
        ));
        assert!(try_take_pair(
            &mut bytes,
            300,
            &mut packets,
            1,
            MonotonicTime::ZERO
        ));
        assert_eq!(bytes.available(MonotonicTime::ZERO), 400);
        assert_eq!(packets.available(MonotonicTime::ZERO), 0);

        // 3rd packet fails because `packets` is empty — `bytes` MUST NOT be debited!
        assert!(!try_take_pair(
            &mut bytes,
            300,
            &mut packets,
            1,
            MonotonicTime::ZERO
        ));
        assert_eq!(bytes.available(MonotonicTime::ZERO), 400);
        assert_eq!(packets.available(MonotonicTime::ZERO), 0);

        // Reverse case: refill packets, ask for 600 bytes (fails `bytes`) — `packets` MUST NOT debit!
        let later = t_ms(100); // +100 bytes (= 500 B), +1 pkt (= 1 pkt)
        assert!(!try_take_pair(&mut bytes, 600, &mut packets, 1, later));
        assert_eq!(bytes.available(later), 500);
        assert_eq!(packets.available(later), 1);

        // delay_for_pair computes max of both delays (100 ms more for 100 missing bytes).
        assert_eq!(
            delay_for_pair(&mut bytes, 600, &mut packets, 1, later),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            try_take_pair_or_delay(&mut bytes, 600, &mut packets, 1, later),
            Err(Some(Duration::from_millis(100)))
        );
        assert_eq!(bytes.available(later), 500);
        assert_eq!(packets.available(later), 1);

        // After 100ms, both succeed atomically.
        let ready = t_ms(200);
        assert_eq!(
            try_take_pair_or_delay(&mut bytes, 600, &mut packets, 1, ready),
            Ok(())
        );
        assert_eq!(bytes.available(ready), 0);
        assert_eq!(packets.available(ready), 1);
    }

    #[test]
    fn gcra_limiter_burst_pacing_multi_unit_and_edge_cases() {
        // 10 ops/sec (100 ms interval), burst 3.
        let mut gcra = GcraLimiter::from_rate(10, 3);
        assert_eq!(gcra.emission_interval(), Some(Duration::from_millis(100)));
        assert_eq!(gcra.burst(), 3);

        // Full burst of 3 allowed immediately at t = 0.
        assert!(gcra.try_acquire(MonotonicTime::ZERO));
        assert!(gcra.try_acquire(MonotonicTime::ZERO));
        assert!(gcra.try_acquire(MonotonicTime::ZERO));

        // 4th rejected with exact 100 ms delay; state unchanged.
        assert_eq!(
            gcra.check(MonotonicTime::ZERO),
            Err(Some(Duration::from_millis(100)))
        );
        assert_eq!(
            gcra.next_allowed_at(MonotonicTime::ZERO, 1),
            Some(t_ms(100))
        );

        // At 99 ms still rejected (1 ms remaining).
        assert_eq!(gcra.check(t_ms(99)), Err(Some(Duration::from_millis(1))));

        // At 100 ms allowed!
        assert_eq!(gcra.check(t_ms(100)), Ok(()));

        // Multi-unit check: after long idle (t = 10_000 ms), burst of 3 succeeds at once.
        assert_eq!(gcra.check_n(t_ms(10_000), 3), Ok(()));
        assert_eq!(
            gcra.delay_for(t_ms(10_000), 2),
            Some(Duration::from_millis(200))
        );
        assert_eq!(gcra.check_n(t_ms(10_200), 2), Ok(()));

        // Cost > burst is never satisfiable.
        assert_eq!(gcra.check_n(t_ms(20_000), 4), Err(None));
        assert_eq!(gcra.delay_for(t_ms(20_000), 4), None);

        // Zero cost always succeeds without advancing TAT.
        assert_eq!(gcra.check_n(t_ms(10_200), 0), Ok(()));

        // Rate 0 or burst 0 rejects non-zero costs cleanly.
        let mut disabled = GcraLimiter::from_rate(0, 5);
        assert_eq!(disabled.check(t_ms(0)), Err(None));
        let mut zero_burst = GcraLimiter::from_interval(Duration::from_millis(10), 0);
        assert_eq!(zero_burst.check(t_ms(0)), Err(None));

        // Reset clears TAT cleanly.
        gcra.reset();
        assert_eq!(gcra.check_n(t_ms(10_200), 3), Ok(()));
    }
}
