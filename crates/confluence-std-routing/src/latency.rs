//! Latency-, jitter-, and loss-aware dynamic [`PathSource`] combinator
//! (`LatencyPathSource<P>`) combining MTU-aware failover, asymmetric setup-latency EWMA,
//! RFC 6298 `RTTVAR` jitter tracking, retransmission-spike soft-loss detection, bounded EWMA
//! loss-rate penalties with burst coalescing and time decay, probation recovery gating,
//! active probe ingestion, anti-flapping hysteresis + minimum dwell time, and cross-route
//! per-hop cooldowns.

use core::fmt;
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::path::{ExplicitPath, HopSpec, PathOutcome, PathSource};
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};
use confluence_core::{CoreError, FailureClass, Plane, PublicKey};
use parking_lot::RwLock;

use crate::error::RoutingError;
use crate::failover::{CandidateHealth, FailoverConfig, HopHealth};
use crate::table::{RouteKey, StaticPathTable};

/// Default EWMA smoothing factor in permille (`300` = `0.30`).
pub const DEFAULT_EWMA_ALPHA_PERMILLE: u16 = 300;

/// Default worsening EWMA smoothing factor in permille (`350` = `0.35`).
/// When `0`, symmetric `ewma_alpha_permille` is used; otherwise clamped to
/// `>= ewma_alpha_permille` so latency degradation is reflected faster than recovery.
pub const DEFAULT_EWMA_WORSEN_ALPHA_PERMILLE: u16 = 350;

/// Default RTT variation (jitter / MAD) EWMA smoothing factor in permille (`250` = `0.25`,
/// matching RFC 6298).
pub const DEFAULT_RTTVAR_ALPHA_PERMILLE: u16 = 250;

/// Default weight applied to `rttvar` in permille when computing effective score
/// (`1000` = `1.0 * rttvar`; `0` disables jitter penalty).
pub const DEFAULT_RTTVAR_WEIGHT_PERMILLE: u16 = 1_000;

/// Default EWMA smoothing factor for loss/failure rate in permille (`150` = `0.15`).
pub const DEFAULT_LOSS_ALPHA_PERMILLE: u16 = 150;

/// Default effective-score penalty at 100% loss rate (`5 s`, i.e., `+50 ms` per `1%` loss).
pub const DEFAULT_LOSS_PENALTY: Duration = Duration::from_secs(5);

/// Default time-based half-life for decaying stored loss rate during quiet periods (`300 s`).
pub const DEFAULT_LOSS_DECAY_HALF_LIFE: Duration = Duration::from_secs(300);

/// Default minimum spacing between passive loss-EWMA updates of the same kind (`2 s`),
/// preventing a burst of concurrent sockets from instantaneously inflating or washing out loss.
pub const DEFAULT_LOSS_COALESCE_WINDOW: Duration = Duration::from_secs(2);

/// Default upper cap on consecutive failures counted toward linear `failure_penalty` (`4`),
/// preventing unbounded score inflation on permanently unreachable peers.
pub const DEFAULT_MAX_FAILURE_PENALTY_COUNT: u32 = 4;

/// Default consecutive clean successes required after a `PathFailure` before a recovering
/// candidate may preempt a healthy active winner (`3`; `1` disables probation).
pub const DEFAULT_RECOVERY_SUCCESSES: u32 = 3;

/// Default relative RTT jump ratio in permille over rolling `min_rtt` required (alongside
/// `spike_abs`) to classify a successful sample as a potential-loss / retransmission spike
/// (`1800` = `1.8x`).
pub const DEFAULT_SPIKE_RATIO_PERMILLE: u16 = 1_800;

/// Default minimum absolute RTT jump above rolling `min_rtt` required to classify a sample as
/// a potential-loss / retransmission spike (`150 ms`).
pub const DEFAULT_SPIKE_ABS: Duration = Duration::from_millis(150);

/// Default soft-loss weight in permille fed into `loss_ewma` when an RTT retransmission spike
/// is detected (`350` = `0.35` of a hard failure; `0` disables spike soft-loss).
pub const DEFAULT_SPIKE_LOSS_WEIGHT_PERMILLE: u16 = 350;

/// Default rolling window half-duration for baseline `min_rtt` tracking (`300 s`; two-slot
/// rolling filter covers `300..600 s`).
pub const DEFAULT_MIN_RTT_WINDOW: Duration = Duration::from_secs(300);

/// Default minimum absolute latency advantage required to switch away from the active winner
/// (`20 ms`).
pub const DEFAULT_HYSTERESIS_ABS: Duration = Duration::from_millis(20);

/// Default minimum relative latency advantage in permille (`150` = `15%`) required in addition
/// to [`DEFAULT_HYSTERESIS_ABS`] before switching away from the active winner.
pub const DEFAULT_HYSTERESIS_REL_PERMILLE: u16 = 150;

/// Default minimum dwell duration before a latency-driven switch may replace the active winner
/// (`30 s`). Never delays failover when the active winner enters cooldown or violates `min_mtu`.
pub const DEFAULT_MIN_DWELL: Duration = Duration::from_secs(30);

/// Default age after which a latency measurement is treated as stale (`180 s`).
pub const DEFAULT_SAMPLE_MAX_AGE: Duration = Duration::from_secs(180);

/// Default upper clamp for individual latency samples (`15 s`).
pub const DEFAULT_MAX_SAMPLE_DURATION: Duration = Duration::from_secs(15);

/// Default per-consecutive-failure latency score penalty (`500 ms`).
pub const DEFAULT_FAILURE_PENALTY: Duration = Duration::from_millis(500);

/// Default absolute score gap for flagging a latency switch as severe degradation (`150 ms`).
pub const DEFAULT_SEVERE_DEGRADATION_ABS: Duration = Duration::from_millis(150);

/// Default relative score ratio in permille for flagging a latency switch as severe degradation
/// (`2000` = previous active score is at least `2.0x` slower than the new winner).
pub const DEFAULT_SEVERE_DEGRADATION_RATIO_PERMILLE: u16 = 2_000;

fn nanos_to_duration(ns: u128) -> Duration {
    let secs = ns / 1_000_000_000;
    let sub_nanos = (ns % 1_000_000_000) as u32;
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, sub_nanos),
        Err(_) => Duration::MAX,
    }
}

fn duration_to_us(dur: Duration) -> u64 {
    u64::try_from(dur.as_micros()).unwrap_or(u64::MAX)
}

fn duration_to_ms(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

const LOSS_PPM_SCALE: u64 = 1_000_000;

/// Decays `val` by `0.5^(elapsed / half_life)` using exact whole-half-life shifts and a
/// quadratic approximation for the fractional remainder `f in [0, 1)`:
/// `2^(-f) ≈ 1 - 0.6931*f + 0.1931*f^2` (exact at endpoints, max error < 0.7%).
fn decay_half_life(val: u64, elapsed: Duration, half_life: Duration) -> u64 {
    if val == 0 || half_life.is_zero() || elapsed.is_zero() {
        return val;
    }
    let elapsed_ms = duration_to_ms(elapsed);
    let hl_ms = duration_to_ms(half_life).max(1);
    let whole = elapsed_ms / hl_ms;
    if whole >= 64 {
        return 0;
    }
    let shifted = val >> whole;
    if shifted == 0 {
        return 0;
    }
    let rem_ms = elapsed_ms % hl_ms;
    if rem_ms == 0 {
        return shifted;
    }
    let f = (u128::from(rem_ms) * 10_000) / u128::from(hl_ms);
    let linear = (6_931 * f) / 10_000;
    let quad = (1_931 * f * f) / 100_000_000;
    let factor = 10_000u128
        .saturating_sub(linear)
        .saturating_add(quad)
        .min(10_000);
    let out = (u128::from(shifted) * factor + 5_000) / 10_000;
    u64::try_from(out).unwrap_or(shifted)
}

/// Configuration controlling latency EWMA, jitter, loss estimation, probation recovery,
/// hysteresis, dwell, staleness, and failover bounds for [`LatencyPathSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct LatencyConfig {
    /// Underlying failover backoff and capacity settings.
    pub failover: FailoverConfig,
    /// Base (improving / symmetric) EWMA smoothing factor in permille `[1, 1000]`
    /// (default: `300`, i.e., `alpha = 0.30`).
    pub ewma_alpha_permille: u16,
    /// Worsening EWMA smoothing factor in permille applied when `sample > ewma`
    /// (`0` = symmetric with `ewma_alpha_permille`; otherwise clamped to
    /// `[ewma_alpha_permille, 1000]`; default: `350`).
    pub ewma_worsen_alpha_permille: u16,
    /// RTT variation (jitter / MAD) EWMA smoothing factor in permille `[1, 1000]`
    /// (default: `250`).
    pub rttvar_alpha_permille: u16,
    /// Weight applied to `rttvar` in permille when computing effective score
    /// (`0` disables jitter penalty; default: `1000` = `1.0x`).
    pub rttvar_weight_permille: u16,
    /// EWMA smoothing factor for loss/failure rate in permille `[1, 1000]` (default: `150`).
    pub loss_alpha_permille: u16,
    /// Effective-score penalty at 100% decayed loss rate (`Duration::ZERO` disables loss-rate
    /// scoring; default: `5 s` = `+50 ms` per `1%` loss).
    pub loss_penalty: Duration,
    /// Half-life for time-based decay of stored loss rate (`Duration::ZERO` disables time
    /// decay; default: `300 s`).
    pub loss_decay_half_life: Duration,
    /// Minimum spacing between passive loss-EWMA updates of the same kind (`Duration::ZERO`
    /// disables coalescing; default: `2 s`). Active probes always update immediately.
    pub loss_coalesce_window: Duration,
    /// Minimum absolute score advantage required to switch from an active winner (default: `20 ms`).
    pub hysteresis_abs: Duration,
    /// Minimum relative score advantage in permille `[0, 1000]` required alongside
    /// `hysteresis_abs` to switch from an active winner (default: `150`, i.e., `15%`).
    pub hysteresis_rel_permille: u16,
    /// Minimum duration an active winner is retained before switching for latency improvement
    /// (default: `30 s`). Failover on cooldown, `min_mtu` violation, or strictly better
    /// reliability tier bypasses `min_dwell`.
    pub min_dwell: Duration,
    /// Age after which a candidate's latency sample is treated as stale (`Duration::ZERO`
    /// disables age-based expiry; default: `180 s`).
    pub sample_max_age: Duration,
    /// Upper clamp for recorded latency samples (default: `15 s`).
    pub max_sample_duration: Duration,
    /// Extra score penalty applied per consecutive failure (up to `max_failure_penalty_count`)
    /// when comparing candidates (default: `500 ms`).
    pub failure_penalty: Duration,
    /// Upper cap on consecutive failures multiplied by `failure_penalty` (clamped `>= 1`;
    /// default: `4`).
    pub max_failure_penalty_count: u32,
    /// Consecutive clean successes required after a `PathFailure` before a recovering candidate
    /// exits probation and may preempt a healthy active winner (`1` disables probation;
    /// default: `3`).
    pub recovery_successes: u32,
    /// Relative RTT jump ratio in permille over rolling `min_rtt` required alongside
    /// `spike_abs` to treat a successful sample as a potential-loss spike (default: `1800` = `1.8x`).
    pub spike_ratio_permille: u16,
    /// Minimum absolute RTT jump above rolling `min_rtt` required to treat a successful sample
    /// as a potential-loss spike (default: `150 ms`).
    pub spike_abs: Duration,
    /// Soft-loss observation weight in permille `[0, 1000]` fed into `loss_ewma` on an RTT
    /// spike (`0` disables spike soft-loss detection; default: `350`).
    pub spike_loss_weight_permille: u16,
    /// Half-window duration for two-slot rolling baseline `min_rtt` tracking (default: `300 s`).
    pub min_rtt_window: Duration,
    /// Minimum absolute score delta (`prev - new`) required to mark a latency-driven switch as
    /// severe degradation (default: `150 ms`).
    pub severe_degradation_abs: Duration,
    /// Minimum ratio (`prev * 1000 >= new * ratio`) required alongside `severe_degradation_abs`
    /// to mark a latency-driven switch as severe degradation (default: `2000` = `2.0x`).
    pub severe_degradation_ratio_permille: u16,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        Self {
            failover: FailoverConfig::default(),
            ewma_alpha_permille: DEFAULT_EWMA_ALPHA_PERMILLE,
            ewma_worsen_alpha_permille: DEFAULT_EWMA_WORSEN_ALPHA_PERMILLE,
            rttvar_alpha_permille: DEFAULT_RTTVAR_ALPHA_PERMILLE,
            rttvar_weight_permille: DEFAULT_RTTVAR_WEIGHT_PERMILLE,
            loss_alpha_permille: DEFAULT_LOSS_ALPHA_PERMILLE,
            loss_penalty: DEFAULT_LOSS_PENALTY,
            loss_decay_half_life: DEFAULT_LOSS_DECAY_HALF_LIFE,
            loss_coalesce_window: DEFAULT_LOSS_COALESCE_WINDOW,
            hysteresis_abs: DEFAULT_HYSTERESIS_ABS,
            hysteresis_rel_permille: DEFAULT_HYSTERESIS_REL_PERMILLE,
            min_dwell: DEFAULT_MIN_DWELL,
            sample_max_age: DEFAULT_SAMPLE_MAX_AGE,
            max_sample_duration: DEFAULT_MAX_SAMPLE_DURATION,
            failure_penalty: DEFAULT_FAILURE_PENALTY,
            max_failure_penalty_count: DEFAULT_MAX_FAILURE_PENALTY_COUNT,
            recovery_successes: DEFAULT_RECOVERY_SUCCESSES,
            spike_ratio_permille: DEFAULT_SPIKE_RATIO_PERMILLE,
            spike_abs: DEFAULT_SPIKE_ABS,
            spike_loss_weight_permille: DEFAULT_SPIKE_LOSS_WEIGHT_PERMILLE,
            min_rtt_window: DEFAULT_MIN_RTT_WINDOW,
            severe_degradation_abs: DEFAULT_SEVERE_DEGRADATION_ABS,
            severe_degradation_ratio_permille: DEFAULT_SEVERE_DEGRADATION_RATIO_PERMILLE,
        }
    }
}

/// Point-in-time latency, jitter, loss, and health telemetry for a single candidate route.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CandidateLatencySnapshot {
    /// First-hop carrier channel name.
    pub carrier: String,
    /// Intermediate hop labels (`"<scope_kid>:<transit>"`) in traversal order.
    pub hops: Vec<String>,
    /// Whether this candidate is currently the elected active winner for its route.
    pub active: bool,
    /// Whether this candidate has not suffered an unrecovered `PathFailure`.
    pub healthy: bool,
    /// Whether this candidate is in post-failure recovery probation waiting for consecutive
    /// clean successes before preempting a healthy incumbent.
    pub in_probation: bool,
    /// Whether this candidate (or one of its hops) is currently in cooldown.
    pub in_cooldown: bool,
    /// Remaining effective cooldown duration in milliseconds (`0` if ready).
    pub cooldown_remaining_ms: u64,
    /// Number of consecutive `PathFailure` outcomes observed.
    pub consecutive_failures: u32,
    /// Number of consecutive clean (non-spiky) successes observed since the last failure.
    pub consecutive_successes: u32,
    /// Configured signed static preference offset in milliseconds (negative = preferred).
    pub bias_ms: i64,
    /// Smoothed EWMA setup latency in microseconds, if measured.
    pub ewma_us: Option<u64>,
    /// Smoothed RTT mean absolute deviation (jitter / `RTTVAR`) in microseconds, if measured.
    pub rttvar_us: Option<u64>,
    /// Rolling baseline minimum RTT in microseconds used for retransmission-spike detection.
    pub min_rtt_us: Option<u64>,
    /// Time-decayed EWMA loss/failure rate in parts per million (`0..=1_000_000`;
    /// `10_000` = `1.0%`).
    pub loss_rate_ppm: u32,
    /// Most recent recorded latency sample (passive or probe) in microseconds.
    pub last_sample_us: Option<u64>,
    /// Most recent active probe RTT in microseconds, if probed.
    pub last_probe_us: Option<u64>,
    /// Age of the most recent latency sample in milliseconds, if measured.
    pub sample_age_ms: Option<u64>,
    /// Whether the latency measurement is missing or stale.
    pub stale: bool,
    /// Effective selection score in microseconds (EWMA + jitter + loss + capped failure
    /// penalty + bias, clamped `>= 1`).
    pub effective_score_us: Option<u64>,
    /// Cumulative passive setup latency samples recorded from `PathOutcome::Established`.
    pub passive_samples: u64,
    /// Cumulative passive `PathFailure` outcomes recorded via `report_outcome`.
    pub passive_failures: u64,
    /// Cumulative active probe latency samples recorded via `record_probe_success`.
    pub probe_samples: u64,
    /// Cumulative active probe failures recorded via `record_probe_failure`.
    pub probe_failures: u64,
    /// Cumulative successful samples classified as potential-loss RTT retransmission spikes.
    pub rtt_spikes: u64,
    /// Most recent observed live wire MTU ceiling, if any.
    pub last_mtu: Option<u16>,
}

/// Point-in-time telemetry snapshot for one `(peer, endpoint, plane)` route group.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteLatencySnapshot {
    /// Destination peer public key.
    pub peer: PublicKey,
    /// Optional endpoint scope (`None` for peer-default route).
    pub endpoint: Option<String>,
    /// Data plane (`Stream` or `Datagram`).
    pub plane: Plane,
    /// Total number of winner transitions for this route.
    pub switches_total: u64,
    /// Cumulative number of switches triggered by active-route failover or severe latency
    /// degradation.
    pub severe_degradations_total: u64,
    /// Index into `candidates` of the currently elected active winner, if any.
    pub active_index: Option<usize>,
    /// Per-candidate latency and health snapshots in configured order.
    pub candidates: Vec<CandidateLatencySnapshot>,
}

/// Candidate descriptor returned by [`LatencyPathSource::probe_targets`] for driving an
/// out-of-band active prober.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    /// Destination peer public key.
    pub peer: PublicKey,
    /// Optional endpoint scope (`None` for peer-default route).
    pub endpoint: Option<String>,
    /// Data plane (`Stream` or `Datagram`).
    pub plane: Plane,
    /// Zero-based configured candidate index.
    pub candidate_index: usize,
    /// Whether this candidate is currently the elected active winner.
    pub is_active: bool,
    /// Whether this candidate has not suffered an unrecovered `PathFailure`.
    pub healthy: bool,
    /// Whether this candidate is currently in post-failure recovery probation.
    pub in_probation: bool,
    /// Explicit path template stamped with `id = 0` so `dial_*_via` does not collide with
    /// tracked passive `path_id`s.
    pub path: ExplicitPath,
    /// Age of the most recent latency sample, if measured.
    pub sample_age: Option<Duration>,
    /// Whether this target should be actively probed in the current cycle.
    pub needs_probe: bool,
}

/// Outcome returned after ingesting an active probe success or failure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeUpdate {
    /// `true` if the active winner changed as a result of this probe update.
    pub switched: bool,
    /// `true` if the switch was triggered by active-route failover or severe latency degradation
    /// (signaling callers like `E2eStreamPool` to invalidate idle pre-warmed streams).
    pub severe_degradation: bool,
    /// First-hop carrier name of the previously elected winner, if any.
    pub previous_carrier: Option<String>,
    /// First-hop carrier name of the newly elected winner, if any.
    pub active_carrier: Option<String>,
    /// Effective score in microseconds of the previous winner before re-election, if measured.
    pub previous_score_us: Option<u64>,
    /// Effective score in microseconds of the active winner after re-election, if measured.
    pub active_score_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HopKey {
    peer: PublicKey,
    target: String,
}

impl HopKey {
    fn from_spec(spec: &HopSpec) -> Self {
        Self {
            peer: spec.peer,
            target: spec.target.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteSignature {
    first_channel: String,
    first_locator: Vec<u8>,
    hops: Vec<HopKey>,
}

impl RouteSignature {
    fn from_path(path: &ExplicitPath) -> Self {
        Self {
            first_channel: path.first_channel.clone(),
            first_locator: path.first_locator.clone(),
            hops: path.hops.iter().map(HopKey::from_spec).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CandidateLatency {
    ewma_us: Option<u64>,
    rttvar_us: u64,
    min_rtt_cur_us: Option<u64>,
    min_rtt_prev_us: Option<u64>,
    min_rtt_window_start: Option<MonotonicTime>,
    loss_ewma_ppm: u32,
    loss_updated_at: Option<MonotonicTime>,
    last_passive_success_loss_at: Option<MonotonicTime>,
    last_passive_spike_loss_at: Option<MonotonicTime>,
    last_passive_failure_loss_at: Option<MonotonicTime>,
    in_probation: bool,
    consecutive_successes: u32,
    last_sample_us: Option<u64>,
    last_sample_at: Option<MonotonicTime>,
    last_probe_us: Option<u64>,
    stale_forced: bool,
    passive_samples: u64,
    passive_failures: u64,
    probe_samples: u64,
    probe_failures: u64,
    rtt_spikes: u64,
    bias_ms: i64,
}

impl CandidateLatency {
    fn is_stale(&self, now: MonotonicTime, max_age: Duration) -> bool {
        if self.stale_forced {
            return true;
        }
        let Some(ts) = self.last_sample_at else {
            return true;
        };
        if max_age.is_zero() {
            return false;
        }
        now.saturating_duration_since(ts) >= max_age
    }

    fn baseline_min_rtt_us(&self) -> Option<u64> {
        match (self.min_rtt_cur_us, self.min_rtt_prev_us) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn update_min_rtt(&mut self, sample_us: u64, now: MonotonicTime, window: Duration) {
        if window.is_zero() {
            self.min_rtt_cur_us = Some(
                self.min_rtt_cur_us
                    .map_or(sample_us, |cur| cur.min(sample_us)),
            );
            self.min_rtt_prev_us = None;
            self.min_rtt_window_start = Some(now);
            return;
        }
        match self.min_rtt_window_start {
            Some(start) if now.saturating_duration_since(start) >= window => {
                let elapsed = now.saturating_duration_since(start);
                let two_windows = window.saturating_mul(2);
                self.min_rtt_prev_us = if elapsed >= two_windows {
                    None
                } else {
                    self.min_rtt_cur_us
                };
                self.min_rtt_cur_us = Some(sample_us);
                self.min_rtt_window_start = Some(now);
            }
            Some(_) => {
                self.min_rtt_cur_us = Some(
                    self.min_rtt_cur_us
                        .map_or(sample_us, |cur| cur.min(sample_us)),
                );
            }
            None => {
                self.min_rtt_cur_us = Some(sample_us);
                self.min_rtt_prev_us = None;
                self.min_rtt_window_start = Some(now);
            }
        }
    }

    fn decayed_loss_ppm(&self, now: MonotonicTime, half_life: Duration) -> u32 {
        let current = u64::from(self.loss_ewma_ppm);
        if current == 0 {
            return 0;
        }
        let Some(updated_at) = self.loss_updated_at else {
            return self.loss_ewma_ppm;
        };
        let elapsed = now.saturating_duration_since(updated_at);
        let decayed = decay_half_life(current, elapsed, half_life);
        u32::try_from(decayed.min(LOSS_PPM_SCALE)).unwrap_or(1_000_000)
    }

    fn blend_loss_observation(
        &mut self,
        obs_ppm: u32,
        now: MonotonicTime,
        config: &LatencyConfig,
    ) {
        let prev = u64::from(self.decayed_loss_ppm(now, config.loss_decay_half_life));
        let alpha = u128::from(config.loss_alpha_permille);
        let obs = u128::from(obs_ppm.min(1_000_000));
        let blended = (alpha
            .saturating_mul(obs)
            .saturating_add(
                1_000u128
                    .saturating_sub(alpha)
                    .saturating_mul(u128::from(prev)),
            )
            .saturating_add(500))
            / 1_000;
        self.loss_ewma_ppm =
            u32::try_from(blended.min(u128::from(LOSS_PPM_SCALE))).unwrap_or(1_000_000);
        self.loss_updated_at = Some(now);
    }

    fn record_sample(
        &mut self,
        sample: Duration,
        now: MonotonicTime,
        config: &LatencyConfig,
        is_probe: bool,
    ) {
        let clamped = sample.min(config.max_sample_duration);
        let sample_us = duration_to_us(clamped);
        let reset = self.ewma_us.is_none() || self.is_stale(now, config.sample_max_age);
        let prior_samples = self.passive_samples.saturating_add(self.probe_samples);

        let is_spike = if !reset
            && config.spike_loss_weight_permille > 0
            && prior_samples >= 2
        {
            self.baseline_min_rtt_us().is_some_and(|base| {
                let abs_us = duration_to_us(config.spike_abs);
                sample_us > base
                    && sample_us.saturating_sub(base) >= abs_us
                    && u128::from(sample_us).saturating_mul(1_000)
                        >= u128::from(base)
                            .saturating_mul(u128::from(config.spike_ratio_permille))
            })
        } else {
            false
        };

        let next_ewma = if reset {
            self.rttvar_us = 0;
            self.min_rtt_cur_us = Some(sample_us);
            self.min_rtt_prev_us = None;
            self.min_rtt_window_start = Some(now);
            sample_us
        } else {
            let prev = self.ewma_us.unwrap_or(sample_us);
            let dev = sample_us.abs_diff(prev);
            let beta = u128::from(config.rttvar_alpha_permille);
            let next_var = (beta
                .saturating_mul(u128::from(dev))
                .saturating_add(
                    1_000u128
                        .saturating_sub(beta)
                        .saturating_mul(u128::from(self.rttvar_us)),
                )
                .saturating_add(500))
                / 1_000;
            self.rttvar_us = u64::try_from(next_var).unwrap_or(u64::MAX);

            let alpha_permille =
                if sample_us > prev && config.ewma_worsen_alpha_permille > 0 {
                    config
                        .ewma_worsen_alpha_permille
                        .max(config.ewma_alpha_permille)
                } else {
                    config.ewma_alpha_permille
                };
            let alpha = u128::from(alpha_permille);
            let blended = (alpha
                .saturating_mul(u128::from(sample_us))
                .saturating_add(
                    1_000u128
                        .saturating_sub(alpha)
                        .saturating_mul(u128::from(prev)),
                )
                .saturating_add(500))
                / 1_000;
            self.update_min_rtt(sample_us, now, config.min_rtt_window);
            u64::try_from(blended).unwrap_or(u64::MAX)
        };

        self.ewma_us = Some(next_ewma);
        self.last_sample_us = Some(sample_us);
        self.last_sample_at = Some(now);
        self.stale_forced = false;
        if is_probe {
            self.last_probe_us = Some(sample_us);
            self.probe_samples = self.probe_samples.saturating_add(1);
        } else {
            self.passive_samples = self.passive_samples.saturating_add(1);
        }

        if is_spike {
            self.rtt_spikes = self.rtt_spikes.saturating_add(1);
            let allow_update = is_probe
                || config.loss_coalesce_window.is_zero()
                || self.last_passive_spike_loss_at.is_none_or(|t| {
                    now.saturating_duration_since(t) >= config.loss_coalesce_window
                });
            if allow_update {
                let obs_ppm = u32::from(config.spike_loss_weight_permille).saturating_mul(1_000);
                self.blend_loss_observation(obs_ppm, now, config);
                if !is_probe {
                    self.last_passive_spike_loss_at = Some(now);
                }
            }
        } else {
            let allow_update = is_probe
                || config.loss_coalesce_window.is_zero()
                || self.last_passive_success_loss_at.is_none_or(|t| {
                    now.saturating_duration_since(t) >= config.loss_coalesce_window
                });
            if allow_update {
                self.blend_loss_observation(0, now, config);
                if !is_probe {
                    self.last_passive_success_loss_at = Some(now);
                }
                self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                if self.in_probation
                    && self.consecutive_successes >= config.recovery_successes.max(1)
                {
                    self.in_probation = false;
                }
            }
        }
    }

    fn record_path_failure(
        &mut self,
        now: MonotonicTime,
        config: &LatencyConfig,
        is_probe: bool,
    ) {
        if !is_probe {
            self.passive_failures = self.passive_failures.saturating_add(1);
        }
        self.consecutive_successes = 0;
        if config.recovery_successes > 1 {
            self.in_probation = true;
        }
        let allow_update = is_probe
            || config.loss_coalesce_window.is_zero()
            || self.last_passive_failure_loss_at.is_none_or(|t| {
                now.saturating_duration_since(t) >= config.loss_coalesce_window
            });
        if allow_update {
            self.blend_loss_observation(1_000_000, now, config);
            if !is_probe {
                self.last_passive_failure_loss_at = Some(now);
            }
        }
    }

    fn reset_for_roam(&mut self) {
        self.stale_forced = true;
        self.rttvar_us = 0;
        self.min_rtt_cur_us = None;
        self.min_rtt_prev_us = None;
        self.min_rtt_window_start = None;
        self.loss_ewma_ppm = 0;
        self.loss_updated_at = None;
        self.last_passive_success_loss_at = None;
        self.last_passive_spike_loss_at = None;
        self.last_passive_failure_loss_at = None;
        self.in_probation = false;
        self.consecutive_successes = 0;
    }

    fn effective_score_us(
        &self,
        consecutive_failures: u32,
        now: MonotonicTime,
        config: &LatencyConfig,
    ) -> Option<u64> {
        let ewma = self.ewma_us?;
        let jitter_us = u64::try_from(
            (u128::from(self.rttvar_us)
                .saturating_mul(u128::from(config.rttvar_weight_permille))
                .saturating_add(500))
                / 1_000,
        )
        .unwrap_or(u64::MAX);

        let loss_ppm = self.decayed_loss_ppm(now, config.loss_decay_half_life);
        let loss_max_us = duration_to_us(config.loss_penalty);
        let loss_us = u64::try_from(
            (u128::from(loss_ppm)
                .saturating_mul(u128::from(loss_max_us))
                .saturating_add(500_000))
                / 1_000_000,
        )
        .unwrap_or(u64::MAX);

        let capped_failures = consecutive_failures.min(config.max_failure_penalty_count.max(1));
        let fail_us =
            u64::from(capped_failures).saturating_mul(duration_to_us(config.failure_penalty));

        let base = ewma
            .saturating_add(jitter_us)
            .saturating_add(loss_us)
            .saturating_add(fail_us);
        let bias_us = self.bias_ms.unsigned_abs().saturating_mul(1_000);
        let biased = if self.bias_ms >= 0 {
            base.saturating_add(bias_us)
        } else {
            base.saturating_sub(bias_us)
        };
        Some(biased.max(1))
    }
}

struct CandidateEntry {
    uid: u64,
    sig: RouteSignature,
    template: ExplicitPath,
    configured_max_mtu: Option<u16>,
    health: CandidateHealth,
    latency: CandidateLatency,
}

impl CandidateEntry {
    fn effective_mtu_ceiling(&self) -> Option<u16> {
        match (self.configured_max_mtu, self.health.last_mtu) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn satisfies_static_min_mtu(&self, min_mtu: u16) -> bool {
        self.configured_max_mtu.is_none_or(|ceil| ceil >= min_mtu)
    }

    fn satisfies_min_mtu(&self, min_mtu: u16) -> bool {
        self.effective_mtu_ceiling()
            .is_none_or(|ceil| ceil >= min_mtu)
    }

    fn effective_cooldown(
        &self,
        hop_penalties: &HashMap<HopKey, HopHealth>,
    ) -> Option<MonotonicTime> {
        let mut worst = self.health.cooldown_until;
        for hop in &self.sig.hops {
            if let Some(hh) = hop_penalties.get(hop) {
                if let Some(hop_until) = hh.cooldown_until {
                    worst = Some(match worst {
                        Some(cur) => cur.max(hop_until),
                        None => hop_until,
                    });
                }
            }
        }
        worst
    }

    fn reliability_tier(&self) -> u8 {
        if !self.health.healthy {
            2
        } else if self.latency.in_probation {
            1
        } else {
            0
        }
    }

    fn rank_key(
        &self,
        idx: usize,
        now: MonotonicTime,
        config: &LatencyConfig,
    ) -> (u8, u8, u64, usize) {
        let rel = self.reliability_tier();
        match self
            .latency
            .effective_score_us(self.health.consecutive_failures, now, config)
        {
            Some(score) if !self.latency.is_stale(now, config.sample_max_age) => {
                (rel, 0, score, idx)
            }
            Some(score) => (rel, 1, score, idx),
            None => (rel, 2, 0, idx),
        }
    }
}

struct RouteEntry {
    candidates: Vec<CandidateEntry>,
    active_uid: Option<u64>,
    switched_at: Option<MonotonicTime>,
    switches_total: u64,
    severe_degradations_total: u64,
}

impl RouteEntry {
    fn new(candidates: Vec<CandidateEntry>) -> Self {
        Self {
            candidates,
            active_uid: None,
            switched_at: None,
            switches_total: 0,
            severe_degradations_total: 0,
        }
    }
}

struct TrackedPath {
    route_key: RouteKey,
    candidate_uid: u64,
    hops: Vec<HopKey>,
    inner_path_id: Option<u64>,
    dispatched_at: MonotonicTime,
    established_recorded: bool,
}

struct LatencyState {
    routes: HashMap<RouteKey, RouteEntry>,
    hop_penalties: HashMap<HopKey, HopHealth>,
    tracked: HashMap<u64, TrackedPath>,
    tracked_order: VecDeque<u64>,
    next_candidate_uid: u64,
}

impl LatencyState {
    fn new() -> Self {
        Self {
            routes: HashMap::new(),
            hop_penalties: HashMap::new(),
            tracked: HashMap::new(),
            tracked_order: VecDeque::new(),
            next_candidate_uid: 1,
        }
    }

    fn reserve_tracked(&mut self, needed: usize, max: usize) {
        let target_len = max.saturating_sub(needed);
        while self.tracked.len() > target_len {
            let Some(evicted) = self.tracked_order.pop_front() else {
                self.tracked.clear();
                break;
            };
            self.tracked.remove(&evicted);
        }
    }

    fn record_tracked(&mut self, path_id: u64, entry: TrackedPath, max: usize) {
        self.reserve_tracked(1, max);
        self.tracked.insert(path_id, entry);
        self.tracked_order.push_back(path_id);
        if self.tracked_order.len() > max.saturating_mul(2) {
            let tracked_ref = &self.tracked;
            self.tracked_order.retain(|id| tracked_ref.contains_key(id));
        }
    }

    fn lookup_route_key(&self, peer: PublicKey, endpoint: &str, plane: Plane) -> Option<RouteKey> {
        let exact = RouteKey {
            peer,
            endpoint: Some(endpoint.to_owned()),
            plane,
        };
        if self.routes.contains_key(&exact) {
            return Some(exact);
        }
        let default = RouteKey {
            peer,
            endpoint: None,
            plane,
        };
        if self.routes.contains_key(&default) {
            return Some(default);
        }
        None
    }

    fn upsert_inner_candidate(
        &mut self,
        peer: PublicKey,
        endpoint: &str,
        plane: Plane,
        path: &ExplicitPath,
        config: &FailoverConfig,
    ) -> (RouteKey, u64) {
        let exact_key = RouteKey {
            peer,
            endpoint: Some(endpoint.to_owned()),
            plane,
        };
        let default_key = RouteKey {
            peer,
            endpoint: None,
            plane,
        };
        let sig = RouteSignature::from_path(path);

        let route_key = if self.routes.contains_key(&exact_key) {
            exact_key
        } else if let Some(existing_uid) = self
            .routes
            .get(&default_key)
            .and_then(|re| re.candidates.iter().find(|e| e.sig == sig))
            .map(|e| e.uid)
        {
            return (default_key, existing_uid);
        } else {
            exact_key
        };

        if let Some(re) = self.routes.get_mut(&route_key) {
            if let Some(existing) = re.candidates.iter().find(|e| e.sig == sig) {
                return (route_key, existing.uid);
            }
            if re.candidates.len() < config.max_candidates_per_route {
                let uid = self.next_candidate_uid;
                self.next_candidate_uid = self.next_candidate_uid.wrapping_add(1);
                re.candidates.push(CandidateEntry {
                    uid,
                    sig,
                    template: path.clone(),
                    configured_max_mtu: None,
                    health: CandidateHealth::default(),
                    latency: CandidateLatency::default(),
                });
                return (route_key, uid);
            }
            return (route_key, re.candidates[0].uid);
        }

        if self.routes.len() >= config.max_routes {
            if let Some(evict_key) = self.routes.keys().next().cloned() {
                self.routes.remove(&evict_key);
            }
        }
        let uid = self.next_candidate_uid;
        self.next_candidate_uid = self.next_candidate_uid.wrapping_add(1);
        self.routes.insert(
            route_key.clone(),
            RouteEntry::new(vec![CandidateEntry {
                uid,
                sig,
                template: path.clone(),
                configured_max_mtu: None,
                health: CandidateHealth::default(),
                latency: CandidateLatency::default(),
            }]),
        );
        (route_key, uid)
    }

    fn penalize_hop(
        &mut self,
        hop: HopKey,
        compute_backoff: impl Fn(u32) -> Duration,
        now: MonotonicTime,
        max_hops: usize,
    ) {
        if !self.hop_penalties.contains_key(&hop) && self.hop_penalties.len() >= max_hops {
            self.hop_penalties
                .retain(|_, h| h.cooldown_until.is_some_and(|until| until > now));
            if self.hop_penalties.len() >= max_hops {
                if let Some(oldest) = self.hop_penalties.keys().next().cloned() {
                    self.hop_penalties.remove(&oldest);
                }
            }
        }
        let entry = self.hop_penalties.entry(hop).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let backoff = compute_backoff(entry.consecutive_failures);
        entry.cooldown_until = Some(now.saturating_add(backoff));
    }
}

/// Latency-aware dynamic [`PathSource`] combinator wrapping any inner `P: PathSource`.
///
/// Combines all MTU-aware failover guarantees of [`crate::FailoverPathSource`] with dynamic
/// latency-driven path election:
/// - **Passive observation**: measures setup latency (`resolve_path` → `PathOutcome::Established`)
///   on Core's injected [`Clock`] with zero changes to `confluence-core`.
/// - **Active probe ingestion**: accepts out-of-band RTT samples via [`Self::record_probe_success`]
///   and failures via [`Self::record_probe_failure`] so backup paths remain continuously measured.
/// - **Anti-flapping**: applies EWMA smoothing, signed per-candidate static preference bias,
///   combined absolute + relative hysteresis, and minimum dwell time (never delaying failover when
///   the active path enters cooldown or violates `min_mtu`).
/// - **Staleness & wake recovery**: stale samples reset EWMA directly on the next fresh sample,
///   and [`Self::mark_all_stale`] lets callers flush pre-sleep / pre-roam measurements immediately.
pub struct LatencyPathSource<P: PathSource> {
    inner: P,
    clock: Arc<dyn Clock>,
    config: LatencyConfig,
    state: RwLock<LatencyState>,
    next_path_id: AtomicU64,
}

impl<P: PathSource> LatencyPathSource<P> {
    /// Creates a new `LatencyPathSource` wrapping `inner` with [`LatencyConfig::default`]
    /// driven by `clock` (`Arc::clone(&runtime.clock)`).
    #[must_use]
    pub fn new(inner: P, clock: Arc<dyn Clock>) -> Self {
        Self::with_config(inner, clock, LatencyConfig::default())
    }

    /// Creates a new `LatencyPathSource` wrapping `inner` with explicit [`LatencyConfig`].
    #[must_use]
    pub fn with_config(inner: P, clock: Arc<dyn Clock>, mut config: LatencyConfig) -> Self {
        config.failover.max_routes = config.failover.max_routes.max(1);
        config.failover.max_candidates_per_route =
            config.failover.max_candidates_per_route.max(1);
        config.failover.max_tracked_path_ids = config.failover.max_tracked_path_ids.max(1);
        config.failover.max_hop_penalties = config.failover.max_hop_penalties.max(1);
        if config.failover.max_cooldown < config.failover.initial_cooldown {
            config.failover.max_cooldown = config.failover.initial_cooldown;
        }
        config.ewma_alpha_permille = config.ewma_alpha_permille.clamp(1, 1_000);
        if config.ewma_worsen_alpha_permille > 0 {
            config.ewma_worsen_alpha_permille = config
                .ewma_worsen_alpha_permille
                .clamp(config.ewma_alpha_permille, 1_000);
        }
        config.rttvar_alpha_permille = config.rttvar_alpha_permille.clamp(1, 1_000);
        config.loss_alpha_permille = config.loss_alpha_permille.clamp(1, 1_000);
        config.hysteresis_rel_permille = config.hysteresis_rel_permille.min(1_000);
        if config.max_sample_duration.is_zero() {
            config.max_sample_duration = DEFAULT_MAX_SAMPLE_DURATION;
        }
        config.max_failure_penalty_count = config.max_failure_penalty_count.max(1);
        config.recovery_successes = config.recovery_successes.max(1);
        config.spike_ratio_permille = config.spike_ratio_permille.max(1_000);
        config.spike_loss_weight_permille = config.spike_loss_weight_permille.min(1_000);
        config.severe_degradation_ratio_permille =
            config.severe_degradation_ratio_permille.max(1_000);
        Self {
            inner,
            clock,
            config,
            state: RwLock::new(LatencyState::new()),
            next_path_id: AtomicU64::new(1),
        }
    }

    /// Returns a reference to the wrapped inner [`PathSource`].
    #[must_use]
    pub const fn inner(&self) -> &P {
        &self.inner
    }

    /// Returns a copy of the active [`LatencyConfig`].
    #[must_use]
    pub const fn config(&self) -> LatencyConfig {
        self.config
    }

    /// Atomically synchronizes all candidate paths and configured `max_mtu` ceilings from a
    /// [`StaticPathTable`] snapshot into this latency controller.
    ///
    /// Existing candidates with matching route signatures preserve their internal UID,
    /// [`CandidateHealth`], EWMA latency history, and configured static bias.
    pub fn sync_from_static_table(&self, table: &StaticPathTable) -> Result<(), RoutingError> {
        let snap = table.snapshot();
        if snap.len() > self.config.failover.max_routes {
            return Err(RoutingError::InvalidConfig(
                "latency path source route capacity exceeded".into(),
            ));
        }

        let mut st = self.state.write();
        let mut new_routes = HashMap::with_capacity(snap.len());

        for (peer, endpoint, plane, candidates) in snap.entries() {
            if candidates.is_empty() {
                continue;
            }
            let key = RouteKey {
                peer: *peer,
                endpoint: endpoint.map(str::to_owned),
                plane,
            };
            let prev_route = st.routes.remove(&key);
            let (mut existing, prev_active, prev_switched, prev_switches, prev_severe) =
                match prev_route {
                    Some(r) => (
                        r.candidates,
                        r.active_uid,
                        r.switched_at,
                        r.switches_total,
                        r.severe_degradations_total,
                    ),
                    None => (Vec::new(), None, None, 0, 0),
                };
            let take_len = candidates
                .len()
                .min(self.config.failover.max_candidates_per_route);
            let mut entries = Vec::with_capacity(take_len);
            for cand in candidates.iter().take(take_len) {
                let sig = RouteSignature::from_path(&cand.path);
                let (uid, health, latency) =
                    if let Some(pos) = existing.iter().position(|e| e.sig == sig) {
                        let prev = existing.swap_remove(pos);
                        (prev.uid, prev.health, prev.latency)
                    } else {
                        let uid = st.next_candidate_uid;
                        st.next_candidate_uid = st.next_candidate_uid.wrapping_add(1);
                        (uid, CandidateHealth::default(), CandidateLatency::default())
                    };
                entries.push(CandidateEntry {
                    uid,
                    sig,
                    template: cand.path.clone(),
                    configured_max_mtu: cand.max_mtu,
                    health,
                    latency,
                });
            }
            let retained_active = prev_active
                .filter(|uid| entries.iter().any(|e| e.uid == *uid));
            new_routes.insert(
                key,
                RouteEntry {
                    candidates: entries,
                    active_uid: retained_active,
                    switched_at: if retained_active.is_some() {
                        prev_switched
                    } else {
                        None
                    },
                    switches_total: prev_switches,
                    severe_degradations_total: prev_severe,
                },
            );
        }

        st.routes = new_routes;
        Ok(())
    }

    /// Configures a signed static preference offset (`bias_ms`, negative = preferred) for a
    /// matching candidate under `(peer, endpoint, plane)`. Returns `true` if a matching
    /// candidate was updated.
    pub fn set_candidate_bias(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
        path: &ExplicitPath,
        bias_ms: i64,
    ) -> bool {
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        let sig = RouteSignature::from_path(path);
        let mut st = self.state.write();
        if let Some(re) = st.routes.get_mut(&key) {
            if let Some(entry) = re.candidates.iter_mut().find(|e| e.sig == sig) {
                entry.latency.bias_ms = bias_ms;
                return true;
            }
        }
        false
    }

    /// Marks every stored latency sample across all routes as stale, resets pre-roam jitter,
    /// loss, and probation state, and clears `switched_at` dwell locks so the next fresh
    /// measurements immediately re-elect the optimal path (e.g., after laptop sleep/wake or
    /// network interface roaming).
    pub fn mark_all_stale(&self) {
        let mut st = self.state.write();
        for re in st.routes.values_mut() {
            re.switched_at = None;
            for cand in &mut re.candidates {
                cand.latency.reset_for_roam();
            }
        }
    }

    /// Lists all configured route keys currently known to this controller, optionally filtered
    /// by `plane`.
    #[must_use]
    pub fn route_keys(
        &self,
        plane_filter: Option<Plane>,
    ) -> Vec<(PublicKey, Option<String>, Plane)> {
        let st = self.state.read();
        let mut keys: Vec<(PublicKey, Option<String>, Plane)> = st
            .routes
            .keys()
            .filter(|k| plane_filter.is_none_or(|p| k.plane == p))
            .map(|k| (k.peer, k.endpoint.clone(), k.plane))
            .collect();
        keys.sort_by(|a, b| {
            a.0.as_bytes()
                .cmp(b.0.as_bytes())
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| plane_ord(a.2).cmp(&plane_ord(b.2)))
        });
        keys
    }

    /// Returns candidate probe targets for `(peer, endpoint, plane)`.
    ///
    /// A candidate has `needs_probe = true` unless it is currently the elected active winner
    /// AND already has a non-stale sample fresher than `skip_active_if_fresher_than`.
    #[must_use]
    pub fn probe_targets(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
        skip_active_if_fresher_than: Duration,
    ) -> Vec<ProbeTarget> {
        let now = self.clock.now();
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        let st = self.state.read();
        let Some(re) = st.routes.get(&key) else {
            return Vec::new();
        };
        re.candidates
            .iter()
            .enumerate()
            .map(|(idx, cand)| {
                let is_active = re.active_uid == Some(cand.uid);
                let sample_age = cand
                    .latency
                    .last_sample_at
                    .map(|t| now.saturating_duration_since(t));
                let stale = cand.latency.is_stale(now, self.config.sample_max_age);
                let active_recently_measured = is_active
                    && !stale
                    && sample_age.is_some_and(|age| age < skip_active_if_fresher_than);
                let mut path = cand.template.clone();
                path.id = 0;
                ProbeTarget {
                    peer,
                    endpoint: key.endpoint.clone(),
                    plane,
                    candidate_index: idx,
                    is_active,
                    healthy: cand.health.healthy,
                    in_probation: cand.latency.in_probation,
                    path,
                    sample_age,
                    needs_probe: !active_recently_measured,
                }
            })
            .collect()
    }

    /// Records a successful active probe RTT for the candidate matching `path` under
    /// `(peer, endpoint, plane)`, clears cooldowns on that candidate and its hops, and
    /// immediately re-evaluates the route's elected active winner.
    pub fn record_probe_success(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
        path: &ExplicitPath,
        rtt: Duration,
    ) -> ProbeUpdate {
        let now = self.clock.now();
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        let sig = RouteSignature::from_path(path);
        let mut st = self.state.write();
        let (prev_uid, prev_was_healthy) = match st.routes.get(&key) {
            Some(re) => {
                let healthy = re
                    .active_uid
                    .and_then(|uid| re.candidates.iter().find(|c| c.uid == uid))
                    .is_some_and(|c| c.health.healthy);
                (re.active_uid, healthy)
            }
            None => return ProbeUpdate::default(),
        };

        let hops_to_clear = {
            let Some(re) = st.routes.get_mut(&key) else {
                return ProbeUpdate::default();
            };
            let Some(entry) = re.candidates.iter_mut().find(|e| e.sig == sig) else {
                return ProbeUpdate::default();
            };
            entry.health.healthy = true;
            entry.health.consecutive_failures = 0;
            entry.health.cooldown_until = None;
            entry.latency.record_sample(rtt, now, &self.config, true);
            entry.sig.hops.clone()
        };
        for hop in &hops_to_clear {
            st.hop_penalties.remove(hop);
        }

        self.reevaluate_after_probe(&mut st, &key, now, prev_uid, prev_was_healthy, false)
    }

    /// Records an active probe failure for the candidate matching `path` under
    /// `(peer, endpoint, plane)`.
    ///
    /// Only [`FailureClass::PathFailure`] penalizes health/cooldowns (matching
    /// [`crate::FailoverPathSource`] semantics), and [`CoreError::HopRejected`] applies the
    /// cross-route per-hop penalty. Immediately re-evaluates the route's elected active winner.
    pub fn record_probe_failure(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
        path: &ExplicitPath,
        err: &CoreError,
    ) -> ProbeUpdate {
        let now = self.clock.now();
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        let sig = RouteSignature::from_path(path);
        let mut st = self.state.write();
        let (prev_uid, prev_was_healthy) = match st.routes.get(&key) {
            Some(re) => {
                let healthy = re
                    .active_uid
                    .and_then(|uid| re.candidates.iter().find(|c| c.uid == uid))
                    .is_some_and(|c| c.health.healthy);
                (re.active_uid, healthy)
            }
            None => return ProbeUpdate::default(),
        };

        let mut active_failed = false;
        let mut hop_to_penalize: Option<HopKey> = None;
        if let Some(re) = st.routes.get_mut(&key) {
            if let Some(entry) = re.candidates.iter_mut().find(|e| e.sig == sig) {
                entry.latency.probe_failures = entry.latency.probe_failures.saturating_add(1);
                if err.failure_class() == FailureClass::PathFailure {
                    if prev_uid == Some(entry.uid) {
                        active_failed = true;
                    }
                    entry.health.healthy = false;
                    entry.health.consecutive_failures =
                        entry.health.consecutive_failures.saturating_add(1);
                    let backoff = self.compute_backoff(entry.health.consecutive_failures);
                    entry.health.cooldown_until = Some(now.saturating_add(backoff));
                    entry.latency.record_path_failure(now, &self.config, true);
                    if let CoreError::MtuTooSmall(mtu) = err {
                        entry.health.last_mtu = Some(*mtu);
                    }
                    if let CoreError::HopRejected { index, .. } = err {
                        hop_to_penalize = entry.sig.hops.get(*index as usize).cloned();
                    }
                }
            } else {
                return ProbeUpdate::default();
            }
        } else {
            return ProbeUpdate::default();
        }

        if let Some(hop_key) = hop_to_penalize {
            let max_hops = self.config.failover.max_hop_penalties;
            st.penalize_hop(hop_key, |n| self.compute_backoff(n), now, max_hops);
        }

        self.reevaluate_after_probe(&mut st, &key, now, prev_uid, prev_was_healthy, active_failed)
    }

    /// Returns deterministic point-in-time latency, jitter, loss, and health snapshots for every
    /// route group.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RouteLatencySnapshot> {
        let now = self.clock.now();
        let st = self.state.read();
        let mut out: Vec<RouteLatencySnapshot> = st
            .routes
            .iter()
            .map(|(key, re)| {
                let active_index = re
                    .active_uid
                    .and_then(|uid| re.candidates.iter().position(|c| c.uid == uid));
                let candidates = re
                    .candidates
                    .iter()
                    .map(|c| {
                        let cooldown_remaining_ms = c
                            .effective_cooldown(&st.hop_penalties)
                            .filter(|&until| now < until)
                            .map_or(0, |until| {
                                duration_to_ms(until.saturating_duration_since(now))
                            });
                        let sample_age_ms = c
                            .latency
                            .last_sample_at
                            .map(|t| duration_to_ms(now.saturating_duration_since(t)));
                        let stale = c.latency.is_stale(now, self.config.sample_max_age);
                        let effective_score_us = c.latency.effective_score_us(
                            c.health.consecutive_failures,
                            now,
                            &self.config,
                        );
                        let rttvar_us = c.latency.ewma_us.map(|_| c.latency.rttvar_us);
                        let min_rtt_us = c.latency.baseline_min_rtt_us();
                        let loss_rate_ppm = c
                            .latency
                            .decayed_loss_ppm(now, self.config.loss_decay_half_life);
                        let hops = c
                            .sig
                            .hops
                            .iter()
                            .map(|h| format!("{}:{}", h.peer.scope_kid(), h.target))
                            .collect();
                        CandidateLatencySnapshot {
                            carrier: c.template.first_channel.clone(),
                            hops,
                            active: re.active_uid == Some(c.uid),
                            healthy: c.health.healthy,
                            in_probation: c.latency.in_probation,
                            in_cooldown: cooldown_remaining_ms > 0,
                            cooldown_remaining_ms,
                            consecutive_failures: c.health.consecutive_failures,
                            consecutive_successes: c.latency.consecutive_successes,
                            bias_ms: c.latency.bias_ms,
                            ewma_us: c.latency.ewma_us,
                            rttvar_us,
                            min_rtt_us,
                            loss_rate_ppm,
                            last_sample_us: c.latency.last_sample_us,
                            last_probe_us: c.latency.last_probe_us,
                            sample_age_ms,
                            stale,
                            effective_score_us,
                            passive_samples: c.latency.passive_samples,
                            passive_failures: c.latency.passive_failures,
                            probe_samples: c.latency.probe_samples,
                            probe_failures: c.latency.probe_failures,
                            rtt_spikes: c.latency.rtt_spikes,
                            last_mtu: c.health.last_mtu,
                        }
                    })
                    .collect();
                RouteLatencySnapshot {
                    peer: key.peer,
                    endpoint: key.endpoint.clone(),
                    plane: key.plane,
                    switches_total: re.switches_total,
                    severe_degradations_total: re.severe_degradations_total,
                    active_index,
                    candidates,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.peer
                .as_bytes()
                .cmp(b.peer.as_bytes())
                .then_with(|| a.endpoint.cmp(&b.endpoint))
                .then_with(|| plane_ord(a.plane).cmp(&plane_ord(b.plane)))
        });
        out
    }

    /// Resolves all MTU-eligible candidates for `(peer, endpoint, plane)` ordered with the
    /// elected active winner first, followed by remaining ready candidates sorted by score,
    /// followed by cooled-down candidates sorted by earliest expiry (for [`crate::PathRacer`]
    /// interoperability).
    pub fn resolve_candidates(
        &self,
        peer: PublicKey,
        endpoint: &str,
        plane: Plane,
        min_mtu: u16,
    ) -> Result<Vec<ExplicitPath>, CoreError> {
        let now = self.clock.now();
        let mut st = self.state.write();
        let route_key = st
            .lookup_route_key(peer, endpoint, plane)
            .ok_or(CoreError::NoPath)?;

        let mut ordered_meta: Vec<(u64, Vec<HopKey>, ExplicitPath)> = {
            let state = &mut *st;
            let hop_penalties = &state.hop_penalties;
            let re = state.routes.get_mut(&route_key).ok_or(CoreError::NoPath)?;
            if re.candidates.is_empty() {
                return Err(CoreError::NoPath);
            }

            let mut ready: Vec<usize> = Vec::with_capacity(re.candidates.len());
            let mut cooling: Vec<(MonotonicTime, usize)> = Vec::new();
            let mut fallback_ready: Vec<usize> = Vec::new();
            let mut fallback_cooling: Vec<(MonotonicTime, usize)> = Vec::new();
            for (idx, entry) in re.candidates.iter().enumerate() {
                if !entry.satisfies_static_min_mtu(min_mtu) {
                    continue;
                }
                if entry.satisfies_min_mtu(min_mtu) {
                    match entry.effective_cooldown(hop_penalties) {
                        Some(until) if now < until => cooling.push((until, idx)),
                        _ => ready.push(idx),
                    }
                } else {
                    match entry.effective_cooldown(hop_penalties) {
                        Some(until) if now < until => fallback_cooling.push((until, idx)),
                        _ => fallback_ready.push(idx),
                    }
                }
            }

            let (mut selected_ready, mut selected_cooling) =
                if !ready.is_empty() || !cooling.is_empty() {
                    (ready, cooling)
                } else if !fallback_ready.is_empty() || !fallback_cooling.is_empty() {
                    (fallback_ready, fallback_cooling)
                } else {
                    return Err(CoreError::NoPath);
                };

            let elected = if !selected_ready.is_empty() {
                Some(self.elect_ready_winner(re, &selected_ready, now))
            } else {
                None
            };

            selected_ready.sort_by_key(|&idx| {
                let is_elected = u8::from(elected != Some(idx));
                let rk = re.candidates[idx].rank_key(idx, now, &self.config);
                (is_elected, rk)
            });
            selected_cooling.sort_by_key(|&(until, idx)| (until, idx));

            selected_ready
                .into_iter()
                .chain(selected_cooling.into_iter().map(|(_, idx)| idx))
                .map(|idx| {
                    let e = &re.candidates[idx];
                    (e.uid, e.sig.hops.clone(), e.template.clone())
                })
                .collect()
        };

        let max_tracked = self.config.failover.max_tracked_path_ids;
        if ordered_meta.len() > max_tracked {
            ordered_meta.truncate(max_tracked);
        }
        st.reserve_tracked(ordered_meta.len(), max_tracked);

        let mut out = Vec::with_capacity(ordered_meta.len());
        for (uid, hops, mut path) in ordered_meta {
            let id = self.allocate_id();
            path.id = id;
            st.record_tracked(
                id,
                TrackedPath {
                    route_key: route_key.clone(),
                    candidate_uid: uid,
                    hops,
                    inner_path_id: None,
                    dispatched_at: now,
                    established_recorded: false,
                },
                max_tracked,
            );
            out.push(path);
        }
        Ok(out)
    }

    fn snapshot_candidate_meta(
        &self,
        re: &RouteEntry,
        uid: Option<u64>,
        now: MonotonicTime,
    ) -> (Option<u64>, Option<String>, Option<u64>) {
        match uid.and_then(|id| re.candidates.iter().find(|c| c.uid == id)) {
            Some(c) => (
                Some(c.uid),
                Some(c.template.first_channel.clone()),
                c.latency
                    .effective_score_us(c.health.consecutive_failures, now, &self.config),
            ),
            None => (None, None, None),
        }
    }

    fn snapshot_active_meta(
        &self,
        re: &RouteEntry,
        now: MonotonicTime,
    ) -> (Option<u64>, Option<String>, Option<u64>) {
        self.snapshot_candidate_meta(re, re.active_uid, now)
    }

    /// Returns the cumulative severe-degradation / active-failover switch counter for
    /// `(peer, endpoint, plane)`, useful for triggering out-of-band pool invalidation.
    #[must_use]
    pub fn severe_degradations_total(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
    ) -> u64 {
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        self.state
            .read()
            .routes
            .get(&key)
            .map_or(0, |re| re.severe_degradations_total)
    }

    fn is_severe_score_degradation(&self, prev_score: Option<u64>, new_score: Option<u64>) -> bool {
        let (Some(old_s), Some(new_s)) = (prev_score, new_score) else {
            return false;
        };
        let abs_us = duration_to_us(self.config.severe_degradation_abs);
        old_s > new_s
            && old_s.saturating_sub(new_s) >= abs_us
            && u128::from(old_s).saturating_mul(1_000)
                >= u128::from(new_s)
                    .saturating_mul(u128::from(self.config.severe_degradation_ratio_permille))
    }

    fn reevaluate_after_probe(
        &self,
        st: &mut LatencyState,
        key: &RouteKey,
        now: MonotonicTime,
        prev_uid: Option<u64>,
        prev_was_healthy: bool,
        active_failed: bool,
    ) -> ProbeUpdate {
        let hop_penalties = &st.hop_penalties;
        let Some(re) = st.routes.get_mut(key) else {
            return ProbeUpdate::default();
        };
        let (_, prev_carrier, prev_score) = self.snapshot_candidate_meta(re, prev_uid, now);
        let ready: Vec<usize> = re
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.effective_cooldown(hop_penalties)
                    .is_none_or(|until| now >= until)
            })
            .map(|(idx, _)| idx)
            .collect();
        let any_ready_healthy = ready.iter().any(|&idx| re.candidates[idx].health.healthy);
        if !ready.is_empty() && (prev_was_healthy || any_ready_healthy || prev_uid.is_none()) {
            let _ = self.elect_ready_winner(re, &ready, now);
        }
        let (new_uid, new_carrier, new_score) = self.snapshot_active_meta(re, now);
        let new_healthy = new_uid
            .and_then(|uid| re.candidates.iter().find(|c| c.uid == uid))
            .is_some_and(|c| c.health.healthy);
        let switched = prev_uid.is_some() && new_uid != prev_uid;
        let severe_degradation = switched
            && ((active_failed && prev_was_healthy)
                || (!prev_was_healthy && new_healthy)
                || self.is_severe_score_degradation(prev_score, new_score));
        if severe_degradation {
            re.severe_degradations_total = re.severe_degradations_total.saturating_add(1);
        }
        ProbeUpdate {
            switched,
            severe_degradation,
            previous_carrier: prev_carrier,
            active_carrier: new_carrier,
            previous_score_us: prev_score,
            active_score_us: new_score,
        }
    }

    fn elect_ready_winner(
        &self,
        re: &mut RouteEntry,
        ready: &[usize],
        now: MonotonicTime,
    ) -> usize {
        debug_assert!(!ready.is_empty());

        let mut best_idx = ready[0];
        let mut best_key = re.candidates[best_idx].rank_key(best_idx, now, &self.config);
        for &idx in &ready[1..] {
            let k = re.candidates[idx].rank_key(idx, now, &self.config);
            if k < best_key {
                best_key = k;
                best_idx = idx;
            }
        }

        let cur_idx = re
            .active_uid
            .and_then(|uid| ready.iter().copied().find(|&i| re.candidates[i].uid == uid));

        match cur_idx {
            None => {
                // Either initial selection or previous active winner is unavailable/cooled down.
                if re.active_uid.is_some() {
                    re.switched_at = Some(now);
                    re.switches_total = re.switches_total.saturating_add(1);
                }
                re.active_uid = Some(re.candidates[best_idx].uid);
                best_idx
            }
            Some(ci) if ci == best_idx => ci,
            Some(ci) => {
                let cur_key = re.candidates[ci].rank_key(ci, now, &self.config);
                let should_switch = if best_key.0 < cur_key.0 {
                    // Strictly better reliability tier (e.g., healthy beats probation/unhealthy,
                    // or probation beats unhealthy): switch immediately without waiting min_dwell.
                    true
                } else if best_key.0 > cur_key.0 {
                    // Never downgrade to a worse reliability tier while incumbent is ready.
                    false
                } else if best_key.1 < cur_key.1 {
                    // Same reliability tier: freshly measured challenger beats stale/unmeasured
                    // incumbent immediately.
                    true
                } else if best_key.1 == cur_key.1 && best_key.1 < 2 {
                    // Same reliability & freshness tier, both have scores: enforce min_dwell +
                    // absolute & relative hysteresis.
                    let dwell_ok = re.switched_at.is_none_or(|t| {
                        now.saturating_duration_since(t) >= self.config.min_dwell
                    });
                    if !dwell_ok {
                        false
                    } else {
                        let cur_score = cur_key.2;
                        let best_score = best_key.2;
                        if cur_score <= best_score {
                            false
                        } else {
                            let diff = cur_score.saturating_sub(best_score);
                            let abs_ok = diff >= duration_to_us(self.config.hysteresis_abs);
                            let rel_ok = u128::from(diff).saturating_mul(1_000)
                                >= u128::from(cur_score)
                                    .saturating_mul(u128::from(self.config.hysteresis_rel_permille));
                            abs_ok && rel_ok
                        }
                    }
                } else {
                    // Both unmeasured in same reliability tier: allow reclaiming static priority
                    // once min_dwell passes.
                    re.switched_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= self.config.min_dwell)
                };

                if should_switch {
                    re.active_uid = Some(re.candidates[best_idx].uid);
                    re.switched_at = Some(now);
                    re.switches_total = re.switches_total.saturating_add(1);
                    best_idx
                } else {
                    ci
                }
            }
        }
    }

    fn select_from_state(
        &self,
        peer: PublicKey,
        endpoint: &str,
        plane: Plane,
        min_mtu: u16,
        inner_res: Result<ExplicitPath, CoreError>,
    ) -> Result<ExplicitPath, CoreError> {
        let now = self.clock.now();
        let mut st = self.state.write();

        let (inner_uid, inner_id) = match inner_res {
            Ok(inner_path) => {
                let inner_id = inner_path.id;
                let (_, uid) = st.upsert_inner_candidate(
                    peer,
                    endpoint,
                    plane,
                    &inner_path,
                    &self.config.failover,
                );
                (Some(uid), Some(inner_id))
            }
            Err(CoreError::NoPath) => {
                if st.lookup_route_key(peer, endpoint, plane).is_none() {
                    return Err(CoreError::NoPath);
                }
                (None, None)
            }
            Err(err) => return Err(err),
        };

        let route_key = st
            .lookup_route_key(peer, endpoint, plane)
            .ok_or(CoreError::NoPath)?;

        let (uid, hops, mut path) = {
            let state = &mut *st;
            let hop_penalties = &state.hop_penalties;
            let re = state.routes.get_mut(&route_key).ok_or(CoreError::NoPath)?;
            if re.candidates.is_empty() {
                return Err(CoreError::NoPath);
            }

            let mut ready: Vec<usize> = Vec::with_capacity(re.candidates.len());
            let mut earliest_cooling: Option<(MonotonicTime, usize)> = None;
            let mut fallback_ready: Vec<usize> = Vec::new();
            let mut fallback_earliest_cooling: Option<(MonotonicTime, usize)> = None;

            for (idx, entry) in re.candidates.iter().enumerate() {
                if !entry.satisfies_static_min_mtu(min_mtu) {
                    continue;
                }
                if entry.satisfies_min_mtu(min_mtu) {
                    match entry.effective_cooldown(hop_penalties) {
                        Some(until) if now < until => {
                            if earliest_cooling.is_none_or(|(best, _)| until < best) {
                                earliest_cooling = Some((until, idx));
                            }
                        }
                        _ => ready.push(idx),
                    }
                } else {
                    match entry.effective_cooldown(hop_penalties) {
                        Some(until) if now < until => {
                            if fallback_earliest_cooling.is_none_or(|(best, _)| until < best) {
                                fallback_earliest_cooling = Some((until, idx));
                            }
                        }
                        _ => fallback_ready.push(idx),
                    }
                }
            }

            let chosen_idx = if !ready.is_empty() {
                self.elect_ready_winner(re, &ready, now)
            } else if let Some((_, idx)) = earliest_cooling {
                idx
            } else if !fallback_ready.is_empty() {
                self.elect_ready_winner(re, &fallback_ready, now)
            } else if let Some((_, idx)) = fallback_earliest_cooling {
                idx
            } else {
                return Err(CoreError::NoPath);
            };

            let chosen = &re.candidates[chosen_idx];
            (chosen.uid, chosen.sig.hops.clone(), chosen.template.clone())
        };

        let tracked_inner_id = if inner_uid == Some(uid) {
            inner_id
        } else {
            None
        };

        let id = self.allocate_id();
        path.id = id;
        st.record_tracked(
            id,
            TrackedPath {
                route_key,
                candidate_uid: uid,
                hops,
                inner_path_id: tracked_inner_id,
                dispatched_at: now,
                established_recorded: false,
            },
            self.config.failover.max_tracked_path_ids,
        );
        Ok(path)
    }

    fn allocate_id(&self) -> u64 {
        loop {
            let id = self.next_path_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn compute_backoff(&self, consecutive_failures: u32) -> Duration {
        let shift = consecutive_failures.saturating_sub(1).min(63);
        let mult = 1u128 << shift;
        let base_ns = self.config.failover.initial_cooldown.as_nanos();
        let max_ns = self.config.failover.max_cooldown.as_nanos();
        let backoff_ns = base_ns.saturating_mul(mult).min(max_ns);
        nanos_to_duration(backoff_ns)
    }
}

impl<P: PathSource> PathSource for LatencyPathSource<P> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async move {
            let inner_res = self.inner.resolve_path(peer, endpoint, plane).await;
            self.select_from_state(peer, endpoint, plane, 0, inner_res)
        })
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async move {
            let inner_res = self
                .inner
                .resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
                .await;
            self.select_from_state(peer, endpoint, plane, min_mtu, inner_res)
        })
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        let now = self.clock.now();
        let forward_inner = {
            let mut st = self.state.write();

            let is_terminal = matches!(outcome, PathOutcome::Failed(_) | PathOutcome::Closed);
            let tracked = if is_terminal {
                st.tracked.remove(&path_id)
            } else if let Some(t) = st.tracked.get_mut(&path_id) {
                let first_established =
                    matches!(outcome, PathOutcome::Established { .. }) && !t.established_recorded;
                if first_established {
                    t.established_recorded = true;
                }
                Some(TrackedPath {
                    route_key: t.route_key.clone(),
                    candidate_uid: t.candidate_uid,
                    hops: t.hops.clone(),
                    inner_path_id: t.inner_path_id,
                    dispatched_at: t.dispatched_at,
                    established_recorded: !first_established,
                })
            } else {
                None
            };

            let Some(tracked) = tracked else {
                return;
            };

            let mut should_reevaluate = false;
            let mut active_failed = false;
            let (prev_uid, prev_was_healthy) = st
                .routes
                .get(&tracked.route_key)
                .map_or((None, false), |re| {
                    let healthy = re
                        .active_uid
                        .and_then(|uid| re.candidates.iter().find(|c| c.uid == uid))
                        .is_some_and(|c| c.health.healthy);
                    (re.active_uid, healthy)
                });
            if let Some(re) = st.routes.get_mut(&tracked.route_key) {
                if let Some(entry) = re
                    .candidates
                    .iter_mut()
                    .find(|e| e.uid == tracked.candidate_uid)
                {
                    match &outcome {
                        PathOutcome::Established { mtu } => {
                            entry.health.healthy = true;
                            entry.health.consecutive_failures = 0;
                            entry.health.cooldown_until = None;
                            entry.health.last_mtu = Some(*mtu);
                            if !tracked.established_recorded {
                                let elapsed = now.saturating_duration_since(tracked.dispatched_at);
                                entry
                                    .latency
                                    .record_sample(elapsed, now, &self.config, false);
                            }
                            should_reevaluate = true;
                        }
                        PathOutcome::MtuChanged { mtu } => {
                            entry.health.last_mtu = Some(*mtu);
                        }
                        PathOutcome::Failed(err) => {
                            if err.failure_class() == FailureClass::PathFailure {
                                if prev_uid == Some(entry.uid) {
                                    active_failed = true;
                                }
                                entry.health.healthy = false;
                                entry.health.consecutive_failures =
                                    entry.health.consecutive_failures.saturating_add(1);
                                let backoff = self.compute_backoff(entry.health.consecutive_failures);
                                entry.health.cooldown_until = Some(now.saturating_add(backoff));
                                entry.latency.record_path_failure(now, &self.config, false);
                                if let CoreError::MtuTooSmall(mtu) = err {
                                    entry.health.last_mtu = Some(*mtu);
                                }
                                should_reevaluate = true;
                            }
                        }
                        PathOutcome::Closed => {}
                    }
                }
            }

            match &outcome {
                PathOutcome::Established { .. } => {
                    for hop_key in &tracked.hops {
                        st.hop_penalties.remove(hop_key);
                    }
                }
                PathOutcome::Failed(CoreError::HopRejected { index, .. }) => {
                    if let Some(hop_key) = tracked.hops.get(*index as usize).cloned() {
                        let max_hops = self.config.failover.max_hop_penalties;
                        st.penalize_hop(hop_key, |n| self.compute_backoff(n), now, max_hops);
                        should_reevaluate = true;
                    }
                }
                PathOutcome::MtuChanged { .. } | PathOutcome::Failed(_) | PathOutcome::Closed => {}
            }

            if should_reevaluate {
                let state = &mut *st;
                let hop_penalties = &state.hop_penalties;
                if let Some(re) = state.routes.get_mut(&tracked.route_key) {
                    let (_, _, prev_score) = self.snapshot_candidate_meta(re, prev_uid, now);
                    let ready: Vec<usize> = re
                        .candidates
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| {
                            c.effective_cooldown(hop_penalties)
                                .is_none_or(|until| now >= until)
                        })
                        .map(|(idx, _)| idx)
                        .collect();
                    let any_ready_healthy =
                        ready.iter().any(|&idx| re.candidates[idx].health.healthy);
                    if !ready.is_empty()
                        && (prev_was_healthy || any_ready_healthy || prev_uid.is_none())
                    {
                        let _ = self.elect_ready_winner(re, &ready, now);
                    }
                    let (new_uid, _, new_score) = self.snapshot_active_meta(re, now);
                    let new_healthy = new_uid
                        .and_then(|uid| re.candidates.iter().find(|c| c.uid == uid))
                        .is_some_and(|c| c.health.healthy);
                    let switched = prev_uid.is_some() && new_uid != prev_uid;
                    if switched
                        && ((active_failed && prev_was_healthy)
                            || (!prev_was_healthy && new_healthy)
                            || self.is_severe_score_degradation(prev_score, new_score))
                    {
                        re.severe_degradations_total =
                            re.severe_degradations_total.saturating_add(1);
                    }
                }
            }

            tracked.inner_path_id
        };

        if let Some(inner_id) = forward_inner {
            self.inner.report_outcome(inner_id, outcome);
        }
    }
}

impl<P: PathSource + fmt::Debug> fmt::Debug for LatencyPathSource<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read();
        f.debug_struct("LatencyPathSource")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .field("routes", &st.routes.len())
            .field("hop_penalties", &st.hop_penalties.len())
            .field("tracked_path_ids", &st.tracked.len())
            .finish_non_exhaustive()
    }
}

fn plane_ord(plane: Plane) -> u8 {
    match plane {
        Plane::Stream => 0,
        Plane::Datagram => 1,
    }
}
