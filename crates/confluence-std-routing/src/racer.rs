//! Zero-side-effect Happy Eyeballs staged path racer (`PathRacer`).

use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use confluence_core::path::ExplicitPath;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};
use confluence_core::{CoreError, E2eDatagram, E2eStream, FailureClass, PublicKey, ScopeInstance};
use futures_util::future::{Either, select};
use futures_util::stream::{FuturesUnordered, StreamExt};

/// Default stagger delay between consecutive staged dials (`150 ms`).
pub const DEFAULT_HEAD_START: Duration = Duration::from_millis(150);

/// Default maximum parallel in-flight staged dials in [`PathRacer`] (`3`).
pub const DEFAULT_MAX_PARALLEL: usize = 3;

/// Happy Eyeballs staged path racer over `ScopeInstance::dial_*_staged_via`.
///
/// - Launches candidate paths staggered by `head_start` (default `150 ms`, up to `max_parallel = 3`
///   concurrent in-flight attempts) on Core's injected `Clock`.
/// - Immediately launches the next queued candidate on early [`FailureClass::PathFailure`] without
///   waiting out the remainder of `head_start`.
/// - Stops fail-fast (aborting in-flight attempts and launching no further candidates) on
///   [`FailureClass::DestinationPolicy`], [`FailureClass::DestinationApp`],
///   [`FailureClass::LocalAuth`], or [`FailureClass::LocalInvalid`].
/// - Drops all losing staged handles BEFORE invoking `confirm()` on the winning candidate so
///   Destination `EndpointHandler::open` is never invoked twice.
/// - Optionally falls back to remaining candidates if `confirm()` encounters
///   [`FailureClass::PathFailure`] (opt-in via [`Self::with_confirm_fallback`] for idempotent
///   endpoints).
pub struct PathRacer {
    clock: Arc<dyn Clock>,
    head_start: Duration,
    max_parallel: usize,
    fallback_on_confirm_path_failure: bool,
}

impl PathRacer {
    /// Creates a new `PathRacer` driven by `clock` (`Arc::clone(&runtime.clock)`) with
    /// `head_start = 150 ms`, `max_parallel = 3`, and `confirm_fallback = false`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            head_start: DEFAULT_HEAD_START,
            max_parallel: DEFAULT_MAX_PARALLEL,
            fallback_on_confirm_path_failure: false,
        }
    }

    /// Configures the stagger delay before launching subsequent candidates.
    #[must_use]
    pub const fn with_head_start(mut self, head_start: Duration) -> Self {
        self.head_start = head_start;
        self
    }

    /// Configures the maximum number of concurrently staged candidate dials (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_parallel(mut self, max_parallel: usize) -> Self {
        self.max_parallel = max_parallel.max(1);
        self
    }

    /// Configures whether a [`FailureClass::PathFailure`] during `confirm()` should fall back and
    /// re-dial remaining unconfirmed candidates (default: `false`).
    ///
    /// Only enable when the destination endpoint's `open` handler is idempotent, because an
    /// ambiguous post-`confirm()` failure may already have delivered the confirmation frame.
    #[must_use]
    pub const fn with_confirm_fallback(mut self, enabled: bool) -> Self {
        self.fallback_on_confirm_path_failure = enabled;
        self
    }

    /// Returns whether confirm-time `PathFailure` fallback is enabled.
    #[must_use]
    pub const fn confirm_fallback(&self) -> bool {
        self.fallback_on_confirm_path_failure
    }

    /// Returns the configured stagger delay before launching subsequent candidates.
    #[must_use]
    pub const fn head_start(&self) -> Duration {
        self.head_start
    }

    /// Returns the maximum concurrent staged dials permitted.
    #[must_use]
    pub const fn max_parallel(&self) -> usize {
        self.max_parallel
    }

    /// Races ordered `paths` on the Stream plane using `dial_stream_staged_via` and confirms
    /// strictly one winning [`E2eStream`].
    pub async fn race_stream(
        &self,
        scope: &ScopeInstance,
        peer: PublicKey,
        endpoint: &str,
        paths: Vec<ExplicitPath>,
    ) -> Result<E2eStream, CoreError> {
        self.race_with(
            paths,
            move |path| Box::pin(scope.dial_stream_staged_via(peer, endpoint, path)),
            |staged| Box::pin(staged.confirm()),
        )
        .await
    }

    /// Races ordered `paths` on the Datagram plane using `dial_datagram_staged_via` and confirms
    /// strictly one winning [`E2eDatagram`].
    pub async fn race_datagram(
        &self,
        scope: &ScopeInstance,
        peer: PublicKey,
        endpoint: &str,
        min_mtu: u16,
        paths: Vec<ExplicitPath>,
    ) -> Result<E2eDatagram, CoreError> {
        self.race_with(
            paths,
            move |path| Box::pin(scope.dial_datagram_staged_via(peer, endpoint, min_mtu, path)),
            |staged| Box::pin(staged.confirm()),
        )
        .await
    }

    /// Races arbitrary staged dial and confirm closures using Happy Eyeballs scheduling.
    pub async fn race_with<'a, S, O, StageFn, ConfirmFn>(
        &self,
        paths: Vec<ExplicitPath>,
        stage_fn: StageFn,
        confirm_fn: ConfirmFn,
    ) -> Result<O, CoreError>
    where
        S: Send + 'a,
        StageFn: Fn(ExplicitPath) -> BoxFuture<'a, Result<S, CoreError>>,
        ConfirmFn: Fn(S) -> BoxFuture<'a, Result<O, CoreError>>,
    {
        if paths.is_empty() {
            return Err(CoreError::NoPath);
        }

        let mut remaining: Vec<ExplicitPath> = paths;
        let mut last_err: Option<CoreError> = None;

        while !remaining.is_empty() {
            let mut failed_indices: Vec<bool> = vec![false; remaining.len()];
            let mut next_launch = 0usize;
            let mut in_flight: FuturesUnordered<BoxFuture<'a, (usize, Result<S, CoreError>)>> =
                FuturesUnordered::new();

            // Launch candidate 0 immediately (and up to `max_parallel` if `head_start == 0`).
            loop {
                if next_launch >= remaining.len() || in_flight.len() >= self.max_parallel {
                    break;
                }
                let idx = next_launch;
                let path = remaining[idx].clone();
                next_launch += 1;
                let fut = stage_fn(path);
                in_flight.push(Box::pin(async move { (idx, fut.await) }));
                if !self.head_start.is_zero() {
                    break;
                }
            }

            let mut next_timer_deadline: Option<MonotonicTime> =
                if next_launch < remaining.len() && in_flight.len() < self.max_parallel {
                    Some(self.clock.now().saturating_add(self.head_start))
                } else {
                    None
                };

            let mut winner: Option<(usize, S)> = None;
            let mut terminal_err: Option<CoreError> = None;

            while !in_flight.is_empty() {
                let completed: Option<(usize, Result<S, CoreError>)> = if let Some(deadline) =
                    next_timer_deadline
                {
                    let mut sleep = self.clock.sleep_until(deadline);
                    match select(in_flight.next(), &mut sleep).await {
                        Either::Left((item, _)) => item,
                        Either::Right(((), _)) => {
                            if next_launch < remaining.len() && in_flight.len() < self.max_parallel
                            {
                                let idx = next_launch;
                                let path = remaining[idx].clone();
                                next_launch += 1;
                                let fut = stage_fn(path);
                                in_flight.push(Box::pin(async move { (idx, fut.await) }));
                            }
                            next_timer_deadline = if next_launch < remaining.len()
                                && in_flight.len() < self.max_parallel
                            {
                                Some(self.clock.now().saturating_add(self.head_start))
                            } else {
                                None
                            };
                            continue;
                        }
                    }
                } else {
                    in_flight.next().await
                };

                let Some((idx, res)) = completed else {
                    break;
                };

                match res {
                    Ok(staged) => {
                        winner = Some((idx, staged));
                        break;
                    }
                    Err(err) => {
                        // Fail-fast stop on DestinationPolicy / DestinationApp / LocalAuth / LocalInvalid.
                        if !err.is_path_failure() {
                            terminal_err = Some(err);
                            break;
                        }

                        failed_indices[idx] = true;
                        last_err = Some(err);

                        // Immediately launch the next queued candidate on early PathFailure
                        // without waiting for the remainder of `head_start`.
                        while next_launch < remaining.len() && in_flight.len() < self.max_parallel {
                            let launch_idx = next_launch;
                            let path = remaining[launch_idx].clone();
                            next_launch += 1;
                            let fut = stage_fn(path);
                            in_flight.push(Box::pin(async move { (launch_idx, fut.await) }));
                            if !self.head_start.is_zero() {
                                break;
                            }
                        }

                        next_timer_deadline = if next_launch < remaining.len()
                            && in_flight.len() < self.max_parallel
                        {
                            Some(self.clock.now().saturating_add(self.head_start))
                        } else {
                            None
                        };
                    }
                }
            }

            // Drop all losing / aborted staging futures BEFORE confirming the winner (or returning
            // a fail-fast error) so zero losing `Staged*` handles ever confirm.
            drop(in_flight);

            if let Some(err) = terminal_err {
                return Err(err);
            }

            let Some((winner_idx, staged)) = winner else {
                return Err(last_err.unwrap_or(CoreError::NoPath));
            };

            match confirm_fn(staged).await {
                Ok(session) => return Ok(session),
                Err(err) => {
                    let abort_immediately = matches!(
                        err.failure_class(),
                        FailureClass::DestinationPolicy
                            | FailureClass::DestinationApp
                            | FailureClass::LocalAuth
                            | FailureClass::LocalInvalid
                    ) || !self.fallback_on_confirm_path_failure;

                    if abort_immediately {
                        return Err(err);
                    }

                    failed_indices[winner_idx] = true;
                    last_err = Some(err);

                    let mut next_round = Vec::new();
                    for (idx, path) in remaining.into_iter().enumerate() {
                        if !failed_indices[idx] {
                            next_round.push(path);
                        }
                    }
                    remaining = next_round;
                }
            }
        }

        Err(last_err.unwrap_or(CoreError::NoPath))
    }
}

impl fmt::Debug for PathRacer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathRacer")
            .field("head_start", &self.head_start)
            .field("max_parallel", &self.max_parallel)
            .field(
                "fallback_on_confirm_path_failure",
                &self.fallback_on_confirm_path_failure,
            )
            .finish_non_exhaustive()
    }
}
