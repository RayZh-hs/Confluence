//! MTU-aware failover combinator (`FailoverPathSource<P>`) with cross-route per-hop
//! penalties on `CoreError::HopRejected`, live MTU ceiling tracking on `PathOutcome::MtuChanged`,
//! and all-in-cooldown earliest-expiry recovery probes.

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
use crate::table::{RouteKey, StaticPathTable};

/// Default initial exponential backoff cooldown in [`FailoverPathSource`] (`1 s`).
pub const DEFAULT_INITIAL_COOLDOWN: Duration = Duration::from_secs(1);

/// Default maximum exponential backoff cooldown cap in [`FailoverPathSource`] (`60 s`).
pub const DEFAULT_MAX_COOLDOWN: Duration = Duration::from_secs(60);

/// Default maximum number of route keys in [`FailoverPathSource`].
pub const DEFAULT_MAX_FAILOVER_ROUTES: usize = 4_096;

/// Default maximum candidate paths per route key in [`FailoverPathSource`].
pub const DEFAULT_MAX_CANDIDATES_PER_ROUTE: usize = 32;

/// Default maximum number of active `path_id` outcome-tracking entries in [`FailoverPathSource`].
pub const DEFAULT_MAX_TRACKED_PATH_IDS: usize = 65_536;

/// Default maximum number of distinct intermediate hop penalty entries.
pub const DEFAULT_MAX_HOP_PENALTIES: usize = 8_192;

fn nanos_to_duration(ns: u128) -> Duration {
    let secs = ns / 1_000_000_000;
    let sub_nanos = (ns % 1_000_000_000) as u32;
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, sub_nanos),
        Err(_) => Duration::MAX,
    }
}

/// Configuration controlling backoff and resource bounds for [`FailoverPathSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct FailoverConfig {
    /// Cooldown duration applied on the first consecutive `PathFailure` (default: `1 s`).
    pub initial_cooldown: Duration,
    /// Upper cap for exponential backoff cooldowns (default: `60 s`).
    pub max_cooldown: Duration,
    /// Maximum number of distinct `(peer, endpoint, plane)` route entries (default: `4096`).
    pub max_routes: usize,
    /// Maximum number of candidate path templates stored per route entry (default: `32`).
    pub max_candidates_per_route: usize,
    /// Maximum number of issued `path_id` mappings tracked for outcome attribution (default: `65536`).
    pub max_tracked_path_ids: usize,
    /// Maximum number of per-hop penalty entries tracked across routes (default: `8192`).
    pub max_hop_penalties: usize,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            initial_cooldown: DEFAULT_INITIAL_COOLDOWN,
            max_cooldown: DEFAULT_MAX_COOLDOWN,
            max_routes: DEFAULT_MAX_FAILOVER_ROUTES,
            max_candidates_per_route: DEFAULT_MAX_CANDIDATES_PER_ROUTE,
            max_tracked_path_ids: DEFAULT_MAX_TRACKED_PATH_IDS,
            max_hop_penalties: DEFAULT_MAX_HOP_PENALTIES,
        }
    }
}

/// Snapshot of per-candidate health tracked by [`FailoverPathSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateHealth {
    /// `true` if the candidate has not suffered a `PathFailure` since its last success (or start).
    pub healthy: bool,
    /// Monotonic deadline until which this candidate is in cooldown, if any.
    pub cooldown_until: Option<MonotonicTime>,
    /// Number of consecutive [`FailureClass::PathFailure`] outcomes observed.
    pub consecutive_failures: u32,
    /// Most recent effective wire MTU ceiling observed via `Established`, `MtuChanged`, or
    /// `MtuTooSmall` (used to filter `resolve_path_with_min_mtu` requests).
    pub last_mtu: Option<u16>,
}

impl Default for CandidateHealth {
    fn default() -> Self {
        Self {
            healthy: true,
            cooldown_until: None,
            consecutive_failures: 0,
            last_mtu: None,
        }
    }
}

/// Snapshot of per-hop penalty state applied across all routes traversing that hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HopHealth {
    /// Monotonic deadline until which any route traversing this hop is cooled down.
    pub cooldown_until: Option<MonotonicTime>,
    /// Consecutive [`CoreError::HopRejected`] events targeting this hop.
    pub consecutive_failures: u32,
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

struct CandidateEntry {
    uid: u64,
    sig: RouteSignature,
    template: ExplicitPath,
    configured_max_mtu: Option<u16>,
    health: CandidateHealth,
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
}

struct TrackedPath {
    route_key: RouteKey,
    candidate_uid: u64,
    hops: Vec<HopKey>,
    inner_path_id: Option<u64>,
}

struct FailoverState {
    routes: HashMap<RouteKey, Vec<CandidateEntry>>,
    hop_penalties: HashMap<HopKey, HopHealth>,
    tracked: HashMap<u64, TrackedPath>,
    tracked_order: VecDeque<u64>,
    next_candidate_uid: u64,
}

impl FailoverState {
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

        // Reuse the peer-wide default route ONLY when `exact_key` does not exist AND the inner
        // path already exists in `default_key`. Never insert an endpoint-specific inner path into
        // `default_key`, which would pollute unrelated endpoints on the same peer.
        let route_key = if self.routes.contains_key(&exact_key) {
            exact_key
        } else if let Some(existing_uid) = self
            .routes
            .get(&default_key)
            .and_then(|entries| entries.iter().find(|e| e.sig == sig))
            .map(|e| e.uid)
        {
            return (default_key, existing_uid);
        } else {
            exact_key
        };

        if let Some(entries) = self.routes.get_mut(&route_key) {
            if let Some(existing) = entries.iter().find(|e| e.sig == sig) {
                return (route_key, existing.uid);
            }
            if entries.len() < config.max_candidates_per_route {
                let uid = self.next_candidate_uid;
                self.next_candidate_uid = self.next_candidate_uid.wrapping_add(1);
                entries.push(CandidateEntry {
                    uid,
                    sig,
                    template: path.clone(),
                    configured_max_mtu: None,
                    health: CandidateHealth::default(),
                });
                return (route_key, uid);
            }
            return (route_key, entries[0].uid);
        }

        if self.routes.len() >= config.max_routes {
            // Evict an arbitrary stale route if at capacity.
            if let Some(evict_key) = self.routes.keys().next().cloned() {
                self.routes.remove(&evict_key);
            }
        }
        let uid = self.next_candidate_uid;
        self.next_candidate_uid = self.next_candidate_uid.wrapping_add(1);
        self.routes.insert(
            route_key.clone(),
            vec![CandidateEntry {
                uid,
                sig,
                template: path.clone(),
                configured_max_mtu: None,
                health: CandidateHealth::default(),
            }],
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

/// MTU-aware failover [`PathSource`] combinator wrapping any inner `P: PathSource`
/// (including `Arc<P>` and `Arc<dyn PathSource>`).
///
/// Guarantees:
/// - Explicitly overrides [`PathSource::resolve_path_with_min_mtu`] so `min_mtu` is preserved
///   end-to-end when delegating to `inner` AND enforced against live observed MTU ceilings.
/// - Penalizes paths strictly on [`FailureClass::PathFailure`] (leaving `DestinationPolicy`,
///   `DestinationApp`, `LocalAuth`, `LocalInvalid`, and neutral `PathOutcome::Closed` intact).
/// - Applies cross-route per-hop cooldown penalties on [`CoreError::HopRejected`] so alternate
///   routes avoiding the failing intermediate hop are selected immediately.
/// - Updates live candidate MTU ceilings on [`PathOutcome::MtuChanged`] and
///   [`CoreError::MtuTooSmall`].
/// - Implements the **all-in-cooldown earliest-expiry recovery probe** rule so failover never
///   starves with `CoreError::NoPath` after transient outages.
pub struct FailoverPathSource<P: PathSource> {
    inner: P,
    clock: Arc<dyn Clock>,
    config: FailoverConfig,
    state: RwLock<FailoverState>,
    next_path_id: AtomicU64,
}

impl<P: PathSource> FailoverPathSource<P> {
    /// Creates a new `FailoverPathSource` wrapping `inner` with [`FailoverConfig::default`]
    /// driven by `clock` (`Arc::clone(&runtime.clock)`).
    #[must_use]
    pub fn new(inner: P, clock: Arc<dyn Clock>) -> Self {
        Self::with_config(inner, clock, FailoverConfig::default())
    }

    /// Creates a new `FailoverPathSource` wrapping `inner` with explicit [`FailoverConfig`].
    #[must_use]
    pub fn with_config(inner: P, clock: Arc<dyn Clock>, mut config: FailoverConfig) -> Self {
        config.max_routes = config.max_routes.max(1);
        config.max_candidates_per_route = config.max_candidates_per_route.max(1);
        config.max_tracked_path_ids = config.max_tracked_path_ids.max(1);
        config.max_hop_penalties = config.max_hop_penalties.max(1);
        if config.max_cooldown < config.initial_cooldown {
            config.max_cooldown = config.initial_cooldown;
        }
        Self {
            inner,
            clock,
            config,
            state: RwLock::new(FailoverState::new()),
            next_path_id: AtomicU64::new(1),
        }
    }

    /// Returns a reference to the wrapped inner [`PathSource`].
    #[must_use]
    pub const fn inner(&self) -> &P {
        &self.inner
    }

    /// Atomically synchronizes all ranked candidate paths and configured `max_mtu` ceilings from a
    /// [`StaticPathTable`] snapshot into this failover controller.
    ///
    /// Routes removed from `table` are pruned, capacity (`max_routes`) is validated before any
    /// mutation, and existing candidates with matching route signatures preserve their internal
    /// candidate UID and [`CandidateHealth`] (including active cooldowns and live MTU ceilings).
    pub fn sync_from_static_table(&self, table: &StaticPathTable) -> Result<(), RoutingError> {
        let snap = table.snapshot();
        if snap.len() > self.config.max_routes {
            return Err(RoutingError::InvalidConfig(
                "failover path source route capacity exceeded".into(),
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
            let mut existing = st.routes.remove(&key).unwrap_or_default();
            let take_len = candidates.len().min(self.config.max_candidates_per_route);
            let mut entries = Vec::with_capacity(take_len);
            for cand in candidates.iter().take(take_len) {
                let sig = RouteSignature::from_path(&cand.path);
                let (uid, health) = if let Some(pos) = existing.iter().position(|e| e.sig == sig) {
                    let prev = existing.swap_remove(pos);
                    (prev.uid, prev.health)
                } else {
                    let uid = st.next_candidate_uid;
                    st.next_candidate_uid = st.next_candidate_uid.wrapping_add(1);
                    (uid, CandidateHealth::default())
                };
                entries.push(CandidateEntry {
                    uid,
                    sig,
                    template: cand.path.clone(),
                    configured_max_mtu: cand.max_mtu,
                    health,
                });
            }
            new_routes.insert(key, entries);
        }

        st.routes = new_routes;
        Ok(())
    }

    /// Sets the ordered list of candidate paths for `(peer, endpoint, plane)` (index 0 = highest
    /// priority).
    pub fn set_candidates(
        &self,
        peer: PublicKey,
        endpoint: Option<String>,
        plane: Plane,
        candidates: Vec<ExplicitPath>,
    ) -> Result<(), RoutingError> {
        if candidates.is_empty() {
            return Err(RoutingError::InvalidConfig(
                "failover route must contain at least one candidate path".into(),
            ));
        }
        if candidates.len() > self.config.max_candidates_per_route {
            return Err(RoutingError::InvalidConfig(
                "candidate count exceeds max_candidates_per_route".into(),
            ));
        }
        let key = RouteKey {
            peer,
            endpoint,
            plane,
        };
        let mut st = self.state.write();
        if !st.routes.contains_key(&key) && st.routes.len() >= self.config.max_routes {
            return Err(RoutingError::InvalidConfig(
                "failover path source route capacity exceeded".into(),
            ));
        }
        let mut entries = Vec::with_capacity(candidates.len());
        for template in candidates {
            let uid = st.next_candidate_uid;
            st.next_candidate_uid = st.next_candidate_uid.wrapping_add(1);
            entries.push(CandidateEntry {
                uid,
                sig: RouteSignature::from_path(&template),
                template,
                configured_max_mtu: None,
                health: CandidateHealth::default(),
            });
        }
        st.routes.insert(key, entries);
        Ok(())
    }

    /// Sets ordered peer-default candidates `(peer, None, plane)`.
    pub fn set_peer_candidates(
        &self,
        peer: PublicKey,
        plane: Plane,
        candidates: Vec<ExplicitPath>,
    ) -> Result<(), RoutingError> {
        self.set_candidates(peer, None, plane, candidates)
    }

    /// Sets ordered endpoint-specific candidates `(peer, Some(endpoint), plane)`.
    pub fn set_endpoint_candidates(
        &self,
        peer: PublicKey,
        endpoint: impl Into<String>,
        plane: Plane,
        candidates: Vec<ExplicitPath>,
    ) -> Result<(), RoutingError> {
        self.set_candidates(peer, Some(endpoint.into()), plane, candidates)
    }

    /// Removes all candidates for `(peer, endpoint, plane)`.
    pub fn remove_route(&self, peer: PublicKey, endpoint: Option<&str>, plane: Plane) -> bool {
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        self.state.write().routes.remove(&key).is_some()
    }

    /// Returns a snapshot of current per-candidate health for `(peer, endpoint, plane)`.
    #[must_use]
    pub fn candidate_health(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
    ) -> Option<Vec<CandidateHealth>> {
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        self.state
            .read()
            .routes
            .get(&key)
            .map(|entries| entries.iter().map(|e| e.health).collect())
    }

    /// Returns a snapshot of current cross-route cooldown health for `hop`, if penalized.
    #[must_use]
    pub fn hop_health(&self, hop: &HopSpec) -> Option<HopHealth> {
        self.state
            .read()
            .hop_penalties
            .get(&HopKey::from_spec(hop))
            .copied()
    }

    /// Resolves all MTU-eligible candidates for `(peer, endpoint, plane)` ordered with ready
    /// (non-cooled-down) candidates first in priority order, followed by cooled-down candidates
    /// sorted by earliest effective cooldown expiry.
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
            let entries = st.routes.get(&route_key).ok_or(CoreError::NoPath)?;
            if entries.is_empty() {
                return Err(CoreError::NoPath);
            }

            let mut ready: Vec<usize> = Vec::with_capacity(entries.len());
            let mut cooling: Vec<(MonotonicTime, usize)> = Vec::new();
            let mut fallback_ready: Vec<usize> = Vec::new();
            let mut fallback_cooling: Vec<(MonotonicTime, usize)> = Vec::new();
            for (idx, entry) in entries.iter().enumerate() {
                // Static `configured_max_mtu` is a hard floor that is never bypassed.
                if !entry.satisfies_static_min_mtu(min_mtu) {
                    continue;
                }
                if entry.satisfies_min_mtu(min_mtu) {
                    match entry.effective_cooldown(&st.hop_penalties) {
                        Some(until) if now < until => cooling.push((until, idx)),
                        _ => ready.push(idx),
                    }
                } else {
                    match entry.effective_cooldown(&st.hop_penalties) {
                        Some(until) if now < until => fallback_cooling.push((until, idx)),
                        _ => fallback_ready.push(idx),
                    }
                }
            }
            let (selected_ready, mut selected_cooling) =
                if !ready.is_empty() || !cooling.is_empty() {
                    (ready, cooling)
                } else if !fallback_ready.is_empty() || !fallback_cooling.is_empty() {
                    (fallback_ready, fallback_cooling)
                } else {
                    return Err(CoreError::NoPath);
                };
            selected_cooling.sort_by_key(|&(until, idx)| (until, idx));

            selected_ready
                .into_iter()
                .chain(selected_cooling.into_iter().map(|(_, idx)| idx))
                .map(|idx| {
                    let e = &entries[idx];
                    (e.uid, e.sig.hops.clone(), e.template.clone())
                })
                .collect()
        };

        let max_tracked = self.config.max_tracked_path_ids;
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
                },
                max_tracked,
            );
            out.push(path);
        }
        Ok(out)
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

        let (preferred_uid, inner_id) = match inner_res {
            Ok(inner_path) => {
                let inner_id = inner_path.id;
                let (_, uid) =
                    st.upsert_inner_candidate(peer, endpoint, plane, &inner_path, &self.config);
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
        let entries = st.routes.get(&route_key).ok_or(CoreError::NoPath)?;
        if entries.is_empty() {
            return Err(CoreError::NoPath);
        }

        // 1. Collect MTU-eligible candidates; prefer a ready preferred candidate from `inner`,
        //    otherwise the highest-ranked ready candidate. Static `configured_max_mtu` is a hard
        //    floor, whereas candidates degraded only by dynamic `health.last_mtu` are tracked in
        //    a fallback tier for recovery probing when no higher-MTU candidate exists.
        let mut chosen_idx: Option<usize> = None;
        let mut earliest_cooling: Option<(MonotonicTime, usize)> = None;
        let mut fallback_ready_idx: Option<usize> = None;
        let mut fallback_earliest_cooling: Option<(MonotonicTime, usize)> = None;

        for (idx, entry) in entries.iter().enumerate() {
            if !entry.satisfies_static_min_mtu(min_mtu) {
                continue;
            }
            if entry.satisfies_min_mtu(min_mtu) {
                match entry.effective_cooldown(&st.hop_penalties) {
                    Some(until) if now < until => {
                        let replace = match earliest_cooling {
                            None => true,
                            Some((best_until, _)) => until < best_until,
                        };
                        if replace {
                            earliest_cooling = Some((until, idx));
                        }
                    }
                    _ => {
                        if preferred_uid == Some(entry.uid) {
                            chosen_idx = Some(idx);
                            break;
                        }
                        if chosen_idx.is_none() {
                            chosen_idx = Some(idx);
                        }
                    }
                }
            } else {
                match entry.effective_cooldown(&st.hop_penalties) {
                    Some(until) if now < until => {
                        let replace = match fallback_earliest_cooling {
                            None => true,
                            Some((best_until, _)) => until < best_until,
                        };
                        if replace {
                            fallback_earliest_cooling = Some((until, idx));
                        }
                    }
                    _ => {
                        if preferred_uid == Some(entry.uid) || fallback_ready_idx.is_none() {
                            fallback_ready_idx = Some(idx);
                        }
                    }
                }
            }
        }

        // 2. All-in-cooldown earliest-expiry recovery probe rule, then dynamic-MTU fallback
        //    recovery probing (cooldown-expired first, then earliest `cooldown_until`) so
        //    transient `MtuTooSmall` events never permanently blackhole a route.
        let idx = chosen_idx
            .or_else(|| earliest_cooling.map(|(_, i)| i))
            .or(fallback_ready_idx)
            .or_else(|| fallback_earliest_cooling.map(|(_, i)| i))
            .ok_or(CoreError::NoPath)?;

        let chosen = &entries[idx];
        let uid = chosen.uid;
        let hops = chosen.sig.hops.clone();
        let mut path = chosen.template.clone();
        let tracked_inner_id = if preferred_uid == Some(uid) {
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
            },
            self.config.max_tracked_path_ids,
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
        let base_ns = self.config.initial_cooldown.as_nanos();
        let max_ns = self.config.max_cooldown.as_nanos();
        let backoff_ns = base_ns.saturating_mul(mult).min(max_ns);
        nanos_to_duration(backoff_ns)
    }
}

impl<P: PathSource> PathSource for FailoverPathSource<P> {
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
            } else {
                st.tracked.get(&path_id).map(|t| TrackedPath {
                    route_key: t.route_key.clone(),
                    candidate_uid: t.candidate_uid,
                    hops: t.hops.clone(),
                    inner_path_id: t.inner_path_id,
                })
            };

            let Some(tracked) = tracked else {
                // Gracefully ignore unrecognized `path_id`s (e.g. from `dial_*_via`).
                return;
            };

            if let Some(entries) = st.routes.get_mut(&tracked.route_key) {
                if let Some(entry) = entries.iter_mut().find(|e| e.uid == tracked.candidate_uid) {
                    match &outcome {
                        PathOutcome::Established { mtu } => {
                            entry.health.healthy = true;
                            entry.health.consecutive_failures = 0;
                            entry.health.cooldown_until = None;
                            entry.health.last_mtu = Some(*mtu);
                        }
                        PathOutcome::MtuChanged { mtu } => {
                            entry.health.last_mtu = Some(*mtu);
                        }
                        PathOutcome::Failed(err) => {
                            if err.failure_class() == FailureClass::PathFailure {
                                entry.health.healthy = false;
                                entry.health.consecutive_failures =
                                    entry.health.consecutive_failures.saturating_add(1);
                                let backoff =
                                    self.compute_backoff(entry.health.consecutive_failures);
                                entry.health.cooldown_until = Some(now.saturating_add(backoff));

                                if let CoreError::MtuTooSmall(mtu) = err {
                                    entry.health.last_mtu = Some(*mtu);
                                }
                            }
                        }
                        PathOutcome::Closed => {}
                    }
                }
            }

            // Apply cross-route hop penalty updates unconditionally from `tracked.hops` even if
            // the originating route or candidate UID was removed/replaced concurrently while the
            // dial was in flight.
            match &outcome {
                PathOutcome::Established { .. } => {
                    for hop_key in &tracked.hops {
                        st.hop_penalties.remove(hop_key);
                    }
                }
                PathOutcome::Failed(CoreError::HopRejected { index, .. }) => {
                    if let Some(hop_key) = tracked.hops.get(*index as usize).cloned() {
                        let max_hops = self.config.max_hop_penalties;
                        st.penalize_hop(hop_key, |n| self.compute_backoff(n), now, max_hops);
                    }
                }
                PathOutcome::MtuChanged { .. } | PathOutcome::Failed(_) | PathOutcome::Closed => {}
            }

            tracked.inner_path_id
        };

        if let Some(inner_id) = forward_inner {
            self.inner.report_outcome(inner_id, outcome);
        }
    }
}

impl<P: PathSource + fmt::Debug> fmt::Debug for FailoverPathSource<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read();
        f.debug_struct("FailoverPathSource")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .field("routes", &st.routes.len())
            .field("hop_penalties", &st.hop_penalties.len())
            .field("tracked_path_ids", &st.tracked.len())
            .finish_non_exhaustive()
    }
}
