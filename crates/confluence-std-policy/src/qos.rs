//! Out-of-core QoS rate gates, concurrency limiters, and epoch-aware `QosAuthorizer`.
//!
//! Zero raw-pointer global registries! Session-scoped state is keyed cleanly by
//! `AuthRequest::{session_id, publication_id}` (and optional per-peer / per-tenant shared
//! `Arc<RateGate>`s), driven strictly by `Arc<dyn Clock>` cloned from `runtime.clock`.

use core::fmt;
use core::hash::Hash;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Weak};

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, DatagramAction, Lease, RevocationReceiver, SessionGuard,
    StreamAction, TrafficGate,
};
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};
use confluence_core::{CoreError, Direction, PublicKey, PublicationId, SessionId};
use confluence_std_util::rate::{TokenBucket, delay_for_pair, try_take_pair};
use parking_lot::Mutex;

use crate::error::PolicyError;

/// Default maximum stream pacing delay before closing with [`CoreError::Busy`] (`2 s`).
pub const DEFAULT_MAX_STREAM_DELAY: Duration = Duration::from_secs(2);

/// Default upper bound on tracked keys inside [`ConcurrencyLimiter`].
pub const DEFAULT_MAX_LIMITER_KEYS: usize = 65_536;

/// Directional byte-rate limit for stream pacing and datagram shaping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct RateLimit {
    /// Sustained throughput rate in bytes per second.
    pub bytes_per_sec: u64,
    /// Maximum burst capacity in bytes.
    pub burst_bytes: u64,
}

impl RateLimit {
    /// Constructs a new [`RateLimit`].
    #[must_use]
    pub const fn new(bytes_per_sec: u64, burst_bytes: u64) -> Self {
        Self {
            bytes_per_sec,
            burst_bytes,
        }
    }

    /// Validates that both rate and burst capacity are non-zero.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.bytes_per_sec == 0 || self.burst_bytes == 0 {
            return Err(PolicyError::InvalidConfig(
                "rate limit bytes_per_sec and burst_bytes must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Directional datagram packet-rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct PacketRateLimit {
    /// Sustained packet rate in packets per second.
    pub packets_per_sec: u64,
    /// Maximum burst capacity in packets.
    pub burst_packets: u64,
}

impl PacketRateLimit {
    /// Constructs a new [`PacketRateLimit`].
    #[must_use]
    pub const fn new(packets_per_sec: u64, burst_packets: u64) -> Self {
        Self {
            packets_per_sec,
            burst_packets,
        }
    }

    /// Validates that both packet rate and burst capacity are non-zero.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.packets_per_sec == 0 || self.burst_packets == 0 {
            return Err(PolicyError::InvalidConfig(
                "packet rate limit packets_per_sec and burst_packets must be > 0".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
mod serde_duration_ms {
    use core::time::Duration;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(dur: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
        serializer.serialize_u64(ms)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ms = u64::deserialize(deserializer)?;
        Ok(Duration::from_millis(ms))
    }
}

#[cfg(feature = "serde")]
const fn default_max_stream_delay() -> Duration {
    DEFAULT_MAX_STREAM_DELAY
}

/// Per-session or shared QoS policy limits.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct QosLimits {
    /// Optional byte-rate limit (applied independently to ingress and egress directions).
    #[cfg_attr(feature = "serde", serde(default))]
    pub byte_rate: Option<RateLimit>,
    /// Optional datagram packet-rate limit (applied independently to ingress and egress).
    #[cfg_attr(feature = "serde", serde(default))]
    pub packet_rate: Option<PacketRateLimit>,
    /// Maximum stream pacing delay before closing with [`CoreError::Busy`] (default: `2 s`).
    #[cfg_attr(
        feature = "serde",
        serde(
            rename = "max_stream_delay_ms",
            default = "default_max_stream_delay",
            with = "serde_duration_ms"
        )
    )]
    pub max_stream_delay: Duration,
    /// Optional maximum concurrent active sessions/circuits for a key.
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_concurrent_sessions: Option<usize>,
}

impl Default for QosLimits {
    fn default() -> Self {
        Self {
            byte_rate: None,
            packet_rate: None,
            max_stream_delay: DEFAULT_MAX_STREAM_DELAY,
            max_concurrent_sessions: None,
        }
    }
}

impl QosLimits {
    /// Creates an unconstrained `QosLimits` with [`DEFAULT_MAX_STREAM_DELAY`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the byte-rate limit.
    #[must_use]
    pub const fn with_byte_rate(mut self, limit: RateLimit) -> Self {
        self.byte_rate = Some(limit);
        self
    }

    /// Sets the datagram packet-rate limit.
    #[must_use]
    pub const fn with_packet_rate(mut self, limit: PacketRateLimit) -> Self {
        self.packet_rate = Some(limit);
        self
    }

    /// Sets the maximum allowed stream pacing delay before returning [`CoreError::Busy`].
    #[must_use]
    pub const fn with_max_stream_delay(mut self, max_delay: Duration) -> Self {
        self.max_stream_delay = max_delay;
        self
    }

    /// Sets the maximum concurrent active sessions per key.
    #[must_use]
    pub const fn with_max_concurrent_sessions(mut self, max_sessions: usize) -> Self {
        self.max_concurrent_sessions = Some(max_sessions);
        self
    }

    /// Returns `true` if any byte-rate or packet-rate limit is configured.
    #[must_use]
    pub const fn has_rate_limits(&self) -> bool {
        self.byte_rate.is_some() || self.packet_rate.is_some()
    }

    /// Validates all configured sub-limits.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if let Some(lim) = &self.byte_rate {
            lim.validate()?;
        }
        if let Some(lim) = &self.packet_rate {
            lim.validate()?;
        }
        if let Some(0) = self.max_concurrent_sessions {
            return Err(PolicyError::InvalidConfig(
                "max_concurrent_sessions must be > 0 when set".into(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RateGate (Atomic Dual-Bucket TrafficGate using confluence_std_util::rate)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct DirectionBuckets {
    bytes: Option<TokenBucket>,
    packets: Option<TokenBucket>,
    /// Virtual scheduling cursor for stream pacing reservations so concurrent/sequential
    /// `charge_stream` calls account for previously issued `StreamAction::Delay` intervals.
    paced_until: MonotonicTime,
}

impl DirectionBuckets {
    fn new(bytes: Option<RateLimit>, packets: Option<PacketRateLimit>, now: MonotonicTime) -> Self {
        Self {
            bytes: bytes.map(|b| TokenBucket::new(b.bytes_per_sec, b.burst_bytes, now)),
            packets: packets.map(|p| TokenBucket::new(p.packets_per_sec, p.burst_packets, now)),
            paced_until: now,
        }
    }

    fn check_datagram(&mut self, bytes: u64, now: MonotonicTime) -> DatagramAction {
        let allowed = match (&mut self.bytes, &mut self.packets) {
            (Some(b), Some(p)) => try_take_pair(b, bytes, p, 1, now),
            (Some(b), None) => b.try_take(now, bytes),
            (None, Some(p)) => p.try_take(now, 1),
            (None, None) => true,
        };
        if allowed {
            DatagramAction::Allow
        } else {
            DatagramAction::Drop
        }
    }

    fn datagram_delay(&mut self, bytes: u64, now: MonotonicTime) -> Option<Duration> {
        match (&mut self.bytes, &mut self.packets) {
            (Some(b), Some(p)) => delay_for_pair(b, bytes, p, 1, now),
            (Some(b), None) => b.delay_for(now, bytes),
            (None, Some(p)) => p.delay_for(now, 1),
            (None, None) => Some(Duration::ZERO),
        }
    }

    fn charge_stream(
        &mut self,
        bytes: u64,
        max_delay: Duration,
        now: MonotonicTime,
    ) -> StreamAction {
        let Some(ref mut b) = self.bytes else {
            return StreamAction::Allow;
        };
        if bytes == 0 {
            return StreamAction::Allow;
        }
        let eff = now.max(self.paced_until);
        if b.try_take(eff, bytes) {
            let wait = eff.saturating_duration_since(now);
            if wait.is_zero() {
                return StreamAction::Allow;
            }
            if wait <= max_delay {
                return StreamAction::Delay(wait);
            }
            return StreamAction::Close(CoreError::Busy);
        }

        let Some(additional) = b.delay_for(eff, bytes) else {
            return StreamAction::Close(CoreError::Busy);
        };
        let ready_at = eff.saturating_add(additional);
        let total_wait = ready_at.saturating_duration_since(now);
        if total_wait > max_delay {
            return StreamAction::Close(CoreError::Busy);
        }
        if !b.try_take(ready_at, bytes) {
            return StreamAction::Close(CoreError::Busy);
        }
        self.paced_until = ready_at;
        if total_wait.is_zero() {
            StreamAction::Allow
        } else {
            StreamAction::Delay(total_wait)
        }
    }
}

/// Directional byte- and packet-rate [`TrafficGate`] backed by `confluence_std_util::rate`
/// [`TokenBucket`]s and driven strictly by `Arc<dyn Clock>`.
///
/// Enforces independent [`Direction::Ingress`] and [`Direction::Egress`] budgets, performs
/// atomic dual-bucket checks (`try_take_pair`, never debiting either bucket when either rejects),
/// and returns `StreamAction::Close(CoreError::Busy)` when stream pacing exceeds `max_stream_delay`.
pub struct RateGate {
    clock: Arc<dyn Clock>,
    limits: QosLimits,
    ingress: Mutex<DirectionBuckets>,
    egress: Mutex<DirectionBuckets>,
}

impl RateGate {
    /// Constructs a symmetric `RateGate` applying `limits` independently to ingress and egress on
    /// `clock` (pass `Arc::clone(&runtime.clock)`).
    #[must_use]
    pub fn new(limits: &QosLimits, clock: Arc<dyn Clock>) -> Self {
        Self::directional(limits, limits, clock)
    }

    /// Constructs a `RateGate` with distinct `ingress` and `egress` [`QosLimits`] on `clock`.
    #[must_use]
    pub fn directional(
        ingress_limits: &QosLimits,
        egress_limits: &QosLimits,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now = clock.now();
        let mut combined = ingress_limits.clone();
        combined.max_stream_delay = ingress_limits
            .max_stream_delay
            .min(egress_limits.max_stream_delay);
        Self {
            clock,
            limits: combined,
            ingress: Mutex::new(DirectionBuckets::new(
                ingress_limits.byte_rate,
                ingress_limits.packet_rate,
                now,
            )),
            egress: Mutex::new(DirectionBuckets::new(
                egress_limits.byte_rate,
                egress_limits.packet_rate,
                now,
            )),
        }
    }

    /// Computes the minimum wait duration until a datagram of `bytes` in `dir` can be admitted
    /// without debiting any bucket (returning `None` if `bytes` exceeds burst or rate is zero).
    #[must_use]
    pub fn datagram_delay(&self, dir: Direction, bytes: usize) -> Option<Duration> {
        let cost = u64::try_from(bytes).unwrap_or(u64::MAX);
        match dir {
            Direction::Ingress => {
                let mut buckets = self.ingress.lock();
                let now = self.clock.now();
                buckets.datagram_delay(cost, now)
            }
            Direction::Egress => {
                let mut buckets = self.egress.lock();
                let now = self.clock.now();
                buckets.datagram_delay(cost, now)
            }
        }
    }

    /// Returns the configured [`QosLimits`] snapshot for this gate.
    #[must_use]
    pub const fn limits(&self) -> &QosLimits {
        &self.limits
    }

    /// Returns the configured maximum stream pacing delay.
    #[must_use]
    pub const fn max_stream_delay(&self) -> Duration {
        self.limits.max_stream_delay
    }
}

impl TrafficGate for RateGate {
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
        let cost = u64::try_from(bytes).unwrap_or(u64::MAX);
        match dir {
            Direction::Ingress => {
                let mut buckets = self.ingress.lock();
                let now = self.clock.now();
                buckets.check_datagram(cost, now)
            }
            Direction::Egress => {
                let mut buckets = self.egress.lock();
                let now = self.clock.now();
                buckets.check_datagram(cost, now)
            }
        }
    }

    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
        let cost = u64::try_from(bytes).unwrap_or(u64::MAX);
        match dir {
            Direction::Ingress => {
                let mut buckets = self.ingress.lock();
                let now = self.clock.now();
                buckets.charge_stream(cost, self.limits.max_stream_delay, now)
            }
            Direction::Egress => {
                let mut buckets = self.egress.lock();
                let now = self.clock.now();
                buckets.charge_stream(cost, self.limits.max_stream_delay, now)
            }
        }
    }
}

impl fmt::Debug for RateGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateGate")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// PairedTrafficGate (pure local composition without raw-pointer globals)
// ---------------------------------------------------------------------------

struct PairedTrafficGate {
    first: Arc<dyn TrafficGate>,
    second: Arc<dyn TrafficGate>,
}

impl TrafficGate for PairedTrafficGate {
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
        match self.first.check_datagram(dir, bytes) {
            DatagramAction::Allow => self.second.check_datagram(dir, bytes),
            other => other,
        }
    }

    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
        match self.first.charge_stream(dir, bytes) {
            StreamAction::Close(err) => StreamAction::Close(err),
            StreamAction::Allow => self.second.charge_stream(dir, bytes),
            StreamAction::Delay(a) => match self.second.charge_stream(dir, bytes) {
                StreamAction::Close(err) => StreamAction::Close(err),
                StreamAction::Delay(b) => StreamAction::Delay(a.max(b)),
                StreamAction::Allow => StreamAction::Delay(a),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// ConcurrencyLimiter & RAII SessionSlot / TierSlot
// ---------------------------------------------------------------------------

#[derive(Default)]
struct KeySlots {
    plain: usize,
    sessions: HashMap<(SessionId, PublicationId), usize>,
}

impl KeySlots {
    fn active_count(&self) -> usize {
        self.plain.saturating_add(self.sessions.len())
    }

    fn is_empty(&self) -> bool {
        self.plain == 0 && self.sessions.is_empty()
    }
}

struct LimiterInner<K> {
    max_keys: usize,
    counts: Mutex<HashMap<K, KeySlots>>,
}

/// Bounded per-key concurrency limiter issuing RAII [`SessionSlot`] permits.
///
/// Supports both plain per-key slots ([`Self::try_acquire`]) and session-aware epoch slots
/// ([`Self::try_acquire_epoch`]), where `limit` bounds the number of distinct active
/// `(SessionId, PublicationId)` sessions so same-key in-band renewals never self-block at capacity.
/// Automatically removes zero-count map entries on [`SessionSlot::drop`] so memory stays bounded
/// to currently active keys.
pub struct ConcurrencyLimiter<K: Eq + Hash + Clone + Send + Sync + 'static> {
    inner: Arc<LimiterInner<K>>,
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> Clone for ConcurrencyLimiter<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> Default for ConcurrencyLimiter<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> ConcurrencyLimiter<K> {
    /// Creates a `ConcurrencyLimiter` with [`DEFAULT_MAX_LIMITER_KEYS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_keys(DEFAULT_MAX_LIMITER_KEYS)
    }

    /// Creates a `ConcurrencyLimiter` capping distinct active keys at `max_keys`.
    #[must_use]
    pub fn with_max_keys(max_keys: usize) -> Self {
        Self {
            inner: Arc::new(LimiterInner {
                max_keys: max_keys.max(1),
                counts: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Attempts to acquire one concurrency slot for `key` subject to `limit`.
    ///
    /// Fails closed with [`AuthDenied::Busy`] when `limit == 0`, when `key` has reached `limit`,
    /// or when inserting a new key would exceed `max_keys`.
    pub fn try_acquire(&self, key: K, limit: usize) -> Result<SessionSlot<K>, AuthDenied> {
        if limit == 0 {
            return Err(AuthDenied::Busy);
        }
        let mut counts = self.inner.counts.lock();
        if let Some(entry) = counts.get_mut(&key) {
            if entry.active_count() >= limit {
                return Err(AuthDenied::Busy);
            }
            entry.plain = entry.plain.checked_add(1).ok_or(AuthDenied::Busy)?;
        } else {
            if counts.len() >= self.inner.max_keys {
                return Err(AuthDenied::Busy);
            }
            counts.insert(
                key.clone(),
                KeySlots {
                    plain: 1,
                    sessions: HashMap::new(),
                },
            );
        }
        drop(counts);
        Ok(SessionSlot {
            inner: Arc::clone(&self.inner),
            key: Some(key),
            session: None,
        })
    }

    /// Attempts to acquire an epoch-scoped concurrency slot for `(session_id, publication_id)`
    /// under `key`, bounding the number of distinct active sessions in `key` by `limit`.
    ///
    /// If `(session_id, publication_id)` already holds an active epoch in `key`, its per-session
    /// epoch reference count is incremented without consuming an additional slot so same-key
    /// in-band renewals succeed at 100% capacity while Core retains the prior epoch's
    /// [`SessionGuard`] until renewal commits.
    ///
    /// Fails closed with [`AuthDenied::Busy`] when `limit == 0`, when `key` has reached `limit`
    /// distinct active sessions (and `(session_id, publication_id)` is not already active in
    /// `key`), or when inserting a new key would exceed `max_keys`.
    pub fn try_acquire_epoch(
        &self,
        key: K,
        session_id: SessionId,
        publication_id: PublicationId,
        limit: usize,
    ) -> Result<SessionSlot<K>, AuthDenied> {
        if limit == 0 {
            return Err(AuthDenied::Busy);
        }
        let session_key = (session_id, publication_id);
        let mut counts = self.inner.counts.lock();
        if let Some(entry) = counts.get_mut(&key) {
            if let Some(epochs) = entry.sessions.get_mut(&session_key) {
                *epochs = epochs.checked_add(1).ok_or(AuthDenied::Busy)?;
            } else {
                if entry.active_count() >= limit {
                    return Err(AuthDenied::Busy);
                }
                entry.sessions.insert(session_key, 1);
            }
        } else {
            if counts.len() >= self.inner.max_keys {
                return Err(AuthDenied::Busy);
            }
            let mut sessions = HashMap::with_capacity(1);
            sessions.insert(session_key, 1);
            counts.insert(
                key.clone(),
                KeySlots { plain: 0, sessions },
            );
        }
        drop(counts);
        Ok(SessionSlot {
            inner: Arc::clone(&self.inner),
            key: Some(key),
            session: Some(session_key),
        })
    }

    /// Returns the number of currently active slots (distinct active sessions for epoch-scoped
    /// keys) held for `key`.
    #[must_use]
    pub fn active_count(&self, key: &K) -> usize {
        self.inner
            .counts
            .lock()
            .get(key)
            .map_or(0, KeySlots::active_count)
    }

    /// Returns the number of distinct keys currently tracked (zero-count entries are removed).
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.inner.counts.lock().len()
    }

    /// Returns the sum of active slots across all keys.
    #[must_use]
    pub fn total_active(&self) -> usize {
        self.inner
            .counts
            .lock()
            .values()
            .map(KeySlots::active_count)
            .sum()
    }
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> fmt::Debug for ConcurrencyLimiter<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts = self.inner.counts.lock();
        f.debug_struct("ConcurrencyLimiter")
            .field("max_keys", &self.inner.max_keys)
            .field("tracked_keys", &counts.len())
            .finish()
    }
}

/// RAII concurrency permit returned by [`ConcurrencyLimiter::try_acquire`] or
/// [`ConcurrencyLimiter::try_acquire_epoch`].
///
/// Implements [`SessionGuard`] via Core's blanket impl. Dropping the slot decrements the key's
/// (or session's epoch) active counter and removes zero-count entries immediately.
pub struct SessionSlot<K: Eq + Hash + Clone + Send + Sync + 'static> {
    inner: Arc<LimiterInner<K>>,
    key: Option<K>,
    session: Option<(SessionId, PublicationId)>,
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> Drop for SessionSlot<K> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut counts = self.inner.counts.lock();
            if let Some(entry) = counts.get_mut(&key) {
                match self.session.take() {
                    Some(session_key) => {
                        if let Some(epochs) = entry.sessions.get_mut(&session_key) {
                            *epochs = epochs.saturating_sub(1);
                            if *epochs == 0 {
                                entry.sessions.remove(&session_key);
                            }
                        }
                    }
                    None => {
                        entry.plain = entry.plain.saturating_sub(1);
                    }
                }
                if entry.is_empty() {
                    counts.remove(&key);
                }
            }
        }
    }
}

impl<K: Eq + Hash + Clone + Send + Sync + 'static> fmt::Debug for SessionSlot<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSlot")
            .field("active", &self.key.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// QosAuthorizer<A: Authorizer>
// ---------------------------------------------------------------------------

/// Sharing scope for [`RateGate`] instances attached by [`QosAuthorizer`].
#[derive(Clone)]
pub enum RateScope {
    /// Dedicated per-session [`RateGate`] keyed by `(AuthRequest::session_id, AuthRequest::publication_id)`.
    Session,
    /// Shared per-peer [`RateGate`] keyed by `AuthRequest::peer`.
    Peer,
    /// Shared per-publication [`RateGate`] keyed by `AuthRequest::publication_id`.
    Publication,
    /// Shared per-key [`RateGate`] keyed by an arbitrary caller-supplied 64-bit group ID (such as
    /// `CapabilityClaims::tenant_id`).
    Tenant(u64),
    /// Caller-supplied shared `Arc<RateGate>`.
    Shared(Arc<RateGate>),
}

impl fmt::Debug for RateScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session => f.write_str("RateScope::Session"),
            Self::Peer => f.write_str("RateScope::Peer"),
            Self::Publication => f.write_str("RateScope::Publication"),
            Self::Tenant(id) => f.debug_tuple("RateScope::Tenant").field(id).finish(),
            Self::Shared(_) => f.write_str("RateScope::Shared(..)"),
        }
    }
}

/// Epoch-scoped tier entitlement reservation evaluated on both initial setup and renewal and
/// attached via [`Lease::with_lease_guard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TierEntitlement {
    /// Logical tier identifier (e.g., `CapabilityClaims::qos_profile` or tenant tier).
    pub tier_id: u16,
    /// Maximum concurrent active lease epochs permitted for this tier.
    pub max_concurrent_leases: usize,
}

impl TierEntitlement {
    /// Constructs a new [`TierEntitlement`].
    #[must_use]
    pub const fn new(tier_id: u16, max_concurrent_leases: usize) -> Self {
        Self {
            tier_id,
            max_concurrent_leases,
        }
    }
}

/// Per-request QoS policy returned by a [`QosAuthorizer`] policy selector.
#[derive(Clone)]
pub struct QosDecision {
    /// Byte/packet rate limits and concurrency cap.
    pub limits: QosLimits,
    /// Where any resulting [`RateGate`] is shared across sessions/renewals.
    pub rate_scope: RateScope,
    /// Optional epoch-scoped tier entitlement attached via [`Lease::with_lease_guard`] and
    /// atomically swapped by Core on every committed in-band renewal.
    pub tier_entitlement: Option<TierEntitlement>,
    /// Optional extra epoch-scoped [`SessionGuard`] attached via [`Lease::with_lease_guard`].
    pub extra_lease_guard: Option<Arc<dyn SessionGuard>>,
}

impl fmt::Debug for QosDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QosDecision")
            .field("limits", &self.limits)
            .field("rate_scope", &self.rate_scope)
            .field("tier_entitlement", &self.tier_entitlement)
            .field("has_extra_lease_guard", &self.extra_lease_guard.is_some())
            .finish()
    }
}

impl QosDecision {
    /// Constructs a per-session QoS decision from `limits`.
    #[must_use]
    pub fn per_session(limits: QosLimits) -> Self {
        Self {
            limits,
            rate_scope: RateScope::Session,
            tier_entitlement: None,
            extra_lease_guard: None,
        }
    }

    /// Sets the [`RateScope`] for sharing the [`RateGate`].
    #[must_use]
    pub fn with_rate_scope(mut self, scope: RateScope) -> Self {
        self.rate_scope = scope;
        self
    }

    /// Sets an epoch-scoped [`TierEntitlement`] attached via [`Lease::with_lease_guard`].
    #[must_use]
    pub const fn with_tier_entitlement(mut self, tier: TierEntitlement) -> Self {
        self.tier_entitlement = Some(tier);
        self
    }

    /// Attaches an extra epoch-scoped [`SessionGuard`] via [`Lease::with_lease_guard`].
    #[must_use]
    pub fn with_lease_guard_arc(mut self, guard: Arc<dyn SessionGuard>) -> Self {
        self.extra_lease_guard = Some(guard);
        self
    }
}

type PolicyFn = Arc<dyn Fn(&AuthRequest<'_>, &Lease) -> Option<QosDecision> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum GateStoreKey {
    Session(SessionId, PublicationId),
    Peer(PublicKey),
    Publication(PublicationId),
    Tenant(u64),
}

struct WeakGateStore {
    max_entries: usize,
    gates: Mutex<HashMap<GateStoreKey, Weak<RateGate>>>,
}

impl WeakGateStore {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            gates: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_create(
        &self,
        key: GateStoreKey,
        limits: &QosLimits,
        clock: &Arc<dyn Clock>,
    ) -> Result<Arc<RateGate>, AuthDenied> {
        let mut map = self.gates.lock();
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            if existing.limits() == limits {
                return Ok(existing);
            }
        }
        if !map.contains_key(&key) && map.len() >= self.max_entries {
            map.retain(|_, w| w.strong_count() > 0);
            if map.len() >= self.max_entries {
                return Err(AuthDenied::Busy);
            }
        }
        let fresh = Arc::new(RateGate::new(limits, Arc::clone(clock)));
        map.insert(key, Arc::downgrade(&fresh));
        Ok(fresh)
    }

    fn live_len(&self) -> usize {
        self.gates
            .lock()
            .values()
            .filter(|w| w.strong_count() > 0)
            .count()
    }
}

/// Composable [`Authorizer`] decorator attaching QoS [`RateGate`]s, session-scoped
/// [`ConcurrencyLimiter`] slots (`Lease::with_guard` when `!req.is_renewal`), and epoch-scoped
/// tier entitlements (`Lease::with_lease_guard`) to leases returned by `A`.
///
/// Always forwards [`AuthRequest`] using Core's copy-and-mutate idiom and never uses global
/// raw-pointer registries.
pub struct QosAuthorizer<A: Authorizer> {
    inner: A,
    clock: Arc<dyn Clock>,
    policy: PolicyFn,
    session_limiter: ConcurrencyLimiter<PublicKey>,
    tier_limiter: ConcurrencyLimiter<u16>,
    gate_store: WeakGateStore,
}

impl<A: Authorizer> QosAuthorizer<A> {
    /// Wraps `inner` with static `limits` applied per session (`RateScope::Session`) on `clock`
    /// (`Arc::clone(&runtime.clock)`).
    #[must_use]
    pub fn new(inner: A, clock: Arc<dyn Clock>, limits: QosLimits) -> Self {
        Self::with_policy(inner, clock, move |_req, _lease| {
            Some(QosDecision::per_session(limits.clone()))
        })
    }

    /// Wraps `inner` with a dynamic policy callback evaluated against `(&AuthRequest, &Lease)`.
    #[must_use]
    pub fn with_policy<F>(inner: A, clock: Arc<dyn Clock>, policy: F) -> Self
    where
        F: Fn(&AuthRequest<'_>, &Lease) -> Option<QosDecision> + Send + Sync + 'static,
    {
        Self {
            inner,
            clock,
            policy: Arc::new(policy),
            session_limiter: ConcurrencyLimiter::new(),
            tier_limiter: ConcurrencyLimiter::new(),
            gate_store: WeakGateStore::new(DEFAULT_MAX_LIMITER_KEYS),
        }
    }

    /// Replaces the session-scoped per-peer [`ConcurrencyLimiter`].
    #[must_use]
    pub fn with_session_limiter(mut self, limiter: ConcurrencyLimiter<PublicKey>) -> Self {
        self.session_limiter = limiter;
        self
    }

    /// Replaces the epoch-scoped per-tier [`ConcurrencyLimiter`].
    #[must_use]
    pub fn with_tier_limiter(mut self, limiter: ConcurrencyLimiter<u16>) -> Self {
        self.tier_limiter = limiter;
        self
    }

    /// Configures the upper bound on cached weak [`RateGate`] entries.
    #[must_use]
    pub fn with_max_rate_gates(mut self, max_gates: usize) -> Self {
        self.gate_store = WeakGateStore::new(max_gates);
        self
    }

    /// Returns a reference to the session-scoped per-peer [`ConcurrencyLimiter`].
    #[must_use]
    pub const fn session_limiter(&self) -> &ConcurrencyLimiter<PublicKey> {
        &self.session_limiter
    }

    /// Returns a reference to the epoch-scoped per-tier [`ConcurrencyLimiter`].
    #[must_use]
    pub const fn tier_limiter(&self) -> &ConcurrencyLimiter<u16> {
        &self.tier_limiter
    }

    /// Returns the count of currently live [`RateGate`]s tracked in the weak store.
    #[must_use]
    pub fn live_rate_gates(&self) -> usize {
        self.gate_store.live_len()
    }

    /// Returns a reference to the wrapped inner [`Authorizer`].
    #[must_use]
    pub const fn inner(&self) -> &A {
        &self.inner
    }
}

impl<A: Authorizer> Authorizer for QosAuthorizer<A> {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async move {
            // Mandatory copy-and-mutate forwarding idiom preserving `session_id`, `publication_id`,
            // and any future `#[non_exhaustive]` fields.
            let fwd: AuthRequest<'_> = req;
            let mut lease = self.inner.authorize(fwd).await?;

            let Some(decision) = (self.policy)(&fwd, &lease) else {
                return Ok(lease);
            };

            // 1. Session-scoped concurrency slot (`Lease::with_guard`), strictly gated on
            //    `!req.is_renewal` so renewals never leak duplicate session permits.
            if !fwd.is_renewal {
                if let Some(max_sessions) = decision.limits.max_concurrent_sessions {
                    let slot = self.session_limiter.try_acquire(fwd.peer, max_sessions)?;
                    lease = lease.with_guard(slot);
                }
            }

            // 2. Epoch-scoped tier entitlement (`Lease::with_lease_guard`), acquired on BOTH
            //    initial setup and renewal so Core swaps retired epoch permits atomically on
            //    committed renewal (and drops uncommitted ones immediately on failed renewal).
            //    Session-aware epoch refcounting prevents same-tier renewals from self-blocking
            //    against the session's own live prior epoch guard at 100% tier capacity.
            if let Some(tier) = decision.tier_entitlement {
                let tier_slot = self.tier_limiter.try_acquire_epoch(
                    tier.tier_id,
                    fwd.session_id,
                    fwd.publication_id,
                    tier.max_concurrent_leases,
                )?;
                lease = lease.with_lease_guard(tier_slot);
            }
            if let Some(extra) = decision.extra_lease_guard {
                lease = lease.with_lease_guard(extra);
            }

            // 3. Directional RateGate (`Lease::with_gate`) keyed by `session_id`/`publication_id`,
            //    peer, tenant, or explicit shared `Arc<RateGate>`.
            if decision.limits.has_rate_limits()
                || matches!(decision.rate_scope, RateScope::Shared(_))
            {
                let gate: Arc<dyn TrafficGate> = match decision.rate_scope {
                    RateScope::Session => self.gate_store.get_or_create(
                        GateStoreKey::Session(fwd.session_id, fwd.publication_id),
                        &decision.limits,
                        &self.clock,
                    )?,
                    RateScope::Peer => self.gate_store.get_or_create(
                        GateStoreKey::Peer(fwd.peer),
                        &decision.limits,
                        &self.clock,
                    )?,
                    RateScope::Publication => self.gate_store.get_or_create(
                        GateStoreKey::Publication(fwd.publication_id),
                        &decision.limits,
                        &self.clock,
                    )?,
                    RateScope::Tenant(id) => self.gate_store.get_or_create(
                        GateStoreKey::Tenant(id),
                        &decision.limits,
                        &self.clock,
                    )?,
                    RateScope::Shared(shared) => shared,
                };
                let composed = match lease.gate.take() {
                    Some(existing) => Arc::new(PairedTrafficGate {
                        first: existing,
                        second: gate,
                    }) as Arc<dyn TrafficGate>,
                    None => gate,
                };
                lease = lease.with_gate(composed);
            }

            Ok(lease)
        })
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        self.inner.revocation_streams()
    }
}

impl<A: Authorizer> fmt::Debug for QosAuthorizer<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QosAuthorizer")
            .field("session_limiter", &self.session_limiter)
            .field("tier_limiter", &self.tier_limiter)
            .field("live_rate_gates", &self.gate_store.live_len())
            .finish_non_exhaustive()
    }
}
