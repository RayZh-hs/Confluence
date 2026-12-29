//! Shared scope execution context, limits, permit RAII guards, revocation listener, and
//! runtime-independent async combinators (Layer 4 foundation; zero imports from `host` or peer engines).

use core::any::Any;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use event_listener::Event;
use futures_util::stream::{FuturesUnordered, StreamExt};

use crate::constants::{
    DEFAULT_MAX_DATAGRAM_PORTS, DEFAULT_SCOPE_MAX_PENDING, DEFAULT_SCOPE_MAX_SESSIONS,
    MAX_SETUP_TIMEOUT, MIN_SETUP_TIMEOUT,
};
use crate::crypto::cookie::CookieProtector;
use crate::crypto::identity::ScopeKeypair;
use crate::crypto::replay::SetupReplay;
use crate::error::CoreError;
use crate::runtime::sync::{CloseableSemaphore, SemaphorePermit, Watch, WatchReceiver};
use crate::runtime::{Clock, MonotonicTime, Runtime};
use crate::seam::auth::{
    Authorizer, CredentialProvider, PskProvider, Revocation, RevocationReceiver,
    RevocationRecvError,
};
use crate::seam::channel::PadPolicy;
use crate::seam::path::PathSource;
use crate::stats::{NodeMetrics, ScopeMetrics, should_warn_pow2};
use crate::trust::gate::{AuthGate, AuthLimits};
use crate::trust::registry::PublishRegistry;
use crate::types::{Cid, LinkId, Plane, PublicationId, PublicKey, Role, ScopeKid};

// ---------------------------------------------------------------------------
// ScopeLimits
// ---------------------------------------------------------------------------

/// Clamped admission, active session, and datagram port capacity limits for a `ScopeInstance` (Spec §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeLimits {
    /// Maximum concurrent in-flight inbound setups (default `256`, min `1`).
    pub max_pending: usize,
    /// Maximum concurrent active sessions and transit circuits (default `4096`, min `1`).
    pub max_sessions: usize,
    /// Maximum attached standalone `DatagramPort` links (default `4096`, min `1`).
    pub max_datagram_ports: usize,
}

impl Default for ScopeLimits {
    fn default() -> Self {
        Self {
            max_pending: DEFAULT_SCOPE_MAX_PENDING,
            max_sessions: DEFAULT_SCOPE_MAX_SESSIONS,
            max_datagram_ports: DEFAULT_MAX_DATAGRAM_PORTS,
        }
    }
}

impl ScopeLimits {
    /// Returns a copy of these limits clamped to normative minimum bounds (`>= 1`).
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_pending: self.max_pending.max(1),
            max_sessions: self.max_sessions.max(1),
            max_datagram_ports: self.max_datagram_ports.max(1),
        }
    }
}

// ---------------------------------------------------------------------------
// RAII Permit Guards
// ---------------------------------------------------------------------------

/// RAII guard for one scope-level pending setup permit.
pub(crate) struct PendingPermit {
    scope: Arc<ScopeCore>,
    _permit: SemaphorePermit,
}

impl Drop for PendingPermit {
    fn drop(&mut self) {
        self.scope
            .metrics
            .pending_setups
            .fetch_sub(1, Ordering::Relaxed);
        // Drop inner permit first? No, field drops happen after Drop::drop, so compute
        // post-release `used = in_use.saturating_sub(1)` for accurate hysteresis update.
        let used = self.scope.pending.in_use().saturating_sub(1);
        let active = self.scope.cookies.update_load(
            used,
            self.scope.limits.max_pending,
            self.scope.runtime.clock.now(),
        );
        self.scope.metrics.under_load.store(active, Ordering::Release);
    }
}

/// Shared node-level pending admission semaphore and metrics handle.
pub(crate) struct NodePendingGate {
    sem: Arc<CloseableSemaphore>,
    metrics: Arc<NodeMetrics>,
}

impl NodePendingGate {
    pub fn new(max_pending: usize, metrics: Arc<NodeMetrics>) -> Arc<Self> {
        Arc::new(Self {
            sem: CloseableSemaphore::new(max_pending.max(1)),
            metrics,
        })
    }

    pub fn close(&self) {
        self.sem.close();
        self.metrics.accepting.store(false, Ordering::Release);
    }

    pub fn is_closed(&self) -> bool {
        self.sem.is_closed()
    }

    pub fn in_use(&self) -> usize {
        self.sem.in_use()
    }

    pub fn try_acquire(self: &Arc<Self>) -> Result<NodePendingPermit, CoreError> {
        match self.sem.try_acquire() {
            Ok(permit) => {
                self.metrics.pending_setups.fetch_add(1, Ordering::Relaxed);
                Ok(NodePendingPermit {
                    gate: Arc::clone(self),
                    _permit: permit,
                })
            }
            Err(CoreError::Busy) => {
                let count = self
                    .metrics
                    .capacity_drops_total
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                if should_warn_pow2(count) {
                    tracing::warn!(
                        count,
                        error = CoreError::Busy.static_code(),
                        "node pending setup capacity saturated"
                    );
                }
                Err(CoreError::Busy)
            }
            Err(err) => Err(err),
        }
    }
}

/// RAII guard for one node-level pending setup permit.
pub(crate) struct NodePendingPermit {
    gate: Arc<NodePendingGate>,
    _permit: SemaphorePermit,
}

impl Drop for NodePendingPermit {
    fn drop(&mut self) {
        self.gate
            .metrics
            .pending_setups
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII guard for one active session or transit circuit permit.
pub(crate) struct SessionPermit {
    scope: Arc<ScopeCore>,
    plane: Plane,
    role: Role,
    started_at: MonotonicTime,
    _permit: SemaphorePermit,
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        let elapsed_ms = u64::try_from(
            self.scope
                .runtime
                .clock
                .now()
                .saturating_duration_since(self.started_at)
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        self.scope
            .metrics
            .dec_active_session(self.plane, self.role, elapsed_ms);
    }
}

/// RAII guard tracking an active Destination application bridge task (Stream or Datagram)
/// for `ScopeInstance::is_drained()`.
pub(crate) struct BridgeGuard {
    scope: Arc<ScopeCore>,
}

impl BridgeGuard {
    pub fn acquire(scope: Arc<ScopeCore>) -> Self {
        scope.dest_bridges.fetch_add(1, Ordering::AcqRel);
        Self { scope }
    }
}

impl Drop for BridgeGuard {
    fn drop(&mut self) {
        self.scope.dest_bridges.fetch_sub(1, Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// Bounded Per-Scope Cookie-Retry Binding Cache (DG-10, R2-DG-04, Spec §4.8 & §6.2 Step 4)
// ---------------------------------------------------------------------------

/// Type-erased held outbound retry binding stored in [`ScopeCore`] without creating
/// a circular dependency from `engine::context` onto `engine::datagram::port`.
pub(crate) type BoxedCookieState = Box<dyn Any + Send>;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct CookieRetryKey {
    pub ingress_link_id: LinkId,
    pub upstream_cid: Cid,
    pub peer: PublicKey,
    pub plane: Plane,
    pub pub_id: PublicationId,
    pub target: String,
}

struct CookieRetryEntry {
    state: BoxedCookieState,
    seq: u64,
    expires_at: MonotonicTime,
}

struct CookieRetryCache {
    entries: HashMap<CookieRetryKey, CookieRetryEntry>,
    order: VecDeque<(CookieRetryKey, u64, MonotonicTime)>,
    next_seq: u64,
    max_entries: usize,
}

impl CookieRetryCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 1,
            max_entries: max_entries.clamp(16, 1024),
        }
    }

    fn prune(&mut self, now: MonotonicTime, dropped: &mut Vec<BoxedCookieState>) {
        while let Some((_, _, exp)) = self.order.front() {
            if *exp <= now {
                if let Some((key, seq, _)) = self.order.pop_front() {
                    if self.entries.get(&key).is_some_and(|cur| cur.seq == seq) {
                        if let Some(entry) = self.entries.remove(&key) {
                            dropped.push(entry.state);
                        }
                    }
                }
            } else {
                break;
            }
        }
    }

    fn record(
        &mut self,
        key: CookieRetryKey,
        state: BoxedCookieState,
        now: MonotonicTime,
        expires_at: MonotonicTime,
        dropped: &mut Vec<BoxedCookieState>,
    ) -> u64 {
        self.prune(now, dropped);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        if let Some(prev) = self.entries.insert(
            key.clone(),
            CookieRetryEntry {
                state,
                seq,
                expires_at,
            },
        ) {
            dropped.push(prev.state);
        }
        self.order.push_back((key, seq, expires_at));

        while self.entries.len() > self.max_entries
            || self.order.len() > self.max_entries.saturating_mul(2)
        {
            let Some((old_key, old_seq, _)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|cur| cur.seq == old_seq)
            {
                if let Some(entry) = self.entries.remove(&old_key) {
                    dropped.push(entry.state);
                }
            }
        }
        seq
    }

    fn take(
        &mut self,
        key: &CookieRetryKey,
        now: MonotonicTime,
        dropped: &mut Vec<BoxedCookieState>,
    ) -> Option<BoxedCookieState> {
        self.prune(now, dropped);
        let entry = self.entries.remove(key)?;
        if now < entry.expires_at {
            Some(entry.state)
        } else {
            dropped.push(entry.state);
            None
        }
    }

    fn expire(
        &mut self,
        key: &CookieRetryKey,
        seq: u64,
        now: MonotonicTime,
        dropped: &mut Vec<BoxedCookieState>,
    ) {
        self.prune(now, dropped);
        if self.entries.get(key).is_some_and(|cur| cur.seq == seq) {
            if let Some(entry) = self.entries.remove(key) {
                dropped.push(entry.state);
            }
        }
    }

    fn clear(&mut self, dropped: &mut Vec<BoxedCookieState>) {
        self.order.clear();
        dropped.extend(self.entries.drain().map(|(_, e)| e.state));
    }
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Revocation Intake Hub (Single-Listener Build-Time + Dynamic Coexistence, PR-0009 #12b)
// ---------------------------------------------------------------------------

struct RevocationIntake {
    running: bool,
    queue: VecDeque<RevocationReceiver>,
}

struct RevocationIntakeHub {
    state: Mutex<RevocationIntake>,
    event: Event,
}

// ---------------------------------------------------------------------------
// ScopeCore & ScopeResolver
// ---------------------------------------------------------------------------

/// Shared immutable/atomic execution core of a `ScopeInstance`.
pub(crate) struct ScopeCore {
    pub keypair: ScopeKeypair,
    pub psk_provider: Arc<dyn PskProvider>,
    pub runtime: Runtime,
    pub limits: ScopeLimits,
    pub auth_limits: AuthLimits,
    pub setup_timeout: Duration,
    pub metrics: Arc<ScopeMetrics>,
    pub registry: Arc<PublishRegistry>,
    pub auth_gate: Arc<AuthGate>,
    pub credentials: Arc<dyn CredentialProvider>,
    pub path_source: Arc<dyn PathSource>,
    pub pad_policy: Option<Arc<dyn PadPolicy>>,
    pub replay: Arc<SetupReplay>,
    pub cookies: Arc<CookieProtector>,
    pub pending: Arc<CloseableSemaphore>,
    pub sessions: Arc<CloseableSemaphore>,
    pub shutdown_tx: Watch<bool>,
    pub dest_bridges: AtomicUsize,
    /// Owning monotonic `NodeId` (`0` = standalone/unmounted; non-zero = claimed/mounted by that `Node`).
    mounted_node: AtomicU64,
    cookie_retry_links: Mutex<CookieRetryCache>,
    rev_intake: Arc<RevocationIntakeHub>,
    pub span: tracing::Span,
    /// Dropped automatically when the final `Arc<ScopeCore>` drops, waking background tasks cleanly.
    alive_tx: Watch<()>,
}

impl ScopeCore {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        keypair: ScopeKeypair,
        psk_provider: Arc<dyn PskProvider>,
        runtime: Runtime,
        limits: ScopeLimits,
        auth_limits: AuthLimits,
        cookie_rotation: Duration,
        setup_timeout: Duration,
        authorizer: Arc<dyn Authorizer>,
        credentials: Arc<dyn CredentialProvider>,
        path_source: Arc<dyn PathSource>,
        pad_policy: Option<Arc<dyn PadPolicy>>,
    ) -> Arc<Self> {
        let limits = limits.clamped();
        let auth_limits = auth_limits.clamped();
        let setup_timeout = setup_timeout.clamp(MIN_SETUP_TIMEOUT, MAX_SETUP_TIMEOUT);
        let now = runtime.clock.now();
        let metrics = Arc::new(ScopeMetrics::new());
        let registry = Arc::new(PublishRegistry::new(Arc::clone(&metrics)));
        let auth_gate = Arc::new(AuthGate::new(
            Arc::clone(&authorizer),
            auth_limits,
            Arc::clone(&runtime.clock),
            Arc::clone(&registry),
            Arc::clone(&metrics),
        ));
        let replay = Arc::new(SetupReplay::new(now));
        let cookies = Arc::new(CookieProtector::with_rotation_interval(
            keypair.clone(),
            cookie_rotation,
            now,
        ));
        let pending = CloseableSemaphore::new(limits.max_pending);
        let sessions = CloseableSemaphore::new(limits.max_sessions);
        let (shutdown_tx, _shutdown_rx) = Watch::new(false);
        let (alive_tx, alive_rx) = Watch::new(());
        let span = tracing::info_span!("scope", kid = %keypair.scope_kid());

        let rev_streams = authorizer.revocation_streams();
        let has_initial_rev_streams = !rev_streams.is_empty();
        let rev_intake = Arc::new(RevocationIntakeHub {
            state: Mutex::new(RevocationIntake {
                running: has_initial_rev_streams,
                queue: VecDeque::new(),
            }),
            event: Event::new(),
        });

        let core = Arc::new(Self {
            keypair,
            psk_provider,
            runtime,
            limits,
            auth_limits,
            setup_timeout,
            metrics,
            registry,
            auth_gate,
            credentials,
            path_source,
            pad_policy,
            replay,
            cookies,
            pending,
            sessions,
            shutdown_tx,
            dest_bridges: AtomicUsize::new(0),
            mounted_node: AtomicU64::new(0),
            cookie_retry_links: Mutex::new(CookieRetryCache::new(limits.max_pending)),
            rev_intake,
            span,
            alive_tx,
        });

        if has_initial_rev_streams {
            spawn_revocation_listener(&core, rev_streams, alive_rx);
        }

        core
    }

    /// Registers an additional live [`RevocationReceiver`] on this scope's single revocation
    /// listener, atomically spawning or respawning the listener if none is currently active.
    pub fn add_revocation_stream(self: &Arc<Self>, rx: RevocationReceiver) {
        let should_spawn = {
            let mut intake = lock_unpoisoned(&self.rev_intake.state);
            intake.queue.push_back(rx);
            if intake.running {
                false
            } else {
                intake.running = true;
                true
            }
        };
        if should_spawn {
            spawn_revocation_listener(self, Vec::new(), self.subscribe_alive());
        } else {
            self.rev_intake.event.notify(usize::MAX);
        }
    }

    /// Atomically claims Node membership for `node_id` (non-zero monotonic ID), failing with
    /// [`CoreError::AlreadyPublished`] if another `Node` already owns or is mounting this scope.
    pub fn try_claim_node(&self, node_id: u64) -> Result<(), CoreError> {
        if node_id == 0 {
            return Err(CoreError::InvalidParameter);
        }
        self.mounted_node
            .compare_exchange(0, node_id, Ordering::SeqCst, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| CoreError::AlreadyPublished)
    }

    /// Releases Node membership iff currently owned by `node_id`.
    pub fn release_node(&self, node_id: u64) {
        let _ = self
            .mounted_node
            .compare_exchange(node_id, 0, Ordering::SeqCst, Ordering::Acquire);
    }

    /// Records the held outbound retry binding scoped strictly to
    /// `(ingress_link_id, upstream_cid, peer, plane, pub_id, target)` (R2-DG-04), dropping any
    /// rejected/expired/evicted entries strictly outside the cache mutex.
    ///
    /// Returns `None` without inserting if graceful shutdown has already begun (preventing any
    /// post-shutdown TOCTOU insertion race with [`Self::begin_shutdown`]).
    pub fn record_cookie_retry(
        &self,
        key: CookieRetryKey,
        state: BoxedCookieState,
        now: MonotonicTime,
        expires_at: MonotonicTime,
    ) -> Option<u64> {
        let mut dropped = Vec::new();
        let seq = {
            let mut cache = self
                .cookie_retry_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.is_shutting_down() {
                dropped.push(state);
                None
            } else {
                Some(cache.record(key, state, now, expires_at, &mut dropped))
            }
        };
        drop(dropped);
        seq
    }

    /// Consumes a previously recorded unexpired outbound retry binding for an authenticated retry.
    pub fn take_cookie_retry(
        &self,
        key: &CookieRetryKey,
        now: MonotonicTime,
    ) -> Option<BoxedCookieState> {
        let mut dropped = Vec::new();
        let res = {
            let mut cache = self
                .cookie_retry_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.take(key, now, &mut dropped)
        };
        drop(dropped);
        res
    }

    /// Expires a single unconsumed cookie-retry binding once its setup timeout elapses or on exit.
    pub fn expire_cookie_retry(&self, key: &CookieRetryKey, seq: u64, now: MonotonicTime) {
        let mut dropped = Vec::new();
        {
            let mut cache = self
                .cookie_retry_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.expire(key, seq, now, &mut dropped);
        }
        drop(dropped);
    }

    /// Clears all cached cookie-retry outbound bindings, dropping them strictly outside the mutex.
    pub fn clear_cookie_retry_links(&self) {
        let mut dropped = Vec::new();
        {
            let mut cache = self
                .cookie_retry_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.clear(&mut dropped);
        }
        drop(dropped);
    }

    /// Updates automatic `under_load` hysteresis from current pending saturation and syncs metrics.
    pub fn update_load(&self) -> bool {
        let used = self.pending.in_use();
        let active = self
            .cookies
            .update_load(used, self.limits.max_pending, self.runtime.clock.now());
        self.metrics.under_load.store(active, Ordering::Release);
        active
    }

    /// Sets or clears (`None`) a manual `under_load` override and syncs metrics.
    pub fn set_under_load(&self, override_load: Option<bool>) {
        let active = self.cookies.set_under_load(override_load);
        self.metrics.under_load.store(active, Ordering::Release);
    }

    /// Acquires one pending setup permit non-blocking, updating load and capacity metrics.
    pub fn try_acquire_pending(self: &Arc<Self>) -> Result<PendingPermit, CoreError> {
        match self.pending.try_acquire() {
            Ok(permit) => {
                self.metrics.pending_setups.fetch_add(1, Ordering::Relaxed);
                let _ = self.update_load();
                Ok(PendingPermit {
                    scope: Arc::clone(self),
                    _permit: permit,
                })
            }
            Err(CoreError::Busy) => {
                let _ = self.update_load();
                let count = self.metrics.record_capacity_drop();
                if should_warn_pow2(count) {
                    tracing::warn!(
                        parent: &self.span,
                        count,
                        error = CoreError::Busy.static_code(),
                        "scope pending setup capacity saturated"
                    );
                }
                Err(CoreError::Busy)
            }
            Err(err) => Err(err),
        }
    }

    /// Acquires one active session/circuit permit non-blocking, updating session metrics.
    pub fn try_acquire_session(
        self: &Arc<Self>,
        plane: Plane,
        role: Role,
    ) -> Result<SessionPermit, CoreError> {
        match self.sessions.try_acquire() {
            Ok(permit) => {
                self.metrics.inc_active_session(plane, role);
                Ok(SessionPermit {
                    scope: Arc::clone(self),
                    plane,
                    role,
                    started_at: self.runtime.clock.now(),
                    _permit: permit,
                })
            }
            Err(CoreError::Busy) => {
                let count = self.metrics.record_capacity_drop();
                if should_warn_pow2(count) {
                    tracing::warn!(
                        parent: &self.span,
                        plane = plane.as_str(),
                        role = role.as_str(),
                        count,
                        error = CoreError::Busy.static_code(),
                        "scope active session capacity saturated"
                    );
                }
                Err(CoreError::Busy)
            }
            Err(err) => Err(err),
        }
    }

    /// Subscribes to the scope's graceful shutdown signal.
    pub fn subscribe_shutdown(&self) -> WatchReceiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Returns `true` once graceful shutdown has been initiated.
    pub fn is_shutting_down(&self) -> bool {
        self.sessions.is_closed() || self.shutdown_tx.borrow_cloned()
    }

    /// Initiates graceful scope shutdown (Spec §6.8).
    ///
    /// Intentionally keeps `self.auth_gate`'s concurrency semaphore open so active gracefully-
    /// draining Stream Destination sessions can still complete in-band `e2e::ST_RENEW` renewals
    /// until peer `ST_FIN`, while closing `pending` and `sessions`, clearing cached cookie-retry
    /// bindings, and signalling `shutdown_tx` to cancel all in-flight setup/admission phases.
    pub fn begin_shutdown(&self) {
        self.pending.close();
        self.sessions.close();
        self.metrics.accepting.store(false, Ordering::Release);
        self.clear_cookie_retry_links();
        self.shutdown_tx.send(true);
    }

    /// Returns `true` once all pending setups, active sessions, and destination bridges finished.
    pub fn is_drained(&self) -> bool {
        self.pending.in_use() == 0
            && self.sessions.in_use() == 0
            && self.dest_bridges.load(Ordering::Acquire) == 0
    }

    /// Creates a child structured tracing span for a session or transit circuit.
    pub fn session_span(&self, plane: Plane, role: Role) -> tracing::Span {
        tracing::debug_span!(
            parent: &self.span,
            "session",
            plane = plane.as_str(),
            role = role.as_str()
        )
    }

    #[allow(dead_code)]
    pub fn subscribe_alive(&self) -> WatchReceiver<()> {
        self.alive_tx.subscribe()
    }
}

/// Resolves an inbound `ScopeKid` to its target [`ScopeCore`] in $O(1)$.
pub(crate) trait ScopeResolver: Send + Sync + 'static {
    fn resolve(&self, kid: ScopeKid) -> Option<Arc<ScopeCore>>;
    fn record_unknown_scope(&self);
    fn record_mac1_drop(&self, matched_scope: Option<&ScopeCore>);
}

/// Single-scope [`ScopeResolver`] matching strictly one [`ScopeCore`] via a non-owning `Weak`
/// reference so outbound-only `DatagramPort`s never pin `ScopeCore` alive across `ScopeInstance` drop.
pub(crate) struct SingleScopeResolver {
    kid: ScopeKid,
    scope: Weak<ScopeCore>,
}

impl SingleScopeResolver {
    pub fn new(scope: &Arc<ScopeCore>) -> Arc<Self> {
        Arc::new(Self {
            kid: scope.keypair.scope_kid(),
            scope: Arc::downgrade(scope),
        })
    }
}

impl ScopeResolver for SingleScopeResolver {
    fn resolve(&self, kid: ScopeKid) -> Option<Arc<ScopeCore>> {
        if kid.ct_eq(&self.kid) {
            self.scope.upgrade()
        } else {
            None
        }
    }

    fn record_unknown_scope(&self) {
        if let Some(scope) = self.scope.upgrade() {
            scope
                .metrics
                .mac1_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_mac1_drop(&self, matched_scope: Option<&ScopeCore>) {
        if let Some(scope) = matched_scope {
            scope
                .metrics
                .mac1_drops_total
                .fetch_add(1, Ordering::Relaxed);
        } else if let Some(scope) = self.scope.upgrade() {
            scope
                .metrics
                .mac1_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------------------
// Background Revocation Listener Task (Spec §7.5)
// ---------------------------------------------------------------------------

async fn next_revocation(
    mut rx: RevocationReceiver,
) -> (Result<Revocation, RevocationRecvError>, RevocationReceiver) {
    let res = rx.recv().await;
    (res, rx)
}

fn spawn_revocation_listener(
    core: &Arc<ScopeCore>,
    initial_streams: Vec<RevocationReceiver>,
    mut alive_rx: WatchReceiver<()>,
) {
    let weak: Weak<ScopeCore> = Arc::downgrade(core);
    let hub = Arc::clone(&core.rev_intake);
    let span = core.span.clone();
    core.runtime.spawner.spawn(Box::pin(async move {
        let mut pending = FuturesUnordered::new();
        for rx in initial_streams {
            pending.push(next_revocation(rx));
        }

        loop {
            // Phase 1: Atomically drain queued streams into `pending`, or clear `running = false`
            // and exit under the same mutex lock if no active or queued streams remain.
            let should_exit = {
                let mut intake = lock_unpoisoned(&hub.state);
                while let Some(rx) = intake.queue.pop_front() {
                    pending.push(next_revocation(rx));
                }
                if pending.is_empty() {
                    intake.running = false;
                    true
                } else {
                    false
                }
            };
            if should_exit {
                break;
            }

            // Phase 2: Register EventListener strictly BEFORE re-checking `intake.queue` so no
            // concurrent `add_revocation_stream` notification can ever be lost.
            let intake_listener = hub.event.listen();
            let has_more = {
                let intake = lock_unpoisoned(&hub.state);
                !intake.queue.is_empty()
            };
            if has_more {
                drop(intake_listener);
                continue;
            }

            // Phase 3: Stack-pinned three-way race in priority order:
            // (1) ScopeCore dropped, (2) new dynamic stream arrived, (3) active stream event.
            match race3(alive_rx.changed(), intake_listener, pending.next()).await {
                Either3::First(_) => {
                    // All strong references to ScopeCore dropped -> exit cleanly.
                    break;
                }
                Either3::Second(()) => {
                    // New dynamic stream(s) arrived; loop to Phase 1 to absorb immediately.
                    continue;
                }
                Either3::Third(None) => {
                    // Last active stream closed; loop to Phase 1 for atomic empty-queue exit.
                    continue;
                }
                Either3::Third(Some((res, rx))) => {
                    let Some(scope) = weak.upgrade() else {
                        break;
                    };
                    match res {
                        Ok(Revocation::Peer(peer)) => {
                            // Authorizer Revocation::Peer revokes active sessions WITHOUT adding to vetoed.
                            scope.registry.revoke_peer_sessions_only(peer);
                            pending.push(next_revocation(rx));
                        }
                        Ok(Revocation::Endpoint(name)) => {
                            // Authorizer Revocation::Endpoint revokes active sessions with Unpublished.
                            scope.registry.revoke_endpoint(&name);
                            pending.push(next_revocation(rx));
                        }
                        Ok(Revocation::Transit(name)) => {
                            // Revokes transit circuits across BOTH planes with Revoked.
                            scope.registry.revoke_transit(&name);
                            pending.push(next_revocation(rx));
                        }
                        Ok(Revocation::All) => {
                            scope.registry.revoke_all(false);
                            pending.push(next_revocation(rx));
                        }
                        Err(RevocationRecvError::Lagged(skipped)) => {
                            // Fail-closed: invalidate ALL active leases in the scope immediately!
                            tracing::warn!(
                                parent: &span,
                                skipped,
                                "revocation broadcast lagged; invalidating all active scope leases"
                            );
                            scope.registry.revoke_all(true);
                            pending.push(next_revocation(rx));
                        }
                        Err(RevocationRecvError::Closed) => {
                            // Stream ended; stop polling this receiver.
                        }
                    }
                    drop(scope);
                }
            }
        }
    }));
}

// ---------------------------------------------------------------------------
// Zero-Dependency Runtime-Independent Async Combinators
// ---------------------------------------------------------------------------

/// Result of racing two futures via [`race2`].
pub(crate) enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Races two futures concurrently without heap allocation, biasing slightly toward `a`.
pub(crate) async fn race2<A, B, FA, FB>(a: FA, b: FB) -> Either<A, B>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(val) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(val));
        }
        if let Poll::Ready(val) = b.as_mut().poll(cx) {
            return Poll::Ready(Either::Right(val));
        }
        Poll::Pending
    })
    .await
}

enum Either3<A, B, C> {
    First(A),
    Second(B),
    Third(C),
}

async fn race3<A, B, C, FA, FB, FC>(a: FA, b: FB, c: FC) -> Either3<A, B, C>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
    FC: Future<Output = C>,
{
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    let mut c = core::pin::pin!(c);
    poll_fn(|cx| {
        if let Poll::Ready(val) = a.as_mut().poll(cx) {
            return Poll::Ready(Either3::First(val));
        }
        if let Poll::Ready(val) = b.as_mut().poll(cx) {
            return Poll::Ready(Either3::Second(val));
        }
        if let Poll::Ready(val) = c.as_mut().poll(cx) {
            return Poll::Ready(Either3::Third(val));
        }
        Poll::Pending
    })
    .await
}

/// Runs `fut` (returning `Result<T, CoreError>`) bounded by a monotonic `deadline`.
pub(crate) async fn with_deadline<F, T>(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    fut: F,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, CoreError>>,
{
    if clock.now() >= deadline {
        return Err(CoreError::Timeout);
    }
    match race2(fut, clock.sleep_until(deadline)).await {
        Either::Left(res) => res,
        Either::Right(()) => Err(CoreError::Timeout),
    }
}

/// Runs any future `fut` (returning `T`) bounded by a monotonic `deadline`.
pub(crate) async fn with_deadline_val<F, T>(
    clock: &dyn Clock,
    deadline: MonotonicTime,
    fut: F,
) -> Result<T, CoreError>
where
    F: Future<Output = T>,
{
    if clock.now() >= deadline {
        return Err(CoreError::Timeout);
    }
    match race2(fut, clock.sleep_until(deadline)).await {
        Either::Left(val) => Ok(val),
        Either::Right(()) => Err(CoreError::Timeout),
    }
}

/// Future that waits until a `WatchReceiver<bool>` becomes `true` (never resolving if sender drops while `false`).
pub(crate) async fn wait_shutdown(rx: &mut WatchReceiver<bool>) {
    loop {
        if rx.borrow_cloned() {
            return;
        }
        if !rx.changed().await {
            if rx.borrow_cloned() {
                return;
            }
            core::future::pending::<()>().await;
        }
    }
}

/// Future that waits until a `WatchReceiver<bool>` becomes `true` OR all senders drop.
pub(crate) async fn wait_signal(rx: &mut WatchReceiver<bool>) {
    loop {
        if rx.borrow_cloned() {
            return;
        }
        if !rx.changed().await {
            return;
        }
    }
}

/// Future that waits until a live `MtuWatch` drops strictly below `floor`, returning the violating MTU.
pub(crate) async fn wait_mtu_below_floor(
    watch: &mut crate::seam::channel::MtuWatch,
    floor: u16,
) -> u16 {
    let cur = watch.sample();
    if cur < floor {
        return cur;
    }
    loop {
        match watch.changed().await {
            Some(mtu) if mtu < floor => return mtu,
            Some(_) => {}
            None => core::future::pending::<()>().await,
        }
    }
}

/// Future that waits for the next live `MtuWatch` update, remaining pending forever once fixed/closed.
pub(crate) async fn wait_mtu_change(watch: &mut crate::seam::channel::MtuWatch) -> u16 {
    match watch.changed().await {
        Some(mtu) => mtu,
        None => core::future::pending::<u16>().await,
    }
}

/// Helper future that never resolves when `Option<MonotonicTime>` is `None`.
pub(crate) async fn sleep_optional(clock: &dyn Clock, deadline: Option<MonotonicTime>) {
    match deadline {
        Some(dl) => clock.sleep_until(dl).await,
        None => core::future::pending::<()>().await,
    }
}

/// Boxed future fetching a refreshed credential for one renewal slot.
pub(crate) type CredFetchFut = Pin<
    Box<
        dyn Future<
                Output = (
                    crate::protocol::renewal::RenewalSlot,
                    Result<crate::types::Credential, CoreError>,
                ),
            > + Send,
    >,
>;

/// Boxed future evaluating verifier-side renewal authorization for one `renewal_id`.
pub(crate) type RenewalAuthFut =
    Pin<Box<dyn Future<Output = (u64, Result<crate::seam::auth::Lease, CoreError>)> + Send>>;

/// Polls an optional pinned future if present, returning `Poll::Pending` when `None`.
pub(crate) fn poll_optional<T>(
    slot: &mut Option<Pin<Box<dyn Future<Output = T> + Send>>>,
    cx: &mut Context<'_>,
) -> Poll<T> {
    if let Some(fut) = slot.as_mut() {
        if let Poll::Ready(val) = fut.as_mut().poll(cx) {
            *slot = None;
            return Poll::Ready(val);
        }
    }
    Poll::Pending
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    use crate::constants::SETUP_TIMEOUT;
    use crate::seam::auth::{DenyAllAuthorizer, EmptyCredentials};
    use crate::seam::path::NoRoutes;
    use crate::testing::TestRuntime;

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn make_scope_core(tr: &TestRuntime, setup_timeout: Duration) -> Arc<ScopeCore> {
        ScopeCore::new(
            ScopeKeypair::generate(),
            Arc::new(crate::seam::auth::NoPsk),
            tr.runtime.clone(),
            ScopeLimits::default(),
            AuthLimits::default(),
            Duration::from_secs(120),
            setup_timeout,
            Arc::new(DenyAllAuthorizer),
            Arc::new(EmptyCredentials),
            Arc::new(NoRoutes),
            None,
        )
    }

    #[test]
    fn record_cookie_retry_rejects_after_begin_shutdown_and_drops_state_immediately() {
        let tr = TestRuntime::new();
        let core = make_scope_core(&tr, SETUP_TIMEOUT);
        let now = tr.clock.now();
        let expires = now.saturating_add(SETUP_TIMEOUT);

        let key1 = CookieRetryKey {
            ingress_link_id: LinkId::allocate(),
            upstream_cid: Cid::from_parts(1, 1).unwrap(),
            peer: PublicKey::from_bytes([1u8; 32]),
            plane: Plane::Datagram,
            pub_id: PublicationId::next(),
            target: "relay".to_owned(),
        };
        let key2 = CookieRetryKey {
            upstream_cid: Cid::from_parts(2, 1).unwrap(),
            ..key1.clone()
        };

        // Before shutdown: record succeeds and retains state until begin_shutdown().
        let flag1 = Arc::new(AtomicBool::new(false));
        let seq1 = core.record_cookie_retry(
            key1.clone(),
            Box::new(DropFlag(Arc::clone(&flag1))),
            now,
            expires,
        );
        assert!(seq1.is_some());
        assert!(!flag1.load(Ordering::SeqCst));

        // begin_shutdown() clears and drops pre-existing cached state immediately.
        core.begin_shutdown();
        assert!(flag1.load(Ordering::SeqCst));

        // Post-shutdown TOCTOU fix: record_cookie_retry MUST return None, MUST NOT insert,
        // and MUST drop `state` immediately (outside the cache mutex).
        let flag2 = Arc::new(AtomicBool::new(false));
        let seq2 = core.record_cookie_retry(
            key2.clone(),
            Box::new(DropFlag(Arc::clone(&flag2))),
            now,
            expires,
        );
        assert_eq!(seq2, None);
        assert!(
            flag2.load(Ordering::SeqCst),
            "rejected post-shutdown cookie-retry state must be dropped immediately"
        );
        assert!(core.take_cookie_retry(&key2, now).is_none());
    }

    #[test]
    fn single_scope_resolver_holds_weak_ref_and_does_not_pin_scope_core() {
        let tr = TestRuntime::new();
        let core = make_scope_core(&tr, SETUP_TIMEOUT);
        let kid = core.keypair.scope_kid();
        let weak = Arc::downgrade(&core);
        let resolver = SingleScopeResolver::new(&core);

        assert!(resolver.resolve(kid).is_some());
        assert!(resolver.resolve(ScopeKid::from_bytes([0u8; 8])).is_none());

        drop(core);
        assert_eq!(
            weak.strong_count(),
            0,
            "SingleScopeResolver must NOT keep ScopeCore alive via strong Arc"
        );
        assert!(resolver.resolve(kid).is_none());
        // Post-drop metric hooks must remain safe no-ops.
        resolver.record_unknown_scope();
        resolver.record_mac1_drop(None);
    }
}
