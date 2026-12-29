//! Seam 3: Symmetric credential acquisition, fail-closed authorization, leases, traffic gates, and live revocations.

use core::any::{Any, TypeId};
use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::crypto::identity::PresharedKey;
use crate::error::CoreError;
use crate::runtime::BoxFuture;
use crate::runtime::sync::{
    BroadcastReceiver, BroadcastRecvError, BroadcastSender, Watch, WatchReceiver,
};
use crate::types::{Credential, Direction, Plane, PublicationId, PublicKey, SessionId, TargetRef};

// ---------------------------------------------------------------------------
// Seam 3A — Originator Credential Acquisition
// ---------------------------------------------------------------------------

/// Context supplied to [`CredentialProvider::credential`] during setup or in-band lease renewal.
#[derive(Clone, Copy)]
pub struct CredentialRequest<'a> {
    /// Public key of the verifier (Destination or intermediate Transit hop) receiving the credential.
    pub verifier: PublicKey,
    /// Logical target evaluated by `verifier` (`Endpoint` or `Transit`).
    pub target: TargetRef<'a>,
    /// Final destination public key of the connection.
    pub destination: PublicKey,
    /// Final destination endpoint name of the connection.
    pub endpoint: &'a str,
    /// Caller-assigned `ExplicitPath::id`.
    pub path_id: u64,
    /// `false` during initial setup, `true` during in-band lease renewal.
    pub is_refresh: bool,
    /// Last acknowledged credential bytes for this verifier (`&[]` on initial setup).
    pub prior: &'a [u8],
}

impl fmt::Debug for CredentialRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRequest")
            .field("verifier", &self.verifier)
            .field("target", &self.target)
            .field("destination", &self.destination)
            .field("endpoint", &self.endpoint)
            .field("path_id", &self.path_id)
            .field("is_refresh", &self.is_refresh)
            .field("prior_len", &self.prior.len())
            .finish()
    }
}

/// Out-of-core credential acquisition hook (Seam 3A).
///
/// Decoupled from routing and application dial calls; each verifier's credential is encrypted
/// solely for that verifier.
pub trait CredentialProvider: Send + Sync + 'static {
    /// Fetches or refreshes an opaque [`Credential`] (`0..=128` bytes) for `req`.
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>>;
}

impl<T: CredentialProvider + ?Sized> CredentialProvider for Arc<T> {
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        (**self).credential(req)
    }
}

/// Default [`CredentialProvider`] supplying empty 0-byte credentials (public-key-only auth).
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyCredentials;

impl CredentialProvider for EmptyCredentials {
    fn credential<'a>(
        &'a self,
        _req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        Box::pin(async { Ok(Credential::empty()) })
    }
}

// ---------------------------------------------------------------------------
// Pairwise Preshared Keys (`Noise_IKpsk1` v2)
// ---------------------------------------------------------------------------

/// Synchronous pairwise preshared-key lookup hook used by `Noise_IKpsk1` (v2).
///
/// Every peer participating in a `Noise_IKpsk1` handshake MUST resolve a non-zero 256-bit
/// [`PresharedKey`]; returning `None` fails closed with [`CoreError::Authentication`] prior to
/// decrypting any setup payload or deriving `HopKey` / `SessionKeys`.
pub trait PskProvider: Send + Sync + 'static {
    /// Looks up the 256-bit pairwise [`PresharedKey`] shared with `peer`.
    fn psk_for(&self, peer: &PublicKey) -> Option<PresharedKey>;
}

impl<T: PskProvider + ?Sized> PskProvider for Arc<T> {
    fn psk_for(&self, peer: &PublicKey) -> Option<PresharedKey> {
        (**self).psk_for(peer)
    }
}

impl PskProvider for Box<dyn PskProvider> {
    fn psk_for(&self, peer: &PublicKey) -> Option<PresharedKey> {
        (**self).psk_for(peer)
    }
}

/// Fail-closed default [`PskProvider`] returning `None` for every peer.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPsk;

impl PskProvider for NoPsk {
    fn psk_for(&self, _peer: &PublicKey) -> Option<PresharedKey> {
        None
    }
}

/// Live-updatable in-memory pairwise [`PresharedKey`] store keyed by remote [`PublicKey`].
///
/// Supports runtime insertion, rotation, and removal without rebuilding a [`crate::ScopeInstance`].
#[derive(Default)]
pub struct PskStore {
    entries: RwLock<HashMap<PublicKey, PresharedKey>>,
}

impl PskStore {
    /// Creates an empty [`PskStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`PskStore`] populated from an iterator of `(peer_public_key, psk)` pairs.
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (PublicKey, PresharedKey)>) -> Self {
        Self {
            entries: RwLock::new(pairs.into_iter().collect()),
        }
    }

    /// Builder-style helper adding `(peer, psk)` to this store.
    #[must_use]
    pub fn with_pair(self, peer: PublicKey, psk: PresharedKey) -> Self {
        self.insert(peer, psk);
        self
    }

    /// Inserts or atomically rotates the pairwise [`PresharedKey`] for `peer`.
    pub fn insert(&self, peer: PublicKey, psk: PresharedKey) {
        let mut map = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(peer, psk);
    }

    /// Removes and returns the pairwise [`PresharedKey`] for `peer`, if present.
    pub fn remove(&self, peer: &PublicKey) -> Option<PresharedKey> {
        let mut map = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(peer)
    }

    /// Returns `true` if a pairwise PSK is configured for `peer`.
    #[must_use]
    pub fn contains(&self, peer: &PublicKey) -> bool {
        let map = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.contains_key(peer)
    }

    /// Returns the number of configured peer PSK entries.
    #[must_use]
    pub fn len(&self) -> usize {
        let map = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.len()
    }

    /// Returns `true` if no peer PSKs are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PskProvider for PskStore {
    fn psk_for(&self, peer: &PublicKey) -> Option<PresharedKey> {
        let map = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(peer).cloned()
    }
}

impl fmt::Debug for PskStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskStore")
            .field("len", &self.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Seam 3B — Verifier Authorization, TrafficGate, Permits, Claims & Revocations
// ---------------------------------------------------------------------------

/// Authenticated control-plane authorization request evaluated by [`Authorizer::authorize`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AuthRequest<'a> {
    /// Cryptographically authenticated static public key of the originator `A`.
    pub peer: PublicKey,
    /// Logical target (`Endpoint` or full requested `Transit` name, never stripped to subtarget).
    pub target: TargetRef<'a>,
    /// Opaque credential bytes (`0..=128` bytes) decrypted for this verifier.
    pub credential: &'a [u8],
    /// `false` during initial setup, `true` during in-band lease renewal.
    pub is_renewal: bool,
    /// Process-local monotonic identifier for this session or transit circuit, identical across
    /// initial setup (`is_renewal == false`) and every subsequent in-band renewal (`is_renewal == true`).
    pub session_id: SessionId,
    /// Exact [`PublicationId`] matched by Core's publication registry (matches
    /// [`crate::PublishGuard::publication_id`]), stable for the session's entire lifetime.
    pub publication_id: PublicationId,
}

impl<'a> AuthRequest<'a> {
    /// Constructs an `AuthRequest` from scratch (strictly for unit tests and synthetic
    /// construction).
    ///
    /// Decorating or wrapper [`Authorizer`] implementations MUST NOT reconstruct requests
    /// via `AuthRequest::new(...)`; instead, mutate a copy of the incoming request
    /// (`let mut fwd: AuthRequest<'_> = req; fwd.credential = ...;`) so `session_id`,
    /// `publication_id`, and any future `#[non_exhaustive]` fields are preserved automatically.
    #[must_use]
    pub const fn new(
        peer: PublicKey,
        target: TargetRef<'a>,
        credential: &'a [u8],
        is_renewal: bool,
        session_id: SessionId,
        publication_id: PublicationId,
    ) -> Self {
        Self {
            peer,
            target,
            credential,
            is_renewal,
            session_id,
            publication_id,
        }
    }
}

impl fmt::Debug for AuthRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRequest")
            .field("peer", &self.peer)
            .field("target", &self.target)
            .field("credential_len", &self.credential.len())
            .field("is_renewal", &self.is_renewal)
            .field("session_id", &self.session_id)
            .field("publication_id", &self.publication_id)
            .finish()
    }
}

/// Structured rejection returned by [`Authorizer::authorize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthDenied {
    /// Policy explicitly denied access.
    Denied,
    /// Verifier or policy backend is temporarily overloaded (retryable on renewal).
    Busy,
}

impl From<AuthDenied> for CoreError {
    fn from(value: AuthDenied) -> Self {
        match value {
            AuthDenied::Denied => Self::Denied,
            AuthDenied::Busy => Self::Busy,
        }
    }
}

/// Out-of-band instant revocation signal emitted by an [`Authorizer`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Revocation {
    /// Revoke all active sessions/circuits for `PublicKey` (without adding to local permanent veto).
    Peer(PublicKey),
    /// Revoke all active sessions for the named endpoint (`Unpublished`).
    Endpoint(String),
    /// Revoke all active transit circuits matching `name` across both planes (`Revoked`).
    Transit(String),
    /// Revoke every active lease in the scope (`Revoked`).
    All,
}

/// Error returned by [`RevocationReceiver::recv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationRecvError {
    /// Receiver fell behind the broadcast buffer and missed `u64` revocation events.
    ///
    /// Scopes MUST respond fail-closed by invalidating ALL active leases.
    Lagged(u64),
    /// All [`RevocationSender`] handles have been dropped.
    Closed,
}

/// Non-blocking publisher for live [`Revocation`] events.
#[derive(Clone)]
pub struct RevocationSender {
    inner: BroadcastSender<Revocation>,
}

impl RevocationSender {
    /// Broadcasts a [`Revocation`] event without blocking.
    pub fn send(&self, event: Revocation) {
        self.inner.send(event);
    }

    /// Creates a new [`RevocationReceiver`] subscribed to future revocations.
    #[must_use]
    pub fn subscribe(&self) -> RevocationReceiver {
        RevocationReceiver {
            inner: self.inner.subscribe(),
        }
    }
}

impl fmt::Debug for RevocationSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationSender").finish_non_exhaustive()
    }
}

/// Subscriber handle receiving live [`Revocation`] events with exact lag reporting.
pub struct RevocationReceiver {
    inner: BroadcastReceiver<Revocation>,
}

impl RevocationReceiver {
    /// Waits for the next [`Revocation`] event, surfacing exact lag counts via
    /// [`RevocationRecvError::Lagged`].
    pub async fn recv(&mut self) -> Result<Revocation, RevocationRecvError> {
        match self.inner.recv().await {
            Ok(ev) => Ok(ev),
            Err(BroadcastRecvError::Lagged(n)) => Err(RevocationRecvError::Lagged(n)),
            Err(BroadcastRecvError::Closed) => Err(RevocationRecvError::Closed),
        }
    }
}

impl fmt::Debug for RevocationReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationReceiver").finish_non_exhaustive()
    }
}

/// Creates a bounded overflow-reporting revocation broadcast channel.
#[must_use]
pub fn revocation_channel(capacity: usize) -> (RevocationSender, RevocationReceiver) {
    let (tx, rx) = BroadcastSender::channel(capacity);
    (
        RevocationSender { inner: tx },
        RevocationReceiver { inner: rx },
    )
}

/// Synchronous data-plane decision for a single datagram `DATA` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatagramAction {
    /// Forward or deliver the datagram.
    Allow,
    /// Silently drop this datagram without closing the session/circuit.
    Drop,
    /// Immediately terminate the session/circuit with the supplied error.
    Close(CoreError),
}

/// Synchronous data-plane decision for a stream `ST_DATA` quantum or record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamAction {
    /// Forward or deliver the bytes immediately.
    Allow,
    /// Pace the data flow by sleeping for `Duration` on Core's injected [`crate::runtime::Clock`].
    Delay(Duration),
    /// Immediately terminate the session/circuit with the supplied error.
    Close(CoreError),
}

/// Algorithm-agnostic synchronous data-plane traffic hook attached to a [`Lease`].
///
/// Evaluated strictly on user `DATA` frames/quanta on verifiers (never on `SETUP*`,
/// `RENEW*`, `CLOSE`, `MTU*`, or `FIN` control frames).
pub trait TrafficGate: Send + Sync + 'static {
    /// Evaluates one datagram `DATA` packet of `bytes` in `dir`.
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction;

    /// Evaluates one stream `ST_DATA` quantum/record of `bytes` in `dir`.
    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction;
}

impl<T: TrafficGate + ?Sized> TrafficGate for Arc<T> {
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
        (**self).check_datagram(dir, bytes)
    }

    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
        (**self).charge_stream(dir, bytes)
    }
}

/// Marker trait for RAII resource permits attached to a [`Lease`] (e.g., concurrency slots
/// or per-epoch quota reservations).
///
/// Permits attached via [`Lease::guards`] (`Lease::with_guard`) are **session-scoped**:
/// they stay alive across all in-band renewals and drop only when the session or circuit
/// terminates.
///
/// Permits attached via [`Lease::lease_guards`] (`Lease::with_lease_guard`) are
/// **lease-scoped**: they stay alive for the committed lease epoch and are atomically
/// replaced on the next committed in-band renewal (with retired permits dropped strictly
/// outside internal lease locks), or dropped on session/circuit close.
pub trait SessionGuard: Send + Sync + 'static {}

impl<T: Send + Sync + 'static> SessionGuard for T {}

/// Immutable, cloneable type-map carrying verified typed application claims attached to a [`Lease`].
#[derive(Clone, Default)]
pub struct AuthExtensions {
    entries: Arc<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl AuthExtensions {
    /// Creates an empty `AuthExtensions` map.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Alias for [`Self::empty`].
    #[must_use]
    pub fn new() -> Self {
        Self::empty()
    }

    /// Inserts a typed claim value, replacing any previous entry of the same type `T`.
    pub fn insert<T: Send + Sync + 'static>(&mut self, value: T) {
        self.insert_arc(Arc::new(value));
    }

    /// Inserts a pre-wrapped `Arc<T>` typed claim.
    pub fn insert_arc<T: Send + Sync + 'static>(&mut self, value: Arc<T>) {
        Arc::make_mut(&mut self.entries).insert(TypeId::of::<T>(), value);
    }

    /// Looks up a typed claim `T`.
    #[must_use]
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.entries
            .get(&TypeId::of::<T>())
            .and_then(|v| Arc::clone(v).downcast::<T>().ok())
    }

    /// Returns `true` if no typed claims are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of stored typed claim entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Merges `self` and `other`, strictly preserving `self`'s entries on same-type collisions.
    ///
    /// Used by host-sovereign `IntersectAuthorizer` so external policies can never overwrite
    /// local host claims.
    #[must_use]
    pub fn merge_prefer_self(&self, other: &Self) -> Self {
        if other.is_empty() {
            return self.clone();
        }
        if self.is_empty() {
            return other.clone();
        }
        let mut merged = (*other.entries).clone();
        for (k, v) in self.entries.iter() {
            merged.insert(*k, Arc::clone(v));
        }
        Self {
            entries: Arc::new(merged),
        }
    }
}

impl fmt::Debug for AuthExtensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthExtensions")
            .field("len", &self.entries.len())
            .finish()
    }
}

/// Time-bounded, revocable authorization decision returned by [`Authorizer::authorize`].
#[non_exhaustive]
pub struct Lease {
    /// Granted lease lifetime (must be `>= 1 ms` and `<= AuthLimits::max_lease_ttl`).
    pub ttl: Duration,
    /// Optional algorithm-agnostic data-plane traffic gate (swapped atomically on renewal).
    pub gate: Option<Arc<dyn TrafficGate>>,
    /// Session-scoped RAII permits strictly preserved across all renewals until session/circuit
    /// close (Spec §7.2 & §7.3, Core Invariant #8).
    pub guards: Vec<Box<dyn SessionGuard>>,
    /// Lease-scoped RAII permits held for this lease epoch and atomically replaced when a
    /// subsequent in-band renewal commits (or dropped on session/circuit close).
    ///
    /// Never affects session-scoped `guards`; under [`crate::IntersectAuthorizer`], both
    /// `local` and `external` lease-scoped permits are retained for the committed lease epoch.
    pub lease_guards: Vec<Box<dyn SessionGuard>>,
    /// Typed verified application claims surfaced live through [`SessionAuth`].
    pub extensions: AuthExtensions,
}

impl Lease {
    /// Creates a new `Lease` with lifetime `ttl` and no gate, guards, or claims.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            gate: None,
            guards: Vec::new(),
            lease_guards: Vec::new(),
            extensions: AuthExtensions::empty(),
        }
    }

    /// Alias for [`Self::new`].
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self::new(ttl)
    }

    /// Attaches an optional data-plane [`TrafficGate`].
    #[must_use]
    pub fn with_gate(mut self, gate: Arc<dyn TrafficGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Appends a session-scoped RAII [`SessionGuard`] permit.
    #[must_use]
    pub fn with_guard(mut self, guard: impl SessionGuard) -> Self {
        self.guards.push(Box::new(guard));
        self
    }

    /// Appends a lease-scoped RAII [`SessionGuard`] permit that is atomically replaced
    /// upon the next committed in-band renewal (and dropped on session/circuit close).
    #[must_use]
    pub fn with_lease_guard(mut self, guard: impl SessionGuard) -> Self {
        self.lease_guards.push(Box::new(guard));
        self
    }

    /// Sets the [`AuthExtensions`] map on this lease.
    #[must_use]
    pub fn with_extensions(mut self, extensions: AuthExtensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Convenience builder inserting a single typed claim `T` into `self.extensions`.
    #[must_use]
    pub fn with_context<T: Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("ttl", &self.ttl)
            .field("has_gate", &self.gate.is_some())
            .field("guards", &self.guards.len())
            .field("lease_guards", &self.lease_guards.len())
            .field("extensions", &self.extensions)
            .finish()
    }
}

/// Atomically committed lease data-plane gate and verified application claims snapshot (Spec §6.7 & §7.3).
///
/// Published as a single versioned unit inside `Watch<Arc<LeaseSnapshot>>` so `TrafficGateCache`
/// and `SessionAuth` can never observe a split renewal state across gate and claims.
pub(crate) struct LeaseSnapshot {
    pub(crate) gate: Option<Arc<dyn TrafficGate>>,
    pub(crate) extensions: AuthExtensions,
}

/// Core-owned verified target stored immutably on verifier [`crate::trust::lease::LeaseHandle`]
/// and [`SessionAuth`] handles ($O(1)$ `Arc<str>` clone, zero lock, immutable across renewals).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OwnedTarget {
    Endpoint { name: Arc<str>, plane: Plane },
    Transit { name: Arc<str>, plane: Plane },
}

impl OwnedTarget {
    pub(crate) fn from_ref(target: TargetRef<'_>) -> Self {
        match target {
            TargetRef::Endpoint { name, plane } => Self::Endpoint {
                name: Arc::from(name),
                plane,
            },
            TargetRef::Transit { name, plane } => Self::Transit {
                name: Arc::from(name),
                plane,
            },
        }
    }

    #[inline]
    pub(crate) fn as_ref(&self) -> TargetRef<'_> {
        match self {
            Self::Endpoint { name, plane } => TargetRef::Endpoint {
                name: name.as_ref(),
                plane: *plane,
            },
            Self::Transit { name, plane } => TargetRef::Transit {
                name: name.as_ref(),
                plane: *plane,
            },
        }
    }
}

/// Live verified identity and claims handle passed to Endpoint and Transit handlers (Seam 4).
///
/// Automatically reflects updated [`AuthExtensions`] whenever an in-band lease renewal succeeds.
#[derive(Clone)]
pub struct SessionAuth {
    peer: PublicKey,
    session_id: Option<SessionId>,
    target: Option<OwnedTarget>,
    rx: WatchReceiver<Arc<LeaseSnapshot>>,
}

impl SessionAuth {
    /// Creates a static `SessionAuth` snapshot (useful for testing or standalone handlers).
    #[must_use]
    pub fn new(peer: PublicKey, extensions: AuthExtensions) -> Self {
        let (_tx, rx) = Watch::new(Arc::new(LeaseSnapshot {
            gate: None,
            extensions,
        }));
        Self {
            peer,
            session_id: None,
            target: None,
            rx,
        }
    }

    pub(crate) fn from_watch(
        peer: PublicKey,
        session_id: Option<SessionId>,
        target: Option<OwnedTarget>,
        rx: WatchReceiver<Arc<LeaseSnapshot>>,
    ) -> Self {
        Self {
            peer,
            session_id,
            target,
            rx,
        }
    }

    /// Returns the cryptographically verified remote originator public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.peer
    }

    /// Returns the process-local [`SessionId`] correlating this Seam 4 session/circuit with
    /// Seam 3B [`AuthRequest::session_id`], or `None` for standalone [`SessionAuth::new`] handles.
    #[must_use]
    pub const fn session_id(&self) -> Option<SessionId> {
        self.session_id
    }

    /// Attaches a [`SessionId`] to a standalone `SessionAuth` (for testing/standalone handlers).
    #[must_use]
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Returns the Core-verified logical target (`Endpoint` or full unstripped `Transit` name
    /// and [`Plane`]) that this session or circuit was admitted for, or `None` for standalone
    /// handles created via [`SessionAuth::new`] without [`Self::with_target`].
    #[must_use]
    pub fn target(&self) -> Option<TargetRef<'_>> {
        self.target.as_ref().map(OwnedTarget::as_ref)
    }

    /// Attaches a verified [`TargetRef`] to a standalone `SessionAuth` (for testing/standalone handlers).
    #[must_use]
    pub fn with_target(mut self, target: TargetRef<'_>) -> Self {
        self.target = Some(OwnedTarget::from_ref(target));
        self
    }

    /// Returns the latest verified [`AuthExtensions`] snapshot in $O(1)$.
    #[must_use]
    pub fn extensions(&self) -> AuthExtensions {
        self.rx.borrow_with(|snap| snap.extensions.clone())
    }

    /// Looks up a typed claim `T` from the latest verified [`AuthExtensions`].
    #[must_use]
    pub fn context<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.rx.borrow_with(|snap| snap.extensions.get::<T>())
    }

    /// Waits for the next live [`AuthExtensions`] update published by an in-band lease renewal.
    ///
    /// Returns `true` when new claims are available, or `false` once the owning session closes.
    pub async fn changed(&mut self) -> bool {
        self.rx.changed().await
    }
}

impl fmt::Debug for SessionAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAuth")
            .field("peer", &self.peer)
            .field("session_id", &self.session_id)
            .field("target", &self.target())
            .field("extensions", &self.extensions())
            .finish()
    }
}

/// Out-of-core fail-closed authorization verifier (Seam 3B).
///
/// Evaluated strictly on control-plane events (initial setup and in-band renewal, never per packet).
pub trait Authorizer: Send + Sync + 'static {
    /// Evaluates an authenticated control-plane request into a time-bounded [`Lease`].
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>>;

    /// Optional live revocation streams monitored by the scope.
    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        Vec::new()
    }
}

impl<T: Authorizer + ?Sized> Authorizer for Arc<T> {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        (**self).authorize(req)
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        (**self).revocation_streams()
    }
}

/// Fail-closed default [`Authorizer`] denying every request with [`AuthDenied::Denied`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllAuthorizer;

impl Authorizer for DenyAllAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Err(AuthDenied::Denied) })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::types::Plane;

    #[test]
    fn credential_request_debug_redacts_prior_bytes() {
        let secret = b"super-secret-prior-token";
        let req = CredentialRequest {
            verifier: PublicKey::from_bytes([1u8; 32]),
            target: TargetRef::Endpoint {
                name: "echo",
                plane: Plane::Stream,
            },
            destination: PublicKey::from_bytes([2u8; 32]),
            endpoint: "echo",
            path_id: 7,
            is_refresh: true,
            prior: secret,
        };
        let rendered = format!("{req:?}");
        assert!(
            rendered.contains(&format!("prior_len: {}", secret.len())),
            "Debug output must include prior_len, got: {rendered}"
        );
        assert!(
            !rendered.contains("super-secret"),
            "Debug output must not leak raw prior bytes: {rendered}"
        );
        // Ensure raw byte slice values (e.g. `115, 117, 112`) are not formatted either.
        assert!(
            !rendered.contains("115, 117, 112"),
            "Debug output must not emit raw prior byte values: {rendered}"
        );
    }

    #[test]
    fn blanket_arc_seam3_credentials_traffic_gate_authorizer_and_lease_debug() {
        use crate::testing::TestSpawner;
        use crate::trust::intersect::IntersectAuthorizer;

        struct ConcreteCreds;
        impl CredentialProvider for ConcreteCreds {
            fn credential<'a>(
                &'a self,
                _req: CredentialRequest<'a>,
            ) -> BoxFuture<'a, Result<Credential, CoreError>> {
                Box::pin(async { Credential::from_slice(b"tok") })
            }
        }

        struct ConcreteGate;
        impl TrafficGate for ConcreteGate {
            fn check_datagram(&self, _dir: Direction, _bytes: usize) -> DatagramAction {
                DatagramAction::Drop
            }
            fn charge_stream(&self, _dir: Direction, _bytes: usize) -> StreamAction {
                StreamAction::Delay(Duration::from_millis(5))
            }
        }

        struct ConcreteAuth {
            tx: RevocationSender,
        }
        impl Authorizer for ConcreteAuth {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                Box::pin(async { Ok(Lease::new(Duration::from_secs(30))) })
            }
            fn revocation_streams(&self) -> Vec<RevocationReceiver> {
                vec![self.tx.subscribe()]
            }
        }

        struct WrapAuth<A>(A);
        impl<A: Authorizer> Authorizer for WrapAuth<A> {
            fn authorize<'a>(
                &'a self,
                req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                self.0.authorize(req)
            }
            fn revocation_streams(&self) -> Vec<RevocationReceiver> {
                self.0.revocation_streams()
            }
        }

        let spawner = TestSpawner::new();
        let pk = PublicKey::from_bytes([3u8; 32]);

        // CredentialProvider: Arc<Concrete> and Arc<dyn CredentialProvider>.
        let c_arc = Arc::new(ConcreteCreds);
        let c_dyn: Arc<dyn CredentialProvider> = Arc::clone(&c_arc) as Arc<dyn CredentialProvider>;
        let creq = CredentialRequest {
            verifier: pk,
            target: TargetRef::Endpoint {
                name: "ep",
                plane: Plane::Stream,
            },
            destination: pk,
            endpoint: "ep",
            path_id: 1,
            is_refresh: false,
            prior: &[],
        };
        assert_eq!(
            spawner.try_block_on(c_arc.credential(creq)).unwrap().unwrap().as_bytes(),
            b"tok"
        );
        assert_eq!(
            spawner.try_block_on(c_dyn.credential(creq)).unwrap().unwrap().as_bytes(),
            b"tok"
        );

        // TrafficGate: Arc<Concrete> and Arc<dyn TrafficGate>.
        let g_arc = Arc::new(ConcreteGate);
        let g_dyn: Arc<dyn TrafficGate> = Arc::clone(&g_arc) as Arc<dyn TrafficGate>;
        assert_eq!(g_arc.check_datagram(Direction::Ingress, 64), DatagramAction::Drop);
        assert_eq!(g_dyn.check_datagram(Direction::Egress, 64), DatagramAction::Drop);
        assert_eq!(
            g_arc.charge_stream(Direction::Ingress, 64),
            StreamAction::Delay(Duration::from_millis(5))
        );
        assert_eq!(
            g_dyn.charge_stream(Direction::Egress, 64),
            StreamAction::Delay(Duration::from_millis(5))
        );

        // Authorizer: Arc<Concrete>, Arc<dyn>, generic WrapAuth<Arc<dyn>>, and IntersectAuthorizer ambiguity-free.
        let (rtx, _rrx) = revocation_channel(4);
        let a_arc = Arc::new(ConcreteAuth { tx: rtx.clone() });
        let a_dyn: Arc<dyn Authorizer> = Arc::clone(&a_arc) as Arc<dyn Authorizer>;
        let wrapped = WrapAuth(Arc::clone(&a_dyn));
        let intersected = Arc::new(IntersectAuthorizer::new(
            Arc::clone(&a_dyn),
            Arc::new(wrapped),
        ));

        let areq = AuthRequest::new(
            pk,
            TargetRef::Endpoint {
                name: "ep",
                plane: Plane::Datagram,
            },
            &[],
            false,
            SessionId::next(),
            PublicationId::next(),
        );
        assert_eq!(
            spawner.try_block_on(a_arc.authorize(areq)).unwrap().unwrap().ttl,
            Duration::from_secs(30)
        );
        assert_eq!(
            spawner.try_block_on(a_dyn.authorize(areq)).unwrap().unwrap().ttl,
            Duration::from_secs(30)
        );
        assert_eq!(
            spawner.try_block_on(intersected.authorize(areq)).unwrap().unwrap().ttl,
            Duration::from_secs(30)
        );

        let mut streams_concrete = a_arc.revocation_streams();
        let mut streams_dyn = a_dyn.revocation_streams();
        let mut streams_inter = intersected.revocation_streams();
        assert_eq!(streams_concrete.len(), 1);
        assert_eq!(streams_dyn.len(), 1);
        assert_eq!(streams_inter.len(), 2);

        rtx.send(Revocation::Peer(pk));
        assert_eq!(
            spawner.try_block_on(streams_concrete[0].recv()),
            Some(Ok(Revocation::Peer(pk)))
        );
        assert_eq!(
            spawner.try_block_on(streams_dyn[0].recv()),
            Some(Ok(Revocation::Peer(pk)))
        );
        assert_eq!(
            spawner.try_block_on(streams_inter[0].recv()),
            Some(Ok(Revocation::Peer(pk)))
        );
        assert_eq!(
            spawner.try_block_on(streams_inter[1].recv()),
            Some(Ok(Revocation::Peer(pk)))
        );

        // PR-0010: Lease::Debug reports both guards and lease_guards counts.
        let lease = Lease::new(Duration::from_secs(10))
            .with_guard(1u8)
            .with_lease_guard(2u8)
            .with_lease_guard(3u8);
        let dbg = format!("{lease:?}");
        assert!(dbg.contains("guards: 1"), "expected guards: 1 in {dbg}");
        assert!(
            dbg.contains("lease_guards: 2"),
            "expected lease_guards: 2 in {dbg}"
        );
    }

    #[test]
    fn pr0009_auth_request_and_session_auth_debug_builders_and_copy_mutate() {
        let pk = PublicKey::from_bytes([0xAB; 32]);
        let sid = SessionId::next();
        let pid = PublicationId::next();
        let secret = b"top-secret-bearer-jwt";
        let target = TargetRef::Endpoint {
            name: "billing-rpc",
            plane: Plane::Stream,
        };

        // AuthRequest::new + Debug includes session_id & publication_id and redacts credential bytes.
        let req = AuthRequest::new(pk, target, secret, true, sid, pid);
        let req_dbg = format!("{req:?}");
        assert!(
            req_dbg.contains(&format!("credential_len: {}", secret.len())),
            "AuthRequest::Debug must show credential_len: {req_dbg}"
        );
        assert!(
            req_dbg.contains(&format!("session_id: {sid:?}")),
            "AuthRequest::Debug must show session_id: {req_dbg}"
        );
        assert!(
            req_dbg.contains(&format!("publication_id: {pid:?}")),
            "AuthRequest::Debug must show publication_id: {req_dbg}"
        );
        assert!(
            !req_dbg.contains("top-secret"),
            "AuthRequest::Debug must not leak credential bytes: {req_dbg}"
        );

        // Copy-and-mutate preserves session_id and publication_id automatically.
        let mut fwd: AuthRequest<'_> = req;
        fwd.credential = b"normalized";
        assert_eq!(fwd.session_id, sid);
        assert_eq!(fwd.publication_id, pid);
        assert_eq!(fwd.peer, pk);
        assert_eq!(fwd.target, target);
        assert!(fwd.is_renewal);

        // Standalone SessionAuth::new defaults to None, and with_session_id / with_target populate
        // both fields and appear in SessionAuth::Debug with zero secret material.
        let bare = SessionAuth::new(pk, AuthExtensions::empty());
        assert_eq!(bare.session_id(), None);
        assert_eq!(bare.target(), None);

        let mut ext = AuthExtensions::new();
        ext.insert("admin".to_string());
        let decorated = SessionAuth::new(pk, ext)
            .with_session_id(sid)
            .with_target(target);
        assert_eq!(decorated.session_id(), Some(sid));
        assert_eq!(decorated.target(), Some(target));

        let sa_dbg = format!("{decorated:?}");
        assert!(
            sa_dbg.contains(&format!("peer: {pk:?}")),
            "SessionAuth::Debug must include peer: {sa_dbg}"
        );
        assert!(
            sa_dbg.contains(&format!("session_id: Some({sid:?})")),
            "SessionAuth::Debug must include session_id: {sa_dbg}"
        );
        assert!(
            sa_dbg.contains("billing-rpc"),
            "SessionAuth::Debug must include target: {sa_dbg}"
        );
        assert!(
            sa_dbg.contains("extensions: AuthExtensions { len: 1 }"),
            "SessionAuth::Debug must include extensions: {sa_dbg}"
        );
        assert!(
            !sa_dbg.contains("top-secret"),
            "SessionAuth::Debug must contain zero secrets: {sa_dbg}"
        );
    }
}
