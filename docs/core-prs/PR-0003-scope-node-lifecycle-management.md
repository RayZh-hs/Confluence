# PR-0003: Complete Scope & Node Lifecycle and Local Trust Administration Surface

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0003` |
| **Title** | Complete Scope & Node Lifecycle and Local Trust Administration Surface |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Layer 5 host facade lifecycle & administration gaps across Seam 1 (outbound carrier unregistration on `ScopeInstance`), Seam 3B (local endpoint revocation and veto inspection on `ScopeInstance`), and multi-scope `Node` membership inspection and coordinated shutdown/draining |
| **Breaking Change?** | `No (additive)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

> **Review Modularity Note:** This PR groups three strictly additive, zero-wire-impact Layer 5 facade additions (`host/scope.rs`, `host/node.rs`, `trust/registry.rs`, plus the internal Dekker `SeqCst` ordering fix in `runtime/sync.rs` and `engine/context.rs`) that share the theme of local host lifecycle and administration. **Sub-Proposals 3A, 3B, and 3C** are explicitly partitioned in every section below so an isolated reviewer can audit—and approve or request revision on—each sub-proposal independently. *(Round 1 approved 3A and 3B and requested revisions on 3C plus a minor prose clarification in 3B; Round 2 resolves every Round-1 finding.)*

---

## 1. Exact Seam Failure

### Sub-Proposal 3A — Outbound Carrier Unregistration on `ScopeInstance`

- **Affected Seam(s):** `Seam 1: Channels` (outbound carrier lifecycle on `ScopeInstance`)
- **Affected Core Surface:** `crates/confluence-core/src/host/scope.rs` (`ScopeInstance::register_stream_carrier`, `ScopeInstance::register_datagram_carrier`) and `crates/confluence-core/src/trust/registry.rs` (`TrustState::{stream_carriers, datagram_carriers}`, `PublishRegistry::{register_stream_carrier, register_datagram_carrier}`)
- **Concrete Failure Mode:**
  `ScopeInstance::register_stream_carrier<C: StreamCarrier>(&self, name: &str, carrier: C)` and `ScopeInstance::register_datagram_carrier<C: DatagramCarrier>(&self, name: &str, carrier: C)` type-erase `carrier` into `Arc<dyn ErasedStreamCarrier>` / `Arc<dyn ErasedDatagramCarrier>` and insert it into `TrustState::stream_carriers` / `TrustState::datagram_carriers`, rejecting duplicates with `CoreError::AlreadyPublished` (`trust/registry.rs:129-162`). Today, **no removal API exists**. This causes three hard structural failures on any long-lived `ScopeInstance`:
  1. **Permanent `Arc` retention and resource leak:** Once registered, `PublishRegistry` holds a strong `Arc` to the carrier for the entire lifetime of the `ScopeInstance` (`Arc<ScopeCore>`). Outer transport carriers owning OS sockets, connection pools, link-encryption contexts, or background presence tasks cannot be dropped and reclaimed when an interface disappears, a relay is decommissioned, or a transport plugin unloads.
  2. **Permanent name squatting across concrete carrier types:** `ExplicitPath::first_channel` selects first-hop carriers by string name (`engine/origin.rs:649, 856`). Replacing a carrier under an existing logical name (for example, swapping a plain `UdpCarrier` for an `EncryptedCarrier<UdpCarrier>` or replacing a rebound socket carrier) is structurally impossible without tearing down the entire `ScopeInstance` (destroying its identity, active sessions, and unrelated endpoints/transits), because `register_*_carrier` permanently returns `CoreError::AlreadyPublished`.
  3. **Unbounded internal map growth for dynamic carrier names:** Hosts that register dynamically named carriers over time (e.g., per-interface `"iface-eth2"` or per-relay `"relay-eu-3"`) accumulate permanent `HashMap<String, Arc<dyn Erased*Carrier>>` entries inside Core that can never be freed.

### Sub-Proposal 3B — Host-Sovereign Endpoint Revocation & Veto Inspection on `ScopeInstance`

- **Affected Seam(s):** `Seam 3B: Authorizer/Lease` (Host Sovereignty & local trust administration)
- **Affected Core Surface:** `crates/confluence-core/src/host/scope.rs` (`ScopeInstance`) and `crates/confluence-core/src/trust/registry.rs` (`PublishRegistry::revoke_endpoint` at lines 561–575; `PublishRegistry::is_vetoed` at lines 508–514)
- **Concrete Failure Mode:**
  `DESIGN.md` §3.1 and §3.5 establish Host Sovereignty and local host administration: local host revocation operates synchronously by peer, endpoint, transit, publication, or full scope without weakening local veto guarantees. Inside Core, `PublishRegistry` **already implements** both atomic primitives:
  - `PublishRegistry::revoke_endpoint(&self, name: &str)` (`trust/registry.rs:561-575`): atomically bumps the TOCTOU endpoint epoch (`AuthEpochTable::bump_endpoint`), detaches all leases indexed under `RevocationKey::Endpoint(name)` under `Level 3 -> Level 4` lock order, increments `revocations_endpoint_total`, and notifies detached leases with `CoreError::Unpublished` strictly outside locks.
  - `PublishRegistry::is_vetoed(&self, peer: PublicKey) -> bool` (`trust/registry.rs:508-514`): reads Core's authoritative `TrustState::vetoed` set (enforced in `AuthGate::authorize`, `PublishRegistry::{track_endpoint, track_transit}`, and `stage_{stream,datagram}_inner`).

  Yet `ScopeInstance` (`host/scope.rs:486-500`) exposes only `revoke_peer`, `unrevoke_peer`, and `revoke_transit`, leaving both endpoint revocation and veto inspection unreachable:
  1. **Impossible synchronous host-sovereign endpoint session eviction without unpublishing:** Today a host administrator holding `&ScopeInstance` cannot terminate active sessions on a published endpoint without either:
     - Dropping the `PublishGuard` and re-publishing (which removes `"name"` from `TrustState::endpoints`, opening a race window where concurrent legitimate dials fail with `CoreError::Unpublished`—a `DestinationPolicy` error that aborts failover—and requires owning both the `PublishGuard` and handler `Arc`), OR
     - Injecting `Revocation::Endpoint(name)` through an `Authorizer`'s `RevocationSender` (which is unavailable when composing arbitrary third-party `Authorizer`s, executes **asynchronously** via a background task in `engine/context.rs:695-757` leaving a pre-cutoff TOCTOU admission window after `send()` returns, and risks `RevocationRecvError::Lagged` triggering fail-closed `revoke_all(true)` across the entire scope!).
  2. **Inaccessible authoritative local veto state across composed outer crates:** `ScopeInstance` is passed as a shared `Arc<ScopeInstance>` (or `WeakScope`) to independent outer subsystems (routing/probing controllers, administration APIs, audit/diagnostics inspectors, and application middleware). None of these subsystems can query Core's authoritative `TrustState::vetoed` set without attempting a side-effecting dial—where `is_vetoed(peer)` (`engine/origin.rs:641-656, 848-863`) short-circuits with `CoreError::Revoked` prior to `session_permit`, `CredentialProvider`, and network I/O, yet still invokes `PathSource::resolve_path`, reports `PathOutcome::Failed(Revoked)`, and increments setup attempt/failure metrics.

### Sub-Proposal 3C — Multi-Scope `Node` Inspection & Coordinated Shutdown/Draining

- **Affected Seam(s):** Layer 5 multi-scope hosting (`Node` container lifecycle across Seams 1–4)
- **Affected Core Surface:** `crates/confluence-core/src/host/node.rs` (`Node`, `Node::membership`, `Node::pending`, `Node::add_scope`, `Node::close_admission`), `crates/confluence-core/src/engine/context.rs` (`NodePendingGate` at lines 99–148, `ScopeCore::{begin_shutdown, is_drained}` at lines 603–624), and `crates/confluence-core/src/runtime/sync.rs` (`CloseableSemaphore::in_use` at line 79)
- **Concrete Failure Mode:**
  `Node` (`host/node.rs:164-175`) owns the authoritative mounted-scope registry (`membership: Mutex<...>` at Lock Level 1) and the shared pre-demux ingress gate (`pending: Arc<NodePendingGate>`), yet exposes only `add_scope`, `remove_scope(kid)`, `close_admission()`, and `stats()`. This creates two concrete architectural walls:
  1. **Node-level pre-demux in-flight work is invisible to outer drain checks:** When `Node::accept_stream` admits a connection (`host/node.rs:317-328`) or `DatagramPort::handle_setup_fwd` dispatches a node-wide setup (`engine/datagram/port.rs:651-657`), Core acquires a `NodePendingPermit` from `Node::pending` (`CloseableSemaphore`) **before** resolving `ScopeKid` or acquiring any scope's `PendingPermit`. An inbound TCP stream stalled before transmitting `SETUP_FWD` (or carrying an unknown `ScopeKid` / invalid `mac1`) holds a `NodePendingPermit` for up to `SETUP_TIMEOUT` (`3 s`) while **every mounted `ScopeInstance::is_drained()` already returns `true`**. Outer hosts cannot observe `NodePendingGate::in_use()` with Dekker-synchronized `Ordering::SeqCst` ordering against `Node::close_admission()` (`runtime/sync.rs:62-80, 103-105, 150-151`); `NodeStats::pending_setups` is only a `Relaxed` observability counter. *(Note: `CloseableSemaphore::in_use()` at `runtime/sync.rs:79` currently uses `Ordering::Acquire` rather than `Ordering::SeqCst`; this PR upgrades it to `Ordering::SeqCst` to complete the formal four-way `SeqCst` Dekker synchronization pair with `close()` and `try_acquire()`/`acquire()`, and adds internal `NodePendingGate::in_use(&self) -> usize` at `engine/context.rs:99-148`.)*
  2. **Broken cross-crate composability & race-free shutdown around `Node` membership:** Reusable third-party outer crates accepting `Arc<Node>` (e.g., graceful-shutdown supervisors, Prometheus/OpenTelemetry exporters aggregating per-scope `ScopeStats`, or local administration controllers targeting a scope by `ScopeKid`) cannot enumerate mounted scopes, look up a scope by `ScopeKid`, or initiate coordinated shutdown across all scopes mounted on that `Node` while atomically rejecting concurrent `Node::add_scope` mounts that would otherwise escape shutdown—forcing every embedding application to wrap `Node` in a custom synchronized container that duplicates `Node::membership`.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ===========================================================================
// Sub-Proposal 3A — crates/confluence-core/src/host/scope.rs
//                 & crates/confluence-core/src/trust/registry.rs
// ===========================================================================

impl ScopeInstance {
    /// Unregisters the outbound Stream carrier registered under `name`.
    ///
    /// Returns `true` if a carrier was registered under `name` and removed, or `false` if no
    /// Stream carrier was registered under `name`.
    ///
    /// Future outbound Stream dials referencing `name` fail with [`CoreError::Unpublished`]
    /// prior to credential acquisition. Already-established sessions, in-flight dials that have
    /// already resolved the carrier, and published [`StaticTransit`] / [`DynamicTransit`]
    /// handlers are unaffected.
    pub fn unregister_stream_carrier(&self, name: &str) -> bool;

    /// Unregisters the outbound Datagram carrier registered under `name`.
    ///
    /// Returns `true` if a carrier was registered under `name` and removed, or `false` if no
    /// Datagram carrier was registered under `name`.
    ///
    /// Future outbound Datagram dials referencing `name` fail with [`CoreError::Unpublished`]
    /// prior to credential acquisition. Already-established sessions, in-flight dials that have
    /// already resolved the carrier, and published [`StaticTransit`] / [`DynamicTransit`]
    /// handlers are unaffected.
    pub fn unregister_datagram_carrier(&self, name: &str) -> bool;
}

// ===========================================================================
// Sub-Proposal 3B — crates/confluence-core/src/host/scope.rs
// ===========================================================================

impl ScopeInstance {
    /// Immediately revokes all active inbound sessions admitted to endpoint `name` with
    /// [`CoreError::Unpublished`] and bumps the endpoint's TOCTOU revocation epoch (aborting
    /// racing in-flight admissions with [`CoreError::Revoked`]), without unpublishing `name`.
    pub fn revoke_endpoint(&self, name: &str);

    /// Returns `true` if `peer` is currently in this scope's local hard veto set
    /// (added via [`Self::revoke_peer`] and not yet cleared via [`Self::unrevoke_peer`]).
    #[must_use]
    pub fn is_vetoed(&self, peer: PublicKey) -> bool;
}

// ===========================================================================
// Sub-Proposal 3C — crates/confluence-core/src/host/node.rs
// ===========================================================================

impl Node {
    /// Returns the mounted [`ScopeInstance`] identified by `kid`, if currently mounted on this `Node`.
    #[must_use]
    pub fn scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>>;

    /// Returns a point-in-time snapshot of all [`ScopeInstance`]s currently mounted on this `Node`.
    #[must_use]
    pub fn scopes(&self) -> Vec<Arc<ScopeInstance>>;

    /// Closes shared node admission ([`Self::close_admission`]), atomically rejects any
    /// concurrent or subsequent [`Self::add_scope`] calls with [`CoreError::Closed`], and invokes
    /// [`ScopeInstance::begin_shutdown`] on every scope currently mounted on this `Node`.
    ///
    /// Unlike [`Self::close_admission`] (which remains unchanged and closes only shared ingress
    /// admission), `begin_shutdown_all` transitions the `Node` into a permanent shutting-down
    /// state so no newly mounted scope can race past shutdown.
    ///
    /// Idempotent and imposes no hard drain timeout (Spec §6.8); callers poll [`Self::is_drained`]
    /// and apply their own outer shutdown deadline if desired.
    pub fn begin_shutdown_all(&self);

    /// Returns `true` once all node-level pre-demux pending permits are released AND every
    /// currently mounted [`ScopeInstance`] reports [`ScopeInstance::is_drained`].
    ///
    /// Synchronized via `SeqCst` Dekker ordering against [`Self::close_admission`] /
    /// [`Self::begin_shutdown_all`]: once admission is closed, `is_drained() == true` guarantees
    /// no racing node-level or scope-level permit acquisition can still be in flight.
    #[must_use]
    pub fn is_drained(&self) -> bool;
}
```

### Behavioral, Error & Semver Contract

- **Semantics — Sub-Proposal 3A (`unregister_stream_carrier`, `unregister_datagram_carrier`):**
  - **Preconditions & idempotency:** Accepts any `&str`. If `name` is unregistered (or empty / `> 255` UTF-8 bytes), returns `false` with zero side effects and zero allocations. Immediately after returning `true`, `register_*_carrier(name, new_carrier)` succeeds—including with a different concrete carrier type `C2 != C1`.
  - **Interaction with active sessions & in-flight dials:** `stage_stream_inner` (`engine/origin.rs:649`) and `stage_datagram_inner` (`engine/origin.rs:856`) resolve and clone `Arc<dyn Erased*Carrier>` once before checking MTU and invoking `CredentialProvider::credential`. Removing the registry entry stops all *subsequent* dials from resolving `name` (failing with `CoreError::Unpublished` before credential acquisition), while leaving already-resolved in-flight dials and established `Staged*`/`E2e*` sessions intact so hosts can drain gracefully or close the carrier's own open streams/links explicitly. For Datagram carriers, any outbound-only `DatagramPort` auto-retires once its final `Binding` drops (`OutboundPortHold::drop`).
  - **Interaction with `StaticTransit<C>` and `DynamicTransit<C>`:** Built-in transit forwarders (`seam/handler.rs:53-154`) capture `Arc<C>` directly and never query `TrustState::{stream_carriers, datagram_carriers}`. Unregistering an outbound carrier has **zero effect** on published transits (preserving Spec §2.2 default-deny forwarding separation; transit lifecycles remain governed solely by `PublishGuard`).
  - **Reentrant `Drop` deadlock safety:** `PublishRegistry::unregister_*_carrier` removes the `Option<Arc<dyn Erased*Carrier>>` under `self.state.write()`, releases the Level 3 `RwLock` guard **first**, and drops the removed `Arc` strictly **outside** all locks (mirroring `PublishRegistry::unpublish_guard` at `trust/registry.rs:825-827`).
  - **Why explicit `unregister_*_carrier` rather than `CarrierGuard`:** Changing `register_*_carrier` from `Result<(), CoreError>` to `Result<CarrierGuard, CoreError>` would be a breaking major-semver change and a silent footgun for callers that ignore `Ok(())` (`register_*_carrier(...)?;` would immediately drop the guard and unregister the carrier). Moreover, unlike `PublishGuard` (which enforces fail-closed Host Sovereignty by revoking inbound sessions on drop), outbound carriers expose zero inbound surface and intentionally allow active outbound sessions to drain cleanly.

- **Semantics — Sub-Proposal 3B (`revoke_endpoint`, `is_vetoed`):**
  - `ScopeInstance::revoke_endpoint(&self, name: &str)` delegates directly to `self.core.registry.revoke_endpoint(name)` (`trust/registry.rs:561-575`), executing **synchronously**: atomically bumps `AuthEpochTable::bump_endpoint(name)` and detaches all leases indexed under `RevocationKey::Endpoint(name)` under `Level 3 -> Level 4` lock ordering, increments `revocations_endpoint_total`, and notifies detached leases with `CoreError::Unpublished` strictly after releasing all locks (Spec §7.5). Racing in-flight setups whose epoch snapshot predates the call fail `track_endpoint` with `CoreError::Revoked`. The endpoint remains published in `TrustState::endpoints`, so subsequent newly authenticated setups succeed without an unpublish gap.
  - `ScopeInstance::is_vetoed(&self, peer: PublicKey) -> bool` delegates directly to `self.core.registry.is_vetoed(peer)` (`trust/registry.rs:508-514`), acquiring only a short Level 3 read lock on `TrustState`. Returns `true` iff `peer` is currently in the local hard veto set (`revoke_peer` adds; `unrevoke_peer` removes; authorizer `Revocation::Peer` does *not* add to `vetoed`).

- **Semantics — Sub-Proposal 3C (`scope`, `scopes`, `begin_shutdown_all`, `is_drained`):**
  - **Internal `Node::membership` state (Option A — race-free shutdown vs. `add_scope`):** `Node::membership` (Lock Level 1, `host/node.rs:171`) wraps `struct NodeMembership { scopes: HashMap<ScopeKid, Arc<ScopeInstance>>, shutting_down: bool }` initialized with `shutting_down: false`.
  - `Node::scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>>` takes `ScopeKid` by value (matching `Node::remove_scope(&self, kid: ScopeKid)`) and performs an $O(1)$ lookup in `membership.scopes` under `self.membership` (Level 1), cloning the `Arc` if mounted.
  - `Node::scopes(&self) -> Vec<Arc<ScopeInstance>>` acquires `self.membership` (Level 1) once and returns an atomic point-in-time snapshot (`membership.scopes.values().cloned().collect()`). A separate `scope_kids()` method is intentionally omitted to keep the surface minimal and avoid the `scope_kids() -> scope(kid)` TOCTOU race.
  - `Node::begin_shutdown_all(&self)`:
    1. Calls `self.close_admission()` (closing `Node::pending` via `Ordering::SeqCst` and setting `NodeMetrics::accepting = false`).
    2. Acquires `self.membership` (Level 1), sets `membership.shutting_down = true`, and snapshots `let scopes: Vec<Arc<ScopeInstance>> = membership.scopes.values().cloned().collect()`.
    3. **Releases `self.membership` before iterating**, and calls `scope.begin_shutdown()` on each snapshotted scope strictly outside all locks.
    4. **Atomic `add_scope` rejection (linearizable under Level 1 `Node::membership`):** `Node::add_scope(&self, scope)` checks `if membership.shutting_down { return Err(CoreError::Closed); }` immediately upon acquiring `self.membership` (before duplicate checks, `MountClaimGuard::acquire`, or `PortSlot::mount_onto`). Thus any `add_scope` racing `begin_shutdown_all` either linearizes **before** `shutting_down = true` (so the scope is in the snapshot and receives `scope.begin_shutdown()`) or linearizes **after** (and atomically returns `Err(CoreError::Closed)` without claiming `ScopeCore` or mutating `PortSlot`/`scope_cores`).
    5. **100% backward compatibility for `Node::close_admission()`:** `Node::close_admission(&self)` is completely unchanged and does **not** set `membership.shutting_down = true`. Existing callers that close shared ingress via `close_admission()` retain identical behavior.
    6. `Node::begin_shutdown_all()` is idempotent, and `remove_scope`/`scope`/`scopes`/`is_drained` remain usable while draining.
  - **Internal Dekker `SeqCst` Ordering Fix & `Node::is_drained(&self) -> bool`:**
    - **Upgrade `CloseableSemaphore::in_use()` (`crates/confluence-core/src/runtime/sync.rs:79`) from `Ordering::Acquire` to `Ordering::SeqCst`:** In the C++11/Rust memory model, Dekker store-load ordering across two distinct atomics (`closed` and `in_use`) holds **only** when all four participating operations join the single total `SeqCst` order (`close()`'s `closed.store(true, SeqCst)` + `in_use()`'s `in_use.load(SeqCst)` vs. `try_acquire()`/`acquire()`'s `in_use.fetch_add(1, SeqCst)` + `closed.load(SeqCst)` at `runtime/sync.rs:63, 79, 103-104, 150-151`). With `Ordering::Acquire`, a weakly ordered CPU (e.g., ARM64/POWER) is formally permitted to observe `in_use == 0` after `close()` while a racing `try_acquire()` observes `closed == false` and hands out a permit. Upgrading `CloseableSemaphore::in_use()` to `Ordering::SeqCst` closes this Dekker ordering defect for both `Node::is_drained()` and `ScopeCore::is_drained()` (`engine/context.rs:620-624`).
    - **Add internal `NodePendingGate::in_use(&self) -> usize`** (`crates/confluence-core/src/engine/context.rs:99-148`) delegating directly to `self.sem.in_use()` (`Ordering::SeqCst`).
    - **`Node::is_drained(&self) -> bool`** checks `self.pending.in_use() == 0` (`SeqCst` fast path), then acquires Level 1 `self.membership` and verifies `membership.scopes.values().all(|scope| scope.is_drained()) && self.pending.in_use() == 0`. Because `ScopeInstance::is_drained()` and `NodePendingGate::in_use()` are 100% lock-free atomic loads (`engine/context.rs:620-624`, `runtime/sync.rs:78-80`), this executes with **zero nested locks and zero heap allocations**. Matching `ScopeInstance::is_drained()` (Spec §6.8), it verifies pending setups, active sessions, and destination bridges—not idle open `DatagramPort` links or already-unmounted scopes.

- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):** Unchanged. No new `CoreError` variants or wire error codes. Outbound dials against an unregistered carrier fail with existing `CoreError::Unpublished` (`FailureClass::DestinationPolicy`, `is_retryable() == false`). Endpoint revocation uses existing `CoreError::Unpublished` (active leases) and `CoreError::Revoked` (TOCTOU racing setups), identical to `Revocation::Endpoint`. `Node::add_scope` after `Node::begin_shutdown_all` fails with existing `CoreError::Closed` (`FailureClass::LocalInvalid`, `is_retryable() == false`).
- **Object Safety / Zero-Cost Composition / Feature Gating:** All added methods are inherent methods on concrete facade structs (`ScopeInstance`, `Node`). Zero impact on trait object safety, zero-cost Seam 1 carrier composition, or `serde` feature gating.
- **Semver & Breaking-Change Discipline:** 100% additive (minor semver). Zero breaking changes to any existing signature, trait, or existing `Node::close_admission()` / `Node::add_scope()` behavior prior to `begin_shutdown_all()`.

---

## 3. Generality Test

Every sub-proposal serves multiple independent third-party outer-crate archetypes:

### Sub-Proposal 3A — Outbound Carrier Unregistration

1. **Archetype 1 — Hot-Pluggable Network Interface / Socket Manager:**
   - *Use case:* A multi-homed daemon or mobile client monitors OS network interfaces (Wi-Fi, cellular, WireGuard underlay, IPv4/IPv6 sockets) and binds one outbound carrier per active interface or address family.
   - *How it uses the exact proposed API:* When an interface goes down or its socket must be rebound under the same logical channel name (`"udp-v6"`), the manager calls `scope.unregister_datagram_carrier("udp-v6")` (releasing Core's `Arc` so the old socket drops cleanly once draining sessions finish) and immediately calls `scope.register_datagram_carrier("udp-v6", rebound_carrier)`.
2. **Archetype 2 — Pluggable Link-Wrapper & Relay Transport Orchestrator:**
   - *Use case:* A dynamic transport manager hot-swaps link-layer security profiles (e.g., upgrading `"wan"` from a raw stream carrier to an `EncryptedStreamCarrier<C>` with a different concrete Rust type) or mounts/unmounts ephemeral passive-relay carriers (`"relay-eu-1"`) as relay memberships come and go.
   - *How it uses the exact proposed API:* On carrier decommission or upgrade, the orchestrator calls `scope.unregister_stream_carrier(name)` / `scope.unregister_datagram_carrier(name)` to reclaim the name and drop the old carrier's `Arc` (and its background relay presence task) without restarting the `ScopeInstance` or interrupting unrelated endpoints/transits.

### Sub-Proposal 3B — `ScopeInstance::revoke_endpoint` & `ScopeInstance::is_vetoed`

1. **Archetype 1 — Host-Local Administration & Emergency Incident-Response Controller:**
   - *Use case:* A local management CLI/daemon embeds a `ScopeInstance` running with an external third-party OIDC/capability `Authorizer` (composed via `IntersectAuthorizer`). During credential rotation or incident response on a published local database endpoint `"pg-primary"`, the host admin needs to sever all existing sessions immediately while keeping `"pg-primary"` published so callers with freshly rotated credentials can reconnect without downtime, and display whether specific peers are currently locally vetoed.
   - *How it uses the exact proposed API:* Calls `scope.revoke_endpoint("pg-primary")` synchronously (zero unpublish outage, zero dependency on external `Authorizer` revocation channels) and `scope.is_vetoed(peer)` to render authoritative local veto status.
2. **Archetype 2 — Seam 2 Path-Probing / Failover Controller & Seam 4 Application Middleware:**
   - *Use case:* A third-party Seam 2 proactive path racer/prober receives `WeakScope` and periodically stages probes to candidate peers; separately, a Seam 4 local service bridge exposes an operator status endpoint.
   - *How it uses the exact proposed API:* Before invoking a side-effecting dial—where `is_vetoed(peer)` (`engine/origin.rs:641-656, 848-863`) short-circuits with `CoreError::Revoked` prior to `session_permit`, `CredentialProvider`, and network I/O, yet still invokes `PathSource::resolve_path`, reports `PathOutcome::Failed(Revoked)`, and increments setup attempt/failure metrics—the prober calls `scope.is_vetoed(peer)` to skip locally vetoed peers cleanly; when a local backend restarts and must force all clients to re-open cleanly without unpublishing, the Seam 4 adapter calls `scope.revoke_endpoint(ep_name)`.

### Sub-Proposal 3C — `Node` Scope Lookup/Enumeration & Aggregate Shutdown/Drain

1. **Archetype 1 — Reusable Multi-Scope Observability & Telemetry Exporter Crate:**
   - *Use case:* A generic third-party metrics crate (e.g., Prometheus/OpenTelemetry bridge) accepts only `Arc<Node>` and scrapes both `NodeStats` and per-scope `ScopeStats` labeled by `ScopeKid` across dynamically mounted and unmounted scopes.
   - *How it uses the exact proposed API:* On each scrape interval, calls `node.scopes()` to obtain a consistent point-in-time snapshot of all mounted scopes and aggregates `scope.scope_kid()` + `scope.stats()`, or calls `node.scope(kid)` for targeted per-scope inspection endpoints.
2. **Archetype 2 — Multi-Tenant Runtime Supervisor & Graceful-Shutdown Coordinator:**
   - *Use case:* An embedding host (or generic daemon lifecycle crate) mounts tenant scopes dynamically onto a shared `Node` and handles OS `SIGTERM` / container drain signals with a bounded grace period.
   - *How it uses the exact proposed API:* On shutdown signal, stops outer listeners, invokes `node.begin_shutdown_all()` (closing shared node ingress, atomically rejecting any concurrent tenant `add_scope` with `CoreError::Closed`, and initiating `ST_FIN` / clean close across every mounted scope), and polls `node.is_drained()` (verifying via `SeqCst` Dekker synchronization that both pre-demux node pending permits and all mounted scopes' sessions/bridges have finished) against its outer shutdown deadline before dropping the `Node`.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 3 (Pure, Composable, Locally Private Channels):* `unregister_*_carrier` preserves strict default-deny forwarding separation: outbound carrier unregistration touches only `TrustState::{stream_carriers, datagram_carriers}` and never affects `StaticTransit` / `DynamicTransit` or inbound forwarding tables.
  - *Invariant 8 (Symmetric Fail-Closed Auth & Host Sovereignty):* `revoke_endpoint` and `is_vetoed` strengthen Host Sovereignty by surfacing local-host revocation and veto inspection directly on `ScopeInstance`, keeping the local host independent of external `Authorizer` channels. TOCTOU epoch guarantees (`AuthEpochTable`) are preserved verbatim.
  - *Invariant 10 (Zero Default Endpoints & Unlinkable Rootless Scopes):* All added methods are strictly local host-boundary APIs (Three-Way Control Split plane 3). Zero network endpoints are exposed; scopes remain unlinkable on the wire (`Node::scope` / `Node::scopes` are strictly local in-process host introspection).
  - All other invariants (1, 2, 4, 5, 6, 7, 9) are completely untouched.

- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Introduces zero application/L3/L4 parsing, zero QoS algorithms, zero passive-relay presence protocols, zero cross-plane conversion/fragmentation, zero multiplexing, zero routing/discovery/failover, zero credential issuance, and zero privileged OS or global topology assumptions. `Node::begin_shutdown_all()` imposes no hard drain timeout (preserving Spec §6.8's rule that drain timeout policy belongs to the embedding host).

- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`). Touches no secret key material or credentials; `ScopeKeypair` and `Credential` zeroization is unchanged.

- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Every proposed method is synchronous and runtime-independent; adds zero executor dependencies, zero timers, and zero spawned tasks.

- **Hot-Path Allocation, Lock Hierarchy, Memory Ordering & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - **Zero hot-path impact:** None of the added methods execute on the pre-DH `ScopeKid`/`mac1` filter path or steady-state Datagram/Stream data paths; zero-allocation hot paths are 100% untouched. Upgrading `CloseableSemaphore::in_use()` (`runtime/sync.rs:79`) from `Acquire` to `SeqCst` affects only drain polling and `PendingPermit::drop` hysteresis (off the steady-state `DG_DATA`/Stream hot path).
  - **Lock hierarchy & concurrency audit:**
    - `unregister_*_carrier`: acquires Level 3 `PublishRegistry::state` write lock, removes `Arc`, **releases lock before dropping `Arc`** -> zero lock inversion, zero reentrant `Drop` deadlock.
    - `revoke_endpoint`: existing `PublishRegistry::revoke_endpoint` (`Level 3 TrustState write -> Level 4 RevocationIndex::detach_key`, releases all locks before `notify_revoked`).
    - `is_vetoed`: Level 3 `PublishRegistry::state` read lock only (leaf check).
    - `Node::scope` / `Node::scopes`: Level 1 `Node::membership` lock only (clones `Arc`s and releases immediately).
    - `Node::begin_shutdown_all` & `Node::add_scope`: `begin_shutdown_all` calls lock-free `self.close_admission()`, acquires Level 1 `Node::membership` to set `shutting_down = true` and snapshot `Vec<Arc<ScopeInstance>>`, **releases Level 1 lock**, then invokes `scope.begin_shutdown()` on each snapshotted scope -> zero lock nesting between `Node::membership` and `ScopeCore` internals, and strict linearizability against `Node::add_scope` (which checks `shutting_down` under Level 1 `Node::membership` and atomically returns `Err(CoreError::Closed)` before claiming `MountClaimGuard` or acquiring Level 1.5 `PortSlot::state`). `Node::close_admission()` remains untouched.
    - `Node::is_drained`: checks lock-free `NodePendingGate::in_use()` (`Ordering::SeqCst`), acquires Level 1 `Node::membership`, checks lock-free `ScopeInstance::is_drained()` (whose `pending.in_use()` and `sessions.in_use()` now also use `Ordering::SeqCst`) on each mounted scope and `NodePendingGate::in_use() == 0` -> zero nested locks, zero allocations, and formally sound four-way `SeqCst` Dekker synchronization against `close()` / `try_acquire()` / `acquire()`.
  - **Safe logging:** Emits no new log events and logs no secrets, credentials, or untrusted strings.

- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - 100% byte-for-byte v1 wire compatible; zero wire framing, opcode, crypto, or error-code changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** Every method (`ScopeInstance::{unregister_stream_carrier, unregister_datagram_carrier, revoke_endpoint, is_vetoed}` and `Node::{scope, scopes, begin_shutdown_all, is_drained}`) is a normal `pub` method on core public facade types re-exported at the crate root (`confluence_core::{ScopeInstance, Node}`).
- **Zero Hidden Hooks:** Requires zero `#[doc(hidden)]` items, zero private callbacks, zero consumer-specific branching, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** All preconditions, concurrency guarantees, active-session drain semantics, `StaticTransit`/`DynamicTransit` independence, `Node::begin_shutdown_all()`'s atomic `CoreError::Closed` rejection of subsequent/concurrent `Node::add_scope()` calls (and distinction from `Node::close_admission()`), and `Node::is_drained()`'s scope and `SeqCst` Dekker drain guarantees are fully expressible in rustdoc and `docs/outer-crate-dev-guide.md` with zero hidden call-ordering traps.

---

## 6. Why Not an Outer Crate

### Sub-Proposal 3A — Outbound Carrier Unregistration

1. **Workaround A — Outer Swappable Wrapper Carrier (`RwLock<Option<Box<dyn CustomCarrier>>>`):**
   - *Attempted design:* Register a permanent wrapper carrier under each name whose inner carrier can be swapped to `None` or a new implementation via an outer mutex/RwLock.
   - *Concrete failure (composability / correctness / resource safety):*
     1. **Breaks Seam 1 static composition:** `StreamCarrier` and `DatagramCarrier` use RPITIT and associated types (`type Stream`, `type Link`) and are intentionally **not dyn-safe**. To swap arbitrary concrete carrier types (e.g., `UdpCarrier` -> `EncryptedCarrier<UdpCarrier>`), the outer crate must reinvent Core's private `ErasedStreamCarrier` / `ErasedDatagramCarrier` layer, paying double dynamic dispatch and extra future boxing on every dial.
     2. **Breaks error classification & leaks credential fetches:** When the wrapper is disabled (`None`), `stage_*_inner` still finds the carrier in `TrustState` and calls `carrier.caps().mtu()` *before* `fetch_initial_credentials` (`engine/origin.rs:649-656, 856-863`). Returning `mtu = 0` misclassifies an unregistered carrier as `CoreError::MtuTooSmall(0)` (`FailureClass::PathFailure`) instead of `CoreError::Unpublished` (`FailureClass::DestinationPolicy`); returning a high dummy MTU wastes a full `CredentialProvider::credential` call (potentially hitting an external token broker) before failing in `dial_stream`/`open_link`.
     3. **Unbounded memory leak for dynamic names:** Any dynamically named carrier (`"iface-42"`, `"relay-us-east-7"`) registered and later retired leaves a permanent tombstone `HashMap` entry inside `PublishRegistry::state` that can never be reclaimed for the lifetime of the `ScopeInstance`.

2. **Workaround B — Recreate `ScopeInstance` on Every Carrier Change:**
   - *Attempted design:* Build a new `ScopeInstance` with the same `ScopeKeypair`, re-register remaining carriers, re-publish all endpoints/transits, and swap it onto `Node`.
   - *Concrete failure (correctness / availability):* `Node::add_scope` rejects duplicate `ScopeKid`/`PublicKey` (`AlreadyPublished`), so the old scope must be unmounted first—severing all active sessions, creating an availability outage for unrelated endpoints/transits, flushing `SetupReplay` / flood-cookie state, and breaking live `PublishGuard`s held by independent subsystems.

### Sub-Proposal 3B — `ScopeInstance::revoke_endpoint` & `ScopeInstance::is_vetoed`

1. **Workaround A (for `revoke_endpoint`) — Drop `PublishGuard` and Immediately Re-Publish:**
   - *Attempted design:* Drop the endpoint's `PublishGuard` to revoke active sessions, then call `publish_*_endpoint` again with the same name and handler.
   - *Concrete failure (correctness / composability):* Between removal and re-insertion in `TrustState::endpoints`, concurrent legitimate dials fail spuriously with `CoreError::Unpublished` (`FailureClass::DestinationPolicy`, halting failover routers). Furthermore, an administration component holding `&ScopeInstance` often does not own the `PublishGuard` or handler `Arc` owned by a separate Seam 4 endpoint module.

2. **Workaround B (for `revoke_endpoint`) — Emit `Revocation::Endpoint(name)` via `Authorizer::revocation_streams()`:**
   - *Attempted design:* Attach a synthetic `RevocationSender` to a custom wrapper `Authorizer` at `ScopeBuilder::build()` time and send `Revocation::Endpoint(name)`.
   - *Concrete failure (composability / security TOCTOU / blast radius):*
     1. Breaks composability with arbitrary third-party `Authorizer`s unless every host wraps every `Authorizer` solely to tunnel host-local administration through Seam 3B.
     2. `RevocationSender::send` is **asynchronous** (processed by `spawn_revocation_listener` in `engine/context.rs:695-757`), so `send()` returns *before* `AuthEpochTable::bump_endpoint` executes—leaving a TOCTOU window where in-flight setups still commit after the host admin believes revocation completed.
     3. Under burst load on the bounded broadcast channel, `RevocationRecvError::Lagged` triggers fail-closed `revoke_all(true)`, unnecessarily terminating every unrelated endpoint and transit session across the entire scope.

3. **Workaround C (for `is_vetoed`) — External Mirror `RwLock<HashSet<PublicKey>>`:**
   - *Attempted design:* Maintain a sidecar `HashSet<PublicKey>` updated alongside every `revoke_peer` / `unrevoke_peer` call.
   - *Concrete failure (composability / consistency):*
     1. Independent third-party crates receiving `Arc<ScopeInstance>` / `WeakScope` cannot access another crate's private sidecar map.
     2. Concurrent `revoke_peer(pk)` and `unrevoke_peer(pk)` calls without a global external lock wrapping `ScopeInstance` suffer ABA ordering races between Core's `RwLock<TrustState>` and the outer map, causing permanent split-brain divergence from Core's authoritative veto set.

### Sub-Proposal 3C — `Node` Scope Lookup/Enumeration & Aggregate Shutdown/Drain

1. **Workaround A — Parallel Outer `Mutex<HashMap<ScopeKid, Arc<ScopeInstance>>>` Wrapper Around `Node`:**
   - *Attempted design:* Track mounted scopes in an external map alongside `Node`, iterate it to call `scope.begin_shutdown()`, and poll `scope.is_drained()` on each entry plus `node.stats().pending_setups == 0`.
   - *Concrete failure (correctness / composability):*
     1. **Unsynchronized node-level drain check (correctness race):** `NodeStats::pending_setups` uses `Ordering::Relaxed` (`stats.rs:494`) rather than the four-way `Ordering::SeqCst` Dekker synchronization of `NodePendingGate::in_use()` (`CloseableSemaphore::in_use()`, `runtime/sync.rs:62-80, 103-105, 150-151`) against `Node::close_admission()`, and checking only `ScopeInstance::is_drained()` misses pre-demux streams holding `NodePendingPermit` completely.
     2. **Broken cross-crate composability:** Any reusable outer crate (telemetry exporter, shutdown coordinator, admin tool) taking `Arc<Node>` cannot see an application-private wrapper map; every host would have to invent a bespoke container type instead of composing on `confluence_core::Node`.
     3. **Split-brain & shutdown-vs-mount races:** Concurrent `add_scope` / `remove_scope` calls, failed mounts (`Busy` / `AlreadyPublished`), or another `Arc<Node>` holder calling `node.add_scope(new_scope)` concurrently with an outer shutdown loop can desynchronize an external shadow map or leave a newly mounted scope running un-shutdown unless the host hides `Node` behind a bespoke lock wrapper.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (in `crates/confluence-core/`):**
  - *3A — Carrier unregistration:*
    - `unregister_stream_carrier` / `unregister_datagram_carrier` return `true` when present, `false` when absent or given invalid/empty/`>255`-byte names, and are idempotent on repeat calls.
    - Subsequent dials fail with `CoreError::Unpublished` *before* invoking `CredentialProvider::credential` (verify 0 credential calls).
    - Re-registering the exact same name with a different concrete carrier type succeeds immediately and subsequent dials route to the new carrier.
    - Already-established Stream and Datagram sessions continue exchanging payloads after carrier unregistration, and drop the old carrier's `Arc` (verified via `Arc::strong_count` / drop counter) once unregistered and all active sessions close.
    - Published `StaticTransit` and `DynamicTransit` handlers sharing the same underlying `Arc<C>` remain unaffected by outbound carrier unregistration.
  - *3B — `revoke_endpoint` & `is_vetoed`:*
    - `scope.revoke_endpoint("ep")` immediately terminates active Stream and Datagram sessions on `"ep"` with `CoreError::Unpublished`, increments `ScopeStats::revocations_endpoint_total`, aborts racing in-flight `Authorizer::authorize` setups via TOCTOU epoch check with `CoreError::Revoked`, leaves other endpoints unaffected, and keeps `"ep"` published so a fresh dial immediately succeeds.
    - `scope.is_vetoed(pk)` returns `false` initially, `true` after `revoke_peer(pk)`, `false` after `unrevoke_peer(pk)`, and remains `false` after an authorizer emits `Revocation::Peer(pk)`.
  - *3C — `Node` scope lookup & coordinated shutdown/drain:*
    - `node.scope(kid)` returns `Some(Arc<ScopeInstance>)` (pointer-equal) while mounted and `None` before `add_scope` or after `remove_scope`.
    - `node.scopes()` reflects dynamic `add_scope` / `remove_scope` updates accurately.
    - `node.begin_shutdown_all()` sets `node.stats().accepting == false`, causes `accept_stream` and `attach_datagram` to return `CoreError::Closed`, initiates `ST_FIN` on active Stream sessions and clean close on active Datagram sessions and Transits across all mounted scopes, and is idempotent.
    - `node.add_scope(scope)` after `node.begin_shutdown_all()` atomically returns `Err(CoreError::Closed)` without claiming `scope` (confirm `scope` can still be mounted onto a fresh `Node` afterward), while calling `node.close_admission()` alone does **not** prevent `node.add_scope(scope)` (100% backward compatibility).
    - `node.is_drained()` returns `false` while a pre-demux inbound TCP stream holds a `NodePendingPermit` (even when all mounted scopes individually report `scope.is_drained() == true`), returns `false` while any mounted scope has active sessions/bridges, and transitions to `true` only once both `Node::pending` (`NodePendingGate::in_use() == 0` with `SeqCst`) and every mounted scope drain completely.
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - *Reentrant drop deadlock test (3A):* Register a carrier whose `Drop` implementation calls back into the same `ScopeInstance` (unregistering a sibling carrier and dropping a `PublishGuard`) and confirm `unregister_*_carrier` never deadlocks.
  - *Multi-threaded `begin_shutdown_all` vs. `add_scope` linearization race test (3C):* Across real OS threads synchronized by `std::sync::Barrier` over repeated iterations, race `node.begin_shutdown_all()` against concurrent `node.add_scope(scope)` calls and assert exact Option A linearizability: for every racing scope, **either** `add_scope` returns `Ok(())` AND `scope` has shutdown initiated (`!scope.stats().accepting`), **or** `add_scope` returns `Err(CoreError::Closed)` AND `node.scope(scope.scope_kid()).is_none()` (zero mounted scopes ever escape shutdown, and zero deadlocks).
  - *Multi-threaded `CloseableSemaphore` / `Node::is_drained` Dekker stress test (3C):* Race `close()` + `in_use()` (`Ordering::SeqCst`) against `try_acquire()` across real OS threads (and `Node::begin_shutdown_all()` + `Node::is_drained()` against `Node::accept_stream()`) to confirm that once `is_drained()` observes `true` after shutdown begins, no racing permit acquisition can still succeed.
  - *Concurrent shutdown + membership stress test (3C):* Race `begin_shutdown_all`, `is_drained`, `scope`, `scopes`, `add_scope`, and `remove_scope` across OS threads to confirm zero deadlocks or lock-order inversions.
  - *Zero-allocation hot-path verification:* Confirm existing `tests/primitives.rs` counting-allocator suites (pre-DH `mac1` drop and steady-state Datagram seal/forward/open) remain strictly 0-alloc.
- **v1 Wire-Compatibility Verification:**
  - Confirm all existing v1 wire, Stream, Datagram, auth, and multi-scope conformance test suites pass unmodified.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.1, §6.3, §7.4, and remove resolved items from §8).
  - [x] Update `docs/core-spec.md` §6.8 / §7.5 / §8.2 notes if helpful to document `Node::begin_shutdown_all`, `Node::is_drained`, and `ScopeInstance::revoke_endpoint` parity (zero wire changes).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (Historical)

- **Review Round:** `Round 1`
- **Reviewer Verdict:** `REVISE` *(Sub-Proposals 3A: `APPROVE`; 3B: `APPROVE`; 3C: `REVISE`)*
- **Context Isolation Attestation:** `Verified — isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and this PR document.`

#### Round 1 Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` (3A/3B/3C) | Concrete structural walls confirmed in Core; minor precision note on `is_vetoed` short-circuit path in `engine/origin.rs:641-656, 848-863`. |
| 2 | Minimal Public API Diff | `PASS` (3A/3B) / `CONCERN` (3C) | 3C left `Node::begin_shutdown_all()` racing with concurrent `Node::add_scope()` as an undocumented caller convention instead of atomic `CoreError::Closed` rejection, and referenced `Acquire` instead of specifying `CloseableSemaphore::in_use()` `SeqCst` upgrade + `NodePendingGate::in_use()`. |
| 3 | Generality Test | `PASS` (3A/3B/3C) | Independent third-party archetypes verified across all three sub-proposals; minor prose precision fix in 3B §3 line 178 (`is_vetoed` short-circuits before `session_permit` / `CredentialProvider` / network I/O, while still invoking `PathSource::resolve_path`, `PathOutcome::Failed(Revoked)`, and setup metrics). |
| 4 | Core Invariant & Spec Audit | `PASS` (3A/3B) / `CONCERN` (3C) | 3C Dekker synchronization defect: `CloseableSemaphore::in_use()` (`runtime/sync.rs:79`) used `Ordering::Acquire` rather than `Ordering::SeqCst`, which does not formally join the four-way `SeqCst` Dekker pair with `close()` / `try_acquire()`. |
| 5 | Zero-Privilege Check | `PASS` (3A/3B) / `CONCERN` (3C) | 3C relied on an implicit caller rule not to call `add_scope` after `begin_shutdown_all` rather than enforcing `CoreError::Closed` atomically under `Node::membership`. |
| 6 | Why Not an Outer Crate | `PASS` (3A/3B/3C) | Outer workarounds soundly refuted across 3A, 3B, and 3C. |

#### Round 1 Required Revisions (All Resolved in Round 2)

1. **[Resolved in Round 2 — 3C Option A]:** Store `shutting_down: bool` inside Level 1 `Node::membership` (`NodeMembership { scopes, shutting_down }`); have `Node::begin_shutdown_all()` call `self.close_admission()`, set `shutting_down = true` and snapshot scopes under `self.membership`, release the lock, and call `scope.begin_shutdown()` on each snapshotted scope; have `Node::add_scope()` check `shutting_down` under `self.membership` and atomically return `Err(CoreError::Closed)` while leaving `Node::close_admission()` unchanged for 100% backward compatibility. Updated §1, §2, §4, §5, §6, and added unit + multi-threaded linearization race tests.
2. **[Resolved in Round 2 — 3C Dekker `SeqCst`]:** Explicitly specified upgrading `CloseableSemaphore::in_use()` (`crates/confluence-core/src/runtime/sync.rs:79`) from `Ordering::Acquire` to `Ordering::SeqCst` and adding internal `NodePendingGate::in_use(&self) -> usize` (`crates/confluence-core/src/engine/context.rs:99-148`). Updated §1, §2, §4, §6, and added Dekker stress test coverage.
3. **[Resolved in Round 2 — 3B minor prose clarification]:** Updated §1 and §3 (formerly line 178) to state accurately per `engine/origin.rs:641-656, 848-863` that `is_vetoed(peer)` short-circuits with `CoreError::Revoked` prior to `session_permit`, `CredentialProvider`, and network I/O, while still invoking `PathSource::resolve_path`, reporting `PathOutcome::Failed(Revoked)`, and incrementing setup attempt/failure metrics.

---

### Round 2 (Final)

- **Review Round:** `Round 2`
- **Reviewer Verdict:** `APPROVE` *(Sub-Proposals 3A: `APPROVE`; 3B: `APPROVE`; 3C: `APPROVE`; 6/6 `PASS`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0003-scope-node-lifecycle-management.md.`

#### Round 2 Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | All three Layer 5 lifecycle/trust walls (3A carrier unregistration, 3B endpoint revocation & veto inspection, 3C `Node` inspection & coordinated shutdown/draining) confirmed; 3B `is_vetoed` short-circuit path verified accurate. |
| 2 | Minimal Public API Diff | `PASS` | Strictly additive facade methods across 3A/3B/3C; 3C Option A (`shutting_down` inside Level 1 `Node::membership`, atomic `CoreError::Closed` from `add_scope`, backward-compatible `close_admission`) and `CloseableSemaphore::in_use()` `SeqCst` + `NodePendingGate::in_use()` cleanly specified. |
| 3 | Generality Test | `PASS` | Independent consumer-agnostic archetypes verified across 3A, 3B, and 3C; 3B prose clarification resolved. |
| 4 | Core Invariant & Spec Audit | `PASS` | Four-way `SeqCst` Dekker synchronization pair (`close()` / `try_acquire()` / `acquire()` / `in_use()`), lock-order discipline (release Level 1 before scope shutdown and carrier drops), zero-alloc hot paths, and v1 wire compatibility verified. |
| 5 | Zero-Privilege Check | `PASS` | Clean public facade methods enforcing `add_scope` rejection atomically inside Core with zero hidden hooks or caller-enforced race conventions. |
| 6 | Why Not an Outer Crate | `PASS` | Outer-crate workarounds soundly refuted across 3A, 3B, and 3C, with strong multi-threaded linearization and Dekker stress tests planned. |

### Required Revisions / Rejection Rationale

- None — approved as written (3A/3B/3C all `APPROVE`; 6/6 `PASS`).
- **Non-blocking implementation note:** Ensure `Node::is_drained()` rustdoc clearly distinguishes the boundary between `Node::close_admission()` (which closes ingress admission without shutting down mounted scopes or blocking `add_scope`) and `Node::begin_shutdown_all()` (which initiates coordinated shutdown across all mounted scopes and atomically rejects subsequent `add_scope` calls with `CoreError::Closed`).

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/host/{scope,node}.rs`, `src/trust/registry.rs`, `src/engine/context.rs`, `src/runtime/sync.rs`, `tests/{conformance_trust_node,primitives}.rs` — outbound carrier unregistration, local endpoint revocation/veto inspection, `Node` membership & coordinated shutdown/draining, concurrency & zero-alloc proofs).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
