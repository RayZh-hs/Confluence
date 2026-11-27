# PR-0009: Verifier Session/Publication Auth Context, Dynamic Revocation Registration, and SessionAuth Target Exposure

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0009` |
| **Title** | `Verifier Session/Publication Auth Context, Dynamic Revocation Registration, and SessionAuth Target Exposure` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Seam 3B (#12a: AuthRequest session & publication context; #12b: post-build revocation stream registration) and Seam 4 (#15a: verified target exposure on SessionAuth for endpoint/transit handlers)` |
| **Breaking Change?** | `Yes — #12a only (major semver on AuthRequest struct-literal construction / exhaustive destructuring; #12b and #15a are strictly additive — see Section 2 migration guidance)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below stands completely on its own.
>
> **Independent Sub-Proposal Structure & Round-2 Revision Note:** This PR groups three closely related verifier-boundary gaps (`#12a`, `#12b`, `#15a`) across Seam 3B and Seam 4. Every section separates `#12a`, `#12b`, and `#15a` explicitly so the reviewer can score and verdict each sub-proposal independently. In Round 1, Sub-Proposal C (`#15a`) received **`APPROVE`** (kept intact below) and the exclusion of verifier `scope_kid` was confirmed correct; Sub-Proposals A (`#12a`) and B (`#12b`) received **`REVISE`** with five targeted fixes, all resolved in this Round-2 revision (see `## Review Record`).

---

## 1. Exact Seam Failure

### Sub-Proposal A (`#12a`) — `AuthRequest` Session & Publication Context

- **Affected Seam(s):** `Seam 3B: Authorizer/Lease` (with read-only correlation into `Seam 4: SessionAuth`)
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/auth.rs` (`AuthRequest<'a>`, `SessionAuth`)
  - `crates/confluence-core/src/types.rs` (`SessionId` [new], `PublicationId` [existing])
  - `crates/confluence-core/src/engine/admission.rs` (`admit_transit`, `admit_endpoint`, `AdmittedTransit`, `AdmittedEndpoint`)
  - `crates/confluence-core/src/trust/lease.rs` (`LeaseHandle`)
  - Renewal call sites in `src/engine/stream/{session,splice}.rs` and `src/engine/datagram/{session,transit}.rs`
- **Concrete Failure Mode:**
  Today `AuthRequest<'a>` (`src/seam/auth.rs` L84–93) exposes only:
  ```rust
  pub struct AuthRequest<'a> {
      pub peer: PublicKey,
      pub target: TargetRef<'a>,
      pub credential: &'a [u8],
      pub is_renewal: bool,
  }
  ```
  Two distinct hard architectural walls exist at this boundary:
  1. **Impossible per-session renewal correlation (`session_id` missing):**
     When a remote peer `A` establishes two or more concurrent sessions or transit circuits to the same `(peer, target)` (e.g., parallel streams to `"api"` or concurrent circuits through `"relay/eu"`), every subsequent in-band renewal (`is_renewal == true`) invoked from `stream/session.rs` L1473, `stream/splice.rs` L699, `datagram/session.rs` L725, or `datagram/transit.rs` L309 passes an `AuthRequest` containing **zero bits that distinguish Session 1 from Session 2** (credentials may be empty under `EmptyCredentials`, identical when reusing a bearer token across concurrent connections, or rotated to a new token that no longer matches setup).
     Because `LeaseHandle::renew_lease_with_max_ttl` (`src/trust/lease.rs` L176–190) unconditionally replaces `LeaseSnapshot.gate` on every renewal (`gate: None` removes the gate; returning a fresh `TrafficGate` resets all internal counters), any `Authorizer` managing **per-session stateful `TrafficGate`s** (such as cumulative per-session transfer quotas, sliding-window burst debt that must not reset on renewal, or live in-place rate updates for a specific session) or **per-session audit/lifecycle correlation** (pairing setup admission, $N$ renewals, Seam 4 handler activity, and `SessionGuard::drop`) hits a mathematical impossibility: it cannot identify which active session is renewing.
  2. **Impossible TOCTOU-free publication binding (`publication_id` missing):**
     Core already assigns every published Endpoint and Transit a globally unique monotonic `PublicationId` (`src/types.rs` L405, exported at crate root and returned by `PublishGuard::publication_id()` and `TransitRevoker::publication_id()`), resolves the exact matching publication inside `PublishRegistry::resolve_transit` (`admission.rs` L65) / `resolve_endpoint` (`admission.rs` L161) *before* calling `AuthGate::authorize`, and pins the resulting `LeaseHandle` to `RevocationKey::Publication(pub_id)` for its entire lifetime. Yet `PublicationId` is never surfaced in any Seam 3B callback. When a scope hosts **coexisting exact and prefix transit publications** (explicitly permitted by Spec §7.4, e.g., prefix `"relay/"` + exact `"relay/vip"`) or dynamically replaces an endpoint/transit under the same name, an `Authorizer` keyed by `PublicationId` cannot know which publication instance Core matched without duplicating Core's 4-table longest-prefix matcher outside `PublishRegistry`'s lock—which still races concurrent `PublishGuard::drop` and re-publication.
  3. **Explicit Audit of Excluded Metadata (Transport/Underlay & Verifier `scope_kid`):**
     - **Underlay/transport metadata (remote IP/socket address, inbound carrier name, `LinkId`, `source_tag`):** **MUST NOT** be added to `AuthRequest`. Core is zero-OS/zero-socket (IPs and inbound carrier names do not exist in Core); `LinkId` is Datagram-only adjacent-link state; and `source_tag: [u8; 16]` (`seam/channel.rs` L469, L618) is strictly an **unauthenticated** adjacent-hop flood-cookie hint (`CookieProtector`, Spec §4.8) that identifies the previous hop rather than originator `A` on multi-hop paths. Exposing transport hints to `Authorizer` would directly violate `DESIGN.md` §3.5 (*"Every transport channel and intermediate hop is treated as untrusted infrastructure relied upon solely for liveness and bandwidth—never for confidentiality, integrity, or authorization"*) and Core Invariants #3 and #6.
     - **Verifier `scope_kid: ScopeKid`:** Explicitly audited and **excluded** under the strict seam-impossibility rubric (confirmed correct in Round-1 review). Unlike `CredentialRequest::verifier` (which varies per remote hop on one originator scope), a verifier `ScopeInstance` has exactly one immutable `ScopeKeypair` known to the caller *before* `ScopeInstance::builder(keypair, runtime).with_authorizer(...)`. Outer crates can bind `keypair.scope_kid()` into their `Authorizer` constructor with zero loss of composability or safety—and sharing one `Authorizer` instance across distinct scopes is actively hazardous when `revocation_streams()` is used (risking cross-scope revocation leakage against Invariant #10). Excluding `scope_kid` keeps `#12a` strictly limited to Core-owned dynamic state that outer crates cannot reconstruct.

### Sub-Proposal B (`#12b`) — Dynamic Post-Build Revocation Stream Registration

- **Affected Seam(s):** `Seam 3B: Authorizer/Lease` & Host Scope Administration (`ScopeInstance`)
- **Affected Core Surface:**
  - `crates/confluence-core/src/host/scope.rs` (`ScopeInstance`)
  - `crates/confluence-core/src/engine/context.rs` (`ScopeCore::new` L433–436, `spawn_revocation_listener` L695–757)
- **Concrete Failure Mode:**
  Currently `ScopeCore::new` (`src/engine/context.rs` L433–436) polls `authorizer.revocation_streams()` **exactly once** during `ScopeBuilder::build()`, handing the static `Vec<RevocationReceiver>` to `spawn_revocation_listener` (`context.rs` L695–757), whose `while !pending.is_empty()` loop exits once initial streams close with no intake queue or respawn path. Once `build()` returns `Arc<ScopeInstance>`, Core provides no way to attach additional `RevocationReceiver` streams.
  This creates two hard structural failures:
  1. **Bootstrap circularity for in-fabric revocation feeds (`DESIGN.md` §3.1):** `DESIGN.md` §3.1 explicitly places fabric coordination—including **revocation feeds**—outside Core as opt-in published endpoints (*"Fabric Coordination (Out-of-Core, Opt-In Endpoints): Optional peer discovery, route distribution, or revocation feeds run over ordinary published endpoints when configured"*). Publishing or dialing such an endpoint requires an already-built `Arc<ScopeInstance>`. An independent revocation-feed crate given `Arc<ScopeInstance>` cannot attach its `RevocationReceiver` to a scope configured with an arbitrary third-party `Authorizer` or `IntersectAuthorizer`.
  2. **Broken fail-closed lag semantics & task lifecycle on hot-reloaded `Authorizer`s:** Because `Authorizer` is fixed at `ScopeBuilder::build()`, outer crates implement runtime policy hot-swapping via interior mutability (swapping an inner `Arc<dyn Authorizer>`). When a newly swapped-in third-party `Authorizer` exposes new `revocation_streams()`, Core cannot ingest them directly. Funneling them through an outer forwarding task into a pre-built `RevocationSender` violates Spec §7.2's zero-intermediate-task principle, adds a second lossy buffer hop, **silently corrupts `revocation_lag_invalidations_total`** (Spec §7.5 & §9.3: the forwarder can only synthesize `Revocation::All`, which Core records under `revocations_scope_total` via `revoke_all(false)` instead of `revoke_all(true)`), and has no Core `alive_rx` notification to stop cleanly when `ScopeInstance` drops without leaking tasks or creating `Arc` cycles.

### Sub-Proposal C (`#15a`) — Core-Certified Target Exposure on `SessionAuth`

- **Affected Seam(s):** `Seam 4: Endpoints/Transits` (`SessionAuth` consumed by `StreamEndpointHandler`, `DatagramEndpointHandler`, `StreamTransitHandler`, `DatagramTransitHandler`, and downstream application middleware)
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/auth.rs` (`SessionAuth`)
  - `crates/confluence-core/src/trust/lease.rs` (`LeaseHandle`)
  - `crates/confluence-core/src/engine/admission.rs` (`admit_endpoint`, `admit_transit`)
  - Call sites in `src/engine/stream/serve.rs` L213, `src/engine/datagram/serve.rs` L214, `src/engine/stream/splice.rs` L101, `src/engine/datagram/inbound.rs` L257
- **Concrete Failure Mode:**
  `StreamEndpointHandler::open(&self, auth: SessionAuth)` (`src/seam/handler.rs` L15) and `DatagramEndpointHandler::open(&self, auth: SessionAuth)` (`handler.rs` L21) receive only `SessionAuth`, which currently exposes only `peer() -> PublicKey` and live `AuthExtensions` (`seam/auth.rs` L434–455). Meanwhile, `StreamTransitHandler::open(&self, target: &str, auth: SessionAuth)` and `DatagramTransitHandler::open(&self, target: &str, auth: SessionAuth)` receive only the stripped `subtarget` suffix for prefix publications, not the full matched transit name.
  Two composability walls follow:
  1. **Generic third-party Seam 4 `EndpointHandler` crates cannot dispatch or audit by matched endpoint name** without abandoning Core's `StreamEndpointHandler` / `DatagramEndpointHandler` traits for a custom trait (`open_named(name, auth)`), because a wrapper cannot inject the endpoint name into `SessionAuth` (whose fields and `WatchReceiver` are private).
  2. **Downstream Zero-Double-Auth App RBAC middleware (`DESIGN.md` §3.5) cannot verify the Core-certified target from `SessionAuth`:** When a shared application server or RBAC middleware receives `auth: SessionAuth` from multiple published endpoints (e.g., `"admin-rpc"` and `"public-rpc"`) or multiple transit prefixes (e.g., `"relay/eu/"` and `"relay/us/"`), `SessionAuth` cannot tell it which verified `TargetRef` (`Endpoint` vs. full `Transit`, name, and `Plane`) was authenticated in `Noise_IK` Message 1 and admitted by `Authorizer`—breaking confused-deputy protection unless Seam 3B (`Authorizer`) and Seam 4 (`EndpointHandler`) are tightly coupled through an ad-hoc private `AuthExtensions` type.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

#### Sub-Proposal A (`#12a`) — `SessionId`, `AuthRequest`, and `SessionAuth::session_id`

```rust
// --- crates/confluence-core/src/types.rs ---

/// Monotonic unique process-local identifier assigned to each inbound verifier session or
/// transit circuit admission, stable across initial setup and every in-band lease renewal.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SessionId(u64);

impl SessionId {
    /// Allocates the next monotonic non-zero `SessionId`.
    #[must_use]
    pub fn next() -> Self;

    /// Returns the raw 64-bit session identifier.
    #[must_use]
    pub const fn raw(self) -> u64;
}

// --- crates/confluence-core/src/lib.rs (crate-root re-export) ---
pub use crate::types::{
    Cid, Credential, Direction, LinkId, Plane, PublicationId, PublicKey, Role, ScopeKid,
    SessionId, TargetRef, ValidatedName,
};

// --- crates/confluence-core/src/seam/auth.rs ---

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
    ) -> Self;
}

// On SessionAuth (additive):
impl SessionAuth {
    /// Returns the process-local [`SessionId`] correlating this Seam 4 session/circuit with
    /// Seam 3B [`AuthRequest::session_id`], or `None` for standalone [`SessionAuth::new`] handles.
    #[must_use]
    pub const fn session_id(&self) -> Option<SessionId>;

    /// Attaches a [`SessionId`] to a standalone `SessionAuth` (for testing/standalone handlers).
    #[must_use]
    pub fn with_session_id(self, session_id: SessionId) -> Self;
}
```

*(Note on `SessionAuth::with_session_id` `const`-ness: `SessionAuth::session_id(&self)` remains `pub const fn` because it copies a `Copy` `Option<SessionId>` field through `&self`. `SessionAuth::with_session_id(self, session_id: SessionId) -> Self` is intentionally non-`const`—matching `with_target(self, target: TargetRef<'_>) -> Self`—because `SessionAuth` owns non-`Copy` `Drop` fields (`WatchReceiver<Arc<LeaseSnapshot>>`, `Option<OwnedTarget>`).)*

#### Sub-Proposal B (`#12b`) — Dynamic Post-Build Revocation Registration

```rust
// --- crates/confluence-core/src/host/scope.rs ---

impl ScopeInstance {
    /// Registers an additional live [`RevocationReceiver`] on this scope after build.
    ///
    /// Events received on `rx` are processed identically to streams returned by
    /// [`Authorizer::revocation_streams`] (Spec §7.5), including fail-closed
    /// [`RevocationRecvError::Lagged`] invalidation of all active scope leases,
    /// coexistence with build-time streams on the scope's single revocation listener,
    /// clean re-registration even after all earlier streams have closed, and
    /// automatic task cleanup when the scope drops or all streams close.
    pub fn add_revocation_stream(&self, rx: RevocationReceiver);
}
```

#### Sub-Proposal C (`#15a`) — Core-Certified Target on `SessionAuth`

```rust
// --- crates/confluence-core/src/seam/auth.rs ---

impl SessionAuth {
    /// Returns the Core-verified logical target (`Endpoint` or full unstripped `Transit` name
    /// and [`Plane`]) that this session or circuit was admitted for, or `None` for standalone
    /// handles created via [`SessionAuth::new`] without [`Self::with_target`].
    #[must_use]
    pub fn target(&self) -> Option<TargetRef<'_>>;

    /// Attaches a verified [`TargetRef`] to a standalone `SessionAuth` (for testing/standalone handlers).
    #[must_use]
    pub fn with_target(self, target: TargetRef<'_>) -> Self;
}
```

*(Note on `#15a` design choice: Exposing `SessionAuth::target(&self) -> Option<TargetRef<'_>>` is strictly preferred over changing `StreamEndpointHandler::open` and `DatagramEndpointHandler::open` to take an extra `endpoint: &str` parameter. It avoids a breaking change to both Seam 4 endpoint traits, delivers the exact same endpoint name and `Plane` directly inside `open(auth)` via `auth.target()`, also exposes the full unstripped transit name to `StreamTransitHandler`/`DatagramTransitHandler`, and makes Core-certified target verification available to downstream application code holding `SessionAuth`.)*

### Behavioral, Error & Semver Contract

- **Semantics:**
  - **`#12a` (`SessionId` & `PublicationId`):**
    - `SessionId::next()` allocates a strictly non-zero monotonic `u64` (skipping `0` on wraparound, matching `allocate_node_id()` in `src/host/node.rs` L29–36).
    - In `admit_endpoint` and `admit_transit` (`src/engine/admission.rs`), Core allocates one `session_id = SessionId::next()` after `Responder::authenticate` and publication resolution succeed, right before `AuthGate::authorize(...)`.
    - If setup fails (auth denial, TOCTOU epoch mismatch, replay `commit()` failure, `AwaitingConfirm` timeout, or handler refusal), that `session_id` is never reused; any `SessionGuard` returned before failure drops immediately on error return.
    - If setup succeeds, `session_id` and `resolved.pub_id` are stored immutably on the verifier's `LeaseHandle` (crate-internal). Every subsequent in-band renewal (`stream/session.rs`, `stream/splice.rs`, `datagram/session.rs`, `datagram/transit.rs`) reads `lease.session_id()` and `lease.publication_id()` and passes the identical values into `AuthRequest` (`is_renewal: true`).
    - Duplicate idempotent renewals (`id == applied`) still do not re-invoke `Authorizer` (Spec §6.7); retryable renewal failures (`Busy` / `Timeout`) re-invoke `Authorizer` on Origin retry with the identical `session_id`, `publication_id`, and `is_renewal: true`.
    - `AuthRequest::Debug` (`src/seam/auth.rs` L95–104) prints `peer`, `target`, `credential_len` (never raw `credential` bytes), `is_renewal`, `session_id`, and `publication_id`.
    - `SessionAuth::Debug` (`src/seam/auth.rs` L458–465) explicitly includes `peer`, `session_id` (`&self.session_id`), `target` (`&self.target()`), and `extensions` (`&self.extensions()`) — all safe diagnostic fields containing zero credentials or secret material.
    - `SessionAuth::session_id()` returns `Some(session_id)` for every Core-admitted Endpoint/Transit session and `None` for standalone `SessionAuth::new(...)` unless `.with_session_id(...)` is called.
  - **`#12b` (`ScopeInstance::add_revocation_stream`) — Single-Listener State Machine, Coexistence & Zero-Lost-Wakeup Proof:**
    - **Intake Hub Ownership (Zero `Arc<ScopeCore>` Cycles):** `ScopeCore` holds `rev_intake: Arc<RevocationIntakeHub>`, where:
      ```rust
      struct RevocationIntake {
          running: bool,
          queue: VecDeque<RevocationReceiver>,
      }
      struct RevocationIntakeHub {
          state: Mutex<RevocationIntake>,
          event: event_listener::Event,
      }
      ```
      `RevocationIntakeHub` holds no reference back to `ScopeCore`, so the listener task holds only `(weak: Weak<ScopeCore>, hub: Arc<RevocationIntakeHub>, alive_rx: WatchReceiver<()>, span)`—never holding a strong `Arc<ScopeCore>` across `.await` and allowing `EventListener` to borrow `&hub.event` cleanly without extending `ScopeCore`'s lifetime.
    - **Build-Time Initialization & Coexistence (`ScopeCore::new`):** `ScopeCore::new` polls `let rev_streams = authorizer.revocation_streams();` once and initializes `RevocationIntake { running: !rev_streams.is_empty(), queue: VecDeque::new() }`.
      - When `!rev_streams.is_empty()`: `running` is `true` from build time, and `ScopeCore::new` immediately spawns the **single** revocation listener seeded with `rev_streams` and `alive_rx` before returning `core`. Any later `add_revocation_stream` call sees `running == true`, enqueues into `hub.state.queue`, and wakes that same listener—guaranteeing single-listener coexistence (zero duplicate tasks) even when build-time streams remain completely quiet.
      - When `rev_streams.is_empty()`: `running` is `false` and no task is spawned at build time (zero idle task cost for scopes without revocations).
    - **Non-Blocking Synchronous Enqueue (`ScopeCore::add_revocation_stream`):**
      ```rust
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
      ```
      If multiple callers race while `running == false`, exactly one flips `running: false -> true` and spawns the single listener; concurrent callers see `running == true`, enqueue their streams, and notify; the newly spawned listener drains all queued streams on its first poll.
    - **Single-Listener Loop & Atomic All-Streams-Closed Respawn Transition:**
      Inside the single listener task (`let mut pending = FuturesUnordered::new();` seeded with `initial_streams`):
      1. **Phase 1 — Atomic Drain or Clean Exit:** Lock `hub.state` (leaf lock, never held across `.await`). Drain all queued `RevocationReceiver`s from `intake.queue` into `pending` (`pending.push(next_revocation(rx))`). If `pending.is_empty()` (meaning all active streams returned `Closed` AND `intake.queue` is empty under the *same* mutex lock), atomically set `intake.running = false;`, release `hub.state`, and immediately `break` out of the task. Otherwise release `hub.state`.
      2. **Phase 2 — Listen-Before-Check Registration:** Register `let intake_listener = hub.event.listen();` **strictly before** acquiring `hub.state` to check `!intake.queue.is_empty()`. If `queue` is non-empty, release lock, drop `intake_listener`, and `continue` to Phase 1 immediately (zero suspended wait).
      3. **Phase 3 — Stack-Pinned Three-Way Race (`race3`):** Race `(alive_rx.changed(), intake_listener, pending.next())` polled in priority order:
         - `alive_rx.changed()` resolves -> final `Arc<ScopeCore>` dropped (`alive_tx` dropped) -> `break` and exit cleanly.
         - `intake_listener` resolves -> new dynamic stream(s) arrived -> `continue` to Phase 1 to absorb and poll them immediately alongside any quiet build-time streams.
         - `pending.next()` yields `Some((res, rx))` -> upgrade `weak` (breaking if `None`), dispatch `Revocation::{Peer, Endpoint, Transit, All}` / `RevocationRecvError::Lagged(skipped)` -> `scope.registry.revoke_all(true)` (incrementing `revocation_lag_invalidations_total`) / `RevocationRecvError::Closed` (dropping `rx`) identically to Spec §7.5 (re-pushing `next_revocation(rx)` unless `Closed`), drop the upgraded `Arc<ScopeCore>`, and loop to Phase 1.
         - `pending.next()` yields `None` (last active stream closed) -> `continue` to Phase 1 so the atomic empty-queue check clears `running = false` and exits cleanly.
    - **Proof of Zero Fail-Open Lifecycle Gap & Zero Lost Wakeups:**
      1. *Exit-vs-Enqueue Atomicity (closing the all-streams-closed gap):* Because Phase 1 checks `pending.is_empty() && intake.queue.is_empty()` and sets `intake.running = false` under the same `hub.state` mutex that `add_revocation_stream` locks to push `rx` and read `intake.running`, any concurrent `add_revocation_stream(new_rx)` serializes strictly either **before** Phase 1's check (Phase 1 drains `new_rx`, sees `!pending.is_empty()`, keeps `running == true`, and continues polling) or **after** `running = false` (caller observes `running == false`, sets `running = true`, and spawns a fresh single listener that drains `new_rx`). After releasing the mutex on the exit branch, the exiting listener immediately `break`s without touching `hub` or `scope` again, guaranteeing at most one active listener at all times and zero idle task overhead when no streams remain open.
      2. *Listen-Before-Check (zero lost wakeups while running):* Let producer step `(P1)` be `{ lock(hub.state); queue.push_back(rx); unlock }` and `(P2)` be `hub.event.notify(usize::MAX)`. Let listener step `(L1)` be `hub.event.listen()`, `(L2)` be `{ lock(hub.state); check queue.is_empty(); unlock }`, and `(L3)` be polling `intake_listener` inside `race3`. Because `(P1)` and `(L2)` serialize on `hub.state`:
         - If `(P1)` happens-before `(L2)`: `(L2)` observes `!queue.is_empty()` and loops directly to Phase 1 without awaiting.
         - If `(L2)` happens-before `(P1)`: by program order `(L1) < (L2) < (P1) < (P2)`, so `hub.event.listen()` is registered strictly before `hub.event.notify(usize::MAX)`, guaranteeing `intake_listener` becomes ready and wakes `race3` immediately.
      3. *Shutdown, Draining & Pre-Buffered Events:* Works even after `begin_shutdown()` while active Stream sessions drain (waiting for peer `ST_FIN`); holds no `PendingPermit`, `SessionPermit`, or `BridgeGuard` so it never blocks `is_drained()`; exits deterministically when `ScopeCore` drops (`alive_tx` drop); and processes any events or `Lagged` buffered in `rx` prior to `add_revocation_stream(rx)` on the listener's next poll.
  - **`#15a` (`SessionAuth::target`):**
    - Verifier `LeaseHandle` stores an immutable `OwnedTarget` (`Arc<str>` + `Plane` + Endpoint/Transit discriminant) captured once during `admit_endpoint` / `admit_transit`.
    - `lease.session_auth()` clones the `Arc<str>` ($O(1)$, zero string copy, zero lock) into `SessionAuth`.
    - `SessionAuth::target(&self) -> Option<TargetRef<'_>>` is lock-free, $O(1)$, zero-allocation, and immutable across in-band renewals (cannot be overwritten or lost when `AuthExtensions` updates).
    - Returns `Some(TargetRef::Endpoint { name, plane })` on Destination endpoints and `Some(TargetRef::Transit { name, plane })` (the **full** requested transit name, matching `AuthRequest.target`) on Transits; returns `None` for standalone `SessionAuth::new(...)` unless `.with_target(...)` is called.
    - `SessionAuth::Debug` (`src/seam/auth.rs` L458–465) includes `target` (`&self.target()`) alongside `peer`, `session_id`, and `extensions` (zero secrets).
- **Error Taxonomy (`CoreError` / `FailureClass` / `is_retryable()`):** Unchanged across all three sub-proposals.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `Authorizer`, `StreamEndpointHandler`, `DatagramEndpointHandler`, `StreamTransitHandler`, and `DatagramTransitHandler` remain 100% dyn-safe with identical trait method signatures.
  - `SessionId` mirrors `PublicationId` (`Copy`, 8 bytes, no mandatory `serde` dependency).
  - Zero allocations added to any steady-state Stream or Datagram data path.
- **Semver & Breaking-Change Discipline:**
  - **`#12b` and `#15a`:** Strictly additive (zero breaking changes).
  - **`#12a`:** Breaking change (major semver / 0.x breaking bump) because `AuthRequest<'a>` previously had all public fields without `#[non_exhaustive]`.
    - *Justification:* `AuthRequest` is passed by value to `Authorizer::authorize`; extending it in place is the minimal, idiomatic Seam 3B surface, and adding `#[non_exhaustive]` simultaneously ensures any future context additions are strictly non-breaking.
    - *Migration Path:*
      1. `Authorizer::authorize` implementations that only read `req.peer`, `req.target`, `req.credential`, or `req.is_renewal` require **zero source changes**.
      2. Exhaustive destructuring `let AuthRequest { peer, target, credential, is_renewal } = req;` adds `..`.
      3. **Decorating / wrapper `Authorizer`s** that transform a field (e.g., stripping/normalizing `credential` or logging) before delegating MUST mutate a copy of the incoming request (`let mut fwd: AuthRequest<'_> = req; fwd.credential = ...; self.inner.authorize(fwd).await`) rather than calling `AuthRequest::new(...)`, so `session_id`, `publication_id`, and any future `#[non_exhaustive]` fields are preserved automatically without breaking session correlation or publication binding.
      4. **Unit tests and from-scratch synthetic callers** constructing an `AuthRequest` directly migrate from struct literals to `AuthRequest::new(peer, target, credential, is_renewal, SessionId::next(), PublicationId::next())`.

---

## 3. Generality Test

### Sub-Proposal A (`#12a`)

1. **Archetype 1 — Per-Session Stateful Quota & Dynamic Tier-Shaping `Authorizer`:**
   - *Use case:* A bandwidth/transfer-quota verifier enforcing a 500 MB cumulative transfer cap or burst-credit token bucket per session, while updating rate ceilings dynamically on in-band renewal as a peer's subscription tier changes.
   - *How it uses the exact proposed API:* On `is_renewal == false`, creates a per-session stateful `TrafficGate`, registers `Weak<SessionGate>` in a `HashMap<SessionId, Weak<SessionGate>>` keyed by `req.session_id`, and attaches a `SessionGuard` that removes `req.session_id` on drop. On `is_renewal == true`, looks up `req.session_id` (unambiguously even with 50 concurrent sessions from the same `peer` to the same `target`), updates its rate limit in place while preserving accumulated byte usage, and returns the same `Arc<dyn TrafficGate>` in the renewed `Lease`.
2. **Archetype 2 — Multi-Publication Dynamic Hosting & Enterprise SIEM Audit Verifier:**
   - *Use case:* A multi-component host publishing overlapping prefix/exact transits (`"relay/"` + `"relay/vip"`) and rolling endpoint replacements, paired with a zero-trust audit verifier logging admission, renewals, application actions, and teardown.
   - *How it uses the exact proposed API:* Components register per-publication ACLs keyed by `guard.publication_id()`; `Authorizer::authorize` looks up the exact publication rule via `req.publication_id` without racing `PublishRegistry`, logs `(req.session_id, req.publication_id, req.peer, req.target)` across setup and all renewals, and correlates with Seam 4 application logs via `auth.session_id()`.

### Sub-Proposal B (`#12b`)

1. **Archetype 1 — In-Fabric Revocation Feed Client (`DESIGN.md` §3.1 Coordination Endpoint):**
   - *Use case:* A gossip/CRL revocation subscriber that connects over an opt-in Confluence endpoint (or publishes a local revocation-push endpoint) *after* `ScopeBuilder::build()`, streaming peer/endpoint/transit revocations from a fabric authority into a locally hosted scope.
   - *How it uses the exact proposed API:* After `build()` creates `Arc<ScopeInstance>`, the feed crate creates `(tx, rx) = revocation_channel(cap)`, calls `scope.add_revocation_stream(rx)`, and publishes incoming revocation events into `tx`—composing cleanly with whatever `Authorizer` or `IntersectAuthorizer` the host configured at build time, and safely re-attaching a new channel if the feed reconnects after closing its prior sender.
2. **Archetype 2 — Hot-Reloadable Policy Container (`SwappableAuthorizer`):**
   - *Use case:* A daemon/embedded host that hot-reloads policy configuration (e.g., swapping from static allowlist to an external OIDC/SSO `Authorizer` or rotating policy plugins without restarting the `ScopeInstance` or dropping active sessions).
   - *How it uses the exact proposed API:* Holds `WeakScope` (`scope.downgrade()`). On hot-swap, builds the new `Arc<dyn Authorizer>`, installs it behind an atomic/RwLock slot, upgrades `WeakScope`, and passes every stream from `new_auth.revocation_streams()` straight into `scope.add_revocation_stream(rx)` with zero intermediate forwarding tasks, exact Core lag accounting, and seamless respawn even if all prior policy streams had already closed.

### Sub-Proposal C (`#15a`)

1. **Archetype 1 — Embedded Multi-Endpoint RPC / HTTP Application Server with Zero-Double-Auth RBAC:**
   - *Use case:* A single embedded RPC/HTTP server crate implementing `StreamEndpointHandler`, published under multiple logical endpoints (`"admin-rpc"`, `"billing-rpc"`, `"metrics-rpc"`) and performing per-request RBAC using `SessionAuth`.
   - *How it uses the exact proposed API:* Inside `StreamEndpointHandler::open(&self, auth: SessionAuth)`, dispatches to the route table using `auth.target()` (`TargetRef::Endpoint { name, plane: Plane::Stream }`), and passes `auth` into request handlers which check both live claims (`auth.context::<Roles>()`) and Core-certified `auth.target()` to prevent confused-deputy access across endpoints.
2. **Archetype 2 — Multi-Prefix Audit & Telemetry Transit / Virtual-L3 Edge Adapter:**
   - *Use case:* A shared `DatagramEndpointHandler` or `DatagramTransitHandler` (or generic telemetry decorator wrapping any third-party `StreamEndpointHandler`) that attributes per-session metrics and routing policy across multiple published endpoints or multiple transit prefixes (`"relay/eu/"`, `"relay/us/"`).
   - *How it uses the exact proposed API:* A generic decorator `MeteredEndpoint<H: StreamEndpointHandler>` records per-endpoint connection metrics using `auth.target()` while still implementing `StreamEndpointHandler` directly; a shared multi-prefix `DatagramTransitHandler` inspects `auth.target()` to read the full unstripped transit name alongside the stripped `subtarget` argument.

---

## 4. Core Invariant & Spec Audit

Audited explicitly against [DESIGN.md](../../DESIGN.md) and [docs/core-spec.md](../core-spec.md):

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant #1 (Opaque Payloads & Revocable Leases Only):* Preserved. `SessionId`, `PublicationId`, `TargetRef`, and `RevocationReceiver` are purely Core-level trust/lifecycle primitives with zero application or L3/L4 parsing.
  - *Invariant #2 (Plane Separation & Zero Steady-State Fragmentation):* Preserved. `TargetRef` carries `Plane` explicitly; zero plane mixing.
  - *Invariant #3 & #6 (Pure Untrusted Channels & Direct Per-Hop Auth):* Preserved—and actively reinforced by `#12a`'s explicit rejection of transport/underlay metadata (`source_tag`, `LinkId`, IPs) from `AuthRequest`.
  - *Invariant #7 (1.0 RTT Deferred Open):* Preserved. `SessionId` allocation occurs at admission; `EndpointHandler::open(auth)` still runs strictly after 1.0 RTT `ee`-authenticated confirmation.
  - *Invariant #8 (Symmetric Fail-Closed Auth & Host Sovereignty):* Preserved and strengthened.
    - `#12a`: `IntersectAuthorizer` forwards `req` (including `session_id` and `publication_id`) identically to `local` first, then `external`, preserving local hard veto.
    - `#12b`: Dynamically added revocation streams execute the exact same fail-closed `RevocationRecvError::Lagged` -> `revoke_all(true)` handler as build-time streams, survive all-prior-streams-closed transitions without silently failing open, and can never weaken local veto (`ScopeInstance::revoke_peer`) or unpublish guards.
    - `#15a`: `SessionAuth::target()` is Core-certified and immutable—external authorizers cannot overwrite or spoof it via `AuthExtensions`.
  - *Invariant #10 (Zero Default Endpoints & Unlinkable Rootless Scopes):* Preserved. `SessionId` is strictly process-local and never appears on the wire (zero cross-scope correlation). `add_revocation_stream` is a strictly local host administration method on `ScopeInstance`.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Zero introduction of app/L3/L4 parsing, QoS algorithms, passive-relay signaling, cross-plane conversion, multiplexing, auto-routing, credential issuance, or OS/topology assumptions.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% safe Rust (`#![forbid(unsafe_code)]`). No secret material is stored in `SessionId`, `PublicationId`, or `OwnedTarget`; `AuthRequest::Debug` continues to redact `credential` bytes (`credential_len` only), and `SessionAuth::Debug` prints only `peer`, `session_id`, `target`, and `extensions` (zero credentials or secrets).
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  Zero executor or OS-timer dependencies. `#12b`'s single revocation listener uses Core's injected `runtime.spawner`, stack-pinned `race3`, `Arc<RevocationIntakeHub>` (`Mutex` + `event_listener::Event`), `FuturesUnordered`, and `WatchReceiver<()>` (`alive_rx`).
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Zero-allocation hot paths:* Pre-DH `ScopeKid`/`mac1` rejection occurs before `admit_*` (untouched). Steady-state Datagram seal/forward/open paths never touch `SessionId`, `PublicationId`, `OwnedTarget`, or `RevocationIntakeHub`—0 heap allocations preserved.
  - *Lock hierarchy:*
    - `#12a` / `#15a`: `session_id`, `publication_id`, and `OwnedTarget` are immutable fields on `LeaseHandle` / `SessionAuth`—zero locks acquired on read.
    - `#12b`: `RevocationIntakeHub::state: Mutex<RevocationIntake>` is a strict leaf lock (never held across `.await`, never acquires `TrustState` Level 3 or `RevocationIndex` Level 4 locks). The listener drains `queue` (or atomically sets `running = false` on empty exit) and drops the mutex guard before polling `race3` or calling `scope.registry.revoke_*`.
  - *Graceful shutdown / draining:* `#12b`'s listener holds only `Weak<ScopeCore>` + `Arc<RevocationIntakeHub>` + `alive_rx` (never holding a strong `Arc<ScopeCore>` across `.await`, and holding no `PendingPermit`, `SessionPermit`, or `BridgeGuard`), so it never blocks `ScopeInstance::is_drained()`, exits immediately when all streams close (releasing idle resources), and exits deterministically when `ScopeCore` drops.
  - *Safe logging:* `tracing` logs emit only static error codes, `ScopeKid`, and numeric counts—never raw credentials or untrusted `Display` strings.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% byte-for-byte v1 wire compatible. Zero changes to any frame layout, opcode, crypto derivation, error code, or transcript.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** Every proposed item (`SessionId`, `AuthRequest::{session_id, publication_id, new}`, `SessionAuth::{session_id, with_session_id, target, with_target}`, `ScopeInstance::add_revocation_stream`) is exported through normal documented `pub` APIs in `confluence_core` and `confluence_core::auth`.
- **Zero Hidden Hooks:** Requires zero `#[doc(hidden)]` symbols, zero private callbacks, zero consumer-specific branching, and zero dependency on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** All lifecycle contracts (`SessionId` monotonicity and renewal stability, `PublicationId` pinning, copy-and-mutate wrapper forwarding vs. `AuthRequest::new` for tests, `SessionAuth::Debug` fields, `add_revocation_stream` single-listener coexistence, all-streams-closed re-registration, async polling, and `Lagged` fail-closed semantics, and `SessionAuth::target` full-name guarantee for transits) will be fully documented in rustdoc, `docs/core-spec.md` (§7.5 & §9.1), and `docs/outer-crate-dev-guide.md`.

---

## 6. Why Not an Outer Crate

### Sub-Proposal A (`#12a`)

1. **Workaround A — Keying per-session state by `(req.peer, req.target)` or `req.credential` inside an outer `Authorizer`:**
   - *Attempted design:* Maintain a `HashMap<(PublicKey, TargetKey), SessionState>` or `HashMap<Vec<u8>, SessionState>` inside the outer `Authorizer` to correlate `is_renewal == true` with initial setup.
   - *Concrete failure (correctness):* Completely breaks as soon as one peer opens $\ge 2$ concurrent sessions/circuits to the same endpoint or transit (routine for parallel streams/RPCs): renewals for Session 1 and Session 2 collide on the same `(peer, target)`. Keying by `credential` fails whenever credentials are empty (`EmptyCredentials`), reused across concurrent dials (shared bearer JWT), or rotated on renewal (`prior` $\ne$ refreshed token). Because `LeaseHandle::renew_lease_with_max_ttl` overwrites `gate` on renewal, stateful per-session gates cannot survive renewal safely.
2. **Workaround B — Mirroring Core's 4-table publication resolution inside an outer `Authorizer` instead of `req.publication_id`:**
   - *Attempted design:* Record every `(name, plane, is_prefix, PublicationId)` in an outer shadow registry on each `publish_*` call and re-run exact-before-longest-prefix resolution inside `Authorizer::authorize`.
   - *Concrete failure (safety / TOCTOU & composability):* Duplicates Core's internal `PublishRegistry` precedence logic outside `TrustState`'s lock, creating TOCTOU skew whenever a publication is concurrently dropped or replaced between Core's `resolve_*` and the outer shadow lookup. Furthermore, independent third-party crates publishing endpoints/transits on a shared `ScopeInstance` would have to route every `publish_*` call through a proprietary wrapper instead of `ScopeInstance::publish_*`.

### Sub-Proposal B (`#12b`)

1. **Workaround A — Pre-allocating one master `RevocationSender` inside the `Authorizer` before `ScopeBuilder::build()`:**
   - *Attempted design:* Wrap the scope's `Authorizer` in a custom `MuxAuthorizer` that returns one pre-allocated `RevocationReceiver` at `build()` time, exposing its `RevocationSender` externally.
   - *Concrete failure (composability & fail-closed metrics):* Breaks cross-crate composability: a third-party revocation-feed crate receiving `Arc<ScopeInstance>` cannot attach to a scope built with an arbitrary third-party `Authorizer` or `IntersectAuthorizer` unless the host wrapped every scope in a proprietary `MuxAuthorizer`. For hot-swapped inner `Authorizer`s returning their own `RevocationReceiver`s, forwarding into `master_tx` requires spawning an outer forwarding task per receiver, introducing a second lossy hop, corrupting `revocation_lag_invalidations_total` (Spec §7.5/§9.3: `Lagged` can only be forwarded as `Revocation::All`, which increments `revocations_scope_total` instead of `revocation_lag_invalidations_total`), and lacking any `ScopeCore` drop signal (`alive_rx`) to terminate the forwarder without leaking tasks or creating `Arc<ScopeInstance>` cycles.
2. **Workaround B — Calling `ScopeInstance::revoke_peer` / `revoke_transit` directly from the outer feed:**
   - *Attempted design:* Skip `RevocationReceiver` and call `ScopeInstance`'s local revocation methods from the outer feed task.
   - *Concrete failure (semantic & security mismatch):* `ScopeInstance::revoke_peer(pk)` inserts `pk` into the **permanent local hard veto set** (blocking all future inbound and outbound dials until `unrevoke_peer`), whereas `Revocation::Peer(pk)` revokes active sessions only without permanent veto (Spec §7.5). Moreover, `ScopeInstance` intentionally has no `revoke_endpoint(name)` or `revoke_all()` methods, so an outer feed cannot express `Revocation::Endpoint`, `Revocation::All`, or fail-closed lag invalidation via `ScopeInstance`'s existing methods.

### Sub-Proposal C (`#15a`)

1. **Workaround A — Wrapping each published endpoint handler in `NamedEndpoint<H> { name: String, inner: Arc<H> }`:**
   - *Attempted design:* At `publish_*_endpoint(name, ...)` time, bind `name` into a per-publication wrapper struct.
   - *Concrete failure (composability & `SessionAuth` blindness):* Because `StreamEndpointHandler::open(&self, auth: SessionAuth)` and `DatagramEndpointHandler::open(&self, auth: SessionAuth)` accept only `SessionAuth` (and `SessionAuth`'s internals are private), `NamedEndpoint<H>` **cannot** pass `name` into an inner generic `H: StreamEndpointHandler` / `H: DatagramEndpointHandler`, nor attach it to `SessionAuth` for downstream application RBAC code. Every third-party handler crate that needs the matched endpoint name is forced to invent a bespoke non-standard trait instead of implementing Seam 4's traits.
2. **Workaround B — Decorating `Authorizer` to insert a custom `TargetName` struct into `Lease::extensions`:**
   - *Attempted design:* Wrap the scope's `Authorizer` so every returned `Lease` inserts `struct MyTarget(String, Plane)` into `AuthExtensions`.
   - *Concrete failure (cross-crate `TypeId` fragmentation & renewal fragility):* `AuthExtensions` is `TypeId`-keyed; independent third-party Seam 3B `Authorizer` crates and Seam 4 `EndpointHandler` / RBAC crates cannot share a private outer type. If placed on the `external` side of `IntersectAuthorizer` or omitted on any `is_renewal == true` branch, the tag can be shadowed or wiped on renewal—whereas Core already owns the immutable verified `TargetRef` for the lifetime of the session.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/`):**
  - **`#12a`:**
    - Verify two concurrent Stream sessions and two concurrent Datagram sessions from the same `peer` to the same `endpoint` receive distinct non-zero `SessionId`s on setup (`is_renewal == false`), preserve their exact respective `SessionId`s across multiple in-band renewals (`is_renewal == true`), and expose matching `auth.session_id()` inside `StreamEndpointHandler::open` / `DatagramEndpointHandler::open`.
    - Verify the same `SessionId` stability across Stream and Datagram **Transit** setup + renewals (`StreamTransitHandler` / `DatagramTransitHandler`).
    - Verify `AuthRequest.publication_id` matches `PublishGuard::publication_id()` for Endpoints, exact Transits, and prefix Transits (including coexisting exact + prefix publications on the same plane), and stays identical on renewals.
    - Verify `AuthRequest::Debug` includes `session_id` and `publication_id` while redacting raw `credential` bytes (`credential_len` only), and verify `SessionAuth::Debug` (`src/seam/auth.rs:458-465`) includes `peer`, `session_id`, `target`, and `extensions` with zero credentials or secret bytes.
    - Verify `IntersectAuthorizer` and a copy-and-mutate wrapper `Authorizer` (`let mut fwd: AuthRequest<'_> = req; fwd.credential = ...;`) preserve identical `session_id` and `publication_id` end-to-end.
  - **`#12b`:**
    - Register a `RevocationReceiver` via `ScopeInstance::add_revocation_stream` **after** `ScopeBuilder::build()` on a scope whose initial `Authorizer::revocation_streams()` returned `Vec::new()`; verify `Revocation::{Peer, Endpoint, Transit, All}` immediately revoke active sessions and increment the exact expected `ScopeStats` counters.
    - Overflow a dynamically added `RevocationReceiver` and verify fail-closed invalidation of all active leases AND increment of `revocation_lag_invalidations_total` (not `revocations_scope_total`).
    - **Mandatory all-streams-closed respawn test:** Register initial stream(s) (testing both build-time and dynamic initial streams) -> drop ALL `RevocationSender`s so every active stream returns `RevocationRecvError::Closed` and the listener cleanly transitions `running = false` and exits -> subsequently register a fresh stream via `scope.add_revocation_stream(new_rx)` -> verify both normal `Revocation::*` events AND `RevocationRecvError::Lagged` fail-closed invalidation (incrementing `revocation_lag_invalidations_total`) still fire immediately.
    - **Mandatory build-time + dynamic single-listener coexistence test:** Build a scope whose `Authorizer::revocation_streams()` returns a quiet build-time `RevocationReceiver` (sender kept alive, emitting nothing), call `scope.add_revocation_stream(dyn_rx)` post-build, and immediately send revocation and `Lagged` events on `dyn_rx` -> verify `dyn_rx` fires immediately without waiting for any activity on the quiet build-time stream, and verify the quiet build-time stream also remains active and revokes when later triggered.
    - Register multiple dynamic streams sequentially, close one sender (`RevocationRecvError::Closed`), verify remaining streams keep operating with no leak.
    - Verify a dynamically added stream still revokes draining Stream sessions after `begin_shutdown()`, does not block `is_drained()`, and exits cleanly when `Arc<ScopeInstance>` is dropped.
  - **`#15a`:**
    - Publish one shared `Arc<MultiEndpoint>` under `"ep-a"` and `"ep-b"` (both Stream and Datagram) and verify `auth.target()` returns `Some(TargetRef::Endpoint { name: "ep-a", plane })` vs. `"ep-b"` inside `open()`, and remains identical across in-band renewals that replace `AuthExtensions`.
    - Publish prefix transits `"relay/eu/"` and `"relay/us/"` with one shared handler and verify `open(subtarget, auth)` receives stripped `subtarget` while `auth.target()` returns `Some(TargetRef::Transit { name: "relay/eu/bob", plane })`.
    - Verify `SessionAuth::new(...)` returns `target() == None` and `session_id() == None`, and `.with_target(...)` / `.with_session_id(...)` populate them for tests (with `SessionAuth::Debug` formatting both).
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - Verify existing zero-allocation pre-DH `mac1` and steady-state datagram hot-path tests (`tests/primitives.rs` with counting allocator) remain strictly 0-alloc.
  - Verify concurrent `add_revocation_stream` calls from multiple threads racing all-streams-closed listener exit and `ScopeInstance` drop exhibit zero panics, zero deadlocks, zero lost wakeups, and zero leaked tasks under `TestSpawner`.
- **v1 Wire-Compatibility Verification:**
  - All existing wire/conformance suites pass unmodified (zero wire changes).
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.3, §6.4, §7, §8 items #14, #17, #20) with `SessionId`, `AuthRequest::{session_id, publication_id, new}`, copy-and-mutate wrapper forwarding guidance, `ScopeInstance::add_revocation_stream`, and `SessionAuth::{session_id, target}`.
  - [x] Update `docs/core-spec.md` **§7.5** (dynamic post-build `RevocationReceiver` registration under the single-listener fail-closed `Lagged` + respawn/clean-drop contract) and **§9.1** (Seam 3 `AuthRequest` `session_id`/`publication_id` + `#[non_exhaustive]` + dynamic revocation registration; Seam 4 `SessionAuth::session_id` and `SessionAuth::target`) without modifying any v1 wire/crypto sections.
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `2` *(Round 1: `REVISE` on `#12a`/`#12b`, `APPROVE` on `#15a`; Round 2: `APPROVE` overall)*
- **Overall Reviewer Verdict:** `APPROVE` *(Sub-Proposals A `#12a`, B `#12b`, and C `#15a` all `APPROVE`; 6/6 `PASS`; verifier `scope_kid` exclusion confirmed correct)*
  - **Sub-Proposal A (`#12a` — `AuthRequest` `SessionId`/`PublicationId` & `SessionAuth::session_id`):** `APPROVE`
  - **Sub-Proposal B (`#12b` — `ScopeInstance::add_revocation_stream`):** `APPROVE`
  - **Sub-Proposal C (`#15a` — `SessionAuth::target`):** `APPROVE` *(approved in Round 1; re-confirmed intact)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0009-auth-context-revocation-and-endpoint-name.md.`

### Round 2 Per-Rubric Scores

#### Sub-Proposal A (`#12a`)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Per-session renewal correlation (`SessionId`) and TOCTOU-free publication binding (`PublicationId`) verified; exclusion of underlay metadata and verifier `scope_kid` confirmed correct. |
| 2 | Minimal Public API Diff | `PASS` | All Round-1 fixes verified: `SessionAuth::with_session_id` is non-`const` (while `session_id()` stays `const fn`), `AuthRequest::new` rustdoc restricts use to tests/from-scratch construction (copy-and-mutate for wrappers), and `SessionAuth::Debug` safely includes `session_id` and `target`. |
| 3 | Generality Test | `PASS` | Distinct consumer-agnostic Seam 3B / Seam 4 archetypes solidly demonstrated. |
| 4 | Core Invariant & Spec Audit | `PASS` | Zero transport-trust leakage (Invariant #3/#6), zero credential leakage in `Debug`, zero-alloc hot paths, and v1 wire compatibility preserved. |
| 5 | Zero-Privilege Check | `PASS` | Strictly Core-owned dynamic metadata exposed via standard public types (`SessionId`, `PublicationId`, `#[non_exhaustive]` `AuthRequest`); verifier `scope_kid` properly excluded. |
| 6 | Why Not an Outer Crate | `PASS` | Outer-crate workarounds soundly refuted (concurrent renewals share identical `(peer, target, credential)` and longest-prefix publication matching races `PublishGuard::drop`). |

#### Sub-Proposal B (`#12b`)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Post-build revocation-feed bootstrap circularity (`DESIGN.md` §3.1) and fail-closed lag-metric corruption under hot-reloaded `Authorizer`s verified in `engine/context.rs`. |
| 2 | Minimal Public API Diff | `PASS` | Single additive method `ScopeInstance::add_revocation_stream(&self, rx: RevocationReceiver)` with clear lifecycle semantics and `docs/core-spec.md` §7.5 / §9.1 alignment. |
| 3 | Generality Test | `PASS` | In-fabric revocation feeds and hot-reloaded third-party `Authorizer`s cleanly substantiated. |
| 4 | Core Invariant & Spec Audit | `PASS` | `Arc<RevocationIntakeHub>` closes the Round-1 all-streams-closed fail-open gap with atomic `queue.is_empty()` / `running = false` transition and single-listener `race3` build-time + dynamic coexistence preserving fail-closed `Lagged` -> `revoke_all(true)` semantics and clean drop termination. |
| 5 | Zero-Privilege Check | `PASS` | Dynamic streams run through Core's exact same fail-closed listener path as build-time streams with zero privileged bypasses. |
| 6 | Why Not an Outer Crate | `PASS` | Outer forwarder tasks violate zero-intermediate-task / lag-metric fidelity and lack `alive_rx` shutdown visibility; Verification Plan covers mandatory respawn and quiet-build-time + immediate-dynamic tests. |

#### Sub-Proposal C (`#15a`)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Approved in Round 1 (unchanged). |
| 2 | Minimal Public API Diff | `PASS` | Approved in Round 1 (unchanged; `SessionAuth::Debug` formatting clarified). |
| 3 | Generality Test | `PASS` | Approved in Round 1 (unchanged). |
| 4 | Core Invariant & Spec Audit | `PASS` | Approved in Round 1 (unchanged). |
| 5 | Zero-Privilege Check | `PASS` | Approved in Round 1 (unchanged). |
| 6 | Why Not an Outer Crate | `PASS` | Approved in Round 1 (unchanged). |

### Round 2 Required Revisions / Rejection Rationale

- None — approved as written (Sub-Proposals A, B, and C all `APPROVE`; 6/6 `PASS`; verifier `scope_kid` exclusion confirmed correct).
- **Non-blocking implementation note:** Use receiver `ScopeCore::add_revocation_stream(self: &Arc<Self>, rx: RevocationReceiver)` internally so spawning/respawning the revocation listener can cleanly downgrade `Arc::downgrade(self)` without introducing an `Arc` reference cycle.

---

### Round 1 Review Summary (Prior Round)

- **Round 1 Verdict:** `REVISE`
  - **Sub-Proposal A (`#12a`):** `REVISE` *(verifier `scope_kid` exclusion confirmed correct; 3 API/docs/Debug refinements required)*
  - **Sub-Proposal B (`#12b`):** `REVISE` *(fail-open all-streams-closed lifecycle gap & build-time single-listener coexistence required)*
  - **Sub-Proposal C (`#15a`):** `APPROVE` *(all 6 rubric items `PASS`)*
- **Round 1 Required Revisions (All Resolved in Round 2):**
  1. **(`#12a`)** Removed `const` from `SessionAuth::with_session_id` (`pub fn with_session_id(self, session_id: SessionId) -> Self`, keeping `pub const fn session_id(&self) -> Option<SessionId>` as `const fn`).
  2. **(`#12a`)** Fixed `AuthRequest::new` rustdoc and Section 2 migration guidance: `AuthRequest::new(...)` is strictly for unit tests/from-scratch construction; decorating/wrapper `Authorizer`s must mutate a copy (`let mut fwd: AuthRequest<'_> = req; fwd.credential = ...;`) so `session_id`, `publication_id`, and future `#[non_exhaustive]` fields are preserved automatically.
  3. **(`#12a` / `SessionAuth`)** Explicitly specified `SessionAuth::Debug` (`src/seam/auth.rs:458-465`) includes `session_id` and `target` (safe, zero credentials/secrets) and added verification coverage.
  4. **(`#12b`)** Closed the fail-open all-streams-closed lifecycle gap via `Arc<RevocationIntakeHub>` (`Mutex<RevocationIntake>` + `event_listener::Event`) with atomic `queue.is_empty()` check + `running = false` exit transition and formal zero-lost-wakeup proof, plus mandatory respawn test (register -> close all senders -> register new stream -> verify revocations & `Lagged` still fire).
  5. **(`#12b`)** Explicitly specified build-time + dynamic single-listener coexistence (`running = true` from `ScopeCore::new`, `race3` over `alive_rx.changed()`, listen-before-check `intake_listener`, and `pending.next()`), added mandatory quiet-build-time + immediate-dynamic test, and added `docs/core-spec.md` §7.5 / §9.1 alignment notes.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/types.rs`, `src/seam/auth.rs`, `src/engine/{admission,context}.rs`, `src/engine/stream/{serve,session,splice}.rs`, `src/engine/datagram/{inbound,serve,session}.rs`, `src/host/scope.rs`, `src/trust/gate.rs`, `src/lib.rs`, `tests/{conformance_trust_node,primitives}.rs` — `SessionId`, `AuthRequest::{session_id, publication_id, new}` + `#[non_exhaustive]`, `ScopeInstance::add_revocation_stream`, `SessionAuth::{session_id, target}`, and zero-alloc/conformance proofs; verifier `AuthRequest::scope_kid` remains excluded).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
