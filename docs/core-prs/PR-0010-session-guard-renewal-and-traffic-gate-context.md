# PR-0010: Lease-Scoped SessionGuard Renewal Semantics

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0010` |
| **Title** | `Lease-Scoped SessionGuard Renewal Semantics` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Gap #11 — Seam 3B (unconditional append-only SessionGuard renewal semantics)` |
| **Breaking Change?** | `Yes — Lease gains #[non_exhaustive] and pub lease_guards (Lease::new builder callers unaffected — see Section 2 migration guidance)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below stands completely on its own.
>
> **Scope & Round-1 History Note:** Round 1 originally proposed two independent sub-proposals: `#11` (`Lease::lease_guards` + `#[non_exhaustive]` on `Lease`) and `#13` (`TrafficGate` `now: MonotonicTime`). In Round 1, the isolated reviewer issued **`APPROVE`** for `#11` and terminal **`REJECT`** for `#13` because constructor-injected `Arc<dyn Clock>` already works cleanly, composably, and deterministically in outer crates without breaking `TrafficGate`. In accordance with the Round-1 verdict, `#13` has been removed completely from `PR-0010` (its rejection rationale and `Arc<dyn Clock>` injection guidance will be documented in `docs/outer-crate-dev-guide.md`), and `PR-0010` is narrowed strictly to `#11` for Round-2 confirmation.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 3B: Authorizer/Lease` (`Lease`, `SessionGuard`, `IntersectAuthorizer`, `LeaseHandle`)
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/auth.rs` (`SessionGuard` L242–246, `Lease` L330–397)
  - `crates/confluence-core/src/trust/lease.rs` (`LeaseHandle` docs L30–32 & L139–146, `LeaseHandle::new` L62–90, `LeaseHandle::renew_lease_with_max_ttl` L147–198)
  - `crates/confluence-core/src/trust/intersect.rs` (`intersect_leases` L41–60, `IntersectAuthorizer` docs L62–68)
- **Concrete Failure Mode:**
  Currently `Lease` (`src/seam/auth.rs` L330–339) exposes a single `pub guards: Vec<Box<dyn SessionGuard>>`, and `LeaseHandle::renew_lease_with_max_ttl` (`src/trust/lease.rs` L180) executes:
  ```rust
  slow.guards.extend(lease.guards);
  ```
  unconditionally on every committed renewal.

  **Normative Spec Constraint (Must Be Preserved):** Both [DESIGN.md §3.5 & §5 Invariant #8](../../DESIGN.md#5-core-invariants-checklist) (*"Session-scoped permits stay alive across renewals until session close"*; *"both sets of permits are retained"*) and [docs/core-spec.md §6.7, §7.2, §7.3, §10.4](../core-spec.md#73-lease-leasehandle-trafficgate--live-sessionauth) normatively require preserving session-scoped `SessionGuard`s across renewals until session/circuit close—both so concurrency limiters that attach a permit on initial setup (`!req.is_renewal`) and return `guards: vec![]` on renewal do not lose their slot mid-session, and so an `external` verifier inside `IntersectAuthorizer(local, external)` can **never** drop `local`'s host-sovereign permits on renewal.

  **The Exact Hard Seam Failure Under Monotonic-Only `guards`:**
  While `Lease::ttl`, `Lease::gate`, and `Lease::extensions` all support live atomic updates on in-band renewal (`DESIGN.md` §3.5: *"On in-band renewal, Core atomically updates the lease lifetime, active traffic gate, and verified claims"*), RAII resource permits have **no** atomic renewal-replacement mechanism. Consequently, an `Authorizer` that issues **per-tier, per-role, or per-lease resource permits** that change dynamically across in-band renewals (e.g., moving a live session from an `"admin"` concurrency pool to a `"viewer"` pool on role downgrade, transferring a session between tenant quota pools, or holding an external per-lease distributed reservation token) hits an architectural wall:
  1. **Unbounded permit & memory accumulation in `Lease::guards`:** Attaching the new tier's permit to `lease.guards` appends it to `slow.guards` forever. The retired tier's permit is never dropped until the session disconnects (leaking scarce pool capacity for hours/days), and periodic renewals grow `slow.guards` unboundedly ($O(\text{renewals})$) inside Core.
  2. **Cannot safely replace permits via `AuthExtensions`, `TrafficGate`, or pre-commit mutation:** As proved in Section 6, `AuthExtensions` survives `LeaseHandle::drop` inside cloned `SessionAuth` handles and silently drops `external` entries on `TypeId` collision (`merge_prefer_self`); `TrafficGate` pins retired gates in `TrafficGateCache` indefinitely on idle or unidirectional sessions (`stream/splice.rs` has separate Ingress/Egress caches); and mutating a permit inside `Authorizer::authorize` before returning breaks atomicity whenever `IntersectAuthorizer` (`external` returns `Busy`), `AuthGate` (post-completion `Timeout` at `src/trust/gate.rs` L223), or `LeaseHandle::renew_lease_with_max_ttl` aborts the renewal while keeping the prior lease alive.
  3. **Why a naive `replace_guards: bool` flag on `Lease` is invalid:** A boolean replacement flag on the single `guards` vector would violate **Host Sovereignty (Invariant #8 & Spec §7.2)**: under `IntersectAuthorizer(local, external)`, if `local` holds a permanent session permit and `external` requests replacement for a changing tier permit, either `external` wipes `local`'s host-sovereign permit (security breach) or `local` suppresses `external`'s replacement (unbounded leak).

  A distinct **lease-scoped** permit slot (`Lease::lease_guards`) alongside the preserved **session-scoped** permit slot (`Lease::guards`) resolves this cleanly while keeping 100% of Core's monotonic session-permit and host-sovereignty guarantees intact.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// --- crates/confluence-core/src/seam/auth.rs ---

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
    /// Never affects session-scoped `guards`; under [`IntersectAuthorizer`], both `local` and
    /// `external` lease-scoped permits are retained for the committed lease epoch.
    pub lease_guards: Vec<Box<dyn SessionGuard>>,
    /// Typed verified application claims surfaced live through [`SessionAuth`].
    pub extensions: AuthExtensions,
}

impl Lease {
    // Existing builders unchanged (`new`, `with_ttl`, `with_gate`, `with_guard`,
    // `with_extensions`, `with_context`); `new` initializes `lease_guards: Vec::new()`.

    /// Appends a lease-scoped RAII [`SessionGuard`] permit that is atomically replaced
    /// upon the next committed in-band renewal (and dropped on session/circuit close).
    #[must_use]
    pub fn with_lease_guard(mut self, guard: impl SessionGuard) -> Self;
}
```

### Behavioral, Error & Semver Contract

- **Semantics:**
  - **`LeaseHandle::new` (`src/trust/lease.rs`):** Stores `slow.guards = lease.guards` and `slow.lease_guards = lease.lease_guards`.
  - **`intersect_leases(mut local, external)` (`src/trust/intersect.rs`):**
    - `local.guards.extend(external.guards)` (unchanged — both sets of session-scoped permits stay alive until session/circuit close).
    - `local.lease_guards.extend(external.lease_guards)` (both sets of lease-scoped permits stay alive for the committed lease epoch).
    - If `local.authorize` succeeds and `external.authorize` fails (`Denied`/`Busy`), `local`'s returned `Lease` (including its uncommitted `guards` and `lease_guards`) drops immediately without touching the active `LeaseHandle`'s committed permits.
  - **`LeaseHandle::renew_lease_with_max_ttl` (`src/trust/lease.rs`):**
    - Validates `1 ms <= ttl <= max_ttl`, `!revoked`, and `now < expires_at`. If any check fails, the incoming `lease` (including its `lease_guards`) drops immediately and existing `slow.guards` and `slow.lease_guards` remain completely untouched.
    - Under `slow` lock:
      1. `slow.guards.extend(lease.guards);` — **strictly preserves all existing session-scoped permits** (Spec §7.3 & Invariant #8).
      2. `let retired_lease_guards = core::mem::replace(&mut slow.lease_guards, lease.lease_guards);` — atomically commits the new epoch's lease-scoped permits.
      3. Commits `LeaseSnapshot` + `expires_at_ns` atomically via `snapshot_watch.replace_with_commit(...)`.
    - **Lock-free destructor ordering:** Releases `slow` and `Watch::state` locks **strictly before** notifying waiters and dropping `old_snap` and `retired_lease_guards`—preventing re-entrant destructor deadlocks (e.g., if a `lease_guard`'s `Drop` inspects `SessionAuth` or calls `revoke()`).
  - **`LeaseHandle::drop`:** Drops both `slow.guards` and `slow.lease_guards` when the final `Arc<LeaseHandle>` drops on session/circuit termination.
  - **`Lease::Debug`:** Logs `.field("lease_guards", &self.lease_guards.len())` alongside `.field("guards", &self.guards.len())`.
- **Error Taxonomy (`CoreError` / `FailureClass` / `is_retryable()`):** Unchanged.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `SessionGuard` remains 100% dyn-safe with identical trait definition (`Send + Sync + 'static`).
  - No `serde` impact.
  - Touches only the control-plane renewal slow path (`SlowLeaseState`) — zero impact on steady-state Stream or Datagram hot paths.
- **Semver & Breaking-Change Discipline:**
  - Breaking change (major semver / 0.x breaking bump) only for callers constructing or exhaustively destructuring `Lease { ttl, gate, guards, extensions }` as a raw struct literal; callers using `Lease::new(ttl).with_...()` require **zero changes**.
  - *Migration Path:* (1) Struct-literal constructors migrate to `Lease::new(ttl).with_gate(...).with_guard(...).with_extensions(...)` (or `.with_lease_guard(...)`). (2) Exhaustive pattern matches add `..`. Adding `#[non_exhaustive]` simultaneously prevents future `Lease` extensions from breaking callers again.

---

## 3. Generality Test

1. **Archetype 1 — Multi-Tier / Role-Based Concurrency-Pool Authorizer:**
   - *Use case:* An enterprise gateway enforcing separate concurrency pools per verified role or SLA tier (e.g., max 4 concurrent `"admin"` sessions, max 100 `"standard"` sessions) where peers may be downgraded or promoted live during in-band OIDC/JWT lease renewals.
   - *How it uses the exact proposed API:* Attaches a permanent host-wide connection slot via `lease.with_guard(host_conn_permit)` (retained across all renewals) and attaches the current role's pool permit via `lease.with_lease_guard(tier_permit)` on both setup and renewal. When renewal downgrades `"admin"` to `"standard"`, Core atomically commits the `"standard"` permit and drops the retired `"admin"` permit outside all locks—while preserving `host_conn_permit` untouched.
2. **Archetype 2 — Distributed Lease / Billing Reservation Broker Verifier:**
   - *Use case:* A multi-tenant transit or compute-fabric verifier that reserves a time-bounded quota/seat lease in an external coordination store per renewal epoch and must release the previous epoch's local reservation guard as soon as the new epoch commits (or release all reservations on session disconnect).
   - *How it uses the exact proposed API:* Each `authorize(req)` (setup and renewal) attaches an RAII `EpochReservationGuard` via `lease.with_lease_guard(guard)`. Over a multi-day session with thousands of renewals, memory stays strictly $O(1)$ (1 active `lease_guard` instead of $O(\text{renewals})$ leaked guards), and any aborted/timed-out renewal drops its tentative guard without disturbing the active epoch.

---

## 4. Core Invariant & Spec Audit

Audited explicitly against [DESIGN.md](../../DESIGN.md) and [docs/core-spec.md](../core-spec.md):

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant #1 (Opaque Payloads & Revocable Leases Only):* Preserved. Core remains 100% algorithm-agnostic regarding QoS/shaping and concurrency pools; `lease_guards` is opaque RAII (`dyn SessionGuard`).
  - *Invariant #8 (Symmetric Fail-Closed Auth & Host Sovereignty):* **100% preserved!** Session-scoped `Lease::guards` retains its exact monotonic preservation semantics across all renewals (`slow.guards.extend(lease.guards)`), satisfying `DESIGN.md` §3.5, §5 Invariant #8, and `core-spec.md` §6.7, §7.2, §7.3, §10.4 verbatim. Under `IntersectAuthorizer(local, external)`:
    - `local` evaluates first as hard veto.
    - `external` can **never** drop `local.guards` (separate vector, never cleared on renewal).
    - `external` can **never** drop `local.lease_guards` during `intersect_leases` (`local.lease_guards.extend(external.lease_guards)`).
    - Aborted/timed-out/denied renewals leave committed `slow.guards` and `slow.lease_guards` completely intact.
  - *All other Core Invariants (#2–#7, #9–#10):* Unaffected and preserved.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Zero QoS algorithms, zero concurrency-counter logic, zero protocol parsing, zero OS/topology assumptions added to Core.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% safe Rust (`#![forbid(unsafe_code)]`); zero changes to secret handling or zeroization.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% runtime-independent; zero executor or OS-timer dependencies introduced.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Zero-allocation hot paths:* Touches only control-plane `LeaseHandle::new`, `renew_lease_with_max_ttl`, and `Drop`—zero hot-path impact; pre-DH `mac1` and steady-state Datagram hot paths remain strictly 0-alloc.
  - *Lock hierarchy & re-entrant destructor safety:*
    - In `LeaseHandle::renew_lease_with_max_ttl`, `retired_lease_guards` is moved out via `core::mem::replace` under `slow` lock and dropped **strictly after** releasing both `slow` and `Watch::state` locks (identical to `old_snap` at `src/trust/lease.rs` L193–196). A `lease_guard`'s `Drop` calling `auth.context()` or `lease.revoke()` cannot deadlock.
    - In `LeaseHandle::drop`, `&mut self` has exclusive ownership with zero locks held; `snapshot_watch` gate clearing runs first, followed by field drops of `slow.guards` and `slow.lease_guards`.
  - *Safe logging:* `Lease::Debug` emits only `lease_guards.len()` (count), never untrusted `Display` strings or secrets.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% byte-for-byte v1 wire compatible. Zero wire changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `Lease::lease_guards` and `Lease::with_lease_guard` are standard documented `pub` items in `confluence_core::auth`.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` items, zero hidden callbacks, zero consumer-specific special-casing, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** Rustdoc (`SessionGuard`, `Lease`, `LeaseHandle`, `IntersectAuthorizer`), `docs/core-spec.md`, and `docs/outer-crate-dev-guide.md` document the exact contract between `Lease::guards` (session-scoped, monotonic) and `Lease::lease_guards` (epoch-scoped, atomically replaced on committed renewal and dropped strictly outside all locks).

---

## 6. Why Not an Outer Crate

1. **Workaround A — Holding a replaceable `Mutex<Option<Permit>>` inside an initial `SessionGuard` and mutating it during `Authorizer::authorize(is_renewal: true)`:**
   - *Attempted design:* Attach one `SlotGuard(Arc<Mutex<Option<Permit>>>)` in `Lease::guards` on setup, store a `Weak` reference in an outer side-table (assuming session correlation exists), and swap the inner `Option<Permit>` inside `authorize()` on renewal.
   - *Concrete failure (atomicity & protocol correctness):* `Authorizer::authorize` runs **before** Core commits the renewal. Under `IntersectAuthorizer(local, external)`, if `local` swaps its slot and drops its old permit, and `external` then returns `Err(AuthDenied::Busy)` (retryable—session stays alive on the old lease!), `local` has already irreversibly corrupted its live permit for an uncommitted renewal. The exact same failure occurs if `AuthGate::authorize` fails its post-completion monotonic deadline check (`src/trust/gate.rs` L223 -> `CoreError::Timeout`, retryable) or if `LeaseHandle::renew_lease_with_max_ttl` rejects the lease (`Denied`/`Expired`/`Revoked`). Outer code has **no commit hook** on `LeaseHandle` and cannot synchronize permit swap with Core's atomic renewal commit.
2. **Workaround B — Storing replaceable RAII permits inside `Lease::extensions` (`AuthExtensions`):**
   - *Attempted design:* Attach `Arc<TierPermit>` via `lease.with_context(tier_permit)` because `AuthExtensions` is replaced atomically on renewal.
   - *Concrete failure (lifetime leak & host-sovereignty collision):* First, `SessionAuth` clones hold `WatchReceiver<Arc<LeaseSnapshot>>`, and `LeaseHandle::drop` (`src/trust/lease.rs` L47–55) intentionally **preserves `extensions`** for surviving `SessionAuth` clones; any handler/task retaining a `SessionAuth` clone after session close leaks the resource permit indefinitely. Second, `AuthExtensions::merge_prefer_self` (`src/seam/auth.rs` L304–318) silently overwrites and drops `external`'s entry on `TypeId` collision inside `IntersectAuthorizer`—meaning if `local` and `external` use the same permit type (e.g., from a shared concurrency-limiter crate), `external`'s permit is prematurely dropped during intersection while the session is active!
3. **Workaround C — Piggybacking replaceable RAII permits inside `Lease::gate` (`TrafficGate`):**
   - *Attempted design:* Wrap the epoch permit inside a `TrafficGate` struct because `Lease::gate` is replaced on renewal and cleared in `LeaseHandle::drop`.
   - *Concrete failure (liveness / indefinite permit pinning & hot-path overhead):* Per-task `TrafficGateCache` (`src/trust/lease.rs` L285–315) refreshes its cached `Arc<dyn TrafficGate>` **lazily only when the next `DATA` frame/quantum arrives**. On an idle session renewing in-band, or on a unidirectional Stream Transit where `splice.rs`'s opposite-direction task sees zero `ST_DATA` frames, the retired `TrafficGate` (and its piggybacked permit) remains pinned in `TrafficGateCache` indefinitely rather than releasing on renewal commit. It also injects unnecessary virtual dispatch into the per-packet hot path.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/`):**
  - Initial `Lease` attaches both a session-scoped `DropCounter` (`with_guard`) and a lease-scoped `DropCounter` (`with_lease_guard`). On renewal with a new `with_lease_guard` (and no new `with_guard`): assert session-scoped guard count dropped == `0`, old lease-scoped guard count dropped == `1`, new lease-scoped guard count dropped == `0`. On `drop(handle)`: assert both remaining guards drop (`total == 3`).
  - Renewal returning empty `lease_guards` drops prior `lease_guards` while keeping all `guards` alive.
  - Renewal over 1,000 iterations attaching one `lease_guard` per renewal keeps `slow.lease_guards.len() == 1` (bounded $O(1)$ memory).
  - `IntersectAuthorizer(local, external)` tests:
    - `local` holds a `guards` permit and `external` swaps `lease_guards` across renewals -> `local`'s `guards` permit stays alive until session close (Host Sovereignty verified).
    - Both `local` and `external` attach `lease_guards` -> both remain alive during the epoch and both drop atomically when the next renewal commits.
    - `local` succeeds with a new `lease_guard` and `external` returns `AuthDenied::Busy` -> `local`'s uncommitted `lease_guard` drops immediately while the active `LeaseHandle` retains its prior committed `lease_guards` untouched.
  - Failed `renew_lease_with_max_ttl` (expired, revoked, or invalid TTL) drops incoming `lease_guards` immediately without disturbing existing `slow.lease_guards`.
  - Re-entrant destructor test (extending `lease_renewal_and_gate_cache_reentrant_destructors_do_not_deadlock` in `src/trust/lease.rs`): a retired `lease_guard` whose `Drop` reads `auth.context()` and calls `handle.revoke()` completes without deadlock and observes the newly committed `v2` claims.
  - End-to-end Stream and Datagram renewal tests verifying `lease_guards` swap cleanly on wire renewal (including on idle sessions with zero `DATA` frames flowing).
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - Verify `tests/primitives.rs` zero-allocation hot-path suite remains strictly 0-alloc.
  - Multi-threaded renewal stress test (extending `lease_renewal_commits_gate_claims_and_ttl_atomically` in `src/trust/lease.rs`) confirming atomic commit with concurrent `lease_guards` swaps.
- **v1 Wire-Compatibility Verification:**
  - All existing v1 wire/conformance suites pass unmodified (zero wire changes).
- **Documentation Updates:**
  - [x] Update rustdoc comments on `SessionGuard` (`crates/confluence-core/src/seam/auth.rs:242-246`), `LeaseHandle` (`crates/confluence-core/src/trust/lease.rs:30-32, 139-146`), and `IntersectAuthorizer` (`crates/confluence-core/src/trust/intersect.rs:62-68`) to distinguish session-scoped `Lease::guards` from epoch-scoped `Lease::lease_guards` and document lock-free retirement on renewal commit.
  - [x] Update `docs/core-spec.md` **§6.7, §7.2, §7.3, §9.1, and §10.4** for `Lease::lease_guards` without altering any v1 wire/crypto specifications.
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.3, §8 item #15) to document `Lease::lease_guards` and `Lease::with_lease_guard`.
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `2` *(Round 1: `#11` `APPROVE`, `#13` terminal `REJECT`; Round 2: `APPROVE` on narrowed `#11` scope)*
- **Reviewer Verdict:** `APPROVE` *(`#11` `APPROVE`, 6/6 `PASS`; `#13` remains terminally `REJECT`ed and excluded)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0010-session-guard-renewal-and-traffic-gate-context.md.`

### Round 2 Per-Rubric Scores (`#11` — `Lease::lease_guards` & `#[non_exhaustive]` on `Lease`)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Monotonic-only `Lease::guards` prevents atomic epoch-scoped RAII permit replacement on in-band renewal without leaking permits or weakening Host Sovereignty. |
| 2 | Minimal Public API Diff | `PASS` | Narrowed cleanly to `#11` (`#[non_exhaustive]` on `Lease`, `pub lease_guards: Vec<Box<dyn SessionGuard>>`, `Lease::with_lease_guard`) with `#13` completely removed and rustdoc/spec updates aligned. |
| 3 | Generality Test | `PASS` | Consumer-agnostic per-tier/per-role/per-epoch quota and distributed reservation archetypes cleanly substantiated. |
| 4 | Core Invariant & Spec Audit | `PASS` | Preserves 100% of session-scoped `Lease::guards` monotonicity and Host Sovereignty (Invariant #8) under `IntersectAuthorizer`, drops retired `lease_guards` strictly outside locks on committed renewal, and preserves v1 wire compatibility and 0-alloc hot paths. |
| 5 | Zero-Privilege Check | `PASS` | Standard public Seam 3B `Lease` field and builder helper with zero hidden hooks. |
| 6 | Why Not an Outer Crate | `PASS` | `AuthExtensions`, `TrafficGate`, and pre-commit mutation workarounds soundly refuted; `#13` (`TrafficGate` `now: MonotonicTime`) remains terminally `REJECT`ed and excluded in favor of constructor-injected `Arc<dyn Clock>`. |

### Round 2 Required Revisions / Rejection Rationale

- None — approved as written (`#11` `APPROVE`, 6/6 `PASS`; `#13` remains terminally `REJECT`ed and excluded from `PR-0010`).

---

### Round 1 Review Summary (Prior Round)

- **Round 1 Verdicts:**
  - **Sub-Proposal A (`#11` — `Lease::lease_guards` + `#[non_exhaustive]` on `Lease`):** **`APPROVE`** *(all 6 rubric items `PASS`)*
  - **Sub-Proposal B (`#13` — `TrafficGate` `now: MonotonicTime`):** **`REJECT` (terminal)** *(failed strict Item 1 / Item 6 seam-impossibility bar: constructor-injected `Arc<dyn Clock>` already works cleanly, composably, and deterministically in outer crates without breaking `TrafficGate`; will NOT be implemented in `confluence-core` and will be documented in `docs/outer-crate-dev-guide.md`)*
- **Round 1 Required Packaging Revisions (All Resolved in Round 2):**
  1. Dropped Sub-Proposal B (`#13`) completely from `PR-0010`'s proposed diff, scope, Sections 1–6, and Verification Plan, retaining this terminal rejection record and a concise Scope/History note.
  2. Narrowed `PR-0010` title, metadata (`Originating Gap(s): Gap #11`, `Breaking Change?: Yes — Lease gains #[non_exhaustive] and pub lease_guards`), and body strictly to `#11`.
  3. Added rustdoc update items (`src/seam/auth.rs:242-246`, `src/trust/lease.rs:30-32, 139-146`, `src/trust/intersect.rs:62-68`) and `docs/core-spec.md` §10.4 alongside §6.7, §7.2, §7.3, §9.1 to `## Verification & Test Plan`.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/seam/auth.rs`, `src/trust/{lease,intersect}.rs`, `tests/{conformance_stream,conformance_datagram,conformance_trust_node}.rs` — `Lease::lease_guards`, `Lease::with_lease_guard`, `#[non_exhaustive]` on `Lease`, lock-free renewal commit retirement, and Stream/Datagram renewal conformance proofs; Gap `#13` `TrafficGate` `now: MonotonicTime` remains terminally rejected and excluded).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
