# PR-0007: Propagate `min_mtu` into `PathSource` and Bound Path Resolution Under Setup Timeout and Shutdown

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0007` |
| **Title** | Propagate `min_mtu` into `PathSource` and bound path resolution under `SETUP_TIMEOUT` and graceful shutdown |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Seam 2 (`PathSource`): (1) `ScopeInstance::dial_datagram` / `dial_datagram_staged` discard caller `min_mtu` before invoking `PathSource::resolve_path`; (2) `PathSource::resolve_path` is the sole async seam callback in Core's setup pipeline unbounded by `SETUP_TIMEOUT` (`3 s`) and un-raced against graceful shutdown. *(Per Round-1 review, scope-level `SETUP_TIMEOUT` configurability was split cleanly out into `PR-0011` so `PR-0007` addresses strictly Seam 2 path resolution.)* |
| **Breaking Change?** | `No (additive)` — adds a defaulted method `PathSource::resolve_path_with_min_mtu`, forwarding impls for `Arc<P>` (`P: PathSource + ?Sized`) and `Box<dyn PathSource>`, and internal `SETUP_TIMEOUT` + shutdown enforcement in `engine/origin.rs`. |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

> **Scope Note (Round 2 Narrowing):** Following Round-1 isolated review, configurable per-scope `SETUP_TIMEOUT` was split into a separate dedicated proposal (`PR-0011`). `PR-0007` is narrowed strictly to Seam 2 path resolution: (Part A) propagating normalized `min_mtu` into `PathSource` with forwarding impls and combinator rustdoc guarantees, and (Part B) bounding `PathSource` resolution directly under `SETUP_TIMEOUT` (`3 s`) and graceful scope shutdown.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 2: Path Selection` (`PathSource`).
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/path.rs`: `PathSource` trait (`L100-L111`), `NoRoutes` (`L115-L128`).
  - `crates/confluence-core/src/engine/origin.rs`: `stage_stream` (`L592-L632`), `stage_stream_inner` (`L647`), `stage_datagram` (`L787-L837`), `stage_datagram_inner` (`L854, L858, L883`).
  - `crates/confluence-core/src/host/scope.rs`: `ScopeInstance::dial_stream` / `dial_stream_staged` (`L309-L325`), `ScopeInstance::dial_datagram` / `dial_datagram_staged` (`L349-L375`).
  - `crates/confluence-core/src/constants.rs`: `STREAM_MIN_MTU` (`L19`), `DATAGRAM_MIN_MTU` (`L16`), `SETUP_TIMEOUT` (`L152`).
- **Concrete Failure Mode:**

### Part A: Caller `min_mtu` is discarded before `PathSource::resolve_path`
1. `ScopeInstance::dial_datagram(peer, endpoint, min_mtu)` and `ScopeInstance::dial_datagram_staged(peer, endpoint, min_mtu)` (`host/scope.rs:349-375`) accept a caller-specified `min_mtu: u16` floor, and `stage_datagram_inner` (`engine/origin.rs:854`) enforces:
   ```rust
   let min_mtu = path.min_mtu.max(caller_min_mtu).max(DATAGRAM_MIN_MTU);
   ```
   against the outbound carrier (`L858`), bound link (`L883`), and authenticated `SETUP_OK` leg vector (`OriginSetupState::finish_setup_ok`).
2. However, `stage_datagram` (`engine/origin.rs:804-812`) invokes:
   ```rust
   scope.path_source.resolve_path(peer, endpoint, Plane::Datagram).await?
   ```
   **without passing `caller_min_mtu`** (or the normalized effective floor `caller_min_mtu.max(DATAGRAM_MIN_MTU)`).
3. **Why this breaks routing correctness and composability:**
   - Suppose a `PathSource` maintains two live candidate routes to `(peer, endpoint)`:
     - *Path A* (e.g., low-latency encapsulated relay carrier with known MTU `1232 B`), healthy for ordinary `1152–1232 B` datagram sessions.
     - *Path B* (e.g., higher-latency direct native carrier with known MTU `1450 B`), required for a caller requesting `dial_datagram(peer, endpoint, 1400)`.
   - Because `resolve_path` never sees `min_mtu = 1400`, `PathSource` selects Path A. Core immediately rejects Path A at `origin.rs:858` with `CoreError::MtuTooSmall(1232)` and reports `PathOutcome::Failed(CoreError::MtuTooSmall(1232))` back via `report_outcome(path_a.id, ...)`.
   - Worse, `PathSource` **cannot distinguish** whether Path A's MTU degraded below `DATAGRAM_MIN_MTU` (`1152`) or whether an individual caller requested a higher floor (`1400`):
     - Penalizing Path A on `MtuTooSmall(1232)` poisons healthy low-latency routing for all other `1152 B` callers.
     - Not penalizing Path A causes every subsequent `dial_datagram(peer, endpoint, 1400)` to select Path A and fail in an infinite loop.
   - This breaks Core Invariant #9 (*honest path and MTU failure surfacing*): `PathSource` is explicitly responsible for selecting a viable explicit path, yet Core hides the caller's MTU requirement from Seam 2 while failing the returned path against that hidden requirement.

### Part B: `PathSource::resolve_path` is unbounded by `SETUP_TIMEOUT` and ignores graceful shutdown
1. Every other async seam callback invoked by Core during setup is bounded by a monotonic deadline via `Clock` and/or raced against cancellation:
   - Seam 1 (`carrier.dial_stream` / `carrier.open_link`): `with_deadline(&*clock, deadline, ...)` (`origin.rs:677, 869`).
   - Seam 3A (`credentials.credential`): `with_deadline(clock, dl, ...)` under `auth_limits.auth_timeout` (`origin.rs:522, 549`).
   - Seam 3B (`authorizer.authorize`): hard monotonic `auth_limits.auth_timeout` inside `AuthGate::authorize` (`trust/gate.rs:204-226`).
   - Seam 4 (`EndpointHandler::open` / `TransitHandler::open`): `with_deadline` / `with_deadline_val` + `race2` (`stream/serve.rs:209`, `datagram/serve.rs:209`, `stream/splice.rs:93`, `datagram/inbound.rs:252`).
2. **Seam 2 (`PathSource::resolve_path`) is the sole exception:** in `stage_stream` (`origin.rs:610-613`) and `stage_datagram` (`origin.rs:807-810`), Core awaits `scope.path_source.resolve_path(...).await?` with **no `with_deadline` and no `wait_shutdown` race**.
3. **Concrete liveness & shutdown-draining failure:**
   - A stalled, deadlocked, or slow third-party `PathSource` (e.g., waiting on an unreachable rendezvous/DHT lookup or a dropped responder channel) causes `ScopeInstance::dial_stream` / `dial_datagram` to hang **indefinitely**, violating Core's bounded-setup liveness contract (`docs/core-spec.md §3.2`).
   - If `scope.begin_shutdown()` is called while `resolve_path` is awaiting (or in the race window right after `scope.sessions.is_closed()` returned `false` at `origin.rs:598, 795`), the dial task is **never cancelled** on shutdown and remains stuck until the external future completes on its own (at which point it belatedly acquires a closed session permit and records a spurious failed setup attempt).

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/path.rs
// (re-exported via `confluence_core::path::PathSource`)
// Adds `use std::sync::Arc;`
// ---------------------------------------------------------------------------

/// Out-of-core pure path selector (Seam 2).
///
/// Supplies one explicit path per dial and receives structured lifecycle outcomes without
/// ever touching credentials or authorization decisions.
///
/// # Combinators & Wrappers
///
/// Core **exclusively** calls [`PathSource::resolve_path_with_min_mtu`] on every non-explicit
/// dial (`dial_stream`, `dial_stream_staged`, `dial_datagram`, `dial_datagram_staged`).
/// Any wrapper, decorator, or combinator delegating to an inner `PathSource` **MUST** override
/// [`PathSource::resolve_path_with_min_mtu`] and forward `min_mtu`; omitting it falls back to
/// the default implementation calling [`PathSource::resolve_path`], silently dropping `min_mtu`
/// even when the inner `PathSource` implements `resolve_path_with_min_mtu`.
pub trait PathSource: Send + Sync + 'static {
    /// Resolves one explicit candidate path to `(peer, endpoint)` on `plane`.
    ///
    /// # Cancellation Safety
    ///
    /// Core bounds path resolution under [`crate::constants::SETUP_TIMEOUT`] (`3 s`) and races
    /// it against [`crate::ScopeInstance::begin_shutdown`], dropping the returned future
    /// immediately if the deadline elapses or the scope shuts down. Implementors MUST ensure
    /// the returned future is cancellation-safe (dropping it mid-flight cleanly cancels or
    /// detaches any in-flight lookup without corrupting internal routing state or leaking permits).
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>>;

    /// Resolves one explicit candidate path to `(peer, endpoint)` on `plane` satisfying
    /// a caller minimum wire MTU floor of `min_mtu` bytes.
    ///
    /// Core invokes this method on every non-explicit dial (`dial_stream`,
    /// `dial_stream_staged`, `dial_datagram`, `dial_datagram_staged`), passing:
    /// - [`crate::constants::STREAM_MIN_MTU`] (`20`) on Stream dials, and
    /// - `caller_min_mtu.max(crate::constants::DATAGRAM_MIN_MTU)` (`>= 1152`) on Datagram dials.
    ///
    /// The default implementation ignores `min_mtu` and delegates to [`Self::resolve_path`],
    /// preserving full source compatibility for leaf implementations that do not filter by MTU.
    ///
    /// # Combinators & Wrappers
    ///
    /// Core **exclusively** invokes `resolve_path_with_min_mtu` (never calling `resolve_path`
    /// directly). Delegating wrappers and combinators MUST override `resolve_path_with_min_mtu`
    /// to forward `min_mtu` to their inner `PathSource`; otherwise `min_mtu` is silently dropped.
    ///
    /// # Cancellation Safety
    ///
    /// Core bounds resolution under [`crate::constants::SETUP_TIMEOUT`] (`3 s`) and races it
    /// against [`crate::ScopeInstance::begin_shutdown`], dropping the returned future immediately
    /// on timeout or shutdown. Implementors MUST ensure the returned future is cancellation-safe.
    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        let _ = min_mtu;
        self.resolve_path(peer, endpoint, plane)
    }

    /// Receives structured outcome notifications for `path_id`.
    fn report_outcome(&self, path_id: u64, outcome: PathOutcome);
}

impl<P: PathSource + ?Sized> PathSource for Arc<P> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path(peer, endpoint, plane)
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        (**self).report_outcome(path_id, outcome)
    }
}

impl PathSource for Box<dyn PathSource> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path(peer, endpoint, plane)
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        (**self).report_outcome(path_id, outcome)
    }
}
```

### Internal Core Execution Diff (`crates/confluence-core/src/engine/origin.rs`)

Zero additional public API items are required for Part B. Both `stage_stream` (`origin.rs:592-615`) and `stage_datagram` (`origin.rs:787-812`) call a shared internal helper when `explicit_path` is `None`:

```rust
async fn resolve_path_bounded(
    scope: &ScopeCore,
    peer: PublicKey,
    endpoint: &str,
    plane: Plane,
    min_mtu: u16,
) -> Result<ExplicitPath, CoreError> {
    // Subscribe BEFORE checking `is_shutting_down()` and BEFORE invoking `path_source`
    // so concurrent `begin_shutdown()` can never be missed and an already-shutting-down
    // scope never invokes `resolve_path_with_min_mtu`.
    let mut shutdown_rx = scope.subscribe_shutdown();
    if scope.is_shutting_down() {
        return Err(CoreError::Closed);
    }

    let clock = &*scope.runtime.clock;
    let deadline = clock.now().saturating_add(SETUP_TIMEOUT);
    let resolve_fut = scope
        .path_source
        .resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu);

    match with_deadline_val(
        clock,
        deadline,
        race2(wait_shutdown(&mut shutdown_rx), resolve_fut),
    )
    .await
    {
        Ok(Either::Left(())) => Err(CoreError::Closed),
        Ok(Either::Right(res)) => res,
        Err(err) => Err(err), // CoreError::Timeout
    }
}
```

- `stage_stream` passes `min_mtu = STREAM_MIN_MTU` (`20`).
- `stage_datagram` passes `min_mtu = caller_min_mtu.max(DATAGRAM_MIN_MTU)` (`>= 1152`).
- Note: When `PR-0011` (configurable per-scope setup timeout) lands alongside `PR-0007`, `SETUP_TIMEOUT` above mechanically becomes `scope.setup_timeout`.

### Behavioral, Error & Semver Contract

- **Semantics:**
  - **Part A (`resolve_path_with_min_mtu`):**
    - On `dial_stream` / `dial_stream_staged`: Core passes `min_mtu = STREAM_MIN_MTU` (`20`).
    - On `dial_datagram` / `dial_datagram_staged`: Core passes `min_mtu = caller_min_mtu.max(DATAGRAM_MIN_MTU)` (`>= 1152`). Normalizing to `>= plane.minimum_mtu()` ensures `PathSource` always sees the true effective wire floor Core enforces, even when the caller passes `0` or a value `< 1152`.
    - Core still computes `path.min_mtu.max(caller_min_mtu).max(plane.minimum_mtu())` after resolution (`origin.rs:647, 854`); a `PathSource` can raise the floor via `ExplicitPath::min_mtu` but can never lower it below the caller or plane floor.
    - Explicit-path dials (`dial_*_via`, `dial_*_staged_via`) bypass `PathSource` resolution identically to today.
    - `NoRoutes` inherits the default delegation and continues returning `Err(CoreError::NoPath)`.
  - **Smart-Pointer Forwarding (`Arc<P>` and `Box<dyn PathSource>` — and Why NOT Blanket `Box<P>`):**
    - `impl<P: PathSource + ?Sized> PathSource for Arc<P>` explicitly forwards all three methods (`resolve_path`, `resolve_path_with_min_mtu`, `report_outcome`), ensuring `Arc<ConcretePathSource>` and `Arc<dyn PathSource>` never fall back to the default `resolve_path` and silently drop `min_mtu`.
      - *Coordination with `PR-0001`:* `PR-0001` also introduces `impl<T: PathSource + ?Sized> PathSource for Arc<T>`. Regardless of merge order, the final implementation in `seam/path.rs` contains **one** `impl<P: PathSource + ?Sized> PathSource for Arc<P>` forwarding all three methods (`resolve_path`, `resolve_path_with_min_mtu`, `report_outcome`).
    - `impl PathSource for Box<dyn PathSource>` explicitly forwards all three methods for boxed trait objects, matching Core's existing `impl StreamRead for Box<dyn StreamRead>` (`seam/channel.rs:339-347`) and `impl StreamWrite for Box<dyn StreamWrite>` (`seam/channel.rs:365-384`) pattern.
    - **Why NO blanket `impl<P: PathSource + ?Sized> PathSource for Box<P>`:** In Rust, `Box<T>` is `#[fundamental]`. Adding a blanket `impl<P: PathSource + ?Sized> PathSource for Box<P>` is a breaking coherence hazard because any downstream crate is currently permitted by the orphan rules to write `impl PathSource for Box<MyLocalType>`. By contrast, neither `Arc` (not `#[fundamental]`) nor `Box<dyn PathSource>` (no local type in downstream crates) can ever be implemented downstream, making both `impl<P: PathSource + ?Sized> PathSource for Arc<P>` and `impl PathSource for Box<dyn PathSource>` 100% additive and coherence-safe!
  - **Part B (Bounded & Shutdown-Aware Resolution):**
    - Subscribing `shutdown_rx = scope.subscribe_shutdown()` **before** checking `scope.is_shutting_down()` and **before** calling `resolve_path_with_min_mtu(...)` eliminates any missed-wakeup race window and guarantees an already-shutting-down scope never invokes `PathSource` at all.
    - Resolution receives its own monotonic phase budget `clock.now().saturating_add(SETUP_TIMEOUT)` (`3 s`), separate from Step 6 (`fetch_initial_credentials`, bounded by `auth_limits.auth_timeout`) and Step 7's Cookie-Retry Handshake Loop budget (`SETUP_TIMEOUT`, preserving Spec §6.1 Step 7 verbatim).
    - Racing `wait_shutdown(&mut shutdown_rx)` on `Either::Left` of `race2` prioritizes shutdown ahead of resolution: if `scope.begin_shutdown()` fires mid-resolution, Core immediately drops the resolution future and returns `Err(CoreError::Closed)` without polling the `PathSource` further.
    - If `deadline` elapses, `with_deadline_val` drops the resolution future immediately and returns `Err(CoreError::Timeout)`.
    - Because no `ExplicitPath` (and thus no `path_id`) was produced on resolution error, timeout, or shutdown, Core does **not** call `report_outcome` and does **not** increment `setup_attempts` / `setup_failures` — preserving exact existing behavior for `resolve_path` failures (`origin.rs:610-620, 807-817`).
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):**
  - Unchanged — zero new `CoreError` variants.
  - Resolution timeout returns `CoreError::Timeout` (`FailureClass::PathFailure`, `is_retryable() == true`).
  - Resolution cancelled by scope shutdown returns `CoreError::Closed` (`FailureClass::LocalInvalid`, `is_retryable() == false`).
  - A `PathSource` finding no path meeting `min_mtu` may return `CoreError::NoPath` (`FailureClass::LocalInvalid`, `is_retryable() == false`) or `CoreError::MtuTooSmall(best_known_mtu)` (`FailureClass::PathFailure`, `is_retryable() == false`), both already valid return values of `resolve_path`.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `PathSource` remains 100% dyn-compatible (`Arc<dyn PathSource>` and `Box<dyn PathSource>`). `resolve_path_with_min_mtu` returns `BoxFuture<'a, Result<ExplicitPath, CoreError>>` with zero generic parameters.
  - Zero feature-gating changes (`serde` unaffected).
- **Semver & Breaking-Change Discipline:**
  - **100% additive (minor semver):**
    - `resolve_path_with_min_mtu` has a default implementation delegating to `resolve_path` (zero breakage to existing `PathSource` implementors).
    - `impl<P: PathSource + ?Sized> PathSource for Arc<P>` and `impl PathSource for Box<dyn PathSource>` cannot conflict with any downstream impl (orphan rules; `Box<P>` blanket explicitly omitted).
    - Part B changes zero public signatures.

---

## 3. Generality Test

1. **Archetype 1 — Multi-Transport Local Policy & MTU-Aware Failover Router (uses Part A + Part B):**
   - *Use case:* A third-party routing crate managing heterogeneous local carriers per peer (e.g., low-latency `1232 B` encapsulated UDP relay paths alongside `1450 B` direct LAN/IPv6 paths) for mixed workloads (small RPC datagrams requiring only `1152 B` alongside virtual-network or media flows requesting `min_mtu = 1400`).
   - *How it uses the exact proposed API:* Overrides `PathSource::resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)` to filter its candidate table by `candidate.known_mtu >= min_mtu` before ranking by latency and failure health. If only `1232 B` paths exist when `1400 B` is requested, it immediately returns `Err(CoreError::MtuTooSmall(1232))` without poisoning the healthy `1232 B` route's health score for `1152 B` callers. Because Part B bounds resolution under `Clock` and `begin_shutdown()`, any stalled route-table refresh inside the router aborts cleanly with `CoreError::Timeout` or `CoreError::Closed` on shutdown.

2. **Archetype 2 — Decentralized Rendezvous / Directory `PathSource` Filtering Peer-Advertised Locators by Published MTU Tier (uses Part A + Part B):**
   - *Use case:* A decentralized peer-discovery or rendezvous-directory crate that resolves a destination `PublicKey` asynchronously over an out-of-core DHT/directory service where peers publish signed locator records tagged with carrier/transit MTU tiers (e.g., a NAT-traversal relay locator advertised at `1200 B`, a direct WAN UDP locator at `1280 B`, and a jumbo-frame peering transit locator at `4000 B`).
   - *How it uses the exact proposed API:* Overrides `PathSource::resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)` to query or filter the directory's peer-advertised carrier/transit locators strictly for entries whose published MTU tier satisfies `>= min_mtu` — avoiding selecting an advertised `1200 B` relay locator for a `1400 B` datagram dial when a `1500 B` peering locator is advertised for the same peer. Because directory/DHT resolution performs asynchronous network I/O that can stall on unreachable bootstrap nodes, Part B's `SETUP_TIMEOUT` (`3 s`) deadline and immediate `begin_shutdown()` cancellation prevent indefinitely hung dials and stalled scope drains.

3. **Archetype 3 — Composable Telemetry / Circuit-Breaker `PathSource` Middleware (uses Part A forwarding + Combinator Contract):**
   - *Use case:* A third-party observability or reliability middleware crate providing generic decorators such as `MetricsPathSource<P: PathSource>` or `CircuitBreakerPathSource<P: PathSource>` that wrap either a concrete router `Arc<MyRouter>` or an erased plugin handle (`Arc<dyn PathSource>` / `Box<dyn PathSource>`).
   - *How it uses the exact proposed API:* Wraps `Arc<dyn PathSource>` or `Box<dyn PathSource>` directly via Core's forwarding impls and overrides `resolve_path_with_min_mtu` per the `# Combinators & Wrappers` rustdoc contract so `min_mtu` flows end-to-end through arbitrary middleware stacks without silent truncation.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque payloads & revocable leases):* Preserved; `min_mtu` is a pure numeric wire-MTU floor, zero application/L3/L4 parsing enters Core.
  - *Invariant 2 (Strict plane separation & zero steady-state fragmentation):* Preserved; Stream passes `STREAM_MIN_MTU (20)` and Datagram passes `caller_min_mtu.max(DATAGRAM_MIN_MTU)`.
  - *Invariant 4 (Explicit single-path 1:1 execution):* Preserved; Core still requests and executes exactly **one** explicit path per dial—zero candidate racing, probing, or failover enters Core.
  - *Invariant 7 (Replay-safe 1.0 RTT deferred open):* Preserved; resolution happens strictly prior to Step 7 handshake and confirmation.
  - *Invariant 8 (Symmetric fail-closed auth & host sovereignty):* Preserved; `PathSource` receives zero credentials and zero authorization decisions; fail-closed timeout and shutdown cancellation strengthen host sovereignty over stalled external resolvers.
  - *Invariant 9 (Honest path & MTU failure surfacing):* **Strengthened**—`PathSource` now receives the actual MTU floor Core enforces instead of suffering unexplainable `MtuTooSmall` failures on healthy paths, and stalled resolution surfaces honest `CoreError::Timeout` / `CoreError::Closed`.
  - *Invariant 10 (Zero default endpoints & unlinkable rootless scopes):* Preserved.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Zero auto-routing, discovery, racing, failover, app parsing, QoS, or privileged assumptions enter Core.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`). No secret material is touched by `PathSource`.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Part B uses exclusively the injected monotonic `Clock::now()` and `Clock::sleep_until(...)` via Core's existing `with_deadline_val` and `race2` combinators (`engine/context.rs:770-838`). Zero concrete executor or OS timer coupling.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - Zero impact on pre-DH `ScopeKid`/`mac1` zero-allocation rejection or steady-state Datagram hot paths (`resolve_path_with_min_mtu` executes strictly on the cold originator dial path).
  - Zero new mutexes or lock-ordering edges.
  - **Graceful Shutdown & Draining:** Subscribing `shutdown_rx` and checking `scope.is_shutting_down()` before calling `resolve_path_with_min_mtu`, then racing `wait_shutdown(&mut shutdown_rx)` during resolution, eliminates a real shutdown stall where an in-flight dial could hang indefinitely after `scope.begin_shutdown()`.
  - **Safe Logging:** Zero logging of raw credentials, secret keys, or untrusted error strings.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - **100% byte-for-byte v1 wire-compatible.** Zero changes to frame layouts, opcodes, cryptographic constructions, domain-separation strings, error codes, or transcripts.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `PathSource::resolve_path_with_min_mtu`, `impl<P: PathSource + ?Sized> PathSource for Arc<P>`, and `impl PathSource for Box<dyn PathSource>` are ordinary public items on `confluence_core::path::PathSource` available under default Cargo features.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` APIs, zero consumer-specific branching, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** Explicit `# Combinators & Wrappers` and `# Cancellation Safety` sections directly in rustdoc on `PathSource`, `resolve_path`, and `resolve_path_with_min_mtu`, plus `docs/outer-crate-dev-guide.md §6.2` updates, ensure any third-party author implements leaf sources and wrappers correctly without reading Core internals.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Bypassing `PathSource` via `dial_datagram_via` (for Part A):**
   - *Attempted design:* Every application caller manually calls a custom outer router method `my_router.resolve_with_mtu(peer, ep, min_mtu)` and then passes the resulting `ExplicitPath` to `scope.dial_datagram_via(peer, ep, min_mtu, path)`.
   - *Concrete failure (composability):* Completely breaks Seam 2 decoupling (`DESIGN.md §4`): every generic third-party edge adapter or application library that accepts `&ScopeInstance` (or `Arc<ScopeInstance>`) and dials via `scope.dial_datagram(peer, ep, min_mtu)` is broken or forced to take a non-standard, crate-specific router trait parameter instead of relying on `ScopeInstance`'s configured `PathSource`. Worse, even with `dial_datagram_via`, Core still invokes `PathSource::report_outcome(path.id, ...)` (`origin.rs:828-831`), splitting routing policy across two inconsistent call paths.
2. **Workaround B — Encoding MTU tiers into endpoint names or task-local side channels (for Part A):**
   - *Attempted design:* Encode `min_mtu` into endpoint names (e.g., `"tun@1400"`) or pass `min_mtu` via an executor task-local read inside `PathSource::resolve_path`.
   - *Concrete failure (protocol correctness & runtime independence):* Endpoint names are **on-the-wire Destination publication names** (`SetupPlaintext::name_utf8`); encoding client-side MTU constraints into endpoint names breaks wire interoperability with standard Destinations publishing `"tun"`. Task-local side channels depend on executor-specific storage (violating runtime independence) and silently fail whenever a generic caller invokes `scope.dial_datagram(peer, ep, min_mtu)` without setting the private task-local.
3. **Workaround C — Implementing `PathSource` for `Arc<P>` / `Box<dyn PathSource>` or enforcing timeout/shutdown inside each outer `PathSource` (for Parts A & B):**
   - *Attempted design:* Let outer crates implement `PathSource` for `Arc<P>` / `Box<dyn PathSource>`, and require every `PathSource` implementation to enforce its own `Clock` timeout and subscribe to a custom out-of-band shutdown channel.
   - *Concrete failure (language impossibility, safety/liveness & composability):*
     1. Rust's orphan rule (`E0117`) forbids any outer crate from implementing `confluence_core::path::PathSource` for `Arc<P>` or `Box<dyn PathSource>`.
     2. Core's `ScopeInstance::begin_shutdown()` signal is **private** inside `ScopeCore::shutdown_tx` (`engine/context.rs:365`); an outer `PathSource` **cannot** subscribe to it to cancel an in-flight `resolve_path` when `scope.begin_shutdown()` fires!
     3. Leaving timeout enforcement solely to external `PathSource` implementations creates an asymmetric liveness hole in Core's fail-closed dial guarantees: a third-party `PathSource` composed into a host scope can hang dials indefinitely unlike every other Core seam (`StreamCarrier`, `DatagramCarrier`, `CredentialProvider`, `Authorizer`, `EndpointHandler`, `TransitHandler`), all of which Core itself bounds monotonically.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/`):**
  - **Normalized `min_mtu` propagation:** Custom `PathSource` implementing `resolve_path_with_min_mtu` receives `min_mtu = 1400` on `dial_datagram(peer, ep, 1400)`, `min_mtu = 1152` on `dial_datagram(peer, ep, 0)` and `dial_datagram(peer, ep, 800)`, and `min_mtu = 20` on `dial_stream(peer, ep)`.
  - **Backward compatibility:** Legacy `PathSource` implementing only `resolve_path` continues to be invoked identically on both Stream and Datagram dials; `NoRoutes` returns `CoreError::NoPath`.
  - **Multi-candidate MTU selection correctness:** `PathSource` with a `1232 B` primary path and a `1450 B` secondary path selects the `1450 B` path when caller requests `min_mtu = 1400`, succeeds, and never emits a spurious `PathOutcome::Failed(MtuTooSmall)` for the `1232 B` path.
  - **Smart-pointer & combinator `min_mtu` forwarding (unit tests in `seam/path.rs`):** Explicitly verify that `min_mtu` (e.g., `1400`) is preserved end-to-end through:
    1. `Arc<ConcretePathSource>` (`impl<P: PathSource + ?Sized> PathSource for Arc<P>`),
    2. `Arc<dyn PathSource>` (erased trait object via the same blanket impl),
    3. `Box<dyn PathSource>` (`impl PathSource for Box<dyn PathSource>`), and
    4. a delegating combinator wrapper `struct DelegatingPathSource<P>(P)` implementing `resolve_path_with_min_mtu`, instantiated over `ConcretePathSource`, `Arc<ConcretePathSource>`, `Arc<dyn PathSource>`, and `Box<dyn PathSource>` (and wired into `ScopeBuilder::with_path_source`).
  - **Timeout & cancellation drop (`VirtualClock`):** Hanging `PathSource` fails with `CoreError::Timeout` at exact `SETUP_TIMEOUT` (`3 s`) on both `dial_stream` and `dial_datagram`, drops the resolution future cleanly (verified via an `Arc<AtomicBool>` drop guard inside the future), does not call `report_outcome`, does not increment `setup_attempts` / `setup_failures`, and leaves `scope.is_drained() == true`.
  - **Mid-flight shutdown cancellation (`VirtualClock`):** Calling `scope.begin_shutdown()` while `resolve_path_with_min_mtu` is pending immediately resolves `dial_stream` / `dial_datagram` with `CoreError::Closed`, drops the resolution future cleanly (verified via drop guard), does not call `report_outcome`, and leaves `scope.is_drained() == true`.
  - **Pre-call shutdown check:** Calling `dial_stream` / `dial_datagram` after `scope.begin_shutdown()` returns `CoreError::Closed` immediately and **never invokes** `PathSource::resolve_path_with_min_mtu` (invocation counter stays `0`).
- **Invariant / Concurrency Tests:**
  - Verify existing zero-allocation pre-DH `mac1` and steady-state datagram tests remain green (`0` heap allocations).
  - Verify `PathSource` returning `ExplicitPath::direct(...).with_min_mtu(0)` still enforces `caller_min_mtu.max(DATAGRAM_MIN_MTU)` inside `stage_datagram_inner`.
- **v1 Wire-Compatibility Verification:**
  - All existing v1 wire-format and conformance integration tests in `crates/confluence-core/tests/` pass unmodified.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.2 Seam 2: `resolve_path_with_min_mtu`, combinator forwarding requirement, cancellation safety, `Arc<P>` / `Box<dyn PathSource>` impls).
  - [x] Update `docs/core-spec.md` §6.1 Step 2 (bounded resolution + `min_mtu`) and §9.1 item 2 (`resolve_path_with_min_mtu`).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (Historical Record)
- **Review Round:** `1`
- **Reviewer Verdict:** `REVISE`
- **Summary of Round-1 Findings Addressed in Round 2:**
  1. Split configurable per-scope `SETUP_TIMEOUT` cleanly out of `PR-0007` into a dedicated proposal (`PR-0011`), narrowing `PR-0007` strictly to Seam 2 path resolution bounded directly under `SETUP_TIMEOUT` (`3 s`).
  2. Subscribed `shutdown_rx` and checked `scope.is_shutting_down()` **before** invoking `resolve_path_with_min_mtu`.
  3. Added `impl<P: PathSource + ?Sized> PathSource for Arc<P>` (coordinated with `PR-0001`) and `impl PathSource for Box<dyn PathSource>` forwarding all three `PathSource` methods, while explicitly excluding blanket `Box<P>` (`#[fundamental]` coherence hazard).
  4. Added explicit `# Combinators & Wrappers` and `# Cancellation Safety` rustdoc sections on `PathSource`, `resolve_path`, and `resolve_path_with_min_mtu`.
  5. Added a genuinely distinct second third-party archetype for `min_mtu` in Section 3 (decentralized rendezvous/directory `PathSource` filtering peer-advertised carrier/transit locators by published MTU tier).
  6. Added unit tests verifying `min_mtu` forwarding through `Arc<P>`, `Arc<dyn PathSource>`, `Box<dyn PathSource>`, and a delegating combinator.

### Round 2 (Final)
- **Review Round:** `2`
- **Reviewer Verdict:** `APPROVE` *(Parts A & B: `APPROVE`; 6/6 `PASS`; `#15b` split to `PR-0011`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0007-path-resolution-min-mtu-and-timeout.md.`

### Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Both Seam 2 defects verified: discarded `caller_min_mtu` before `PathSource::resolve_path` (Part A) and unbounded/uncancelled `resolve_path` lacking `SETUP_TIMEOUT` and shutdown racing (Part B); scope-level timeout configurability (`#15b`) cleanly split to `PR-0011`. |
| 2 | Minimal Public API Diff | `PASS` | Strictly additive defaulted `PathSource::resolve_path_with_min_mtu` + forwarding `Arc<P>` (`P: PathSource + ?Sized`) and `Box<dyn PathSource>` impls (appropriately excluding blanket `Box<P>`), with clear `# Combinators & Wrappers` and `# Cancellation Safety` rustdoc. |
| 3 | Generality Test | `PASS` | Multiple independent, consumer-agnostic `PathSource` archetypes (including decentralized rendezvous/directory MTU-tier filtering) solidly demonstrated. |
| 4 | Core Invariant & Spec Audit | `PASS` | Pre-call `shutdown_rx` subscription + `is_shutting_down()` check, monotonic `SETUP_TIMEOUT` bounding, zero `report_outcome`/metrics side effects on timeout or shutdown, zero-alloc hot paths, and v1 wire compatibility all verified. |
| 5 | Zero-Privilege Check | `PASS` | Clean public Seam 2 trait method and standard smart-pointer forwarding impls with zero hidden hooks or private bypasses. |
| 6 | Why Not an Outer Crate | `PASS` | Orphan rules (`Arc<P>` / `Box<dyn PathSource>`) and private `ScopeCore::shutdown_tx` make outer-crate workarounds impossible; Verification Plan covers smart-pointer/combinator `min_mtu` forwarding and `VirtualClock` timeout/shutdown cancellation. |

### Required Revisions / Rejection Rationale

- None — approved as written (Parts A & B `APPROVE`; 6/6 `PASS`; `#15b` split cleanly to `PR-0011`).
- **Non-blocking implementation note:** Import `with_deadline_val` (if not already imported in `engine/origin.rs`) and coordinate `impl<P: PathSource + ?Sized> PathSource for Arc<P>` merge cleanly with `PR-0001` so all three `PathSource` methods (`resolve_path`, `resolve_path_with_min_mtu`, `report_outcome`) are forwarded without duplicate impl blocks.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/seam/path.rs`, `src/engine/origin.rs`, `tests/{conformance_datagram,conformance_trust_node}.rs` — `PathSource::resolve_path_with_min_mtu`, forwarding impls for `Arc<P>` and `Box<dyn PathSource>`, setup-timeout & shutdown-raced path resolution).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
