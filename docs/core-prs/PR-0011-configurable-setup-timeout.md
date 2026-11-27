# PR-0011: Safely Configurable Per-Scope Setup Timeout with Shutdown-Aware Draining

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0011` |
| **Title** | Make per-scope setup timeout safely configurable (`[1 s, 15 s]`, default `3 s`) and shutdown-cancellable across all scope-owned setup phases |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Scope setup lifecycle (`ScopeBuilder` / `ScopeInstance` & Seams 1–4 setup phases): `SETUP_TIMEOUT` (`3 s`) is hardcoded in `constants.rs`, contradicting Core's own configurable `AuthLimits::auth_timeout` (`<= 5 s`), blocking high-RTT multi-hop WAN and cold-start endpoint scopes, preventing tight-SLO LAN scopes from shortening permit residency, and exposing setup-phase graceful-shutdown cancellation, partial-frame error-fallthrough, and cookie-retry TOCTOU/drop-leak hazards that must be closed before extending setup deadlines above `3 s`. *(Split out cleanly from `PR-0007` per Round-1 review.)* |
| **Breaking Change?** | `No (additive)` — adds `MIN_SETUP_TIMEOUT` (`1 s`), `MAX_SETUP_TIMEOUT` (`15 s`), `ScopeBuilder::with_setup_timeout`, and `ScopeInstance::setup_timeout()`, updates `SETUP_TIMEOUT` rustdoc, and preserves default `SETUP_TIMEOUT` (`3 s`) and exact `ScopeLimits` struct layout. |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** Scope setup lifecycle boundary (`ScopeBuilder`, `ScopeInstance`) governing setup-phase deadlines across Seam 1 (`StreamCarrier`/`DatagramCarrier`), Seam 3 (`CredentialProvider` / `Authorizer` / `AuthLimits::auth_timeout`), and Seam 4 (`StreamEndpointHandler`, `DatagramEndpointHandler`, `StreamTransitHandler`, `DatagramTransitHandler`). *(See the internal PR Coordination Note in Section 2 for mechanical integration with `PR-0007`'s Seam 2 `PathSource` resolution timeout.)*
- **Affected Core Surface:**
  - `crates/confluence-core/src/constants.rs`: `SETUP_FRESHNESS_WINDOW_MS` (`L112`), `SETUP_TIMEOUT` (`L151-L152`), `CLOSE_SEND_TIMEOUT` (`L155`), `STREAM_WRITE_RETRY_BUDGET` (`L158`), `SETUP_REPLAY_TTL_SECS` (`L176`), `FRAG_RETRY_DELAYS` (`L203-L207`), `MAX_AUTH_TIMEOUT` (`L255`).
  - `crates/confluence-core/src/trust/gate.rs`: `AuthLimits::auth_timeout` (`L30-L31`, clamped `[10 ms, 5 s]` at `L54`), `AuthGate::authorize` & `concurrency` semaphore (`L110, L179-L197`; `AuthGate::close` at `L144-L146` is intentionally NOT called by `ScopeCore::begin_shutdown()`).
  - `crates/confluence-core/src/host/scope.rs`: `ScopeBuilder` (`L35-L131`), `ScopeBuilder::with_cookie_rotation` (`L99-L102`), `impl fmt::Debug for ScopeBuilder` (`L133-L141`), `ScopeInstance` (`L145-L525`), `impl Drop for ScopeInstance` (`L527-L533`).
  - `crates/confluence-core/src/engine/context.rs`: `ScopeLimits` (`L39-L68`), `ScopeCore` (`L351-L373`), `ScopeCore::new` (`L377-L439`), `ScopeCore::record_cookie_retry` (`L463-L480`), `ScopeCore::begin_shutdown` (`L603-L617`), `ScopeCore::is_drained` (`L620-L624`), `SingleScopeResolver` (`L650-L682`), `wait_shutdown` (`L826-L838`), `wait_signal` (`L841-L850`).
  - **Category I (Scope-owned setup, admission, open, confirm, and cookie-retry-hold call sites):**
    - `crates/confluence-core/src/engine/origin.rs`: `StagedStream::confirm` (`L129`), `StagedDatagram::confirm` (`L370`), `stage_stream_inner` (`L659, L671-L731`), `stage_datagram_inner` (`L866, L869, L913-L916`).
    - `crates/confluence-core/src/engine/admission.rs`: `admit_transit` (`L50-L141`, specifically `auth_gate.authorize` at `L90-L101` and `responder.commit` at `L116-L128`), `admit_endpoint` (`L144-L232`, specifically `auth_gate.authorize` at `L176-L187` and `responder.commit` at `L205-L217`).
    - `crates/confluence-core/src/engine/stream/mod.rs`: post-admission `record_and_send_stream_setup_err` (`L142-L153, L208-L219, L256-L274`).
    - `crates/confluence-core/src/engine/stream/serve.rs`: `confirm_deadline` (`L79-L85, L104-L117`), 1.0 RTT initial-`ST_DATA` `TrafficGate::Delay` `sleep_paced` & `send_best_effort_terminal_close` (`L181-L190, L309-L333`), `StreamEndpointHandler::open` (`L208-L249`), `OPEN_OK` send (`L253-L274`).
    - `crates/confluence-core/src/engine/stream/splice.rs`: `handle_stream_transit` (`L66, L93-L103, L134-L145, L156-L171, L198-L224`).
    - `crates/confluence-core/src/engine/datagram/serve.rs`: `confirm_deadline` (`L76-L79, L96-L105, L155-L168`), `DatagramEndpointHandler::open` (`L197-L249`).
    - `crates/confluence-core/src/engine/datagram/inbound.rs`: Datagram transit setup (`L205, L252-L260, L329-L347, L443-L457`), `SETUP_ERR` / `SETUP_COOKIE` `left.send_best_effort` (`L496, L539`), `CookieRetryCache` expiry (`L508-L542`), `send_dg_setup_err` (`L632-L650`).
    - `crates/confluence-core/src/engine/datagram/port.rs`: `hold_for_cookie_retry` (`L792-L804`).
  - **Category II (Intentionally excluded pre-scope / shared-port / steady-state `3 s` boundaries):**
    - `crates/confluence-core/src/engine/stream/mod.rs`: pre-scope `read_setup_fwd` (`L43-L49`).
    - `crates/confluence-core/src/protocol/fragment.rs`: `FragmentReassembler` active (`L348`) and completed (`L367`) TTL (`3 s`, coupled to `FRAG_RETRY_DELAYS = [150, 300, 600] ms`, Spec §5.6).
    - `crates/confluence-core/src/constants.rs`: `STREAM_WRITE_RETRY_BUDGET` (`L158`, `3 s`, Spec §3.2 & §6.4).
- **Concrete Failure Mode:**
  1. **Direct Internal Spec & API Contradiction (`AuthLimits::auth_timeout <= 5 s` vs. Hardcoded `SETUP_TIMEOUT = 3 s`):**
     - `docs/core-spec.md §3.2` (`L201`) and `crates/confluence-core/src/trust/gate.rs:30-31, 54` (`constants.rs:255`) explicitly permit a verifier scope to configure `AuthLimits::auth_timeout` up to **`MAX_AUTH_TIMEOUT = 5 s`** (e.g., for external OIDC/mTLS/LDAP or remote policy-engine authorization).
     - Yet `origin.rs:659, 866`, `stream/splice.rs:66`, and `datagram/inbound.rs:205` hardcode `SETUP_TIMEOUT = 3 s`!
     - Consequently, whenever a verifier configures a legal `AuthLimits { auth_timeout: Duration::from_secs(4), .. }` and `Authorizer::authorize` takes `3.2 s` — OR whenever a 2-hop path sums three completely legal `1.2 s` authorizations (`H_0 + H_1 + B = 3.6 s`) — the Originator and every upstream Transit **unconditionally abort the setup at `3.0 s` with `CoreError::Timeout`**, rendering Core's own `3 s..=5 s` `AuthLimits::auth_timeout` range unreachable in practice.
  2. **Spec Classification & High-RTT / Cold-Start / Tight-SLO Impossibility:**
     - `docs/core-spec.md §3.1` (*Wire & Protocol Constants — Normative — MUST NOT Change*, `L145-L179`) does **NOT** freeze `SETUP_TIMEOUT` (the normative wire freshness ceiling is `SETUP_FRESHNESS_WINDOW = ±30000 ms`, `L176`). Instead, `docs/core-spec.md §3.2` (*Timing, Retry & Resource Envelope Defaults (Behavioral)*, `L181-L207`) places `SETUP_TIMEOUT | 3 s` (`L185`) alongside Core's other configurable scope behavioral knobs (`Flood cookie secret rotation` via `ScopeBuilder::with_cookie_rotation`, `AuthLimits::auth_timeout`, `AuthLimits::max_lease_ttl`, `ScopeLimits`).
     - Over a 3–4 hop WAN or satellite path (`350 ms` per-hop RTT) with a flood-cookie challenge-response (`2 × 4 × 350 ms = 2.8 s`) plus hop/destination authorization, or on a Destination host whose `StreamEndpointHandler::open` / `DatagramEndpointHandler::open` wakes an on-demand backend in `4–8 s` strictly after 1.0 RTT confirmation, `3.0 s` fails structurally even when both Originator and Destination consent to a higher budget.
     - Conversely, a DoS-hardened LAN verifier scope cannot tighten its `AwaitingConfirm` (`PendingPermit` + `NodePendingPermit` + `PendingSetup`) and Transit setup deadlines from `3 s` down to `1 s` to recycle pending permits three times faster under flood stress.
  3. **Latent Shutdown-Draining, Stream-Framing, Cookie-Retry TOCTOU & Stacked-Deadline Hazards Across Setup Sites:**
     - Auditing every Category I `SETUP_TIMEOUT` and verifier-admission site reveals five existing Core hazards that become severe when `setup_timeout` increases above `3 s`:
       - **Missing `wait_shutdown` cancellation across Category I setup sites:** Today, `origin.rs` (`stage_stream_inner`, `stage_datagram_inner`, while holding `SessionPermit` acquired at `L646, L853`), `stream/serve.rs` (`write_frame(SETUP_OK)` `L80-L85`, `StreamEndpointHandler::open` `L208-L219`, and `OPEN_OK` send `L253-L274`), `stream/splice.rs` (`handle_stream_transit` `L86-L209`, holding `PendingPermit` + `NodePendingPermit` + `PendingSetup`), `datagram/serve.rs` (`SETUP_OK` send `L77-L79`), `datagram/inbound.rs` (Datagram transit setup `L252-L449`, holding pending permits), and `datagram/port.rs:792-804` (`hold_for_cookie_retry`, holding `OutboundPortHold`) do **not** race `wait_shutdown`. Raising `setup_timeout` without closing these gaps would allow `scope.begin_shutdown()` to stall `scope.is_drained()` for up to the full `15 s`!
       - **Verifier-side `admit_transit` / `admit_endpoint` shutdown-drain gap (`engine/admission.rs:90-101, 176-187`):** Neither `admit_transit` nor `admit_endpoint` pre-checks `scope.is_shutting_down()`, races `wait_shutdown` around `scope.auth_gate.authorize(...)`, or re-checks `scope.is_shutting_down()` before `LeaseHandle::new` / `track_*` / `responder.commit(...)` — stalling `PendingPermit`, `NodePendingPermit`, and `PendingSetup` for up to `MAX_AUTH_TIMEOUT = 5 s` on shutdown (while `ScopeCore::begin_shutdown()` intentionally keeps `AuthGate::concurrency` open per `docs/core-spec.md §6.8` so active gracefully-draining Stream Destination sessions can still complete in-band `e2e::ST_RENEW` renewals until peer `ST_FIN`).
       - **`stream/splice.rs:198-224` `SETUP_OK` fallthrough & stalled-writer `CLOSE_SEND_TIMEOUT` (`50 ms`) stalls:** In `handle_stream_transit`, `write_frame(&mut *left_w, &ok_wire, &*clock)` sits inside the `pre_ok` block, so a failed or cancelled `SETUP_OK` write falls through to `write_frame_best_effort(SETUP_ERR)` on `left_w` — potentially corrupting a partially-written `SETUP_OK` frame! Moreover, shutdown-cancelled pre-`SETUP_OK` / pre-`OPEN_OK` paths currently invoke async `CLOSE_SEND_TIMEOUT` (`50 ms`) best-effort writes (`write_frame_best_effort`, `TARGET_*` + `writer.shutdown()`, `port.send_best_effort`, `binding.send_best_effort`), preventing `0 ms` draining on stalled carrier writers.
       - **`CookieRetryCache` shutdown TOCTOU race & `ScopeInstance`-drop leak (`engine/context.rs:463-480, 650-682`, `inbound.rs:508-542`, `port.rs:792-804`, `host/scope.rs:527-533`):** `inbound.rs` can call `ScopeCore::record_cookie_retry` concurrently with (or just after) `ScopeCore::begin_shutdown()`'s `cookie_retry_links.clear()`, inserting a leaked `Binding` after shutdown; furthermore, using `wait_shutdown` instead of `wait_signal` (and keeping a strong `Arc<ScopeCore>` inside `SingleScopeResolver`) leaves `OutboundPortHold` and outbound-only `DatagramPort`s alive for up to `15 s` when a `ScopeInstance` is dropped without calling `begin_shutdown()`.
       - **Unbounded doubled post-confirm Stream Destination budget:** Today, `stream/serve.rs` allocates **two** sequential `SETUP_TIMEOUT` budgets after confirmation (`open_deadline` at `L208` + `ok_send_deadline` at `L253` = `2 × setup_timeout`), whereas Originator's `StagedStream::confirm` (`origin.rs:129`) waits only `1 × setup_timeout` for both combined.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/constants.rs
// ---------------------------------------------------------------------------

/// Default per-scope setup timeout (`3 s`) and fixed deadline for intentionally
/// non-configurable pre-scope and shared-link setup boundaries (pre-scope inbound Stream
/// `SETUP_FWD` header reads and per-link Datagram setup fragment reassembly expiry).
///
/// Scope-owned setup phases may override this default in
/// `[MIN_SETUP_TIMEOUT (1 s), MAX_SETUP_TIMEOUT (15 s)]` via
/// [`crate::ScopeBuilder::with_setup_timeout`].
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Minimum configurable per-scope setup timeout (`1 s`).
pub const MIN_SETUP_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum configurable per-scope setup timeout (`15 s`).
///
/// Capped at half of [`SETUP_FRESHNESS_WINDOW_MS`] (`±30 s`) so even worst-case
/// multi-hop setup accumulation leaves at least `15 s` of margin for NTP wall-clock
/// skew before final replay-commit freshness validation, while bounding shared
/// [`crate::Node`] pending-setup residency.
pub const MAX_SETUP_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/host/scope.rs
// ---------------------------------------------------------------------------

impl ScopeBuilder {
    /// Configures the per-phase setup timeout for this scope (default [`SETUP_TIMEOUT`] = `3 s`,
    /// clamped to `[MIN_SETUP_TIMEOUT (1 s), MAX_SETUP_TIMEOUT (15 s)]`).
    ///
    /// # Scope of Effect (Configurable Per-Scope Setup Phases)
    /// Governs strictly scope-owned setup deadlines (all immediately cancelled on
    /// [`ScopeInstance::begin_shutdown`]):
    /// - Originator stream and datagram setup handshakes and 1.0 RTT confirmation
    ///   ([`StagedStream::confirm`], [`StagedDatagram::confirm`]);
    /// - Stream Destination `SETUP_OK` transmission, awaiting 1.0 RTT confirmation, and one
    ///   unified post-confirmation budget covering [`StreamEndpointHandler::open`] plus
    ///   `OPEN_OK` transmission;
    /// - Datagram Destination `SETUP_OK` transmission, awaiting 1.0 RTT confirmation, and
    ///   [`DatagramEndpointHandler::open`];
    /// - Stream and Datagram Transit downstream open ([`StreamTransitHandler::open`],
    ///   [`DatagramTransitHandler::open`]), setup forwarding, and `SETUP_OK` reply transmission;
    /// - Datagram Transit cookie-retry outbound binding cache and outbound link keep-alive
    ///   (preserving the outbound link's source tag and circuit binding across flood-cookie
    ///   retries).
    ///
    /// # Intentionally Fixed `3 s` Boundaries (Unchanged)
    /// Does **NOT** alter:
    /// - Pre-scope inbound Stream `SETUP_FWD` header reads (`3 s`, before [`ScopeKid`] lookup
    ///   and `mac1` verification, protecting against unauthenticated slowloris);
    /// - Per-link Datagram setup fragment reassembly active and completed entry expiry (`3 s`,
    ///   shared across mounted scopes on a [`crate::Node`] and coupled to the fixed `[150, 300, 600]` ms
    ///   fragment burst retry schedule);
    /// - [`crate::constants::STREAM_WRITE_RETRY_BUDGET`] (`3 s`, per-frame Stream carrier write-retry budget,
    ///   still capped by the enclosing scope setup timeout during setup).
    #[must_use]
    pub const fn with_setup_timeout(mut self, timeout: Duration) -> Self {
        self.setup_timeout = timeout;
        self
    }
}

impl fmt::Debug for ScopeBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeBuilder")
            .field("kid", &self.keypair.scope_kid())
            .field("limits", &self.limits)
            .field("auth_limits", &self.auth_limits)
            .field("setup_timeout", &self.setup_timeout)
            .finish_non_exhaustive()
    }
}

impl ScopeInstance {
    /// Returns the effective clamped per-phase setup timeout for this scope (`[1 s, 15 s]`).
    #[must_use]
    pub fn setup_timeout(&self) -> Duration {
        self.core.setup_timeout
    }
}
```

> **Internal PR Coordination Note (Outside Public Rustdoc):** If `PR-0007` (bounded Seam 2 `PathSource` resolution) lands alongside `PR-0011`, its path-resolution phase mechanically substitutes `scope.setup_timeout` for `SETUP_TIMEOUT` (and already races `wait_shutdown`), at which point `ScopeBuilder::with_setup_timeout`'s rustdoc may be updated in that integration commit to include path resolution. Public rustdoc in `PR-0011` intentionally describes strictly the codebase as it exists in `crates/confluence-core` without referencing `PR-0007`.

### Behavioral, Error & Semver Contract

- **Clamping & Why `MAX_SETUP_TIMEOUT = 15 s` (`[1 s, 15 s]`, Default `3 s`):**
  1. **Default preserved:** Unconfigured `ScopeBuilder::new(...)` initializes `setup_timeout = SETUP_TIMEOUT` (`3 s`), preserving 100% of existing timing and conformance behavior (including `docs/core-spec.md §10.2`'s default `3 s` `hold_for_cookie_retry`).
  2. **Clamping:** `ScopeCore::new` clamps via `setup_timeout.clamp(MIN_SETUP_TIMEOUT, MAX_SETUP_TIMEOUT)` (`[1 s, 15 s]`).
  3. **Mathematical Justification for `MAX_SETUP_TIMEOUT = 15 s`:**
     - **NTP Clock-Skew Margin Under `±30 s` `SETUP_FRESHNESS_WINDOW` (`constants.rs:112`, Spec §3.1):** An Originator stamps its multi-hop `SETUP_FWD` flight once with `wall_time_ms()` (`origin.rs:708, 909`), and every hop + Destination validates `|now_ms - ts_ms| <= 30_000 ms` both in `Responder::authenticate` and again in `Responder::commit()` after `Authorizer::authorize`. Capping `setup_timeout` at `15 s` guarantees that even when a multi-hop setup flight spends nearly its entire `15 s` budget traversing hops and verifiers, **`30 s - 15 s = 15 s` of wall-clock skew margin** remains before `ClockSkew` triggers silent drop.
     - **`SetupReplay` Separation (`61 s`, `constants.rs:176`):** `15 s` stays below one-quarter of the `61 s` replay-cache TTL.
     - **Resolves `AuthLimits::auth_timeout` (`<= 5 s`) Contradiction:** `15 s` cleanly accommodates `3×` `MAX_AUTH_TIMEOUT` (`5 s`) — e.g., a 2-hop path with slow external verifiers plus cookie retry — while bounding worst-case `NodePendingPermit` / `PendingPermit` / `PendingSetup` residency to `<= 15 s` (half of `30 s`).
     - **Single Unified Post-Confirm Stream Destination Budget (`<= 15 s`):** In `stream/serve.rs`, `StreamEndpointHandler::open` (`L208`) and `OPEN_OK` transmission (`L253`) share **one** single `post_confirm_deadline = clock.now().saturating_add(scope.setup_timeout)` instead of two stacked budgets, keeping post-confirm Stream Destination setup strictly `<= 1 × setup_timeout` (`<= 15 s`), matching Originator's `StagedStream::confirm` single `setup_timeout` budget (`origin.rs:129`).
- **Shutdown-Cancelled Wire Notification & `CLOSE_SEND_TIMEOUT` (`50 ms`) Drain Contract:**
  - **Pre-`SETUP_OK` / Pre-`OPEN_OK` setup sites (`stream/mod.rs`, `stream/splice.rs`, `stream/serve.rs`, `datagram/inbound.rs`, and `datagram/serve.rs` `SETUP_OK` send):** When a setup phase is aborted by **local scope shutdown** (`CoreError::Closed` observed from `scope.is_shutting_down()` or `wait_shutdown(&mut shutdown_rx)`), Core still updates failure metrics where applicable, **skips best-effort `CLOSE_SEND_TIMEOUT` (`50 ms`) async wire error notifications** (`SETUP_ERR`, `send_best_effort_terminal_close`, `TARGET_*` + `writer.shutdown()`, `port.send_best_effort`, and `left.send_best_effort` on `SETUP_ERR`/`SETUP_COOKIE`), and returns immediately. This guarantees **true `0 ms` setup-permit draining** (`scope.is_drained() == true` when no active Stream sessions remain gracefully draining) after `spawner.drive_until_idle()` even when the carrier writer is completely stalled (and on Stream, dropping the carrier stream closes the peer's transport cleanly).
  - **Post-`SETUP_OK` Datagram Destination (`datagram/serve.rs` `AwaitingConfirm` and `DatagramEndpointHandler::open`):** Because Originator's `StagedDatagram::confirm` has already entered steady-state `E2eDatagram` upon receiving `SETUP_OK`, when cancelled by **local scope shutdown**, `datagram/serve.rs` skips the `50 ms` async `binding.send_best_effort(DG_CLOSE)` wait and performs at most one **synchronous non-blocking `binding.send_now(close_pkt)`** (`DatagramLink::try_send`, zero `.await`, zero `CLOSE_SEND_TIMEOUT` stall!) before returning immediately. This delivers `e2e::DG_CLOSE(Closed)` immediately on ready links (preserving existing `DG-01` conformance behavior in `conformance_datagram.rs`) while still guaranteeing **true `0 ms` `scope.is_drained() == true`** on stalled links!
  - **Non-shutdown setup failures (`Timeout`, `Denied`, `Revoked`, `Busy`, `MtuTooSmall`, `TargetRefused`, `TargetUnreachable`, etc.):** Continue emitting best-effort wire error frames bounded by `CLOSE_SEND_TIMEOUT = 50 ms` exactly as today (except after a failed/cancelled `SETUP_OK` write, where emitting `SETUP_ERR` is forbidden to prevent stream corruption).
- **Exact Category I Site Wiring & Mandatory Shutdown Cancellation:**
  Every Category I site and verifier admission phase uses `scope.setup_timeout`, subscribes `shutdown_rx` before pre-checking `scope.is_shutting_down()`, and races `wait_shutdown(&mut shutdown_rx)` (or `wait_signal(&mut shutdown_rx)` for detached cookie-retry background tasks) so `scope.begin_shutdown()` drains immediately in `0 ms` regardless of how high `setup_timeout` (up to `15 s`) or `AuthLimits::auth_timeout` (up to `5 s`) is configured:
  1. **`engine/origin.rs`:**
     - `stage_stream_inner` (`L659`) & `stage_datagram_inner` (`L866`): subscribe `shutdown_rx = scope.subscribe_shutdown()` before pre-checking `scope.is_shutting_down()`, use `deadline = clock.now().saturating_add(scope.setup_timeout)`, and race `wait_shutdown(&mut shutdown_rx)` across `fetch_initial_credentials` (`L510-L575`), `carrier.dial_stream` (`L677`) / `carrier.open_link` (`L869`), `write_frame` (`L711`) / `SetupReplies::send` (`L913`), and `read_setup_reply` (`L712`) / `replies.next_reply` (`L916`). On shutdown, return `Err(CoreError::Closed)` immediately and drop `session_permit`.
     - `StagedStream::confirm` (`L129`) & `StagedDatagram::confirm` (`L370`): use `scope.setup_timeout`; already race `wait_shutdown` via `race_confirm_guards` (`L481-L504`) and drop `session_permit` immediately on failure before spawning the detached best-effort abort task.
  2. **Verifier Admission & `ScopeCore::begin_shutdown()` (`engine/context.rs:603-617`, `trust/gate.rs:110, 144-146, 179-197`, `engine/admission.rs:50-141, 144-232`):**
     - `ScopeCore::begin_shutdown()` (`context.rs:603-617`): **intentionally keeps `AuthGate::concurrency` open** (does **NOT** call `self.auth_gate.close()`; closes only `self.pending` and `self.sessions`, strictly conforming to `docs/core-spec.md §6.8`) so active gracefully-draining Stream Destination sessions can still complete in-band `e2e::ST_RENEW` renewals (`engine/stream/session.rs:1470-1484`) during unbounded graceful drain until peer `ST_FIN`.
     - `admit_transit` (`admission.rs:50-141`) & `admit_endpoint` (`admission.rs:144-232`):
       - Subscribe `let mut shutdown_rx = scope.subscribe_shutdown();` before checking `scope.is_shutting_down()`.
       - Pre-check `if scope.is_shutting_down() { return Err(CoreError::Closed); }` **before** invoking `scope.auth_gate.authorize(...)` (so a shutting-down scope never queues on `auth_concurrency` or invokes `Authorizer::authorize`).
       - Race `wait_shutdown(&mut shutdown_rx)` on `Either::Left` of `race2` around `scope.auth_gate.authorize(...)` (`L90-L101` and `L176-L187`), dropping the `authorize(...)` future immediately on shutdown and returning `Err(CoreError::Closed)`. This cancels **both** `auth_concurrency`-queued callers (dropping their `CloseableSemaphore::acquire` waiter) and actively-executing `Authorizer::authorize` calls (dropping the future and releasing their `auth_concurrency` permit cleanly so draining Stream renewals are never starved) in `0 ms`.
       - Re-check `if scope.is_shutting_down() { return Err(CoreError::Closed); }` **immediately after `authorize(...)` completes** — before `LeaseHandle::new` (`L103` / `L189`), `track_transit` / `track_endpoint` (`L111` / `L197`), and `responder.commit(...)` (`L116` / `L205`) — so a shutdown racing with `authorize()` completion neither constructs/tracks a lease, nor inserts into `SetupReplay`, nor acquires a session permit.
     - On `Err(CoreError::Closed)` when `scope.is_shutting_down()`, callers (`engine/stream/mod.rs:142-153, 208-219, 256-274` and `engine/datagram/inbound.rs:186-189, 564-575, 632-650`) record the failure metric and skip best-effort `50 ms` `SETUP_ERR` transmission, dropping `PendingPermit`, `NodePendingPermit`, and `PendingSetup` in `0 ms` even when `AuthLimits::auth_timeout == MAX_AUTH_TIMEOUT (5 s)` or `auth_concurrency` is saturated.
  3. **`engine/stream/serve.rs`:**
     - Subscribe `let mut shutdown_rx = scope.subscribe_shutdown();` before `L79`, pre-check `scope.is_shutting_down()`, use `confirm_deadline = clock.now().saturating_add(scope.setup_timeout)` (`L79`), and race `wait_shutdown(&mut shutdown_rx)` on `write_frame(SETUP_OK)` (`L80-L85`) in addition to the existing `AwaitingConfirm` race (`L104-L117`) and any 1.0 RTT initial-`ST_DATA` `TrafficGate::Delay` `sleep_paced` (`L181`).
     - Unify `L208` and `L253` into **one** `post_confirm_deadline = clock.now().saturating_add(scope.setup_timeout)`: check `scope.is_shutting_down()` before `handler.open` and before `OPEN_OK`, and race `wait_shutdown(&mut shutdown_rx)` on **both** `handler.open` (`L209-L219`) and `write_e2e_record(OPEN_OK)` (`L254-L274`).
     - On local shutdown cancellation (`CoreError::Closed` with `scope.is_shutting_down()`): when `wait_shutdown` cancels `sleep_paced` at `L181` (1.0 RTT initial-`ST_DATA` `TrafficGate::Delay`), `serve_stream_destination` also skips `send_best_effort_terminal_close` (`L182-L190, L309-L333`) and returns `Err(CoreError::Closed)` immediately; likewise, on shutdown cancellation of `handler.open` or `OPEN_OK`, drop the future, skip both `CLOSE_SEND_TIMEOUT` `TARGET_*` and `writer.shutdown()` waits (`L230-L247`), and return `Err(CoreError::Closed)` immediately, releasing `SessionPermit` in `0 ms`. Non-shutdown failures (`Timeout`, `TargetRefused`, `Busy`, `Denied`, lease cancel, MTU floor) retain the existing `CLOSE_SEND_TIMEOUT`-bounded `send_best_effort_terminal_close` / `TARGET_*` + `writer.shutdown()` behavior.
  4. **`engine/stream/splice.rs`:**
     - `handle_stream_transit` (`L66`): subscribe `shutdown_rx = scope.subscribe_shutdown()`, pre-check `scope.is_shutting_down()`, use `setup_deadline = clock.now().saturating_add(scope.setup_timeout)`, and race `wait_shutdown(&mut shutdown_rx)` across `handler.open` (`L93-L103`), downstream `write_frame` + `read_setup_reply` (`L134-L145`), upstream `SETUP_ERR` / `SETUP_COOKIE` forward (`L156-L171`), and upstream `write_frame(&mut *left_w, &ok_wire, &*clock)` (`L198-L203`).
     - **Critical `SETUP_OK` failure/cancellation isolation (`L198-L224`):** Move `write_frame(&mut *left_w, &ok_wire, &*clock)` (under `setup_deadline` raced with `wait_shutdown`) **outside** the `pre_ok` `SETUP_ERR` fallback so failing or cancelling `write_frame(&mut *left_w, &ok_wire, &*clock)` returns `Err(err)` immediately **WITHOUT** falling through to `write_frame_best_effort(SETUP_ERR)` on `left_w` — matching `datagram/inbound.rs:443-457` and eliminating any risk of corrupting a partially-written `SETUP_OK` frame on `left_w`.
     - **Shutdown-cancelled `pre_ok` skip (`L213-L223`):** On a `pre_ok` failure caused by local shutdown (`err == CoreError::Closed && scope.is_shutting_down()`), skip `write_frame_best_effort(SETUP_ERR)` and return `Err(CoreError::Closed)` immediately, releasing `pending_permit`, `node_pending_permit`, `pending_setup`, and `session_permit` in `0 ms`. Non-shutdown `pre_ok` failures still emit best-effort `SETUP_ERR` bounded by `CLOSE_SEND_TIMEOUT = 50 ms`.
  5. **`engine/datagram/serve.rs`:**
     - Subscribe `let mut shutdown_rx = scope.subscribe_shutdown();` before `L76`, pre-check `scope.is_shutting_down()`, use `confirm_deadline = clock.now().saturating_add(scope.setup_timeout)` (`L76`) and `open_deadline = clock.now().saturating_add(scope.setup_timeout)` (`L208`), and race `wait_shutdown(&mut shutdown_rx)` on `binding.send_reliable_until(SETUP_OK)` (`L77-L79`) in addition to existing `AwaitingConfirm` (`L96-L105`) and `DatagramEndpointHandler::open` (`L208-L217`).
     - If shutdown cancels `binding.send_reliable_until(SETUP_OK)` (pre-`SETUP_OK`), return `Err(CoreError::Closed)` immediately with zero wire wait. If local shutdown cancels post-`SETUP_OK` `AwaitingConfirm` (`L92-L94, L109, L136-L138`) or `DatagramEndpointHandler::open` (`L201-L204, L229-L232, L245-L249`), attempt a single synchronous non-blocking `binding.send_now(close_pkt)` (zero `.await` / zero `50 ms` `CLOSE_SEND_TIMEOUT` wait) and return `Err(CoreError::Closed)` immediately; non-shutdown failures continue calling `send_dest_e2e_close` (`binding.send_best_effort`, `50 ms`).
  6. **`engine/datagram/inbound.rs`, `engine/datagram/port.rs`, `engine/context.rs` & `host/scope.rs`:**
     - Datagram Transit setup (`inbound.rs:205`): subscribe `shutdown_rx = scope.subscribe_shutdown()`, pre-check `scope.is_shutting_down()`, use `setup_deadline = clock.now().saturating_add(scope.setup_timeout)`, and race `wait_shutdown(&mut shutdown_rx)` across `handler.open` (`L252-L260`), `SetupReplies::send` (`L329-L333`), `replies.next_reply` (`L343-L347`), and `left.send_reliable_until(SETUP_OK)` (`L443-L449`, which already returns immediately without calling `send_dg_setup_err`). In `send_dg_setup_err` (`L632-L650`), skip `port.send_best_effort` when `err == CoreError::Closed && scope.is_shutting_down()`; on `SETUP_ERR` (`L496`) and `SETUP_COOKIE` (`L539`), **BOTH** pre-check `scope.is_shutting_down()` (skipping `left.send_best_effort` if already shutting down) **AND** race `wait_shutdown(&mut shutdown_rx)` around `left.send_best_effort` so shutdown arriving mid-`50 ms` wait on a stalled `left` link also drains in `0 ms`.
     - **`CookieRetryCache` TOCTOU elimination, `wait_signal` cancellation & `ScopeInstance`-drop cleanup (`context.rs:463-480, 650-682`, `inbound.rs:508-542`, `port.rs:792-804`, `host/scope.rs:527-533`):**
       - *Accurate resource ownership:* On receiving `SETUP_COOKIE`, `handle_datagram_setup` returns immediately at `inbound.rs:542`, which **already drops `pending_permit`, `node_pending_permit`, and `admitted.pending_setup`**. Therefore `hold_for_cookie_retry` + `CookieRetryCache` hold **ONLY** `OutboundPortHold` (keeping the outbound `DatagramPort` receive pump alive) plus the cached outbound `Binding` (holding one outbound `SlabTable` CID slot and its `OutboundPortHold`) — **NOT** `max_pending` or `per_peer_pending` permits.
       - *Unified configurable expiry:* Scale both `CookieRetryCache`'s `expires_at` (`inbound.rs:513`) and `hold_for_cookie_retry`'s deadline (`port.rs:801`) to `expires_at = now.saturating_add(scope.setup_timeout)` (preserving exact `3 s` default per `docs/core-spec.md §10.2`, while letting `setup_timeout > 3 s` preserve the cached outbound `Binding` + stable `source_tag` across high-RTT retries and letting `setup_timeout = 1 s` reclaim outbound `SlabTable` CID slots and `OutboundPortHold` in `1 s`).
       - *Eliminating the shutdown TOCTOU race:*
         1. In `inbound.rs:508-542`: subscribe `hold_shutdown_rx = scope.subscribe_shutdown()` and `expiry_shutdown_rx = scope.subscribe_shutdown()`, and check `if scope.is_shutting_down() { return; }` **before** `record_cookie_retry` / `hold_for_cookie_retry`.
         2. In `ScopeCore::record_cookie_retry` (`context.rs:463-480`, returning `Option<u64>`): **while holding the `self.cookie_retry_links` mutex**, check `if self.is_shutting_down()`. If shutting down, do **NOT** insert `state` — release the mutex, drop `state` strictly outside the mutex, and return `None` (so `inbound.rs` returns immediately without spawning `hold_for_cookie_retry` or the expiry task). Because `ScopeCore::begin_shutdown()` closes `self.sessions` (making `self.is_shutting_down() == true`) **before** locking `self.cookie_retry_links` to `cache.clear()`, total lock ordering on `cookie_retry_links` makes post-shutdown insertion impossible under any interleaving.
         3. On `Some(seq)`, invoke `hold_for_cookie_retry(out_port, expires_at, hold_shutdown_rx, Arc::clone(&clock), &*scope.runtime.spawner)` and spawn the `CookieRetryCache` expiry task (holding `Weak<ScopeCore>` and `expiry_shutdown_rx`).
         4. On expiry-task exit (whether woken by shutdown/drop signal or `expires_at`), call `sc.expire_cookie_retry(&cookie_retry_key, seq, clk.now())` **unconditionally** (`CookieRetryCache::expire` removes the exact `(key, seq)` entry even when woken before `expires_at`).
       - *Using `wait_signal` (`context.rs:841-850`) & breaking the `ScopeInstance`-drop ref cycle:*
         1. Use `race2(wait_signal(&mut shutdown_rx), clock.sleep_until(expires_at))` — **NOT** `wait_shutdown` — in **BOTH** `hold_for_cookie_retry` (`port.rs:792-804`) and the `CookieRetryCache` expiry task (`inbound.rs:530-535`). Unlike `wait_shutdown` (which parks forever if the sender drops while `false`), `wait_signal` wakes immediately both when `begin_shutdown()` sends `true` **and** when `ScopeCore::shutdown_tx` drops without `begin_shutdown()`.
         2. Change `SingleScopeResolver` (`context.rs:650-682`) from strong `Arc<ScopeCore>` to `Weak<ScopeCore>` (preserving 0 heap allocations on unknown `ScopeKid` / bad `mac1` while ensuring an outbound-only `DatagramPort`'s `PortState.resolver` never pins `ScopeCore` alive) and clear `self.core.cookie_retry_links` (dropping evicted `Binding`s strictly outside the mutex) inside `ScopeInstance::drop` (`host/scope.rs:527-533`) before `self.ports.standalone().shutdown_ingress()`. Consequently, dropping a `ScopeInstance` **without** calling `begin_shutdown()` immediately drops `ScopeCore::shutdown_tx`, wakes `wait_signal` in both tasks, drops `OutboundPortHold`, and retires the idle outbound `DatagramPort` in `0 ms`!
- **Explicit Category II Exclusions (Fixed at `SETUP_TIMEOUT = 3 s`):**
  1. `engine/stream/mod.rs:43` (`read_setup_fwd`): executes **before** `ScopeKid` identifies the target `ScopeInstance` and before `mac1` verifies sender authenticity. Must stay fixed at `3 s` uniformly across standalone `ScopeInstance` and multi-scope `Node` to prevent unauthenticated pre-identification slowloris.
  2. `protocol/fragment.rs:348, 367` (`FragmentReassembler` active & completed TTL = `3 s`) + `constants.rs:203-207` (`FRAG_RETRY_DELAYS = [150, 300, 600] ms`, Spec §5.6): lives per shared `DatagramPort` (multiplexing multiple scopes on a `Node`) and is coupled to the fixed `[150, 300, 600] ms` fragment retry schedule. Must stay fixed at `3 s`.
  3. `constants.rs:158` (`STREAM_WRITE_RETRY_BUDGET = 3 s`, Spec §3.2 & §6.4): steady-state and framing per-write retry budget with `10..200 ms` exponential backoff; remains fixed at `3 s` (still bounded by the outer `setup_deadline` during setup if `setup_timeout < 3 s`).
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):**
  - Unchanged — zero new `CoreError` variants. Timeouts return `CoreError::Timeout` (`FailureClass::PathFailure`, `is_retryable() == true`); shutdown cancellations return `CoreError::Closed` (`FailureClass::LocalInvalid`, `is_retryable() == false`).
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `ScopeBuilder::with_setup_timeout` is `const fn`, matching `ScopeBuilder::with_cookie_rotation` (`host/scope.rs:99`).
  - Zero `serde` impact (`ScopeBuilder` and `ScopeInstance` do not derive `serde`).
- **Semver & Breaking-Change Discipline:**
  - **100% additive (minor semver):** `ScopeLimits` (`engine/context.rs:39-46`) is **not** `#[non_exhaustive]` and currently holds strictly `usize` capacity counts; adding a `pub setup_timeout: Duration` field to `ScopeLimits` would break every existing `ScopeLimits { max_pending, max_sessions, max_datagram_ports }` struct literal. Placing `with_setup_timeout(Duration)` on `ScopeBuilder` and `setup_timeout(&self) -> Duration` on `ScopeInstance` matches `ScopeBuilder::with_cookie_rotation(Duration)` (`host/scope.rs:99`) with zero breakage.

---

## 3. Generality Test

1. **Archetype 1 — Enterprise External-IdP / Multi-Hop WAN Deployment:**
   - *Use case:* A multi-region corporate or satellite-backhaul deployment running 2–3 hop Confluence paths (`300–400 ms` per-hop RTT) whose verifiers configure `AuthLimits::auth_timeout = 4 s` to validate short-lived OIDC/mTLS credentials against an external identity provider.
   - *How it uses the exact proposed API:* Calls `ScopeInstance::builder(kp, rt).with_auth_limits(AuthLimits { auth_timeout: Duration::from_secs(4), ..Default::default() }).with_setup_timeout(Duration::from_secs(12))` on Originator, Transits, and Destination so multi-hop cookie challenges plus remote IdP authorization complete reliably within `12 s` (while preserving `18 s` of wall-clock skew margin under `±30 s` `SETUP_FRESHNESS_WINDOW`, and keeping Category II pre-auth Stream header reads and `FragmentReassembler` fixed at `3 s`).
2. **Archetype 2 — On-Demand Serverless / Cold-Start Endpoint Host:**
   - *Use case:* A sandboxed compute or container-hosting platform publishing Stream and Datagram Endpoints where `StreamEndpointHandler::open` / `DatagramEndpointHandler::open` wakes a suspended VM or container backend socket strictly after 1.0 RTT confirmation (`4–8 s` cold-start latency).
   - *How it uses the exact proposed API:* Configures `ScopeInstance::builder(kp, rt).with_setup_timeout(Duration::from_secs(10))` on both the waking Destination scope and dialing Originators so post-confirm `open` + `OPEN_OK` (sharing one unified `10 s` deadline) completes without spurious `TARGET_UNREACHABLE` timeouts, while `scope.begin_shutdown()` still cancels in-flight cold starts and drains `scope.is_drained() == true` immediately.
3. **Archetype 3 — Tight-SLO DoS-Hardened LAN Edge Gateway:**
   - *Use case:* A high-density datacenter edge verifier operating on sub-millisecond LAN links that wants rapid reclamation of `AwaitingConfirm` pending permits (`PendingPermit`, `NodePendingPermit`, `PendingSetup`) and Datagram Transit `CookieRetryCache` `Binding` / `OutboundPortHold` slots under abusive connection floods.
   - *How it uses the exact proposed API:* Configures `ScopeInstance::builder(kp, rt).with_setup_timeout(Duration::from_secs(1))` and inspects effective clamped configuration via `scope.setup_timeout()` (and `Debug` formatting on `ScopeBuilder`), recycling unconfirmed setups and unconsumed cookie-retry bindings three times faster than the `3 s` default while leaving Category II fragment reassembly and write-retry constants intact.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1–6:* Preserved unchanged; `setup_timeout` introduces zero payload parsing, cross-plane mixing, carrier policy, or routing changes.
  - *Invariant 7 (Replay-safe 1.0 RTT deferred open):* Preserved and strengthened — Destination handlers still open strictly after `ee`-authenticated confirmation, bounded by a single unified `scope.setup_timeout` (for Stream `open + OPEN_OK`), `lease.cancelled()`, MTU floor, and `wait_shutdown`, and verifier admission checks `is_shutting_down()` before `responder.commit()` so shutdown never commits spurious replay-cache entries.
  - *Invariant 8 (Symmetric fail-closed auth & host sovereignty):* **Strengthened** — resolves the `AuthLimits::auth_timeout (<= 5 s)` vs. hardcoded `SETUP_TIMEOUT (3 s)` contradiction, keeps `setup_timeout` strictly local host policy, and enforces immediate `0 ms` cancellation on `begin_shutdown()` across every verifier admission (`admit_transit` / `admit_endpoint`) and Category I setup phase while keeping `AuthGate::concurrency` open so active gracefully-draining Stream Destination sessions continue completing in-band `e2e::ST_RENEW` renewals until peer `ST_FIN`.
  - *Invariant 9 (Honest path & MTU failure surfacing):* Preserved and strengthened — expired setup phases surface honest `CoreError::Timeout` (`FailureClass::PathFailure`), shutdown aborts surface `CoreError::Closed`, and `handle_stream_transit` never corrupts a partially-written `SETUP_OK` by falling through to `SETUP_ERR`.
  - *Invariant 10 (Zero default endpoints & unlinkable rootless scopes):* Preserved; each `ScopeInstance` configures its own independent `setup_timeout` without affecting peer scopes on a shared `Node`.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Zero non-goals introduced.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`). No secret material affected.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Uses exclusively the injected monotonic `Clock::now()` and `Clock::sleep_until(...)` via Core's `with_deadline` / `with_deadline_val` / `race2` / `wait_shutdown` / `wait_signal` combinators. Zero concrete executor or OS timer coupling.
- **Hot-Path Allocation, Lock Hierarchy, DoS Bounding & Graceful Shutdown ([docs/core-spec.md §4.8, §6.8, §8.3, §9.3](../core-spec.md#68-graceful-shutdown--draining)):**
  - **Zero hot-path regression:** `setup_timeout` is an immutable `Duration` field on `ScopeCore`, read solely on cold setup control paths; weakening `SingleScopeResolver` to `Weak<ScopeCore>` preserves `0` heap allocations on pre-DH `ScopeKid`/`mac1` rejection and steady-state Datagram hot paths.
  - **Zero new locks / strict lock hierarchy preserved:** Adds zero mutexes or lock-ordering edges. Inside `ScopeCore::record_cookie_retry`, `self.is_shutting_down()` uses only lock-free/leaf checks under `cookie_retry_links`, and any rejected or evicted `BoxedCookieState` (`Binding`) is dropped strictly **outside** the `cookie_retry_links` mutex (preserving `cookie_retry_links` as a leaf mutex that never nests with `DatagramPort::state` or `DatagramPort::slab`). Same for `ScopeInstance::drop`'s `clear_cookie_retry_links()`.
  - **Pending-Permit & Multi-Scope `Node` DoS Bounding:**
    1. Pre-scope Stream `read_setup_fwd` (`stream/mod.rs:43`) and per-`DatagramPort` `FragmentReassembler` (`protocol/fragment.rs:348, 367`) remain fixed at `3 s` (Category II), so **unauthenticated** peers can NEVER hold `NodePendingPermit` or shared-port fragment buffers past `3 s` regardless of any mounted scope's `setup_timeout`.
    2. An authenticated setup on a mounted scope with `setup_timeout` up to `MAX_SETUP_TIMEOUT = 15 s` can hold `NodePendingPermit` + `PendingPermit` + `PendingSetup` during `admit_transit` / `admit_endpoint`, Transit setup forwarding, or Destination `AwaitingConfirm` only **after** passing `ScopeKid` + `mac1` + `mac2` flood cookies + `Noise_IK` auth, strictly capped by `ScopeLimits::max_pending`, `AuthLimits::per_peer_pending`, `NodeLimits::max_pending`, `AuthLimits::auth_timeout` (`<= 5 s`), and `<= 15 s` (leaving `>= 15 s` NTP skew margin under `±30 s` `SETUP_FRESHNESS_WINDOW`).
    3. Post-confirm Stream Destination (`open` + `OPEN_OK`) drops all pending permits upon confirmation (`stream/serve.rs:170-172`) and executes within **one** unified `<= setup_timeout` (`<= 15 s`) budget.
    4. `hold_for_cookie_retry` + `CookieRetryCache` hold **only** `OutboundPortHold` + cached `Binding` (outbound `SlabTable` CID slot, bounded by `CookieRetryCache::max_entries = max_pending.clamp(16, 1024)` at `context.rs:247`) — never `PendingPermit`, `NodePendingPermit`, or `PendingSetup` — are TOCTOU-free against `begin_shutdown()`, and release immediately on either `begin_shutdown()` or `ScopeInstance` drop via `wait_signal`.
  - **Graceful Shutdown & Draining (`docs/core-spec.md §6.8`):** Keeping `AuthGate::concurrency` open inside `ScopeCore::begin_shutdown()` (closing only `pending` and `sessions`, strictly conforming to §6.8) preserves in-band `e2e::ST_RENEW` renewals for active gracefully-draining Stream Destination sessions until peer `ST_FIN`, while pre-/post-checking `scope.is_shutting_down()` and racing `wait_shutdown` on `Either::Left` around `scope.auth_gate.authorize(...)` in `admit_transit` / `admit_endpoint` and across every Category I setup phase (including `sleep_paced` and `left.send_best_effort` on `SETUP_ERR`/`SETUP_COOKIE`), using `wait_signal` + TOCTOU-free `record_cookie_retry` for cookie-retry holds, and skipping async `CLOSE_SEND_TIMEOUT` (`50 ms`) error waits on local shutdown cancellation guarantee `scope.begin_shutdown()` drains all pending setups (`scope.is_drained() == true` once no active Stream sessions remain draining) in **exact `0 ms`** even when `setup_timeout == MAX_SETUP_TIMEOUT (15 s)`, `auth_timeout == MAX_AUTH_TIMEOUT (5 s)`, `auth_concurrency` is saturated, and every carrier writer is stalled.
  - **Safe Logging:** `ScopeBuilder::Debug` logs only `setup_timeout` (a non-secret `Duration`), preserving zero logging of raw credentials, secret keys, or untrusted error strings.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - **100% byte-for-byte v1 wire-compatible.** Zero changes to frame layouts, opcodes, cryptographic primitives, domain-separation strings, error codes, or transcripts.
  - Asymmetric peer configuration safety: if Originator configures `12 s` while Destination keeps the default `3 s`, an unconfirmed setup simply times out cleanly on Destination at `3 s` with standard `AwaitingConfirm` teardown (identical to packet loss today); wire interoperability is completely unaffected.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `SETUP_TIMEOUT` / `MIN_SETUP_TIMEOUT` / `MAX_SETUP_TIMEOUT` (`confluence_core::constants`), `ScopeBuilder::with_setup_timeout`, and `ScopeInstance::setup_timeout` (`confluence_core`) are ordinary public items available under default Cargo features.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` APIs, zero consumer-specific branching, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** Rustdoc on `ScopeBuilder::with_setup_timeout`, `SETUP_TIMEOUT`, `MIN_SETUP_TIMEOUT`, and `MAX_SETUP_TIMEOUT` uses strictly public behavioral terminology (zero internal `pub(crate)` names or internal PR numbers), explicitly lists all configurable scope-owned setup phases, all fixed `3 s` boundaries, clamping bounds `[1 s, 15 s]`, and immediate cancellation on `begin_shutdown()`, reinforced by `docs/outer-crate-dev-guide.md §7.1` updates.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Wrapping `ScopeInstance::dial_*` or `EndpointHandler::open` in an outer timeout:**
   - *Attempted design:* Leave Core hardcoded at `3 s` and wrap `scope.dial_stream` / `scope.dial_datagram` or `EndpointHandler::open` in an outer `10 s` or `1 s` timer.
   - *Concrete failure (protocol correctness & liveness):*
     1. An outer `10 s` wrapper **cannot extend** Core's internal `3 s` `with_deadline` inside `origin.rs`, `stream/serve.rs`, `stream/splice.rs`, `datagram/serve.rs`, `datagram/inbound.rs`, or `hold_for_cookie_retry` — Core unconditionally aborts at `3.0 s` with `CoreError::Timeout` (and still breaks whenever a verifier uses Core's own legal `AuthLimits::auth_timeout = 4 s`!).
     2. An outer `1 s` wrapper on Originator **cannot shorten** Destination's `AwaitingConfirm` (`PendingPermit` / `NodePendingPermit` / `PendingSetup` hold) or Transit's `hold_for_cookie_retry` / setup-forward deadline on a verifier host.
2. **Workaround B — Scaling the injected `Clock` to stretch or shrink `SETUP_TIMEOUT`:**
   - *Attempted design:* Inject a custom `Clock` wrapper ticking at `1/3×` speed so `SETUP_TIMEOUT` (`3 s`) effectively takes `9 s` of real time.
   - *Concrete failure (security & protocol correctness):* A scaled `Clock` corrupts **every** security and protocol state machine simultaneously: it triples `SetupReplay`'s `61 s` monotonic TTL (to `183 s`, starving replay buckets), triples `SlabTable`'s `60 s` CID quarantine, breaks `AuthLimits::auth_timeout`, shifts lease expiration and `70–80%` renewal jitter away from peer wall clocks (causing premature `Expired` failures against peers!), triples `LOAD_HYSTERESIS_DURATION` (`5 s -> 15 s`) and cookie rotation (`120 s -> 360 s`), and distorts `[150, 300, 600]` ms fragment and `[150, 300, 600, 1200, 2400]` ms MTU retry schedules — directly violating Spec §1.4 and §3.2.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/`):**
  - **Clamping & `Debug`:** `ScopeBuilder::with_setup_timeout` clamps `Duration::from_millis(100)` -> `1 s`, `Duration::from_secs(60)` -> `15 s`, preserves `Duration::from_secs(10)` -> `10 s`, defaults to `3 s` (`SETUP_TIMEOUT`), exposes the clamped value via `scope.setup_timeout()`, and includes `setup_timeout` in `format!("{:?}", builder)`.
  - **Resolves `AuthLimits::auth_timeout` (`<= 5 s`) contradiction (`VirtualClock`):** Configure Destination `AuthLimits::auth_timeout = 5 s` with an `Authorizer` sleeping `4 s`; verify default `setup_timeout = 3 s` fails at `3 s` with `CoreError::Timeout`, whereas `setup_timeout = 10 s` succeeds end-to-end on both Stream and Datagram planes (and across a 2-hop multi-hop path).
  - **End-to-end Category I propagation (`VirtualClock`):**
    - Verify `setup_timeout = 10 s` allows a `5 s` delayed `SETUP_OK` / `AwaitingConfirm` / `EndpointHandler::open` / `TransitHandler::open` and a `5 s` delayed multi-hop Datagram cookie retry (`CookieRetryCache` + `hold_for_cookie_retry`) to succeed, whereas default `3 s` times out at `3 s`.
    - Verify tightened `setup_timeout = 1 s` times out `AwaitingConfirm` and releases `PendingPermit` / `NodePendingPermit` / `PendingSetup` at `1 s`, and expires unconsumed `CookieRetryCache` `Binding` + `OutboundPortHold` at `1 s`.
  - **Unified post-confirm Stream Destination budget (`VirtualClock`):** With `setup_timeout = 4 s`, delay `StreamEndpointHandler::open` by `3 s` and stall the carrier writer during `OPEN_OK`; verify `serve_stream_destination` times out at `t = 4 s` (`1 × setup_timeout`, NOT `t = 7 s`!) and releases `SessionPermit`.
  - **`stream/splice.rs` `SETUP_OK` partial-write / failure non-corruption (`VirtualClock`):** Stall or fail `left_w` after writing a partial prefix of `ok_wire` during `handle_stream_transit` (both on timeout/I/O error and on `begin_shutdown()` cancellation); verify `handle_stream_transit` returns immediately and writes **zero** `SETUP_ERR` bytes onto `left_w` after the partial `SETUP_OK` prefix.
  - **Non-shutdown best-effort error notification preservation (`VirtualClock`):** Verify non-shutdown setup failures (`Timeout`, `Denied`, `TargetUnreachable`) across `stream/mod.rs`, `stream/splice.rs`, `stream/serve.rs`, `datagram/serve.rs`, and `datagram/inbound.rs` still emit their wire error frames (`SETUP_ERR`, `TARGET_*`, `e2e::DG_CLOSE`) bounded by `CLOSE_SEND_TIMEOUT = 50 ms`.
  - **Category II fixed `3 s` isolation (`VirtualClock`):** Even when a mounted scope configures `setup_timeout = 15 s`:
    1. Pre-scope inbound Stream `read_setup_fwd` (`Node::accept_stream` and `ScopeInstance::accept_stream`) still times out at exactly `3 s`.
    2. `FragmentReassembler` active and completed entries on `DatagramPort` still expire at `3 s`, and fragment burst retries still fire at `[150, 300, 600] ms`.
    3. `STREAM_WRITE_RETRY_BUDGET` remains `3 s`.
- **Graceful Shutdown, Verifier Admission & `ScopeInstance`-Drop Immediate-Drain Tests (`VirtualClock`, `MAX_SETUP_TIMEOUT = 15 s`, `MAX_AUTH_TIMEOUT = 5 s`):**
  - Configure `setup_timeout = MAX_SETUP_TIMEOUT` (`15 s`) and `AuthLimits::auth_timeout = MAX_AUTH_TIMEOUT` (`5 s`) and prove calling `scope.begin_shutdown()` drains **immediately** (`scope.is_drained() == true` after `spawner.drive_until_idle()`, with **0 ms** clock advancement!) across EVERY setup & admission site:
    1. **Verifier `admit_transit` & `admit_endpoint` stalled in a `5 s` `Authorizer::authorize`** (and queued behind saturated `auth_concurrency`) on BOTH Stream and Datagram planes: verify `PendingPermit`, `NodePendingPermit`, and `PendingSetup` drain in `0 ms`, `Authorizer::authorize` future and semaphore waiters/permits are dropped cleanly, and `LeaseHandle::new` / `track_*` / `responder.commit()` are never called;
    2. **Active gracefully-draining Stream Destination `e2e::ST_RENEW` preservation across `dest.begin_shutdown()` (`VirtualClock` regression test):** Establish an active Stream Destination session (with short renewable lease), saturate `dest`'s `auth_concurrency` with concurrent inbound pending setups stalled in `Authorizer::authorize` PLUS additional pending setups queued behind saturated `auth_concurrency`, then call `dest.begin_shutdown()`: verify (a) all concurrent pending setups (both actively executing `Authorizer::authorize` and queued behind saturated `auth_concurrency`) drain `PendingPermit` / `NodePendingPermit` / `PendingSetup` in `0 ms` and release their `auth_concurrency` permits cleanly, AND (b) while the active Stream Destination session remains gracefully draining before peer `ST_FIN`, `AuthGate::concurrency` remains open and an in-band `e2e::ST_RENEW` completes cleanly (`e2e::ST_RENEW_OK` received, lease extended) before peer sends `ST_FIN` and `dest.is_drained()` becomes `true`;
    3. Originator `stage_stream_inner` & `stage_datagram_inner` stalled in `CredentialProvider`, `carrier.dial_stream` / `open_link`, and setup reply wait;
    4. `StagedStream::confirm` & `StagedDatagram::confirm` stalled on write / `OPEN_OK`;
    5. Stream Destination stalled in `write_frame(SETUP_OK)`, `AwaitingConfirm`, 1.0 RTT initial-`ST_DATA` `TrafficGate::Delay` `sleep_paced` (`L181`, verifying `send_best_effort_terminal_close` is skipped), `StreamEndpointHandler::open`, and `OPEN_OK` write;
    6. Stream Transit `handle_stream_transit` stalled in `StreamTransitHandler::open`, downstream reply wait, and `write_frame(SETUP_OK)`;
    7. Datagram Destination stalled in `SETUP_OK` send, `AwaitingConfirm`, and `DatagramEndpointHandler::open`;
    8. Datagram Transit `inbound.rs` stalled in `DatagramTransitHandler::open`, `SetupReplies::send`, `replies.next_reply`, `SETUP_OK` send, and mid-`50 ms` `left.send_best_effort` on `SETUP_ERR` (`L496`) / `SETUP_COOKIE` (`L539`);
    9. **Stalled-carrier-writer shutdown drain:** Repeat shutdown cancellation across `stream/mod.rs` (post-admit error path), `stream/splice.rs`, `stream/serve.rs` (including `sleep_paced` at `L181`, `handler.open`, and `OPEN_OK`), `datagram/serve.rs`, and `datagram/inbound.rs` (including shutdown arriving both before and mid-`50 ms` `left.send_best_effort` on `SETUP_ERR` `L496` / `SETUP_COOKIE` `L539`) with carrier writers that block indefinitely (`Poll::Pending` / `WouldBlock`), verifying `scope.is_drained() == true` in **0 ms** (confirming shutdown-cancelled paths skip async `CLOSE_SEND_TIMEOUT = 50 ms` waits, while ready Datagram links in `DG-01` still receive synchronous `binding.send_now` `e2e::DG_CLOSE(Closed)`);
    10. Datagram Transit `hold_for_cookie_retry` + `CookieRetryCache` expiry tasks releasing `OutboundPortHold` and retiring the idle outbound-only `DatagramPort` immediately upon `scope.begin_shutdown()` without waiting `15 s`; plus unit test verifying `ScopeCore::record_cookie_retry` rejects insertion (`None`) and drops `state` immediately once `begin_shutdown()` has run (TOCTOU fix).
  - **`ScopeInstance` drop without `begin_shutdown()` (`VirtualClock`, `MAX_SETUP_TIMEOUT = 15 s`):** After a Datagram Transit scope forwards `SETUP_COOKIE` (creating both a `CookieRetryCache` entry and a `15 s` `hold_for_cookie_retry` — testing both with an unconsumed cached `Binding` and after the retry consumed the cached `Binding` leaving only `hold_for_cookie_retry`), drop the `Arc<ScopeInstance>` **without** calling `begin_shutdown()`. Verify `spawner.drive_until_idle()` with **0 ms** clock advancement immediately wakes `wait_signal`, releases `OutboundPortHold`, retires the outbound-only `DatagramPort`, and drops its underlying `DatagramLink`!
- **Invariant / Zero-Alloc Tests:**
  - Verify existing zero-allocation pre-DH `mac1` (including `SingleScopeResolver` with `Weak<ScopeCore>`) and steady-state datagram tests remain green (`0` heap allocations).
- **v1 Wire-Compatibility Verification:**
  - All existing v1 wire-format and conformance integration tests in `crates/confluence-core/tests/` (including `DG-01` Parts B & C and §10.2 `3 s` cookie-retry tests) pass unmodified.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§7.1 `ScopeBuilder::with_setup_timeout`, `ScopeInstance::setup_timeout()`, and Category I vs. Category II table).
  - [x] Update `docs/core-spec.md`:
    - [x] `§3.2`: `SETUP_TIMEOUT` default `3 s`, scope-configurable `[1 s, 15 s]` via `ScopeBuilder::with_setup_timeout`, with explicit Category II fixed `3 s` boundaries note (`read_setup_fwd`, `FragmentReassembler`, `STREAM_WRITE_RETRY_BUDGET`).
    - [x] `§5.6`: Distinguish Sender Rule 5 (`L657`, where fragment burst retries `[150 ms, 300 ms, 600 ms]` run within the sender scope's configured `setup_timeout`, default `3 s`) from Receiver Rule 2 (`L663`, where per-`DatagramPort` `FragmentReassembler` active and completed entry expiry remains fixed at `3 s`, Category II).
    - [x] `§6.1`: Originator cookie-retry handshake loop (`L803`), `StagedStream::confirm` (`L820`), and `StagedDatagram::confirm` (`L828`) use the scope's configured `setup_timeout` (default `3 s`) and cancel immediately on `begin_shutdown()`.
    - [x] `§6.2`: Datagram Step 4 `hold_for_cookie_retry` + `CookieRetryCache` outbound binding hold scaled to the scope's `setup_timeout` (default `3 s`) and released immediately on shutdown or scope drop; Stream/Datagram admission & Transit setup phases using scope `setup_timeout`, cancelling immediately on shutdown (including pre-checking `is_shutting_down()` and racing `wait_shutdown` around `left.send_best_effort` on `SETUP_ERR`/`SETUP_COOKIE`), and never writing `SETUP_ERR` after a failed/cancelled `SETUP_OK` write.
    - [x] `§6.3`: Stream Step 3 (`TrafficGate::Delay` `sleep_paced` shutdown cancellation skipping `send_best_effort_terminal_close`) and Step 4–5 unified single post-confirm `setup_timeout` budget (`EndpointHandler::open` + `OPEN_OK` transmission), plus shutdown cancellation on Stream & Datagram Destination setup phases.
    - [x] `§6.8`: `begin_shutdown()` closes only `pending` and `sessions` — intentionally keeping `AuthGate::concurrency` open so active gracefully-draining Stream Destination sessions still complete in-band `e2e::ST_RENEW` renewals during unbounded graceful drain until peer `ST_FIN` — while immediately cancelling all in-flight setup phases (Originator staging/confirmation, verifier `admit_transit`/`admit_endpoint` `Authorizer::authorize` admission — both `auth_concurrency`-queued and actively executing, Transit setup forwarding including `SETUP_ERR`/`SETUP_COOKIE` forward sends, Destination `SETUP_OK`/`AwaitingConfirm`/1.0 RTT `TrafficGate::Delay`/`open`/`OPEN_OK`, and `CookieRetryCache` / `hold_for_cookie_retry` holds) and skipping async `CLOSE_SEND_TIMEOUT` waits on shutdown-cancelled setup paths so all pending setups drain in `0 ms` even on stalled carrier writers.
    - [x] `§10.2`: Note that `3 s` is the default `SETUP_TIMEOUT` for `hold_for_cookie_retry` (matching the scope's configured `setup_timeout` in `[1 s, 15 s]`).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (Historical Record)
- **Review Round:** `1`
- **Reviewer Verdict:** `REVISE`
- **Summary of Round-1 Findings Addressed in Round 2:**
  1. Cleaned up public rustdoc in Section 2: removed the internal `PR-0007` reference and unimplemented conditional `PathSource` bullet from `ScopeBuilder::with_setup_timeout`'s public rustdoc (moving `PR-0007` coordination to a separate internal note outside rustdoc), replaced all private `pub(crate)` symbol names with clear public behavioral terminology, and explicitly included updating `constants::SETUP_TIMEOUT`'s doc comment (`constants.rs:151`) to reflect that `3 s` is the default per-scope setup timeout and fixed Category II boundary.
  2. Closed the verifier-side `admit_transit` / `admit_endpoint` shutdown-drain gap (`engine/admission.rs:90-101, 176-187` & `engine/context.rs:603-617`): specified calling `self.auth_gate.close()` in `ScopeCore::begin_shutdown()`, checking `scope.is_shutting_down()` before `auth_gate.authorize(...)` and before `responder.commit()`, racing `wait_shutdown(&mut shutdown_rx)` around `scope.auth_gate.authorize(...)` in both functions, and adding a `VirtualClock` immediate-drain test covering `admit_transit` and `admit_endpoint` stalled in a `5 s` `Authorizer::authorize`.
  3. Fixed `stream/splice.rs:198-224` `SETUP_OK` failure/cancellation handling so failing or cancelling `write_frame(&mut *left_w, &ok_wire, &*clock)` returns immediately without falling through to `write_frame_best_effort(SETUP_ERR)` (matching `datagram/inbound.rs:443-457` and avoiding partial-frame corruption), clarified that shutdown-cancelled pre-`SETUP_OK` / pre-`OPEN_OK` setup sites skip async `50 ms` `CLOSE_SEND_TIMEOUT` wire waits (with synchronous non-blocking `binding.send_now` on post-`SETUP_OK` `datagram/serve.rs` preserving `DG-01` while guaranteeing `0 ms` drain on stalled links), and aligned the Verification Plan with stalled-writer and non-corruption tests.
  4. Eliminated the `CookieRetryCache` shutdown TOCTOU race and `ScopeInstance`-drop leak (`engine/context.rs:463-480, 650-682`, `engine/datagram/inbound.rs:508-542`, `engine/datagram/port.rs:792-804`, `host/scope.rs:527-533`): pre-checking `scope.is_shutting_down()` before recording/holding, re-checking `self.is_shutting_down()` inside `ScopeCore::record_cookie_retry` under the `cookie_retry_links` mutex (dropping `state` outside the lock without inserting if shutting down), calling `expire_cookie_retry` unconditionally on expiry-task exit, using `wait_signal(&mut shutdown_rx)` in both `hold_for_cookie_retry` and the expiry task, breaking the standalone `SingleScopeResolver` strong-ref cycle + clearing `cookie_retry_links` in `ScopeInstance::drop`, and adding a `ScopeInstance`-drop-without-`begin_shutdown` test.
  5. Extended the `docs/core-spec.md` update checklist in the Verification & Test Plan to cover `§3.2`, `§6.2`, `§6.3`, `§6.8`, and `§10.2`.

### Round 2 (Historical Record)
- **Review Round:** `2`
- **Reviewer Verdict:** `REVISE`
- **Summary of Round-2 Findings Addressed in Round 3:**
  1. Removed `self.auth_gate.close()` from `ScopeCore::begin_shutdown()` (`L49, L167, L231, L248, L314`): explicitly documented that `ScopeCore::begin_shutdown()` keeps `AuthGate::concurrency` open (closing only `pending` and `sessions`, strictly conforming to `docs/core-spec.md §6.8`) so active gracefully-draining Stream Destination sessions can still complete in-band `e2e::ST_RENEW` renewals during unbounded graceful drain until peer `ST_FIN`. Relied instead on `admit_transit` and `admit_endpoint` pre-checking `scope.is_shutting_down()`, racing `wait_shutdown(&mut shutdown_rx)` on `Either::Left` around `scope.auth_gate.authorize(...)` (cancelling both `auth_concurrency`-queued and actively-executing `Authorizer::authorize` calls in `0 ms` and dropping waiters/permits cleanly), and re-checking `scope.is_shutting_down()` immediately after `authorize(...)` completes (before `LeaseHandle::new` / `track_*` / `responder.commit()`). Updated the `docs/core-spec.md §6.8` checklist bullet accordingly and added a `VirtualClock` regression test proving active gracefully-draining Stream Destination `e2e::ST_RENEW` completes cleanly across `dest.begin_shutdown()` while concurrent pending setups (both executing `Authorizer::authorize` and queued behind saturated `auth_concurrency`) drain in `0 ms`.
  2. Tightened `engine/stream/serve.rs`: explicitly specified that when `wait_shutdown` cancels `sleep_paced` at `L181` (1.0 RTT initial-`ST_DATA` `TrafficGate::Delay`), `serve_stream_destination` also skips `send_best_effort_terminal_close` (`L182-L190, L309-L333`) and returns `Err(CoreError::Closed)` immediately.
  3. Tightened `engine/datagram/inbound.rs`: specified BOTH pre-checking `scope.is_shutting_down()` AND racing `wait_shutdown(&mut shutdown_rx)` around `left.send_best_effort` on `SETUP_ERR` (`L496`) and `SETUP_COOKIE` (`L539`) so shutdown arriving mid-`50 ms` wait on a stalled `left` link also drains in `0 ms`.
  4. Qualified ``[`crate::Node`]`` and ``[`crate::constants::STREAM_WRITE_RETRY_BUDGET`]`` intra-doc rustdoc links in `host/scope.rs`.
  5. Extended the `docs/core-spec.md` checklist to include `§5.6` (`L657` vs `L663`) and `§6.1` (`L803, L820, L828`) alongside `§3.2`, `§6.2`, `§6.3`, `§6.8`, and `§10.2`.

### Round 3 (Current)
- **Review Round:** `3`
- **Reviewer Verdict:** `APPROVE`
- **Context Isolation Attestation:** Confirmed (inspected ONLY `DESIGN.md`, `docs/core-spec.md`, `docs/core-prs/README.md`, `PR-0011-configurable-setup-timeout.md`, and `crates/confluence-core/`).

### Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Accurately identifies the `AuthLimits::auth_timeout` (`<= 5 s`) vs. hardcoded `SETUP_TIMEOUT` (`3 s`) contradiction and every Category I/II setup, admission, framing, and cookie-retry hazard across `crates/confluence-core/`. |
| 2 | Minimal Public API Diff | `PASS` | Minimal additive surface (`MIN_SETUP_TIMEOUT`, `MAX_SETUP_TIMEOUT`, `ScopeBuilder::with_setup_timeout`, `ScopeInstance::setup_timeout`, updated `SETUP_TIMEOUT` rustdoc) with zero `ScopeLimits` breakage and properly qualified `host/scope.rs` rustdoc links (``[`crate::Node`]``, ``[`crate::constants::STREAM_WRITE_RETRY_BUDGET`]``). |
| 3 | Generality Test | `PASS` | Three distinct deployment archetypes (multi-hop WAN external-IdP, cold-start serverless endpoint host, tight-SLO DoS-hardened LAN gateway) are served directly by the exact proposed API. |
| 4 | Core Invariant & Spec Audit | `PASS` | Verified Round-2 `self.auth_gate.close()` regression removed while preserving `0 ms` drain via `wait_shutdown` in `admit_transit`/`admit_endpoint` + active draining Stream Destination `e2e::ST_RENEW` conformance, `stream/serve.rs` `sleep_paced` shutdown skip, `datagram/inbound.rs` `SETUP_ERR`/`SETUP_COOKIE` `wait_shutdown`, TOCTOU-free `CookieRetryCache` + `wait_signal` drop cleanup, v1 wire compatibility, and full `docs/core-spec.md` §3.2/§5.6/§6.1/§6.2/§6.3/§6.8/§10.2 checklist. |
| 5 | Zero-Privilege Check | `PASS` | Ordinary public APIs under default Cargo features with zero hidden hooks and self-sufficient public rustdoc free of private symbols or internal PR references. |
| 6 | Why Not an Outer Crate | `PASS` | Demonstrates why outer timeout wrappers cannot override Core-internal `3 s` deadlines and why scaling the injected `Clock` would corrupt replay, quarantine, lease-renewal, and retry invariants. |

### Required Revisions / Rejection Rationale

- None — approved as written.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/constants.rs`, `src/host/scope.rs`, `src/engine/{admission,context,origin}.rs`, `src/engine/stream/{mod,serve,splice}.rs`, `src/engine/datagram/{inbound,port,serve}.rs`, `tests/conformance_setup_timeout.rs` — `MIN_SETUP_TIMEOUT`, `MAX_SETUP_TIMEOUT`, `ScopeBuilder::with_setup_timeout`, `ScopeInstance::setup_timeout`, shutdown-cancellable Category I setup deadlines, and full `VirtualClock` setup-timeout & `0 ms` drain conformance suite).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
