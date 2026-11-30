# Confluence Core — Feature-Request PR Gate

This directory governs every change to `crates/confluence-core/`. Before any new capability, trait method, hook, or visibility expansion enters `confluence-core`, it must pass through this PR gate.

---

## 1. Purpose & Zero-Privilege Rule

`confluence-core` is the narrow, runtime-independent, v1-wire-compatible A-to-B connectivity kernel defined by [DESIGN.md](../../DESIGN.md) and [docs/core-spec.md](../core-spec.md). Its entire external contract is the four extension seams:

- **Seam 1 — Channels:** Pure composable stream/datagram transports, live `MtuWatch`, and symmetric inbound listeners.
- **Seam 2 — Path Selection:** Pure explicit single-path resolution (`PathSource`) and structured lifecycle feedback (`PathOutcome`).
- **Seam 3 — Symmetric Auth:** Originator `CredentialProvider` (3A) and verifier `Authorizer` / revocable `Lease` / `TrafficGate` / `SessionGuard` / `SessionAuth` (3B).
- **Seam 4 — Endpoints, Transits & Edge Adapters:** Confirmed 1:1 stream/datagram endpoint handlers and named transit handlers.

Two non-negotiable governance rules protect this boundary:

1. **Formal Gate Only:** `confluence-core` evolves **exclusively** through formal Core PR proposals filed in `docs/core-prs/PR-XXXX-<slug>.md`. Unreviewed or ad-hoc Core modifications driven by an outer crate's convenience are forbidden.
2. **Zero-Privilege Rule:** No outer crate—including any in-repo reference implementation, adapter suite, or transport library—holds any special position relative to `confluence-core`. Every Core capability MUST serve generic third-party outer crates on identical terms, strictly through documented public APIs. Hidden escape hatches, `#[doc(hidden)]` hooks, consumer-specific special cases, and reliance on test/conformance-only feature flags (such as `__conformance`) are strictly prohibited.

---

## 2. Lifecycle & Review Workflow

```text
DRAFT ──► IN REVIEW ──┬──► APPROVE ──► IMPLEMENTED
                      ├──► REVISE  ──► (update PR doc) ──► IN REVIEW
                      └──► REJECT  (terminal; closed with rationale)
```

### Stage 1 — `DRAFT`
1. Copy [TEMPLATE.md](TEMPLATE.md) to `docs/core-prs/PR-XXXX-<slug>.md` using the next sequential 4-digit ID.
2. Complete the metadata header, all 6 rubric sections, and `## Verification & Test Plan` with exact Rust signatures and concrete proofs.
3. Add a row to the [PR Index](#5-pr-index) with status `DRAFT`.

### Stage 2 — `IN REVIEW` (Isolated Reviewer Protocol)
1. Set `Status: IN REVIEW` in the PR document and the [PR Index](#5-pr-index).
2. Invoke an **isolated, read-only reviewer subagent** with a strict context barrier. The reviewer MUST be fed **ONLY**:
   - `DESIGN.md`
   - `docs/core-spec.md`
   - `crates/confluence-core/`
   - The target PR document (`docs/core-prs/PR-XXXX-<slug>.md`)
3. **Strict Information Barrier:** The reviewer MUST NOT read, search, or receive any outer-crate code, outer-crate design docs, or outer-crate gap trackers. This enforces the Zero-Privilege Rule structurally: a proposal must stand solely on Core's specification, Core's codebase, and the self-contained justification in the PR document.
4. The reviewer audits Sections 1–6 verbatim against the [6-Item Review Rubric](#3-six-item-review-rubric), scores every item `PASS` / `CONCERN` / `FAIL`, issues a verdict (`APPROVE`, `REVISE`, or `REJECT`), and populates `## Review Record`.

### Stage 3 — `APPROVE` / `REVISE` / `REJECT`
Update the PR metadata header and [PR Index](#5-pr-index) to the reviewer's verdict and follow the transitions in [Verdict Semantics](#4-verdict-semantics).

### Stage 4 — `IMPLEMENTED`
Only an `APPROVE`d PR may be implemented in `crates/confluence-core/`. A PR transitions from `APPROVE` to `IMPLEMENTED` **only after all** of the following are complete:
1. Implementation in `crates/confluence-core/` matches the approved minimal public API diff (any material API expansion requires returning to `IN REVIEW`).
2. All unit, invariant, zero-allocation (if applicable), and wire-compatibility tests in `## Verification & Test Plan` pass.
3. `docs/outer-crate-dev-guide.md` is updated so third-party outer-crate authors can discover and use the capability from public documentation alone.
4. `docs/core-spec.md` is updated if any Section 9 seam contract, error taxonomy note, or observability contract changed (without altering v1 wire compatibility).
5. `cargo test --workspace` passes cleanly with zero regressions.
6. `## Review Record` logs the implementation commit/verification notes, and both the PR header and [PR Index](#5-pr-index) are updated to `IMPLEMENTED`.

---

## 3. Six-Item Review Rubric

Each rubric item corresponds 1-to-1 to Sections 1–6 of [TEMPLATE.md](TEMPLATE.md). Reviewers MUST assign an explicit `PASS`, `CONCERN`, or `FAIL` to every item.

### 1. Exact Seam Failure
*Does an outer crate hit a hard architectural wall at one of Seams 1–4—impossible to express, or breaking composability or protocol correctness—rather than merely verbose boilerplate?*

- **`PASS`**: Pinpoints a concrete, reproducible seam failure (missing capability, inaccessible Core-owned invariant/lifecycle transition, broken composition across wrappers/handlers, or correctness/liveness hazard) at an exact Core trait, type, or state boundary.
- **`CONCERN`**: Underlying blocker looks plausible, but the failure is under-specified, mixes genuine blockers with pure convenience helpers, or does not conclusively rule out existing public APIs.
- **`FAIL`**: Issue is merely verbosity/ergonomic boilerplate, is already achievable through existing public seam APIs, or asks Core to absorb an out-of-core responsibility.

### 2. Minimal Public API Diff
*Is the proposed public API change the smallest, cleanest surface possible with exact Rust signatures and clear semver discipline?*

- **`PASS`**: Gives exact Rust types, traits, methods, signatures, bounds (`Send`/`Sync`/dyn-safety), error mapping (`CoreErr` / `FailureClass` / `is_retryable()`), and semver impact (additive preferred; any breaking change rigorously justified with migration guidance), with zero leaked internals or extraneous convenience surface.
- **`CONCERN`**: Core idea is right, but the diff is wider than needed (extra helpers, over-exposed fields, unclear object-safety/allocation/feature-gating impact, or incomplete semver/error specification) and should be narrowed.
- **`FAIL`**: Vague or incomplete API diff, leaks internal state machines/locks/concrete types across a seam, introduces unjustified breaking changes, or bundles unrelated changes.

### 3. Generality Test
*Does the capability serve the general third-party outer-crate ecosystem rather than a single requesting crate?*

- **`PASS`**: Demonstrates concrete, distinct utility across **>= 2 independent third-party outer-crate archetypes** outside any single requesting crate (e.g., passive-relay carrier vs. link-encrypted wrapper; failover path racer vs. telemetry router; external OIDC/SSO verifier vs. rate/concurrency `TrafficGate` shaper; virtual L3 adapter vs. embedded RPC server), with terminology and semantics completely agnostic to any one consumer.
- **`CONCERN`**: Cites >= 2 archetypes, but they are minor variants of the same use case or at least one archetype's need is weakly substantiated.
- **`FAIL`**: Serves only one requesting crate/use case, embeds consumer-specific concepts or assumptions, or relies on contrived secondary archetypes.

### 4. Core Invariant & Spec Audit
*Does the proposal preserve every design invariant, non-goal, safety/portability rule, hot-path bound, and v1 wire compatibility requirement in [DESIGN.md](../../DESIGN.md) and [docs/core-spec.md](../core-spec.md)?*

Reviewers MUST explicitly verify all five pillars:
- **10 Core Invariants** ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)): opaque payloads & revocable leases only; strict two-plane separation & zero steady-state datagram fragmentation; pure composable locally private channels; explicit single-path 1:1 execution; passive relay vs. active transit separation; direct per-hop auth & opaque steady-state forwarding; replay-safe 1.0 RTT deferred open & explicit lifecycle; symmetric fail-closed auth & host sovereignty (local veto, `TrafficGate` strictly on `DATA`, preserved `SessionGuard`s, live `SessionAuth`); honest path & MTU failure surfacing; zero default endpoints & rootless unlinkable scopes.
- **Core Non-Goals** ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)): no application or L3/L4 parsing, no QoS/shaping/concurrency algorithms, no passive-relay presence protocol, no implicit cross-plane conversion or fragmentation, no in-core stream multiplexing, no auto-routing/discovery/racing/failover, no built-in user/credential issuance or default network control endpoints, no privileged OS or global topology assumptions.
- **Safety & Portability** ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)): `#![forbid(unsafe_code)]`, strict runtime independence (no concrete async executor or OS timer driver; injected `Clock` and `TaskSpawner`, monotonic local deadlines vs. wall-clock freshness), secret zeroization on drop, and opt-in `serde` feature gating.
- **Hot-Path & Logging Discipline** ([docs/core-spec.md §4.8, §8.3, §9.3](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)): preserves zero-allocation pre-DH `ScopeKid`/`mac1` rejection and steady-state datagram seal/forward/open paths; never logs raw credentials, secret keys, or arbitrary untrusted `Display` strings.
- **v1 Wire Compatibility** ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)): 100% byte-for-byte compatible with all v1 frame layouts, opcodes, cryptographic primitives, domain-separation strings, error codes, and handshake/control transcripts.

Scoring:
- **`PASS`**: Explicitly audits every applicable pillar above and proves zero violations, regressions, or lock/cancellation/TOCTOU hazards.
- **`CONCERN`**: No identified violation, but leaves relevant edge cases unaudited (e.g., graceful shutdown/draining, lock hierarchy, TOCTOU revocation epochs, `serde` gating, or hot-path allocation impact).
- **`FAIL`**: Violates any of the 10 Core Invariants, introduces a Core Non-Goal, requires `unsafe`, adds executor/OS-timer coupling, weakens fail-closed auth/host sovereignty/zeroization/safe logging, regresses zero-allocation hot paths, or breaks v1 wire compatibility.

### 5. Zero-Privilege Check
*Can any third-party outer crate use this capability identically using only standard public APIs?*

- **`PASS`**: Fully accessible via normal documented public items in `confluence-core`; requires zero `#[doc(hidden)]` APIs, zero hidden callbacks/hooks, zero type/crate special-casing, and zero reliance on `__conformance` or internal test features.
- **`CONCERN`**: Publicly reachable, but depends on undocumented call ordering, subtle invariants, or implicit conventions that a third-party author could not follow reliably from rustdoc and `docs/outer-crate-dev-guide.md`.
- **`FAIL`**: Depends on `#[doc(hidden)]` items, hidden hooks, conformance/test-only feature flags (`__conformance`), or privileged knowledge of Core internals.

### 6. Why Not an Outer Crate
*Is there concrete proof that outer-crate workarounds break composability, safety, or correctness?*

- **`PASS`**: Evaluates the strongest plausible outer-crate designs (wrapper structs, extension traits, decorator channels/authorizers, side-channel registries) and proves concretely why each breaks composability, type/memory safety, security (e.g., host sovereignty or TOCTOU), or protocol correctness/liveness.
- **`CONCERN`**: Analyzes workarounds plausibly, but leaves an obvious outer-crate approach unexamined or conflates boilerplate effort with structural impossibility.
- **`FAIL`**: A clean, composable, safe, and correct outer-crate solution exists, or the PR fails to rigorously examine outer-crate alternatives.

---

## 4. Verdict Semantics

Reviewers issue exactly one of three verdicts based on the 6 rubric scores:

| Verdict | Criteria | Required Action |
| --- | --- | --- |
| **`APPROVE`** | **All 6 items score `PASS`** (zero `CONCERN`, zero `FAIL`). | Cleared for implementation in `crates/confluence-core/` matching the approved API diff, followed by tests, `docs/outer-crate-dev-guide.md` update, `cargo test --workspace`, and transition to `IMPLEMENTED`. |
| **`REVISE`** | **No rejecting `FAIL`**, and one or more items score `CONCERN` (or a narrowly scoped packaging/sizing `FAIL` on Item 2 or Item 5 whose underlying seam need passes Items 1, 3, 4, and 6 and can be fixed cleanly by tightening the API). | Reviewer lists numbered, actionable required revisions in `## Review Record`. Author revises the PR doc and submits for a fresh isolated `IN REVIEW` round. No code edits in `crates/confluence-core/` are permitted until `APPROVE`. |
| **`REJECT`** | **Any `FAIL` on Items 1, 3, 4, or 6**, or an irremediable `FAIL` on Item 2 or Item 5 (e.g., no genuine seam failure, single-crate specialization, Core invariant/non-goal/wire violation, hidden-hook reliance, or valid outer-crate workaround exists). | Terminal status. Reviewer records concrete rejection rationale in `## Review Record`. The change MUST NOT be implemented in `confluence-core`; solve the requirement in an outer crate. |

---

## 5. PR Index

| PR ID | Title | Seam(s) / Originating Gap(s) | Status | Breaking | Verdict | File |
| --- | --- | --- | --- | --- | --- | --- |
| `PR-0001` | Add blanket `Arc<T>` implementations across all four extension seams | Seams 1–4: missing `impl<T: Trait + ?Sized> Trait for Arc<T>` across 12 seam traits | `IMPLEMENTED` | No (additive) | `APPROVE` (R1) | [PR-0001-blanket-arc-seam-impls.md](PR-0001-blanket-arc-seam-impls.md) |
| `PR-0002` | Expose `PublicKey::scope_kid()` and minimal read-only v1 outer demux surface | Seam 1 & Multi-Scope Node: `PublicKey -> ScopeKid` derivation and `wire::outer` classifiers/constants | `IMPLEMENTED` | No (additive) | `APPROVE` (R2) | [PR-0002-public-scope-kid-and-wire-opcodes.md](PR-0002-public-scope-kid-and-wire-opcodes.md) |
| `PR-0003` | Complete Scope & Node lifecycle and local trust administration surface | Seams 1, 3B & Host Facade: carrier unregistration, local endpoint revocation/veto inspection, `Node` membership & coordinated shutdown | `IMPLEMENTED` | No (additive) | `APPROVE` (R2) | [PR-0003-scope-node-lifecycle-management.md](PR-0003-scope-node-lifecycle-management.md) |
| `PR-0004` | Explicit inbound datagram port detachment (`DatagramIngress::detach` & `detach_datagram`) | Seam 1: clean inbound `DatagramPort` detachment without fabricating a link error | `IMPLEMENTED` | No (additive) | `APPROVE` (R2) | [PR-0004-datagram-ingress-detach.md](PR-0004-datagram-ingress-detach.md) |
| `PR-0005` | Return unsent `PacketBuf` on `DatagramLink::try_send` failure | Seam 1: unsent buffer recovery via `TrySendError` for zero-alloc retries and stacked decorators | `IMPLEMENTED` | Yes (`DatagramLink::try_send`) | `APPROVE` (R2) | [PR-0005-datagram-try-send-buffer-recovery.md](PR-0005-datagram-try-send-buffer-recovery.md) |
| `PR-0006` | Expose `PacketBuf` sensitivity marking, owned `Vec<u8>` conversions, and payload-scoped `PartialEq` | Seams 1 & 4: `mark_payload_sensitive`/`is_sensitive`, `from_vec`/`into_vec`, payload-scoped `PartialEq` *(see §6: `capacity()` dropped)* | `IMPLEMENTED` | No (additive + `PartialEq` bugfix) | `APPROVE` (R2) | [PR-0006-packetbuf-sensitivity-and-ownership.md](PR-0006-packetbuf-sensitivity-and-ownership.md) |
| `PR-0007` | Propagate `min_mtu` into `PathSource` and bound path resolution under setup timeout and shutdown | Seam 2: `PathSource::resolve_path_with_min_mtu` plus bounded timeout and shutdown race | `IMPLEMENTED` | No (additive) | `APPROVE` (R2) | [PR-0007-path-resolution-min-mtu-and-timeout.md](PR-0007-path-resolution-min-mtu-and-timeout.md) |
| `PR-0008` | Expose live path payload MTU to Datagram Destinations and complete `E2eDatagram` plane symmetry | Seams 1 & 4: `DatagramEndpointHandler::open` `payload_mtu: MtuWatch`, `E2eDatagram::payload_mtu_watch()`, and `E2eDatagramLink` | `IMPLEMENTED` | Yes (`DatagramEndpointHandler::open`) | `APPROVE` (R2) | [PR-0008-datagram-mtu-feedback-and-e2e-symmetry.md](PR-0008-datagram-mtu-feedback-and-e2e-symmetry.md) |
| `PR-0009` | Verifier session/publication auth context, dynamic revocation registration, and `SessionAuth` target exposure | Seams 3B & 4: `#12a` `SessionId`/`PublicationId`, `#12b` `add_revocation_stream`, `#15a` `SessionAuth::target` *(see §6: `scope_kid` excluded)* | `IMPLEMENTED` | Yes (`#12a` `AuthRequest` `#[non_exhaustive]`) | `APPROVE` (R2) | [PR-0009-auth-context-revocation-and-endpoint-name.md](PR-0009-auth-context-revocation-and-endpoint-name.md) |
| `PR-0010` | Lease-scoped `SessionGuard` renewal semantics | Seam 3B: Gap `#11` epoch-scoped `Lease::lease_guards` *(see §6: Gap `#13` terminally rejected)* | `IMPLEMENTED` | Yes (`Lease` `#[non_exhaustive]` + `lease_guards`) | `APPROVE` (R2) | [PR-0010-session-guard-renewal-and-traffic-gate-context.md](PR-0010-session-guard-renewal-and-traffic-gate-context.md) |
| `PR-0011` | Safely configurable per-scope setup timeout with shutdown-aware draining | Scope Setup Lifecycle & Seams 1–4: `[1 s, 15 s]` `ScopeBuilder::with_setup_timeout` + `0 ms` setup draining *(split from `PR-0007`)* | `IMPLEMENTED` | No (additive) | `APPROVE` (R3) | [PR-0011-configurable-setup-timeout.md](PR-0011-configurable-setup-timeout.md) |
| `PR-0012` | Algorithm-agnostic opcode-level padding primitives (Stream & Datagram planes) | Seams 1 & 4 + `ScopeBuilder`: hop-local `0x31 ST_PAD` / `0x21 DG_PADDED`, E2E `0x12 ST_PAD` / `0x02 DG_DATA_PADDED`, `PadPolicy`, `poll_write_padded`/`write_padded`, `send_padded` *(Pre-1.0 `0.1.0` reserved-opcode amendment)* | `IMPLEMENTED` | No (additive API; pre-1.0 reserved-opcode amendment) | `APPROVE` (R2) | [PR-0012-opcode-level-padding.md](PR-0012-opcode-level-padding.md) |

---

## 6. Rejected / Dropped Proposals Log

The isolated PR review gate operates bidirectionally, rejecting or dropping proposed Core additions that fail the seam-impossibility, minimality, or Core-boundary criteria. The following items were **rejected, dropped, or confirmed excluded** during isolated review and MUST NOT be added to `crates/confluence-core/`:

| Proposed Item | Originating PR | Disposition | Rationale & Outer-Crate Resolution |
| --- | --- | --- | --- |
| Gap `#13`: `TrafficGate` `now: MonotonicTime` parameter | [PR-0010](PR-0010-session-guard-renewal-and-traffic-gate-context.md) (Round 1) | **`REJECT` (terminal)** | Failed Rubric Items 1 & 6 (no seam impossibility): outer `TrafficGate` implementations can accept a constructor-injected `Arc<dyn Clock>` directly with full determinism, zero Core API breakage, and clean composability. Documented as the standard outer-crate pattern in `docs/outer-crate-dev-guide.md`. |
| `PacketBuf::capacity(&self)` | [PR-0006](PR-0006-packetbuf-sensitivity-and-ownership.md) (Round 1) | **`DROPPED` (rejected by review)** | Failed minimality / seam-impossibility bar: callers can already derive usable payload capacity from existing `&self` getters via `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`. Removed prior to Round-2 `APPROVE`. |
| `AuthRequest::scope_kid` (verifier `ScopeKid`) | [PR-0009](PR-0009-auth-context-revocation-and-endpoint-name.md) (Rounds 1–2) | **`EXCLUDED` (audited & confirmed)** | Audited and confirmed excluded under the seam-impossibility rubric: each verifier `ScopeInstance` has a single immutable `ScopeKeypair` known prior to `ScopeInstance::builder(keypair, runtime).with_authorizer(...)`, so outer crates bind `keypair.scope_kid()` at `Authorizer` construction without Core changes (and sharing one `Authorizer` across distinct scopes when `revocation_streams()` is used risks cross-scope revocation leakage against Invariant #10). |
