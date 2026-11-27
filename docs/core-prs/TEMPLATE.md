# PR-XXXX: <Concise Imperative Title>

| Field | Value |
| --- | --- |
| **PR ID** | `PR-XXXX` |
| **Title** | `<Concise imperative title>` |
| **Status** | `DRAFT` *(one of: `DRAFT` \| `IN REVIEW` \| `APPROVE` \| `REVISE` \| `REJECT` \| `IMPLEMENTED`)* |
| **Originating Gap(s)** | `<Seam(s) affected and concise description of the structural gap(s)>` |
| **Breaking Change?** | `No (additive)` *or* `Yes (major semver — detail migration in Section 2)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `<Seam 1: Channels | Seam 2: Path Selection | Seam 3A: CredentialProvider | Seam 3B: Authorizer/Lease | Seam 4: Endpoints/Transits>`
- **Affected Core Surface:** `<Exact module(s), trait(s), type(s), or lifecycle stage in crates/confluence-core/>`
- **Concrete Failure Mode:**
  Describe *precisely* what is currently impossible, or how attempting to build it today breaks composability, safety, or protocol correctness/liveness. Cite exact Core types/methods and execution paths—do not argue from verbosity or ergonomics alone.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// Show the exact public types, traits, methods, signatures, bounds, and
// module re-exports to be added or modified in crates/confluence-core/.
```

### Behavioral, Error & Semver Contract
- **Semantics:** `<Exact preconditions, postconditions, concurrency/cancellation behavior, and default implementations if any>`
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):** `<Specify any new or affected error paths, or state "Unchanged">`
- **Object Safety / Zero-Cost Composition / Feature Gating:** `<Confirm dyn-safety, compile-time wrapper composition, and optional serde feature gating where applicable>`
- **Semver & Breaking-Change Discipline:** `<Confirm additive-only or justify breaking change + migration path>`

---

## 3. Generality Test

Demonstrate concrete, distinct utility across **at least two independent third-party outer-crate archetypes** outside any single requesting crate:

1. **Archetype 1 — `<Independent Third-Party Crate Archetype>`:**
   - *Use case:* `<What this outer crate does>`
   - *How it uses the exact proposed API:* `<Concrete call/composition flow>`
2. **Archetype 2 — `<Distinct Independent Third-Party Crate Archetype>`:**
   - *Use case:* `<What this outer crate does — structurally distinct from Archetype 1>`
   - *How it uses the exact proposed API:* `<Concrete call/composition flow>`
3. *(Optional)* **Archetype 3 — `<Additional Archetype>`:** ...

---

## 4. Core Invariant & Spec Audit

Audit the proposal explicitly against [DESIGN.md](../../DESIGN.md) and [docs/core-spec.md](../core-spec.md):

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  `<Address every invariant touched by this change and confirm none are weakened (e.g., plane separation, channel purity, direct per-hop auth, 1.0 RTT deferred open, fail-closed auth & host sovereignty, honest path/MTU surfacing, rootless/unlinkable scopes).>`
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  `<Confirm zero introduction of app/L3/L4 parsing, QoS algorithms, passive-relay presence, cross-plane conversion/fragmentation, multiplexing, auto-routing/racing/failover, credential issuance, or privileged/global topology assumptions.>`
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  `<Confirm zero unsafe code and proper zeroization of any sensitive material.>`
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  `<Confirm zero dependency on any concrete async runtime or OS timer driver; all timers/spawns go through injected Clock/TaskSpawner with monotonic vs. wall-clock discipline preserved.>`
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  `<Confirm zero regression to pre-DH mac1 and steady-state datagram zero-allocation paths, clean lock ordering, graceful shutdown/draining compatibility, and zero logging of raw credentials, keys, or untrusted Display strings.>`
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  `<Confirm 100% byte-for-byte v1 wire compatibility (frame layouts, opcodes, crypto, error codes, transcripts).>`

---

## 5. Zero-Privilege Check

- **Public Surface Only:** Confirm every part of this capability is reachable by any external crate depending on `confluence-core` through normal documented `pub` exports.
- **Zero Hidden Hooks:** Confirm zero `#[doc(hidden)]` items, zero private callbacks/overrides, zero consumer-specific branching, and zero reliance on `__conformance` or internal test feature flags.
- **Self-Sufficient Documentation:** Confirm a third-party outer-crate author can use this capability correctly using only rustdoc and `docs/outer-crate-dev-guide.md`, with no hidden ordering or internal invariants.

---

## 6. Why Not an Outer Crate

Analyze the strongest plausible outer-crate workarounds and prove concretely why each breaks composability, safety, or protocol correctness:

1. **Workaround A — `<e.g., Wrapper Type / Decorator / Extension Trait>`:**
   - *Attempted design:* `<How an outer crate would try to build this without touching Core>`
   - *Concrete failure (composability / safety / correctness):* `<Exact proof of why it fails>`
2. **Workaround B — `<e.g., External Side-Channel / Registry / Coordinator>`:**
   - *Attempted design:* `<Alternative outer-crate approach>`
   - *Concrete failure (composability / safety / correctness):* `<Exact proof of why it fails>`

---

## Verification & Test Plan

- **Unit & Protocol-State Tests:** `<Targeted tests in crates/confluence-core/ covering happy paths, edge cases, and failure classifications>`
- **Invariant / Zero-Alloc / Concurrency Tests:** `<Tests proving Core invariants, cancellation/shutdown draining, TOCTOU safety, or 0-alloc hot paths where relevant>`
- **v1 Wire-Compatibility Verification:** `<Confirmation that existing v1 wire/conformance suites remain green without modification>`
- **Documentation Updates:**
  - [ ] Update `docs/outer-crate-dev-guide.md` with third-party usage guidance for the new/amended seam API.
  - [ ] Update `docs/core-spec.md` Section 9 (if any seam/error/stats contract note changed; N/A if unchanged).
- **Workspace Gate:**
  - [ ] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `—`
- **Reviewer Verdict:** `PENDING` *(`APPROVE` \| `REVISE` \| `REJECT`)*
- **Context Isolation Attestation:** `<Confirm reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and this PR document>`

### Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | — | |
| 2 | Minimal Public API Diff | — | |
| 3 | Generality Test | — | |
| 4 | Core Invariant & Spec Audit | — | |
| 5 | Zero-Privilege Check | — | |
| 6 | Why Not an Outer Crate | — | |

### Required Revisions / Rejection Rationale

- `—` *(Populate on `REVISE` with numbered actionable fixes, or on `REJECT` with concrete rationale; write "None — approved as written" on `APPROVE`.)*

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** `—`
- **`docs/outer-crate-dev-guide.md` Updated:** `No / Yes (<section>)`
- **Verification (`cargo test --workspace`):** `—`
