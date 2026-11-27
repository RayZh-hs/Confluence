# PR-0002: Expose `PublicKey::scope_kid()` and Minimal Read-Only v1 Outer Demux Surface

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0002` |
| **Title** | `Expose PublicKey::scope_kid() and minimal read-only v1 outer demux surface` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Seam 1 & Multi-Scope Node boundary: read-only v1 wire-identity derivation (PublicKey -> ScopeKid) and minimal read-only byte-0 outer demux classifiers + opening-frame constants (SETUP_FWD, SETUP_FRAG) are currently trapped behind crate-private modules and #[doc(hidden)] #[cfg(feature = "test-support")] __conformance` |
| **Breaking Change?** | `No (additive)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 1: Channels (shared-socket / shared-listener demuxers) & Multi-Scope Node / Identity Boundary (PublicKey -> ScopeKid)`
- **Affected Core Surface:**
  - `crates/confluence-core/src/types.rs`: `PublicKey` (L67–87) and `ScopeKid` (L144–164).
  - `crates/confluence-core/src/crypto/identity.rs`: `KID_CONTEXT = "confluence-v1-kid"` (L16), `derive_scope_kid(pk: &PublicKey) -> ScopeKid` (L64–69), and `ScopeKeypair::scope_kid(&self) -> ScopeKid` (L183–185).
  - `crates/confluence-core/src/host/node.rs`: `Node::remove_scope(&self, kid: ScopeKid)` (L296) and `Node::precheck_datagram_setup(&self, wire: &[u8]) -> bool` (L370–380).
  - `crates/confluence-core/src/protocol/setup.rs`: `precheck_datagram_setup_frame` (L557–609).
  - `crates/confluence-core/src/engine/stream/framing.rs`: `read_setup_fwd` (L52–64).
  - `crates/confluence-core/src/wire/setup.rs`: `ForwardHeader::parse` (L40–47) and `route_cid` (L535–572).
  - `crates/confluence-core/src/wire/opcodes.rs`: `pub mod outer` (L7–47).
  - `crates/confluence-core/src/wire/mod.rs`: crate-internal module doc (L1) and `pub(crate)` codec submodules (L3–10).
  - `crates/confluence-core/src/lib.rs`: `# Module Organization` doc (L9–17), private `mod crypto;` / `mod wire;` (L117–118), vs. `#[doc(hidden)] #[cfg(feature = "test-support")] pub mod __conformance` re-exporting `derive_scope_kid` (L212) and `outer` (L248).
- **Concrete Failure Mode:**
  Both halves of this proposal address a single boundary defect: Core's **read-only v1 wire-demux metadata** ([docs/core-spec.md §4.2](../core-spec.md#42-identity--pre-dh-key-derivations) and [§5.1](../core-spec.md#51-outer-frame-type-registry-byte-0)) is already implemented inside `confluence-core` and re-exported exclusively via `#[doc(hidden)] #[cfg(feature = "test-support")] __conformance`, while production outer crates have **no public API** to access either piece:

  1. **Unreachable `PublicKey -> ScopeKid` derivation without a private `ScopeKeypair`:**
     - `ScopeKid` is a first-class public Core identifier (`confluence_core::ScopeKid`) used directly by `Node::remove_scope(&self, kid: ScopeKid)` (`host/node.rs:296`), structured diagnostics, and multi-scope demultiplexing. Meanwhile, peer/scope identity everywhere across Seams 2, 3, and 4 is `PublicKey` (`HopSpec::peer`, `AuthRequest::peer`, `CredentialRequest::{verifier, destination}`, `SessionAuth::peer()`, `ScopeInstance::public_key()`).
     - Today, Core exposes `ScopeKeypair::scope_kid(&self)` (`crypto/identity.rs:183`) and `ScopeInstance::scope_kid(&self)` (`host/scope.rs:195`), which require owning the local private keypair or live `Arc<ScopeInstance>`. An outer crate holding only a `PublicKey`—such as a multi-scope `Node` orchestrator unmounting a scope by its `PublicKey`, an observability/audit bridge correlating `ScopeKid` wire/node tags with peer `PublicKey`s, or an out-of-core rendezvous/directory indexing peers by their normative 8-byte `ScopeKid`—cannot derive `ScopeKid` through any public Core API.
     - Reimplementing `BLAKE3_derive_key("confluence-v1-kid", pk.as_bytes())[0..8]` outside Core leaks Core's internal cryptographic dependency (`blake3`) and KDF domain-separation string across the Core boundary and risks silent KDF-mode bugs (e.g., calling `blake3::hash` or `blake3::keyed_hash` instead of `blake3::derive_key`, producing silently mismatched `ScopeKid`s that cause `Node::remove_scope` to return `None` and leak mounted scopes).

  2. **Shared-socket / shared-listener demuxers cannot classify Core byte-0 outer frames via `precheck_datagram_setup` alone:**
     - An outer transport carrier sharing a single OS UDP socket between raw Confluence Core v1 datagrams and a co-resident protocol (e.g., RFC 5389/8445 STUN/ICE probes in `0x00..=0x03`, NAT keepalives, or passive-relay signaling in `0x40..=0xFF`) must inspect byte 0 of inbound datagrams to decide whether a packet belongs to Confluence Core or the co-resident protocol, and whether an unknown-peer packet is an opening setup flight (`SETUP_FWD` `0x11` or `SETUP_FRAG` `0x15`) eligible for `precheck_datagram_setup`.
     - `Node::precheck_datagram_setup(&pkt)` and `ScopeInstance::precheck_datagram_setup(&pkt)` **cannot** perform full socket-level classification: as verified in `protocol/setup.rs:557–609`, `precheck_datagram_setup_frame` returns `true` **only** for unfragmented `SETUP_FWD` (`0x11`) and fragment 0 (`index == 0`) of `SETUP_FRAG` (`0x15`). It returns **`false`** for:
       - `SETUP_FRAG` (`0x15`) fragments `index >= 1`,
       - reverse setup replies on a dual-role socket (`0x12`, `0x13`, `0x14`, `0x16`), and
       - all steady-state datagram traffic (`0x20`, `0x23..=0x27`).
     - Similarly, a shared TCP/stream listener peeking byte 0 on `accept()` must positively identify `SETUP_FWD` (`0x11`)—and distinguish Stream-plane / reserved bytes from co-resident stream protocols such as TLS ClientHello (`0x16`, which is Datagram-only `SETUP_FRAG_ACK`, not a Stream opcode)—because Core's Stream `accept()` reads an 8-byte `ForwardHeader` (`FWD_HEADER`) via `read_setup_fwd` (`engine/stream/framing.rs:52–64`) and `ForwardHeader::parse` (`wire/setup.rs:40–47`), rejecting every byte `0 != SETUP_FWD` with `CoreError::Malformed` (and blocking up to `SETUP_TIMEOUT` if a non-Core client sends fewer than 8 bytes).
     - Meanwhile, Core's authoritative byte-0 occupancy table (`wire/opcodes.rs::outer`, covering 16 non-contiguous active opcodes across three ranges plus 4 normatively reserved opcodes `0x21`, `0x22`, `0x31`, `0x32`) is completely hidden from production outer crates. Hand-duplicating this sparse bitmask in every outer crate invites silent omission bugs (e.g., omitting `0x16` or `0x27`, silently stalling fragmented setups or MTU convergence) or accidental collisions with reserved opcodes `0x21`/`0x22`/`0x31`/`0x32`.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

Add strictly:
1. **Sub-Proposal #2 (approved in Round 1):** One read-only method `PublicKey::scope_kid(&self) -> ScopeKid` (preserving Layer 0 / Layer 2 acyclicity by placing the inherent impl in `crypto/identity.rs`).
2. **Sub-Proposal #3 (narrowed for Round 2):** A strictly minimal, read-only `confluence_core::wire::outer` submodule exporting **only** the 4 pure `const fn` byte-0 classifiers (`is_datagram`, `is_stream`, `is_reserved`, `is_core`) plus **only** the 2 opening-frame constants needed at Seam 1 admission/precheck boundaries (`SETUP_FWD = 0x11`, `SETUP_FRAG = 0x15`). All 14 post-opening / steady-state reply, data, and hop-control opcode constants remain crate-private in `pub(crate) mod opcodes`. Also update `wire/mod.rs:1` and `lib.rs:9–17` so public rustdoc reflects the narrowed read-only demux surface without leaking internal codec descriptions.

```rust
// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/crypto/identity.rs
// (Layer 2 inherent impl on PublicKey; Layer 0 `types.rs` stays blake3-free)
// ---------------------------------------------------------------------------

impl PublicKey {
    /// Derives the normative 8-byte unlinkable [`ScopeKid`] for this public key:
    /// `BLAKE3_derive_key("confluence-v1-kid", self.as_bytes())[0..8]` (Spec §4.2).
    ///
    /// Executes on the stack with zero heap allocations.
    #[must_use]
    pub fn scope_kid(&self) -> ScopeKid {
        derive_scope_kid(self)
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/wire/opcodes.rs
// (Add rustdoc on the 2 opening-frame constants + 4 `const fn` classifiers
//  that `wire::outer` publicly re-exports. All 14 post-opening/steady-state
//  constants — SETUP_OK, SETUP_ERR, SETUP_COOKIE, SETUP_FRAG_ACK, DG_DATA,
//  DG_CLOSE, DG_MTU, DG_RENEW, DG_RENEW_OK, DG_MTU_ACK, ST_DATA, ST_CLOSE,
//  ST_RENEW, ST_RENEW_OK — plus `is_dg_control` and `is_st_control` remain
//  strictly crate-private in `pub(crate) mod opcodes` and are NOT re-exported
//  in the public `confluence_core::wire::outer` facade.)
// ---------------------------------------------------------------------------

pub mod outer {
    /// Opening setup forward flight (`0x11`, both Stream and Datagram planes; Spec §5.1).
    ///
    /// The sole byte-0 value accepted at the start of an inbound Stream connection
    /// (`accept_stream`) and one of two opening byte-0 values accepted by
    /// `precheck_datagram_setup`.
    pub const SETUP_FWD: u8 = 0x11;

    // Crate-private post-opening setup constants (NOT publicly re-exported):
    pub const SETUP_OK: u8 = 0x12;
    pub const SETUP_ERR: u8 = 0x13;
    pub const SETUP_COOKIE: u8 = 0x14;

    /// Opening link-local datagram setup fragment (`0x15`, Datagram plane only; Spec §5.1).
    ///
    /// Along with [`SETUP_FWD`], identifies an opening Datagram setup flight eligible for
    /// `precheck_datagram_setup` (fragment 0) or reassembly on an attached `DatagramLink`.
    pub const SETUP_FRAG: u8 = 0x15;

    // Crate-private post-opening & steady-state constants (NOT publicly re-exported):
    pub const SETUP_FRAG_ACK: u8 = 0x16;
    pub const DG_DATA: u8 = 0x20;
    pub const DG_CLOSE: u8 = 0x23;
    pub const DG_MTU: u8 = 0x24;
    pub const DG_RENEW: u8 = 0x25;
    pub const DG_RENEW_OK: u8 = 0x26;
    pub const DG_MTU_ACK: u8 = 0x27;
    pub const ST_DATA: u8 = 0x30;
    pub const ST_CLOSE: u8 = 0x33;
    pub const ST_RENEW: u8 = 0x34;
    pub const ST_RENEW_OK: u8 = 0x35;

    /// Returns `true` for normatively reserved v1 outer opcodes (`0x21`, `0x22`, `0x31`, `0x32`)
    /// that Core rejects/ignores and outer protocols MUST NOT claim (Spec §5.1).
    #[inline]
    #[must_use]
    pub const fn is_reserved(op: u8) -> bool {
        matches!(op, 0x21 | 0x22 | 0x31 | 0x32)
    }

    /// Returns `true` iff `op` is an active v1 Datagram Plane outer frame opcode
    /// (`0x11..=0x16`, `0x20`, `0x23..=0x27` — the exact opcode domain accepted by Core's
    /// datagram router, Spec §5.1 & §5.7.1).
    #[inline]
    #[must_use]
    pub const fn is_datagram(op: u8) -> bool {
        matches!(
            op,
            SETUP_FWD
                | SETUP_OK
                | SETUP_ERR
                | SETUP_COOKIE
                | SETUP_FRAG
                | SETUP_FRAG_ACK
                | DG_DATA
                | DG_CLOSE
                | DG_MTU
                | DG_RENEW
                | DG_RENEW_OK
                | DG_MTU_ACK
        )
    }

    /// Returns `true` iff `op` is an active v1 Stream Plane outer frame opcode
    /// (`0x11..=0x14`, `0x30`, `0x33..=0x35`, Spec §5.1 & §5.7.2).
    #[inline]
    #[must_use]
    pub const fn is_stream(op: u8) -> bool {
        matches!(
            op,
            SETUP_FWD
                | SETUP_OK
                | SETUP_ERR
                | SETUP_COOKIE
                | ST_DATA
                | ST_CLOSE
                | ST_RENEW
                | ST_RENEW_OK
        )
    }

    /// Returns `true` iff `op` is any active or normatively reserved Confluence Core v1
    /// outer frame opcode (`0x11..=0x16`, `0x20..=0x27`, `0x30..=0x35`, Spec §5.1).
    ///
    /// Shared-socket outer protocols MUST NOT assign byte-0 discriminators for which
    /// `is_core(op)` is `true` (and SHOULD conservatively use `0x40..=0xFF` or non-colliding
    /// standard bands such as STUN `0x00..=0x03`).
    ///
    /// Note: byte `0x16` (TLS ClientHello) is a Datagram-only opcode (`is_datagram(0x16) == true`,
    /// `is_core(0x16) == true`), NOT a Stream opcode (`is_stream(0x16) == false`). Shared Stream
    /// listeners hosting TLS MUST match `0x16` before `!is_core(b)` or guard with
    /// `!is_stream(b) && !is_reserved(b)`.
    #[inline]
    #[must_use]
    pub const fn is_core(op: u8) -> bool {
        is_datagram(op) || is_stream(op) || is_reserved(op)
    }

    // `is_dg_control` and `is_st_control` remain crate-internal (not re-exported publicly).
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/wire/mod.rs
// (Replace internal L1 doc comment; keep all codec submodules `pub(crate)`.)
// ---------------------------------------------------------------------------

//! Read-only normative v1 outer wire demux metadata (Spec §5.1).
//!
//! Exposes strictly the minimal byte-0 demux surface ([`outer`]) needed by shared-socket and
//! shared-listener Seam 1 transports. All wire codecs, parsers, CID routers, E2E opcodes, and
//! post-opening steady-state/control opcodes remain crate-private.

#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod datagram;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod opcodes;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod setup;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod stream;

/// Minimal read-only normative v1 byte-0 outer demux classifiers and opening-frame constants
/// (Spec §5.1).
///
/// Exposed strictly for shared-socket and shared-listener demuxers (Seam 1). Post-opening
/// reply/data/hop-control opcodes, encrypted E2E opcodes, hop-control sub-classifiers, frame
/// parsers, and CID routers remain crate-private to preserve channel opacity (Invariant 3).
pub mod outer {
    pub use crate::wire::opcodes::outer::{
        SETUP_FRAG, SETUP_FWD, is_core, is_datagram, is_reserved, is_stream,
    };
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/lib.rs
// ---------------------------------------------------------------------------

// In `# Module Organization` (L9–17), add:
// //! - [`wire`] — Read-only v1 byte-0 outer demux classifiers and opening-frame constants ([`wire::outer`]) for Seam 1 shared-socket/listener demuxers.

// Promote Layer 2 `wire` module to `pub mod wire;` (its only public item is `wire::outer`).
pub mod wire;
```

#### Explicit Exclusions (Strict Minimalism)
- **No redundant free function `derive_scope_kid`:** `PublicKey::scope_kid(&self) -> ScopeKid` works in both method syntax (`pk.scope_kid()`) and function-pointer position (`PublicKey::scope_kid`), matching `ScopeKeypair::scope_kid(&self)` and `ScopeInstance::scope_kid(&self)` without adding duplicate crate-root entry points.
- **No secret/pre-DH crypto exports:** `derive_mac1_key`, `compute_mac1`, `derive_cookie_enc_key`, `derive_mac2_key`, and `compute_mac2` remain strictly crate-private; `PublicKey::scope_kid()` derives only a public non-secret identifier from a public key.
- **No post-opening / steady-state outer opcode constants (`SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_DATA`, `DG_CLOSE`, `DG_MTU`, `DG_RENEW`, `DG_RENEW_OK`, `DG_MTU_ACK`, `ST_DATA`, `ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`):** All 14 remain strictly crate-private in `pub(crate) mod opcodes` (retained in `#[cfg(feature = "test-support")] __conformance::outer` solely for internal conformance suites). Seam 1 channels need only plane/occupancy classification (`is_datagram`, `is_stream`, `is_reserved`, `is_core`) and opening-frame recognition (`SETUP_FWD`, `SETUP_FRAG`); keeping post-opening reply, data, and hop-control opcodes unexported enforces Core Invariant #3 cleanly with zero self-contradiction.
- **No internal wire codecs, E2E opcodes, or control sub-classifiers:** `e2e_dg`, `e2e_st`, `is_dg_control`, `is_st_control`, `route_cid`, `ForwardHeader`, `StHopHeader`, and `DgHopControlHeader` remain strictly `pub(crate)`.

### Behavioral, Error & Semver Contract
- **Semantics:**
  - `PublicKey::scope_kid(&self) -> ScopeKid`: Pure, infallible, deterministic, zero-allocation derivation satisfying `kp.public_key().scope_kid() == kp.scope_kid()` for every `ScopeKeypair`.
  - `wire::outer::SETUP_FWD` (`0x11`) and `wire::outer::SETUP_FRAG` (`0x15`): Normative v1 opening-frame byte-0 constants (Spec §5.1).
  - `wire::outer::is_datagram(op)`: `true` iff `op` is in `{0x11..=0x16, 0x20, 0x23..=0x27}` (exact opcode domain for which internal `wire::setup::route_cid` returns `Some(_)` on any `>= 8`-byte probe slice).
  - `wire::outer::is_stream(op)`: `true` iff `op` is in `{0x11..=0x14, 0x30, 0x33..=0x35}` (exact valid v1 Stream outer opcodes).
  - `wire::outer::is_reserved(op)`: `true` iff `op` is in `{0x21, 0x22, 0x31, 0x32}`.
  - `wire::outer::is_core(op)`: `true` iff `is_datagram(op) || is_stream(op) || is_reserved(op)` (`{0x11..=0x16, 0x20..=0x27, 0x30..=0x35}`).
  - All four predicates are `#[inline] pub const fn`, usable both at runtime with zero branch/allocation overhead and in compile-time `const { assert!(...) }` checks.
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):** Unchanged. Every new item is infallible.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - Pure value method and `const` items/functions; no traits introduced, zero allocation, zero dynamic dispatch.
  - Available unconditionally under default Cargo features (no `serde` or `test-support` required). Existing `#[cfg(feature = "test-support")] __conformance` paths (`__conformance::derive_scope_kid`, `__conformance::outer`) remain intact without breaking internal conformance tests.
- **Semver & Breaking-Change Discipline:** Strictly additive (`No (additive)`). Adds one inherent method on `PublicKey` and one new curated `pub mod wire` containing `pub mod outer` (6 public items total). Zero breaking changes.

---

## 3. Generality Test

1. **Archetype 1 — Shared-UDP NAT-Traversal & STUN/ICE Carrier (Seam 1):**
   - *Use case:* A third-party UDP transport crate sharing one local UDP socket across RFC 5389/8445 STUN/ICE probes (`0x00..=0x03`, per RFC 7983), custom hole-punching keepalives (`0x40..=0x4F`), and raw unencapsulated Confluence v1 datagrams so it interoperates directly with standard Confluence peers and standard STUN servers.
   - *How it uses the exact proposed API:* Asserts `const { assert!(!wire::outer::is_core(KEEPALIVE_OP)); }` at compile time; on every received UDP datagram, checks `wire::outer::is_datagram(op)`:
     - for an unknown remote peer, admits only opening setup flights (`matches!(op, wire::outer::SETUP_FWD | wire::outer::SETUP_FRAG)`) that pass `node.precheck_datagram_setup(&pkt)` before allocating/attaching a `DatagramLink`;
     - for a known remote peer (covering outbound dial replies, fragments, and all steady-state traffic), forwards every packet with `wire::outer::is_datagram(op)` opaquely into that peer's `DatagramLink` without ever distinguishing replies, data, or hop-control frames;
     - drops stray non-datagram Core/reserved bytes (`wire::outer::is_core(op) && !wire::outer::is_datagram(op)`); and
     - dispatches non-Core packets (`!wire::outer::is_core(op)`) to STUN/ICE (`0x00..=0x03`) or keepalive handlers (`0x40..=0x4F`).

2. **Archetype 2 — Multi-Protocol Shared TCP/Stream Listener (Seam 1):**
   - *Use case:* A shared port-443/custom-port TCP listener hosting raw Confluence Stream ingress alongside TLS (`byte 0 == 0x16`), HTTP (`'G'`=`0x47`, `'P'`=`0x50`), or out-of-core relay control streams on one listening socket.
   - *How it uses the exact proposed API:* Peeks byte 0 on `accept()`:
     - routes `b == wire::outer::SETUP_FWD` (`0x11`) unread into `node.accept_stream(stream)`;
     - rejects unexpected Stream-plane or reserved opening bytes (`wire::outer::is_stream(b) || wire::outer::is_reserved(b)`);
     - routes TLS (`b == 0x16`) to the TLS handler **before** any `!wire::outer::is_core(b)` fallback—or equivalently guards outer Stream protocols with `!wire::outer::is_stream(b) && !wire::outer::is_reserved(b)`—because `0x16` is Datagram-only (`is_datagram(0x16) == true` and therefore `is_core(0x16) == true`, while `is_stream(0x16) == false` and `is_reserved(0x16) == false`), ensuring TLS ClientHello is never misclassified or dropped; and
     - dispatches HTTP (`'G'`/`'P'`, where `!wire::outer::is_core(b)`) or custom outer protocols to their handlers.

3. **Archetype 3 — Multi-Scope `Node` Orchestrator & Telemetry Correlator (`Node` / Seam 2 / Seam 3):**
   - *Use case:* A multi-tenant host controller and observability exporter that mounts/unmounts Trust Scopes dynamically from declarative config carrying scope `PublicKey`s and indexes per-peer audit logs, metrics, and external route/discovery records by unlinkable 8-byte `ScopeKid` without holding private `ScopeKeypair`s.
   - *How it uses the exact proposed API:* Calls `node.remove_scope(scope_pk.scope_kid())` directly from a `PublicKey`, and computes `peer.scope_kid()` on remote `PublicKey`s surfaced by `SessionAuth::peer()`, `AuthRequest::peer`, or `HopSpec::peer` without adding `blake3` or duplicating `"confluence-v1-kid"`.

4. **Archetype 4 — Out-of-Core Blind Rendezvous / Passive-Relay Directory (Seam 1 & Seam 2):**
   - *Use case:* An out-of-core presence directory / passive-relay signaling service (kept outside Core per [DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core)) that keys peer reachability lookups by 8-byte `ScopeKid` and shares its UDP transport socket with Confluence Core datagrams.
   - *How it uses the exact proposed API:* Uses `target_pk.scope_kid()` as its canonical 8-byte lookup key and `wire::outer::{is_datagram, is_core, SETUP_FWD, SETUP_FRAG}` to reserve non-colliding registration opcodes (`0x40..=0xFF`) and demultiplex co-resident UDP packets.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque payloads & revocable leases):* Preserved; Core never parses outer protocols.
  - *Invariant 2 (Strict plane separation & zero steady-state datagram fragmentation):* Preserved; `is_datagram` and `is_stream` reflect exact normative plane boundaries (`0x15`/`0x16` strictly Datagram; `0x30..=0x35` strictly Stream).
  - *Invariant 3 (Pure, composable, locally private channels):* Preserved without contradiction; exposing **only** the 4 read-only byte-0 plane/occupancy classifiers (`is_datagram`, `is_stream`, `is_reserved`, `is_core`) plus the 2 opening-frame constants (`SETUP_FWD`, `SETUP_FRAG`) enables RFC 7983-style shared-socket/shared-listener demuxing while keeping **all 14 post-opening/steady-state constants**, `is_dg_control`/`is_st_control`, frame parsers, CID extractors, and E2E opcodes strictly crate-private. Outer channels therefore receive zero public symbols to differentiate Core steady-state data frames from Core hop-control frames (`DG_CLOSE`, `DG_MTU`, `DG_RENEW`, `ST_CLOSE`, `ST_RENEW`, etc.).
  - *Invariants 4–7 (Explicit single path, passive relay separation, direct per-hop auth, 1.0 RTT open):* Preserved; zero behavioral change.
  - *Invariant 8 (Symmetric fail-closed auth & host sovereignty):* Preserved; no secret/MAC/cookie keys are exposed, and `TrafficGate` / `Authorizer` / control-frame immunity are untouched.
  - *Invariant 9 (Honest path & MTU surfacing):* Preserved; classifying all valid Datagram opcodes via `is_datagram` prevents accidental demux drops of `0x24`/`0x27` MTU frames on shared sockets without exposing MTU frame opcodes to outer channels.
  - *Invariant 10 (Zero default endpoints & unlinkable rootless scopes):* Preserved; `ScopeKid` is derived purely from the already-public `PublicKey` via the public normative v1 KDF (`docs/core-spec.md §4.2`), exposing no cross-scope linkage or private key material.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Zero introduction of STUN/ICE, passive-relay signaling, application/L3/L4 parsing, QoS, multiplexing, auto-routing, or credential issuance inside Core; Core merely publishes its own normative v1 byte-0 demux classifiers, opening-frame constants, and `PublicKey -> ScopeKid` derivation so outer crates stay cleanly outside Core.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% safe Rust (`#![forbid(unsafe_code)]` preserved); neither `PublicKey::scope_kid()` nor `wire::outer::*` handles any secret material.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  Zero executor, timer, or OS socket dependencies; pure synchronous/const functions.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Zero-allocation hot paths:* `PublicKey::scope_kid()` runs strictly on the stack (`0` heap allocations); all four `wire::outer::is_*` classifiers are `#[inline] pub const fn` single-byte pattern matches (`0` heap allocations, constant-time branchless/bitset codegen).
  - *Lock hierarchy, graceful shutdown & safe logging:* Adds zero locks, zero background tasks, and zero logging statements.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% byte-for-byte compatible; exposes the exact normative v1 KDF (`"confluence-v1-kid"`) and exact normative v1 outer demux predicates (`docs/core-spec.md §4.2, §5.1`) without altering a single wire byte.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** Both `PublicKey::scope_kid(&self)` and `confluence_core::wire::outer::{SETUP_FWD, SETUP_FRAG, is_datagram, is_stream, is_reserved, is_core}` are standard `pub` items compiled unconditionally under default Cargo features.
- **Zero Hidden Hooks:** Directly eliminates the sole remaining incentive for an outer crate to reach into `#[doc(hidden)] #[cfg(feature = "test-support")] __conformance::{derive_scope_kid, outer}`. Uses zero `#[doc(hidden)]` APIs, zero private hooks, and zero consumer-specific special-casing.
- **Self-Sufficient Documentation:** Every public item, `crates/confluence-core/src/wire/mod.rs:1`, and `crates/confluence-core/src/lib.rs:9–17` (`# Module Organization`) carry accurate public rustdoc citing [docs/core-spec.md §4.2](../core-spec.md#42-identity--pre-dh-key-derivations) and [§5.1](../core-spec.md#51-outer-frame-type-registry-byte-0) (including the TLS `0x16` Stream vs. Datagram note), and `docs/outer-crate-dev-guide.md` §5, §6.3, and §8 will be updated so third-party authors can use both APIs from public docs alone.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Reimplementing `ScopeKid` derivation in outer crates (`blake3::derive_key("confluence-v1-kid", pk.as_bytes())[0..8]`):**
   - *Attempted design:* Every outer crate that needs `ScopeKid` from a `PublicKey` adds `blake3` as a direct Cargo dependency and hardcodes Core's KDF context string `"confluence-v1-kid"`.
   - *Concrete failure (correctness & encapsulation):*
     1. *Silent cryptographic mismatch hazard:* BLAKE3 exposes three distinct modes (`hash`, `keyed_hash`, `derive_key`). Confusing the mode or domain string compiles cleanly and silently produces a wrong `ScopeKid`—causing `Node::remove_scope(wrong_kid)` to return `None` (leaking mounted scopes) or breaking scope-indexed routing/telemetry correlation.
     2. *Leaks Core's internal crypto suite across the boundary:* Outer hosts/controllers that perform zero cryptography are forced to depend on `blake3` and track Core's internal domain-separation strings merely to map one public Core type (`PublicKey`) to another (`ScopeKid`).
     3. *Caching `(PublicKey, ScopeKid)` at `ScopeKeypair` creation fails for remote peers:* An outer crate holding only a remote peer's `PublicKey` (from `HopSpec`, `AuthRequest`, `SessionAuth`, or an external peer directory) never possesses the remote `ScopeKeypair` and therefore cannot obtain its `ScopeKid` via `ScopeKeypair::scope_kid()`.

2. **Workaround B — Relying solely on `Node::precheck_datagram_setup` / `ScopeInstance::precheck_datagram_setup` for shared-socket demuxing:**
   - *Attempted design:* An outer shared-UDP carrier calls `node.precheck_datagram_setup(&pkt)` to decide whether an inbound packet belongs to Confluence Core or an outer protocol.
   - *Concrete failure (protocol correctness & liveness):* `precheck_datagram_setup_frame` (`protocol/setup.rs:557–609`) returns `true` **only** for `SETUP_FWD` (`0x11`) and fragment 0 (`index == 0`) of `SETUP_FRAG` (`0x15`). It returns **`false`** for subsequent setup fragments (`SETUP_FRAG` `index >= 1`), all outbound dial replies (`0x12`, `0x13`, `0x14`, `0x16`), and all steady-state packets (`0x20`, `0x23..=0x27`). Using it as a socket demuxer silently drops or misroutes active sessions, MTU updates, and outbound handshakes.

3. **Workaround C — Wrapping every packet in an outer 1-byte mux header, or hardcoding Core's byte-0 opcodes in every outer crate:**
   - *Attempted design:* Either (i) prepend a custom 1-byte outer mux header before every packet on a shared socket, or (ii) copy-paste the 16 active + 4 reserved byte-0 hex constants from `docs/core-spec.md §5.1` into every outer transport crate.
   - *Concrete failure (wire interoperability & correctness):*
     1. *Outer mux headers break raw wire interoperability:* Prepending a custom byte breaks interoperability both with standard raw Confluence v1 peers (which expect byte 0 to be a raw v1 frame byte) and with standard RFC 5389/8445 STUN/ICE servers (which require RFC 7983 raw byte-0 demultiplexing on `0x00..=0x03`).
     2. *Hardcoded opcode tables drift and fail silently:* Because Core's v1 outer opcodes are non-contiguous (`0x11..=0x16`, `0x20`, `0x23..=0x27`, `0x30`, `0x33..=0x35`) with sparse reserved holes (`0x21`, `0x22`, `0x31`, `0x32`), omitting even one opcode (such as `0x16` or `0x27`) causes a shared-socket demuxer to misroute Core control frames into an outer protocol handler, silently breaking fragmented setup ACKs or path-MTU convergence. Core itself must remain the single authoritative source of its v1 outer byte-0 occupancy.

4. **Workaround D — Negative / fallthrough dispatch (`known_outer_protocols => outer_handler, _ => confluence`):**
   - *Attempted design:* On a shared UDP socket or shared TCP listener, the outer crate matches only its own co-resident protocol prefixes (e.g., STUN `0x00..=0x03`, custom keepalive `0x40..=0x4F`, or TLS `0x16`) and routes every remaining byte (`_ => confluence`) blindly into Confluence Core.
   - *Concrete failure (DoS/admission amplification, silent collision & broken multi-layer composability):*
     1. *Silent byte-0 collision hazard:* Without Core's authoritative `const fn is_core(op)`, outer crates choosing custom discriminators have no compile-time guard (`const { assert!(!is_core(OP)); }`) against claiming an active Core opcode (`0x16`, `0x27`) or normatively reserved opcode (`0x21`, `0x22`, `0x31`, `0x32`), silently hijacking Core traffic before the `_` fallthrough is reached.
     2. *Stream pending-slot amplification on shared TCP listeners:* Blindly dispatching `_ => node.accept_stream(stream)` consumes a Core pending admission permit (`NodeLimits::max_pending`) and spawns a setup task that blocks reading 8 bytes (`read_setup_fwd`, `engine/stream/framing.rs:52–64`; `ForwardHeader::parse`, `wire/setup.rs:40–47`) until EOF or `SETUP_TIMEOUT` for every arbitrary port scanner or non-Core client sending `< 8` bytes—allowing trivial pending-slot exhaustion when positive opening-byte filtering (`b == wire::outer::SETUP_FWD`) would have rejected the connection before touching Core.
     3. *UDP queue pollution & broken multi-protocol composition:* On a shared UDP socket facing arbitrary Internet traffic or composing multiple independent protocol handlers (e.g., STUN + TURN ChannelData + relay signaling + Confluence), only one handler can own a wildcard `_` arm. Forwarding arbitrary unmatched bytes blindly into an attached peer's `DatagramLink` wakes Core's datagram pump on non-Core noise and pollutes drop telemetry, whereas positive `wire::outer::is_datagram(b)` + opening-frame gating (`SETUP_FWD | SETUP_FRAG`) lets independent demux layers compose cleanly without claiming `_`.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests:**
  - `PublicKey::scope_kid()`:
    - Verify `kp.public_key().scope_kid() == kp.scope_kid()` and matches exact `blake3::derive_key("confluence-v1-kid", pk.as_bytes())[0..8]` reference vector.
    - Verify `node.remove_scope(scope.public_key().scope_kid())` successfully unmounts a mounted `ScopeInstance`.
  - `confluence_core::wire::outer`:
    - Exhaustive `0u8..=255u8` test verifying exact truth tables of `is_datagram`, `is_stream`, `is_reserved`, and `is_core`:
      - `is_datagram(op)` matches `route_cid(&[op, 0, 0, 0, 0, 0, 0, 0]).is_some()` across all 256 byte-0 values using a **`>= 8`-byte probe slice** (required because `route_cid` checks `packet.len() >= 8` for `0x12..=0x14`/`0x16`, `>= 6` for `0x23..=0x27`, and `>= 5` for `0x20` at `wire/setup.rs:541–568`).
      - `is_stream(op)` matches `{0x11..=0x14, 0x30, 0x33..=0x35}` (explicitly checking `is_stream(0x15) == false` and `is_stream(0x16) == false`, while `is_datagram(0x16) == true` and `is_core(0x16) == true`).
      - `is_reserved(op)` matches `{0x21, 0x22, 0x31, 0x32}` and is disjoint from both `is_datagram` and `is_stream`.
      - `is_core(op) == (is_datagram(op) || is_stream(op) || is_reserved(op))` for every `op in 0u8..=255u8`, and returns `false` across STUN (`0x00..=0x03`) and outer demux space (`0x40..=0xFF`).
      - Verify `SETUP_FWD == 0x11`, `SETUP_FRAG == 0x15`, and compile-time `const` evaluation (`const _: () = assert!(...);`).
  - Public API boundary & feature-isolation checks:
    - Because `crates/confluence-core/Cargo.toml:34` specifies `confluence-core = { path = ".", features = ["test-support"] }` under `[dev-dependencies]`, `cargo test -p confluence-core` unifies `test-support` inside `tests/`. Therefore, verify default/no-feature reachability and doc cleanliness explicitly via:
      - `cargo check -p confluence-core --no-default-features`
      - `cargo clippy -p confluence-core --no-default-features -- -D warnings`
      - `cargo doc -p confluence-core --no-default-features --no-deps` (zero `missing_docs` or broken intra-doc link warnings across `lib.rs`, `wire/mod.rs`, `wire::outer`, and `PublicKey::scope_kid`)
      - Confirm (via doc-test / visibility verification) that strictly the 6 items (`SETUP_FWD`, `SETUP_FRAG`, `is_datagram`, `is_stream`, `is_reserved`, `is_core`) are exported under `confluence_core::wire::outer`, while all 14 post-opening/steady-state constants (`SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_*`, `ST_*`), `is_dg_control`, `is_st_control`, and `wire::{datagram, opcodes, setup, stream}` remain crate-private.
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - Verify `PublicKey::scope_kid()` performs **0 heap allocations** under `CountingAlloc` in `crates/confluence-core/tests/primitives.rs`.
  - Verify `cargo clippy --workspace --all-targets --all-features` passes with zero warnings.
- **v1 Wire-Compatibility Verification:**
  - Confirm all existing v1 wire, crypto, and conformance suites in `crates/confluence-core/tests/` pass completely unmodified (including `__conformance::outer`).
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§5.1–§5.2 referencing `confluence_core::wire::outer`, §6.3 documenting `PublicKey::scope_kid()`, and removing items 1–2 from §8).
  - [x] Update `docs/core-spec.md` Section 9 (N/A — normative v1 wire registry §5.1 and KDF §4.2 are unchanged; `docs/core-spec.md` refreshed alongside the Core PR batch).
- **Workspace Gate:**
  - [x] `cargo test --workspace` and `cargo check -p confluence-core --no-default-features` pass with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 2 (Final)

- **Review Round:** `2` *(Round 1: `REVISE` on Sub-Proposal #3 — all 4 findings resolved; Round 2: `APPROVE`)*
- **Reviewer Verdict:** `APPROVE` *(Sub-Proposal #2 `PublicKey::scope_kid()`: `APPROVE`; Sub-Proposal #3 `confluence_core::wire::outer`: `APPROVE`; 6/6 `PASS`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0002-public-scope-kid-and-wire-opcodes.md.`

#### Per-Rubric Scores (Round 2)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Both #2 (`PublicKey -> ScopeKid` derivation without private keypair) and #3 (shared-socket / shared-listener byte-0 demuxing) accurately pinpointed; Stream `accept()` citations (`engine/stream/framing.rs:52–64` `read_setup_fwd`, `wire/setup.rs:40–47` `ForwardHeader::parse`) verified. |
| 2 | Minimal Public API Diff | `PASS` | Strictly `PublicKey::scope_kid(&self) -> ScopeKid` plus narrowed `confluence_core::wire::outer` exporting only the 4 pure `const fn` classifiers (`is_datagram`, `is_stream`, `is_reserved`, `is_core`) and 2 opening-frame constants (`SETUP_FWD`, `SETUP_FRAG`), with updated `wire/mod.rs:1` and `lib.rs:9–17` docs. |
| 3 | Generality Test | `PASS` | Distinct, consumer-agnostic third-party archetypes confirmed; Archetype 2 accurately handles TLS ClientHello `0x16` (`is_core(0x16) == true`, Datagram-only `SETUP_FRAG_ACK`) prior to `!is_core(b)` / via `!is_stream(b) && !is_reserved(b)`. |
| 4 | Core Invariant & Spec Audit | `PASS` | Keeping all 14 post-opening/steady-state opcode constants crate-private eliminates the Round-1 Invariant 3 tension; all 10 Core Invariants, `#![forbid(unsafe_code)]`, 0-alloc hot paths, and v1 wire compatibility preserved. |
| 5 | Zero-Privilege Check | `PASS` | Standard unconditional public API with zero `#[doc(hidden)]`, zero private hooks, and zero `__conformance` reliance. |
| 6 | Why Not an Outer Crate | `PASS` | Workarounds A–D (including negative/fallthrough `_ => confluence` dispatch) soundly refuted; Verification Plan tightened (`>= 8`-byte `route_cid` probe slice and `--no-default-features` feature-isolation checks). |

#### Required Revisions / Rejection Rationale (Round 2)

- None — approved as written (both #2 and #3 `APPROVE`; 6/6 `PASS`). *(Two tiny non-blocking editorial nits noted in Round 2 were applied cleanly: `NodeLimits::max_pending_streams` -> `NodeLimits::max_pending` and `` `setup_timeout` `` -> `` `SETUP_TIMEOUT` ``.)*

---

### Round 1 (Historical)

- **Review Round:** `1 (REVISE — revised and resubmitted for Round 2)`
- **Reviewer Verdict:** `REVISE` *(Round 1: Sub-Proposal #2 `PublicKey::scope_kid()` = `APPROVE`; Sub-Proposal #3 `confluence_core::wire::outer` = `REVISE`)*
- **Context Isolation Attestation:** `Confirmed — Round-1 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0002-public-scope-kid-and-wire-opcodes.md.`

#### Per-Rubric Scores (Round 1)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `CONCERN` | Sub-Proposal #2 `PASS`; Sub-Proposal #3 cited inaccurate `wire/stream.rs:30–59` instead of `engine/stream/framing.rs:52–64` (`read_setup_fwd`) + `wire/setup.rs:40–47` (`ForwardHeader::parse`). *(Fixed for Round 2.)* |
| 2 | Minimal Public API Diff | `CONCERN` | Sub-Proposal #2 `PASS`; Sub-Proposal #3 over-exported all 14 post-opening/steady-state opcode constants (`SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_*`, `ST_*`) and omitted doc updates for `wire/mod.rs:1` and `lib.rs:9–17`. *(Fixed for Round 2.)* |
| 3 | Generality Test | `CONCERN` | Strong archetypes overall, but Archetype 2 did not clarify that TLS `0x16` has `is_core(0x16) == true` (Datagram-only `SETUP_FRAG_ACK`) and must be matched before `!is_core(b)` or guarded with `!is_stream(b) && !is_reserved(b)`. *(Fixed for Round 2.)* |
| 4 | Core Invariant & Spec Audit | `CONCERN` | Sub-Proposal #2 `PASS`; Sub-Proposal #3 created an Invariant 3 self-contradiction by publicly exporting steady-state data and hop-control opcodes while asserting channels must remain unable to distinguish control vs. data frames. *(Resolved for Round 2 by keeping all 14 post-opening/steady-state constants crate-private.)* |
| 5 | Zero-Privilege Check | `PASS` | Clean public surface with zero `#[doc(hidden)]`, zero private hooks, and zero `__conformance` reliance. |
| 6 | Why Not an Outer Crate | `CONCERN` | Sub-Proposal #2 `PASS`; Sub-Proposal #3 omitted Workaround D (negative/fallthrough `_ => confluence` dispatch) and needed tightened Verification Plan notes (`>= 8`-byte probe for `route_cid` equivalence; `cargo check -p confluence-core --no-default-features` because `Cargo.toml:34` unifies `test-support` in `tests/`). *(Fixed for Round 2.)* |

#### Required Revisions / Rejection Rationale (Round 1 -> Addressed for Round 2)

1. **[Addressed]** Narrow `confluence_core::wire::outer` to strictly the 4 `const fn` classifiers (`is_datagram`, `is_stream`, `is_reserved`, `is_core`) plus only the 2 opening-frame constants (`SETUP_FWD = 0x11`, `SETUP_FRAG = 0x15`); keep all 14 post-opening/steady-state constants (`SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_*`, `ST_*`) crate-private in `pub(crate) mod opcodes` to eliminate the Invariant 3 self-contradiction.
2. **[Addressed]** Include updating `crates/confluence-core/src/wire/mod.rs:1` (replacing the internal "big-endian wire codecs" doc comment with public read-only v1 outer demux metadata docs) and `crates/confluence-core/src/lib.rs:9–17` (`# Module Organization`) in the API diff.
3. **[Addressed]** Replace the inaccurate Stream `accept()` citation (`wire/stream.rs:30–59`) with `engine/stream/framing.rs:52–64` (`read_setup_fwd`) + `wire/setup.rs:40–47` (`ForwardHeader::parse`), noting `accept()` reads 8 bytes and rejects every byte `0 != SETUP_FWD`, and clarify in Archetype 2 that TLS (`0x16`) must be matched before `!is_core(b)` or guarded with `!is_stream(b) && !is_reserved(b)`.
4. **[Addressed]** Add and refute Workaround D (negative/fallthrough dispatch `_ => confluence`) in §6, and tighten the Verification Plan (`>= 8`-byte probe slice for `route_cid` equivalence; `cargo check -p confluence-core --no-default-features` because `Cargo.toml:34` unifies `test-support` in `tests/`).

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/crypto/identity.rs`, `src/wire/{mod,opcodes}.rs`, `src/lib.rs`, `tests/primitives.rs` — `PublicKey::scope_kid()`, public `confluence_core::wire::outer` read-only classifiers & opening-frame constants, truth-table & `CountingAlloc` zero-alloc proofs).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
