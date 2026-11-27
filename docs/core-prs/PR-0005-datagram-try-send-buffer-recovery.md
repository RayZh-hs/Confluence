# PR-0005: Return Unsent `PacketBuf` on `DatagramLink::try_send` Failure

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0005` |
| **Title** | `Return unsent PacketBuf on DatagramLink::try_send failure` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Seam 1 (Channels) — DatagramLink::try_send consumes PacketBuf by value on WouldBlock, MtuTooSmall, and carrier errors, breaking zero-allocation retries, buffer pooling, and vertical decorator composability` |
| **Breaking Change?** | `Yes (pre-1.0 minor / major semver on Seam 1 DatagramLink::try_send — minimal migration detailed in Section 2)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below stands completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** Seam 1 — Pure Composable Channels (`confluence_core::channel`)
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/channel.rs`: `DatagramLink::try_send` (L612), blanket `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` (L639), `DatagramLinkExt::send` (L664–L672)
  - `crates/confluence-core/src/lib.rs`: `pub mod channel` re-exports (L139–L146)
  - `crates/confluence-core/src/engine/datagram/port.rs`: `Binding::send_reliable_until` (L733–L758) and `Binding::send_now` (L727–L729)
- **Concrete Failure Mode:**
  `DatagramLink::try_send` currently has the signature:
  ```rust
  fn try_send(&self, packet: PacketBuf) -> Result<(), CoreError>;
  ```
  Because `try_send` consumes `packet: PacketBuf` by value and returns only `CoreError` on failure, ownership of `packet` is **irrecoverably destroyed** whenever a non-blocking send fails with `CoreError::WouldBlock`, `CoreError::MtuTooSmall(bound)`, or a transient carrier error. This causes four concrete architectural failures at Seam 1:

  1. **Unavoidable heap-clone violation of the zero-allocation hot path under 1:N link sharing (Spec §6.5, §8.3, §9.1):**
     By contract, a single `DatagramLink` is shared concurrently across up to `4096` circuits (`SlabTable`) through `&self` (`Arc<dyn DatagramLink>`). Because `poll_send_ready(&self, cx)` and `try_send(&self, packet)` are separate non-atomic methods, there is a structural TOCTOU window between readiness notification and transmission: another task sharing the same link may fill the transmit queue in between, causing `try_send` to return `Err(CoreError::WouldBlock)`. Under the current signature, **any** caller that must retry `WouldBlock` is forced to unconditionally heap-allocate and copy `packet.clone()` *before* every `try_send` call—even when the first attempt succeeds. Core's own `Binding::send_reliable_until` (`crates/confluence-core/src/engine/datagram/port.rs:743`) exhibits this exact defect today:
     ```rust
     match self.port.link.try_send(packet.clone()) { ... }
     ```
     Every unfragmented `SETUP_FWD` (`port.rs:835`), Destination `SETUP_OK` (`serve.rs:78`), Transit `SETUP_OK` (`inbound.rs:444`), and 1.0 RTT `StagedDatagram::confirm` (`origin.rs:389`) pays an unconditional `PacketBuf::clone()` heap allocation on every attempt solely because `try_send` cannot hand `packet` back on `WouldBlock`.

  2. **Broken vertical composability for in-place mutating Seam 1 wrappers (`DESIGN.md §3.3`, Spec §9.1):**
     A vertical decorator `WrapperLink<L: DatagramLink>` (e.g., a link-layer AEAD wrapper, framing multiplexer, or cross-plane adapter) mutates `packet` in place using `PacketBuf` headroom/tailroom and delegates to `self.inner.try_send(packet)`. When `self.inner.try_send` returns `Err(CoreError::WouldBlock)` or `Err(CoreError::MtuTooSmall(bound))`:
     - A zero-task AEAD link wrapper cannot recover the sealed `PacketBuf` to reverse its in-place encryption/framing and return the caller's original plaintext `PacketBuf`—and an AEAD wrapper with an autonomous background flush task (or OS async TX submission ring) cannot hand the already-sealed `PacketBuf` to its autonomous flush mechanism without re-encrypting—unless it pre-cloned every packet *before* calling `self.inner.try_send`, turning a 0-allocation datagram hot path into $O(D)$ heap allocations per packet across a $D$-layer decorator stack.
     - A stateless framing/mux wrapper cannot strip its prepended header/trailer and return the caller's original `PacketBuf` untouched on `WouldBlock` or `MtuTooSmall`.

  3. **Impossible bounded zero-allocation `PacketBuf` pooling across Seam 1:**
     `PacketBuf::reset(&mut self)` explicitly exists to let outer carriers, wrappers, and `DatagramEndpointHandler` bridges recycle `PacketBuf` allocations through bounded pools. When `try_send(packet)` fails with `WouldBlock` or `MtuTooSmall(bound)`, `packet` is dropped inside the callee rather than returned to the caller who allocated it, leaking a pooled buffer slot back to the global allocator on every transient backpressure or PMTU rejection.

  4. **Inability to handle live `MtuTooSmall(bound)` without losing the packet:**
     When an inner link reports `Err(CoreError::MtuTooSmall(bound))` (e.g., kernel `EMSGSIZE` on a sudden path-MTU drop), outer Seam 1 wrappers or multi-underlay adapters cannot inspect, re-frame, recycle, or redirect the unsent `PacketBuf` unless they pre-cloned it on every happy-path send.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// --- File: crates/confluence-core/src/seam/channel.rs ---

/// Failure returned by [`DatagramLink::try_send`], returning ownership of the unsent
/// [`PacketBuf`] alongside the underlying [`CoreError`] cause so callers can retry or
/// recycle the buffer without cloning.
///
/// # Payload Restoration & `PartialEq` Semantics
///
/// On every [`DatagramLink::try_send`] failure, `packet.payload()`, `packet.headroom()`,
/// and `packet.tailroom()` are guaranteed to be restored to the exact values supplied by
/// the caller. Inactive bytes in headroom or tailroom outside `packet.payload()` are
/// **not** guaranteed to be zeroed or preserved identically after a mutating decorator
/// rolls back an attempted send. Because `TrySendError`'s derived [`PartialEq`] delegates
/// to [`PacketBuf::eq`] (which compares the full backing buffer including inactive
/// headroom/tailroom bytes), callers checking logical payload restoration across mutating
/// wrappers should compare `packet.payload()`, `packet.headroom()`, and
/// `packet.tailroom()` directly.
///
/// # Transparent Error Chaining
///
/// [`fmt::Display`] delegates directly to `self.error`, and [`std::error::Error::source`]
/// delegates to `self.error.source()` rather than returning `Some(&self.error)`, avoiding
/// duplicate error printing in error-chain formatters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrySendError {
    /// Underlying failure cause (e.g., [`CoreError::WouldBlock`], [`CoreError::MtuTooSmall`],
    /// or a fatal carrier error).
    pub error: CoreError,
    /// Unsent [`PacketBuf`] returned to the caller with its active `payload()`,
    /// `headroom()`, and `tailroom()` restored.
    pub packet: PacketBuf,
}

impl TrySendError {
    /// Pairs a send failure `error` with the unsent `packet`.
    #[must_use]
    pub const fn new(error: CoreError, packet: PacketBuf) -> Self {
        Self { error, packet }
    }
}

impl fmt::Display for TrySendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for TrySendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

impl From<TrySendError> for CoreError {
    #[inline]
    fn from(err: TrySendError) -> Self {
        err.error
    }
}

pub trait DatagramLink: Send + Sync + 'static {
    // ... unchanged methods: caps, current_mtu, poll_send_ready, poll_recv, source_tag, link_id ...

    /// Attempts to transmit `packet` without blocking.
    ///
    /// On failure, returns [`TrySendError`] carrying both the [`CoreError`] cause
    /// (e.g., [`CoreError::WouldBlock`] if the transmit queue is full, or
    /// [`CoreError::MtuTooSmall`] if the packet exceeds the link's live MTU) and the
    /// unsent [`PacketBuf`] so callers can retry idempotently or recycle the buffer via
    /// [`PacketBuf::reset`] with zero heap allocations.
    ///
    /// # Implementor Requirements
    ///
    /// 1. **Payload & Cursor Restoration:** On every `Err(TrySendError { error, packet })`,
    ///    the implementation **MUST** restore `packet.payload()`, `packet.headroom()`, and
    ///    `packet.tailroom()` to the exact values passed by the caller (undoing any in-place
    ///    header/tail framing or encryption). Inactive bytes in headroom/tailroom outside
    ///    `packet.payload()` are not guaranteed to be zeroed (note that `TrySendError::eq`
    ///    delegates to `PacketBuf::eq`).
    /// 2. **Mandatory `MtuTooSmall` Adjustment:** Vertical wrappers transforming capabilities
    ///    via [`ChannelCaps::with_overhead`] (`OVERHEAD`) and/or [`ChannelCaps::with_cap`]
    ///    (`CAP`) **MUST** transform any inner `CoreError::MtuTooSmall(m)` into
    ///    `CoreError::MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))` before propagating
    ///    [`TrySendError`] upward.
    /// 3. **Liveness / No Packet Stranding:** Because [`DatagramLink`] has no `poll_flush`,
    ///    an implementation **MUST NOT** absorb an inner [`CoreError::WouldBlock`] and return
    ///    `Ok(())` if delivering the buffered packet depends on a future caller
    ///    [`Self::poll_send_ready`] call. Absorbing `WouldBlock` and returning `Ok(())` is
    ///    permitted **ONLY** when an autonomous mechanism (e.g., a background flush task or
    ///    OS async TX submission queue) guarantees delivery or terminal failure without any
    ///    further caller `poll_send_ready()` calls; a zero-task wrapper **MUST** reverse any
    ///    in-place mutation (e.g., decrypt and strip framing) and propagate `Err(TrySendError)`.
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError>;
}

// Blanket impl updated identically:
impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L> {
    // ...
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        (**self).try_send(packet)
    }
}

// DatagramLinkExt::send keeps its existing signature (`Result<(), CoreError>`):
pub trait DatagramLinkExt: DatagramLink {
    // ...
    fn send(
        &self,
        packet: PacketBuf,
    ) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        async move {
            self.send_ready().await?;
            self.try_send(packet).map_err(CoreError::from)
        }
    }
}

// --- File: crates/confluence-core/src/lib.rs ---

pub mod channel {
    pub use crate::seam::channel::{
        BoxedStream, ChannelCaps, DatagramAdmission, DatagramCarrier, DatagramIngress,
        DatagramLink, DatagramLinkExt, DatagramListener, IntoStreamHalves, MtuSender, MtuWatch,
        StreamCarrier, StreamListener, StreamRead, StreamReadExt, StreamWrite, StreamWriteExt,
        TrySendError,
    };
    pub use crate::types::LinkId;
}
```

### Internal Core Call-Site Impact (Non-Public)

- **`crates/confluence-core/src/engine/datagram/port.rs`:**
  - `Binding::send_reliable_until` (L733–L758): replaces `self.port.link.try_send(packet.clone())` with moving `packet` by value and reclaiming `packet = returned` on `Err(TrySendError { error: CoreError::WouldBlock, packet: returned })`—**eliminating the per-attempt heap allocation** across all 4 setup/confirm call sites (`port.rs:835`, `serve.rs:78`, `inbound.rs:444`, `origin.rs:389`).
  - `Binding::send_now` (L727–L729): maps `.map_err(CoreError::from)`, preserving zero churn across all steady-state fire-and-forget callers in `transit.rs` (L219, L333, L370, L419, L514, L535), `session.rs` (L828, L916, L1315, L1348), and `port.rs:929`.
  - `handle_setup_frag` (L593, L605): `let _ = self.link.try_send(...);` compiles unchanged.
- **`crates/confluence-core/src/testing/channel.rs`:** `MemoryDatagramLink::try_send` (L504–L549) returns `Err(TrySendError::new(err, packet))` on all failure paths (`MtuTooSmall`, `fatal_error`, `Closed`, `retryable_send_errors`, `WouldBlock`).
- **Test helpers (`crates/confluence-core/src/engine/datagram/port.rs` L2079, `tests/primitives.rs` L1095, `tests/conformance_trust_node.rs` L1073/1408/1563, `tests/conformance_datagram.rs` 9 test `DatagramLink` impls):** mechanical signature update to `Result<(), TrySendError>`.
- **Intentionally excluded to keep the diff minimal:** `DatagramLinkExt::send` (callers wanting recovery already await `send_ready().await?` while holding `packet`, then call `try_send(packet)`) and Seam 4 `E2eDatagram::send` / `send_wait` are left untouched.

### Behavioral, Error & Semver Contract

- **Semantics, Restoration & Liveness Postconditions:**
  - On `Ok(())`, the link accepted ownership of `packet` for autonomous transmission without requiring any subsequent caller poll.
  - On `Err(TrySendError { error, packet })`, ownership of the unsent `packet` returns to the caller with zero heap allocations.
  - **Payload & Cursor Restoration Postcondition (critical for vertical decorator safety):** Whenever `try_send` returns `Err(TrySendError { error, packet })`, the implementation **MUST** restore `packet.payload()`, `packet.headroom()`, and `packet.tailroom()` to the exact values supplied by the caller (undoing any in-place `prepend_header`, `extend_tail`, `append_tag`, or in-place encryption/transform performed before an inner `try_send` failed). Inactive bytes in headroom/tailroom outside `packet.payload()` are not guaranteed to be zeroed (note that `TrySendError::eq` delegates to `PacketBuf::eq`). This guarantees that retry loops such as `Binding::send_reliable_until` can pass `err.packet` directly back into `try_send` without double-framing or double-encrypting.
  - **Liveness / No-Stranding Postcondition (`Ok(())` contract):** Because `DatagramLink` intentionally has no `poll_flush` method, a wrapper or link **MUST NOT** absorb an inner `CoreError::WouldBlock` into a local slot drained only inside `poll_send_ready()` while returning `Ok(())`—doing so would strand single-shot or final packets (such as `DG_CLOSE` or the last datagram of a burst) indefinitely whenever the caller does not issue another send. Absorbing `WouldBlock` and returning `Ok(())` is permitted **ONLY** if an autonomous mechanism (e.g., a dedicated background flush task driving `inner.poll_send_ready` or an OS async TX submission ring) guarantees eventual transmission or link failure without further caller `poll_send_ready()` calls. A **zero-task** wrapper **MUST** reverse any in-place mutation (e.g., decrypt and strip header/tag) and propagate `Err(TrySendError)` upward.
  - **Mandatory Vertical `MtuTooSmall` Adjustment:** Wrappers applying `ChannelCaps::with_overhead(OVERHEAD)` and/or `ChannelCaps::with_cap(CAP)` **MUST** transform any inner `CoreError::MtuTooSmall(m)` into `CoreError::MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))` when propagating `TrySendError` upward, mirroring `MtuWatch::apply` (`src/seam/channel.rs:112`).
  - **Transparent Error Chaining:** `TrySendError::fmt` delegates to `self.error` and `TrySendError::source` delegates to `self.error.source()` (never returning `Some(&self.error)`), eliminating double-printing in error-chain formatters.
  - **`DatagramLinkExt::send` Semantics Unchanged:** `send()` continues to await `send_ready().await?` and attempt a single `try_send(packet)` converted via `CoreError::from`. It intentionally does **not** spin-loop on `WouldBlock`, preserving `serve.rs:353`'s non-starving drop-on-retryable behavior for Destination `app_link` bridges.
- **Error Taxonomy (`CoreError` / `FailureClass` / `is_retryable()`):** Unchanged. No new `CoreError` variants, no changes to `FailureClass`, `is_retryable()`, `static_code()`, or the normative wire error code table (`1..=13`). `TrySendError` is a Seam 1 carrier wrapper holding `(CoreError, PacketBuf)` with `From<TrySendError> for CoreError`.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `DatagramLink` remains 100% dyn-safe (`Arc<dyn DatagramLink>` requires zero extra vtable slots).
  - `TrySendError` is `Send + Sync + 'static` (since both `CoreError` and `PacketBuf` are `Send + Sync + 'static`).
  - Zero heap allocation on both `Ok(())` and `Err(TrySendError)` (identical stack layout to `(CoreError, PacketBuf)`).
  - Neither `CoreError` nor `PacketBuf` derives `serde`; no `serde` feature gating impact.
  - `TrySendError` has no custom `Drop`, allowing direct partial moves (`err.error`, `err.packet`) while automatically running `PacketBuf::drop` (including sensitive-range zeroization) whenever `err` or `err.packet` is dropped.
- **Alternatives Considered & Rejected:**
  1. *Additive default method `fn try_send_recover(&self, pkt: PacketBuf) -> Result<(), TrySendError>` on `DatagramLink`:* **Rejected.** A default implementation delegating to `self.try_send(pkt)` would be forced to `let backup = pkt.clone();` before every call—violating Spec §8.3's zero-allocation hot path on 100% of happy-path sends! Moreover, wrapping a link that overrode `try_send_recover` inside any un-updated decorator `WrapperLink<L>` would silently revert to $O(D)$ clones per packet and split Seam 1 into two parallel send vtable methods with divergent contracts.
  2. *Bare tuple `Result<(), (CoreError, PacketBuf)>`:* **Rejected.** Identical runtime layout to `TrySendError`, but a bare tuple cannot implement `std::error::Error` or `fmt::Display`, fails ergonomic `?` propagation into error-handling code, and makes field order ambiguous (`(CoreError, PacketBuf)` vs. `(PacketBuf, CoreError)`).
  3. *Mutable slot `fn try_send(&self, packet: &mut Option<PacketBuf>) -> Result<(), CoreError>`:* **Rejected.** Still a breaking change, weakens type safety (allows callers to pass `&mut None` and allows buggy implementors to leave `Some(pkt)` on `Ok(())` or drop `pkt` on `Err`), and adds runtime `Option` validation overhead to every send.
- **Semver & Breaking-Change Discipline:**
  `confluence-core` is currently pre-1.0 (`0.1.0`). Changing `DatagramLink::try_send`'s return type from `Result<(), CoreError>` to `Result<(), TrySendError>` is a breaking change limited strictly to `DatagramLink` implementors and direct `try_send` callers matching `Err(err)`:
  - **Callers using `DatagramLinkExt::send` or `let _ = link.try_send(pkt);`:** Zero changes required.
  - **Callers using `?` inside functions returning `Result<_, CoreError>`:** Zero changes required (`From<TrySendError> for CoreError` converts automatically).
  - **Callers matching `Err(e)` on `try_send`:** Match `Err(TrySendError { error, packet })` (or `Err(e)` and inspect `e.error` / recover `e.packet`).
  - **Leaf `DatagramLink` implementors:** Wrap each error return `Err(e)` as `Err(TrySendError::new(e, packet))`.
  - **Decorator `DatagramLink` implementors:** Undo in-place framing and apply mandatory `with_overhead` / `with_cap` adjustment before propagating:
    ```rust
    // For a decorator exporting `self.inner.caps().with_overhead(HDR.len() as u16).with_cap(self.cap)`:
    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        if let Err(err) = packet.prepend_header(&HDR) {
            return Err(TrySendError::new(err, packet));
        }
        self.inner.try_send(packet).map_err(|mut err| {
            let _ = err.packet.strip_header(HDR.len());
            if let CoreError::MtuTooSmall(m) = err.error {
                err.error = CoreError::MtuTooSmall(
                    m.saturating_sub(HDR.len() as u16).min(self.cap),
                );
            }
            err
        })
    }
    ```

---

## 3. Generality Test

1. **Archetype 1 — Pooled High-Throughput UDP Socket Carrier & Paced Scheduler:**
   - *Use case:* A native UDP Seam 1 carrier and outbound TX scheduler maintaining a fixed-size pool of pre-allocated `PacketBuf`s recycled via `PacketBuf::reset()`, serving up to 4,096 concurrent circuits over a shared `Arc<dyn DatagramLink>`.
   - *How it uses the exact proposed API:* Under burst load, a worker awaits `link.send_ready().await?` and calls `link.try_send(pkt)`. If a racing circuit fills the socket TX ring in the TOCTOU window (`Err(TrySendError { error: CoreError::WouldBlock, packet })`), the scheduler keeps `packet` and retries on the next readiness wakeup with **zero clones**. If the packet is dropped due to deadline expiry or `MtuTooSmall(bound)`, the caller calls `packet.reset()` and pushes `packet` straight back into the bounded buffer pool—maintaining strictly 0 steady-state heap allocations under saturation.

2. **Archetype 2 — Vertical Link-Layer AEAD Encryption Wrapper (`EncryptedLink<L: DatagramLink>`):**
   - *Use case:* A static Seam 1 decorator wrapping any inner `DatagramLink` to provide link-level authenticated encryption (e.g., 12-byte nonce/session header in headroom + 16-byte AEAD tag in tailroom, exporting `inner.caps().with_overhead(28)`—and optionally `.with_cap(cap)`).
   - *How it uses the exact proposed API:* In a **zero-task** `EncryptedLink`, `try_send(mut packet)` encrypts and frames `packet` in place (consuming 12 B headroom and 16 B tailroom) and delegates directly to `self.inner.try_send(packet)` with zero clones. If `self.inner.try_send` returns `Err(TrySendError { error, mut packet })` (whether `WouldBlock`, `MtuTooSmall(m)`, or a transient carrier error), `EncryptedLink` reverses its in-place mutation—decrypting the ciphertext in place using the nonce it just applied and stripping the 12-byte header and 16-byte tag to restore exact `payload()`, `headroom()`, and `tailroom()` (any subsequent retry consumes a fresh monotonic nonce)—transforms `MtuTooSmall(m)` into `MtuTooSmall(m.saturating_sub(28).min(cap))`, and propagates `Err(TrySendError { error, packet })` upward without risking packet stranding. (Alternatively, an `EncryptedLink` backed by an **autonomous** background flush task or OS async TX ring—which guarantees delivery without any future caller `poll_send_ready()` calls—may hand the recovered sealed `PacketBuf` to its autonomous flush mechanism on inner `WouldBlock` and return `Ok(())`, avoiding re-encryption while preserving liveness.)

3. **Archetype 3 — Explicit Cross-Plane Datagram-over-Stream Adapter:**
   - *Use case:* A pure Seam 1 adapter (`DESIGN.md §3.2`) framing discrete datagrams over a length-prefixed byte stream while exposing `DatagramLink` upward.
   - *How it uses the exact proposed API:* On `try_send(mut packet)`, the adapter prepends its length prefix in place and attempts to enqueue onto its non-blocking stream-writer ring. If the ring is temporarily full (`WouldBlock`) or the packet exceeds the configured frame cap (`MtuTooSmall`), the adapter strips its length prefix, applies its mandatory overhead/cap `MtuTooSmall` transform, and returns `Err(TrySendError { error, packet })` intact—allowing Core's `Binding::send_reliable_until` or an upstream wrapper to retry cleanly without cloning on every datagram.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 3 (Pure, Composable, Locally Private Channels):* Directly strengthens pure Seam 1 vertical composability without introducing any Core auth, credentials, or policy into channels.
  - *Invariant 9 (Honest Path & MTU Failure Surfacing):* Preserves exact `MtuTooSmall(bound)` clamping and `DG_MTU` reassertion behavior in `session.rs` and `transit.rs`, and mandates accurate `m.saturating_sub(OVERHEAD).min(CAP)` transformation + buffer recovery in vertical wrappers.
  - *All other invariants (1, 2, 4, 5, 6, 7, 8, 10):* Untouched and fully preserved (zero cross-plane mixing, zero steady-state fragmentation, unchanged auth/lease/revocation/1.0 RTT deferred open semantics).
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Introduces zero application/L3/L4 parsing, QoS algorithms, passive-relay presence, cross-plane conversion, multiplexing, auto-routing, credential issuance, or OS/topology assumptions.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% safe Rust (`#![forbid(unsafe_code)]`). Returning `PacketBuf` inside `TrySendError` preserves any internal `sensitive_range` metadata on `PacketBuf`; dropping `TrySendError` (directly or via `From<TrySendError> for CoreError`) invokes `PacketBuf::drop`, zeroizing sensitive ranges automatically.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  Zero dependency on any async executor or OS timer driver. `Binding::send_reliable_until` continues to use only Core's injected `&dyn Clock`. The liveness rule explicitly preserves safe zero-task synchronous wrappers without forcing background tasks.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Hot-Path Allocations:* Strictly **improves** allocation discipline—`Binding::send_reliable_until` drops from 1 heap allocation per send attempt to **0** heap allocations across both first-try success and `WouldBlock` retries, and `DatagramTx` / `DatagramRx` / `Transit` remain 0-allocation.
  - *Lock Hierarchy:* Unchanged (no locks added or reordered; `try_send` remains non-blocking).
  - *Safe Logging:* `PacketBuf`'s `fmt::Debug` prints only `(len, headroom, tailroom)`—never payload bytes. Core continues to log only `err.error.static_code()`, never untrusted `Display` strings from `Carrier`/`CarrierFailure`.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% byte-for-byte compatible with v1 wire formats, opcodes, cryptographic transcripts, and error codes. Zero wire changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `TrySendError` is exported publicly under `confluence_core::channel::TrySendError`, and `DatagramLink::try_send` uses it uniformly for Core and every external crate.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` items, zero private callbacks, zero consumer-specific branching, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** All implementor and caller invariants—`payload()`/`headroom()`/`tailroom()` restoration, inactive headroom/tailroom residue & `PartialEq` semantics, mandatory `MtuTooSmall` `with_overhead`/`with_cap` adjustment, the no-stranding liveness rule, transparent `Display`/`Error::source` chaining, and `From<TrySendError> for CoreError`—are completely specified directly in `DatagramLink::try_send` and `TrySendError` rustdoc and will be mirrored in `docs/outer-crate-dev-guide.md §6.1`.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Pre-cloning `PacketBuf` before every `try_send` call:**
   - *Attempted design:* Callers and wrappers write `let backup = pkt.clone();` prior to `link.try_send(pkt)` so `backup` remains available on `Err(WouldBlock)` or `Err(MtuTooSmall)`.
   - *Concrete failure (hot-path contract & composability):* Directly violates Spec §8.3's zero-allocation hot-path contract on 100% of happy-path packets. Worse, in a $D$-deep vertical Seam 1 decorator stack (e.g., mux -> link-AEAD -> UDP), each layer must independently pre-clone, multiplying overhead to $O(D)$ heap allocations and full payload copies per datagram. Core's own `Binding::send_reliable_until` (`port.rs:743`) proves this workaround leaks allocations even inside Core itself.

2. **Workaround B — Defining an outer extension trait (`RecoverableDatagramLink`):**
   - *Attempted design:* Define an external trait `trait RecoverableDatagramLink: DatagramLink { fn try_send_recover(&self, pkt: PacketBuf) -> Result<(), (CoreError, PacketBuf)>; }`.
   - *Concrete failure (composability & Seam 1 erasure):* Core's `DatagramPort`, `Binding`, `StaticTransit`, `DynamicTransit`, `DatagramEndpointHandler`, and `DatagramTransitHandler` erase links to `Arc<dyn DatagramLink>` (and generic wrappers bound solely on `L: DatagramLink`). An outer trait cannot cross `Arc<dyn DatagramLink>`, cannot fix Core's `Binding::send_reliable_until`, and cannot compose with independent third-party Seam 1 wrappers that implement only `confluence_core::channel::DatagramLink`.

3. **Workaround C — Relying solely on `poll_send_ready` to avoid `WouldBlock` and pooling inside leaf links:**
   - *Attempted design:* Assume `poll_send_ready` returning `Ready(Ok(()))` guarantees `try_send` succeeds, and have leaf links drop/reclaim failed buffers internally.
   - *Concrete failure (concurrency correctness & ownership boundary):* First, `DatagramLink` is shared 1:N across up to 4,096 concurrent circuits via `&self`; `poll_send_ready` cannot reserve an exclusive slot for one caller without introducing per-caller reservation state, so raced `WouldBlock` is structurally unavoidable. Second, buffers are frequently allocated by the *caller* (an application bridge, upstream wrapper, or Core's `Binding`) from its own pool or held for retry; a leaf link from an unrelated crate has no handle to the caller's pool and cannot return ownership if `try_send` consumes `PacketBuf` without returning it on `Err`.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests:**
  - `crates/confluence-core/src/seam/channel.rs` & `src/testing/channel.rs`: verify `TrySendError` transparent `Display` (matches `self.error`), transparent `Error::source()` delegating to `self.error.source()` (`None` for leaf causes such as `CoreError::WouldBlock`, `Some(inner)` for nested causes such as `CoreError::Credential` / `CoreError::HopRejected`, proving zero double-printing in error-chain walks), `From<TrySendError> for CoreError`, and exact `PacketBuf` recovery (pointer, `payload()`, `headroom()`, and `tailroom()` identity) on `WouldBlock`, `MtuTooSmall(mtu)`, transient `CarrierFailure`, `Closed`, and fatal errors.
  - `tests/primitives.rs`: verify `PrefixLink` (stacked vertical decorator exercising both `with_overhead` and `with_cap`) strips its header, restores exact `payload()`, `headroom()`, and `tailroom()`, preserves payload pointer, and transforms `MtuTooSmall(m)` into `MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))` on inner `try_send` failure.
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - `tests/primitives.rs` (counting `#[global_allocator]`): prove **0 heap allocations and 0 deallocations** across repeated `try_send` -> `Err(TrySendError { error: WouldBlock, packet })` -> retry -> `Ok(())` cycles (both directly on `MemoryDatagramLink` and through a stacked framing decorator), and verify `Binding::send_reliable_until` executes `WouldBlock` retries with 0 buffer clones (extending `regression_dg09_unfragmented_setup_retries_would_block_backpressure` in `tests/conformance_datagram.rs:1841`).
  - Verify sensitive `PacketBuf` dropped inside `TrySendError` (both directly and via `CoreError::from(err)`) still zeroizes its backing bytes.
- **v1 Wire-Compatibility Verification:**
  - Existing `tests/primitives.rs`, `tests/conformance_stream.rs`, `tests/conformance_datagram.rs`, and `tests/conformance_trust_node.rs` pass unchanged in wire behavior.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§4.3, §6.1, §8 #8) with `TrySendError` signature, restoration postcondition, mandatory `MtuTooSmall` overhead/cap adjustment, liveness/no-stranding rule, and decorator migration example.
  - [x] Update `docs/core-spec.md` Section 9.1 item 1 note for `DatagramLink::try_send(PacketBuf) -> Result<(), TrySendError>` (zero wire changes).
- **Workspace Gate:**
  - [x] `cargo test --workspace` and `cargo test --workspace --all-features` pass with zero warnings or regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `2` *(Round 1: `REVISE` — all 5 findings resolved below; Round 2: `APPROVE`)*
- **Reviewer Verdict:** `APPROVE` *(6/6 `PASS`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0005-datagram-try-send-buffer-recovery.md.`

### Per-Rubric Scores (Round 2)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | `DatagramLink::try_send` consuming `PacketBuf` by value on `WouldBlock`/`MtuTooSmall`/carrier errors accurately verified, including Core's own `Binding::send_reliable_until` `packet.clone()` defect. |
| 2 | Minimal Public API Diff | `PASS` | Clean `TrySendError { pub error: CoreError, pub packet: PacketBuf }` with transparent `Display` + delegated `Error::source()` (no double-printing), `From<TrySendError> for CoreError`, updated `try_send` signature, and thorough rustdoc covering restoration, mandatory `MtuTooSmall` overhead/cap adjustment, and no-stranding liveness rules. |
| 3 | Generality Test | `PASS` | Consumer-agnostic Seam 1 archetypes verified; Archetype 2 (`EncryptedLink`) cleanly distinguishes zero-task reverse-and-return wrappers from autonomous background-flush wrappers without stranding packets. |
| 4 | Core Invariant & Spec Audit | `PASS` | Eliminates unnecessary `PacketBuf::clone()` allocations on 1:N shared-link retries, preserves zero-alloc hot paths, sensitive-buffer zeroization on drop, and v1 wire compatibility. |
| 5 | Zero-Privilege Check | `PASS` | Standard public Seam 1 error type and trait contract with every behavioral invariant stated directly in rustdoc; zero hidden hooks. |
| 6 | Why Not an Outer Crate | `PASS` | Workarounds A–C rigorously refuted; Verification Plan covers transparent `Error::source()`, zero-alloc retry/decorator cycles, and `regression_dg09_unfragmented_setup_retries_would_block_backpressure`. |

### Required Revisions / Rejection Rationale (Round 2)

- None — approved as written (6/6 `PASS`).
- **Non-blocking implementation notes:**
  1. Watch import hygiene for `std::error::Error::source(&self.error)` inside `impl std::error::Error for TrySendError` (fully qualify or ensure `std::error::Error` is in scope cleanly).
  2. Double-check rustdoc wording around `ChannelCaps::with_cap` / `ChannelCaps::with_overhead` ordering so decorator authors apply overhead subtraction and cap clamping consistently with their wrapper's `caps()` composition order.

### Round 1 Review History (`REVISE` — All Findings Resolved)

- **Round 1 Verdict:** `REVISE` (isolated read-only review against `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and `PR-0005`).
- **Resolved Round 1 Findings:**
  1. **Liveness / packet-stranding defect (§1, §2, §3 Archetype 2):** Removed the broken 1-slot buffer drained only in `poll_send_ready()` while returning `Ok(())`. Explicitly specified that absorbing `WouldBlock` and returning `Ok(())` is permitted **ONLY** when an autonomous mechanism (background flush task or OS async TX submission) guarantees delivery without further caller `poll_send_ready()` calls; zero-task wrappers must reverse in-place mutations and propagate `Err(TrySendError)`. Updated §1, §2, rustdoc, and §3 Archetype 2 (`EncryptedLink`) accordingly.
  2. **`TrySendError::Display` vs. `Error::source()` duplication (§2, Verification Plan):** Changed `Error::source()` to delegate to `self.error.source()` alongside transparent `Display`, eliminating double-printing in error-chain formatters, and updated unit test requirements.
  3. **Vertical `MtuTooSmall` transform (`SHOULD` -> `MUST`, plus `with_cap`):** Upgraded the vertical `MtuTooSmall` rule in §2, rustdoc, and decorator example to **MUST** transform `MtuTooSmall(m)` into `MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))` matching `ChannelCaps::with_overhead` / `with_cap`.
  4. **Complete `DatagramLink::try_send` & `TrySendError` rustdoc (§2):** Documented `payload()`/`headroom()`/`tailroom()` restoration, inactive headroom/tailroom non-zeroization & `PacketBuf::eq`/`TrySendError::eq` semantics, mandatory `MtuTooSmall` overhead/cap adjustment, and the no-stranding liveness rule directly in rustdoc.
  5. **Test name typo (Verification Plan):** Corrected test reference to `regression_dg09_unfragmented_setup_retries_would_block_backpressure` (`tests/conformance_datagram.rs:1841`).

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/seam/channel.rs`, `src/testing/channel.rs`, `src/engine/datagram/{inbound,port,serve,session,transit}.rs`, `src/engine/origin.rs`, `tests/{conformance_datagram,primitives}.rs` — `TrySendError` buffer recovery on `DatagramLink::try_send`, decorator rollback & zero-alloc `WouldBlock` retry proofs).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
