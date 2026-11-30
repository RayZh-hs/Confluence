# PR-0012: Algorithm-Agnostic Opcode-Level Padding Primitives (Stream & Datagram Planes)

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0012` |
| **Title** | Add algorithm-agnostic hop-local and end-to-end opcode-level padding primitives across Stream and Datagram planes |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Seam 1 (`IntoStreamHalves` / `BoxedStream` / `DatagramLink` / `wire::outer`), `ScopeBuilder`, and Seam 4 (`E2eStream` / `E2eStreamWrite` / `E2eDatagram`): Core strictly rejects trailing bytes and all reserved opcodes (`0x31`, `0x21`, `e2e_st::0x12`, `e2e_dg::0x02`), making both hop-local frame-length obfuscation (without breaking shared-listener demuxing, channel purity, or multi-hop locality) and end-to-end payload padding (without breaking unmodified standard Destination endpoints or single-chunk atomicity) structurally impossible outside Core. |
| **Breaking Change?** | `No (additive Rust API)` — adds `PadFrameKind`, `PadPolicy`, `NoPadding`, default `None` `pad_policy()` methods on `IntoStreamHalves` and `DatagramLink` (forwarded by `Arc<L>`), `BoxedStream::with_pad_policy`, `ScopeBuilder::with_pad_policy`, `E2eStream{,Write}::{poll_write_padded, write_padded}`, `E2eDatagram::{send_padded, send_wait_padded}`, `wire::outer::DG_PADDED`, and four `constants.rs` bounds. Observable classifier update on pre-1.0 reserved slots: `wire::outer::is_stream(0x31) -> true`, `is_datagram(0x21) -> true`, `is_reserved(0x21 | 0x31) -> false` (`is_core` unchanged for all `0..=255`). |
| **Wire Compatibility** | `Pre-1.0 (0.1.0) v1 Spec Amendment — Reclaims 4 previously-reserved opcodes (outer 0x31 ST_PAD, outer 0x21 DG_PADDED, e2e_st 0x12 ST_PAD, e2e_dg 0x02 DG_DATA_PADDED); 100% byte-for-byte identical to unamended v1 whenever padding is unused (PadPolicy = None/NoPadding and pad_len == 0).` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):**
  - **Seam 1 (Channels & Shared-Socket Demux):** `IntoStreamHalves`, `BoxedStream`, `DatagramLink`, `wire::outer`, and `ScopeBuilder` fallback.
  - **Seam 4 (Endpoints & Application Edge Middleware):** `E2eStream`, `E2eStreamWrite`, `E2eDatagram`.
- **Affected Core Surface:**
  - `crates/confluence-core/src/constants.rs`: normative framing constants (`ST_HOP_HEADER` `L130`, `ST_OVERHEAD` `L28`, `DG_OVERHEAD` `L25`, `STREAM_CHUNK` `L22`, `MAX_SETUP_SEGMENT` `L91`, `HEADROOM_BYTES` `L118`, `TAILROOM_BYTES` `L121`).
  - `crates/confluence-core/src/wire/opcodes.rs`: `outer::{is_reserved, is_datagram, is_stream, is_core}` (`L41-L105`), `e2e_dg::is_reserved` (`L124-L137`), `e2e_st::is_reserved` (`L141-L157`), and `route_cid` equivalence test (`L373-L379`).
  - `crates/confluence-core/src/wire/mod.rs`: public `wire::outer` re-exports (`L22-L26`) and compile-fail visibility doctests (`L28-L132`).
  - `crates/confluence-core/src/wire/stream.rs`: `StHopHeader::parse` (`L30-L59`, rejecting `0x31`/`0x32`), `validate_st_e2e_opcode` (`L75-L91`, rejecting `0x12`/`0x13`).
  - `crates/confluence-core/src/wire/setup.rs`: `ForwardHeader::parse` (`L40-L47`), `ParsedSegment::parse_full` (`L195-L208`), `SetupOkHeader::parse` (`L307-L334`), `SetupErrFrame::parse` (`L360-L377`), `SetupCookieFrame::parse` (`L403-L420`), `SetupFragAck::parse` (`L507-L526`), `route_cid` (`L535-L572`).
  - `crates/confluence-core/src/protocol/setup.rs`: `precheck_datagram_setup_frame` (`L557-L609`).
  - `crates/confluence-core/src/protocol/fragment.rs`: `FragmentBurst`, `FragmentReassembler`, `FragmentReceipt` (`L31-L400`).
  - `crates/confluence-core/src/protocol/mtu.rs`: `OriginPathMtu` (`L164-L250`), `DestPathMtu`, `TransitPathMtu`.
  - `crates/confluence-core/src/packet.rs`: `PacketBuf` zero-copy headroom/tailroom and fail-closed sensitivity zeroization (`L15-L413`).
  - `crates/confluence-core/src/crypto/cipher.rs`: `DatagramTx::seal` (`L199-L222`), `DatagramRx::open` (`L252-L289`), `StreamCipher::seal_into` (`L368-L400`).
  - `crates/confluence-core/src/seam/channel.rs`: `IntoStreamHalves` (`L459-L475`), `BoxedStream` (`L478-L540`), `DatagramLink` (`L677-L763`).
  - `crates/confluence-core/src/host/scope.rs`: `ScopeBuilder` (`L37-L182`).
  - `crates/confluence-core/src/engine/stream/`: `framing.rs` (`read_setup_fwd`, `read_setup_reply`, `write_frame*`, `write_hop_control_tracked`, `write_e2e_record`, `StreamFrameReader`, `StreamWriterHandle`), `mod.rs`, `serve.rs`, `splice.rs`, `session.rs` (`E2eStream`, `E2eStreamWrite`, `run_stream_session`).
  - `crates/confluence-core/src/engine/datagram/`: `port.rs` (`DatagramPort`, `Binding`, `SetupReplies`), `inbound.rs`, `serve.rs`, `transit.rs`, `session.rs` (`E2eDatagram`, `run_datagram_session`).
  - `crates/confluence-core/src/engine/origin.rs`: `StagedStream::confirm`, `StagedDatagram::confirm`, `stage_stream_inner`, `stage_datagram_inner`.
- **Concrete Failure Mode:**
  Outer crates encounter **two distinct, structural walls**—one at Seam 1 (hop-local transport obfuscation) and one at Seam 4 (end-to-end payload-shape protection)—that cannot be resolved without algorithm-agnostic wire padding primitives in Core:

  1. **Seam 1 Wall — Rigid Wire Frame Lengths & Rejection of Any Padding on Hop Links:**
     - Core's outer wire frames exhibit highly distinctive, exact fixed lengths: `SETUP_OK` (`70 B` direct / `70 + 26 * K B`), `SETUP_ERR` (`36 B`), `SETUP_COOKIE` (`64 B`), `SETUP_FRAG_ACK` (`16 B`), `ST_DATA` carrying 1.0 RTT confirmation / `OPEN_OK` / `TARGET_*` / `ST_FIN` (`4 + 19 = 23 B` exact), `DG_CLOSE` (`30 B`), `DG_MTU` (`32 B`), `DG_MTU_ACK` (`30 B`), and `DG_RENEW_OK` (`46 B`), while `SETUP_FWD` falls in a narrow `140..400 B` band.
     - Every outer parser in `confluence-core` enforces exact length equality (`ParsedSegment::parse_full` `wire/setup.rs:197`, `SetupOkHeader::parse` `L313`, `SetupErrFrame::parse` `L361`, `SetupCookieFrame::parse` `L404`, `SetupFragAck::parse` `L508`) and strictly rejects all reserved opcodes (`StHopHeader::parse` `wire/stream.rs:36`, `route_cid` `wire/setup.rs:537`).
     - A Seam 1 channel decorator cannot inject hop-local padding cleanly because:
       - Adding a proprietary outer length+padding envelope onto a Seam 1 stream or datagram breaks byte-0 shared-listener demuxing (`read_setup_fwd` requires byte `0 == SETUP_FWD 0x11`; `precheck_datagram_setup` requires raw `SETUP_FWD` / `SETUP_FRAG`), requires deploying a matching proprietary wrapper on every peer, and wastes framing/MTU bytes on every bulk steady-state packet.
       - Leaving the wire format unwrapped makes padding impossible because Seam 1 receives opaque byte slices (`StreamWrite::poll_write`, potentially split across `write_frame` retries) and opaque encrypted `DG_DATA` packets: it cannot identify Core frame boundaries, cannot distinguish `Setup` / `HopControl` / `E2eControl` from steady-state `Data` (without violating Invariant #3 by parsing Core's private headers, and still blind to `E2eControl` inside encrypted `ST_DATA`/`DG_DATA`), and cannot isolate per-circuit frame indices on 1:N multiplexed `DatagramLink`s.
     - Moreover, in multi-hop paths (`A -> H_0 -> H_1 -> B`), only an adversarial edge hop (e.g., `A <-> H_0`) may require frame-length masking while downstream backbone hops (`H_0 <-> H_1 <-> B`) must carry `0 B` of padding overhead. Core currently has no hop-local discardable pad primitive that an intermediate Transit consumes on ingress and never forwards downstream.

  2. **Seam 4 Wall — End-to-End Payload Padding Without Breaking Endpoint Transparency or Atomicity:**
     - A Seam 4 edge middleware (e.g., an adaptive record-length masker, privacy RPC adapter, or virtual-L3 datagram traffic-analysis defense) operating over `E2eStream` or `E2eDatagram` needs to obscure sensitive application write/datagram lengths end-to-end across untrusted intermediate Transits **while dialing unmodified standard Destination endpoints** (e.g., plain TCP/UDP port forwarders or third-party `StreamEndpointHandler` / `DatagramEndpointHandler` services).
     - Today, every byte passed to `E2eStream::write` or `E2eDatagram::send` is delivered verbatim to Destination's endpoint handler, and `E2eStreamWrite::poll_write(&[])` is a no-op returning `Ok(0)` (`engine/stream/session.rs:233-235`). Any outer Seam 4 padding scheme must invent an application-layer framing protocol and force every Destination endpoint to deploy a matching unwrap middleware—breaking interoperability with unmodified endpoints, inflating Destination `TrafficGate` and byte telemetry quotas with dummy bytes, and preventing single-chunk atomic `[data || pad]` record sealing.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/constants.rs
// ---------------------------------------------------------------------------

/// Maximum payload length (`len` field) of a setup, pre-confirmation, or
/// post-hop-control hop-local `ST_PAD` (`0x31`) frame (`2048 B`, matching
/// [`MAX_SETUP_SEGMENT`]).
pub const MAX_SETUP_PAD: usize = 2048;

/// Maximum consecutive `ST_PAD` (`0x31`) or `e2e::ST_PAD` (`0x12`) frames permitted
/// without an intervening non-empty real frame before failing with [`crate::CoreError::Malformed`].
pub const MAX_CONSECUTIVE_PAD: usize = 1;

/// Hop-local `DG_PADDED` (`0x21`) outer wrapper header size (`1` opcode + `1` zero + `2` pad_len).
pub const DG_PADDED_HEADER: usize = 4;

/// Encrypted `e2e::DG_DATA_PADDED` (`0x02`) inner length-prefix size (`2` pad_len).
pub const DG_E2E_PAD_HEADER: usize = 2;

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/wire/opcodes.rs & wire/mod.rs
// ---------------------------------------------------------------------------
// `confluence_core::wire::outer` publicly exports 7 items (adds `DG_PADDED`;
// `ST_PAD = 0x31` remains crate-private because byte 0 of a new Stream connection
// MUST still be `SETUP_FWD = 0x11`):

pub mod outer {
    pub const SETUP_FWD: u8 = 0x11;
    pub const SETUP_FRAG: u8 = 0x15;

    /// Hop-local padded Datagram outer wrapper (`0x21`, Datagram plane only; Spec §5.1).
    ///
    /// May wrap an opening [`SETUP_FWD`] or [`SETUP_FRAG`] packet eligible for
    /// [`crate::ScopeInstance::precheck_datagram_setup`] /
    /// [`crate::Node::precheck_datagram_setup`] as well as bound-CID Datagram frames.
    /// Nested `DG_PADDED` is forbidden and silently dropped.
    pub const DG_PADDED: u8 = 0x21;

    // Crate-private (NOT re-exported in `confluence_core::wire::outer`):
    // pub const ST_PAD: u8 = 0x31;

    /// Returns `true` for remaining normatively reserved v1 outer opcodes (`0x22`, `0x32`).
    #[inline]
    #[must_use]
    pub const fn is_reserved(op: u8) -> bool {
        matches!(op, 0x22 | 0x32)
    }

    /// Returns `true` iff `op` is an active v1 Datagram Plane outer frame opcode
    /// (`0x11..=0x16`, `0x20`, `0x21`, `0x23..=0x27`).
    #[inline]
    #[must_use]
    pub const fn is_datagram(op: u8) -> bool { /* adds DG_PADDED (0x21) */ }

    /// Returns `true` iff `op` is an active v1 Stream Plane outer frame opcode
    /// (`0x11..=0x14`, `0x30`, `0x31`, `0x33..=0x35`).
    #[inline]
    #[must_use]
    pub const fn is_stream(op: u8) -> bool { /* adds ST_PAD (0x31) */ }

    /// Unchanged for all `op in 0..=255`: `0x11..=0x16 | 0x20..=0x27 | 0x30..=0x35`.
    #[inline]
    #[must_use]
    pub const fn is_core(op: u8) -> bool {
        is_datagram(op) || is_stream(op) || is_reserved(op)
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/channel.rs
// (Re-exported in `confluence_core::channel::{NoPadding, PadFrameKind, PadPolicy}`
//  and crate root `confluence_core::NoPadding`.)
// ---------------------------------------------------------------------------

/// Classification of an outer wire frame passed to [`PadPolicy::pad_len`].
///
/// Enables algorithm-agnostic out-of-core policies to differentiate latency-sensitive,
/// fixed-size setup and control frames from steady-state application data without
/// inspecting or parsing Core wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PadFrameKind {
    /// Setup handshake frame (`SETUP_FWD`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`,
    /// `SETUP_FRAG`, or `SETUP_FRAG_ACK`).
    Setup,
    /// Hop-scoped control frame (`ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`, `DG_CLOSE`,
    /// `DG_MTU`, `DG_RENEW`, `DG_RENEW_OK`, or `DG_MTU_ACK`).
    HopControl,
    /// End-to-end control frame carried inside `ST_DATA` or `DG_DATA`
    /// (1.0 RTT empty confirmation, `OPEN_OK`, `TARGET_*`, `ST_FIN`, `e2e::ST_RENEW*`,
    /// `e2e::DG_CLOSE`, `e2e::DG_MTU*`, `e2e::DG_RENEW*`).
    E2eControl,
    /// Application data frame (`ST_DATA` carrying application `e2e::ST_DATA` or
    /// transit-forwarded `ST_DATA`; `DG_DATA` carrying application `e2e::DG_DATA` /
    /// `e2e::DG_DATA_PADDED` or transit-forwarded `DG_DATA`).
    Data,
}

/// Algorithm-agnostic synchronous hop-local padding policy hook (Seam 1 / Scope fallback).
///
/// Analogous to [`crate::auth::TrafficGate`], Core contains zero RNG distributions,
/// shaping algorithms, or application-protocol heuristics. Implementations return the
/// desired number of **additional outer wire bytes** for the frame described by
/// `(kind, frame_index, wire_len)`, or `0` to emit the frame unmodified.
///
/// # Hot-Path Contract
/// Implementations MUST be fast, non-blocking, and panic-free. Core invokes `pad_len`
/// synchronously on the transmit path while holding zero internal locks.
pub trait PadPolicy: Send + Sync + 'static {
    /// Returns desired additional outer wire bytes for the frame about to be emitted,
    /// or `0` for no padding (100% unmodified unpadded wire bytes).
    ///
    /// `wire_len` is the exact unpadded outer wire byte length of the frame about to be
    /// transmitted, including its outer header (e.g., `4 + chunk_len` for `ST_DATA`,
    /// `4 + body_len` for Stream hop control, `5 + e2e_len` for `DG_DATA`, `6 + body_len`
    /// for Datagram hop control, or the full outer setup frame length).
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize;
}

impl<P: PadPolicy + ?Sized> PadPolicy for Arc<P> {
    #[inline]
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize {
        (**self).pad_len(kind, frame_index, wire_len)
    }
}

/// Default zero-overhead [`PadPolicy`] that never emits padding (`pad_len` always returns `0`).
///
/// Also used by per-channel overrides (`Some(Arc::new(NoPadding))`) to explicitly opt a
/// clean channel out of a scope-wide fallback configured via [`crate::ScopeBuilder::with_pad_policy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoPadding;

impl PadPolicy for NoPadding {
    #[inline]
    fn pad_len(&self, _kind: PadFrameKind, _frame_index: u64, _wire_len: usize) -> usize {
        0
    }
}

pub trait IntoStreamHalves: Send + 'static {
    // ... existing associated types and methods unchanged ...

    /// Optional hop-local outer [`PadPolicy`] for this stream (`None` by default).
    ///
    /// Takes precedence over [`crate::ScopeBuilder::with_pad_policy`]. Vertical Seam 1
    /// stream wrappers delegating to an inner stream MUST forward `pad_policy(&self)`
    /// (just like `source_tag()` and `caps()`) unless intentionally overriding it.
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        None
    }
}

impl BoxedStream {
    // `BoxedStream::from_stream` preserves `stream.pad_policy()`.
    // `BoxedStream::from_parts` initializes `pad_policy: None` (source-compatible).
    // `impl fmt::Debug for BoxedStream` logs `.field("has_pad_policy", &self.pad_policy.is_some())`
    // (redacting internal policy state).

    /// Attaches or clears an optional hop-local [`PadPolicy`] on this stream.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }
}

pub trait DatagramLink: Send + Sync + 'static {
    // ... existing methods unchanged ...

    /// Optional hop-local outer [`PadPolicy`] for this datagram link (`None` by default).
    ///
    /// Takes precedence over [`crate::ScopeBuilder::with_pad_policy`]. Vertical Seam 1
    /// datagram wrappers delegating to an inner link MUST forward `pad_policy(&self)`
    /// (just like `source_tag()` and `caps()`) unless intentionally overriding it.
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        None
    }
}

// `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` forwards `pad_policy(&self)`.

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/host/scope.rs
// ---------------------------------------------------------------------------

impl ScopeBuilder {
    /// Configures an optional scope-wide fallback hop-local [`crate::channel::PadPolicy`]
    /// (default `None` — zero padding).
    ///
    /// Per-channel policies returned by [`crate::channel::IntoStreamHalves::pad_policy`] or
    /// [`crate::channel::DatagramLink::pad_policy`] take precedence over this fallback.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Arc<dyn PadPolicy>) -> Self {
        self.pad_policy = Some(policy);
        self
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/engine/stream/session.rs
// ---------------------------------------------------------------------------

impl E2eStreamWrite {
    /// Poll-based padded write coalescing some non-empty prefix of `buf` with an encrypted
    /// end-to-end `e2e::ST_PAD` (`0x12`) record requesting `pad_len` additional E2E wire bytes.
    ///
    /// [`StreamWrite::poll_write`] delegates directly to `self.poll_write_padded(cx, buf, 0)`,
    /// and [`Self::write_padded`] delegates via `core::future::poll_fn`, sharing the exact
    /// cancellation-safe `pending_permit` state machine with zero extra allocations.
    ///
    /// - Returns `Poll::Ready(Ok(0))` without emitting any frame when `buf.is_empty()`.
    /// - Emits standard unpadded `e2e::ST_DATA` when `pad_len == 0` or
    ///   `self.max_write_size() <= ST_OVERHEAD`.
    /// - Otherwise, uses the strictly monotonic buffer-preserving fill rule:
    ///   `n = buf.len().min(max_write_size - ST_OVERHEAD)`,
    ///   `pad_wire = pad_len.clamp(ST_OVERHEAD, max_write_size - n)`,
    ///   `pad_body_len = pad_wire - ST_OVERHEAD`,
    ///   sealing `[e2e::ST_DATA(buf[..n]) || e2e::ST_PAD(pad_body_len zeros)]` atomically into
    ///   one outbound `ST_DATA` chunk (`<= min(negotiated_mtu, 16384)`) and returning `Ok(n)`.
    pub fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> { /* ... */ }

    /// Async convenience wrapper around [`Self::poll_write_padded`] via `core::future::poll_fn`.
    pub async fn write_padded(&mut self, buf: &[u8], pad_len: usize) -> Result<usize, CoreError> {
        poll_fn(|cx| Pin::new(&mut *self).poll_write_padded(cx, buf, pad_len)).await
    }
}

impl E2eStream {
    /// Poll-based padded write delegating to [`E2eStreamWrite::poll_write_padded`].
    pub fn poll_write_padded(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.write).poll_write_padded(cx, buf, pad_len)
    }

    /// Async convenience wrapper delegating to [`E2eStreamWrite::write_padded`].
    pub async fn write_padded(&mut self, buf: &[u8], pad_len: usize) -> Result<usize, CoreError> {
        self.write.write_padded(buf, pad_len).await
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/engine/datagram/session.rs
// ---------------------------------------------------------------------------

impl E2eDatagram {
    /// Non-blocking padded datagram send using encrypted end-to-end `e2e::DG_DATA_PADDED` (`0x02`).
    ///
    /// - Fails synchronously with [`CoreError::MessageTooLarge`] if `pkt.len() > max_payload`
    ///   without transmitting or closing the session (identical to [`Self::send`]).
    /// - Fails with [`CoreError::WouldBlock`] if the 16-packet outbound queue is full.
    /// - Emits standard unpadded `e2e::DG_DATA` (`0x01`) when `pad_len == 0` or when
    ///   `max_payload.saturating_sub(pkt.len()) < DG_E2E_PAD_HEADER (2)`.
    /// - Otherwise requests `pad_len` additional encrypted E2E wire bytes (`2 B` `pad_len`
    ///   prefix + trailing zero-filled pad bytes) clamped strictly to live `max_payload`.
    pub fn send_padded(&self, pkt: PacketBuf, pad_len: usize) -> Result<(), CoreError> { /* ... */ }

    /// Awaits outbound queue capacity, re-checks live `max_payload`, and enqueues `pkt` for
    /// encrypted end-to-end padded transmission (see [`Self::send_padded`]).
    pub async fn send_wait_padded(&self, pkt: PacketBuf, pad_len: usize) -> Result<(), CoreError> { /* ... */ }
}
```

### Wire Protocol Amendment Specification (Pre-1.0 `0.1.0`)

Four previously-reserved opcodes in `docs/core-spec.md` §5.1, §5.8.1, and §5.8.2 are reclaimed cleanly; `outer` `0x22`/`0x32`, `e2e_dg::0x03`, and `e2e_st::0x13` remain reserved.

#### 1. Stream Plane Outer Hop-Local `ST_PAD` (`0x31`)

```text
 0      1        2..4        4..4+len
+------+--------+-----------+------------------+
| 0x31 | 0x00   | len:u16 BE| pad_bytes[len]   |
+------+--------+-----------+------------------+
```

- **Header (`4 B`):** Byte `0 = 0x31` (`outer::ST_PAD`), byte `1` **MUST** be `0x00` (else `CoreError::Malformed`), bytes `2..4` = `len: u16 BE` (`0..=STREAM_CHUNK (16384)`, else `CoreError::Malformed`). Total wire length = `4 + len` bytes (`4..=16388`).
- **Explicit Zero-Fill:** Core encoders **MUST** zero-fill all `len` pad bytes (`0x00`); receivers discard them without allocating (`[u8; 1024]` stack drain loop) and without inspecting byte contents.
- **Exact Sender Clamping & Buffer Discipline:**
  - Given `req = policy.pad_len(kind, frame_index, wire_len)`:
    - `req == 0`: emit **no** `ST_PAD` (`0` extra bytes).
    - `req >= 1`:
      - Phase/kind payload cap `max_pad_payload`:
        - `PadFrameKind::Setup`: `usize::from(current_mtu).min(MAX_SETUP_PAD)` (`<= 2048 B`).
        - `PadFrameKind::HopControl`: `usize::from(current_mtu).min(MAX_SETUP_PAD)` (`<= 2048 B`).
        - `PadFrameKind::E2eControl` / `PadFrameKind::Data`: `usize::from(current_mtu).min(STREAM_CHUNK)` (`<= 16384 B`).
      - Compute `st_pad_len = req.saturating_sub(ST_HOP_HEADER).min(max_pad_payload)`.
      - Specifically, for `req in 1..=3`, `st_pad_len == 0`, emitting the minimum `4 B` header-only `ST_PAD` frame `[0x31, 0x00, 0x00, 0x00]` (matching the `req.max(4)` minimum non-zero wire bump).
  - **Hop-control buffer discipline (`write_hop_control_tracked`):** When `pad_policy` is `None` or `req == 0`, retains the exact existing **0-allocation stack buffer** `[0u8; ST_HOP_HEADER + MAX_CONTROL]` (`164 B`). When `req > 0`, formats `[hop_ctrl || ST_PAD]` atomically into `StreamWriterHandle`'s reusable `chunk_scratch: Vec<u8>` (0 per-frame heap allocations after warm-up) before calling `write_frame_tracked`.
- **Strictly Hop-Local & Never First:**
  - Byte 0 of a new inbound stream **MUST** remain `SETUP_FWD (0x11)` (`read_setup_fwd` rejects `0x31` at byte 0 with `CoreError::Malformed` and `0` heap allocations, keeping shared stream demux listeners untouched).
  - Byte 0 of a setup reply **MUST** remain `SETUP_OK (0x12)`, `SETUP_ERR (0x13)`, or `SETUP_COOKIE (0x14)` (`read_setup_reply` rejects `0x31` before a reply with `CoreError::Malformed`).
  - Senders coalesce at most one `ST_PAD` atomically into the **same `write_frame` / `write_frame_tracked` buffer immediately after** `SETUP_FWD`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `ST_DATA`, `ST_CLOSE`, `ST_RENEW`, or `ST_RENEW_OK` (so `frame_dirty` covers the entire coalesced slice atomically and teardown never splits a pad frame).
  - Receivers consume and discard `ST_PAD` at the immediate hop boundary; Stream Transits (`splice.rs`) **NEVER** forward an inbound `ST_PAD` onto the opposite leg and independently apply only the outbound leg's own `PadPolicy`.
- **Hard DoS Caps (Uniform on Endpoints & Transits):**
  - **Context-sensitive payload cap (`MAX_SETUP_PAD = 2048` vs. `STREAM_CHUNK = 16384`):** Both `StreamFrameReader::next_frame` and Transit `splice.rs` (`left -> right` and `right -> left`) track `last_outer_kind: Option<u8>` (initialized to `None` after `SETUP_FWD` / `SETUP_OK`):
    - When `last_outer_kind` is `None` (post-`SETUP_FWD` in `AwaitingConfirm` or Transit `left_r` frame 0; post-`SETUP_OK` in `StagedStream::confirm` or Transit `right_r` frame 0) OR a hop control (`ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`): `ST_PAD.len > MAX_SETUP_PAD (2048)` **MUST** fail immediately with `CoreError::Malformed`.
    - Only when `last_outer_kind == Some(outer::ST_DATA)` is `ST_PAD.len <= STREAM_CHUNK (16384)` permitted.
  - **Consecutive pad cap (`MAX_CONSECUTIVE_PAD = 1`):** Receiving `2` consecutive `ST_PAD` frames without an intervening real outer frame (`ST_DATA`, `ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`) **MUST** fail the stream/splice immediately with `CoreError::Malformed`.
  - **Clean EOF:** Trailing `ST_PAD` followed by carrier EOF with `e2e_buf` empty yields clean `InboundStreamFrame::Eof`; truncated `ST_PAD` yields `CoreError::UnexpectedEof`.

#### 2. Stream Plane Encrypted E2E `e2e::ST_PAD` (`0x12`)

```text
 0..2            2..3+B                        3+B..19+B
+---------------+-----------------------------+--------------+
| body_len:u16  | Enc(0x12 || pad_bytes[B B]) | tag: 16B     |
+---------------+-----------------------------+--------------+
```

- **Framing & Crypto:** Standard Spec §5.8.2 ChaCha20-Poly1305 record (`aad = be16(body_len)`, implicit monotonic `seq`). `body_len <= max_write_size` (`<= ST_MAX_BODY = 16365`), else `CoreError::Malformed`.
- **Explicit Zero-Fill & In-Place Coalescing:** Core encoders zero-fill `pad_bytes` directly at the tail of `e2e_scratch` (`StreamCipher::seal_zero_pad_append`) immediately after `e2e::ST_DATA`, verifying `tx_cipher` has sequence capacity for both records atomically before sealing either, and submit `[Enc(ST_DATA) || Enc(ST_PAD)]` as **one** `WriterDataCmd::E2eBytes { bytes, pad_kind: PadFrameKind::Data }` so both records ship inside **one single outer `ST_DATA` chunk** (whenever live `current_mtu >= negotiated_mtu`).
- **Strictly Monotonic Single-Chunk Slicing Rule for `poll_write_padded` / `write_padded(buf, pad_len)` (Option B — Buffer-Preserving Fill):**
  - `buf.is_empty()` -> returns `Ok(0)` without emitting any record (structurally preventing standalone `e2e::ST_PAD` floods).
  - `pad_len == 0` or `max_write_size <= ST_OVERHEAD (19)` -> unpadded `e2e::ST_DATA` (`n = buf.len().min(max_write_size)`).
  - Otherwise (`!buf.is_empty() && pad_len >= 1 && max_write_size > ST_OVERHEAD`):
    ```rust
    let n = buf.len().min(max_write_size - ST_OVERHEAD);
    let pad_wire = pad_len.clamp(ST_OVERHEAD, max_write_size - n);
    let pad_body_len = pad_wire - ST_OVERHEAD;
    ```
  - **Proof of safety, atomicity, and strict monotonicity:**
    - Since `buf.len() >= 1` and `max_write_size - ST_OVERHEAD >= 1`: `1 <= n <= max_write_size - ST_OVERHEAD`, so `max_write_size - n >= ST_OVERHEAD` (clamp bounds never invert, zero panic possible).
    - Combined E2E wire length = `(19 + n) + (19 + pad_body_len) = 19 + n + pad_wire <= 19 + max_write_size = min(negotiated_mtu, STREAM_CHUNK)` (guaranteed single outer `ST_DATA` chunk at negotiated MTU).
    - For any fixed `buf.len() >= 1` and all `1 <= p1 <= p2`: `n(p1) == n(p2)`, `pad_wire(p1) <= pad_wire(p2)`, `pad_body_len(p1) <= pad_body_len(p2)`, and `total_wire(p1) <= total_wire(p2)` (zero discontinuities!). Small writes (`buf.len() <= max_write_size - ST_OVERHEAD`) are never fragmented down to 1 byte when callers request large `pad_len`, while large writes (`buf.len() > max_write_size - ST_OVERHEAD`) fill the full chunk cleanly.
- **Destination `delayed_egress` Preservation (`engine/stream/session.rs:1040, 1617-1636, 1934-1963`):**
  - `AppWriteMsg::Data` and `delayed_egress: Option<(Vec<u8>, Option<usize>, SemaphorePermit, MonotonicTime)>` preserve `e2e_pad_body_len` across Destination `TrafficGate::charge_stream(Direction::Egress, data.len())` `StreamAction::Delay(d)` pacing. Both `TrafficGate` and `scope.metrics.record_tx` charge strictly `data.len()`, and upon timer wake the worker seals `[e2e::ST_DATA(data) || e2e::ST_PAD(pad_body_len zeros)]` atomically.
- **Receiver Rules & Airtight DoS Caps:**
  - `StreamFrameReader::try_pop_e2e` returns `InboundStreamFrame::E2ePad { body_len }` with **0 heap allocations** (never copies decrypted pad bytes into a `Vec`).
  - Forbidden before 1.0 RTT confirmation (`serve.rs` `AwaitingConfirm` -> `CoreError::Authentication`), forbidden before `OPEN_OK` / `TARGET_*` (`origin.rs` `StagedStream::confirm` -> `CoreError::Malformed`), and **forbidden after `e2e::ST_FIN`** (`received_fin == true` tracked in the steady-state reader task -> `CoreError::Malformed`, delivered causally via `ReadError { after_seq }`).
  - In steady state (`session.rs`), `body_len > max_write_size` fails with `CoreError::Malformed`; otherwise silently discarded (never delivered to `E2eStreamRead`, never wakes `read()`, excluded from Destination `TrafficGate` and `bytes_received`).
  - **Strict `consecutive_e2e_pad` Reset Rule (`MAX_CONSECUTIVE_PAD = 1`):**
    - `consecutive_e2e_pad` is reset to `0` **EXCLUSIVELY** upon receiving a **non-empty `e2e::ST_DATA`** (`!body.is_empty()`).
    - It is **NEVER** reset by `e2e::ST_RENEW`, `e2e::ST_RENEW_OK`, `OPEN_OK`, `ST_FIN`, or empty steady-state `e2e::ST_DATA`!
    - Receiving a second `e2e::ST_PAD` before an intervening non-empty `e2e::ST_DATA` (`consecutive_e2e_pad > 1`) **MUST** fail the session immediately with `CoreError::Malformed`.
    - This structurally eliminates ALL amplification loops (`[empty ST_DATA][e2e::ST_PAD]`, `[stale ST_RENEW][e2e::ST_PAD]`, `[ST_FIN][e2e::ST_PAD]`), while Core's own E2E control frames (`OPEN_OK`, `ST_FIN`, `e2e::ST_RENEW*`) are padded hop-locally via `ST_PAD (0x31)` under `PadPolicy(PadFrameKind::E2eControl)`.

#### 3. Datagram Plane Outer Hop-Local `DG_PADDED` (`0x21`) — Layout Selection & Proofs

```text
 0      1        2..4            4..4+inner_len    4+inner_len..4+inner_len+pad_len
+------+--------+---------------+-----------------+----------------------------------+
| 0x21 | 0x00   | pad_len:u16 BE| inner_frame     | pad_bytes[pad_len] (0x00)        |
+------+--------+---------------+-----------------+----------------------------------+
```

- **Honest Layout Analysis (`4 B` Layout A vs. `8 B` CID-Duplicating Layout B):**
  - *Alternative Layout B (`[0x21 | 0x00 | cid:u32 BE | pad_len:u16 BE | inner | pad]`)* duplicates the `cid` already carried inside `inner`, wasting `4 B` of wire MTU and `4 B` of `PacketBuf` headroom, cannot cleanly express `SETUP_FWD`/`SETUP_FRAG` (`Cid::UNBOUND`) without special-casing, and introduces an outer-vs-inner CID mismatch attack surface requiring cross-checking against `route_cid(inner)` anyway.
  - *Chosen Layout A (`[0x21 | 0x00 | pad_len:u16 BE | inner | pad]`)* uses only `4 B` (matching Stream `ST_PAD`), has **zero** duplicated CID state, works uniformly across all 12 Datagram outer frames (`SETUP_FWD`, `SETUP_FRAG`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_DATA`, `0x23..=0x27`), and preserves $O(1)$ zero-allocation `route_cid` and `precheck_datagram_setup`.
- **Validation & Single-Peel Non-Recursion (`unwrap_dg_padded_slice` / `unwrap_dg_padded_in_place`):**
  - Require `wire.len() >= 5` (`DG_PADDED_HEADER + 1`), `wire[0] == 0x21`, `wire[1] == 0x00`.
  - `pad_len = usize::from(u16::from_be_bytes([wire[2], wire[3]]))`.
  - Require `wire.len() > 4 + pad_len` (non-empty `inner`).
  - **Strictly non-recursive:** Require `wire[4] != 0x21` (nested `DG_PADDED` is rejected immediately with `None` / `Malformed`, guaranteeing $O(1)$ unwrapping).
  - Unwrapped slice is `&wire[4..wire.len() - pad_len]` (in-place on `PacketBuf`: `pkt.strip_header(4)` + `pkt.strip_tail(pad_len)` — **$O(1)$, `0` heap allocations, `0` copies, pad tail never read**).
- **Exact `route_cid`, `precheck_datagram_setup` & `wire/opcodes.rs` Probe Preservation:**
  - `route_cid(packet)`: if `packet[0] == 0x21`, peels via `unwrap_dg_padded_slice` (non-recursively) and delegates to `route_cid_inner(inner)` (`0` heap allocations, $O(1)$). Note: `wire/opcodes.rs:373-379` (and `tests/primitives.rs`) updates its `is_datagram` <-> `route_cid` equivalence probe for `0x21` to `[0x21, 0, 0, 0, outer::SETUP_FWD, 0, 0, 0]` (valid inner opcode at offset 4 -> `Some(Cid::UNBOUND)`), while additionally testing `[0x21, 0, 0, 0, outer::DG_DATA, c0..c3]` -> `Some(cid)` and invalid/nested `[0x21, 0, 0, 0, 0x00, ...]` / `[0x21, 0, 0, 0, 0x21, ...]` -> `None`.
  - `precheck_datagram_setup_frame(wire, verify_scope)`: if `wire[0] == 0x21`, peels via `unwrap_dg_padded_slice` and runs the exact existing stack-only `SETUP_FWD` (`0x11`) / `SETUP_FRAG` (`0x15` frag 0) `ScopeKid` + `mac1` check (`0` heap allocations; non-setup inner opcodes return `false` immediately).
  - `DatagramPort::dispatch_inbound_packet`: peels `0x21` **in place once at ingress** before `route_cid`, `SlabTable`, `FragmentReassembler`, `Transit`, `serve`, or `session` ever observe the packet! This guarantees hop-locality by construction: upstream `0x21` padding is stripped before Transit `TrafficGate` (`transit.rs:203, 362`) and is **never** forwarded downstream; `FragmentReassembler::feed` receives exact unpadded fragments (`SETUP_FRAG` short final fragments pad cleanly up to `link_mtu`).
- **Multi-Scope `FragmentReassembler` `ReAck` / `Challenge` Fallback `PadPolicy` (Zero Lock Nesting):**
  - *`Challenge`:* `DatagramPort::handle_setup_frag` captures `matched_scope_pad: Option<Arc<dyn PadPolicy>>` into a stack local inside `verify_opening`; after `self.reassembler` mutex drops (`port.rs:821`), resolves `self.link.pad_policy().or(matched_scope_pad)` with **zero locks held**, wraps `SETUP_COOKIE` (`PadFrameKind::Setup`, `frame_index = 0`), and calls `self.link.try_send`.
  - *`ReAck`:* `ActiveAssembly` already parses `seg.scope_kid()` at `fragment.rs:319` and moves that `ScopeKid` into `FragmentReassembler::completed` upon `acknowledge()` (preserving `Debug + PartialEq + Eq` on `FeedOutcome` and `__conformance` compatibility). On duplicate fragment 0 hitting `completed`, `handle_setup_frag` retrieves the recorded `ScopeKid`, drops `self.reassembler`, resolves `scope_pad = self.resolve_scope_for_setup(kid).and_then(|sc| sc.pad_policy.clone())` (which releases `self.state` before resolving), then resolves `self.link.pad_policy().or(scope_pad)` with **zero locks held**, wraps `SETUP_FRAG_ACK` (`PadFrameKind::Setup`, `frame_index = 0`), and transmits via `self.link.try_send`.
- **Stale-MTU Clamping, Setup `MtuTooSmall` Recovery, Low-Headroom Fallback & Single-Wrap Ownership:**
  - **Steady-state clamped-MTU cap (preventing stale-MTU blackholes):** Because `MtuWatch::clamp_seen(bound)` (`seam/channel.rs:192`) does not mutate `link.current_mtu()`, steady-state Datagram sends MUST clamp `0x21` against **`effective_mtu = binding.mtu().min(clamped_leg_mtu)`**, supplying:
    - Originator `run_datagram_session`: crate-internal `OriginPathMtu::local_mtu(&self) -> u16` (`legs[0]`);
    - Destination `run_datagram_session`: `DestPathMtu::local_mtu()`;
    - Transit `run_datagram_transit`: `TransitPathMtu::right_mtu()` (forward) and `TransitPathMtu::left_mtu()` (reverse).
    - If `req == 0` or `inner_len + DG_PADDED_HEADER > usize::from(effective_mtu)`, emit bare `inner` unmodified. Otherwise `pad_len = req.saturating_sub(4).min(usize::from(effective_mtu) - 4 - inner_len)`.
  - **Setup/confirm `MtuTooSmall` recovery:** In `Binding::send_reliable_until` and `Binding::send_best_effort` (plus `DatagramPort::send_best_effort_padded`), capture `inner_len` before wrapping `0x21`. If `try_send` returns `Err(TrySendError { error: CoreError::MtuTooSmall(bound), packet })` on a wrapped packet and `inner_len <= usize::from(bound)`, peel `0x21` in place (`unwrap_dg_padded_in_place(&mut packet)`), clear `is_wrapped = false`, and retry transmitting the unpadded inner packet cleanly within the remaining deadline; if `inner_len > usize::from(bound)`, propagate `CoreError::MtuTooSmall(bound)` honestly.
  - **Low-headroom graceful fallback:** If `pkt.headroom() < DG_PADDED_HEADER (4)` at `wrap_dg_padded`, skip `0x21` wrapping and send `pkt` unpadded rather than failing `InvalidParameter`.
  - **Single-wrap ownership:** `SetupReplies::send` hands `PreparedFlight::Single(pkt)` unpadded to `Binding::send_reliable_until` — which is the **sole** site that wraps `0x21` (once before the `WouldBlock` retry loop). `PreparedFlight::Fragmented(burst)` stores strictly unpadded fragment `PacketBuf`s; each initial or retry transmission clones an unpadded fragment and sends via `Binding::send_now_kind(..., PadFrameKind::Setup)`, wrapping at most once per transmission (full-MTU fragments `0..count-1` remain untouched while the short final fragment pads cleanly up to `link_mtu`).

#### 4. Datagram Plane Encrypted E2E `e2e::DG_DATA_PADDED` (`0x02`)

```text
Encrypted plaintext of e2e::DG_DATA_PADDED (inside outer DG_DATA 0x20):
 0      1..3            3..3+B          3+B..3+B+P
+------+---------------+---------------+------------------+
| 0x02 | pad_len:u16 BE| payload[B B]  | pad_bytes[P B]   |
+------+---------------+---------------+------------------+
```

- **Wire Size, Live `max_payload` Clamping & Low-Headroom Fallback:**
  - Total wire length inside outer `DG_DATA (0x20)`: `DG_OVERHEAD (30) + 2 + B + P = 32 + B + P`.
  - Given `pkt` (`len = B`) and `pad_len` (requested additional E2E wire bytes):
    - If `B > max_payload`: fail synchronously with `Err(CoreError::MessageTooLarge(max_payload))` without sending or closing.
    - Let `avail = max_payload.saturating_sub(B)`. If `pad_len == 0 || avail < DG_E2E_PAD_HEADER (2)` OR `pkt.headroom() < DG_E2E_PAD_HEADER + 9 + DG_HOP_DATA_HEADER (16)`: fall back cleanly to standard unpadded `e2e::DG_DATA (0x01)` (`0` extra bytes).
    - Else: `effective_extra = pad_len.max(2).min(avail)`, `P = effective_extra - 2`. Wire size = `30 + B + effective_extra <= 30 + max_payload == path_mtu` (re-clamped inside the worker against live `max_payload` at send time so mid-queue MTU drops never trigger spurious `MtuTooSmall`).
- **Receiver Rules (`serve.rs` & `session.rs`):**
  - After `strip_dg_data_header` + `DatagramRx::open` yields `(seq, e2e_dg::DG_DATA_PADDED)`:
    - Require `pkt.len() >= 2`; extract `P = usize::from(be16(pkt[0..2]))`; require `pkt.len() >= 2 + P` (else silently discard per Spec §5.8.1).
    - Strip in place: `pkt.strip_header(2)` + `pkt.strip_tail(P)` (**`0` heap allocations, `0` copies, exact interior payload pointer preserved**).
    - Apply exact `e2e::DG_DATA` semantics to the stripped `pkt`: Destination suppresses originator `seq == 0 && pkt.is_empty()` in both `AwaitingConfirm` and steady state; Destination `TrafficGate::check_datagram` and `bytes_received` count only the stripped payload length `B`.
  - Intermediate Transits never decrypt `0x02` and switch outer `DG_DATA (0x20)` in place unchanged (Invariant #6).

#### 5. Mathematical Proof of `PacketBuf` Headroom, Tailroom, Zero-Fill & Zero-Allocation Bounds

Starting from a standard `PacketBuf` (`HEADROOM_BYTES = 64`, `TAILROOM_BYTES = 64`):

| TX Framing Step | Headroom Consumed | Remaining Headroom | Tailroom Consumed / Preserved |
| --- | --- | --- | --- |
| Caller `pkt` (`len = B`) | `0 B` | `64 B` | `>= 64 B` (`TAILROOM_BYTES`) |
| 1. `e2e::DG_DATA_PADDED` (`0x02`, optional) | `2 B` (`pad_len:u16`) | `62 B` | Appends `P` zero bytes; ensures `>= 64 B` tailroom remains |
| 2. `DatagramTx::seal` (`opcode + seq`, `tag`) | `9 B` (`1 + 8`) | `53 B` | Appends `16 B` tag -> `>= 48 B` remains |
| 3. `prepend_dg_data_header` (`0x20 + cid`) | `5 B` (`1 + 4`) | `48 B` | Unchanged (`>= 48 B`) |
| 4. `wrap_dg_padded` (`0x21`, optional) | `4 B` (`1 + 1 + 2`) | **`44 B`** | Appends `Q` zero bytes; ensures `>= 48 B` remains |

- **Headroom margin:** Even with **both** E2E `0x02` AND hop-local `0x21` active simultaneously, **`44 B` of headroom** and **`48 B` of tailroom** (room for **3 stacked 16-byte outer Seam 1 AEAD tags**, identical to unpadded `DG_DATA`) remain untouched for stacked Seam 1 link wrappers!
- **Transit re-wrap margin:** A Datagram packet arriving from a Seam 1 carrier has `head >= 64 B` (or `>= 68 B` after `strip_header(4)` of an inbound `0x21`), so `wrap_dg_padded` (`-4 B`) leaves `>= 60 B` headroom and `>= 48 B` tailroom.
- **Explicit Zero-Fill on Reused Buffers & Sensitive-Buffer Safety:**
  - Unpadded TX (`pad_len == 0` & `PadPolicy = None`): **0 heap allocations** (exact existing path).
  - Padded TX on pre-sized `PacketBuf::with_capacity(link_mtu)`: `tailroom >= P + Q + 64` -> **0 heap allocations** and exact payload pointer preserved. Crucially, `PacketBuf::append_zero_pad_preserving_tailroom(pad_len, min_tailroom)` **MUST explicitly execute `self.buf[self.tail..self.tail + pad_len].fill(0u8); self.tail += pad_len;`** even on the non-reallocating fast path so a recycled `reset()` / `strip_tail()` / `truncate()` buffer can never leak stale residue into padding bytes!
  - Padded TX on tight `PacketBuf::from_payload(small)` where `tailroom < needed`: grows the backing `Vec` at most once without moving `head`. **Fail-closed sensitivity rule (Spec §1.4):** if `self.is_sensitive()` is `true` and reallocation is required, allocates `new_buf = vec![0u8; new_total]`, copies `self.buf[head..tail]`, explicitly calls `self.wipe_sensitive()` on the old backing buffer BEFORE dropping it, swaps `self.buf = new_buf`, and restores `sensitive_range = Some((head, tail))` — guaranteeing zero plaintext secret residue in freed heap memory.
  - All RX paths (`0x21` unwrap + `route_cid` + `DatagramRx::open` + `0x02` unwrap): **0 heap allocations** and **0 copies**.

### Behavioral, Error & Semver Contract

- **`PadPolicy` Precedence & `frame_index` Semantics:**
  - Per-channel policy (`IntoStreamHalves::pad_policy()` / `DatagramLink::pad_policy()`) takes precedence when `Some`; otherwise falls back to `ScopeBuilder::with_pad_policy(...)` (default `None`). Returning `Some(Arc::new(NoPadding))` on a channel cleanly overrides a scope-wide fallback to `0 B`.
  - `frame_index` starts at `0` per outbound Stream connection leg (continuing monotonically from setup through steady state; independent on Transit `left` vs. `right`) and per outbound Datagram `Binding` / setup attempt. **Cookie-retry consistency:** on both Originator Datagram `stage_datagram_inner` (before each retry attempt on the reused `Binding`) and Transit `CookieRetryCache` reuse (`drain_rx()`), `Binding::reset_tx_frame_index()` resets `tx_frame_index` to `0` so every setup attempt starts deterministically at `frame_index = 0` (matching Stream cookie-retry where each attempt dials a fresh stream). Stateless port-level replies (`SETUP_COOKIE`, `SETUP_FRAG_ACK`) pass `frame_index = 0`.
  - `PadFrameKind` mapping:
    - `Setup`: `SETUP_FWD`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG`, `SETUP_FRAG_ACK`.
    - `HopControl`: `ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`, `DG_CLOSE`, `DG_MTU`, `DG_RENEW`, `DG_RENEW_OK`, `DG_MTU_ACK`.
    - `E2eControl`: 1.0 RTT empty confirm (`ST_DATA`/`DG_DATA`), `OPEN_OK`, `TARGET_*`, `ST_FIN`, `e2e::ST_RENEW*`, `e2e::DG_CLOSE`, `e2e::DG_MTU*`, `e2e::DG_RENEW*`.
    - `Data`: app `e2e::ST_DATA`, app `e2e::DG_DATA` / `e2e::DG_DATA_PADDED`, and transit-forwarded `ST_DATA` / `DG_DATA`.
- **Unified `pad_len` Semantics Across All APIs:** `PadPolicy::pad_len`, `E2eStream{,Write}::{poll_write_padded, write_padded}`, and `E2eDatagram::{send_padded, send_wait_padded}` all interpret `pad_len` uniformly as **desired additional wire bytes** (`0` = no padding; Core accounts for its own `4 B` / `19 B` / `2 B` framing overhead and clamps safely to plane/MTU limits).
- **Error Taxonomy (`CoreError` / `FailureClass` / `is_retryable()`):**
  - **Unchanged** — zero new `CoreError` variants.
  - Stream pad framing violations (`0x31` at byte 0, non-zero byte 1, `len > MAX_SETUP_PAD` post-setup or post-hop-control or `> STREAM_CHUNK` post-`ST_DATA`, `> 1` consecutive `ST_PAD`, `> 1` `e2e::ST_PAD` without intervening non-empty `e2e::ST_DATA`, `e2e::ST_PAD` `body_len > max_write_size`, `e2e::ST_PAD` before `OPEN_OK` or after `e2e::ST_FIN`) return `CoreError::Malformed` (`PathFailure`, non-retryable); `e2e::ST_PAD` as first record in `AwaitingConfirm` returns `CoreError::Authentication` (`PathFailure`, non-retryable).
  - Datagram malformed `0x21` / `0x02` packets are silently dropped without terminating the session (matching Spec §5.7.1 & §5.8.1).
  - `E2eDatagram::send_padded` / `send_wait_padded` return `CoreError::MessageTooLarge(max_payload)` iff `pkt.len() > max_payload` (`LocalInvalid`, non-retryable), and `CoreError::WouldBlock` on full queue (`send_padded`).
- **Object Safety / Zero-Cost Composition / `serde` Feature Gating:**
  - `PadPolicy` is strictly object-safe (`dyn PadPolicy`), `Send + Sync + 'static`, with blanket `impl<P: PadPolicy + ?Sized> PadPolicy for Arc<P>`.
  - When `pad_policy` is `None` (default), hot paths perform a single `Option::is_none()` check with zero virtual calls, zero atomic increments, and zero heap allocations.
  - `PadFrameKind` derives `serde::{Serialize, Deserialize}` strictly behind `#[cfg_attr(feature = "serde", ...)]` (disabled by default, matching `Plane`, `Role`, `FailureClass`).
- **Semver & Breaking-Change Discipline:**
  - **100% additive Rust API** (all new trait methods have default implementations; zero struct field or signature breaks).
  - **Pre-1.0 (`0.1.0`) wire amendment** strictly limited to reclaiming four spec-reserved opcodes; `wire::outer::is_core(0..=255)` is unchanged.

---

## 3. Generality Test

1. **Archetype 1 — Censorship-Resistant / Anti-Fingerprinting Edge Transport Carrier (Seam 1 Hop-Local `PadPolicy`):**
   - *Use case:* A third-party obfuscated Stream or Datagram transport carrier (e.g., an HTTPS/HTTP2/HTTP3 tunnel or UDP camouflage link) traversing an adversarial edge leg where middleboxes fingerprint fixed-size handshake and control frames (`70 B` `SETUP_OK`, `36 B` `SETUP_ERR`, `23 B` `OPEN_OK`/`ST_FIN`, `32 B` `DG_MTU`), while downstream multi-hop Transit legs traverse a clean datacenter network.
   - *How it uses the exact proposed API:* Implements a custom randomized/bucketed `PadPolicy` (keeping all RNG and distributions completely outside Core) and returns `Some(Arc::clone(&policy))` from `IntoStreamHalves::pad_policy()` / `DatagramLink::pad_policy()` **only** on the edge leg—padding `PadFrameKind::{Setup, HopControl, E2eControl}` and the first `N` `Data` frames (`frame_index < N`) while returning `0` for bulk steady-state `Data` (`frame_index >= N`). Intermediate Transits strip `ST_PAD` / `DG_PADDED` automatically on ingress and emit `0 B` of padding on clean downstream hops.
2. **Archetype 2 — Privacy-Preserving Constant-Cell / Record-Masking Application Middleware (Seam 4 `poll_write_padded` / `write_padded` / `send_padded`):**
   - *Use case:* A third-party privacy-oriented RPC, interactive shell, encrypted DNS/DoH, or virtual-L3 datagram adapter running over `E2eStream` / `E2eDatagram` across untrusted intermediate Transits that must conceal payload length distributions against compromised relays while dialing **unmodified standard Destination endpoints** (e.g., plain TCP/UDP port forwarders).
   - *How it uses the exact proposed API:* Uses `E2eStreamWrite::poll_write_padded` (for zero-alloc poll-based `StreamWrite`/`AsyncWrite` adapters) or `E2eStreamWrite::write_padded` (coalescing `[e2e::ST_DATA || e2e::ST_PAD]` into one atomic `ST_DATA` chunk), or `E2eDatagram::send_wait_padded(pkt, pad_len)` (emitting `e2e::DG_DATA_PADDED` clamped to live `max_payload`). Untrusted Transits forward only opaque encrypted cells without decrypting, and the Destination's unmodified `confluence-core` natively strips the E2E padding before delivering exact plaintext to standard endpoint handlers—with zero Destination middleware and zero distortion of Destination `TrafficGate` quotas.
3. **Archetype 3 — Compliance / Metadata-Minimization Enterprise Gateway Scope (Scope Fallback + Selective Opt-Out):**
   - *Use case:* A multi-carrier enterprise gateway enforcing uniform power-of-two frame-length quantization across an entire Trust Scope (both Stream and Datagram planes) for traffic-metadata minimization, while exempting a local loopback/management carrier from padding overhead.
   - *How it uses the exact proposed API:* Configures `ScopeInstance::builder(kp, rt).with_pad_policy(Arc::new(BucketPadPolicy)).build()` as the scope-wide fallback, while the internal management carrier returns `Some(Arc::new(NoPadding))` from `IntoStreamHalves::pad_policy()` / `DatagramLink::pad_policy()` to opt out cleanly at `0 B` overhead.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque Payloads & Revocable Leases Only):* **Preserved.** Core performs zero application, TLS, HTTP, L3/L4, or DPI inspection. `PadPolicy` receives only `(PadFrameKind, frame_index, wire_len)`—never payload bytes—and `poll_write_padded` / `write_padded` / `send_padded` operate solely on opaque caller buffers and caller-supplied `pad_len`.
  - *Invariant 2 (Strict Plane Separation & Zero Steady-State Datagram Fragmentation):* **Preserved.** Stream uses solely `outer::ST_PAD (0x31)` and `e2e_st::ST_PAD (0x12)`; Datagram uses solely `outer::DG_PADDED (0x21)` and `e2e_dg::DG_DATA_PADDED (0x02)`. Datagram padding is strictly clamped to live `binding.mtu().min(clamped_leg_mtu)` / `max_payload` and never triggers fragmentation.
  - *Invariant 3 (Pure, Composable, Locally Private Channels):* **Preserved.** Channels perform zero Core auth, crypto, or policy logic; `pad_policy()` is a passive declarative hook analogous to `source_tag()`. `wire::outer` keeps `ST_PAD (0x31)` crate-private and exposes only opening-eligible `DG_PADDED (0x21)`.
  - *Invariants 4 & 5 (Single-Path 1:1 Execution & Passive Relay Separation):* **Preserved unchanged.**
  - *Invariant 6 (Direct Per-Hop Auth & Opaque Steady-State Forwarding):* **Preserved.** Hop-local `ST_PAD (0x31)` and `DG_PADDED (0x21)` are stripped at ingress and never forwarded across Transits; encrypted E2E `0x12` and `0x02` traverse Transits opaquely without per-hop decryption.
  - *Invariant 7 (Replay-Safe 1.0 RTT Deferred Open & Explicit Lifecycle):* **Preserved.** Stream opening byte 0 remains strictly `SETUP_FWD (0x11)`, first E2E record in `AwaitingConfirm` remains strictly `e2e::ST_DATA (0x10)` (`e2e::ST_PAD` -> `Authentication`), first E2E reply in `StagedStream::confirm` remains strictly `OPEN_OK`/`TARGET_*` (`e2e::ST_PAD` -> `Malformed`), and `e2e::ST_PAD` after `e2e::ST_FIN` fails with `CoreError::Malformed`. Datagram `e2e::DG_DATA_PADDED (0x02)` with `seq == 0 && stripped_payload.is_empty()` honors the exact originator confirmation suppression rule of `e2e::DG_DATA (0x01)`. Clean `ST_FIN` and `UnexpectedEof` semantics are preserved across trailing/truncated `ST_PAD`.
  - *Invariant 8 (Symmetric Fail-Closed Auth, Host Sovereignty & `TrafficGate` Bounds):* **Preserved and DoS-bounded:**
    - Stream Destination `TrafficGate` excludes both outer `ST_PAD (0x31)` and encrypted `e2e::ST_PAD (0x12)` from `charge_stream` and byte metrics (including across `delayed_egress` pacing); Stream Transit `TrafficGate` excludes outer `ST_PAD (0x31)` (discarded before forwarding) and charges opaque `ST_DATA` quanta.
    - Datagram Destination `TrafficGate` excludes both outer `DG_PADDED (0x21)` (stripped at `DatagramPort`) and encrypted `e2e::DG_DATA_PADDED (0x02)` (stripped before `check_datagram`) from `check_datagram` and byte metrics; Datagram Transit `TrafficGate` excludes outer `DG_PADDED (0x21)` (stripped at `DatagramPort`) and charges the unwrapped `DG_DATA` wire length (`<= path_mtu`).
    - **Airtight Quota-Bypass & Amplification DoS Proof:**
      1. Stream outer `ST_PAD`: at most `1` per real frame; `len <= MAX_SETUP_PAD (2048)` after setup or hop controls (`ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`) and `<= STREAM_CHUNK (16384)` only after `ST_DATA` (`len >= 1`); `2` consecutive -> immediate `CoreError::Malformed`.
      2. Stream E2E `e2e::ST_PAD`: `consecutive_e2e_pad` resets to `0` **exclusively on non-empty `e2e::ST_DATA`** (never on `ST_RENEW`, `ST_RENEW_OK`, `OPEN_OK`, `ST_FIN`, or empty `ST_DATA`), and `e2e::ST_PAD` after `ST_FIN` is rejected with `CoreError::Malformed`. Consequently, **zero** control-frame or empty-data amplification loops (`[empty ST_DATA][e2e::ST_PAD]`, `[stale ST_RENEW][e2e::ST_PAD]`, `[ST_FIN][e2e::ST_PAD]`) are possible; every `e2e::ST_PAD` requires a preceding non-empty `e2e::ST_DATA` that hits Destination `TrafficGate` (with `data_in_rx` applying backpressure whenever `TrafficGate::Delay` pauses consumption).
      3. Datagram `DG_PADDED` / `DG_DATA_PADDED`: no standalone pad-only datagram opcode exists, `0x21` is strictly non-recursive, and every packet is `<= effective_mtu` / `<= path_mtu`, so every padded datagram still hits `TrafficGate::check_datagram` at full packet rate (`<= PPS_limit * path_mtu`).
  - *Invariant 9 (Honest Path & MTU Failure Surfacing):* **Preserved.** Steady-state `0x21` clamps against `binding.mtu().min(clamped_leg_mtu)` (preventing stale-MTU blackholes after `MtuWatch::clamp_seen`), `0x02` clamps against live `max_payload`, and `Binding::send_reliable_until` / `send_best_effort` recover from `MtuTooSmall(bound)` on `0x21`-wrapped packets when `inner_len <= bound` while surfacing genuine `inner_len > bound` failures honestly through `MtuReporter` and `PathOutcome`.
  - *Invariant 10 (Zero Default Endpoints & Unlinkable Rootless Scopes):* **Preserved.** Per-channel and per-scope `PadPolicy` remain strictly isolated per link/scope on multi-scope `Node`s, including `FragmentReassembler` `Challenge`/`ReAck` fallback resolution via per-flight `ScopeKid`.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Zero application/L3/L4 parsing, zero RNG/distribution/shaping algorithms (pad bytes are deterministic `0x00`), zero passive relay, multiplexing, auto-routing, credential issuance, or privileged OS dependencies.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`).
  - Every emitted pad byte (`ST_PAD`, `e2e::ST_PAD`, `DG_PADDED`, `e2e::DG_DATA_PADDED`) is explicitly zero-filled (`0x00`) on **both** fast (reused buffer) and reallocating paths.
  - If padding a tight `PacketBuf` marked `is_sensitive() == true` requires reallocation, the old backing sensitive range is explicitly zeroized in place before freeing (preserving PR-0006 fail-closed zeroization).
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Zero new timers, zero new tasks, zero executor or OS-timer dependencies.
- **Hot-Path Allocation, Lock Hierarchy, Graceful Shutdown & Safe Logging ([docs/core-spec.md §4.8, §6.8, §8.3, §9.3](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - **Zero-allocation hot paths preserved:** `precheck_datagram_setup` (including `0x21`-wrapped `SETUP_FWD`/`SETUP_FRAG` frag 0), `read_setup_fwd` (`0x31` at byte 0), unpadded Datagram TX/RX, unpadded Stream `write_hop_control_tracked` (`[0u8; 164]` stack buffer), padded Datagram RX (`0x21` + `0x02`), padded Datagram TX on pre-sized `PacketBuf::with_capacity(link_mtu)`, Stream `ST_PAD` stack discard (`[u8; 1024]`), and Stream `e2e::ST_PAD` discard (`InboundStreamFrame::E2ePad { body_len }`) all execute with **0 heap allocations**.
  - **Lock hierarchy:** Zero new mutexes. Every `PadPolicy::pad_len` invocation executes strictly outside all Core locks (including `DatagramPort::handle_setup_frag`, which drops both `self.reassembler` and `self.state` before calling `pad_policy`).
  - **Graceful shutdown & draining (`PR-0011`):** All shutdown-cancelled setup paths continue skipping `50 ms` best-effort writes (`0 ms` draining preserved); `StreamWriterHandle::frame_dirty` covers the entire coalesced `[frame || ST_PAD]` write atomically so teardown never splits an `ST_PAD` frame.
  - **Safe logging:** Never logs `PadPolicy` state or payload bytes; `ScopeBuilder::Debug` and `BoxedStream::Debug` log only `has_pad_policy: bool`.
- **v1 Wire Compatibility (Pre-1.0 `0.1.0` Spec Amendment, [docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - Reclaims strictly four spec-reserved opcode slots (`outer::ST_PAD = 0x31`, `outer::DG_PADDED = 0x21`, `e2e_st::ST_PAD = 0x12`, `e2e_dg::DG_DATA_PADDED = 0x02`), leaving `0x22`, `0x32`, `e2e_dg::0x03`, and `e2e_st::0x13` reserved and keeping `wire::outer::is_core(0..=255)` 100% invariant (zero collision with any shared-socket outer protocol).
  - Zero changes to any existing active opcode layout, cryptographic primitive, KDF domain string, Noise_IK transcript, `tail_aad`, `mac1`/`mac2`, `ControlCipher` AAD, or wire error code `1..=13`.
  - **100% unpadded byte-for-byte equivalence:** When `PadPolicy` is unconfigured (`None`/`NoPadding`) and `pad_len == 0`, every emitted byte on both planes is 100% identical to unamended v1.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** Every item (`PadFrameKind`, `PadPolicy`, `NoPadding`, `IntoStreamHalves::pad_policy`, `BoxedStream::with_pad_policy`, `DatagramLink::pad_policy`, `ScopeBuilder::with_pad_policy`, `E2eStream{,Write}::{poll_write_padded, write_padded}`, `E2eDatagram::{send_padded, send_wait_padded}`, `wire::outer::DG_PADDED`, and `constants::{MAX_SETUP_PAD, MAX_CONSECUTIVE_PAD, DG_PADDED_HEADER, DG_E2E_PAD_HEADER}`) is a standard documented `pub` export in `confluence-core`.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` APIs, zero private callbacks, zero consumer-specific branching, and zero reliance on `__conformance` or test-only features.
- **Self-Sufficient Documentation:** Rustdoc and `docs/outer-crate-dev-guide.md` will explicitly document:
  1. Channel-over-scope `PadPolicy` precedence and `Some(Arc::new(NoPadding))` selective opt-out.
  2. Mandatory `pad_policy(&self)` forwarding for delegating Seam 1 vertical stream/datagram wrappers.
  3. Unified `pad_len` additional-wire-byte semantics, monotonic `poll_write_padded` / `write_padded` slicing, `wire_len` outer-frame semantics, MTU/chunk clamping, single-chunk atomicity, and backpressure cancellation safety.
  4. Shared-UDP-socket demuxer handling of `wire::outer::{SETUP_FWD, SETUP_FRAG, DG_PADDED}` for `precheck_datagram_setup` and invariance of `SETUP_FWD` (`0x11`) as sole byte-0 opening opcode on Stream.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Seam 1 Custom Framing Wrapper (`PaddedStream` / `PaddedDatagramLink`):**
   - *Attempted design:* Decorate `StreamRead`/`StreamWrite` or `DatagramLink` at Seam 1 with a custom length+padding outer envelope stripped by a matching Seam 1 decorator on the peer.
   - *Concrete failure (composability, interoperability & channel purity):*
     1. Overwrites byte `0` of every stream and datagram with a non-Core discriminator, breaking shared-listener Stream demuxing (`byte 0 != 0x11`) and `Node::precheck_datagram_setup` (`0x11`/`0x15`), and requiring a matching proprietary transport wrapper on every peer (impossible against standard Confluence peers).
     2. Seam 1 sees only opaque `poll_write` slices (potentially split across `write_frame` retries) and opaque encrypted `DG_DATA` packets: it cannot locate Core frame boundaries or distinguish `Setup` / `HopControl` / `E2eControl` from steady-state `Data` without violating Invariant #3 (parsing private Core wire headers) — and even then remains blind to `E2eControl` inside encrypted `ST_DATA`/`DG_DATA` and blind to per-circuit `frame_index` on 1:N multiplexed `DatagramLink`s.
2. **Workaround B — Seam 4 Application-Layer Framing Wrapper Around `E2eStream` / `E2eDatagram`:**
   - *Attempted design:* Prepend an application-layer `[flags | len | payload | pad]` header inside `E2eStream::write` / `E2eDatagram::send` and unwrap it inside Destination's `StreamEndpointHandler` / `DatagramEndpointHandler`.
   - *Concrete failure (composability, endpoint transparency & `TrafficGate` distortion):*
     1. Forces every Destination endpoint (plain TCP/UDP forwarders, standard third-party services) to deploy a matching proprietary unwrap layer—impossible when dialing unmodified Confluence endpoints.
     2. Cannot pad Core handshake or control frames (`SETUP_FWD`, `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `OPEN_OK`, `ST_FIN`, `ST_RENEW`, `DG_MTU`, `DG_CLOSE`) emitted outside the application payload stream.
     3. Inflates Destination `TrafficGate` quotas and `ScopeStats::{bytes_received, bytes_sent}` with dummy padding bytes, causing false rate-limiting/drops.
     4. Cannot switch to zero-overhead raw passthrough after initial writes without a stateful out-of-band mode-switch protocol on both ends.
3. **Workaround C — Injecting Raw Dummy Bytes or Empty `write(&[])` / Empty Datagrams:**
   - *Attempted design:* Write unframed noise directly to the carrier or emit empty `E2eStream::write(&[])` / empty `E2eDatagram::send` calls.
   - *Concrete failure (protocol correctness):*
     1. Raw unframed bytes on a Stream carrier immediately violate `StHopHeader::parse` (`wire/stream.rs:51`) and terminate the session with `CoreError::Malformed`.
     2. `E2eStreamWrite::poll_write(&[])` is a no-op (`session.rs:233`), and unattached dummy datagrams cannot alter the wire length of real `SETUP_OK`/`DG_DATA` packets (while empty `seq > 0` datagrams are delivered to the Destination application as spurious zero-length messages!).

---

## Verification & Test Plan

- **Wire Codec & Classifier Unit Tests (`wire/opcodes.rs`, `wire/stream.rs`, `wire/datagram.rs`, `wire/setup.rs`, `wire/mod.rs`):**
  - Exhaustive `0..=255` tests verifying `is_stream(0x31) == true`, `is_datagram(0x21) == true`, `is_reserved(0x22 | 0x32) == true`, `is_reserved(0x21 | 0x31) == false`, `is_core(0..=255)` unchanged, updated `route_cid` equivalence probe for `0x21` (`[0x21, 0, 0, 0, SETUP_FWD, ...]` -> `Some(UNBOUND)`, `[0x21, 0, 0, 0, DG_DATA, c0..c3]` -> `Some(cid)`, invalid/nested `0x21` -> `None`), and compile-fail doctest proving `wire::outer::ST_PAD` stays crate-private while `wire::outer::DG_PADDED` is public.
  - `StHopHeader::parse` accepts `ST_PAD (0x31)` with `ttl == 0` and `0..=16384` and rejects `ttl != 0`, `len > 16384`, and `0x32`; `validate_st_e2e_opcode` accepts `e2e_st::ST_PAD (0x12)` and rejects `0x13`.
  - `wrap_dg_padded` / `unwrap_dg_padded_*` / `precheck_datagram_setup_frame` round-trips for all 12 inner Datagram opcodes, rejecting non-zero byte 1, truncated `pad_len`, and nested `0x21` inside `0x21`.
  - Monotonicity unit test for `write_padded` slicing formula across `pad_len in 0..=max_write_size + 100` for `buf.len() in {1, 100, 517, max_write_size - 19, max_write_size, max_write_size + 500}` verifying non-decreasing `pad_wire` and `total_wire <= max_write_size + 19`.
- **Zero-Allocation, Reused-Buffer Zero-Fill & Sensitive-Zeroization Proofs (`tests/primitives.rs` with counting global allocator):**
  - `0` heap allocations for: `precheck_datagram_setup` on `0x21`-wrapped `SETUP_FWD` / `SETUP_FRAG` frag 0 / nested `0x21` / bad `mac1`; `route_cid` on `0x21`; `DatagramTx::seal` (`0x02`) + `prepend_dg_data_header` + `wrap_dg_padded` (`0x21`) + `unwrap_dg_padded_in_place` + `strip_dg_data_header` + `DatagramRx::open` (`0x02`) on pre-sized `PacketBuf::with_capacity(1400)` with payload pointer stability verified.
  - Explicit zero-fill check on a **reused `reset()` `PacketBuf`** pre-filled with `0xAA` dirty tail bytes confirming `append_zero_pad_preserving_tailroom` zeroes `[tail..tail+pad_len]` on the non-reallocating fast path, plus zero-fill checks across `ST_PAD`, `e2e::ST_PAD`, `DG_PADDED`, and `e2e::DG_DATA_PADDED`.
  - Sensitive `PacketBuf` (`mark_payload_sensitive()`) reallocation during padded send zeroes the old backing buffer before free and clears sensitivity post-seal cleanly.
- **Stream Plane Integration & Security Tests (`tests/conformance_stream.rs`):**
  - Byte 0 of new stream remains `0x11` (`SETUP_FWD`) even with `PadPolicy` enabled; coalesced `[SETUP_FWD || ST_PAD]` arrives in one carrier write; `0x31` at byte 0 or before `SETUP_OK` fails with `CoreError::Malformed` (`0` allocs).
  - Multi-hop hop-locality proof (`A -> H_0 -> B`): `A <-> H_0` has `PadPolicy`, `H_0 <-> B` has `None` -> verify `A <-> H_0` carries `ST_PAD` on setup/control/data while `H_0 <-> B` receives **0** `ST_PAD` frames and **0** extra wire bytes; verify `ST_PAD` clamping for `req in 1..=3` (`4 B` header-only), `Setup`/`HopControl` (`<= 2048 B`), and `Data` (`<= min(mtu, 16384)`).
  - `E2eStream{,Write}::{poll_write_padded, write_padded}` against an **unmodified** Destination `StreamEndpointHandler`: verify single-chunk `[e2e::ST_DATA || e2e::ST_PAD]` atomicity, exact payload delivery, `pad_len == 0` / `buf.is_empty()` / tiny-MTU / huge-`pad_len` clamping, backpressure cancellation safety across alternating `poll_write` and `poll_write_padded`, Destination `delayed_egress` preservation under `TrafficGate::Delay`, and `TrafficGate` + `ScopeStats` byte exclusion.
  - Security/DoS tests: pre-confirm `ST_PAD > 2048 B` -> `Malformed`; post-hop-control (`ST_RENEW` / `ST_CLOSE`) `ST_PAD > 2048 B` -> `Malformed` (on both Destination and Transit `splice.rs`); `2` consecutive `ST_PAD` -> `Malformed`; `2` consecutive `e2e::ST_PAD` -> `Malformed`; `[empty ST_DATA][e2e::ST_PAD][empty ST_DATA][e2e::ST_PAD]` -> `Malformed`; `[e2e::ST_PAD][e2e::ST_RENEW][e2e::ST_PAD]` -> `Malformed`; `e2e::ST_PAD` after `e2e::ST_FIN` -> `Malformed`; `e2e::ST_PAD` as first record in `AwaitingConfirm` -> `Authentication`; `e2e::ST_PAD` before `OPEN_OK` -> `Malformed`; trailing `ST_PAD` before clean `ST_FIN`/EOF -> clean `Ok(0)`; truncated `ST_PAD` -> `UnexpectedEof`.
  - `ScopeBuilder::with_pad_policy` fallback + per-channel `Some(Arc::new(NoPadding))` opt-out + `BoxedStream::Debug` redaction + PR-0011 `0 ms` shutdown draining preservation.
- **Datagram Plane Integration & Security Tests (`tests/conformance_datagram.rs`):**
  - `0x21 DG_PADDED` wrapping `SETUP_FWD`, `SETUP_FRAG` (short last fragment + retransmission single-wrap verification), `SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_DATA`, and `0x23..=0x27` hop controls — all clamped strictly to live `binding.mtu().min(clamped_leg_mtu)`.
  - Stale-MTU blackhole regression test: simulate `try_send` returning `MtuTooSmall(1280)` while `link.current_mtu()` remains `1400` -> verify steady-state `0x21` clamps to `1280` without blackholing subsequent packets on Originator, Destination, and Transit.
  - Setup/confirm `MtuTooSmall(bound)` recovery test: `0x21`-wrapped `SETUP_FWD` / `SETUP_OK` / confirm fails with `MtuTooSmall(bound)` where `inner_len <= bound` -> peels `0x21` via `TrySendError::packet` and succeeds on retry; when `inner_len > bound` -> propagates `MtuTooSmall(bound)` honestly.
  - Low-headroom fallback test (`headroom < 4` at `0x21` and `headroom < 16` at `0x02`) falls back cleanly to unpadded framing without `InvalidParameter`.
  - Multi-scope `Node` `FragmentReassembler` `Challenge` and `ReAck` test verifying scope-level fallback `PadPolicy` is applied per matched `ScopeKid` cleanly outside all locks.
  - Multi-hop hop-locality proof (`A -> H_0 -> B`): `0x21` on `A <-> H_0` stripped at `H_0`, never forwarded on clean `H_0 <-> B`, excluded from Transit `TrafficGate` and byte metrics; Originator cookie-retry resets `frame_index = 0` per attempt.
  - `E2eDatagram::send_padded` & `send_wait_padded` (`0x02`) against an **unmodified** Destination `DatagramEndpointHandler`: exact payload delivery, `pkt.len() > max_payload` -> `MessageTooLarge(max_payload)` without closing session, live `MtuWatch` drop clamping mid-queue without spurious `MtuTooSmall`, `seq == 0 && empty` suppression parity, Destination `TrafficGate` + byte-metric exclusion, and `Arc<L>` `DatagramLink::pad_policy` forwarding.
  - Malformed / nested `0x21` and truncated `0x02` packets silently dropped without terminating active sessions.
- **Unpadded Byte-for-Byte Regression Gate:**
  - All existing `conformance_stream`, `conformance_datagram`, `conformance_trust_node`, `conformance_setup_timeout`, and `primitives` suites pass with zero unpadded wire drift.
- **Documentation Updates (Stage 4):**
  - [x] Update `docs/core-spec.md` (§3.1, §5.1, §5.7, §5.8, §6.2–§6.5, §7.3, §8.2, §8.3, §9.1, §10) to record the pre-1.0 reserved-opcode reclamation and `PadPolicy` / padded E2E contracts.
  - [x] Update `docs/outer-crate-dev-guide.md` with third-party guidance for `PadPolicy`, per-channel vs. scope precedence, wrapper `pad_policy()` forwarding, `wire::outer::DG_PADDED`, and `poll_write_padded` / `write_padded` / `send_padded`.
- **Workspace Gate (Stage 4):**
  - [x] `cargo test --workspace`, `cargo test -p confluence-core --no-default-features` / `--all-features`, `cargo clippy -p confluence-core --all-targets -- -D warnings` (`--no-default-features` and `--all-features`), and `RUSTDOCFLAGS="-D warnings" cargo doc -p confluence-core --no-deps --all-features` pass cleanly with zero warnings or regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (R1)

- **Review Round:** `R1`
- **Reviewer Verdict:** `REVISE`
- **Context Isolation Attestation:** Confirmed isolated read-only review against `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and `docs/core-prs/PR-0012-opcode-level-padding.md` only.

#### Per-Rubric Scores (R1)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Concrete Seam 1 and Seam 4 walls verified against exact Core parsers and state boundaries. |
| 2 | Minimal Public API Diff | `CONCERN` | Discontinuous `write_padded` slicing at `pad_wire == max_write_size`; missing `poll_write_padded` for poll-based adapters; unspecified `req in 1..=3` / `Setup` / `wire_len` / cookie-retry `frame_index` / `BoxedStream::Debug` / `route_cid` probe details. |
| 3 | Generality Test | `PASS` | Three distinct third-party archetypes cleanly substantiated. |
| 4 | Core Invariant & Spec Audit | `CONCERN` | `e2e::ST_RENEW` / `ST_FIN` reset amplification on `e2e::ST_PAD`; stale-MTU blackhole (`clamp_seen` vs `current_mtu`), setup `MtuTooSmall` recovery, low-headroom fallback, single-wrap ownership & reused-buffer zero-fill on `DG_PADDED`/`PacketBuf`; multi-scope `FragmentReassembler` `ReAck`/`Challenge` fallback `PadPolicy`. |
| 5 | Zero-Privilege Check | `PASS` | Fully public surface, zero hidden hooks or `__conformance` reliance. |
| 6 | Why Not an Outer Crate | `PASS` | All three outer-crate workarounds rigorously disproved. |

#### Required Revisions Addressed in R2

1. Closed `e2e::ST_RENEW`/`ST_RENEW_OK`/`ST_FIN` amplification: `consecutive_e2e_pad` resets **exclusively** on non-empty `e2e::ST_DATA`; `e2e::ST_PAD` after `e2e::ST_FIN` rejected with `Malformed`; outer `ST_PAD` immediately after hop controls (`ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`) capped at `MAX_SETUP_PAD (2048 B)` on sender & receiver (including Transit `splice.rs`).
2. Replaced `write_padded` slicing with strictly monotonic Option B buffer-preserving fill (`n = buf.len().min(max_write_size - ST_OVERHEAD); pad_wire = pad_len.clamp(ST_OVERHEAD, max_write_size - n); pad_body_len = pad_wire - ST_OVERHEAD;`) and preserved `pad_body_len` across Destination `delayed_egress` while charging `TrafficGate`/`record_tx` strictly on `data.len()`.
3. Added `poll_write_padded` on `E2eStreamWrite` and `E2eStream` unifying `StreamWrite::poll_write`, `poll_write_padded`, and `async fn write_padded` over `pending_permit`.
4. Fixed Datagram `0x21` / `PacketBuf` edge cases: (4a) steady-state clamping against `binding.mtu().min(clamped_leg_mtu)` via `OriginPathMtu::local_mtu` / `DestPathMtu::local_mtu` / `TransitPathMtu::{left_mtu, right_mtu}`; (4b) setup/confirm `MtuTooSmall(bound)` peel-and-retry recovery via `TrySendError::packet`; (4c) graceful unpadded fallback on low headroom (`< 4 B` for `0x21`, `< 16 B` for `0x02`); (4d) single-wrap ownership on `Binding::send_reliable_until` / `PreparedFlight::Fragmented` and mandatory `.fill(0u8)` zero-fill on reused `PacketBuf` fast path.
5. Added lock-free multi-scope `FragmentReassembler` `Challenge` (stack-captured) and `ReAck` (`ScopeKid` stored in `completed`) fallback `PadPolicy` resolution outside `self.reassembler` and `self.state`.
6. Specified `ST_PAD` sender clamping (`req in 1..=3` -> `4 B`, `Setup`/`HopControl` cap `min(current_mtu, 2048)`, `Data`/`E2eControl` cap `min(current_mtu, 16384)`), 0-alloc stack fast path + reusable scratch for padded `write_hop_control_tracked`, exact outer `wire_len` semantics, Originator Datagram cookie-retry `frame_index` reset to `0`, `BoxedStream::Debug` redaction, and `wire/opcodes.rs:373-379` `route_cid` probe update.

---

### Round 2 (R2)

- **Review Round:** `R2`
- **Reviewer Verdict:** `APPROVE`
- **Context Isolation Attestation:** Confirmed isolated read-only review against `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and `docs/core-prs/PR-0012-opcode-level-padding.md` only.

#### Per-Rubric Scores (R2)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Seam 1 and Seam 4 structural walls remain tightly proven. |
| 2 | Minimal Public API Diff | `PASS` | Monotonic Option B `poll_write_padded`/`write_padded`, `PadPolicy`/`NoPadding`, `wire::outer::DG_PADDED`, and all edge contracts fully specified. |
| 3 | Generality Test | `PASS` | All three independent third-party archetypes stand cleanly. |
| 4 | Core Invariant & Spec Audit | `PASS` | All R1 amplification, stale-MTU, headroom, single-wrap, reused-buffer zero-fill, and lock-free multi-scope fallback gaps closed cleanly. |
| 5 | Zero-Privilege Check | `PASS` | Pure documented public API with zero hidden hooks or `__conformance` reliance. |
| 6 | Why Not an Outer Crate | `PASS` | All outer-crate alternatives concretely disproved. |

#### Non-Blocking Reviewer Notes Applied in Stage 4

1. `DatagramPort::send_best_effort_padded` executes a bounded `send_ready` + `try_send` loop (under `CLOSE_SEND_TIMEOUT = 50 ms`) rather than calling `DatagramLinkExt::send` directly, so `TrySendError::packet` is recovered for in-place `0x21` peel-and-retry on `MtuTooSmall(bound)` (mirrored in `Binding::send_now_kind` as a one-shot peel-and-retry when `is_wrapped && inner_len <= bound`).
2. `PacketBuf::append_zero_pad_preserving_tailroom` sets `self.sensitive_range = (old_head < old_tail).then_some((old_head, old_tail))` after `self.wipe_sensitive()` on sensitive reallocation so empty sensitive buffers stay strictly consistent with `mark_payload_sensitive()`.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented on branch `swarm-core-pr-411c3ee8` across `crates/confluence-core/src/{constants,lib,packet}.rs`, `wire/{opcodes,mod,stream,datagram,setup}.rs`, `crypto/cipher.rs`, `protocol/{setup,mtu,fragment}.rs`, `seam/channel.rs`, `host/scope.rs`, `engine/{context,origin}.rs`, `engine/stream/{framing,mod,serve,splice,session}.rs`, and `engine/datagram/{port,inbound,serve,transit,session}.rs` plus unit, zero-allocation (`tests/primitives.rs`), Stream (`tests/conformance_stream.rs`), and Datagram (`tests/conformance_datagram.rs`) PR-0012 verification suites.
- **`docs/outer-crate-dev-guide.md` Updated:** `Yes` (§5.1–§5.2, §6.1, §6.4, §7.1, §8, §9).
- **`docs/core-spec.md` Updated:** `Yes` (§3.1, §5.1, §5.7, §5.8, §6.3–§6.5, §7.3, §8.2–§8.3, §9.1, §10).
- **Verification (`cargo test --workspace`):** Passed 100%: `cargo test -p confluence-core --no-default-features` (100 unit + doctests), `cargo test -p confluence-core --all-features` (101 unit + 36 datagram + 28 stream + setup_timeout + 22 trust_node + 23 primitives + 23 doctests including compile-fail `ST_PAD`), `cargo clippy -p confluence-core --all-targets -- -D warnings` (both `--no-default-features` and `--all-features`), `RUSTDOCFLAGS="-D warnings" cargo doc -p confluence-core --no-deps --all-features`, and `cargo test --workspace` all exited `0` with zero warnings or regressions.
