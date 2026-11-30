# Confluence Core — Outer-Crate Developer Guide (v1)

> **Audience:** Developers authoring third-party or application-specific crates on top of `confluence-core` (transport carriers, link wrappers, routing/failover controllers, credential brokers, policy authorizers, traffic shapers, transit forwarders, and edge/application adapters).
>
> **Authority & Scope:** Every trait, struct, enum, method signature, constant, error variant, and wire opcode in this guide is verified verbatim against `crates/confluence-core/src/`, `docs/core-spec.md`, and `DESIGN.md`. All documented symbols are part of the public API under default Cargo features (with opt-in `serde` derives explicitly noted).

---

## Table of Contents

1. [Scope, Philosophy & Responsibility Boundary](#1-scope-philosophy--responsibility-boundary)
2. [Runtime Contract](#2-runtime-contract)
3. [Buffer, Capability & MTU Contracts](#3-buffer-capability--mtu-contracts)
4. [Error & `FailureClass` Contract](#4-error--failureclass-contract)
5. [Byte-0 Opcode Space & Framing Composability Rules](#5-byte-0-opcode-space--framing-composability-rules)
6. [Implementing the Four Core Seams](#6-implementing-the-four-core-seams)
   - [6.1 Seam 1 — Transport Carriers & Links (`confluence_core::channel`)](#61-seam-1--transport-carriers--links-confluence_corechannel)
   - [6.2 Seam 2 — Path Selection & Routing (`confluence_core::path`)](#62-seam-2--path-selection--routing-confluence_corepath)
   - [6.3 Seam 3 — Identity, Trust, Authorization & Traffic Control (`confluence_core::auth`)](#63-seam-3--identity-trust-authorization--traffic-control-confluence_coreauth)
   - [6.4 Seam 4 — Endpoints, Transits & Application Sessions (`confluence_core::handler`)](#64-seam-4--endpoints-transits--application-sessions-confluence_corehandler)
7. [Node & Scope Bootstrap, Lifecycle & Multi-Scope Isolation](#7-node--scope-bootstrap-lifecycle--multi-scope-isolation)
8. [Current Public API Constraints & Seam Boundaries (v1 Core)](#8-current-public-api-constraints--seam-boundaries-v1-core)
9. [Outer-Crate Compliance Checklist](#9-outer-crate-compliance-checklist)

---

## 1. Scope, Philosophy & Responsibility Boundary

**Confluence Core (`confluence-core`)** is a minimal, runtime-independent, two-plane **A-to-B connectivity engine**. It connects an Originator `A` to an explicitly published named **Endpoint** on Destination `B` across zero or more explicitly named **Transits** (`H_0, ..., H_{N-1}`) over pure pluggable **Channels**.

### 1.1 Core Guarantees & Feature Policy

| Guarantee | Details |
| --- | --- |
| **Memory Safety** | `#![forbid(unsafe_code)]` across the entire crate. |
| **Runtime Independence** | Zero dependency on any async executor or OS timer driver. All monotonic time, timers, and background task spawning are injected via `confluence_core::runtime::Runtime`. |
| **Zero OS I/O, PKI, Config, or CLI** | Core opens no sockets, reads no files or environment variables, binds no ports, parses no configuration, and exposes zero built-in network control endpoints. |
| **Normative v1 Wire Format** | Fixed big-endian framing, `Noise_IK` (X25519 + ChaCha20-Poly1305 + BLAKE3), stateless XChaCha20-Poly1305 flood cookies, route-integrity `tail_aad`, 1.0 RTT deferred destination open, live path-MTU agreement, and idempotent in-band lease renewal. |
| **Secret Zeroization** | All X25519 static/ephemeral keys, MAC/cookie/Noise/session keys, decrypted setup plaintexts, `SecretHex`, `Credential`, and sensitive `PacketBuf` regions zeroize on drop. |
| **Strict Two-Plane Separation** | Stream (`Plane::Stream = 2`) and Datagram (`Plane::Datagram = 1`) never mix inside Core, and steady-state application datagrams are never fragmented inside Core. |

#### Cargo Features & Internal Conformance Bridge Warning

`crates/confluence-core/Cargo.toml` defines only two optional features (both off by default):

* `serde`: Opt-in `Serialize`/`Deserialize` derives for `PublicKey`, `ScopeKid` (canonical lowercase hex), `Plane`, `Direction`, `Role`, `FailureClass`, and all `stats::*` snapshot structs.
* `test-support`: Dev-testing feature exposing `confluence_core::testing` (virtual clock, deterministic test spawner, controllable in-memory channels) **and** a `#[doc(hidden)] pub mod __conformance` white-box testing bridge.

> [!CAUTION]
> **Do NOT depend on `test-support` in production or on `__conformance` anywhere.**
> `confluence-core` does not define a `__conformance` Cargo feature; `confluence_core::__conformance` is a `#[doc(hidden)]` internal white-box conformance bridge compiled solely when `test-support` is enabled for Core's own integration tests. Production outer crates **MUST NOT** enable `test-support` in `[dependencies]`, and outer crates (even in tests) **MUST NEVER** import from `confluence_core::__conformance`. It carries zero stability guarantees and bypasses Core's security and seam boundaries.

### 1.2 What Core Owns vs. What Core Intentionally Refuses to Own

| Concern | Owned by `confluence-core` | Intentionally Excluded (Outer-Crate Responsibility) |
| --- | --- | --- |
| **Transport I/O** | Pure channel traits (`StreamCarrier`, `DatagramCarrier`, `IntoStreamHalves`, `DatagramLink`, `TrySendError`), listeners, `PacketBuf`, `ChannelCaps`, `MtuWatch`, per-link `DatagramPort` CID switching & explicit detachment, read-only byte-0 opening/demux helpers (`wire::outer`). | Concrete OS sockets (e.g., a UDP carrier or TCP carrier), NAT traversal, passive-relay presence/registration signaling, link-layer encryption wrappers, stream multiplexers, explicit Stream-over-Datagram or Datagram-over-Stream adapters. |
| **Routing & Failover** | Single explicit path execution (`ExplicitPath`), MTU-aware path resolution (`PathSource::resolve_path_with_min_mtu`), route-integrity AAD binding, staged pre-confirmation handles (`StagedStream`, `StagedDatagram`), structured `PathOutcome` feedback. | Peer discovery, rendezvous directories, candidate path ranking, path probing/racing loops, automatic failover controllers, multi-path bonding. |
| **Identity & Trust** | Independent X25519 `ScopeKeypair`, unlinkable 8-byte `ScopeKid` (`PublicKey::scope_kid()`), mutual `Noise_IK` auth, `MAC1`/`MAC2` flood cookies, two-phase setup replay protection, fail-closed `AuthGate`, `IntersectAuthorizer`, revocable time-bounded leases, session-scoped & lease-epoch-scoped permits, TOCTOU revocation epochs, dynamic revocation stream intake. | User/device directories, PKI/CA certificate hierarchies, credential issuance (e.g., an OIDC/SSO token broker or capability-token minter), enterprise policy backends, external revocation transport feeds. |
| **Traffic Control & QoS** | Algorithm-agnostic synchronous `TrafficGate` invocation strictly on verifier `DATA` frames/quanta (control frames immune), RAII `SessionGuard` retention (both session-scoped `guards` and epoch-scoped `lease_guards`). | Token buckets, leaky buckets, PPS/BPS shapers, concurrency semaphores, fair queuing, DSCP/ECN marking. |
| **Endpoints & Applications** | Named Endpoint & exact/prefix Named Transit publication (`PublishGuard`, `TransitRevoker`), 1.0 RTT deferred destination open, live `SessionAuth` (`peer`, `session_id`, `target`, live claims), live payload `MtuWatch`, 1:1 `E2eStream`, `E2eDatagram`, and `E2eDatagramLink`. | Application protocol parsers, local TCP/UDP port-forwarders, virtual L3/TUN interfaces, embedded RPC/HTTP servers, application-level RBAC enforcement using `SessionAuth`. |
| **Operations & Runtime** | Lock-free atomic telemetry snapshots (`ScopeStats`, `NodeStats`), safe `tracing` events (never logging raw credentials or untrusted error strings), configurable per-scope `setup_timeout`, scope/node introspection & graceful shutdown (`begin_shutdown`, `Node::begin_shutdown_all`, `is_drained`). | Async executor selection, OS timers, configuration files, CLI/daemon lifecycle, metrics exporters, host administration APIs. |

### 1.3 The 10 Core Invariants (Outer-Crate Summary)

Outer crates must design around these ten non-negotiable invariants (from `DESIGN.md` and `docs/core-spec.md` §2.4):

1. **Opaque Payloads & Revocable Leases Only:** Core never inspects application, L3/L4, QoS, or passive-relay protocols.
2. **Strict Plane Separation & Zero Steady-State Datagram Fragmentation:** Link-local fragmentation (`0x15`/`0x16`) applies only to oversized datagram `SETUP_FWD` flights, never to application datagrams.
3. **Pure, Composable, Locally Private Channels:** Channels carry zero Core crypto, credentials, or policy. Downstream transport stacks stay private behind named transits (SSRF-safe by construction; registering an outbound carrier never enables inbound forwarding).
4. **Explicit Single-Path 1:1 Execution:** One dial establishes one bidirectional stream or one bidirectional datagram flow along one explicit path.
5. **Passive Relay vs. Active Transit Separation:** Passive relay presence signaling lives outside Core and exposes presences strictly as named transit handlers.
6. **Direct Per-Hop Auth & Opaque Forwarding:** Every hop authenticates `A` directly during setup with route-integrity `tail_aad`; steady-state transits forward opaque ciphertext without payload decryption.
7. **Replay-Safe 1.0 RTT Deferred Open & Explicit Lifecycle:** Destination handlers open only after `ee`-authenticated confirmation; streams separate `OPEN_OK`, `TARGET_*`, clean `ST_FIN` (`Ok(0)`), and abrupt `UnexpectedEof`.
8. **Symmetric Fail-Closed Auth & Host Sovereignty:** `CredentialProvider` is decoupled from routing; `Authorizer` runs only on control events, fails closed, cannot override local host veto, enforces `TrafficGate` strictly on `DATA`, and streams live claims into `SessionAuth`.
9. **Honest Path & MTU Failure Surfacing:** Broken links and MTU floor violations tear down sessions cleanly and surface structured `CoreError`/`PathOutcome` feedback.
10. **Zero Default Endpoints & Unlinkable Rootless Scopes:** Unprivileged by default, unlinkable `ScopeKid`s across scopes, in-band connection control, strictly local host administration.

---

## 2. Runtime Contract

Core decouples all timekeeping and background task execution through `confluence_core::runtime`.

### 2.1 Public Runtime Types & Traits

```rust
// Module: confluence_core::runtime

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MonotonicTime(/* u64 nanos */);

impl MonotonicTime {
    pub const ZERO: Self;
    pub const fn from_nanos(nanos: u64) -> Self;
    pub const fn as_nanos(self) -> u64;
    pub const fn as_secs(self) -> u64;
    pub fn saturating_add(self, duration: Duration) -> Self;
    pub fn saturating_sub(self, duration: Duration) -> Self;
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration;
    pub const fn checked_duration_since(self, earlier: Self) -> Option<Duration>;
}

pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> MonotonicTime;
    fn sleep_until(&self, deadline: MonotonicTime) -> BoxFuture<'_, ()>;
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        self.sleep_until(self.now().saturating_add(duration))
    }
}

pub trait TaskSpawner: Send + Sync + 'static {
    fn spawn(&self, task: BoxFuture<'static, ()>);
}

pub trait WallClock: Send + Sync + 'static {
    fn unix_millis(&self) -> u64;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWallClock; // Backed by OS wall clock (Unix epoch ms)

#[derive(Clone)]
pub struct Runtime {
    pub clock: Arc<dyn Clock>,
    pub spawner: Arc<dyn TaskSpawner>,
    // wall_clock: private (defaults to SystemWallClock)
}

impl Runtime {
    pub fn new(clock: Arc<dyn Clock>, spawner: Arc<dyn TaskSpawner>) -> Self;
    pub fn with_wall_clock(self, wall_clock: Arc<dyn WallClock>) -> Self;
    pub fn wall_time_ms(&self) -> u64;
    pub fn wall_clock(&self) -> &Arc<dyn WallClock>;
}
```

### 2.2 Behavioral Requirements on `Clock`, `TaskSpawner`, and `WallClock`

* **`Clock::now()`:** Must be non-blocking and monotonically non-decreasing. Timestamps are comparable only within the same `Clock` domain.
* **`Clock::sleep_until(deadline)`:**
  * If `deadline <= self.now()`, the returned future **MUST** resolve immediately on first poll.
  * Dropping the future prior to completion **MUST** cancel the underlying timer without leaking timer wheel slots or wakers.
  * Core uses `Clock` for every local security and liveness timer: configurable per-scope `setup_timeout` (default `SETUP_TIMEOUT = 3 s`, clamped to `[MIN_SETUP_TIMEOUT (1 s), MAX_SETUP_TIMEOUT (15 s)]`), fixed `3 s` pre-scope Stream header / fragment reassembly / `STREAM_WRITE_RETRY_BUDGET` deadlines, `CLOSE_SEND_TIMEOUT` (`50 ms`), lease expirations, `SetupReplay` aging (`61 s`), `SlabTable` CID quarantine (`60 s`), flood-cookie secret rotation (`120 s` default, `>= 1 s`), automatic `under_load` hysteresis (`5 s`), fragment/MTU retries, and `TrafficGate` stream pacing delays.
* **`WallClock::unix_millis()`:** Used **strictly** for cross-node setup freshness timestamps (`|now_ms - ts_ms| <= 30_000 ms`, `SETUP_FRESHNESS_WINDOW_MS`). Wall-clock jumps can affect setup freshness rejection (`CoreError::ClockSkew`), but never shorten/extend local leases or flush replay caches.
* **`TaskSpawner::spawn(task)`:** Must execute `'static + Send` futures concurrently on the host executor. Core uses it for inbound stream/datagram handlers, `DatagramPort` receive pumps, steady-state session/transit workers, destination application bridges, revocation stream monitors, and best-effort teardown/cookie-hold tasks.
* **Shared `Clock` Identity in `Node`:** `Node::add_scope` verifies exact pointer equality (`Arc::ptr_eq(&node.runtime.clock, &scope.runtime.clock)`). Create one `Runtime` (or clone the same `Arc<dyn Clock>`) and share it across the `Node` and every mounted `ScopeInstance`; otherwise `add_scope` fails with `CoreError::InvalidParameter` (or `CoreError::Closed` if `Node::begin_shutdown_all` has been invoked).

### 2.3 Keeping Outer Crates Runtime-Agnostic

Outer crates should accept `Runtime` (or `Arc<dyn Clock>` / `Arc<dyn TaskSpawner>`) via dependency injection rather than binding directly to a specific executor's `spawn` or `sleep`:

1. **Time-based outer components** (e.g., token-bucket `TrafficGate`s, `PathSource` cooldown tables, probe timers, credential caches) should take `Arc::clone(&runtime.clock)` so they advance deterministically alongside Core under virtual time.
2. **Background outer tasks** (e.g., a passive-relay presence loop or OIDC JWKS refresher) should spawn via `Arc::clone(&runtime.spawner)` when executor-neutral.
3. **Deterministic integration testing:** In `[dev-dependencies]`, outer crates may opt into `confluence-core = { ..., features = ["test-support"] }` to test against `confluence_core::testing::{VirtualClock, FixedWallClock, TestSpawner, TestRuntime, memory_stream_channel, memory_datagram_channel}` without real wall-clock sleeps or flaky socket timing.

---

## 3. Buffer, Capability & MTU Contracts

### 3.1 `PacketBuf` — Zero-Copy Framed Packet Buffer

`confluence_core::PacketBuf` is a contiguous byte buffer carrying `HEADROOM_BYTES = 64` bytes ahead of the payload and `TAILROOM_BYTES = 64` bytes behind the payload.

```text
|<--- HEADROOM_BYTES (64 B) --->|<--- active payload (len B) --->|<--- spare --->|<--- TAILROOM_BYTES (64 B) --->|
0                             head                             tail            limit                          buf.len()
```

#### Exact Public API (`confluence_core::PacketBuf`)

```rust
pub struct PacketBuf { /* private fields */ }
// Implements: Clone, PartialEq, Eq, Drop, AsRef<[u8]>, Debug,
//             From<Vec<u8>>, TryFrom<PacketBuf> for Vec<u8> (Error = CoreError)

impl PacketBuf {
    pub fn with_capacity(payload_capacity: usize) -> Self;
    pub fn with_payload_len(payload_len: usize) -> Self;
    pub fn from_payload(payload: &[u8]) -> Self;
    pub fn from_vec(payload: Vec<u8>) -> Self;
    pub fn into_vec(self) -> Result<Vec<u8>, CoreError>;

    pub fn payload(&self) -> &[u8];
    pub fn payload_mut(&mut self) -> &mut [u8];
    pub const fn len(&self) -> usize;
    pub const fn is_empty(&self) -> bool;
    pub const fn headroom(&self) -> usize;
    pub fn tailroom(&self) -> usize;

    pub fn prepend_header(&mut self, header: &[u8]) -> Result<(), CoreError>;
    pub fn prepend_mut(&mut self, len: usize) -> Result<&mut [u8], CoreError>;
    pub fn strip_header(&mut self, len: usize) -> Result<&[u8], CoreError>;

    pub fn extend_tail(&mut self, data: &[u8]) -> Result<(), CoreError>;
    pub fn append_tag(&mut self, tag: &[u8; 16]) -> Result<(), CoreError>;
    pub fn strip_tail(&mut self, len: usize) -> Result<&[u8], CoreError>;

    pub fn spare_payload(&mut self) -> &mut [u8];
    pub fn advance_payload(&mut self, written: usize) -> Result<(), CoreError>;
    pub fn truncate(&mut self, new_len: usize) -> Result<(), CoreError>;

    pub fn zeroize_payload(&mut self);
    pub fn zeroize_range(&mut self, range: Range<usize>);
    pub fn mark_payload_sensitive(&mut self);
    pub const fn is_sensitive(&self) -> bool;
    pub fn reset(&mut self);
}
```

#### Headroom/Tailroom Budget for Stacked Outer Carriers

Core's Datagram hot path seals and forwards strictly **in place with zero heap allocations**:

* **E2E record seal (`DatagramTx`):** Prepends `9 B` (`seq:8B | type:1B`) into headroom and appends `16 B` Poly1305 tag into tailroom.
* **Hop header (`DG_DATA`):** Prepends `5 B` (`0x20 | cid:4B`) into headroom.
* **Remaining budget for outer encapsulating wrappers:**
  * **Headroom remaining:** `64 - 9 - 5 = 50` bytes for outer headers (e.g., encrypted link nonces/session IDs, framing headers, or mux tags).
  * **Tailroom remaining:** `64 - 16 = 48` bytes (fits up to **3** additional stacked 16-byte AEAD authentication tags, or 4 tags total including Core's E2E tag).
* **No silent reallocation:** `prepend_header`, `prepend_mut`, `extend_tail`, and `append_tag` return `Err(CoreError::InvalidParameter)` if headroom or tailroom is exceeded. `strip_header` and `strip_tail` return `Err(CoreError::Malformed)` if `len > self.len()`.
* **Receiving into `PacketBuf`:** An outer UDP carrier receiving from a socket should allocate (or `reset()` a pooled) `PacketBuf::with_capacity(max_rx_wire)`, read directly into `pkt.spare_payload()` (which automatically preserves `64 B` headroom before and `64 B` tailroom after), and call `pkt.advance_payload(n)` before passing `pkt` up to inner wrappers and Core. Because outer wrappers strip headers with `strip_header` and tags with `strip_tail`, the active payload pointer remains stable without copying.

#### Ownership Conversions, Pooling, Sensitivity & Equality Semantics

* **`from_vec` / `From<Vec<u8>>` (Zero-Alloc Path & `# Security` Pre-Reserve Rule):**
  * Takes ownership of `payload`, reserves `HEADROOM_BYTES` (`64 B`) leading headroom and `TAILROOM_BYTES` (`64 B`) trailing tailroom, shifts `payload` right by `HEADROOM_BYTES` in place, and zeroizes any overlapping leading headroom prefix (`..HEADROOM_BYTES.min(len)`).
  * Performs **zero heap allocations** whenever `payload.capacity() >= payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` (e.g., a pre-reserved `Vec<u8>` or one previously returned by `into_vec()`); otherwise reallocates `payload`, which may free the prior backing buffer without zeroizing it.
  * **Security pre-reserve rule:** Callers holding pre-existing secrets that must never linger in a freed prior allocation **SHOULD** construct the buffer directly via `PacketBuf::with_capacity` or pre-reserve at least `payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` before calling `from_vec`.
  * Post-`from_vec`, `headroom() == 64`, `tailroom() == 64`, and post-`reset()` `spare_payload().len()` equals `payload.len()` (not `payload.capacity()`), while the underlying `Vec::capacity()` is preserved across `into_vec()`.
* **Pooling & Reusable Capacity Formula:**
  * `PacketBuf::reset(&mut self)` restores `head = HEADROOM_BYTES.min(backing_len)`, `tail = head` without reallocating (automatically zeroizing any tracked sensitive range first).
  * To inspect the exact reusable `spare_payload()` capacity available after `reset()` from a shared `&PacketBuf` reference (without mutating cursors), compute:
    ```rust
    let reusable_cap = (pkt.headroom() + pkt.len() + pkt.tailroom())
        .saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES);
    ```
* **Public Sensitivity Tracking (`mark_payload_sensitive` & `is_sensitive`):**
  * `pkt.mark_payload_sensitive()` records the active payload backing range `[head..tail]` so `reset()` and `Drop` automatically zeroize those bytes in place with zero heap allocations.
  * Repeated calls expand the tracked backing-buffer envelope (`min(start)..max(end)`), ensuring bytes later stripped into headroom or truncated into tailroom are still wiped on `reset()` or `Drop`. Calling it on an empty payload (`is_empty() == true`) is a no-op. Clones inherit the tracked sensitive range.
  * `zeroize_payload()` wipes both the active payload and any tracked sensitive range (clearing `is_sensitive()`), whereas `zeroize_range(range)` wipes only a payload-relative sub-slice and preserves `is_sensitive()`.
* **`into_vec` / `TryFrom<PacketBuf> for Vec<u8>` (Fail-Closed Invariant & `DatagramTx::seal` Clearing):**
  * Consumes `self` and returns the active payload as an owned `Vec<u8>` with **zero heap allocations** (shifting active bytes to index `0`, truncating to `len`, and preserving `Vec::capacity()`).
  * **Fail-closed on unsealed sensitive buffers:** If `self.is_sensitive() == true`, `into_vec()` **fails closed** with `Err(CoreError::InvalidParameter)` and drops `self`, automatically zeroizing the sensitive backing range in place so secrets can never silently escape into a non-zeroizing `Vec<u8>`. This holds even after `truncate(0)`, `strip_header(len)`, `strip_tail(len)`, partial `zeroize_range(...)`, or `clone()`.
  * **`DatagramTx::seal` sensitivity clearing:** When a sensitive `PacketBuf` is sent through Core's E2E encryption (`E2eDatagram::send` / `E2eDatagram::send_wait`), `DatagramTx::seal` encrypts the payload in place, prepends the 9-byte E2E header and appends the 16-byte tag, wipes any residual out-of-payload sensitive bytes lying outside `[head..tail]`, and clears `is_sensitive()` strictly after sealing succeeds (preserving sensitivity on any seal failure such as insufficient headroom/tailroom or sequence exhaustion). Downstream Seam 1 carriers can therefore call `into_vec()` cleanly on sealed wire packets. Conversely, a `DatagramLink::try_send` receiving **unsealed** sensitive plaintext (e.g., a Seam 4 local application link or unencrypted link-handshake frame) still observes `is_sensitive() == true` and must expect `into_vec()` to fail closed with `Err(CoreError::InvalidParameter)`.
  * To recycle a sensitive buffer's allocation into a `Vec<u8>` after inspecting `payload()`, explicitly wipe it first via `zeroize_payload()` or `reset()` (which clears `is_sensitive()`).
* **Payload-Scoped Constant-Time `PartialEq`:**
  * `PartialEq` on `PacketBuf` compares **active payload bytes only** (`self.payload()` vs. `other.payload()`), ignoring backing capacity, cursor offsets (`head`/`tail`), and unused headroom/tailroom residue.
  * Whenever **either** operand is marked sensitive (`self.is_sensitive() || other.is_sensitive()`), equality automatically executes in constant time while maintaining full reflexivity, symmetry, and transitivity across sensitive and non-sensitive buffers.

---

### 3.2 `ChannelCaps`, `MtuSender`, and `MtuWatch`

Every pure channel, listener-accepted stream/link, and transit handler reports live payload limits through `ChannelCaps` and `MtuWatch` (`confluence_core::channel`).

#### Exact Public API (`confluence_core::channel`)

```rust
#[derive(Clone)]
pub struct MtuSender { /* private */ }
impl MtuSender {
    pub fn set(&self, mtu: u16);
    pub fn current(&self) -> u16;
    pub fn subscribe(&self) -> MtuWatch;
}

#[derive(Clone)]
pub struct MtuWatch { /* private */ }
impl MtuWatch {
    pub const fn fixed(mtu: u16) -> Self;
    pub fn channel(initial: u16) -> (MtuSender, Self);
    pub fn current(&self) -> u16;
    pub fn sample(&mut self) -> u16;
    pub fn with_overhead(&self, extra: u16) -> Self;
    pub fn with_cap(&self, max: u16) -> Self;
    pub fn clamp_seen(&mut self, bound: u16);
    pub async fn changed(&mut self) -> Option<u16>;
}

#[derive(Clone)]
pub struct ChannelCaps { /* private fields */ }
impl ChannelCaps {
    pub const fn fixed(mtu: u16, reliable_underlay: bool) -> Self;
    pub fn dynamic(base_mtu: u16, reliable_underlay: bool, mtu_watch: MtuWatch) -> Self;
    pub fn mtu(&self) -> u16;
    pub const fn base_mtu(&self) -> u16;
    pub const fn reliable_underlay(&self) -> bool;
    pub fn mtu_watch(&self) -> MtuWatch;
    pub fn with_overhead(&self, extra: u16) -> Self;
    pub fn with_cap(&self, max: u16) -> Self;
}
```

#### Composition Rules for Stacked Wrappers

`MtuWatch` and `ChannelCaps` compose vertically with **zero background tasks and zero forwarding channels**:

* **Exact algebraic identity:** Interleaving `with_overhead(extra)` and `with_cap(max)` preserves exact transformed bounds: `min(raw - o, c) - extra == min(raw - (o + extra), c - extra)` (`overhead` saturates at `u16::MAX`; `cap` and subtraction saturate at `0`).
* **Spurious notification suppression:** `changed().await` wakes **only** when the *transformed* effective MTU differs from `self.seen`. For example, if a link's raw MTU moves from `1500` to `1450` beneath `with_cap(1400)`, `changed()` stays pending because the effective MTU remains `1400`.
* **`sample()` vs. `current()`:** Outer consumers initializing a worker loop before awaiting `changed()` **SHOULD** call `watch.sample()` (not `watch.current()`) so the watch's version cursor and `seen` baseline synchronize atomically; otherwise, a drop back to a value that existed prior to sampling could be missed.
* **`base_mtu` & `reliable_underlay`:** `ChannelCaps::with_overhead` and `with_cap` preserve the inner channel's `base_mtu` and `reliable_underlay` unchanged. Note that `ChannelCaps::mtu()` always reads the live transformed value from `mtu_watch`.
* **Fixed watches & closed senders:** `MtuWatch::fixed(mtu).changed().await` returns `None` immediately, as does a dynamic watch once all `MtuSender` handles drop.

#### Normative MTU Constants, Floors & Core Reactions

| Constant (`confluence_core::constants`) | Value | Role |
| --- | --- | --- |
| `DATAGRAM_MTU` | `1232` B | Baseline IPv6-safe UDP payload MTU reference. |
| `DATAGRAM_MIN_MTU` | `1152` B | Minimum wire MTU for Datagram Plane (`Plane::Datagram.minimum_mtu()`). |
| `STREAM_MIN_MTU` | `20` B | Minimum wire MTU for Stream Plane (`ST_OVERHEAD + 1`). |
| `DG_OVERHEAD` | `30` B | Datagram E2E wire overhead (`5` hop + `8` seq + `1` type + `16` tag). Application `max_payload = path_mtu - 30`. |
| `ST_OVERHEAD` | `19` B | Stream E2E record overhead (`2` len + `1` type + `16` tag). |
| `STREAM_CHUNK` | `16384` B | Maximum `ST_DATA` hop chunk payload and max Stream setup/OK frame size. |
| `ST_MAX_BODY` | `16365` B | Maximum Stream E2E record body (`STREAM_CHUNK - ST_OVERHEAD`). |

**How Core enforces MTU floors and reacts to live changes:**

1. **Setup floor calculation:**
   * **Stream:** `floor = path.min_mtu.max(STREAM_MIN_MTU (20))`. Stream endpoints take no `min_mtu`.
   * **Datagram:** Originator floor = `path.min_mtu.max(caller_min_mtu).max(DATAGRAM_MIN_MTU (1152))`. Destination adds `ep_min_mtu` (`publish_datagram_endpoint` rejects `min_mtu < 1152` immediately with `CoreError::MtuTooSmall`).
   * Originator computes authenticated `path_mtu = min([origin_local_mtu, hop_0_mtu, ..., hop_{N-1}_mtu, dest_local_mtu])` from Noise Message 2 and the 26-byte authenticated hop trailers (ignoring cleartext `reverse_mtu`). If `path_mtu < floor`, setup fails with `CoreError::MtuTooSmall(path_mtu)`.
2. **Steady-state Stream live MTU changes:**
   * `max_write_size` (`min(negotiated_mtu, 16384) - 19`) stays fixed at setup.
   * Live `MtuWatch` drops while `>= floor` transparently shrink outgoing `ST_DATA` hop chunks (`min(live_mtu, 16384)`).
   * Dropping `< floor` on Originator, Destination, or either leg of a Stream Transit immediately terminates the session/circuit with `CoreError::MtuTooSmall(live_mtu)`.
3. **Steady-state Datagram live MTU changes & `EMSGSIZE` clamping:**
   * **Producer update (`MtuSender::set`):** Origin, Transit, and Destination observe `MtuWatch::changed()` and run Core's epoch-based `DG_MTU` / `DG_MTU_ACK` reliable reporting protocol (retrying at `[150, 300, 600, 1200, 2400]` ms).
   * **Send-time `MtuTooSmall(bound)` (e.g., OS `EMSGSIZE`):** When `DatagramLink::try_send` returns `Err(TrySendError { error: CoreError::MtuTooSmall(bound), .. })`, Core calls `mtu_watch.clamp_seen(bound)`, clamps its local leg bound, and publishes/reasserts `DG_MTU` (rate-limited by `MTU_REASSERT_INTERVAL = 200 ms`).
   * **Increase or drop while `>= floor`:** Originator recalculates `min(legs)`, atomically updates `E2eDatagram::mtu()`, `max_payload()`, and `payload_mtu_watch()`, increments `mtu_updates_total`, notifies `PathSource::report_outcome(path_id, PathOutcome::MtuChanged { mtu })`, and propagates the new minimum to Destination via `e2e::DG_MTU` (which updates Destination's `payload_mtu: MtuWatch` handed to `DatagramEndpointHandler::open`).
   * **Drop `< floor` at Origin or Destination:** Immediately terminates the session with `CoreError::MtuTooSmall(mtu)`.
   * **Drop `< floor` at a Datagram Transit:** Transit does **not** vanish silently; it publishes the below-floor `mtu` upstream via `hop::DG_MTU` and enters a **`MTU_REPORT_TIMEOUT = 5 s` drain window** so Originator can observe the floor violation and deliver authenticated `e2e::DG_CLOSE(MtuTooSmall)` to Destination before Transit exits.

---

## 4. Error & `FailureClass` Contract

All public operations return `confluence_core::CoreError` (with `DatagramLink::try_send` pairing `CoreError` and the unsent `PacketBuf` inside `confluence_core::channel::TrySendError`, which implements `From<TrySendError> for CoreError`, delegates `Display` to `self.error`, and delegates `Error::source()` directly to `self.error.source()`). Errors are classified into five root-cause buckets by `confluence_core::FailureClass`.

### 4.1 Exact Public Types (`confluence_core::{CoreError, FailureClass}`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
// #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum FailureClass {
    PathFailure,       // Transport, hop, crypto, timeout, or path-MTU failure; another path may succeed
    DestinationPolicy, // Destination auth, revocation, expiration, or publication failure
    DestinationApp,    // Destination app refusal, busy capacity, or plane mismatch
    LocalAuth,         // Originator-local CredentialProvider failure
    LocalInvalid,      // Caller API misuse, local shutdown, or invalid parameters
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    Timeout,
    Busy,
    WouldBlock,
    CarrierFailure { message: String, transient: bool },
    Carrier(String),
    TargetUnreachable,
    UnexpectedEof,
    MtuTooSmall(u16),
    Authentication,
    CookieRequired,
    BadMac,
    Malformed,
    ClockSkew,
    Replay,
    HopRejected { index: u8, reason: Box<CoreError> },
    Denied,
    Revoked,
    Expired,
    Unpublished,
    TargetRefused,
    WrongPlane,
    Credential(Box<CoreError>),
    InvalidParameter,
    AlreadyPublished,
    MessageTooLarge(usize),
    Closed,
    NoPath,
}

impl CoreError {
    pub const fn failure_class(&self) -> FailureClass;
    pub const fn is_path_failure(&self) -> bool;
    pub fn is_retryable(&self) -> bool;
    pub const fn static_code(&self) -> &'static str;
    pub fn credential(inner: Self) -> Self;
    pub fn hop_rejected(index: u8, reason: Self) -> Self;
}
```

### 4.2 Complete Classification, Retryability & Wire-Encoding Matrix

| `CoreError` Variant | `FailureClass` | `is_retryable()` | Wire Code `(code, arg)` | Decoded Remote Variant |
| --- | --- | --- | --- | --- |
| `Timeout` | `PathFailure` | `true` | `(5, 0)` | `Timeout` |
| `Busy` | `DestinationApp` | `true` | `(6, 0)` | `Busy` |
| `WouldBlock` | `LocalInvalid` | `true` | `(10, 0)` | `Carrier("remote failure")` |
| `CarrierFailure { message, transient }` | `PathFailure` | `transient` | `(10, 0)` | `Carrier("remote failure")` |
| `Carrier(message)` | `PathFailure` | `false` *(true inside `Credential`)* | `(10, 0)` | `Carrier("remote failure")` |
| `TargetUnreachable` | `PathFailure` | `false` *(true inside `Credential`)* | `(12, 0)` | `TargetUnreachable` |
| `UnexpectedEof` | `PathFailure` | `false` | `(13, 0)` | `UnexpectedEof` |
| `MtuTooSmall(mtu)` | `PathFailure` | `false` | `(1, mtu)` | `MtuTooSmall(mtu)` |
| `Authentication` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `CookieRequired` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `BadMac` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `Malformed` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `ClockSkew` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `Replay` | `PathFailure` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `HopRejected { index, reason }` | `PathFailure` *(always!)* | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `Denied` | `DestinationPolicy` | `false` | `(2, 0)` | `Denied` |
| `Revoked` | `DestinationPolicy` | `false` | `(7, 0)` | `Revoked` |
| `Expired` | `DestinationPolicy` | `false` | `(8, 0)` | `Expired` |
| `Unpublished` | `DestinationPolicy` | `false` | `(3, 0)` | `Unpublished` |
| `TargetRefused` | `DestinationApp` | `false` | `(11, 0)` | `TargetRefused` |
| `WrongPlane` | `DestinationApp` | `false` | `(4, 0)` | `WrongPlane` |
| `Credential(inner)` | `LocalAuth` | `true` iff `inner` is `TargetUnreachable`, `Carrier(_)`, or `inner.is_retryable()` | `(10, 0)` | `Carrier("remote failure")` |
| `InvalidParameter` | `LocalInvalid` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `AlreadyPublished` | `LocalInvalid` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `MessageTooLarge(max)` | `LocalInvalid` | `false` | `(10, 0)` | `Carrier("remote failure")` |
| `Closed` | `LocalInvalid` | `false` | `(9, 0)` | `Closed` |
| `NoPath` | `LocalInvalid` | `false` | `(10, 0)` | `Carrier("remote failure")` |

> [!IMPORTANT]
> **`HopRejected { index, reason }` is ALWAYS `FailureClass::PathFailure`** — even when `reason` is `CoreError::Denied` or `CoreError::Unpublished`. An intermediate hop refusing transit indicates a path problem, not a destination policy rejection, so an outer failover controller can safely try a different path.

### 4.3 Exact Behavioral Consequences in Core & Outer-Crate Mapping Rules

| Outer Seam | Error Returned by Outer Crate | Exact Consequence Inside Core | Recommended Mapping |
| --- | --- | --- | --- |
| **Seam 1 (`StreamWrite`)** | Any error with `is_retryable() == true` (`WouldBlock`, `Timeout`, `Busy`, `CarrierFailure { transient: true, .. }`) | Core's `write_frame` keeps the exact unwritten byte slice and retries with exponential backoff (`10 -> 20 -> 40 -> 80 -> 160 -> 200 ms`, resetting to `10 ms` on any progress) up to `STREAM_WRITE_RETRY_BUDGET = 3 s` (capped by enclosing `scope.setup_timeout()` during setup), then fails with `Timeout`. | Map transient socket backpressure/EINTR/temporary write stalls to `CarrierFailure { message, transient: true }` (or return `Poll::Pending` when waker-driven). Map broken pipe/reset to `CarrierFailure { transient: false }` or `UnexpectedEof`. |
| **Seam 1 (`StreamWrite` / `StreamRead`)** | `Ok(0)` on `poll_write`; `Ok(0)` on `poll_read` before `ST_FIN` | `write_frame` returns `UnexpectedEof`; steady-state Stream session fails with `UnexpectedEof` (abrupt transport drop). | Only return `Ok(0)` from `poll_read` on clean transport EOF. |
| **Seam 1 (`DatagramLink::try_send`)** | `TrySendError { error: CoreError::MtuTooSmall(bound), packet }` | Clamps local `MtuWatch` baseline (`clamp_seen(bound)`), updates leg MTU, publishes/reasserts `DG_MTU`, and closes session only if `< floor`. Does **not** immediately fail the link! | Map OS `EMSGSIZE` / wrapper oversize rejections to `TrySendError::new(CoreError::MtuTooSmall(effective_wire_limit), restored_pkt)` after applying wrapper overhead/cap adjustment. |
| **Seam 1 (`DatagramLink::try_send`)** | `TrySendError { error, packet }` where `error.is_retryable()` (`WouldBlock`, `CarrierFailure { transient: true, .. }`) | Drops the packet on steady-state data paths (`queue_drops_total++`) without closing the circuit or port; retries `WouldBlock` during bounded setup/confirm `send_reliable_until` by reusing the returned `packet` with zero clones. | Map full kernel TX buffer (`EAGAIN`/`ENOBUFS`) to `TrySendError::new(CoreError::WouldBlock, restored_pkt)`. |
| **Seam 1 (`DatagramLink::try_send` / `poll_recv`)** | Non-retryable `TrySendError` (except `MtuTooSmall` on `try_send`) or `poll_recv` error | Terminates the circuit (on `try_send`) or shuts down the entire `DatagramPort` and propagates the terminal error to every bound circuit and `DatagramIngress::closed()` (on `poll_recv`). | Return `CarrierFailure { transient: false }` or `Closed` only on permanent link death; swallow transient ICMP/UDP recv errors internally if the link remains viable. |
| **Seam 3A (`CredentialProvider::credential`)** | Any `CoreError` (wrapped by Core in `CoreError::Credential(Box::new(err))`) | During **setup**: aborts dial immediately (`FailureClass::LocalAuth`). During **in-band renewal**: if `Credential(err).is_retryable()` (true for `Timeout`, `Busy`, `WouldBlock`, `CarrierFailure { transient: true }`, `TargetUnreachable`, `Carrier(_)`), Core schedules a renewal retry; otherwise Core terminates the session immediately. | Return `Timeout`/`Busy`/`TargetUnreachable`/`CarrierFailure { transient: true }` for temporary broker outages; return `Denied`/`Revoked`/`InvalidParameter` for permanent auth rejection. |
| **Seam 3B (`Authorizer::authorize`)** | `AuthDenied::Denied` / `AuthDenied::Busy` | During **setup**: sends `SETUP_ERR` (`Denied` or `Busy`). During **in-band renewal**: `Busy` (or `AuthGate` `Timeout`) does **not** terminate the session and emits no `RENEW_OK` (origin retries while lease remains valid); `Denied` terminates immediately. | Use `AuthDenied::Busy` for transient IdP/policy store unavailability; `AuthDenied::Denied` for definite policy refusal. |
| **Seam 4 (`StreamEndpointHandler::open`)** | `TargetRefused`, `Busy`, `Denied`, or any other `CoreError` | Mapped strictly to 1.0 RTT status preambles: `TargetRefused -> TARGET_REFUSED`, `Busy -> TARGET_BUSY`, `Denied -> TARGET_DENIED`, **everything else** (including `Timeout`, `Carrier`, `Closed`) -> `TARGET_UNREACHABLE`. | Map local `ECONNREFUSED` to `TargetRefused`, local pool exhaustion to `Busy`, app-level RBAC rejection to `Denied`, DNS/network errors to `TargetUnreachable`. |
| **Seam 4 (`DatagramEndpointHandler::open`)** | Any `CoreError` | Sent to Originator via `e2e::DG_CLOSE` encoded through the 1..=13 wire table (unlisted errors become permanent `Carrier("remote failure")`). | Prefer wire-preserved variants (`TargetRefused`, `TargetUnreachable`, `Busy`, `Denied`, `Closed`). |
| **Seam 2 (`PathSource` failover)** | Observes `PathOutcome::Failed(err)` | Core does not retry alternate paths automatically. | Failover controllers should penalize/switch paths on `FailureClass::PathFailure`, stop failing over (or back off) on `DestinationPolicy` / `DestinationApp` / `LocalInvalid`, and refresh local credentials on `LocalAuth`. |

**Safe Diagnostics Rule:** Never format untrusted `CoreError::Carrier` / `CarrierFailure` strings directly into structured logs across trust boundaries; Core emits `err.static_code()` (e.g., `"carrier_transient"`, `"mtu_too_small"`, `"hop_rejected"`), which outer crates can also reuse.

---

## 5. Byte-0 Opcode Space & Framing Composability Rules

Byte 0 of every outer Confluence Core frame carries a 1-byte `ver_type` opcode.

### 5.1 Public Demux Helpers (`confluence_core::wire::outer`) & Complete v1 Opcode Table

For Seam 1 shared-socket and shared-listener demuxers, Core exports a minimal, read-only byte-0 classification surface in `confluence_core::wire::outer` containing strictly **7 public items**:

```rust
// Module: confluence_core::wire::outer
pub const SETUP_FWD: u8 = 0x11;   // Opening Stream & Datagram setup flight (sole Stream byte-0)
pub const SETUP_FRAG: u8 = 0x15;  // Opening link-local Datagram setup fragment
pub const DG_PADDED: u8 = 0x21;   // Hop-local Datagram padding wrapper (may wrap SETUP_FWD / SETUP_FRAG)

pub const fn is_datagram(op: u8) -> bool; // 0x11..=0x16, 0x20, 0x21, 0x23..=0x27
pub const fn is_stream(op: u8) -> bool;   // 0x11..=0x14, 0x30, 0x31, 0x33..=0x35
pub const fn is_reserved(op: u8) -> bool; // 0x22, 0x32
pub const fn is_core(op: u8) -> bool;     // is_datagram(op) || is_stream(op) || is_reserved(op)
```

> [!NOTE]
> **Intentional Seam 1 Opacity:** The **15** non-opening reply, steady-state data, hop-local Stream pad, and hop-control opcodes (`SETUP_OK`, `SETUP_ERR`, `SETUP_COOKIE`, `SETUP_FRAG_ACK`, `DG_DATA`, `DG_CLOSE`, `DG_MTU`, `DG_RENEW`, `DG_RENEW_OK`, `DG_MTU_ACK`, `ST_DATA`, `ST_PAD`, `ST_CLOSE`, `ST_RENEW`, `ST_RENEW_OK`), together with hop-control sub-classifiers, encrypted E2E opcodes, frame parsers, and CID routers, remain **crate-private**. In particular, `ST_PAD` (`0x31`) stays crate-private because byte 0 of a new Stream is **always** `SETUP_FWD` (`0x11`). Shared-socket demuxers only need byte-0 classification (`wire::outer::*`) plus `precheck_datagram_setup` — never deep inspection of steady-state Core packets (Core Invariant #3).

#### Complete Verified Byte-0 Outer Opcode Table (v1)

| Byte 0 | Name | Plane | Direction | `wire::outer` Classification & Header Summary |
| --- | --- | --- | --- | --- |
| `0x00..=0x10` | *(unassigned)* | — | — | `is_core == false`. Datagram: ignored; Stream: `Malformed`. |
| `0x11` | `SETUP_FWD` *(public)* | Both | Forward | `is_datagram`, `is_stream`, `is_core`. `8 B` ForwardHeader + nested Segment chain. Sole valid byte 0 on new Streams. |
| `0x12` | `SETUP_OK` *(private)* | Both | Reverse | `is_datagram`, `is_stream`, `is_core`. `12 B` header + `58 B` Noise reply + `26 B * hop_acks`. |
| `0x13` | `SETUP_ERR` *(private)* | Both | Reverse | `is_datagram`, `is_stream`, `is_core`. `36 B` exact (`8 B` header + `28 B` encrypted error). |
| `0x14` | `SETUP_COOKIE` *(private)* | Both | Reverse | `is_datagram`, `is_stream`, `is_core`. `64 B` exact (`8 B` header + `56 B` cookie challenge). |
| `0x15` | `SETUP_FRAG` *(public)* | Datagram | Forward | `is_datagram`, `is_core` (`!is_stream`). Link-local `16 B` header + payload slice. |
| `0x16` | `SETUP_FRAG_ACK` *(private)* | Datagram | Reverse | `is_datagram`, `is_core` (`!is_stream`). Link-local `16 B` exact. *(See TLS `0x16` rule below!)* |
| `0x17..=0x1F` | *(unassigned)* | — | — | `is_core == false`. Datagram: ignored; Stream: `Malformed`. |
| `0x20` | `DG_DATA` *(private)* | Datagram | Both | `is_datagram`, `is_core`. `5 B` header (`0x20 \| cid:4B`), min `30 B` total. |
| `0x21` | `DG_PADDED` *(public)* | Datagram | Both | `is_datagram`, `is_core`. `4 B` hop-local wrapper (`0x21 \| 0x00 \| pad_len:2B`) + 1 inner Datagram frame + `pad_len` zero bytes (non-recursive). |
| `0x22` | **RESERVED** | Datagram | — | `is_reserved`, `is_core` (`!is_datagram`, `!is_stream`). MUST NOT be used by outer crates. |
| `0x23` | `DG_CLOSE` *(private)* | Datagram | Both | `is_datagram`, `is_core`. `6 B` header + `24..=160 B` `ControlCipher`. |
| `0x24` | `DG_MTU` *(private)* | Datagram | Reverse | `is_datagram`, `is_core`. `6 B` header + `ControlCipher` `[epoch:4B \| mtu:2B]`. |
| `0x25` | `DG_RENEW` *(private)* | Datagram | Forward | `is_datagram`, `is_core`. `6 B` header + `ControlCipher` `[id:8B \| cred:0..=128B]`. |
| `0x26` | `DG_RENEW_OK` *(private)* | Datagram | Reverse | `is_datagram`, `is_core`. `6 B` header + `ControlCipher` `[id:8B \| ttl_ms:8B]`. |
| `0x27` | `DG_MTU_ACK` *(private)* | Datagram | Forward | `is_datagram`, `is_core`. `6 B` header + `ControlCipher` `[epoch:4B]`. |
| `0x28..=0x2F` | *(unassigned)* | — | — | `is_core == false`. Datagram: ignored; Stream: `Malformed`. |
| `0x30` | `ST_DATA` *(private)* | Stream | Both | `is_stream`, `is_core`. `4 B` header (`0x30 \| 0x00 \| len:2B`) + `1..=16384 B` E2E stream bytes. |
| `0x31` | `ST_PAD` *(private)* | Stream | Both | `is_stream`, `is_core`. `4 B` hop-local pad (`0x31 \| 0x00 \| len:2B`) + `0..=16384 B` zero bytes (never at byte 0; stripped at ingress). |
| `0x32` | **RESERVED** | Stream | — | `is_reserved`, `is_core` (`!is_datagram`, `!is_stream`). MUST NOT be used by outer crates. |
| `0x33` | `ST_CLOSE` *(private)* | Stream | Both | `is_stream`, `is_core`. `4 B` header + `24..=160 B` `ControlCipher`. |
| `0x34` | `ST_RENEW` *(private)* | Stream | Forward | `is_stream`, `is_core`. `4 B` header + `24..=160 B` `ControlCipher`. |
| `0x35` | `ST_RENEW_OK` *(private)* | Stream | Reverse | `is_stream`, `is_core`. `4 B` header + `24..=160 B` `ControlCipher`. |
| `0x36..=0x3F` | *(unassigned)* | — | — | `is_core == false`. Datagram: ignored; Stream: `Malformed`. |
| `0x40..=0xFF` | *(open outer-crate demux space)* | — | — | `is_core == false`. Safe for outer shared-socket/listener demux discriminators. |

*(Internal encrypted E2E records use separate opcode spaces strictly inside AEAD ciphertexts — Datagram E2E: `0x01`, `0x02` `DG_DATA_PADDED`, `0x04..=0x08`, reserved `0x03`; Stream E2E: `0x00..=0x04`, `0x10..=0x11`, `0x12` `ST_PAD`, `0x14..=0x15`, reserved `0x13`. Outer crates never observe E2E opcodes in plaintext.)*

### 5.2 Opaque Layering & Shared-Socket Demux Rules

Outer transport components fall into two distinct composition patterns:

#### Pattern A — Encapsulating Wrappers (Link Encryption, Framing, Multiplexing, Cross-Plane Adapters)

An encapsulating wrapper sits strictly *below* Core on Seam 1 and presents `StreamCarrier`/`IntoStreamHalves` or `DatagramCarrier`/`DatagramLink` upward:

1. **Treat Core payloads as 100% opaque:** Never inspect, parse, or rewrite Core opcodes, CIDs, or Noise segments.
2. **Add and strip your own framing cleanly:** On TX, use `PacketBuf::prepend_header` / `prepend_mut` and `extend_tail` / `append_tag` (for datagrams) or your own stream record framing (for streams). On RX, strip every outer header/tag completely before yielding bytes or `PacketBuf` to Core.
3. **Subtract exact overhead in `ChannelCaps` and adjust `MtuTooSmall`:** Export `inner.caps().with_overhead(outer_bytes)` (and `.with_cap(max)` if your wrapper has a fixed frame ceiling), and apply the matching adjustment to any inner `CoreError::MtuTooSmall` returned by `DatagramLink::try_send` (see Section 6.1).
4. **Stay within `PacketBuf` margins:** Cumulative outer Datagram headers across all stacked wrappers must fit in `<= 44 B` headroom (when both E2E `0x02` and hop-local `0x21` padding are active; `<= 50 B` unpadded) and `<= 48 B` tailroom (or the wrapper must explicitly document and re-buffer if exceeding those bounds).

#### Pattern B — Shared-Socket / Shared-Listener Demuxers

When a single OS socket carries both raw Confluence Core traffic and an out-of-core protocol (e.g., STUN/ICE probes, TLS, passive-relay registration packets, or custom keepalives):

1. **Pick non-colliding byte-0 discriminators using `wire::outer`:** Never assign an outer protocol a byte-0 value for which `wire::outer::is_core(b)` is `true` (`0x11..=0x16`, `0x20..=0x27`, `0x30..=0x35`). Conservatively reserve `0x10..=0x3F` for Confluence Core v1 and place custom outer demux opcodes in `0x40..=0xFF` (non-colliding wire protocols such as STUN `0x00..=0x03` already satisfy `!is_core(b)`).
2. **Shared UDP socket precheck:** When routing incoming UDP packets, dispatch bytes satisfying `wire::outer::is_datagram(b)` to existing attached peer links or — for an unknown UDP source address — guard per-peer link creation with `matches!(b, wire::outer::SETUP_FWD | wire::outer::SETUP_FRAG | wire::outer::DG_PADDED) && node.precheck_datagram_setup(&pkt)` (or `scope.precheck_datagram_setup(&pkt)`). This stack-only, zero-allocation filter validates unfragmented `SETUP_FWD` (`0x11`), fragment 0 of `SETUP_FRAG` (`0x15`), **and** single-level `DG_PADDED` (`0x21`) wrapping either one against mounted `ScopeKid` + `mac1` (rejecting nested `0x21` and returning `false` once admission closes). Always intercept and consume non-Core outer protocol packets *before* passing packets to Core's `DatagramLink::poll_recv`.
3. **Shared TCP/stream listener demuxing & TLS `0x16` ordering:** Core's Stream parser accepts **only** `wire::outer::SETUP_FWD` (`0x11`) as byte 0 of a new stream — even when hop-local `PadPolicy` is active (`ST_PAD` is coalesced *after* `SETUP_FWD`, never before) — and rejects any other byte 0 (including `0x31`) with `CoreError::Malformed`. A shared stream listener may peek byte 0 at `accept()` time, routing `b == wire::outer::SETUP_FWD` to `accept_stream`, **must** pass byte 0 unread into the stream handed to Core, and **must never** interleave out-of-band frames into a stream once Core owns it.
   > [!WARNING]
   > **TLS ClientHello (`0x16`) Ordering Rule:** Byte `0x16` is a Datagram-only opcode (`SETUP_FRAG_ACK`), so `wire::outer::is_datagram(0x16) == true` and `wire::outer::is_core(0x16) == true`, whereas `wire::outer::is_stream(0x16) == false` and `wire::outer::is_reserved(0x16) == false`. Shared Stream listeners multiplexing TLS alongside Core on the same TCP port **MUST** match TLS `0x16` *before* checking `!is_core(b)` — or route strictly by matching `b == wire::outer::SETUP_FWD` (or guarding non-Core Stream traffic with `!is_stream(b) && !is_reserved(b)`).

---

## 6. Implementing the Four Core Seams

```mermaid
flowchart TB
    App["Edge Adapters & App Middleware (Seam 4)"]
    Core["CONFLUENCE CORE (Stream & Datagram Planes)"]
    Seam1["Pure Composable Channels (Seam 1)"]
    Seam2["PathSource (Seam 2)"]
    Seam3A["CredentialProvider (Seam 3A)"]
    Seam3B["Authorizer & TrafficGate (Seam 3B)"]

    App <-->|"E2eStream / E2eDatagram / E2eDatagramLink / SessionAuth"| Core
    Seam2 -->|"ExplicitPath"| Core
    Core -->|"PathOutcome"| Seam2
    Seam3A -->|"Opaque Credential (0..=128 B)"| Core
    Core -->|"AuthRequest (Control Only)"| Seam3B
    Seam3B -->|"Lease & Revocations"| Core
    Core <-->|"Opaque Bytes / PacketBuf + MtuWatch"| Seam1
```

---

### 6.1 Seam 1 — Transport Carriers & Links (`confluence_core::channel`)

Seam 1 is strictly **pure transport**: move opaque byte streams or discrete datagrams, report live payload limits (`ChannelCaps`/`MtuWatch`), and optionally surface a 16-byte `source_tag()` for flood-cookie binding. Never perform Core handshakes, credentials, or access policy inside Seam 1.

#### Exact Verified Signatures

```rust
// --- Stream Plane (confluence_core::channel) ---

pub trait StreamRead: Send + Unpin + 'static {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>>;
}
// Blanket impl provided: impl StreamRead for Box<dyn StreamRead>
// Extension trait: StreamReadExt { read, read_exact }

pub trait StreamWrite: Send + Unpin + 'static {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>>;
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
}
// Blanket impl provided: impl StreamWrite for Box<dyn StreamWrite>
// Extension trait: StreamWriteExt { write, write_all, flush, shutdown }

// --- Algorithm-Agnostic Hop-Local Padding (confluence_core::channel; NoPadding also at crate root) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PadFrameKind {
    Setup,      // SETUP_FWD, SETUP_OK, SETUP_ERR, SETUP_COOKIE, SETUP_FRAG, SETUP_FRAG_ACK
    HopControl, // ST_CLOSE/RENEW/RENEW_OK, DG_CLOSE/MTU/RENEW/RENEW_OK/MTU_ACK
    E2eControl, // 1.0 RTT confirm, OPEN_OK, TARGET_*, ST_FIN, e2e::{ST,DG}_RENEW*, e2e::DG_{CLOSE,MTU*}
    Data,       // app e2e::{ST,DG}_DATA*, transit-forwarded ST_DATA / DG_DATA
}

pub trait PadPolicy: Send + Sync + 'static {
    /// Returns desired additional wire bytes (0 = no padding; Core accounts for 4 B wrapper/header
    /// overhead and clamps strictly to live MTU / MAX_SETUP_PAD / STREAM_CHUNK).
    /// Invoked strictly outside all Core locks; must never block.
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize;
}
// Blanket impl provided: impl<P: PadPolicy + ?Sized> PadPolicy for Arc<P>

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoPadding; // Always returns 0; use Some(Arc::new(NoPadding)) to opt out of scope fallback

pub trait IntoStreamHalves: Send + 'static {
    type Read: StreamRead;
    type Write: StreamWrite;

    fn caps(&self) -> ChannelCaps;
    fn source_tag(&self) -> [u8; 16] { [0u8; 16] }
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> { None }
    fn into_halves(self) -> (Self::Read, Self::Write);
}

pub struct BoxedStream { /* private; Debug logs has_pad_policy: bool */ }
impl BoxedStream {
    pub fn from_stream<S: IntoStreamHalves>(stream: S) -> Self; // captures stream.pad_policy()
    pub fn from_parts(
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: Box<dyn StreamRead>,
        write: Box<dyn StreamWrite>,
    ) -> Self;
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self;
}
// Implements: IntoStreamHalves (forwards captured pad_policy)

pub trait StreamCarrier: Send + Sync + 'static {
    type Stream: IntoStreamHalves;
    fn caps(&self) -> ChannelCaps;
    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a;
}
// Blanket impl provided: impl<C: StreamCarrier + ?Sized> StreamCarrier for Arc<C>

pub trait StreamListener: Send + Sync + 'static {
    type Stream: IntoStreamHalves;
    fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_;
}
// Blanket impl provided: impl<L: StreamListener + ?Sized> StreamListener for Arc<L>
```

```rust
// --- Datagram Plane (confluence_core::channel) ---

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(/* u64 */);
impl LinkId {
    pub fn allocate() -> Self;                       // bit 63 = 1 (globally unique)
    pub fn from_arc<T: ?Sized>(arc: &Arc<T>) -> Self; // bit 63 = 0 (pointer fallback)
    pub const fn raw(self) -> u64;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrySendError {
    pub error: CoreError,
    pub packet: PacketBuf,
}
impl TrySendError {
    pub const fn new(error: CoreError, packet: PacketBuf) -> Self;
}
// Implements: Display (delegates to self.error), Error (source() delegates to self.error.source()),
//             From<TrySendError> for CoreError (no custom Drop -> partial field moves work cleanly)

pub trait DatagramLink: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn current_mtu(&self) -> u16 { self.caps().mtu() }
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError>;
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>>;
    fn source_tag(&self) -> [u8; 16] { [0u8; 16] }
    fn link_id(&self) -> LinkId;
    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> { None }
}
// Blanket impl provided: impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L> (forwards pad_policy)
// Extension trait: DatagramLinkExt { send_ready, send, recv }

pub trait DatagramCarrier: Send + Sync + 'static {
    type Link: DatagramLink;
    fn caps(&self) -> ChannelCaps;
    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a;
}
// Blanket impl provided: impl<C: DatagramCarrier + ?Sized> DatagramCarrier for Arc<C>

pub trait DatagramListener: Send + Sync + 'static {
    type Link: DatagramLink;
    fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_;
}
// Blanket impl provided: impl<L: DatagramListener + ?Sized> DatagramListener for Arc<L>

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatagramAdmission { Idle, Pending, Admitted, Rejected }

#[derive(Clone)]
pub struct DatagramIngress { /* private */ }
impl DatagramIngress {
    pub fn admission(&self) -> DatagramAdmission;
    pub fn detach(&self);
    pub async fn closed(&self) -> CoreError;
}
```

#### `DatagramLink::try_send` & `TrySendError` Implementor Contract

Because `DatagramLink::try_send` returns `Err(TrySendError { error, packet })` on failure so callers can retry idempotently or recycle the `PacketBuf` with zero clones, every `DatagramLink` implementation and vertical wrapper **MUST** obey three rules:

1. **Vertical Rollback (Payload & Cursor Restoration):** On every `Err(TrySendError { error, packet })`, restore `packet.payload()`, `packet.headroom()`, and `packet.tailroom()` to the exact values supplied by the caller (undoing any in-place header/tail framing or encryption). Inactive bytes in headroom/tailroom outside `packet.payload()` are not guaranteed to be zeroed or preserved identically after rollback. Because `TrySendError::eq` delegates to payload-scoped `PacketBuf::eq`, tests verifying cursor rollback should assert `packet.headroom()` and `packet.tailroom()` directly alongside `packet.payload()`.
2. **Mandatory `MtuTooSmall` Overhead/Cap Adjustment:** Vertical wrappers transforming capabilities via `ChannelCaps::with_overhead(OVERHEAD)` and/or `ChannelCaps::with_cap(CAP)` **MUST** adjust any inner `CoreError::MtuTooSmall(m)` to match their exact `caps()` composition order before propagating `TrySendError` upward:
   * `inner.caps().with_overhead(OVERHEAD).with_cap(CAP)` -> `CoreError::MtuTooSmall(m.saturating_sub(OVERHEAD).min(CAP))`.
   * `inner.caps().with_cap(CAP).with_overhead(OVERHEAD)` -> `CoreError::MtuTooSmall(m.min(CAP).saturating_sub(OVERHEAD))`.
3. **No-Stranding Liveness Rule:** Because `DatagramLink` has no `poll_flush`, an implementation **MUST NOT** absorb an inner `CoreError::WouldBlock` and return `Ok(())` if delivering that buffered packet depends on a future caller `poll_send_ready` call. Absorbing `WouldBlock` and returning `Ok(())` is permitted **ONLY** when an autonomous mechanism (e.g., a background flush task or OS async TX submission queue) guarantees delivery or terminal failure without any further caller `poll_send_ready()` calls; a zero-task wrapper **MUST** reverse any in-place mutation (e.g., decrypt and strip framing) and propagate `Err(TrySendError)`.

#### Lifecycle, Deduplication, Sharing & Detachment Rules

* **Static Decorator Stacking & Blanket `Arc<T>` Sharing:** Because `StreamCarrier` and `DatagramCarrier` use associated types (`type Stream`, `type Link`) and RPITIT, vertical decorators (e.g., `EncryptedCarrier<UdpCarrier>`) compose statically with zero intermediate boxing, and Core performs a single type erasure at registration/accept/attach. Blanket `Arc<T>` impls on `StreamCarrier`, `StreamListener`, `DatagramCarrier`, `DatagramListener`, and `DatagramLink` let non-`Clone` transports be wrapped once in `Arc` and shared across multiple scopes, static decorators, and `StaticTransit` / `DynamicTransit`.
* **Half-Splitting Independence:** Core drives `StreamRead` and `StreamWrite` concurrently in separate tasks with zero shared async mutexes. Both halves must make independent forward progress without deadlocking each other.
* **`LinkId` Deduplication & 1:N Sharing:** Multiple circuits (and multiple scopes mounted on the same `Node`) share a single `DatagramPort` and `SlabTable` (up to `SLAB_MAX_ACTIVE = 4096` circuits per link) when they return the same `LinkId`.
  * Always assign each logical neighbor link one stable `LinkId::allocate()` when created and propagate the inner link's `link_id()` through every vertical decorator wrapper.
  * `DatagramCarrier::open_link(locator)` SHOULD return a clone/handle to the existing shared link for the same neighbor so outbound dials and transit circuits multiplex over one `DatagramPort`.
* **`source_tag()` Stability for Flood Cookies (Stream Ephemeral-Port Trap vs. Datagram Links):** Under load, Core binds flood cookies (`MAC2`) to `source_tag()` on **both** planes (`IntoStreamHalves::source_tag()` and `DatagramLink::source_tag()`), but their retry semantics differ critically:
  * **Stream plane (MUST NOT include ephemeral source port):** Core's Stream inbound admission binds flood cookies to `IntoStreamHalves::source_tag()` and **closes** the challenged stream after sending `SETUP_COOKIE`. Originator's cookie retry then opens a **new** stream via `StreamCarrier::dial_stream()`, which on TCP arrives from a fresh OS ephemeral source port. Therefore, Stream listeners **MUST** derive `IntoStreamHalves::source_tag()` from a connection-invariant peer identity (e.g., BLAKE3 of the canonical peer IP address only — **never** the ephemeral TCP source port), or every cookie retry will fail `MAC2` verification.
  * **Datagram plane:** Datagram links may derive `DatagramLink::source_tag()` from canonical `IP:port` (or IP-only for NAT-rebind resilience) because Originator and Transit reuse one link across retries. Core automatically caches and holds a transit's challenged outbound `DatagramPort` + `Binding` for the scope's configured `setup_timeout` (default `3 s`) so `source_tag()` stays identical across cookie retries; outer Datagram carriers should likewise preserve the same local UDP socket/ephemeral port for a given neighbor link.
* **Datagram Admission & Explicit Detachment (`DatagramIngress::detach()`, `{ScopeInstance, Node}::detach_datagram(LinkId)`):**
  * Reaching `DatagramAdmission::Rejected` takes **no** automatic action inside Core, and Core enforces **no** idle timeout on `Idle` or `Rejected` links. An outer UDP demuxer should monitor `ingress.admission()` and detach idle or rejected peer links explicitly on its own policy.
  * **Owner isolation:** Calling `ingress.detach()` on a handle from `ScopeInstance::attach_datagram` — or calling `scope.detach_datagram(link_id) -> bool` — removes only that scope's inbound ownership on the `DatagramPort` (even after the scope is mounted onto a `Node`), leaving `node_wide`, sibling scopes, and active circuits intact. Calling `ingress.detach()` on a handle from `Node::attach_datagram` — or calling `node.detach_datagram(link_id) -> bool` — clears only `node_wide` inbound ownership without disturbing explicit per-scope attachments or active circuits. `detach_datagram(link_id)` returns `true` iff that owner held an active inbound attachment on a non-closing port that was removed (returning `false` without mutating the recorded close reason if already absent or closing).
  * **Generation-scoped idempotency:** Each `DatagramIngress` handle is bound to the attachment generation created when it was returned. Calling `ingress.detach()` multiple times — or calling `detach()` on a stale handle after the same owner detached and re-attached on a still-running shared port — is a strict no-op and never disturbs the newer attachment. (Duplicate active `attach_datagram` calls while the owner is already attached share the same attachment generation, preserving set semantics.)
  * **Idle retirement vs. shared-port `closed()`:** If no inbound owners remain and no active circuits or cookie-retry holds exist (`outbound_refs == 0`), the `DatagramPort` retires cleanly: its `max_datagram_ports` permit is released immediately for unrelated `LinkId`s, its 60-second CID wrap quarantine history is preserved under `LinkId`, its receive pump is woken to exit cleanly, and `DatagramIngress::closed()` resolves with `CoreError::Closed` once the pump has exited and dropped its `Arc<dyn DatagramLink>`. If other inbound owners or active circuits (`outbound_refs > 0`) remain, inbound setups for the detached owner stop immediately while active circuits continue uninterrupted, and `closed()` does **not** resolve until the underlying `DatagramPort` itself stops running.
  * **Same-tick `CoreError::Busy` re-attachment rule:** When detachment initiates port retirement, attempting to re-attach the **exact same** `LinkId` — either inbound via `attach_datagram` or outbound via `DatagramCarrier::open_link` / dialing — before the woken receive pump finishes exiting returns `CoreError::Busy` to uphold the single-pump invariant (never two concurrent `poll_recv` calls on one `LinkId`). Once `ingress.closed().await` resolves, the pump has exited and re-attaching the same `LinkId` succeeds immediately while inheriting its 60-second CID quarantine history.
* **Hop-Local `PadPolicy` Precedence, Scope Fallback & Wrapper Forwarding:**
  * Core selects the hop-local padding policy per leg with exact precedence: per-channel `IntoStreamHalves::pad_policy()` / `DatagramLink::pad_policy()` when `Some`, otherwise `ScopeBuilder::with_pad_policy(...)` (default `None`). Return `Some(Arc::new(NoPadding))` from a clean/loopback channel to opt out cleanly of a scope-wide fallback at `0 B` wire overhead.
  * **Hop-locality across Transits:** Hop-local `ST_PAD` (`0x31`) and `DG_PADDED` (`0x21`) are stripped immediately at ingress and NEVER forwarded downstream; intermediate Transits apply only the outbound leg's `PadPolicy`, so an adversarial edge hop can pad aggressively while clean downstream hops pay `0 B`.
  * **Mandatory vertical wrapper forwarding:** Any delegating Seam 1 vertical wrapper around `IntoStreamHalves` or `DatagramLink` **MUST** forward `fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> { self.inner.pad_policy() }` (unless intentionally overriding it), or wrapping a padded link will silently drop its `PadPolicy`!
  * **`frame_index` & `wire_len` semantics:** `frame_index` starts at `0` per outbound Stream leg or Datagram `Binding` / setup attempt (resetting to `0` on cookie retries so every attempt is deterministic; stateless `SETUP_COOKIE` / `SETUP_FRAG_ACK` replies pass `frame_index = 0`). `wire_len` is the complete unpadded outer frame length (including the 4 B `ST_*` or 5 B/6 B `DG_*` header). Returning `0` omits padding completely (`0 B` overhead); returning `> 0` emits explicit `0x00`-filled padding clamped strictly to live MTU / `MAX_SETUP_PAD (2048)` / `STREAM_CHUNK (16384)`.
* **Registration, Unregistration & Default-Deny Forwarding:** Registering an outbound carrier via `scope.register_stream_carrier(name, carrier)` or `scope.register_datagram_carrier(name, carrier)` **only** enables outbound first-hop dials; it never accepts inbound forwarding. Outbound carriers can be removed cleanly at runtime via `scope.unregister_stream_carrier(name) -> bool` and `scope.unregister_datagram_carrier(name) -> bool` (future dials fail with `CoreError::Unpublished` before credential fetch; already-established sessions, in-flight dials that already resolved the carrier, and published transits are unaffected; the name may be re-registered afterward).

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Pending : "Complete SETUP_FWD starts admission"
    Pending --> Admitted : "Transit or Destination admitted & bound (sticky)"
    Pending --> Rejected : "All in-flight setups dropped before Admitted"
    Rejected --> Pending : "Subsequent SETUP_FWD arrives"
```

#### Common Pitfalls (Seam 1)

1. **Forgotten `MtuWatch` Overhead Subtraction or `MtuTooSmall` Scaling:** Wrapping a `DatagramLink` with an encrypted header/tag without calling `inner.caps().with_overhead(extra)` — or propagating raw inner `CoreError::MtuTooSmall(m)` without applying the matching overhead/cap formula — causes `EMSGSIZE` loops or miscalibrated path-MTU clamps.
2. **Breaking `LinkId` Transparency in Decorators:** Generating a fresh `LinkId::allocate()` inside a wrapper instead of delegating `self.inner.link_id()` breaks `DatagramPort` deduplication when the same link is attached through two paths.
3. **Blocking Inside `poll_read` / `poll_write` / `poll_recv` / `try_send`:** All `poll_*` and `try_send` methods run directly on the host executor and must never perform blocking syscalls or hold locks across I/O.
4. **Lost Wakers on `poll_send_ready` / `poll_recv`:** Returning `Poll::Pending` without registering `cx.waker()` stalls Core's receive pump or reliable send loops permanently.
5. **Broken Rollback or Stranded Packets in `try_send`:** Failing to undo in-place header/tag/encryption mutations before returning `Err(TrySendError)` corrupts retried packets; absorbing `WouldBlock` and returning `Ok(())` without an autonomous flush mechanism strands packets permanently when no further `poll_send_ready` call occurs.
6. **Immediate Same-Tick Re-Attach Without Awaiting `closed()`:** After detaching an idle `DatagramPort`, re-attaching the exact same `LinkId` before its woken receive pump exits returns `CoreError::Busy`; await `ingress.closed().await` first if reusing the same `LinkId`.
7. **Dropping `pad_policy()` in Vertical Seam 1 Wrappers:** Failing to delegate `pad_policy(&self)` on a vertical `IntoStreamHalves` or `DatagramLink` wrapper silently inherits the trait's default `None`, disabling the inner channel's `PadPolicy` (or falling back to `ScopeBuilder::with_pad_policy`). Always forward `self.inner.pad_policy()` unless intentionally overriding it.

---

### 6.2 Seam 2 — Path Selection & Routing (`confluence_core::path`)

Seam 2 is **pure routing**: given `(peer, endpoint, plane, min_mtu)`, supply one explicit path, and consume structured lifecycle feedback. Seam 2 never handles credentials or raw downstream addresses of intermediate hops.

#### Exact Verified Signatures

```rust
// Module: confluence_core::path

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopSpec {
    pub peer: PublicKey,
    pub target: String, // Logical UTF-8 transit name (1..=255 bytes), NEVER raw IP/port
}
impl HopSpec {
    pub fn new(peer: PublicKey, target: impl Into<String>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitPath {
    pub id: u64,                 // Echoed back in PathSource::report_outcome
    pub first_channel: String,   // Locally registered outbound carrier name
    pub first_locator: Vec<u8>,  // Carrier-specific opaque first-hop locator
    pub min_mtu: u16,            // Requested wire MTU floor (clamped up to plane minimum)
    pub hops: Vec<HopSpec>,      // H_0 .. H_{N-1} (max MAX_HOPS = 255; empty = direct A -> B)
}
impl ExplicitPath {
    pub fn direct(
        id: u64,
        first_channel: impl Into<String>,
        first_locator: impl Into<Vec<u8>>,
    ) -> Self;
    pub const fn with_min_mtu(self, min_mtu: u16) -> Self;
    pub fn with_hops(self, hops: Vec<HopSpec>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathOutcome {
    Established { mtu: u16 },
    MtuChanged { mtu: u16 },
    Failed(CoreError),
    Closed,
}

pub trait PathSource: Send + Sync + 'static {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>>;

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

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome);
}
// Blanket impls provided (forwarding all three methods, including resolve_path_with_min_mtu):
//   impl<P: PathSource + ?Sized> PathSource for Arc<P>
//   impl PathSource for Box<dyn PathSource>

#[derive(Debug, Clone, Copy, Default)]
pub struct NoRoutes; // Default fail-closed PathSource returning Err(CoreError::NoPath)
```

#### MTU-Aware Resolution, Combinators & Cancellation Safety

* **Core Exclusively Calls `resolve_path_with_min_mtu`:** On every non-explicit dial (`dial_stream`, `dial_stream_staged`, `dial_datagram`, `dial_datagram_staged`), Core invokes `PathSource::resolve_path_with_min_mtu`, passing:
  * `STREAM_MIN_MTU` (`20`) on Stream dials, and
  * `caller_min_mtu.max(DATAGRAM_MIN_MTU)` (`>= 1152`) on Datagram dials.
  Leaf implementations that do not filter by MTU only need to implement `resolve_path`; the default method delegates cleanly.
* **Blanket Forwarding:** `impl<P: PathSource + ?Sized> PathSource for Arc<P>` and `impl PathSource for Box<dyn PathSource>` both explicitly forward `resolve_path`, `resolve_path_with_min_mtu`, and `report_outcome`.
* **Bounded Resolution & Cancellation Safety:** Core checks `scope.is_shutting_down()` before calling `resolve_path_with_min_mtu` (failing immediately with `CoreError::Closed` if shutting down), bounds the returned future under the scope's configured `setup_timeout` (default `3 s`, configurable in `[1 s, 15 s]` via `ScopeBuilder::with_setup_timeout`), and races it against `ScopeInstance::begin_shutdown()`. On timeout (`CoreError::Timeout`) or shutdown (`CoreError::Closed`), Core drops the resolution future immediately. Implementors **MUST** ensure the returned future is **cancellation-safe** (dropping it mid-flight cleanly cancels or detaches any in-flight lookup without corrupting internal routing tables or leaking permits).

> [!WARNING]
> **# Combinators & Wrappers (Mandatory Override Rule):**
> Because Core **exclusively** calls `PathSource::resolve_path_with_min_mtu` (never calling `resolve_path` directly), any custom wrapper, decorator, or combinator delegating to an inner `PathSource` **MUST** override `resolve_path_with_min_mtu` and forward `min_mtu`. Omitting it falls back to the trait's default implementation calling `self.resolve_path(...)`, **silently dropping `min_mtu`** even when the inner `PathSource` overrides `resolve_path_with_min_mtu`.

#### Multi-Hop Addressing, Staged Racing & Failover Lifecycle

* **SSRF-Safe Multi-Hop Addressing:** `ExplicitPath` specifies `first_channel` and `first_locator` *only* for the local node's first hop. Every intermediate hop `HopSpec { peer, target }` names only a logical transit published on `hop.peer`. Core binds the entire downstream chain into every hop's `Noise_IK` AAD (`BLAKE3(dispatch_prefix || tail)`), preventing compromised upstream hops from splicing or truncating routes.
* **Staged Path Probing & Racing (Zero Destination Side Effects):** Out-of-core path racers call `dial_*_staged` / `dial_*_staged_via`, compare authenticated latency and MTU on `StagedStream` / `StagedDatagram`, confirm the winning candidate, and drop losers without ever invoking Destination's handler.

```mermaid
sequenceDiagram
    participant Router as Outer Path Racer
    participant Origin as ScopeInstance (A)
    participant Dest as ScopeInstance (B)

    Router->>Origin: dial_*_staged_via(B, ep, path_1) & path_2
    Origin->>Dest: SETUP_FWD (1-RTT Noise_IK)
    Dest-->>Origin: SETUP_OK (B holds AwaitingConfirm; Handler NOT opened!)
    Origin-->>Router: StagedStream / StagedDatagram (exposes .mtu(), .path_id())
    Note over Router: Compare latency / authenticated MTU
    Router->>Origin: winner.confirm()
    Note over Router: drop(loser) -> sends best-effort CLOSE, PathOutcome::Closed
    Origin->>Dest: Empty e2e DATA (seq = 0, ee-authenticated confirm)
    Dest->>Dest: Stream/DatagramEndpointHandler::open(...)
```
* **Outcome Reporting Contract:**
  * `report_outcome` is invoked for **all** dials — including `dial_*_via` and `dial_*_staged_via` — using `path.id`.
  * Typical sequences for a single `path_id`:
    * Staging failed: `Failed(err)`.
    * Staged handle dropped unconfirmed: `Closed`.
    * Confirmed, ran, closed cleanly: `Established { mtu }` -> zero or more `MtuChanged { mtu }` (Datagram) -> `Closed`.
    * Confirmed, later broke/expired/revoked: `Established { mtu }` -> `Failed(err)`.
  * When `err` is `CoreError::HopRejected { index, reason }`, the outer router knows the exact failing hop `hops[index as usize]` and can route around that specific hop while keeping direct/alternate paths healthy.

#### Common Pitfalls (Seam 2)

1. **Silently Dropping `min_mtu` in a Delegating Wrapper:** Failing to override `resolve_path_with_min_mtu` in a routing decorator/combinator silently discards caller MTU requirements.
2. **Non-Cancellation-Safe Resolution Futures:** Because Core drops `resolve_path_with_min_mtu`'s future immediately on `setup_timeout` or `begin_shutdown()`, never leave half-mutated cache entries or unreleased locks/permits across `.await` points.
3. **Blocking Inside `report_outcome`:** `report_outcome` is synchronous and called from Core's session tasks and `Drop` impls (`StagedStream`/`StagedDatagram`). Never block, acquire long-held locks, or spawn recursive dials synchronously inside `report_outcome`.
4. **Non-Unique `ExplicitPath::id`:** Assign monotonically unique non-zero IDs per dial attempt (not per static route template) so concurrent dials over the same route correlate `Established`, `MtuChanged`, `Failed`, and `Closed` unambiguously.

---

### 6.3 Seam 3 — Identity, Trust, Authorization & Traffic Control (`confluence_core::auth`)

Seam 3 splits cleanly into **Seam 3A (Originator credential acquisition)** and **Seam 3B (Verifier fail-closed authorization, leases, traffic gates, and live revocations)**. Core is strictly a **verifier, never a credential issuer**.

#### Identity & Correlation Types (Crate Root)

```rust
// Module: confluence_core (crate root)

pub struct ScopeKeypair { /* X25519 static secret + precomputed Kid/MAC1/cookie keys */ }
impl ScopeKeypair {
    pub fn generate() -> Self;
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self;
    pub fn from_secret_hex(hex: &str) -> Result<Self, CoreError>;
    pub fn to_secret_hex(&self) -> SecretHex; // 64 lowercase hex chars, zeroized on drop
    pub const fn public_key(&self) -> PublicKey;
    pub const fn scope_kid(&self) -> ScopeKid;
}

pub struct SecretHex(/* zeroized String, redacted Debug */);
impl SecretHex { pub fn as_str(&self) -> &str; } // + Deref<Target = str>, AsRef<str>

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; 32]); // Display: 64 lowercase hex; FromStr: trims ASCII, case-insensitive
impl PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self;
    pub const fn as_bytes(&self) -> &[u8; 32];
    pub fn ct_eq(&self, other: &Self) -> bool;
    pub fn scope_kid(&self) -> ScopeKid; // Stack-only, zero heap allocations
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeKid([u8; 8]); // Display: 16 lowercase hex; FromStr: trims ASCII, case-insensitive
impl ScopeKid {
    pub const fn from_bytes(bytes: [u8; 8]) -> Self;
    pub const fn as_bytes(&self) -> &[u8; 8];
    pub fn ct_eq(&self, other: &Self) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PublicationId(/* non-zero u64 */);
impl PublicationId {
    pub fn next() -> Self;
    pub const fn raw(self) -> u64;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SessionId(/* non-zero u64 */);
impl SessionId {
    pub fn next() -> Self;        // Process-local monotonic non-zero session/circuit ID
    pub const fn raw(self) -> u64;
}
```

**Normative `ScopeKid` Derivation (Spec §4.2):**
```text
ScopeKid(pk) = BLAKE3_derive_key("confluence-v1-kid", pk.as_bytes())[0..8]
```
`PublicKey::scope_kid(&self)`, `ScopeKeypair::scope_kid(&self)`, and `ScopeInstance::scope_kid(&self)` all compute/return this exact 8-byte `ScopeKid` on the stack with zero heap allocations.

#### Exact Verified Signatures — Seam 3A (Originator Credentials)

```rust
// Module: confluence_core::auth (Credential also at crate root)

#[derive(Clone, Default)] // Zeroize + ZeroizeOnDrop + constant-time PartialEq + redacted Debug
pub struct Credential(/* 0..=128 bytes */);
impl Credential {
    pub const fn empty() -> Self;
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, CoreError>; // > 128 B wipes & fails InvalidParameter
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
}

#[derive(Clone, Copy)] // Debug logs prior_len, NEVER raw prior bytes
pub struct CredentialRequest<'a> {
    pub verifier: PublicKey,     // Destination or intermediate Hop receiving this credential
    pub target: TargetRef<'a>,   // Endpoint or Transit on verifier
    pub destination: PublicKey,  // Final destination B
    pub endpoint: &'a str,       // Final endpoint name on B
    pub path_id: u64,
    pub is_refresh: bool,        // false on initial setup; true on in-band renewal
    pub prior: &'a [u8],         // Last acknowledged credential for this verifier (&[] on setup)
}

pub trait CredentialProvider: Send + Sync + 'static {
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>>;
}
// Blanket impl provided: impl<T: CredentialProvider + ?Sized> CredentialProvider for Arc<T>

#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyCredentials; // Default: returns Credential::empty()
```

#### Exact Verified Signatures — Seam 3B (Verifier Authorization, Leases, Traffic Gates & Revocation)

```rust
// Module: confluence_core::auth (AuthLimits, PublishGuard, TransitRevoker, IntersectAuthorizer at crate root)

#[derive(Clone, Copy)] // Debug logs credential_len, NEVER raw credential bytes
#[non_exhaustive]
pub struct AuthRequest<'a> {
    pub peer: PublicKey,               // Cryptographically authenticated static key of Originator A
    pub target: TargetRef<'a>,         // Endpoint OR FULL requested Transit name (never stripped subtarget!)
    pub credential: &'a [u8],          // 0..=128 opaque bytes decrypted strictly for this verifier
    pub is_renewal: bool,              // false on initial setup; true on in-band lease renewal
    pub session_id: SessionId,         // Monotonic process-local ID, identical across setup & all renewals
    pub publication_id: PublicationId, // Exact matched PublicationId (matches PublishGuard::publication_id())
}
impl<'a> AuthRequest<'a> {
    // Strictly for unit tests and synthetic construction — NEVER use in wrapper Authorizers:
    pub const fn new(
        peer: PublicKey,
        target: TargetRef<'a>,
        credential: &'a [u8],
        is_renewal: bool,
        session_id: SessionId,
        publication_id: PublicationId,
    ) -> Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthDenied {
    Denied,
    Busy,
}

pub trait Authorizer: Send + Sync + 'static {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>>;
    fn revocation_streams(&self) -> Vec<RevocationReceiver> { Vec::new() }
}
// Blanket impl provided: impl<T: Authorizer + ?Sized> Authorizer for Arc<T>

#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllAuthorizer; // Default fail-closed Authorizer

pub struct IntersectAuthorizer { /* local hard veto + external verifier */ }
impl IntersectAuthorizer {
    pub fn new(local: Arc<dyn Authorizer>, external: Arc<dyn Authorizer>) -> Self;
    pub fn compose(local: Arc<dyn Authorizer>, external: Arc<dyn Authorizer>) -> Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthLimits {
    pub per_peer_pending: usize, // Default 8, min 1
    pub auth_concurrency: usize, // Default 32, min 1
    pub auth_timeout: Duration,  // Default 500 ms, clamped [10 ms, 5 s]
    pub max_lease_ttl: Duration, // Default 3600 s, clamped [1 s, 24 h]
}
impl AuthLimits { pub fn clamped(self) -> Self; }

#[non_exhaustive]
pub struct Lease {
    pub ttl: Duration,                            // Must be >= 1 ms and <= AuthLimits::max_lease_ttl
    pub gate: Option<Arc<dyn TrafficGate>>,
    pub guards: Vec<Box<dyn SessionGuard>>,       // Session-scoped (monotonic; preserved across renewals)
    pub lease_guards: Vec<Box<dyn SessionGuard>>, // Lease-epoch-scoped (atomically replaced on renewal)
    pub extensions: AuthExtensions,
}
impl Lease {
    pub fn new(ttl: Duration) -> Self;
    pub fn with_ttl(ttl: Duration) -> Self;
    pub fn with_gate(self, gate: Arc<dyn TrafficGate>) -> Self;
    pub fn with_guard(self, guard: impl SessionGuard) -> Self;
    pub fn with_lease_guard(self, guard: impl SessionGuard) -> Self;
    pub fn with_extensions(self, extensions: AuthExtensions) -> Self;
    pub fn with_context<T: Send + Sync + 'static>(self, value: T) -> Self;
}

pub trait SessionGuard: Send + Sync + 'static {}
impl<T: Send + Sync + 'static> SessionGuard for T {}

#[derive(Clone, Default)]
pub struct AuthExtensions { /* Arc<HashMap<TypeId, Arc<dyn Any + Send + Sync>>> */ }
impl AuthExtensions {
    pub fn empty() -> Self;
    pub fn new() -> Self;
    pub fn insert<T: Send + Sync + 'static>(&mut self, value: T);
    pub fn insert_arc<T: Send + Sync + 'static>(&mut self, value: Arc<T>);
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>>;
    pub fn is_empty(&self) -> bool;
    pub fn len(&self) -> usize;
    pub fn merge_prefer_self(&self, other: &Self) -> Self;
}

#[derive(Clone)]
pub struct SessionAuth { /* peer + Option<SessionId> + Option<Target> + WatchReceiver over live LeaseSnapshot */ }
impl SessionAuth {
    pub fn new(peer: PublicKey, extensions: AuthExtensions) -> Self;
    pub const fn peer(&self) -> PublicKey;
    pub const fn session_id(&self) -> Option<SessionId>;
    pub fn with_session_id(self, session_id: SessionId) -> Self;
    pub fn target(&self) -> Option<TargetRef<'_>>;
    pub fn with_target(self, target: TargetRef<'_>) -> Self;
    pub fn extensions(&self) -> AuthExtensions;
    pub fn context<T: Send + Sync + 'static>(&self) -> Option<Arc<T>>;
    pub async fn changed(&mut self) -> bool; // true on renewal update, false when session closes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatagramAction { Allow, Drop, Close(CoreError) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamAction { Allow, Delay(Duration), Close(CoreError) }

pub trait TrafficGate: Send + Sync + 'static {
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction;
    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction;
}
// Blanket impl provided: impl<T: TrafficGate + ?Sized> TrafficGate for Arc<T>

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Revocation {
    Peer(PublicKey),   // Revokes active sessions (Revoked); does NOT permanently veto
    Endpoint(String),  // Revokes active sessions (Unpublished)
    Transit(String),   // Revokes active transit circuits across BOTH planes (Revoked)
    All,               // Increments global epoch and revokes ALL leases in scope (Revoked)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationRecvError { Lagged(u64), Closed }

#[derive(Clone)]
pub struct RevocationSender { /* private */ }
impl RevocationSender {
    pub fn send(&self, event: Revocation);
    pub fn subscribe(&self) -> RevocationReceiver;
}

pub struct RevocationReceiver { /* private */ }
impl RevocationReceiver {
    pub async fn recv(&mut self) -> Result<Revocation, RevocationRecvError>;
}

pub fn revocation_channel(capacity: usize) -> (RevocationSender, RevocationReceiver);

pub struct PublishGuard { /* RAII unpublish + scoped revocation on Drop */ }
impl PublishGuard {
    pub const fn publication_id(&self) -> PublicationId;
    pub fn revoker(&self) -> Option<TransitRevoker>; // Some for transits, None for endpoints
}

#[derive(Clone)]
pub struct TransitRevoker { /* bound to (PublicationId, Plane) */ }
impl TransitRevoker {
    pub const fn publication_id(&self) -> PublicationId;
    pub const fn plane(&self) -> Plane;
    pub fn revoke_target(&self, target: &str) -> Result<(), CoreError>;
}
```

#### `AuthRequest` Wrapper Idiom & Deliberate Exclusions

* **Copy-and-Mutate Wrapper Idiom (`#[non_exhaustive]`):** `AuthRequest<'a>` is `Copy` and `#[non_exhaustive]`. Decorating or middleware `Authorizer`s **MUST NOT** reconstruct requests with `AuthRequest::new(...)`; always copy and mutate the incoming request so `session_id`, `publication_id`, and any future fields propagate intact:
  ```rust
  impl<A: Authorizer> Authorizer for CredentialNormalizingAuthorizer<A> {
      fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
          Box::pin(async move {
              let trimmed = trim_prefix(req.credential);
              let mut fwd: AuthRequest<'_> = req;
              fwd.credential = trimmed;
              self.inner.authorize(fwd).await
          })
      }
  }
  ```
* **Why Verifier `scope_kid` and Transport Hints Are Excluded from `AuthRequest`:**
  * **No transport hints (`remote IP`, `carrier name`, `source_tag`, `path_id`):** Seam 1 transports are untrusted and mutable (e.g., NAT rebinding or stacked wrappers). Core enforces strict cryptographic policy boundaries: authorization evaluates only `Noise_IK`-authenticated originator identity (`peer`), verified logical target/publication (`target`, `publication_id`), decrypted `credential`, and session correlation (`session_id`).
  * **No verifier `scope_kid` on `AuthRequest`:** Each `ScopeInstance` is an independent Trust Scope wired with its own `Authorizer` via `ScopeBuilder::with_authorizer`. When a single host shares one policy engine across multiple scopes, construct a thin per-scope `Authorizer` binding `keypair.public_key()` and/or `keypair.scope_kid()` *before* moving `keypair` into `ScopeInstance::builder`:
    ```rust
    let verifier_pk = keypair.public_key();
    let verifier_kid = keypair.scope_kid();
    let scoped_auth = Arc::new(ScopedAuthorizer::new(
        verifier_pk,
        verifier_kid,
        Arc::clone(&shared_policy_engine),
    ));
    let scope = ScopeInstance::builder(keypair, runtime.clone())
        .with_authorizer(scoped_auth)
        .build();
    ```

#### Session-Scoped `Lease::guards` vs. Lease-Epoch-Scoped `Lease::lease_guards`

`Lease` is `#[non_exhaustive]` (construct via `Lease::new(ttl)` / `Lease::with_ttl(ttl)` and builder methods) and exposes two distinct RAII guard lifetimes:

| Field / Builder | Lifetime Scope | Behavior on Committed Renewal | Behavior on Failed Renewal (`Busy`/`Timeout`) | `IntersectAuthorizer` Composition | Typical Use |
| --- | --- | --- | --- | --- | --- |
| `Lease::guards` (`with_guard`) | **Session-scoped** (monotonic) | Existing guards are **preserved**; any newly returned guards are appended (`guards.extend(...)`), dropping only on session/circuit close. | Active session guards stay untouched; uncommitted new guards drop immediately. | Concatenates `local.guards` + `external.guards` (host sovereignty preserved). | Per-peer concurrency slot permits (acquire only when `!req.is_renewal`). |
| `Lease::lease_guards` (`with_lease_guard`) | **Lease-epoch-scoped** (swapped) | **Atomically replaced** with the renewal's `lease_guards`; retired permits drop strictly **outside** internal lease locks. Returning empty `lease_guards` retires the prior epoch's permits without touching `guards`. | Uncommitted renewal `lease_guards` drop immediately; the active epoch's committed `lease_guards` remain intact. | Concatenates `local.lease_guards` + `external.lease_guards` for the committed epoch (independent of session-scoped `guards`). | Per-epoch quota reservations, temporary capability leases, rotating entitlement handles. |

#### Canonical Time-Based `TrafficGate` Pattern (`Arc::clone(&runtime.clock)`)

`TrafficGate::check_datagram` and `charge_stream` are synchronous and intentionally take no `Clock` argument. Time-based shapers (e.g., token buckets or GCRA limiters) should inject `Arc::clone(&runtime.clock)` into the `Authorizer` (or gate factory) at scope construction and clone it into each gate attached to a `Lease`:

```rust
struct ShapedAuthorizer {
    clock: Arc<dyn Clock>,
}

impl ShapedAuthorizer {
    fn new(runtime: &Runtime) -> Self {
        Self { clock: Arc::clone(&runtime.clock) }
    }
}

impl Authorizer for ShapedAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let clock = Arc::clone(&self.clock);
        Box::pin(async move {
            let gate = Arc::new(TokenBucketGate::new(clock, 1_000_000));
            Ok(Lease::new(Duration::from_secs(60)).with_gate(gate))
        })
    }
}
```

This guarantees every `TrafficGate` shares Core's exact monotonic clock domain and advances deterministically under `VirtualClock`.

#### Authorization, Renewal & Revocation Lifecycle

1. **Control-Plane-Only Authorization:** `Authorizer::authorize` runs **only** during initial setup (`is_renewal: false`) and in-band renewal (`is_renewal: true`) — never per data packet. Core wraps it inside a fail-closed `AuthGate` enforcing:
   * Local hard veto (`ScopeInstance::revoke_peer`) checked **before and after** `authorize`.
   * Per-peer pending setup cap (`AuthLimits::per_peer_pending`, default `8`).
   * Bounded concurrency (`AuthLimits::auth_concurrency`, default `32`).
   * Single hard monotonic deadline (`AuthLimits::auth_timeout`, default `500 ms`, clamped `[10 ms, 5 s]`).
   * Lease TTL validation (`1 ms <= ttl <= max_lease_ttl`, else `CoreError::Denied`).
   * On initial setup (`admit_endpoint` / `admit_transit`), `AuthGate::authorize` is also raced against `ScopeInstance::begin_shutdown()` so both concurrency-queued and in-flight setup authorizations cancel in `0 ms` while `AuthGate`'s concurrency semaphore stays open for active gracefully-draining Stream Destination `e2e::ST_RENEW` renewals.
2. **Host-Sovereign Composition (`IntersectAuthorizer`):**
   * Evaluates `local.authorize(req)` **first**; if `local` fails, `external` is never called.
   * Intersects leases: `ttl = min(local.ttl, external.ttl)`; `TrafficGate`s compose fail-closed (Datagram short-circuits if `local != Allow`; Stream returns `Close` immediately or `Delay(max(a, b))`); `guards` concatenate; `lease_guards` concatenate; `extensions` merge with `local` precedence (`merge_prefer_self`).
   * Combines both `revocation_streams()` directly with zero forwarding tasks.
3. **In-Band Renewal Schedule & Atomic Swap:**
   * Originator renews Endpoint and every Hop slot independently at a random uniform jitter of **`70%..=80%`** of each slot's granted TTL (zero `t = 0` burst).
   * On renewal, Originator calls `CredentialProvider::credential` with `is_refresh: true` and `prior` set to the last acknowledged credential, bounded by `min(auth_timeout, remaining_slot_lease / 2)`. Retries reuse the exact same `(renewal_id, credential)` for idempotency.
   * On Verifier success, Core **atomically** commits the new TTL, swaps `TrafficGate`, updates `AuthExtensions` (waking every live `SessionAuth::changed().await`), preserves all existing session-scoped `guards` (appending any new ones), and replaces epoch-scoped `lease_guards` (dropping retired gates, claims, and `lease_guards` strictly outside internal locks).
   * `AuthRequest::session_id` and `AuthRequest::publication_id` remain identical across initial setup and every renewal, matching `SessionAuth::session_id()` on Seam 4.
4. **Revocation Semantics, Dynamic Intake & Fail-Closed Lag:**
   * `ScopeInstance::revoke_peer(pk)` inserts `pk` into the permanent local hard veto set (blocking future inbound **and** outbound dials) and immediately revokes all active sessions (`Revoked`). `unrevoke_peer(pk)` removes the veto; `scope.is_vetoed(pk)` queries live membership.
   * `ScopeInstance::revoke_endpoint(name)` immediately revokes all active inbound sessions admitted to `name` with `CoreError::Unpublished` and bumps the endpoint's TOCTOU epoch (aborting racing in-flight admissions with `CoreError::Revoked`), **without** unpublishing `name`.
   * Authorizer `Revocation::Peer(pk)` revokes active sessions (`Revoked`) **without** adding to the local veto set (future dials re-query `Authorizer`).
   * `PublishGuard::drop` unpublishes the endpoint/transit and revokes only sessions admitted under its `PublicationId` with `Unpublished` (leaving overlapping or replacement publications intact).
   * `TransitRevoker::revoke_target(target)` revokes only circuits matching `(PublicationId, Plane, target)` (passing the suffix for prefix publications, or exact name for exact publications) with `Revoked`.
   * **Post-build dynamic revocation intake:** In addition to `Authorizer::revocation_streams()` collected at `ScopeBuilder::build()`, outer hosts may register additional live `RevocationReceiver` handles at any time via `scope.add_revocation_stream(rx)`. Dynamically added streams coexist on the scope's single revocation listener, respawn the listener cleanly if all earlier streams had closed, follow identical fail-closed `Lagged` semantics, and exit automatically when the scope drops or all streams close.
   * If any `RevocationReceiver` lags behind its bounded buffer (`RevocationRecvError::Lagged`), Core **fails closed** by incrementing `revocation_lag_invalidations_total` and invalidating **every active lease in the scope**.

#### Common Pitfalls (Seam 3)

1. **Confusing `Lease::guards` vs. `Lease::lease_guards` on Renewal:** `Lease::guards` (`with_guard`) is append-only across renewals; unconditionally attaching a concurrency permit there on `is_renewal == true` leaks one permit per renewal until session close. Guard session-scoped permits with `if !req.is_renewal`, and use `Lease::with_lease_guard` for per-epoch permits that should swap cleanly on each renewal.
2. **Reconstructing `AuthRequest` in a Wrapper `Authorizer`:** Never call `AuthRequest::new(...)` in production decorators; use copy-and-mutate (`let mut fwd = req;`) so `session_id`, `publication_id`, and future `#[non_exhaustive]` fields are preserved.
3. **`TrafficGate` Byte-Accounting Differences Across Roles & Planes:**
   * Datagram Transit: full forwarded wire packet bytes (including 5 B `DG_DATA` header + E2E overhead).
   * Datagram Destination: decrypted E2E payload bytes only.
   * Stream Transit: ciphertext quantum bytes (`<= STREAM_SPLICE_QUANTUM = 4096`).
   * Stream Destination: decrypted E2E `ST_DATA` payload bytes.
   * Direction is always relative to the verifier: `Direction::Ingress` = Origin -> Dest; `Direction::Egress` = Dest -> Origin.
4. **Blocking or Using OS Time Inside `TrafficGate`:** Always inject `Arc::clone(&runtime.clock)` into time-based gates and never block or sleep inside `check_datagram` / `charge_stream`.
5. **Control Frame Immunity:** Do not expect `TrafficGate` to see or throttle `SETUP*`, `RENEW*`, `MTU*`, `CLOSE`, or `ST_FIN` frames — Core enforces `TrafficGate` strictly on `DATA` after per-circuit demultiplexing.
6. **Undersized `revocation_channel(capacity)`:** Even with post-build `scope.add_revocation_stream(rx)`, size every `revocation_channel(capacity)` generously enough for bursts because `RevocationRecvError::Lagged` fails closed and invalidates every active lease in the scope.
7. **Prefix Transit Authorization Target Name:** `Authorizer` (and `SessionAuth::target()`) always sees the **full** requested transit name (e.g., `"relay/bob"`), whereas `TransitHandler::open(target, auth)` receives the matched **suffix** (`"bob"`). Write authorization rules against the full name.

---

### 6.4 Seam 4 — Endpoints, Transits & Application Sessions (`confluence_core::handler`)

Seam 4 projects confirmed 1:1 sessions onto local services, named forwarding exits, or embedded applications.

#### Exact Verified Signatures — Handlers (`confluence_core::handler`)

```rust
// Module: confluence_core::handler (StaticTransit, DynamicTransit also at crate root)

pub trait StreamEndpointHandler: Send + Sync + 'static {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>>;
}
// Blanket impl provided: impl<T: StreamEndpointHandler + ?Sized> StreamEndpointHandler for Arc<T>

pub trait DatagramEndpointHandler: Send + Sync + 'static {
    fn open(
        &self,
        auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>>;
}
// Blanket impl provided: impl<T: DatagramEndpointHandler + ?Sized> DatagramEndpointHandler for Arc<T>

pub trait StreamTransitHandler: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn open<'a>(
        &'a self,
        target: &'a str, // Exact name or matched prefix suffix (non-empty)
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}
// Blanket impl provided: impl<T: StreamTransitHandler + ?Sized> StreamTransitHandler for Arc<T>

pub trait DatagramTransitHandler: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
}
// Blanket impl provided: impl<T: DatagramTransitHandler + ?Sized> DatagramTransitHandler for Arc<T>

// Built-in transit forwarders:
pub struct StaticTransit<C> { /* ignores target, dials fixed locator */ }
impl<C> StaticTransit<C> {
    pub fn new(carrier: Arc<C>, locator: impl Into<Vec<u8>>) -> Self;
    pub fn locator(&self) -> &[u8];
}
// Implements StreamTransitHandler where C: StreamCarrier, DatagramTransitHandler where C: DatagramCarrier

pub struct DynamicTransit<C> { /* forwards target.as_bytes() as locator */ }
impl<C> DynamicTransit<C> {
    pub fn new(carrier: Arc<C>) -> Self;
}
// Implements StreamTransitHandler where C: StreamCarrier, DatagramTransitHandler where C: DatagramCarrier
```

#### Exact Verified Signatures — Originator Handles & Seam 1 Adapter (Crate Root)

```rust
// Module: confluence_core (crate root)

pub struct StagedStream { /* Drop aborts cleanly & reports PathOutcome::Closed */ }
impl StagedStream {
    pub fn mtu(&self) -> u16;
    pub fn peer(&self) -> PublicKey;
    pub fn path_id(&self) -> u64;
    pub async fn confirm(self) -> Result<E2eStream, CoreError>;
}

pub struct StagedDatagram { /* Drop aborts cleanly & reports PathOutcome::Closed */ }
impl StagedDatagram {
    pub fn mtu(&self) -> u16;
    pub fn max_payload(&self) -> usize;
    pub fn peer(&self) -> PublicKey;
    pub fn path_id(&self) -> u64;
    pub async fn confirm(self) -> Result<E2eDatagram, CoreError>;
}

pub struct E2eStream { /* implements StreamRead, StreamWrite, IntoStreamHalves (inherits default source_tag() == [0u8; 16]) */ }
impl E2eStream {
    pub fn split(self) -> (E2eStreamRead, E2eStreamWrite);
    pub const fn peer(&self) -> PublicKey;
    pub const fn mtu(&self) -> u16;
    pub const fn max_write_size(&self) -> usize;
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError>;
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CoreError>;
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, CoreError>;
    pub fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>>;
    pub async fn write_padded(&mut self, buf: &[u8], pad_len: usize) -> Result<usize, CoreError>;
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), CoreError>;
    pub async fn flush(&mut self) -> Result<(), CoreError>;
    pub async fn shutdown(&mut self) -> Result<(), CoreError>;
}

pub struct E2eStreamRead { /* implements StreamRead */ }
impl E2eStreamRead {
    pub const fn peer(&self) -> PublicKey;
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError>;
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CoreError>;
}

pub struct E2eStreamWrite { /* implements StreamWrite */ }
impl E2eStreamWrite {
    pub const fn peer(&self) -> PublicKey;
    pub const fn max_write_size(&self) -> usize;
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, CoreError>;
    pub fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>>;
    pub async fn write_padded(&mut self, buf: &[u8], pad_len: usize) -> Result<usize, CoreError>;
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), CoreError>;
    pub async fn flush(&mut self) -> Result<(), CoreError>;
    pub async fn shutdown(&mut self) -> Result<(), CoreError>;
}

#[derive(Clone)]
pub struct E2eDatagram { /* drop of last clone (across E2eDatagram & E2eDatagramLink) closes cleanly */ }
impl E2eDatagram {
    pub const fn peer(&self) -> PublicKey;
    pub fn mtu(&self) -> u16;
    pub fn max_payload(&self) -> usize;
    pub fn payload_mtu_watch(&self) -> MtuWatch;
    pub fn into_link(self) -> E2eDatagramLink;
    pub fn send(&self, pkt: PacketBuf) -> Result<(), CoreError>;
    pub async fn send_wait(&self, pkt: PacketBuf) -> Result<(), CoreError>;
    pub fn send_padded(&self, pkt: PacketBuf, pad_len: usize) -> Result<(), CoreError>;
    pub async fn send_wait_padded(&self, pkt: PacketBuf, pad_len: usize) -> Result<(), CoreError>;
    pub async fn recv(&self) -> Result<PacketBuf, CoreError>;
    pub fn close(&self);
}

#[derive(Clone)]
pub struct E2eDatagramLink { /* zero-cost Seam 1 DatagramLink adapter; implements DatagramLink + DatagramLinkExt */ }
impl E2eDatagramLink {
    pub const fn peer(&self) -> PublicKey;
    pub fn close(&self);
}
```

#### Target Addressing, Publication Precedence & `SessionAuth` Context

* **Name Validation (`ValidatedName`):** All endpoint, exact-transit, prefix-transit, and carrier names must be `1..=255` valid UTF-8 bytes (`CoreError::InvalidParameter` otherwise). Duplicate names in the same table fail with `CoreError::AlreadyPublished`.
* **Endpoint Namespace:** One shared namespace across Stream and Datagram planes. Registering `"echo"` as a Datagram endpoint blocks registering `"echo"` as a Stream endpoint (`AlreadyPublished`), and dialing `"echo"` on Stream fails with `CoreError::WrongPlane`.
* **Transit Namespace:** Four independent tables — `(Stream, exact)`, `(Datagram, exact)`, `(Stream, prefix)`, `(Datagram, prefix)`. Exact and prefix entries on the same plane may coexist, and identical names across planes may coexist. Resolution order for `(plane, target)`:
  1. Exact match on `plane` -> `subtarget = target`.
  2. Longest prefix `p` on `plane` where `target.starts_with(p) && target.len() > p.len()` (non-empty suffix required!) -> `subtarget = &target[p.len()..]`.
  3. Any exact or prefix match on the opposite plane -> `CoreError::WrongPlane`.
  4. Otherwise -> `CoreError::Unpublished`.
* **`SessionAuth` Correlation & Verified Target:** For every Core-admitted session or transit circuit, `auth.session_id()` returns `Some(id)` matching `AuthRequest::session_id` (enabling lock-free Seam 3B <-> Seam 4 audit/accounting correlation), and `auth.target()` returns `Some(TargetRef::Endpoint { name, plane })` or `Some(TargetRef::Transit { name, plane })` carrying the exact Core-verified logical target (so a single handler shared across multiple published endpoints can branch directly on `auth.target()` without wrapping the endpoint name in a closure). For prefix transits, `auth.target()` carries the full unstripped requested transit name while `open(target, auth)` passes the matched non-empty suffix. Standalone test handles created via `SessionAuth::new(...)` return `None` for both unless populated with `.with_session_id(...)` and `.with_target(...)`.

#### Session Open, Live Payload MTU, `E2eDatagramLink`, Half-Close & Teardown Lifecycles

* **Stream Lifecycle (`E2eStream` & `StreamEndpointHandler`):**
  * **Dial & 1.0 RTT Deferred Open:** `confirm()` sends empty `e2e::ST_DATA (seq = 0)` and waits (up to `scope.setup_timeout()`, default `3 s`) for `OPEN_OK` or `TARGET_*`. On Destination, `StreamEndpointHandler::open(auth)` is invoked **only** after that confirmation arrives, sharing one unified `scope.setup_timeout()` post-confirmation budget across `open()` plus `OPEN_OK` transmission (raced against `lease.cancelled()`, `mtu < floor`, and `begin_shutdown()`).
  * **Clean Half-Close (`ST_FIN`):** Calling `shutdown().await` sends an authenticated `ST_FIN`. The peer's `read()` returns `Ok(0)` **only** after receiving authenticated `ST_FIN`. Carrier EOF before `ST_FIN` fails the session with `CoreError::UnexpectedEof`.
  * **Independent Directions:** Receiving `ST_FIN` closes only the inbound half; outbound writes remain open until local `shutdown()` sends `ST_FIN`. Once both directions complete `ST_FIN`, the session closes cleanly (`CoreError::Closed`).
  * **Destination Bridge:** Core bridges the `BoxedStream` returned by `StreamEndpointHandler::open` bidirectionally (`e2e EOF -> app.shutdown()`, `app EOF -> e2e.shutdown()`). A fatal error on either side aborts the bridge immediately so `ScopeInstance::is_drained()` releases promptly.
  * **Live RBAC Claims:** Keep a clone of `auth: SessionAuth` inside your local service task and observe `auth.changed().await` or read `auth.context::<MyRole>()` on each request to react to role changes or downgrades on in-band renewal without re-authenticating inside the application protocol.
  * **End-to-End Padded Stream Writes (`poll_write_padded` / `write_padded`):** Both `E2eStream` and `E2eStreamWrite` expose `poll_write_padded` (poll-based, cancellation-safe across alternating `poll_write` and `poll_write_padded` calls via the shared write permit) and `async fn write_padded(buf, pad_len)` for Seam 4 payload-shape masking across untrusted intermediate Transits **without requiring any Destination endpoint wrapper**.
    * `pad_len` specifies **desired additional encrypted wire bytes** (`0` emits an unpadded `e2e::ST_DATA`; `buf.is_empty()` returns `Ok(0)` immediately).
    * When `pad_len > 0` and `max_write_size > ST_OVERHEAD (19)`, Core writes `n = buf.len().min(max_write_size - 19)` payload bytes alongside a companion `e2e::ST_PAD` (`0x12`) record of `pad_wire = pad_len.clamp(19, max_write_size - n)` bytes (`pad_body = pad_wire - 19` explicit `0x00` bytes), atomically coalescing `[e2e::ST_DATA || e2e::ST_PAD]` into **one** outer `ST_DATA` chunk (`total <= negotiated_mtu.min(16384)`). This slicing is strictly monotonic in `pad_len` (no discontinuities when `pad_len` increases). When `max_write_size <= 19` (tiny MTU), it falls back cleanly to an unpadded write of `buf.len().min(max_write_size)` bytes.
    * Destination strips `e2e::ST_PAD` automatically after E2E decryption, delivering exact plaintext to unmodified standard `StreamEndpointHandler` services while excluding all pad bytes from Destination `TrafficGate` quotas and byte telemetry.
  * **Seam 1 Nesting & `source_tag()`:** Unlike `E2eDatagramLink::source_tag()`, `impl IntoStreamHalves for E2eStream` inherits the default `[0u8; 16]`. Embedders nesting an inner `ScopeInstance`/`Node` directly over an outer `E2eStream` should wrap `E2eStream` to supply a per-peer `source_tag()` derived from `e2e_stream.peer()` if inner Stream flood-cookie isolation is desired.
* **Datagram Lifecycle (`E2eDatagram`, `E2eDatagramLink` & `DatagramEndpointHandler`):**
  * **Dial & 1.0 RTT Confirmation:** `StagedDatagram::confirm()` sends empty `e2e::DG_DATA (seq = 0)` once within `scope.setup_timeout()` without waiting for an extra RTT (Destination suppresses empty `seq = 0`, and any subsequent application datagram also confirms Destination if the marker is lost).
  * **Destination `payload_mtu: MtuWatch` (Provisional Reconciliation & Immediate Teardown `None`):**
    * `DatagramEndpointHandler::open(&self, auth, payload_mtu)` receives a live `MtuWatch` tracking the session's maximum end-to-end **application payload** size in bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`).
    * **Provisional initial value -> authenticated reconciliation:** Initialized to `min(forwarded_mtu, inbound_mtu).saturating_sub(DG_OVERHEAD)` (`>= 1122`), where `forwarded_mtu` originates from the unauthenticated cleartext `ForwardHeader.max_mtu` clamped by Destination's `inbound_mtu`. Immediately upon entering steady state, Originator reliably transmits its authenticated startup path-minimum via `e2e::DG_MTU`, reconciling `payload_mtu` to the true authenticated bottleneck payload MTU, followed by every subsequent local or remote path-MTU change.
    * **Immediate `None` on teardown:** Core's session worker owns the backing `MtuSender` exclusively and drops it immediately upon entering teardown (**strictly before** best-effort `50 ms` `DG_CLOSE` network sends), or immediately if `open()` returns `Err`, times out, or is aborted prior to steady state — guaranteeing `payload_mtu.changed().await` resolves to `None` promptly in every termination path.
  * **Originator `payload_mtu_watch()` & Send Sizing:**
    * `E2eDatagram::payload_mtu_watch()` returns a pre-synchronized (`sample()`d) live `MtuWatch` tracking maximum application payload bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`, matching `max_payload()`), likewise resolving `changed().await` to `None` strictly before best-effort `DG_CLOSE` sends on teardown.
    * `send()` / `send_padded(pkt, pad_len)` are non-blocking (`Err(CoreError::WouldBlock)` when the 16-packet TX queue is full); `send_wait()` / `send_wait_padded(pkt, pad_len)` await TX capacity and re-check live `max_payload()`. In all cases, `pkt.len() > max_payload()` returns `Err(CoreError::MessageTooLarge(max_payload))` synchronously **without** transmitting or closing the session. When `pad_len > 0`, Core emits encrypted `e2e::DG_DATA_PADDED` (`0x02`) adding `pad_len.max(2).min(live_max_payload - pkt.len())` total extra wire bytes (re-clamped at dequeue time against live `MtuWatch`, falling back cleanly to unpadded `0x01` if `pkt.len() + 2 > live_max_payload` or `pkt.headroom() < 16`). Destination strips `0x02` in place (`0` allocs) before delivering exact plaintext to unmodified `DatagramEndpointHandler`s and excludes pad bytes from `TrafficGate` and byte metrics.
  * **Zero-Cost Seam 1 Nesting (`E2eDatagram::into_link(self) -> E2eDatagramLink`):**
    * Converts an `E2eDatagram` into a zero-cost Seam 1 `DatagramLink` adapter sharing the exact same underlying session state, 16-packet TX/RX queues, `MtuWatch`, `HandleGuard`, and `LinkId` with zero extra tasks and zero packet copies (callers needing both handles may use `e2e.clone().into_link()`, though an attached `DatagramPort` should have one receive consumer).
    * Separates Seam 1 `DatagramLink` / `DatagramLinkExt` semantics from Seam 4 `E2eDatagram` semantics cleanly (avoiding method-resolution collisions on `Arc<E2eDatagram>::send`):
      * `caps()` exports `ChannelCaps::dynamic(initial_wire_mtu, false, payload_mtu_watch)` (`mtu()` / `current_mtu()` = live application payload bytes).
      * `try_send(pkt)` returns `Err(TrySendError { error, packet })` untouched on failure, mapping `pkt.len() > max_payload` to `CoreError::MtuTooSmall(max_payload_u16)`, full TX queue to `CoreError::WouldBlock`, and closed state to the terminal session error.
      * `poll_recv(cx)` drains any buffered inbound packets in FIFO order before surfacing the terminal session error.
      * `link_id()` returns the session's stable `LinkId::allocate()` (enabling `DatagramPort` deduplication across clones).
      * `source_tag()` returns a stable domain-separated 16-byte tag (`BLAKE3_derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]`), isolating flood cookies per outer peer when nesting an inner `ScopeInstance` over an outer `E2eDatagramLink`.
  * **Teardown:** Calling `close()` or dropping the last clone across all `E2eDatagram` and `E2eDatagramLink` handles transmits best-effort (`50 ms`) `e2e::DG_CLOSE(Closed)` and hop `DG_CLOSE` frames. On Destination, returning a fatal error from `app_link.recv()` or `app_link.send()` closes the E2E session and propagates that error via `e2e::DG_CLOSE` (whereas `MessageTooLarge` on `app_link -> e2e` or retryable/`MtuTooSmall` errors on `e2e -> app_link` drop the packet without tearing down the session).

---

## 7. Node & Scope Bootstrap, Lifecycle & Multi-Scope Isolation

### 7.1 Public Bootstrap & Container API (`confluence_core`)

```rust
// Limits
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeLimits {
    pub max_pending: usize,        // Default 256, min 1
    pub max_sessions: usize,       // Default 4096, min 1
    pub max_datagram_ports: usize, // Default 4096, min 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeLimits {
    pub max_pending: usize,        // Default 512, min 1
    pub max_datagram_ports: usize, // Default 4096, min 1
}

// ScopeBuilder -> Arc<ScopeInstance>
ScopeInstance::builder(keypair: ScopeKeypair, runtime: Runtime)
    .with_authorizer(Arc<dyn Authorizer>)          // default: DenyAllAuthorizer
    .with_credentials(Arc<dyn CredentialProvider>) // default: EmptyCredentials
    .with_path_source(Arc<dyn PathSource>)         // default: NoRoutes
    .with_limits(ScopeLimits)
    .with_auth_limits(AuthLimits)
    .with_cookie_rotation(Duration)                // default: 120 s, clamped >= 1 s
    .with_setup_timeout(Duration)                  // default: 3 s, clamped [MIN_SETUP_TIMEOUT (1 s), MAX_SETUP_TIMEOUT (15 s)]
    .with_pad_policy(Arc<dyn PadPolicy>)           // optional scope-wide fallback (default: None; overridden by channel Some(...))
    .build() -> Arc<ScopeInstance>;

// Selected ScopeInstance lifecycle & administration methods:
//   setup_timeout(&self) -> Duration
//   register_stream_carrier(&self, name, carrier) -> Result<(), CoreError>
//   register_datagram_carrier(&self, name, carrier) -> Result<(), CoreError>
//   unregister_stream_carrier(&self, name: &str) -> bool
//   unregister_datagram_carrier(&self, name: &str) -> bool
//   attach_datagram(&self, link) -> Result<DatagramIngress, CoreError>
//   detach_datagram(&self, link_id: LinkId) -> bool
//   revoke_peer(&self, peer: PublicKey) / unrevoke_peer(&self, peer: PublicKey) / is_vetoed(&self, peer: PublicKey) -> bool
//   revoke_transit(&self, name: &str) / revoke_endpoint(&self, name: &str)
//   add_revocation_stream(&self, rx: RevocationReceiver)
//   set_under_load(&self, override_load: Option<bool>)
//   begin_shutdown(&self) / is_drained(&self) -> bool / stats(&self) -> ScopeStats

// NodeBuilder -> Arc<Node>
Node::builder(runtime: Runtime)
    .with_limits(NodeLimits)
    .build() -> Arc<Node>;

// Selected Node lifecycle & administration methods:
//   add_scope(&self, scope: Arc<ScopeInstance>) -> Result<(), CoreError>
//   scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>>
//   scopes(&self) -> Vec<Arc<ScopeInstance>>
//   remove_scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>>
//   attach_datagram(&self, link) -> Result<DatagramIngress, CoreError>
//   detach_datagram(&self, link_id: LinkId) -> bool
//   close_admission(&self)
//   begin_shutdown_all(&self)
//   is_drained(&self) -> bool
//   stats(&self) -> NodeStats
```

### 7.2 Setup Timeout Boundaries (Category I vs. Category II)

`ScopeBuilder::with_setup_timeout(timeout)` configures the per-phase setup budget for a `ScopeInstance`, clamped to **`[MIN_SETUP_TIMEOUT (1 s), MAX_SETUP_TIMEOUT (15 s)]`** (default **`SETUP_TIMEOUT = 3 s`**; queryable via `scope.setup_timeout()`). `MAX_SETUP_TIMEOUT` is capped at half of `SETUP_FRESHNESS_WINDOW_MS` (`±30 s`) so even worst-case multi-hop setup accumulation leaves at least `15 s` of NTP wall-clock skew margin before Phase-2 replay-commit freshness validation while bounding shared `Node` pending-setup residency.

| Category | Deadline | Governed Phases |
| --- | --- | --- |
| **Category I (Configurable Per-Scope)** | `scope.setup_timeout()` (`[1 s, 15 s]`, default `3 s`); cancelled in **`0 ms`** on `begin_shutdown()` | 1. Originator `PathSource::resolve_path_with_min_mtu`, stream/datagram setup handshakes, and 1.0 RTT `StagedStream::confirm` / `StagedDatagram::confirm`.<br>2. Stream Destination `SETUP_OK` write, awaiting 1.0 RTT confirmation, and one unified post-confirmation budget covering `StreamEndpointHandler::open` + `OPEN_OK` write.<br>3. Datagram Destination `SETUP_OK` send, awaiting 1.0 RTT confirmation, and `DatagramEndpointHandler::open`.<br>4. Stream & Datagram Transit downstream `open`, setup forwarding, and `SETUP_OK` reply transmission.<br>5. Datagram Transit cookie-retry outbound binding cache & link keep-alive (`hold_for_cookie_retry`). |
| **Category II (Intentionally Fixed `3 s`)** | Fixed `SETUP_TIMEOUT = 3 s` / `STREAM_WRITE_RETRY_BUDGET = 3 s` | 1. Pre-scope inbound Stream `SETUP_FWD` header reads (before `ScopeKid` lookup & `mac1`, preventing unauthenticated slowloris).<br>2. Per-link Datagram setup fragment reassembly active & completed expiry (shared across mounted scopes on a `Node`, coupled to fixed `[150, 300, 600]` ms retries).<br>3. `STREAM_WRITE_RETRY_BUDGET` (`3 s` per-frame Stream carrier write retry budget; still capped by the enclosing `scope.setup_timeout()` during setup). |

**`0 ms` Shutdown Drain & Draining Stream Renewal Preservation:** Calling `scope.begin_shutdown()` immediately cancels every in-flight Category I setup phase (including concurrency-queued or executing `AuthGate::authorize` calls during setup admission, and skipping `CLOSE_SEND_TIMEOUT` `50 ms` terminal close waits on local shutdown) so pending setups drain in `0 ms` even on stalled carriers. At the same time, `begin_shutdown()` intentionally keeps `AuthGate`'s concurrency semaphore **open** so already-established, gracefully-draining Stream Destination sessions waiting for peer `ST_FIN` can continue completing in-band `e2e::ST_RENEW` lease renewals until peer `ST_FIN` arrives.

### 7.3 Recommended Assembly Sequence

1. **Create one shared `Runtime`:** Construct one `Arc<dyn Clock>` and `Arc<dyn TaskSpawner>`, wrap in `Runtime::new(clock, spawner)`, and clone that `Runtime` into the `Node` and every `ScopeInstance` (preserving `Arc::ptr_eq` on `clock`).
2. **Build isolated `ScopeInstance`s:** Give each Trust Scope its own `ScopeKeypair` (`generate()` or `from_secret_hex(...)`), bind `keypair.public_key()` / `keypair.scope_kid()` into any per-scope `Authorizer` wrapper (optionally composed with `IntersectAuthorizer::new(local, external)`), inject `Arc::clone(&runtime.clock)` into time-based `TrafficGate` factories, attach `CredentialProvider` and `PathSource`, and set `.with_setup_timeout(...)` if operating over high-latency links.
3. **Register outbound carriers & publish Endpoints/Transits:**
   * Register outbound first-hop carriers via `scope.register_stream_carrier` / `register_datagram_carrier` (and unregister cleanly via `unregister_*_carrier` when retiring transports).
   * Publish named Endpoints/Transits and **retain the returned `PublishGuard`s** for as long as those targets must remain reachable (dropping a guard immediately unpublishes and revokes active sessions for that `PublicationId`).
   * Keep `WeakScope` (`scope.downgrade()`) / `WeakNode` (`node.downgrade()`) inside any handlers or callbacks that reference back to the scope/node to avoid `Arc` reference cycles.
4. **Mount scopes onto a shared `Node`:** Call `node.add_scope(Arc::clone(&scope))?` for each scope.
   * Rejects mismatched `Clock` pointers (`InvalidParameter`), already-shutting-down nodes after `begin_shutdown_all()` (`Closed`), duplicate `PublicKey` or `ScopeKid` (`AlreadyPublished`), or already-mounted scopes (`AlreadyPublished`).
   * Atomically adopts any standalone `DatagramPort`s already attached to the scope (`node_wide = false`, restricted to that scope unless also attached via `Node::attach_datagram`).
   * Inspect mounted scopes later at any time via `node.scope(kid)` or `node.scopes()`.
5. **Start shared listeners:** Spawn tasks running `node.serve_stream_listener(stream_listener)` and `node.serve_datagram_listener(dgram_listener)` (or feed connections individually with `accept_stream` / `attach_datagram`). Note that `serve_*_listener` ignores per-connection admission errors (such as `Busy`) and exits only when the underlying listener returns an accept error. In addition, both `Node::serve_datagram_listener` and `ScopeInstance::serve_datagram_listener` discard the `DatagramIngress` returned by `attach_datagram(link)`, so shared-socket demuxers that need `DatagramIngress::{admission, detach, closed}` for idle/rejected link janitoring **MUST** drive `listener.accept_link()` + `attach_datagram(link)` directly rather than calling `serve_datagram_listener`.

### 7.4 Multi-Scope Isolation Guarantees

* **Unlinkable Identities:** Each mounted `ScopeInstance` owns a distinct X25519 keypair and 8-byte `ScopeKid`. `Node` demultiplexes inbound Stream and Datagram setups in $O(1)$ by `ScopeKid` after stack-only `mac1` verification; observers on the wire cannot link two scopes hosted on the same listener.
* **Shared Link, Isolated Circuits:** When multiple scopes or outbound dials share the same `DatagramLink` (`LinkId`), `Node` deduplicates them into **one** `DatagramPort` and **one** generational `SlabTable` (4096 active slots, 60 s CID wrap quarantine). Inbound setups on a `Node::attach_datagram` port (`node_wide = true`) route to any mounted scope matching `ScopeKid`, while active circuits remain strictly isolated by per-link `Cid`.
* **Dynamic Unmounting:** `node.remove_scope(kid)` removes the scope from node demultiplexing and from all explicit scope lists on attached `DatagramPort`s, restoring the scope to standalone state.

### 7.5 Graceful Shutdown & Draining Sequence

Understand the strict boundary between `Node::close_admission()` and `Node::begin_shutdown_all()`:

* **`node.close_admission()`:** Closes **only** the shared node ingress gate (`accept_stream` / `attach_datagram` -> `CoreError::Closed`, `precheck_datagram_setup` -> `false`). It does **not** shut down mounted scopes and does **not** block subsequent `node.add_scope(...)` calls (mounted or newly added scopes may still originate dials or handle standalone activity).
* **`node.begin_shutdown_all()`:** Calls `close_admission()`, **atomically fences** the `Node` into a permanent shutting-down state so any concurrent or subsequent `node.add_scope(...)` fails with `CoreError::Closed`, and invokes `scope.begin_shutdown()` on every currently mounted scope. Idempotent and imposes no hard drain timeout.

Recommended coordinated whole-node shutdown sequence:

```text
1. Fence & shut down node: node.begin_shutdown_all()
   - Closes shared ingress admission (accept_stream / attach_datagram -> Closed)
   - Atomically rejects any concurrent or subsequent node.add_scope(...) with Closed
   - Calls scope.begin_shutdown() on every mounted ScopeInstance:
       * Closes scope pending & session semaphores (cancels Category I setups in 0 ms)
       * Keeps AuthGate concurrency open so draining Stream Destination sessions can finish e2e::ST_RENEW
       * Active E2eStream sessions initiate authenticated ST_FIN (no hard drain timeout imposed by Core)
       * Active E2eDatagram sessions and Stream/Datagram Transits close cleanly with CoreError::Closed
   + Close outer listeners so serve_*_listener loops return cleanly
2. Wait for drain:         poll node.is_drained()
   - True once node-level pre-demux pending == 0 AND every mounted scope.is_drained() == true
     (pending == 0, sessions == 0, dest_bridges == 0), synchronized via SeqCst ordering
   - Outer host applies its own hard shutdown deadline if peer streams stall waiting for peer ST_FIN
3. Cleanup & drop:         drop PublishGuards, detach any remaining idle DatagramPorts, drop Arc<Node> / Arc<ScopeInstance>
```

Inspect operational health at any time with lock-free snapshots `scope.stats() -> ScopeStats` and `node.stats() -> NodeStats` (from `confluence_core::stats`).

---

## 8. Current Public API Constraints & Seam Boundaries (v1 Core)

The following inventory documents the genuine v1 public API boundaries verified directly in `crates/confluence-core/src/` that outer-crate authors should account for:

### Wire Opacity & `PacketBuf`
1. **Steady-state/control wire opcodes, E2E opcodes, codecs, and `route_cid` are crate-private:** `confluence_core::wire::outer` intentionally exports only the 7 opening/demux items (`SETUP_FWD`, `SETUP_FRAG`, `DG_PADDED`, `is_datagram`, `is_stream`, `is_reserved`, `is_core`); the 15 non-opening reply/steady-state/hop-control/Stream-pad opcodes (including `ST_PAD 0x31`), encrypted E2E opcodes, parsers, and `route_cid` remain private to preserve Seam 1 opacity (Invariant #3).
2. **Fixed `64 B` headroom / `64 B` tailroom, no `capacity()` getter, and fail-closed sensitive `into_vec`:** `PacketBuf` returns `InvalidParameter` rather than reallocating if stacked outer wrappers exceed `44 B` remaining headroom (when both E2E `0x02` and hop-local `0x21` padding are active; `50 B` unpadded) or `48 B` remaining tailroom. Reusable post-`reset()` capacity is computed from `&self` as `(headroom + len + tailroom).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`. `into_vec()` / `TryFrom<PacketBuf> for Vec<u8>` fails closed with `InvalidParameter` (and wipes on drop) if `is_sensitive()` is still `true`.

### Seam 1 — Channels & Listeners
3. **RPITIT carriers and listeners are not object-safe:** Although `StreamCarrier`, `DatagramCarrier`, `StreamListener`, and `DatagramListener` all provide blanket `Arc<T>` impls, their RPITIT methods and associated types preclude `dyn StreamCarrier` / `dyn DatagramCarrier` / `dyn StreamListener` / `dyn DatagramListener`. Compose wrappers statically and rely on Core's single boundary erasure at registration/serve time.
4. **`StreamRead` and `StreamWrite` require `Unpin`:** `!Unpin` stream halves must be wrapped (e.g., `Pin<Box<...>>`).
5. **No `poll_flush` on `DatagramLink`:** Zero-task wrappers cannot absorb `WouldBlock` and return `Ok(())`; they must roll back mutations and propagate `Err(TrySendError)` unless an autonomous flush mechanism guarantees delivery.
6. **No carrier listing or RAII `PublishGuard` for outbound carriers:** Outbound carriers are added with `register_*_carrier` and removed explicitly with `unregister_*_carrier(name) -> bool` (no carrier enumeration or atomic swap).

### Seam 2 — Path Selection
7. **`PathSource`, `Authorizer`, and `CredentialProvider` are fixed at `ScopeBuilder::build()`:** Runtime hot-reloading of routes, policy, or credentials must be implemented via interior mutability inside the outer crate's trait implementation.
8. **`dial_*_via` and `dial_*_staged_via` still invoke `PathSource::report_outcome`:** Outer `PathSource` implementations should gracefully ignore unrecognized `path_id`s if callers also invoke `dial_*_via` with ad-hoc IDs.

### Seam 3 — Auth & Traffic Control
9. **Deliberately scoped `AuthRequest` surface:** `AuthRequest` carries `{ peer, target, credential, is_renewal, session_id, publication_id }` and intentionally excludes transport hints (`remote IP`, `carrier name`, `source_tag`, `path_id`) and verifier `scope_kid`. Multi-scope policy engines should bind `ScopeKeypair::public_key()` / `scope_kid()` in a per-scope `Authorizer` constructor.
10. **`TrafficGate` receives no `Clock`, `SessionAuth`, or payload bytes:** Inject `Arc::clone(&runtime.clock)` at gate construction for time-based shaping, capture per-session state at `Lease` creation, and note that Datagram has no `Delay` action.

### Seam 4 — Handlers, Sessions & Timing
11. **Bridged Destination handlers & no standalone `E2eDatagram::closed()`:** Destination endpoints return `BoxedStream` / `Arc<dyn DatagramLink>` bridged by Core (rather than receiving `E2eStream` / `E2eDatagram` directly), and oversized packets emitted by a Destination `app_link` are dropped by the bridge (size outgoing packets using `payload_mtu: MtuWatch`). `E2eDatagram` exposes async teardown onset via `payload_mtu_watch().changed().await -> None`, while retrieving the terminal `CoreError` requires `recv()`, `send()`, or `send_wait()`.
12. **Fixed `3 s` Category II pre-scope & shared-link boundaries:** `ScopeBuilder::with_setup_timeout` configures scope-owned Category I phases (`[1 s, 15 s]`), while pre-scope inbound Stream `SETUP_FWD` header reads, per-link Datagram fragment reassembly expiry, and `STREAM_WRITE_RETRY_BUDGET` remain fixed at `3 s`.

---

## 9. Outer-Crate Compliance Checklist

Verify every applicable item before shipping an outer crate built on `confluence-core`:

### Dependencies, Safety & Privilege
- [ ] **No `test-support` in `[dependencies]`:** `confluence-core` is depended upon with default features (or `serde` only) in production; `test-support` appears at most in `[dev-dependencies]`.
- [ ] **Zero `__conformance` imports:** The crate never imports `confluence_core::__conformance` in library, binary, or test code.
- [ ] **Unprivileged by default:** Core hosting and pure transport layers run rootless unless an explicitly opt-in edge adapter (e.g., a virtual L3 device) documents OS privileges separately.
- [ ] **Safe diagnostics:** Logs and metrics never emit raw `Credential` bytes, `SecretHex` / private keys, or untrusted remote `CoreError::Carrier` strings (prefer `err.static_code()`).

### Runtime & Concurrency
- [ ] **Runtime-agnostic:** All timers, rate limiters (`TrafficGate` via `Arc::clone(&runtime.clock)`), probe deadlines, and background loops accept injected `Runtime` / `Arc<dyn Clock>` / `Arc<dyn TaskSpawner>` rather than hardcoding an OS clock or executor.
- [ ] **Shared `Clock` identity:** Every `ScopeInstance` mounted on a `Node` shares the exact `Arc<dyn Clock>` (`Arc::ptr_eq`) as the `Node`.
- [ ] **No `Arc` cycles:** Handlers, callbacks, or registries referencing back to a `ScopeInstance` or `Node` hold `WeakScope` / `WeakNode`.
- [ ] **Cancellation-safe futures & non-blocking polls:** `poll_read`, `poll_write`, `poll_recv`, `poll_send_ready`, `try_send`, `TrafficGate::*`, and `PathSource::report_outcome` never block; dropping any `sleep_until`, `resolve_path_with_min_mtu`, `dial_*`, or `open` future cleans up state promptly.

### Framing, Buffers & MTU
- [ ] **Pure Seam 1 boundary:** Transport carriers and wrappers contain zero Core crypto, credentials, or access policy.
- [ ] **Opaque layering, exact overhead accounting, `PadPolicy` forwarding & `TrySendError` compliance:** Every encapsulating wrapper strips all outer framing before returning to Core, forwards `pad_policy(&self)` on vertical `IntoStreamHalves` / `DatagramLink` decorators (using `Some(Arc::new(NoPadding))` when opting a channel out of scope-wide padding), exports `inner.caps().with_overhead(extra)` (and `.with_cap(...)` if bounded), stays within `PacketBuf` margins (`<= 44 B` headroom when stacking `0x02` + `0x21` / `<= 50 B` unpadded, `<= 48 B` tailroom), rolls back `payload()`/`headroom()`/`tailroom()` on every `try_send` failure, adjusts `MtuTooSmall` consistently with its `caps()` order, and never strands packets behind `Ok(())` without an autonomous flush mechanism.
- [ ] **Byte-0 demux hygiene & TLS `0x16` ordering:** Shared-socket outer protocols use `confluence_core::wire::outer::{SETUP_FWD, SETUP_FRAG, DG_PADDED, is_core, is_datagram, is_stream, is_reserved}`, avoid `is_core(b)` (conservatively outside `0x10..=0x3F`), match TLS `0x16` before `!is_core(b)` on shared Stream listeners (where `SETUP_FWD` remains the sole byte-0 opcode), guard unknown UDP peer creation with `matches!(b, SETUP_FWD | SETUP_FRAG | DG_PADDED) && precheck_datagram_setup(&pkt)` before allocating per-peer state, and never inject non-Core frames into streams owned by Core.
- [ ] **Stable `LinkId`, `source_tag()` & clean detachment:** Stream listeners derive `IntoStreamHalves::source_tag()` from a connection-invariant peer identity (e.g., canonical peer IP only, never ephemeral TCP source port, because cookie retries open a new stream via `StreamCarrier::dial_stream()`); Datagram links propagate unique `LinkId::allocate()` unchanged through wrappers, keep `DatagramLink::source_tag()` stable across flood-cookie retries (canonical `IP:port` or IP-only for NAT-rebind resilience), drive `listener.accept_link()` + `attach_datagram(link)` directly rather than `serve_datagram_listener` when janitoring via `DatagramIngress`, detach idle/rejected links explicitly via `DatagramIngress::detach()` or `detach_datagram(link_id)`, and await `closed().await` before re-attaching the exact same `LinkId` if avoiding same-tick `CoreError::Busy`.
- [ ] **Sensitive buffer hygiene:** Any secrets placed into a `PacketBuf` by outer code are marked via `mark_payload_sensitive()` (pre-reserving `+ HEADROOM_BYTES + TAILROOM_BYTES` before `from_vec` for pre-existing secrets) or wiped explicitly via `zeroize_payload()` / `zeroize_range()`; unsealed sensitive links handle fail-closed `into_vec()` cleanly.

### Routing, Auth, Traffic Control & Shutdown
- [ ] **MTU-aware `PathSource` forwarding:** All delegating `PathSource` wrappers/combinators override `resolve_path_with_min_mtu` to forward `min_mtu`, keep resolution cancellation-safe under `scope.setup_timeout()` and `begin_shutdown()`, and never embed credentials or raw downstream addresses in `HopSpec`.
- [ ] **Correct error mapping:** Carriers map `EMSGSIZE` -> adjusted `TrySendError(MtuTooSmall(bound))` and TX-full -> `TrySendError(WouldBlock)`; stream endpoints map refusal/overload/policy accurately to `TargetRefused` / `Busy` / `Denied`; failover controllers branch on `FailureClass`.
- [ ] **Fail-closed auth, wrapper hygiene & permit scoping:** Wrapper `Authorizer`s use copy-and-mutate on `AuthRequest` (never `AuthRequest::new(...)`), bind `ScopeKeypair::public_key()` / `scope_kid()` in per-scope constructors, return `AuthDenied::Busy` only for transient failures, use `Lease::with_guard` only on `!req.is_renewal` for session-scoped permits vs. `Lease::with_lease_guard` for per-epoch permits, size `revocation_channel` against burst lag (using `scope.add_revocation_stream` for dynamic feeds), and compose external policies under local hard veto via `IntersectAuthorizer`.
- [ ] **Live MTU & clean shutdown:** Datagram Destination handlers track `payload_mtu: MtuWatch` (and treat `None` as immediate teardown); coordinated host shutdown calls `node.begin_shutdown_all()`, closes outer listeners, polls `node.is_drained()` (with an outer deadline for stalled peer streams), and drops `PublishGuard`s cleanly.
