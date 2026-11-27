# PR-0008: Expose Live Path Payload MTU to Datagram Destinations and Complete `E2eDatagram` Plane Symmetry

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0008` |
| **Title** | Deliver live path payload MTU (`MtuWatch`) to `DatagramEndpointHandler::open`, expose `E2eDatagram::payload_mtu_watch()`, and add zero-cost `E2eDatagramLink` Seam 1 adapter |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | Seam 1 (`DatagramLink`) & Seam 4 (`DatagramEndpointHandler` / `E2eDatagram`): (1) **Sub-proposal A** — Datagram Destination handlers receive zero initial or live path-MTU feedback, causing oversized app replies to be silently dropped by Core's bridge (`engine/datagram/serve.rs`) with PMTUD blackholes; (2) **Sub-proposal B** — `E2eDatagram` lacks async live payload-MTU observation (`payload_mtu_watch()`) and cannot be adapted zero-cost to Seam 1 `DatagramLink` (breaking two-plane composability symmetry with `E2eStream`'s `StreamRead`/`StreamWrite`/`IntoStreamHalves` implementations). |
| **Breaking Change?** | `Yes (pre-1.0 minor / major semver — Seam 4 DatagramEndpointHandler::open adds payload_mtu: MtuWatch; 1-parameter migration detailed in Section 2)` — Sub-proposal B (`E2eDatagram::payload_mtu_watch`, `E2eDatagram::into_link`, `E2eDatagramLink`) is strictly additive. |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

> **Sub-Proposal Structure for Clean Review:** This PR is structured into two cleanly coupled yet independently evaluable sub-proposals — **Sub-proposal A** (delivering live application payload-MTU `MtuWatch` directly in `DatagramEndpointHandler::open`) and **Sub-proposal B** (`E2eDatagram::payload_mtu_watch()` + zero-cost `E2eDatagram::into_link(self) -> E2eDatagramLink` implementing `DatagramLink`). Both share the exact same single underlying `MtuSender` / `MtuWatch` updated inside `run_datagram_session`'s existing `apply_effective_mtu` path with zero extra background tasks and unified **application payload** MTU units across every surface.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 4: Endpoints/Transits` (`DatagramEndpointHandler`, `E2eDatagram`) and `Seam 1: Channels` (`DatagramLink`, `E2eDatagramLink`).
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/handler.rs`: `DatagramEndpointHandler` (`L19-L22`).
  - `crates/confluence-core/src/engine/datagram/serve.rs`: `serve_datagram_destination` (`L39-L283`, specifically `L214`, `L256`, `L263-L281`) and `spawn_datagram_bridge` (`L327-L447`, specifically `L361, L377, L381-L396, L408-L421, L442-L444`).
  - `crates/confluence-core/src/engine/datagram/session.rs`: `E2eDatagram` (`L58-L171`), `spawn_datagram_session` (`L221-L264`), `run_datagram_session` (`L267-L1262`, specifically startup sampling `L316-L401`, teardown `L1227-L1261`), `apply_effective_mtu` (`L1278-L1290`, called at `L337, L394, L501, L545, L627, L658, L834, L932, L991`).
  - `crates/confluence-core/src/seam/channel.rs`: `MtuWatch`, `ChannelCaps`, `DatagramLink` (`L596-L624`), `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` (`L626-L654`), `DatagramLinkExt` (`L657-L680`).
  - `crates/confluence-core/src/lib.rs`: crate-root re-exports (`L179-L181`).
  - Contrast with `crates/confluence-core/src/engine/stream/session.rs`: `E2eStream` implements `StreamRead` (`L503`), `StreamWrite` (`L513`), and `IntoStreamHalves` (`L534-L545`).
- **Concrete Failure Mode:**

### Sub-Proposal A: Datagram Destination applications are completely blind to live end-to-end path MTU
1. Core implements the full Spec §6.6 live Datagram Path MTU Agreement protocol (`hop::DG_MTU`, `e2e::DG_MTU`, `e2e::DG_MTU_ACK`, `DestPathMtu`, and Originator's startup authenticated path-minimum advertisement in `session.rs:312-319, 328-401, 652-668`). Inside Destination's `run_datagram_session`, Core accurately tracks the authenticated end-to-end `current_mtu` and `max_payload = current_mtu.saturating_sub(DG_OVERHEAD)`.
2. **However, Core never exposes that live MTU to the Destination endpoint handler:**
   - `DatagramEndpointHandler::open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>>` (`seam/handler.rs:21`) receives only `SessionAuth` (Seam 3B identity and live claims). It receives neither the initial path payload MTU nor any live `MtuWatch`.
   - `serve_datagram_destination` (`serve.rs:263-281`) spawns `E2eDatagram` and immediately traps it inside the private `spawn_datagram_bridge` task.
   - Inside `spawn_datagram_bridge` (`serve.rs:381-395`), whenever the Destination's `app_link` emits a datagram larger than the live end-to-end `max_payload`:
     ```rust
     match e2e_out.send_wait(pkt).await {
         ...
         Err(CoreError::MessageTooLarge(_)) => {
             burst = 0;
             yield_once().await;
         }
         ...
     }
     ```
     Core **silently drops the packet and discards the `max_payload` limit**!
3. **Why this is a hard protocol-correctness failure (PMTUD blackhole):**
   - Destination's own local ingress carrier may have MTU `1500 B`, while Originator `A` or an intermediate Transit `H_i` has a bottleneck MTU of `1232 B` (`max_payload = 1202 B`), or an upstream hop shrinks from `1400 B` to `1200 B` (`max_payload = 1170 B`) mid-session.
   - Core's Spec §6.6 protocol delivers that exact bottleneck MTU to Destination `B` via authenticated `e2e::DG_MTU`, updates `E2eDatagram::max_payload`, and then **discards every Destination packet `> 1170 B` silently** without notifying the Destination app.
   - Destination apps cannot adapt packet sizes, cannot lower virtual interface MTUs, and cannot synthesize ICMP "Fragmentation Needed" / ICMPv6 "Packet Too Big" feedback — creating a permanent **PMTUD blackhole** even though Core already possesses the authoritative live path MTU.

### Sub-Proposal B: `E2eDatagram` lacks async payload-MTU observation and breaks Seam 1 composability symmetry with `E2eStream`
1. **No async MTU observation on `E2eDatagram`:**
   - `E2eDatagram` (`session.rs:58-87`) exposes only synchronous point-in-time atomic getters `mtu(&self) -> u16` and `max_payload(&self) -> usize`.
   - An Originator application (e.g., L3 TUN driver, DTLS/QUIC transport, or adaptive media sender) **cannot await** live payload-MTU shifts driven by `hop::DG_MTU` / `e2e::DG_MTU`. It only discovers an MTU *decrease* reactively after failing sends (`CoreError::MessageTooLarge`), and **cannot discover an MTU recovery/increase at all** without busy-polling `max_payload()` on an external timer!
2. **Broken two-plane composability symmetry (`E2eStream` vs. `E2eDatagram`):**
   - On the Stream Plane, `E2eStream` implements `StreamRead`, `StreamWrite`, and `IntoStreamHalves` (`engine/stream/session.rs:503-545`). Any third-party crate can directly feed an `E2eStream` into Seam 1 wrappers, return `BoxedStream::from_stream(e2e_stream)` from a `StreamTransitHandler` or `StreamEndpointHandler`, or nest a second `ScopeInstance` over an `E2eStream` (`StreamCarrier::Stream = E2eStream`, `accept_stream(e2e_stream)`).
   - On the Datagram Plane, `E2eDatagram` has **no** Seam 1 `DatagramLink` adapter.
   - An outer crate **cannot** cleanly build a `DatagramLink` adapter around `E2eDatagram` using existing public APIs:
     - `DatagramLink::poll_send_ready(&self, cx)` and `DatagramLink::poll_recv(&self, cx)` are **poll-based `&self` methods** (`seam/channel.rs:606, 615`), whereas `E2eDatagram` exposes only `async fn send_wait(&self, PacketBuf)` (consuming `PacketBuf` before waiting for readiness) and `async fn recv(&self)` (not pollable through `&self` without spawning extra bridging tasks + intermediate channels, breaking zero-copy/zero-task composability and adding extra queuing).
     - `DatagramLink::caps()` requires a live `MtuWatch` reflecting live `max_payload` (`path_mtu - 30`), which `E2eDatagram` does not expose today.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// ---------------------------------------------------------------------------
// Sub-Proposal A — crates/confluence-core/src/seam/handler.rs
// (re-exported via `confluence_core::handler::DatagramEndpointHandler`)
// ---------------------------------------------------------------------------

use crate::seam::channel::MtuWatch;

/// Terminal Datagram endpoint handler invoked on Destination `B` strictly after 1.0 RTT confirmation.
pub trait DatagramEndpointHandler: Send + Sync + 'static {
    /// Opens the local datagram target link for an authenticated and confirmed session,
    /// receiving a live [`MtuWatch`] tracking the session's maximum end-to-end
    /// **application payload** size in bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`).
    ///
    /// - **Initial value (provisional until reconciled):** Initialized to
    ///   `min(forwarded_mtu, inbound_mtu).saturating_sub(DG_OVERHEAD)` (`>= 1122`), where
    ///   `forwarded_mtu` originates from the unauthenticated cleartext `ForwardHeader.max_mtu`
    ///   clamped by local `inbound_mtu`. Immediately upon entering steady state, Originator's
    ///   startup authenticated path-minimum `e2e::DG_MTU` reconciles `payload_mtu` to the true
    ///   authenticated end-to-end bottleneck payload MTU, followed by every subsequent local
    ///   or remote live path-MTU change.
    /// - **Lifecycle:** Core's session worker owns the backing [`MtuSender`] exclusively and
    ///   drops it immediately upon entering teardown (strictly before best-effort `DG_CLOSE`
    ///   network sends), or immediately if `open` returns `Err`, times out, or is aborted
    ///   before entering steady state; `payload_mtu.changed().await` resolves to `None`
    ///   promptly in all termination cases.
    fn open(
        &self,
        auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>>;
}

// Coordination with PR-0001 (if PR-0001 lands before or with PR-0008):
// impl<T: DatagramEndpointHandler + ?Sized> DatagramEndpointHandler for Arc<T> {
//     fn open(
//         &self,
//         auth: SessionAuth,
//         payload_mtu: MtuWatch,
//     ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
//         (**self).open(auth, payload_mtu)
//     }
// }

// ---------------------------------------------------------------------------
// Sub-Proposal B — crates/confluence-core/src/engine/datagram/session.rs
// (re-exported at crate root: `confluence_core::{E2eDatagram, E2eDatagramLink}`)
// ---------------------------------------------------------------------------

impl E2eDatagram {
    /// Returns a live [`MtuWatch`] tracking this session's maximum end-to-end
    /// **application payload** size in bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`,
    /// matching [`Self::max_payload`]), pre-synchronized to the current payload MTU at call time.
    ///
    /// - Wakes [`MtuWatch::changed`] whenever the authenticated path payload MTU increases
    ///   or decreases while staying at or above the negotiated floor.
    /// - Resolves [`MtuWatch::changed`] to `None` immediately when the session enters teardown
    ///   (strictly before best-effort `DG_CLOSE` network sends).
    #[must_use]
    pub fn payload_mtu_watch(&self) -> MtuWatch { ... }

    /// Converts this [`E2eDatagram`] handle into a zero-cost Seam 1 [`E2eDatagramLink`]
    /// adapter implementing [`DatagramLink`].
    ///
    /// Shares the exact same underlying session state, queues, `MtuWatch`, and `LinkId`
    /// with zero extra background tasks and zero packet copies. Callers needing both handles
    /// may call `e2e.clone().into_link()`, though a session attached to a `DatagramPort`
    /// should have a single receive consumer.
    #[must_use]
    pub fn into_link(self) -> E2eDatagramLink { ... }
}

/// Zero-cost Seam 1 [`DatagramLink`] adapter over an established [`E2eDatagram`] session.
///
/// Created via [`E2eDatagram::into_link`]. Separates Seam 1 `DatagramLink` / `DatagramLinkExt`
/// semantics (live payload MTU caps, `MtuTooSmall` oversize errors, `LinkId`, `source_tag`)
/// cleanly from Seam 4 [`E2eDatagram`] (`MessageTooLarge` oversize errors, inherent `send`),
/// avoiding any method-resolution collision on `Arc<E2eDatagram>::send`.
#[derive(Clone, Debug)]
pub struct E2eDatagramLink { /* wraps private shared session handle */ }

impl E2eDatagramLink {
    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey { ... }

    /// Cleanly initiates session teardown with [`CoreError::Closed`].
    pub fn close(&self) { ... }
}

impl DatagramLink for E2eDatagramLink {
    /// Returns live capabilities for this E2E datagram session as a Seam 1 link:
    /// - `base_mtu()` = initial negotiated wire path MTU,
    /// - `reliable_underlay()` = `false`,
    /// - `mtu()` / `mtu_watch()` = live maximum **application payload** bytes
    ///   (`path_mtu.saturating_sub(DG_OVERHEAD)`, identical to [`E2eDatagram::payload_mtu_watch`]).
    fn caps(&self) -> ChannelCaps { ... }

    /// Lock-free read of live application payload MTU (`max_payload` clamped to `u16`).
    fn current_mtu(&self) -> u16 { ... }

    /// Polls until the 16-packet outbound session queue has capacity, or returns the terminal error.
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> { ... }

    /// Non-blocking send adhering to the Seam 1 [`DatagramLink::try_send`] contract:
    /// maps oversize payloads (`pkt.len() > max_payload`) to [`CoreError::MtuTooSmall(max as u16)`],
    /// returns [`CoreError::WouldBlock`] when the 16-packet outbound queue is full, and preserves
    /// terminal session errors after close.
    ///
    /// *(Coordination with `PR-0005`: when `PR-0005` updates `DatagramLink::try_send` to return
    /// `Result<(), TrySendError>`, `E2eDatagramLink::try_send` mechanically returns
    /// `Err(TrySendError::new(err, packet))` returning `packet` untouched with zero allocations.)*
    fn try_send(&self, packet: PacketBuf) -> Result<(), CoreError> { ... }

    /// Polls for the next authenticated inbound application datagram, draining any buffered
    /// RX packets in FIFO order before returning the terminal session error on close.
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> { ... }

    /// Stable, domain-separated per-peer 16-byte source tag computed once at session spawn via
    /// `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]`
    /// (isolating flood cookies per outer peer when nesting an inner `ScopeInstance`).
    fn source_tag(&self) -> [u8; 16] { ... }

    /// Stable unique [`LinkId`] allocated once per session and shared across all clones of
    /// [`E2eDatagram`] / [`E2eDatagramLink`] (enabling `DatagramPort` deduplication per Spec §8.2 Rule 4).
    fn link_id(&self) -> LinkId { ... }
}

// In crates/confluence-core/src/lib.rs:
pub use crate::engine::datagram::session::{E2eDatagram, E2eDatagramLink};
```

### Behavioral, Error & Semver Contract

- **Why Option A (Directly Updating `DatagramEndpointHandler::open`) Instead of a Defaulted `open_with_mtu` Method:**
  - Adding a defaulted `open_with_mtu` alongside `open` creates two permanent structural defects:
    1. **Silent combinator bypass:** Every third-party `DatagramEndpointHandler` combinator/decorator (e.g., RBAC wrapper, metrics wrapper, circuit-breaker wrapper) that forwards `open(&self, auth)` without knowing about `open_with_mtu` compiles silently while **dropping `payload_mtu`**, silently reintroducing PMTUD blackholes behind any middleware!
    2. **Permanent zombie method:** Because Core would exclusively call `open_with_mtu`, the original `open` method becomes a zombie trait method never invoked by Core.
  - Because `confluence-core` is pre-1.0 (`0.1.0`), adding `payload_mtu: MtuWatch` directly to `DatagramEndpointHandler::open` guarantees **at compile time** that every leaf handler and every combinator (including `PR-0001`'s `impl<T: DatagramEndpointHandler + ?Sized> DatagramEndpointHandler for Arc<T>`) explicitly handles or forwards `payload_mtu`, with zero zombie methods and a trivial 1-parameter migration (`_payload_mtu: MtuWatch` for handlers that ignore MTU; `self.inner.open(auth, payload_mtu)` for combinators).

- **Why Dedicated `E2eDatagramLink` (`into_link`) Instead of Direct `impl DatagramLink for E2eDatagram`:**
  1. **Avoids `Arc<E2eDatagram>::send` semver break:** Core already provides `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` (`seam/channel.rs:626`) and `impl<L: DatagramLink + ?Sized> DatagramLinkExt for L {}` (`seam/channel.rs:680`), where `DatagramLinkExt::send(&self, PacketBuf) -> impl Future` (`seam/channel.rs:664`) has the **exact same method name** as inherent `E2eDatagram::send(&self, PacketBuf) -> Result<(), CoreError>` (`session.rs:97`). Because Rust resolves trait impls on `Arc<T>` *before* auto-deref inherent methods on `T`, directly implementing `DatagramLink` for `E2eDatagram` would silently/breakingly hijack `arc_e2e.send(pkt)` whenever `DatagramLinkExt` is in scope!
  2. **Clean error/role separation:** `E2eDatagram` exposes Seam 4 application semantics (`MessageTooLarge(usize)` per Spec §6.5), whereas `E2eDatagramLink` exposes Seam 1 link semantics (`MtuTooSmall(u16)`, `DatagramLinkExt`, `LinkId`, `source_tag`) cleanly on its own zero-cost type (`Arc<E2eDatagramLink>` implements `DatagramLink` with zero method collisions).
  3. **Seamless `PR-0005` compatibility:** When `PR-0005` (`DatagramLink::try_send -> Result<(), TrySendError>`) lands, `E2eDatagramLink::try_send` returns `Result<(), TrySendError>` returning `packet` untouched on `WouldBlock`, `MtuTooSmall(max as u16)`, or terminal error with zero allocations—regardless of whether `PR-0005` or `PR-0008` lands first.

- **Unified Application-Payload `MtuWatch` Units (Eliminating the Off-by-30 B Footgun):**
  - Every `MtuWatch` exposed by this PR tracks **live application payload MTU** (`path_mtu.saturating_sub(DG_OVERHEAD)`, e.g. `1202 B`):
    - Originator: `E2eDatagram::payload_mtu_watch(&self) -> MtuWatch` (pre-synchronized via `watch.sample()` before returning).
    - Destination: `DatagramEndpointHandler::open(&self, auth: SessionAuth, payload_mtu: MtuWatch)`.
    - Seam 1 Adapter: `E2eDatagramLink::caps().mtu_watch()`, `caps().mtu()`, and `current_mtu()` (with `caps().base_mtu()` = initial negotiated wire path MTU, preserving `ChannelCaps`'s base-vs-effective invariant at `seam/channel.rs:251-299`).
  - Callers needing raw wire MTU continue using `E2eDatagram::mtu(&self) -> u16`. Zero off-by-30 B unit mismatch is possible between `payload_mtu_watch()`, `max_payload()`, `DatagramEndpointHandler::open`, and `E2eDatagramLink::caps()`.

- **Tightened Custom Poll-Queue & `MtuSender` Concurrency Invariants:**
  1. **Wake-All Discipline (Zero Lost Wakeups Under Cancelled Waiters):**
     - Internal bounded `TX` (`cap = 16`) and `RX` (`cap = 16`) queues store `VecDeque<PacketBuf>` and `Vec<Waker>` (deduplicated via `Waker::will_wake` on registration so repeated re-polls by the same task never grow the waiter list) inside a leaf `Mutex`.
     - **Every** RX push, TX pop, or close **wakes ALL registered waiters** on the relevant queue (never wake-one). If task A and task B both register on `poll_send_ready` (or `poll_recv`) and task A is cancelled/dropped before consuming the slot/packet, task B is still guaranteed to wake and make progress without deadlocking.
  2. **Zero-Alloc Stack-Batched Wake-Outside-Lock (No `mem::take` Reallocation):**
     - Wakers are **never** woken while holding the queue mutex, AND the internal `Vec<Waker>` is **never** freed via `core::mem::take` (which would force a fresh heap allocation on the next waiter push!). Instead, the wakeup helper drains `st.waiters` in a loop into a stack-allocated `[Option<Waker>; 8]` batch, releases the lock, wakes the batch, and repeats until empty—retaining `Vec<Waker>`'s capacity permanently for strictly **0 steady-state heap allocations** and zero `unsafe`.
  3. **Spec §6.5 Pre-Wait AND Post-Wait `max_payload` Checks in `E2eDatagram::send_wait`:**
     - `E2eDatagram::send_wait(&self, pkt: PacketBuf)` checks `let max = self.max_payload(); if pkt.len() > max { return Err(CoreError::MessageTooLarge(max)); }` **before** waiting for TX queue capacity (failing immediately even when the 16-packet TX queue is full!), awaits `poll_tx_ready`, and **re-checks `max_payload`** after waking before atomically enqueuing (re-looping cleanly if a racing sender filled the slot in the TOCTOU window, and re-checking `max_payload` after every wakeup).
  4. **RX FIFO Draining on Close & First-Error Precedence (`close_with_error` vs. Last-Clone Drop):**
     - **RX FIFO drain before error:** When the worker closes the RX queue on teardown, any already-enqueued authenticated packets in the 16-packet RX `VecDeque` **MUST** still be yielded in FIFO order by both `E2eDatagram::recv()` and `E2eDatagramLink::poll_recv()` before returning `Err(terminal_err)` (matching `async_channel`'s existing semantics and `serve.rs:408-421`'s clean-close drain).
     - **First-error precedence over last-clone drop:** All clones of `E2eDatagram` and `E2eDatagramLink` share one internal RAII handle guard (`Arc<HandleGuard>`). Dropping the final application handle across ALL clones calls `close_with_error(CoreError::Closed)`. Because `close_with_error` latches strictly the **first** error (`send_if_modified`: `if slot.is_none() { *slot = Some(err); true } else { false }`), calling `e2e.close_with_error(fatal_err)` (e.g., `serve.rs:361, 377`) followed immediately by dropping the last handle (`serve.rs:442-444`) ALWAYS preserves `fatal_err` for authenticated `e2e::DG_CLOSE(fatal_err)` propagation—never overwritten by `CoreError::Closed`!
  5. **Immediate `drop(wire_mtu_tx)` Strictly Before Best-Effort `DG_CLOSE` Sends & Provisional Initial MTU:**
     - `run_datagram_session` is the **sole owner** of `wire_mtu_tx: MtuSender`.
     - In `apply_effective_mtu` (`session.rs:1278-1290`), Core stores `current_mtu` and `max_payload` (`Ordering::Release`) **before** calling `wire_mtu_tx.set(mtu)`, so any task waking from `changed().await` immediately observes updated `e2e.mtu()` and `e2e.max_payload()`.
     - On Destination (`serve.rs`), Core creates `(wire_mtu_tx, wire_mtu_watch) = MtuWatch::channel(forwarded_mtu.min(inbound_mtu))` prior to invoking `handler.open(lease.session_auth(), wire_mtu_watch.with_overhead(DG_OVERHEAD as u16))`. As documented in rustdoc, that initial value is **provisional** (reflecting cleartext `forwarded_mtu` clamped by local `inbound_mtu`) until reconciled by Originator's startup authenticated `e2e::DG_MTU` (`session.rs:312-319, 652-668`). If `handler.open` fails, times out, or is aborted before `spawn_datagram_session`, `wire_mtu_tx` drops immediately (`changed() -> None`).
     - Upon worker teardown right at `session.rs:1227-1230`, `run_datagram_session` performs:
       ```rust
       closed_tx.send(Some(terminal_reason.clone()));
       tx_queue.close();
       rx_queue.close();
       drop(wire_mtu_tx); // strictly BEFORE best-effort 50 ms e2e/hop DG_CLOSE sends!
       ```
       guaranteeing every `MtuWatch` observer terminates with `None` immediately without blocking on up to `(N + 1) × 50 ms` of best-effort close-frame I/O (`session.rs:1234-1254`).
     - Destination's bridge (`serve.rs:389-394`) retains its Spec §6.3 Step 5 `Err(CoreError::MessageTooLarge(_))` drop-and-yield safeguard so transient packets already in flight during an asynchronous MTU shrink never tear down the session.
  6. **Domain-Separated BLAKE3 `source_tag()`:**
     - Computed once at session spawn using `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]` (following Core's Spec §4.1–4.2 domain-separated KDF convention—never raw unkeyed `blake3::hash`). Stable across cookie retries from the same outer peer, isolated across distinct peers, purely local (never on the wire), and zero-allocation on `source_tag()`.
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):**
  - Unchanged — zero new `CoreError` variants.
  - `E2eDatagram::send` / `send_wait` continue returning `CoreError::MessageTooLarge(max_payload)` (`FailureClass::LocalInvalid`, `is_retryable() == false`) verbatim per Spec §6.5.
  - `E2eDatagramLink::try_send` maps oversize packets to `CoreError::MtuTooSmall(u16::try_from(max).unwrap_or(u16::MAX))` (`FailureClass::PathFailure`, `is_retryable() == false`) so Seam 1 consumers and nested `ScopeInstance` engines react via Spec §6.6 `clamp_seen` + `DG_MTU` reassertion rather than treating an oversize packet as a fatal link death.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - `DatagramEndpointHandler` remains 100% dyn-compatible (`Arc<dyn DatagramEndpointHandler>`).
  - `E2eDatagramLink` is `Clone + Debug + Send + Sync + 'static`, so `Arc<E2eDatagramLink>` satisfies `DatagramLink` automatically via `seam/channel.rs:626` with zero method collisions.
  - Zero feature-gating changes (`serde` unaffected).
- **Semver & Breaking-Change Discipline:**
  - `confluence-core` is pre-1.0 (`0.1.0`). Sub-proposal A's signature update on `DatagramEndpointHandler::open` is a localized 1-parameter change strictly on Datagram endpoint implementors:
    - Leaf handlers ignoring MTU: change `fn open(&self, auth: SessionAuth)` -> `fn open(&self, auth: SessionAuth, _payload_mtu: MtuWatch)`.
    - Combinators / decorators: forward `self.inner.open(auth, payload_mtu)` (enforced at compile time).
  - Sub-proposal B (`E2eDatagram::payload_mtu_watch`, `E2eDatagram::into_link`, `E2eDatagramLink`) is 100% additive with zero method collisions on `E2eDatagram` or `Arc<E2eDatagram>`.

---

## 3. Generality Test

1. **Archetype 1 — Virtual L3 / IP Tunnel Endpoint & Client Adapter (uses Sub-proposal A + Sub-proposal B `payload_mtu_watch`):**
   - *Use case:* A third-party virtual-L3 TUN/TAP edge adapter carrying IPv4/IPv6 packets over Confluence's Datagram Plane without in-core fragmentation (Invariant #2).
   - *How it uses the exact proposed API:*
     - On **Destination `B`**, implements `DatagramEndpointHandler::open(&self, auth, mut payload_mtu)` to initialize the peer route's IP MTU from `payload_mtu.sample()` and await `payload_mtu.changed().await`. Whenever Originator's startup `e2e::DG_MTU` reconciles an upstream bottleneck or a mid-session hop shrinks/recovers, the L3 adapter immediately updates the peer's virtual MTU and synthesizes RFC 1191 / RFC 8201 ICMP `Fragmentation Needed` / ICMPv6 `Packet Too Big` responses with the exact live `payload_mtu` instead of suffering silent bridge drops.
     - On **Originator `A`**, calls `let mut payload_mtu = e2e.payload_mtu_watch();` to adjust the local TUN MTU upward and downward reactively in real time using identical payload-byte units.
2. **Archetype 2 — Embedded Adaptive Media / QUIC-over-Datagram Endpoint (uses Sub-proposal A + Sub-proposal B `payload_mtu_watch`):**
   - *Use case:* A real-time audio/video RTP server or embedded QUIC/DTLS server published as a Datagram Endpoint that dynamically sizes outgoing datagram frames (e.g., QUIC `max_udp_payload_size` / RTP packetization ceiling) to maximize throughput without hitting fragmentation or drops.
   - *How it uses the exact proposed API:* Implements `DatagramEndpointHandler::open(&self, auth, payload_mtu)` to feed `payload_mtu.with_overhead(app_header_len)` directly into its packetizer, shrinking packet size immediately when Core's `e2e::DG_MTU` reports a narrower bottleneck, growing back up when the bottleneck recovers, and exiting cleanly as soon as `payload_mtu.changed().await` returns `None`.
3. **Archetype 3 — Recursive / Nested Overlay Carrier & Composable Seam 1 Datagram Wrapper (uses Sub-proposal B `E2eDatagram::into_link` / `E2eDatagramLink`):**
   - *Use case:* (a) A multi-tenant overlay crate running an inner `ScopeInstance` (separate unlinkable `ScopeKid` and trust boundary) over an outer `E2eDatagram` session (`DatagramCarrier::Link = E2eDatagramLink`, `Node::attach_datagram(e2e.into_link())`), (b) a Seam 1 Datagram wrapper (e.g., forward-error-correction, compression, or explicit out-of-core fragmentation/reassembly adapter generic over `L: DatagramLink`) applied uniformly to both raw UDP links and established `E2eDatagramLink` sessions, or (c) a `DatagramTransitHandler` chaining an admitted transit circuit onto a pre-established `E2eDatagram` backbone link (`Ok(Arc::new(e2e.into_link()))`).
   - *How it uses the exact proposed API:* Calls `e2e.into_link()` and passes `E2eDatagramLink` directly wherever `L: DatagramLink` or `Arc<dyn DatagramLink>` is expected. Core's live `ChannelCaps` automatically exports payload MTU (`path_mtu - 30`) and propagates outer path-MTU shifts into the inner wrapper/scope with zero intermediate bridge tasks and zero extra `PacketBuf` copies!

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque payloads & revocable leases):* Preserved; Core never inspects application or IP/ICMP headers — it surfaces only the numeric `MtuWatch` payload ceiling so outer L3/app adapters implement their own framing/ICMP logic.
  - *Invariant 2 (Strict plane separation & zero steady-state fragmentation):* Preserved and **strengthened** — because Core never fragments application datagrams, honest live payload-MTU delivery to both Originator AND Destination is essential for fragmentation-free operation, and `E2eDatagram::into_link() -> E2eDatagramLink` restores exact two-plane composability symmetry with `E2eStream: IntoStreamHalves`.
  - *Invariant 3 (Pure, composable, locally private channels):* Preserved; `E2eDatagramLink` presents the exact Seam 1 contract (`ChannelCaps`, `MtuWatch`, `LinkId`, `source_tag`, `MtuTooSmall`, `WouldBlock`) without leaking internal session state.
  - *Invariant 7 (Replay-safe 1.0 RTT deferred open):* Preserved; `DatagramEndpointHandler::open(auth, payload_mtu)` executes at the exact same post-confirmation point (`serve.rs:214`) bounded by `SETUP_TIMEOUT`, `lease.cancelled()`, and shutdown, and drops `wire_mtu_tx` immediately on abort.
  - *Invariant 8 (Symmetric fail-closed auth & host sovereignty):* Preserved; `SessionAuth` remains strictly Seam 3B (untouched), `TrafficGate` continues gating strictly on `DATA`, and revocation/expiry immediately terminates the session and drops `wire_mtu_tx` (`changed() -> None`).
  - *Invariant 9 (Honest path & MTU failure surfacing):* **Directly fulfilled** on the Destination side, where previously Core hid live `e2e::DG_MTU` updates behind a silent-drop bridge, and protected against silent middleware bypass at compile time via Option A.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  - Zero L3/L4 parsing, ICMP generation, fragmentation/reassembly, multiplexing, or QoS algorithms enter Core.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`). Secret key material (`SessionKeys`, `DatagramTx`, `DatagramRx`, `Credential`) remains untouched and zeroized on drop.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - Uses exclusively Core's runtime-independent `MtuWatch` / `Watch` primitives and standard `Mutex` + `VecDeque` + stack-batched `Waker` wakeups. Zero concrete executor or OS timer dependencies.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - **Zero-allocation steady-state hot path preserved:**
    - `E2eDatagram::send`, `E2eDatagramLink::try_send`, `poll_recv`, and `E2eDatagram::recv` perform **zero per-packet heap allocations**: `PacketBuf` moves in place through the bounded 16-packet `VecDeque`, seals in place (`9 B` E2E + `5 B` hop header in `64 B` headroom, `16 B` tag in `64 B` tailroom), and waiter wakeups drain into a stack-allocated `[Option<Waker>; 8]` batch without reallocating `Vec<Waker>` (`no mem::take`!).
    - Stacking an inner `ScopeInstance` over an outer `E2eDatagramLink` consumes `14 + 14 = 28 B <= 64 B` headroom and `16 + 16 = 32 B <= 64 B` tailroom — executing end-to-end with **zero heap allocations** across both layers!
    - `MtuSender::set(mtu)` executes only on rare `apply_effective_mtu` control events (never per data packet).
    - `E2eDatagramLink::current_mtu()` performs a single lock-free `AtomicUsize::load(Ordering::Acquire)`.
    - `E2eDatagramLink::source_tag()` returns a precomputed `[u8; 16]` copy (derived once at spawn via `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]`).
  - **Lock hierarchy & deadlock safety:**
    - Internal TX and RX queue mutexes are leaf locks acquired individually, never nested with each other, with `Watch`'s mutex, or with `ScopeCore` / `PublishRegistry` locks, and never held across `.await` or `Waker::wake()`.
    - `Watch::send` (`runtime/sync.rs:221-232`) already notifies waiters strictly outside its internal mutex.
  - **Graceful shutdown & draining:**
    - `serve_datagram_destination` still acquires `BridgeGuard` before spawning the worker and drops `app_link` strictly before releasing `BridgeGuard`; `wire_mtu_tx` is dropped explicitly at `session.rs:1227-1230` strictly before best-effort `DG_CLOSE` network sends so Destination and Originator `MtuWatch` observer tasks terminate promptly without leaking.
  - **Safe logging:** Unchanged; no raw credentials, keys, or untrusted error strings logged.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  - **100% byte-for-byte v1 wire-compatible.** Zero changes to `DG_DATA`, `e2e::DG_MTU`, `e2e::DG_MTU_ACK`, `e2e::DG_CLOSE`, opcodes, crypto, or transcripts.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** `DatagramEndpointHandler::open` (`confluence_core::handler`), `E2eDatagram::payload_mtu_watch`, `E2eDatagram::into_link`, and `E2eDatagramLink` (`confluence_core`, implementing `confluence_core::channel::DatagramLink`) are ordinary public exports under default Cargo features.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` symbols, zero private side-channels, zero consumer-specific special-casing, and zero dependency on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** Rustdoc explicitly documents: (1) unified application-payload-MTU units across `payload_mtu_watch()`, `DatagramEndpointHandler::open`, and `E2eDatagramLink::caps()`, (2) provisional initial `forwarded_mtu` reconciliation on Destination until Originator's startup `e2e::DG_MTU`, (3) immediate `None` termination on teardown before best-effort `DG_CLOSE`, (4) `MessageTooLarge` vs. `MtuTooSmall` semantics on `E2eDatagram` vs. `E2eDatagramLink`, and (5) single-reader guidance when attaching `E2eDatagramLink` to a `DatagramPort`.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Out-of-Core Probing or In-Band Application MTU Signaling Between Originator and Destination (for Sub-proposal A):**
   - *Attempted design:* Originator reads `e2e.max_payload()` and sends custom application-level control datagrams to Destination announcing the path MTU, or Destination runs its own RFC 8899 DPLPMTUD probe loop inside the datagram payload.
   - *Concrete failure (composability & protocol correctness):*
     1. Violates opaque payload composition: forces **every** application protocol published over a Datagram Endpoint (raw L3 IP packets, raw UDP port forwarding, existing DTLS/QUIC/RTP protocols) to invent a custom mux header inside the application payload—breaking wire compatibility with unmodified UDP/IP peers!
     2. Even for custom protocols, Originator itself has **no async `payload_mtu_watch()`** today (Sub-proposal B), so Originator cannot learn of MTU increases without timer polling, and duplicating Core's already-authenticated, epoch-ordered, reliably-retried Spec §6.6 `e2e::DG_MTU` protocol at the application layer wastes bandwidth and introduces divergence between Core's bridge enforcement ceiling and the application's stale probe estimate.
2. **Workaround B — Reading Destination's Local Carrier `MtuWatch` Directly Inside `DatagramEndpointHandler` (for Sub-proposal A):**
   - *Attempted design:* Share the Destination host's inbound UDP carrier `MtuWatch` with the `DatagramEndpointHandler`.
   - *Concrete failure (protocol correctness):* A multi-hop path's bottleneck MTU can lie on **Originator's first hop** or **any intermediate Transit hop `H_i`**, which is strictly invisible to Destination's local ingress carrier! Only Core's `DestPathMtu` (`min(origin_path_mtu, local_mtu)` updated by authenticated `e2e::DG_MTU`) knows the true end-to-end path MTU. Moreover, on a multi-link/multi-peer Destination, `DatagramEndpointHandler::open` does not even know which ingress `DatagramLink` carried the session.
3. **Workaround C — Outer Newtype `struct OuterE2eLink(E2eDatagram)` Implementing `DatagramLink` (for Sub-proposal B):**
   - *Attempted design:* Wrap `E2eDatagram` in an outer-crate struct implementing `DatagramLink` using `E2eDatagram`'s existing public methods (`send`, `send_wait`, `recv`, `mtu`, `max_payload`).
   - *Concrete failure (composability, correctness & zero-copy/zero-task purity):*
     1. **`poll_send_ready(&self, cx)` is impossible without breaking backpressure or spawning bridge tasks:** `E2eDatagram::send_wait(&self, pkt)` consumes a `PacketBuf` before waiting for TX queue capacity; there is **no** public readiness query taking `&self` without a packet. An outer wrapper must either always return `Poll::Ready(Ok(()))` (causing tight spin loops on `WouldBlock` inside Core's `send_reliable_until`!) or spawn an extra background pump task + shadow bounded channel (doubling latency, breaking drop-on-last-clone semantics, and leaking tasks if not manually torn down).
     2. **`poll_recv(&self, cx)` is impossible without an extra pump task + shadow channel:** `E2eDatagram::recv(&self)` returns a fresh `Future` each call that cannot be polled cleanly through `&self` across callers without a background forwarding task and extra channel buffer.
     3. **`caps().mtu_watch()` cannot be live:** Without `payload_mtu_watch()`, an outer wrapper can only export `ChannelCaps::fixed(e2e.max_payload() as u16, false)` (never propagating live MTU drops or recoveries!) or spawn a polling timer loop calling `e2e.max_payload()` repeatedly—breaking Core's zero-task `MtuWatch` contract (`docs/core-spec.md §9.1`).

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/`):**
  - **Sub-proposal A — Provisional initial MTU & startup `e2e::DG_MTU` reconciliation:** Multi-hop Datagram test (`A -> H -> B`) where `A -> H` or `H -> B` has a smaller MTU (`1232`) than `B`'s local link (`1500`), including a case where cleartext `forwarded_mtu` differs from authenticated `SETUP_OK` reverse-MTU; verify Destination's `DatagramEndpointHandler::open(auth, payload_mtu)` reconciles to `1202` (`1232 - 30`) upon Originator's startup `e2e::DG_MTU` and receives immediate live updates when an upstream leg shifts (`1232 -> 1180 -> 1300`, waking with `1150` then `1270`).
  - **Sub-proposal A — Immediate `None` termination strictly before `DG_CLOSE` I/O:** Verify `payload_mtu.changed().await` resolves to `None` **immediately** upon session termination (even when the carrier blocks `DG_CLOSE` sends for the full `50 ms` best-effort window!), as well as when (a) session closes cleanly, (b) session is revoked or expires, (c) path drops below floor (`MtuTooSmall`), and (d) `open` fails / times out / is cancelled by shutdown before steady state.
  - **Sub-proposal B — `E2eDatagram::payload_mtu_watch()`:** Verify `e2e.payload_mtu_watch()` starts synchronized at `e2e.max_payload() as u16` (application payload bytes, NOT wire bytes), wakes on both decreases and increases (origin local, transit hop, and destination local shifts), ensures `e2e.mtu()` / `e2e.max_payload()` are already updated upon wakeup, and returns `None` immediately on session teardown.
  - **Sub-proposal B — `E2eDatagram::into_link()` / `E2eDatagramLink`:**
    - Verify `caps().mtu() == e2e.max_payload() as u16`, `caps().base_mtu() == initial_wire_mtu`, `caps().reliable_underlay() == false`, `current_mtu() == caps().mtu()`, and `caps().mtu_watch()` matches `e2e.payload_mtu_watch()` in payload bytes.
    - Verify zero method collision on `Arc<E2eDatagram>::send` with `DatagramLinkExt` in scope (compile-time regression test!).
    - Verify `try_send` returns `Err(CoreError::MtuTooSmall(max as u16))` (or `TrySendError` once `PR-0005` lands) for oversized packets while `E2eDatagram::send` returns `Err(CoreError::MessageTooLarge(max))`, `Err(CoreError::WouldBlock)` when the 16-packet TX queue is full, and `poll_send_ready` wakes cleanly once the worker drains packets.
    - Verify `source_tag()` equals `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]` (distinct across distinct peers, stable across clones).
    - Verify all clones of `E2eDatagram` / `E2eDatagramLink` from the same session share an identical `LinkId` (distinct across sessions), and dropping the last handle across both types triggers clean teardown + `PathOutcome::Closed`.
    - **Nested Confluence-over-Confluence Datagram test:** Run an inner `ScopeInstance` Datagram session directly over an outer `E2eDatagramLink` (`1500 B` outer wire -> `1470 B` inner wire -> `1440 B` inner payload), shrink outer MTU to `1300 B`, and verify inner `max_payload` automatically shrinks to `1240 B` via live `MtuWatch` + Spec §6.6 `e2e::DG_MTU` with zero dropped links!
- **Custom Poll-Queue Correctness, Zero-Alloc & Concurrency Tests:**
  - **Multi-waiter cancelled-waiter tests (TX & RX):** Register 3+ concurrent waiters on `poll_send_ready` (and separately on `poll_recv`) — including > 8 waiters exercising multi-batch `[Option<Waker>; 8]` draining! — drop/cancel the first waiter(s) without polling after TX pop / RX push / close, and verify all remaining waiters still wake cleanly with zero lost wakeups or deadlocks.
  - **Saturated TX queue `send_wait` pre-wait & post-wait `max_payload` tests:**
    1. Fill the 16-packet TX queue completely; call `e2e.send_wait(oversized_pkt)` and verify it fails **immediately** with `Err(CoreError::MessageTooLarge(max))` without awaiting a TX slot.
    2. Fill the 16-packet TX queue completely; start `e2e.send_wait(valid_pkt)` so it blocks awaiting TX capacity; shrink live path MTU below `valid_pkt.len()`; drain one TX slot and verify `send_wait` wakes, re-checks `max_payload`, and returns `Err(CoreError::MessageTooLarge(new_max))` without transmitting `valid_pkt`!
  - **RX FIFO drain on close:** Enqueue 3 authenticated inbound datagrams into the RX queue, terminate the session with a non-clean error (e.g., `Revoked`), and verify `recv()` / `poll_recv()` deliver all 3 buffered packets in exact FIFO order BEFORE returning `Err(CoreError::Revoked)`.
  - **`close_with_error` first-error precedence over last-clone drop:** Call `e2e.close_with_error(CoreError::TargetRefused)` and immediately drop the final `E2eDatagram` / `E2eDatagramLink` handle; verify the peer receives authenticated `e2e::DG_CLOSE(TargetRefused)` (NOT overwritten by `CoreError::Closed`!).
  - **Zero heap allocations (`#[global_allocator]` counting harness):** Prove **0 heap allocations** on steady-state `E2eDatagram::send`, `E2eDatagramLink::try_send`, `poll_send_ready` + wakeup (repeated cycles proving no `Vec<Waker>` `mem::take` reallocation!), `poll_recv`, and nested `PacketBuf` sealing (`14 + 14 <= 64 B` headroom, `16 + 16 <= 64 B` tailroom).
  - **Shutdown drain:** Verify concurrent `send_wait` + `poll_send_ready` + `close()` / `begin_shutdown()` under `TestSpawner` leave `scope.is_drained() == true`.
- **v1 Wire-Compatibility Verification:**
  - All existing v1 wire-format, live-MTU, and conformance integration tests in `crates/confluence-core/tests/` pass unmodified (updating internal test `DatagramEndpointHandler::open` impls mechanically with `_payload_mtu: MtuWatch`).
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.4 `DatagramEndpointHandler::open(auth, payload_mtu)`, `E2eDatagram::payload_mtu_watch()`, `E2eDatagram::into_link()` / `E2eDatagramLink`, and §8 constraints #19 and #21).
  - [x] Update `docs/core-spec.md` §9.1 item 4 (`DatagramEndpointHandler::open(auth, payload_mtu)` and `E2eDatagramLink` Seam 1 symmetry note).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

### Round 1 (Historical Record)
- **Review Round:** `1`
- **Reviewer Verdict:** `REVISE`
- **Summary of Round-1 Findings Addressed in Round 2:**
  1. Replaced direct `impl DatagramLink for E2eDatagram` with a zero-cost dedicated Seam 1 adapter `E2eDatagramLink` (`Clone + Debug + Send + Sync + 'static`, `impl DatagramLink for E2eDatagramLink`) constructed via `E2eDatagram::into_link(self) -> E2eDatagramLink`, eliminating the `Arc<E2eDatagram>::send` semver collision with `DatagramLinkExt::send` and cleanly separating `MessageTooLarge` vs. `MtuTooSmall` (with explicit `PR-0005` `TrySendError` coordination).
  2. Replaced wire-MTU `E2eDatagram::mtu_watch()` with application-payload `E2eDatagram::payload_mtu_watch(&self) -> MtuWatch`, unifying payload-byte units across Originator, Destination, and `E2eDatagramLink::caps().mtu_watch()`.
  3. Adopted Option A for Sub-proposal A — updating `DatagramEndpointHandler::open(&self, auth: SessionAuth, payload_mtu: MtuWatch)` directly (marked breaking with 1-parameter migration guidance and `PR-0001` coordination) to eliminate silent combinator bypass and zombie `open()` methods at compile time.
  4. Tightened custom poll-queue and `MtuSender` invariants: (a) wake-all on RX push / TX pop / close + multi-waiter cancelled-waiter tests, (b) stack-batched `[Option<Waker>; 8]` zero-alloc wake-outside-lock (no `mem::take` realloc), (c) pre-wait and post-wait `max_payload` checks in `E2eDatagram::send_wait` tested on a saturated TX queue, (d) FIFO draining of buffered RX packets before `Err(terminal_err)` on close + `close_with_error` first-error precedence over last-clone drop, (e) explicit `drop(wire_mtu_tx)` right at `session.rs:1227-1230` strictly before best-effort `DG_CLOSE` sends + provisional `forwarded_mtu` rustdoc note, and (f) domain-separated `blake3::derive_key("confluence-v1-e2e-source-tag", peer.as_bytes())[..16]` for `source_tag()`.

### Round 2 (Final)
- **Review Round:** `2`
- **Reviewer Verdict:** `APPROVE` *(Sub-Proposals A & B: `APPROVE`; 6/6 `PASS`)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0008-datagram-mtu-feedback-and-e2e-symmetry.md.`

### Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Sub-Proposal A (Destination PMTUD blackhole in `serve.rs` silently dropping `MessageTooLarge`) and Sub-Proposal B (missing async `E2eDatagram` MTU watch and Seam 1 `DatagramLink` symmetry with `E2eStream`) clearly verified. |
| 2 | Minimal Public API Diff | `PASS` | Option A (`DatagramEndpointHandler::open(&self, auth, payload_mtu: MtuWatch)`), `E2eDatagram::payload_mtu_watch()`, and dedicated zero-cost `E2eDatagramLink` via `E2eDatagram::into_link()` eliminate method collisions (`Arc<E2eDatagram>::send`), unify payload-byte MTU units, and cleanly separate `MessageTooLarge` vs. `MtuTooSmall` (with `PR-0005` and `PR-0001` coordination). |
| 3 | Generality Test | `PASS` | Independent consumer-agnostic archetypes across TUN/PMTUD destinations, adaptive senders, and nested Confluence-over-Confluence datagram links solidly substantiated. |
| 4 | Core Invariant & Spec Audit | `PASS` | All Round-1 concurrency, zero-alloc, and protocol invariants verified: multi-waiter wake-all with stack-batched draining, pre-/post-wait `max_payload` checks in `send_wait`, FIFO RX drain before terminal error, `close_with_error` precedence, early `drop(wire_mtu_tx)` before `DG_CLOSE` I/O, and domain-separated `source_tag()`. |
| 5 | Zero-Privilege Check | `PASS` | Standard Seam 1 / Seam 4 public APIs with provisional `forwarded_mtu` and payload-byte semantics documented directly in rustdoc; zero hidden hooks. |
| 6 | Why Not an Outer Crate | `PASS` | Workarounds A–C rigorously refuted; Verification Plan thoroughly covers PMTUD reconciliation, nested links, multi-waiter cancellation, saturated TX queues, and 0-alloc hot paths. |

### Required Revisions / Rejection Rationale

- None — approved as written (Sub-Proposals A & B `APPROVE`; 6/6 `PASS`).
- **Non-blocking implementation guardrails:**
  1. Preserve `close_with_error` lock/signal ordering carefully so the first terminal error is recorded under lock before waking/signaling shutdown and cannot be overwritten by last-clone drop.
  2. Keep `wake_all` strictly bounded and stack-batched (e.g., fixed `[Option<Waker>; 8]` batches outside the lock) with zero `Vec` reallocation in steady state.
  3. Ensure `drop(wire_mtu_tx)` happens immediately on all `serve.rs` abort/timeout/shutdown paths (not only steady-state teardown) so `payload_mtu.changed().await` never hangs on `open` failure.
  4. Store `peer: PublicKey` inline on `E2eDatagramLink` (or equivalent non-`Arc`-deref storage) if exposing `const fn E2eDatagramLink::peer(&self) -> PublicKey`.

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/seam/handler.rs`, `src/engine/datagram/{serve,session}.rs`, `src/lib.rs`, `tests/{conformance_datagram,primitives}.rs` — `DatagramEndpointHandler::open(auth, payload_mtu)`, `E2eDatagram::payload_mtu_watch()`, `E2eDatagram::into_link()` / `E2eDatagramLink`, zero-alloc bounded poll queue, PMTUD & nested-link conformance tests).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
