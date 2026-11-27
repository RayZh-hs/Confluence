# PR-0001: Add Blanket `Arc<T>` Implementations Across All Four Extension Seams

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0001` |
| **Title** | `Add blanket Arc<T> implementations across all four extension seams` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Seams 1–4: missing blanket impl<T: Trait + ?Sized> Trait for Arc<T> on Seam 1 carriers/listeners (StreamCarrier, StreamListener, DatagramCarrier, DatagramListener) and Seams 2/3/4 dyn-compatible traits (PathSource, CredentialProvider, Authorizer, TrafficGate, StreamEndpointHandler, DatagramEndpointHandler, StreamTransitHandler, DatagramTransitHandler)` |
| **Breaking Change?** | `No (additive)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below must stand completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** `Seam 1: Channels | Seam 2: Path Selection | Seam 3A: CredentialProvider | Seam 3B: Authorizer/TrafficGate | Seam 4: Endpoints/Transits`
- **Affected Core Surface:**
  - `crates/confluence-core/src/seam/channel.rs`: `StreamCarrier` (L546–558), `StreamListener` (L561–567), `DatagramCarrier` (L683–695), `DatagramListener` (L698–704) — contrasted with existing `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` (L626–654).
  - `crates/confluence-core/src/seam/path.rs`: `PathSource` (L100–111).
  - `crates/confluence-core/src/seam/auth.rs`: `CredentialProvider` (L57–63), `TrafficGate` (L234–240), `Authorizer` (L470–478).
  - `crates/confluence-core/src/seam/handler.rs`: `StreamEndpointHandler` (L13–16), `DatagramEndpointHandler` (L19–22), `StreamTransitHandler` (L25–35), `DatagramTransitHandler` (L40–50), and `StaticTransit<C>` / `DynamicTransit<C>` (L53–154).
  - `crates/confluence-core/src/host/scope.rs`: `ScopeBuilder::with_{authorizer,credentials,path_source}` (L64–81), `ScopeInstance::register_{stream,datagram}_carrier` (L218–235), `ScopeInstance::publish_*` (L244–302), `ScopeInstance::serve_{stream,datagram}_listener` (L443–465).
  - `crates/confluence-core/src/host/node.rs`: `Node::serve_{stream,datagram}_listener` (L341–363).
- **Concrete Failure Mode:**
  Every one of the twelve traits above requires `Send + Sync + 'static` and exposes only `&self` methods (never `&mut self` or by-value `self`). Yet Core currently provides a blanket `Arc<T>` implementation **only** for `DatagramLink` (`seam/channel.rs:626`) and `SessionGuard` (`seam/auth.rs:248`, via `impl<T: Send + Sync + 'static> SessionGuard for T`). Because `std::sync::Arc` is foreign and not `#[fundamental]`, Rust's orphan rule (`E0117`) makes it **impossible** for any outer crate to implement any `confluence-core` trait for `Arc<T>`—even when `T` is a local type in that outer crate. This creates three concrete architectural walls:

  1. **Seam 1 ownership & sharing wall (`StreamCarrier`, `DatagramCarrier`, `StreamListener`, `DatagramListener`):**
     - `ScopeInstance::register_stream_carrier<C: StreamCarrier>(&self, name: &str, carrier: C)` and `register_datagram_carrier<C: DatagramCarrier>(&self, name: &str, carrier: C)` move `carrier` **by value** into `PublishRegistry` (`trust/registry.rs:129–162`), while `StaticTransit::new(carrier: Arc<C>, locator)` and `DynamicTransit::new(carrier: Arc<C>)` (`seam/handler.rs:61, 117`) take `Arc<C>`.
     - Likewise, `ScopeInstance::serve_stream_listener<L: StreamListener>(&self, listener: L)`, `Node::serve_stream_listener`, `ScopeInstance::serve_datagram_listener<L: DatagramListener>(&self, listener: L)`, and `Node::serve_datagram_listener` consume `listener` **by value** (`host/scope.rs:443–465`, `host/node.rs:341–363`).
     - None of the four Seam 1 traits requires `Clone`, and none is dyn-compatible (they use Rust 2024 RPITIT with associated `Stream`/`Link` types so vertical decorators compose statically per [docs/core-spec.md §9.1](../core-spec.md#91-the-four-extension-seams)).
     - Consequently, an embedding host integrating a third-party non-`Clone` carrier or listener cannot:
       - register the same shared `Arc<C>` carrier on multiple isolated `ScopeInstance`s mounted in a multi-scope `Node`;
       - share one `Arc<C>` instance between `scope.register_*_carrier(...)` and `StaticTransit::new(Arc::clone(&c), ...)` / `DynamicTransit::new(Arc::clone(&c))`;
       - fan out one shared `Arc<BaseCarrier>` into multiple static vertical decorator stacks (e.g., `LinkCryptCarrier<Arc<BaseCarrier>>` with distinct per-scope link keys); or
       - pass `Arc::clone(&listener)` into `node.serve_*_listener(...)` while retaining an `Arc<L>` control handle to close the listener during graceful shutdown (`Node::close_admission()` + `ScopeInstance::begin_shutdown()`, [docs/core-spec.md §6.8](../core-spec.md#68-graceful-shutdown--draining)).

  2. **Seams 2/3/4 static-generic vs. `Arc<dyn Trait>` composability wall:**
     - All eight Seam 2/3/4 traits (`PathSource`, `CredentialProvider`, `Authorizer`, `TrafficGate`, `StreamEndpointHandler`, `DatagramEndpointHandler`, `StreamTransitHandler`, `DatagramTransitHandler`) are dyn-compatible, and Core's own boundary APIs consume them as `Arc<dyn Trait>` (`ScopeBuilder::with_*`, `IntersectAuthorizer::new`, `Lease::with_gate`, `ScopeInstance::publish_*`).
     - A third-party outer crate writing a generic decorator or combinator—such as `MetricsPathSource<P: PathSource>`, `CachingCredentials<C: CredentialProvider>`, `AuditAuthorizer<A: Authorizer>`, `MeteredGate<G: TrafficGate>`, or `RbacEndpoint<H: StreamEndpointHandler>`—cannot wrap either:
       - a shared `Arc<ConcreteImpl>` (e.g., a dynamic policy/route/handler instance shared with a host management task or across multiple scopes), or
       - an already type-erased `Arc<dyn Trait>` (e.g., composed from Core's `IntersectAuthorizer`, a plugin factory, or another outer crate).
     - Because `dyn Trait` is `!Sized` and `Clone: Sized` is not dyn-compatible, `Arc<dyn Trait>` is the *only* standard shared-ownership handle for erased Seam 2/3/4 components. Without `impl<T: Trait + ?Sized> Trait for Arc<T>` inside Core, generic Seam 2/3/4 decorators cannot compose with `Arc<dyn Trait>` at all.

  3. **Silent revocation-drop hazard on outer workarounds (`Authorizer::revocation_streams`):**
     - `Authorizer` defines a defaulted method `fn revocation_streams(&self) -> Vec<RevocationReceiver> { Vec::new() }` (`seam/auth.rs:475–477`). Forcing outer crates to invent ad-hoc local newtype wrappers around `Arc<A>` invites silently omitting `revocation_streams()`—which compiles without warning while dropping all live revocation streams and violating Core Invariant #8 (fail-closed instant revocation).

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

Add strictly twelve blanket `Arc<T>` trait implementations across the four existing seam modules—zero new types, zero new methods, zero new traits, and zero signature changes to any existing trait, `ScopeInstance`, `Node`, or `Lease` API.

```rust
// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/channel.rs  (Seam 1)
// ---------------------------------------------------------------------------

impl<C: StreamCarrier + ?Sized> StreamCarrier for Arc<C> {
    type Stream = C::Stream;

    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a {
        (**self).dial_stream(locator)
    }
}

impl<L: StreamListener + ?Sized> StreamListener for Arc<L> {
    type Stream = L::Stream;

    fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_ {
        (**self).accept()
    }
}

impl<C: DatagramCarrier + ?Sized> DatagramCarrier for Arc<C> {
    type Link = C::Link;

    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a {
        (**self).open_link(locator)
    }
}

impl<L: DatagramListener + ?Sized> DatagramListener for Arc<L> {
    type Link = L::Link;

    fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_ {
        (**self).accept_link()
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/path.rs  (Seam 2)
// (Adds `use std::sync::Arc;`)
// ---------------------------------------------------------------------------

impl<T: PathSource + ?Sized> PathSource for Arc<T> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path(peer, endpoint, plane)
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        (**self).report_outcome(path_id, outcome)
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/auth.rs  (Seam 3)
// ---------------------------------------------------------------------------

impl<T: CredentialProvider + ?Sized> CredentialProvider for Arc<T> {
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        (**self).credential(req)
    }
}

impl<T: TrafficGate + ?Sized> TrafficGate for Arc<T> {
    fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
        (**self).check_datagram(dir, bytes)
    }

    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
        (**self).charge_stream(dir, bytes)
    }
}

impl<T: Authorizer + ?Sized> Authorizer for Arc<T> {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        (**self).authorize(req)
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        (**self).revocation_streams()
    }
}

// ---------------------------------------------------------------------------
// File: crates/confluence-core/src/seam/handler.rs  (Seam 4)
// ---------------------------------------------------------------------------

impl<T: StreamEndpointHandler + ?Sized> StreamEndpointHandler for Arc<T> {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        (**self).open(auth)
    }
}

impl<T: DatagramEndpointHandler + ?Sized> DatagramEndpointHandler for Arc<T> {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        (**self).open(auth)
    }
}

impl<T: StreamTransitHandler + ?Sized> StreamTransitHandler for Arc<T> {
    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        (**self).open(target, auth)
    }
}

impl<T: DatagramTransitHandler + ?Sized> DatagramTransitHandler for Arc<T> {
    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        (**self).open(target, auth)
    }
}
```

#### Explicit Exclusions (Why No Other Seam Traits Are Touched)
- `DatagramLink` (`seam/channel.rs:626`): **Already implemented** (`impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>`).
- `SessionGuard` (`seam/auth.rs:248`): **Already covered** (`impl<T: Send + Sync + 'static> SessionGuard for T {}`, which covers `Arc<T>` for all `T: Send + Sync + 'static + ?Sized`).
- `IntoStreamHalves` (`seam/channel.rs:459`): Consumes `self` by value (`into_halves(self) -> (Self::Read, Self::Write)`) to transfer unique ownership of split halves; shared `Arc<S>` cannot soundly move `S` out.
- `StreamRead` / `StreamWrite` (`seam/channel.rs:330, 350`): Require exclusive `Pin<&mut Self>` + `Unpin` access (already covered for trait objects by `impl StreamRead for Box<dyn StreamRead>` and `impl StreamWrite for Box<dyn StreamWrite>`).
- `StreamReadExt` / `StreamWriteExt` / `DatagramLinkExt`: Automatically derived via blanket impls over their supertraits (`DatagramLinkExt` already applies to `Arc<L>`).
- `runtime::{Clock, TaskSpawner, WallClock}`: Out of scope for this PR; `Runtime` already accepts `Arc<dyn Clock>`, `Arc<dyn TaskSpawner>`, and `Arc<dyn WallClock>` directly (`runtime/mod.rs:128–134`).

### Behavioral, Error & Semver Contract
- **Semantics:** Every blanket implementation is a pure, stateless delegation through `(**self)` preserving exact preconditions, postconditions, cancellation behavior, and associated types (`Stream = C::Stream`, `Link = C::Link`). Crucially, `impl<T: Authorizer + ?Sized> Authorizer for Arc<T>` explicitly forwards `revocation_streams(&self)` to `(**self).revocation_streams()` rather than falling back to the empty default.
- **Error Taxonomy (`CoreErr` / `FailureClass` / `is_retryable()`):** Unchanged. Zero new `CoreError` variants, zero changes to `FailureClass`, `is_retryable()`, `static_code()`, or wire error codes.
- **Object Safety / Zero-Cost Composition / Feature Gating:**
  - **Supertrait bounds (`Send + Sync + 'static`) & `?Sized`:** All twelve traits carry `Send + Sync + 'static`. Because `Arc<T>: Send + Sync + 'static` whenever `T: Send + Sync + 'static + ?Sized`, every `impl<T: Trait + ?Sized> Trait for Arc<T>` satisfies the supertrait bounds cleanly in Rust 2024 (MSRV 1.85).
  - **Object safety:** The eight Seam 2/3/4 traits remain dyn-compatible, and the `+ ?Sized` bound enables `Arc<dyn PathSource>`, `Arc<dyn CredentialProvider>`, `Arc<dyn Authorizer>`, `Arc<dyn TrafficGate>`, `Arc<dyn StreamEndpointHandler>`, `Arc<dyn DatagramEndpointHandler>`, `Arc<dyn StreamTransitHandler>`, and `Arc<dyn DatagramTransitHandler>` to satisfy their own traits directly. The four Seam 1 RPITIT traits (`StreamCarrier`, `StreamListener`, `DatagramCarrier`, `DatagramListener`) remain statically composed (non-dyn-compatible by design); `+ ?Sized` is accepted by Rust 2024 RPITIT on `&self` methods, matches `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>`, and preserves exact associated types `C::Stream` / `C::Link` with zero intermediate boxing (Core still erases once via `impl<C: StreamCarrier> ErasedStreamCarrier for C` / `impl<C: DatagramCarrier> ErasedDatagramCarrier for C` at `seam/channel.rs:576, 716`).
  - **Double-`Arc` / indirection note:** Passing `Arc<C>` to `ScopeInstance::register_*_carrier` creates one pointer-sized `Arc<Arc<C>>` coercion into `Arc<dyn Erased*Carrier>` once at carrier registration (`trust/registry.rs:142, 160`)—never on steady-state `StreamRead`/`StreamWrite` or `DatagramLink` I/O—and passing `Arc<L>` to `serve_*_listener` incurs zero extra allocation (`host/scope.rs:443–465`, `host/node.rs:341–363`). For Seam 2/3/4 Core boundary APIs that already take `Arc<dyn Trait>` directly (e.g., `ScopeBuilder::with_authorizer`, `ScopeInstance::publish_*`, `Lease::with_gate`), callers should pass an existing `Arc<dyn Trait>` directly without re-wrapping in `Arc::new(...)`; the `Arc<T>` blanket impls exist so generic outer decorators `Wrapper<T: Trait>` can wrap `Arc<Concrete>` or `Arc<dyn Trait>` seamlessly without forcing an extra layer when unnecessary.
  - **Feature gating:** Unconditional under default features; zero interaction with `serde` or `test-support`.
- **Semver & Breaking-Change Discipline:**
  - **Strictly additive (`No (additive)`):** Audited against all trait implementations across `crates/confluence-core/src/` (zero conflicting impls exist). Because `Arc` is a foreign non-`#[fundamental]` type, Rust's orphan rule (`E0117`) guarantees no external crate could previously implement any of these twelve traits for `Arc<_>`, so coherence conflicts with downstream crates are impossible.
  - *Method-resolution note (standard RFC 1105 additive caveat):* Identical to the existing `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>`, if a downstream type `T` defines an inherent method with the same name as a trait method and a caller invokes `arc_t.method()` with the trait in scope, Rust resolves trait impls on `Arc<T>` before auto-deref inherent methods on `T`; callers can disambiguate with `(&*arc_t).method()` or UFCS.

---

## 3. Generality Test

1. **Archetype 1 — Multi-Scope Transport Carrier & Vertical Link-Encryption Wrapper (Seam 1):**
   - *Use case:* A third-party native UDP/TCP transport crate (whose carrier structs own non-`Clone` socket/pool state and explicit listener shutdown handles) paired with an independent link-encryption decorator crate `LinkCryptCarrier<C: DatagramCarrier>` and `LinkCryptListener<L: DatagramListener>`.
   - *How it uses the exact proposed API:* A host constructs one `base = Arc::new(UdpCarrier::bind(...))`, wraps `LinkCryptCarrier::new(Arc::clone(&base), key_a)` for `scope_a.register_datagram_carrier("udp-enc", ...)`, wraps `LinkCryptCarrier::new(Arc::clone(&base), key_b)` for `scope_b.register_datagram_carrier("udp-enc", ...)`, passes `Arc::clone(&base)` directly to `StaticTransit::new(...)` or `scope_c.register_datagram_carrier("udp-raw", Arc::clone(&base))`, and passes `Arc::clone(&listener)` to `node.serve_datagram_listener(...)` while retaining `listener` to trigger clean accept-loop shutdown during graceful drain.

2. **Archetype 2 — Generic Policy, Routing & Traffic-Shaping Middleware Crate (Seams 2 & 3):**
   - *Use case:* An independent observability/reliability middleware crate shipping generic decorators `MetricsPathSource<P: PathSource>`, `CachingCredentialProvider<C: CredentialProvider>`, `AuditAuthorizer<A: Authorizer>`, and `AccountingTrafficGate<G: TrafficGate>`.
   - *How it uses the exact proposed API:* Applications wrap an `Arc<dyn Authorizer>` produced by Core's `IntersectAuthorizer` or a plugin loader directly inside `AuditAuthorizer::new(auth_arc)` (with `revocation_streams()` preserved intact), wrap a host-shared `Arc<DynamicRouteTable>` inside `MetricsPathSource::new(Arc::clone(&routes))` while a background control-plane loop updates `routes`, or wrap a shared per-tenant `Arc<TokenBucketGate>` (or `Arc<dyn TrafficGate>`) inside `AccountingTrafficGate::new(gate)` without double-erasure or bespoke wrapper structs.

3. **Archetype 3 — Embedded RPC / Service-Mesh Edge-Adapter Middleware (Seam 4):**
   - *Use case:* A third-party application-bridge crate providing generic endpoint/transit decorators such as `LiveRbacEndpoint<H: StreamEndpointHandler>` (checking `SessionAuth::context()` and `SessionAuth::changed()`) or `CircuitBreakerTransit<H: DatagramTransitHandler>`.
   - *How it uses the exact proposed API:* Hosts share one `Arc<BackendPoolHandler>` across multiple published endpoints/scopes or wrap dynamically constructed `Arc<dyn StreamEndpointHandler>` / `Arc<dyn DatagramTransitHandler>` plugin instances directly inside `LiveRbacEndpoint::new(handler)` or `CircuitBreakerTransit::new(handler)`.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque payloads & revocable leases):* Preserved; blanket impls add zero protocol or payload inspection.
  - *Invariant 2 (Strict plane separation & zero steady-state datagram fragmentation):* Preserved; Stream and Datagram traits remain completely separate (`StreamCarrier` vs `DatagramCarrier`, `StreamEndpointHandler` vs `DatagramEndpointHandler`, etc.).
  - *Invariant 3 (Pure, composable, locally private channels):* Strengthened; enables static decorator composition over shared carriers (`Wrapper<Arc<BaseCarrier>>`) without changing default-deny outbound carrier registration (`PublishRegistry::register_*_carrier` remains outbound-only).
  - *Invariant 4 (Explicit single-path 1:1 execution):* Preserved; `PathSource` contract unchanged.
  - *Invariant 5 (Passive relay vs. active transit separation):* Preserved; no relay logic enters Core.
  - *Invariant 6 (Direct per-hop auth & opaque steady-state forwarding):* Preserved.
  - *Invariant 7 (Replay-safe 1.0 RTT admission & explicit lifecycle):* Preserved.
  - *Invariant 8 (Symmetric fail-closed auth & host sovereignty):* Preserved and protected; `impl<T: Authorizer + ?Sized> Authorizer for Arc<T>` explicitly forwards `revocation_streams()`, guaranteeing `IntersectAuthorizer`, `AuthGate`, TOCTOU revocation epochs, and fail-closed broadcast lag invalidation see every live revocation stream, while `TrafficGate` continues to execute strictly on verifier `DATA` frames.
  - *Invariant 9 (Honest path & MTU failure surfacing):* Preserved; `caps()` and `report_outcome()` delegate transparently.
  - *Invariant 10 (Zero default endpoints & unlinkable rootless scopes):* Preserved; sharing a pure Seam 1 transport carrier across scopes preserves independent per-scope `ScopeKeypair`/`ScopeKid` isolation.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Zero introduction of application/L3/L4 parsing, QoS algorithms, passive-relay presence, cross-plane conversion, multiplexing, auto-routing/failover, credential issuance, or privileged/global topology assumptions.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  100% safe Rust (`#![forbid(unsafe_code)]` preserved); zero handling or copying of secret keys or `Credential` buffers beyond transparent forwarding.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  Zero dependency on any async executor or OS timer; uses only `std::sync::Arc` and `core::future::Future`.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Zero-allocation hot paths:* Pre-DH `ScopeKid`/`mac1` filtering and steady-state datagram seal/forward/open paths are completely untouched. `TrafficGate::check_datagram` / `charge_stream` on `Arc<T>` is a single pointer dereference with zero heap allocations. For `ScopeInstance::register_*_carrier(name, Arc::clone(&c))`, wrapping `Arc<C>` into `Arc<dyn Erased*Carrier>` occurs once at registration time—never on steady-state `StreamRead`/`StreamWrite` or `DatagramLink` packet I/O.
  - *Lock hierarchy & graceful shutdown:* Adds zero locks or background tasks. Sharing `Arc<L>` with `serve_*_listener` makes graceful listener shutdown alongside `Node::close_admission()` / `ScopeInstance::begin_shutdown()` cleaner without encouraging `Arc` reference cycles (`WeakScope`/`WeakNode` guidance remains intact).
  - *Safe logging:* Adds zero logging statements.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% preserved; zero wire, framing, cryptographic, or state-machine changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** All twelve blanket `impl` blocks attach directly to the existing public seam traits re-exported in `confluence_core::{channel, path, auth, handler}`. Every third-party outer crate gains them automatically with zero opt-in feature flags.
- **Zero Hidden Hooks:** Uses zero `#[doc(hidden)]` items, zero private callbacks/overrides, zero consumer-specific branching, and zero reliance on `test-support` or `__conformance`.
- **Self-Sufficient Documentation:** Standard rustdoc displays `impl<T: Trait + ?Sized> Trait for Arc<T>` directly under "Implementors" on every seam trait page, and `docs/outer-crate-dev-guide.md` §6 and §8 will be updated so third-party authors can rely on it directly with no hidden conventions.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Implementing Core seam traits for `Arc<T>` in an outer crate:**
   - *Attempted design:* An outer crate writes `impl<C: StreamCarrier> StreamCarrier for Arc<C>` (or even `impl StreamCarrier for Arc<MyLocalCarrier>`).
   - *Concrete failure (language-level impossibility):* Both `std::sync::Arc` and all twelve `confluence-core` seam traits are foreign to every outer crate, and `Arc` is not `#[fundamental]`. Rust rejects both blanket and concrete impls with `E0117` (orphan rule violation). Only `confluence-core` can provide these implementations.

2. **Workaround B — Per-crate newtype wrappers (`struct SharedCarrier<C>(Arc<C>)`, `struct SharedAuthorizer<A: ?Sized>(Arc<A>)`):**
   - *Attempted design:* Each outer crate defines its own local newtype structs wrapping `Arc<T>` and manually forwards every method of every seam trait it needs.
   - *Concrete failure (composability & security):*
     1. *Broken cross-crate composability:* Crate A's `SharedCarrier<C>` and Crate B's `ArcCarrier<C>` are distinct incompatible types. Worse, Core's own `StaticTransit::new(carrier: Arc<C>, ...)` and `DynamicTransit::new(carrier: Arc<C>)` (`seam/handler.rs:61, 117`) take raw `Arc<C>` while `ScopeInstance::register_*_carrier` takes `C` by value, forcing awkward asymmetric wrapping at Core's own boundary.
     2. *Silent security regression on `Authorizer`:* Because `Authorizer::revocation_streams()` has a default implementation returning `Vec::new()` (`seam/auth.rs:475`), any outer crate's ad-hoc newtype that forwards only `authorize()` compiles cleanly while **silently discarding every live revocation stream**, breaking fail-closed revocation (Core Invariant #8).
     3. *Fragile `?Sized` bridging:* Outer newtypes must remember `+ ?Sized` on every struct definition (`struct Wrap<T: ?Sized>(Arc<T>)`) just to bridge Core's own `Arc<dyn Trait>` values back into generic decorators.

3. **Workaround C — Requiring every outer type to wrap its internals in `Arc` and implement `Clone`:**
   - *Attempted design:* Require all outer carriers, listeners, path sources, authorizers, traffic gates, and handlers to be cheaply `Clone`.
   - *Concrete failure (composability & object-safety impossibility):*
     1. *Fails completely for `dyn Trait`:* `Clone` requires `Sized` and is not dyn-compatible, so `dyn PathSource`, `dyn Authorizer`, `dyn CredentialProvider`, `dyn TrafficGate`, and `dyn *Handler` can **never** implement `Clone`. `Arc<dyn Trait>` is therefore the only standard shared handle for erased Seam 2/3/4 objects—and cannot be passed to generic `Wrapper<T: Trait>` decorators without Core's `impl<T: Trait + ?Sized> Trait for Arc<T>`.
     2. *Fails for third-party non-`Clone` Seam 1 types:* None of `StreamCarrier`, `StreamListener`, `DatagramCarrier`, or `DatagramListener` requires `Clone`. An outer host integrating a third-party non-`Clone` transport crate cannot add `Clone` to that foreign type (orphan rule) and cannot pass `Arc<ThirdPartyCarrier>` to `ScopeInstance::register_*_carrier` or `Node::serve_*_listener`.

4. **Workaround D — Hardcoding `Arc<dyn Trait>` fields in outer Seam 2/3/4 decorator constructors:**
   - *Attempted design:* Because the eight Seam 2/3/4 traits are dyn-compatible, outer middleware crates abandon generic `Wrapper<T: Trait>` type parameters altogether and instead hardcode `struct AuditAuthorizer(Arc<dyn Authorizer>)`, `struct MetricsPathSource(Arc<dyn PathSource>)`, `struct AccountingTrafficGate(Arc<dyn TrafficGate>)`, etc.
   - *Concrete failure (incomplete coverage, forced erasure & asymmetric API design):*
     1. *Inapplicable to Seam 1:* All four Seam 1 traits (`StreamCarrier`, `StreamListener`, `DatagramCarrier`, `DatagramListener`) use RPITIT and are intentionally non-dyn-compatible, so `Arc<dyn Trait>` cannot exist for Seam 1.
     2. *Forces eager type erasure and breaks static composition on Seams 2/3/4:* Hardcoding `Arc<dyn Trait>` inside every middleware struct prevents callers from retaining static access to inner concrete types (`decorator.inner().reload_policy()` / `metrics()`), forces extra dynamic dispatch across stacked middleware (including hot-path `TrafficGate::check_datagram` / `charge_stream` where static stacks `MeteredGate<TokenBucketGate>` avoid chained vtable calls), and forces outer crates to either duplicate every decorator (`Wrapper<T>` vs. `DynWrapper`) or reject owned concrete `T` without an extra `Arc` allocation.
     3. *Asymmetric with `DatagramLink`:* Core already ships `impl<L: DatagramLink + ?Sized> DatagramLink for Arc<L>` (`seam/channel.rs:626`) precisely so `Arc<T>` and `Arc<dyn Trait>` satisfy the seam trait directly across generic middleware without special-case `Arc<dyn Trait>` constructors.

---

## Verification & Test Plan

- **Unit & Protocol-State Tests:**
  - Add compile-and-behavior tests in `crates/confluence-core/src/seam/{channel,path,auth,handler}.rs` (or a dedicated seam integration test) covering all 12 blanket impls:
    - **Seam 1:** Dedicated **non-`Clone`** test carrier and listener wrappers (without `#[derive(Clone)]`, proving sharing works strictly via `Arc<C>` / `Arc<L>` and never relies on `Clone`), plus `Arc<MemoryStreamCarrier>` registered on two separate `ScopeInstance`s AND wrapped in `StaticTransit`/`DynamicTransit`; `Arc<MemoryDatagramCarrier>` registered on two scopes; `Arc<MemoryStreamListener>` and `Arc<MemoryDatagramListener>` passed to `Node::serve_*_listener` while retaining an `Arc` handle; plus static decorator composition `struct DummyWrap<C>(C)` over `Arc<NonCloneStreamCarrier>` and `Arc<NonCloneDatagramCarrier>`.
    - **Seam 2:** `Arc<ConcretePathSource>` and `Arc<dyn PathSource>` delegating both `resolve_path` and `report_outcome` identically.
    - **Seam 3:** `Arc<ConcreteCreds>` & `Arc<dyn CredentialProvider>`; `Arc<ConcreteGate>` & `Arc<dyn TrafficGate>` (`check_datagram` + `charge_stream`); `Arc<ConcreteAuth>` & `Arc<dyn Authorizer>` explicitly verifying that **`revocation_streams()` forwards live `RevocationReceiver`s** (and triggers instant revocation when wired into `ScopeInstance`!).
    - **Seam 4:** `Arc<Concrete>` and `Arc<dyn Trait>` for all four handler traits (`StreamEndpointHandler`, `DatagramEndpointHandler`, `StreamTransitHandler`, `DatagramTransitHandler`), verifying both `caps()` and `open(...)`.
- **Invariant / Zero-Alloc / Concurrency Tests:**
  - Verify `Arc<dyn Authorizer>` wrapped in a generic outer decorator still delivers live `Revocation::Peer` / `Revocation::All` events through `ScopeInstance` with zero dropped streams.
  - Verify `Arc<ConcreteGate>` and `Arc<dyn TrafficGate>` evaluate `check_datagram` and `charge_stream` with **0 heap allocations** under `CountingAlloc` in `crates/confluence-core/tests/primitives.rs`.
  - Verify `cargo clippy --workspace --all-targets --all-features` passes with zero warnings (`missing_docs`, `unsafe_code`, clippy lints).
- **v1 Wire-Compatibility Verification:**
  - Confirm all existing v1 wire, conformance, handshake, MTU, renewal, and multi-scope suites in `crates/confluence-core/tests/` pass completely unmodified.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§6.1–§6.4 and remove the Seam 1 missing-`Arc` caveat from §8 item 6).
  - [x] Update `docs/core-spec.md` Section 9 (N/A — Section 9.1 already permits idiomatic Rust composition and does not require normative text changes; `docs/core-spec.md` refreshed alongside the Core PR batch).
- **Workspace Gate:**
  - [x] `cargo test --workspace` passes with zero regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `1`
- **Reviewer Verdict:** `APPROVE` *(Seam 1 #1: `APPROVE`; Seams 2/3/4 #16: `APPROVE`; 5 `PASS` + 1 minor non-blocking `CONCERN` on Item 6)*
- **Context Isolation Attestation:** `Confirmed — isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0001-blanket-arc-seam-impls.md.`

### Per-Rubric Scores

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Accurately pinpoints Rust orphan-rule (`E0117`) walls across Seam 1 (`StreamCarrier`/`StreamListener`/`DatagramCarrier`/`DatagramListener`), Seams 2/3/4 (`Arc<dyn Trait>` composability), and the `Authorizer::revocation_streams()` default-omission hazard. |
| 2 | Minimal Public API Diff | `PASS` | Strictly 12 pure-delegation `impl<T: Trait + ?Sized> Trait for Arc<T>` blocks matching existing `DatagramLink for Arc<L>`; zero new types/methods, zero breaking changes, exact bounds and exclusions verified. *(Non-blocking polish folded into §2: explicit double-`Arc` registration/erasure note.)* |
| 3 | Generality Test | `PASS` | Three distinct, consumer-agnostic third-party archetypes across all four seams (multi-scope carrier & link-crypt wrapper; policy/routing/shaping middleware; embedded RPC/mesh edge middleware). |
| 4 | Core Invariant & Spec Audit | `PASS` | All 10 Core Invariants, Non-Goals, `#![forbid(unsafe_code)]`, runtime independence, zero-alloc hot paths, and v1 wire compatibility audited with zero violations; `Authorizer::revocation_streams()` forwarding protects Invariant 8. |
| 5 | Zero-Privilege Check | `PASS` | Standard unconditional public trait impls on existing seam traits; zero `#[doc(hidden)]`, zero private hooks, zero `__conformance` reliance. |
| 6 | Why Not an Outer Crate | `CONCERN` *(minor, non-blocking)* | Workarounds A–C rigorously refuted; Round-1 reviewer noted optional non-blocking polish to also analyze Workaround D (`Arc<dyn Trait>` decorator constructors on Seams 2/3/4) and to include a non-`Clone` Seam 1 test carrier + `CountingAlloc` `TrafficGate` test in the Verification Plan. *(All three non-blocking polish notes folded into §2, §6, and Verification Plan without changing any of the 12 approved blanket impls.)* |

### Required Revisions / Rejection Rationale

- None — approved as written (both Seam 1 #1 and Seams 2/3/4 #16 `APPROVE`d; optional non-blocking polish notes folded into §2, §6, and Verification Plan with zero changes to the 12 approved blanket impls).

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/seam/{channel,path,auth,handler}.rs`, `tests/primitives.rs` — all 12 blanket `impl<T: Trait + ?Sized> Trait for Arc<T>` implementations plus unit, non-`Clone` Seam 1, `revocation_streams()` forwarding, and `CountingAlloc` zero-alloc proofs).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
