# Confluence — Standard Outer-Crate Reference Architecture (`std` Design Guide)

> **Audience:** Contributors designing, implementing, or auditing the Confluence `std` reference outer-crate suite, and embedders deciding which reference crates to adopt, replace, or bypass when building on `confluence-core`.
>
> **Authority & Alignment:** This design guide is built strictly on top of [DESIGN.md](../DESIGN.md), [docs/core-spec.md](core-spec.md), [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md), [docs/core-prs/README.md](core-prs/README.md), and the documented public API of `crates/confluence-core/`. Every `confluence-core` trait, struct, enum, method, constant, and wire classifier cited here matches `crates/confluence-core/src/` verbatim.

---

## Table of Contents

1. [Positioning & Mechanical Zero-Privilege Contract](#1-positioning--mechanical-zero-privilege-contract)
2. [Shared Async & Utility Plumbing Strategy](#2-shared-async--utility-plumbing-strategy)
3. [Crate Suite Topology & Acyclic Dependency DAG](#3-crate-suite-topology--acyclic-dependency-dag)
   - [3.1 Dependency DAG & Layer Architecture](#31-dependency-dag--layer-architecture)
   - [3.2 Workspace Feature Matrix](#32-workspace-feature-matrix)
   - [3.3 Detailed Crate Specifications](#33-detailed-crate-specifications)
4. [Mandatory Replacement Boundaries (Per Crate)](#4-mandatory-replacement-boundaries-per-crate)
   - [4.1 Suite-Wide Replacement Matrix](#41-suite-wide-replacement-matrix)
   - [4.2 Per-Crate Seam Contracts & Swap-Out Guarantees](#42-per-crate-seam-contracts--swap-out-guarantees)
5. [Reference Wire & Byte-0 Opcode Allocation Registry](#5-reference-wire--byte-0-opcode-allocation-registry)
   - [5.1 Complete Byte-0 Space Map](#51-complete-byte-0-space-map)
   - [5.2 Compile-Time Disjointness Proof & Opaque-Layering Rules](#52-compile-time-disjointness-proof--opaque-layering-rules)
6. [Honest Seam Audit — Core Boundary & PR-Gate Posture](#6-honest-seam-audit--core-boundary--pr-gate-posture)
7. [Reference Examples, Verification Matrices & Mechanical CI Checks](#7-reference-examples-verification-matrices--mechanical-ci-checks)

---

## 1. Positioning & Mechanical Zero-Privilege Contract

### 1.1 Unprivileged, Independently Replaceable Reference Architecture

The Confluence `std` crate suite (`crates/confluence-std-*`) is an **unprivileged, modular reference demonstration** of the outer-crate contracts documented in [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md).

Its design centers on three foundational commitments:

1. **Zero Architectural Privilege:** Every `confluence-std-*` crate is an ordinary outer consumer of `confluence-core` on the exact same footing as any third-party crate. `confluence-core` contains zero awareness of `std`, zero `std`-specific hooks, and zero hidden contracts.
2. **Adopt Zero, One, or All:** An embedder may:
   * Adopt **zero** `std` crates and drive `confluence-core` directly with custom runtime, transport, policy, routing, and edge implementations;
   * Adopt **one** or any subset of `std` crates (e.g., use `confluence-std-transport` wrappers over a bespoke QUIC carrier, or use `confluence-std-policy` QoS/ACL components inside an existing daemon); or
   * Adopt the **full suite**, including the open host composition crate (`confluence-std-host`), and swap any individual crate out at any time without modifying `confluence-core` or breaking sibling `std` crates.
3. **Full Demonstration of All Four Core Seams:** Together, the suite provides clean, production-grade reference implementations for Seam 1 (Channels & Wrappers), Seam 2 (Path Selection & Failover), Seam 3A/3B (Credentials, Authorization, Leases, `TrafficGate`s, Permits & Revocations), Seam 4 (Endpoints, Named Transits, Edge Forwarders & Core-over-Core Nesting), and multi-scope `Node` composition.

### 1.2 Mechanical Enforcement Rules (Workspace Policy & CI Gate)

Zero privilege is enforced mechanically rather than by convention alone. Every crate in `crates/confluence-std-*` **MUST** obey the following five hard rules (verified automatically in CI, Section 7.3):

| Rule | Mandatory Constraint | Enforcement Mechanism |
| --- | --- | --- |
| **1. Normal Public API Only** | Every `confluence-std-*` crate depends on `confluence-core` with `default-features = false` (or `features = ["serde"]` gated strictly behind that crate's own opt-in `serde` feature). `confluence-core`'s `test-support` feature is **strictly forbidden** in `[dependencies]` (including under `--all-features`) and permitted solely in `[dev-dependencies]` for deterministic virtual-time tests (`confluence_core::testing`). Importing `confluence_core::__conformance` or any `#[doc(hidden)]` Core symbol is **strictly forbidden** everywhere (library, binary, tests, and examples). | `cargo tree --workspace --all-features --edges normal` audit + `rg` static ban in CI. |
| **2. `#![forbid(unsafe_code)]` Discipline** | Every `confluence-std-*` crate **MUST** declare `#![forbid(unsafe_code)]` at crate root and inherit `[workspace.lints]` (`unsafe_code = "deny"`, `clippy::correctness = "deny"`, `clippy::unwrap_used = "warn"`, `clippy::expect_used = "warn"`, `missing_docs = "warn"`). **Sole Permitted Exception:** A single tightly isolated OS-socket options submodule inside `confluence-std-net` (`src/sys/sockopts.rs`, active only where `socket2` lacks safe wrappers for DF-bit / `IP_MTU_DISCOVER` / `IP_DONTFRAG` / `IP_DONTFRAGMENT` / `IP_RECVERR` / `IP_MTU` options) may use `#![deny(unsafe_code)]` at `confluence-std-net/src/lib.rs` with localized `#[allow(unsafe_code)]` blocks inside `src/sys/sockopts.rs` only, each accompanied by a mandatory `// SAFETY:` invariant proof covering OS ABI, descriptor lifetime, alignment, and error handling. | Static source audit verifying `#![forbid(unsafe_code)]` on every `lib.rs` and banning `allow(unsafe_code)` and `unsafe` items/blocks everywhere outside `src/sys/sockopts.rs`. |
| **3. Runtime-Independence Discipline** | Pure protocol, wrapper, cross-plane adapter, DPLPMTUD, policy, routing, passive-relay state, edge-bridge, and host-registry crates **MUST NOT** depend on `tokio`, `async-std`, `smol`, OS timers, or `std::time::Instant` / `std::thread::sleep`. All timers, backoffs, rate limiters, probe loops, and background workers consume injected `confluence_core::runtime::{Runtime, Clock, TaskSpawner}` (and `WallClock` where cross-node Unix timestamps are required). Concrete executor bindings live solely in `confluence-std-tokio` and behind explicit opt-in OS-I/O features (`tokio`) on OS-adapter crates. | `cargo tree --no-default-features -e normal` on all pure-by-default crates + `cargo tree --all-features -e normal` zero-executor gate on `util`, `transport`, `policy`, and `routing`. |
| **4. Feature-Flag Hygiene** | Zero heavyweight unconditional transitive dependencies. Every crate compiles cleanly with `--no-default-features`. Config parsers (`toml`, `serde_json`), serialization (`serde`), TLS stacks (`rustls`), OS socket/executor bindings (`tokio`, `socket2`), opt-in DNS resolvers, privileged L3/TUN drivers, and local admin Unix-socket adapters live behind explicit opt-in Cargo features. | CI feature-matrix build (`--no-default-features`, per-feature, `--all-features`). |
| **5. Strict Core PR Gate Discipline** | Whenever designing or implementing a `std` crate encounters a genuine Core seam wall, authors **MUST** file a formal Core PR candidate under [docs/core-prs/README.md](core-prs/README.md) passing the 6-item isolated review rubric. `std` **MUST NEVER** work around seam walls by peeking inside opaque Core payloads, maintaining global raw-pointer/type registries, or requesting `#[doc(hidden)]` Core escape hatches. | Architecture review + Section 6 honest seam audit + opaque-layering tests. |

---

## 2. Shared Async & Utility Plumbing Strategy

### 2.1 The Plumbing Problem

Multiple runtime-agnostic `std` crates share a small set of low-level async and data-plane mechanics that do not belong in `confluence-core` (which stays minimal and zero-bloat) yet would cause bug-prone duplication if reimplemented in five crates:

1. **Bounded poll-based async queues & byte pipes** (for `DatagramLink::poll_send_ready` / `try_send` / `poll_recv`, independent `StreamRead` / `StreamWrite` halves, and local server-side nested bridges without pulling in `tokio::sync`).
2. **`Clock`-driven async deadline & jittered retry-backoff combinators** (wrapping `Clock::sleep_until` cleanly with cancellation safety).
3. **Bounded `PacketBuf` pooling** (reusing pre-sized buffers via `PacketBuf::reset()` and the public reusable-capacity formula from [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §3.1).
4. **Pure `MonotonicTime`-based token-bucket / GCRA rate-limiting math** (shared between Seam 3B `TrafficGate` shapers and Seam 1 / passive-relay per-source pacing).
5. **Domain-separated 16-byte `source_tag()` derivation & canonical dual-stack IP/address helpers**.

### 2.2 Up-Front Architectural Decision: `confluence-std-util`

We organize shared plumbing into a **tiny, strictly optional, zero-privilege utility crate: `confluence-std-util`**, governed by four hard boundary rules:

1. **Never Pushed into `confluence-core`:** Core keeps its internal synchronization primitives private and imposes zero utility API surface on embedders.
2. **Never Imposed on Third-Party Crates:** No `confluence-std-util` type may appear in any cross-crate public trait contract required to replace a `std` crate. Every replacement boundary across `std` speaks exclusively `confluence-core` public seam traits and standard Rust `core`/`std` types.
3. **Strict Scope Ceiling (Only Cross-Cutting Primitives Used by >= 2 Crates):**
   * **Included in `confluence-std-util`:**
     * `time`: `with_clock_timeout(&dyn Clock, Duration, Fut)`, `ExponentialBackoff` (deterministic jittered backoff driven by `MonotonicTime` + caller-supplied PRNG/seed).
     * `queue`: `BoundedPacketQueue` (zero-`unsafe`, poll-driven bounded `PacketBuf` channel with wake-outside-lock batching, returning unsent `PacketBuf` on `Full`/`Closed` to preserve `TrySendError` zero-copy semantics) and `ByteRingPipe` (split `Unpin` `StreamRead`/`StreamWrite` memory pipe with independent read/write wakers and explicit half-close).
     * `pool`: `PacketPool` (bounded freelist computing reusable capacity strictly via `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`, calling `pkt.reset()` on recycle so sensitive buffers automatically zeroize in place before reuse, and dropping oversized or excess buffers).
     * `rate`: `TokenBucket` and `GcraLimiter` (integer-nanosecond math strictly keyed off `MonotonicTime`, zero floating-point drift, zero OS clock calls, supporting atomic peek-before-debit for multi-bucket checks).
     * `tag`: `derive_source_tag(domain: &str, bytes: &[u8]) -> [u8; 16]` via `blake3::derive_key` and `ip_to_source_tag(domain: &str, ip: IpAddr) -> [u8; 16]` (canonicalizing IPv4-mapped IPv6 addresses to canonical IPv6 octets before hashing).
   * **Strictly Excluded (Kept Crate-Local):** Wire codecs, Noise/TLS handshakes, ARQ state machines, DPLPMTUD probes, capability token parsing, ACL rule tables, passive-relay presence pools, SOCKS5/TUN codecs, and configuration loaders stay strictly inside their owning crate.
4. **Minimal Footprint:** `#![forbid(unsafe_code)]`, depends only on `confluence-core` (default features), `blake3`, and `futures-core` — zero executor, zero OS I/O, zero `serde`.

---

## 3. Crate Suite Topology & Acyclic Dependency DAG

### 3.1 Dependency DAG & Layer Architecture

The `std` suite consists of **9 modular crates** arranged in five strictly acyclic layers. Every arrow points strictly downward; `confluence-std-tokio` stays **purely leaf-isolated** (neither `confluence-std-net` nor `confluence-std-edge` depends on `confluence-std-tokio` — their optional `tokio` features use only `tokio/net` / `tokio/io-util` paired with Core's executor-agnostic `Runtime`), and no sibling crate in Layers 1–3 depends on another sibling's concrete types except where an explicitly opt-in feature bridges a pure protocol crate to an OS transport adapter.

```mermaid
flowchart TB
    subgraph L4["Layer 4 — Open Host Assembly (Strictly Optional)"]
        Host["confluence-std-host (Open Demux, Carrier/Plugin/Edge/Admin Registries)"]
    end

    subgraph L3["Layer 3 — Seam 4 Application Edge Adapters"]
        Edge["confluence-std-edge (TCP/UDP Forwarders, SOCKS5, TUN, Nested Overlay)"]
    end

    subgraph L2["Layer 2 — Seam 2, Seam 3 & Passive Relay"]
        Policy["confluence-std-policy (KeyStore, Cap Tokens, Static/ACL/QoS, Revocations)"]
        Routing["confluence-std-routing (Route Table, Failover, PathRacer, DNS Wrapper)"]
        Relay["confluence-std-relay (Blind Passive Relay Core + Client)"]
    end

    subgraph L1["Layer 1 — Leaf Runtime Adapter, OS Carriers & Pure Transport Wrappers"]
        Tokio["confluence-std-tokio (TokioClock, TokioSpawner — Leaf Only)"]
        Net["confluence-std-net (TcpCarrier, UdpSocketMux, Shared Demux)"]
        Transport["confluence-std-transport (NoiseLink, TLS, Mux, DgramOverStream, StreamOverDgram, DPLPMTUD)"]
    end

    subgraph L0["Layer 0 — Optional Shared Plumbing & Kernel"]
        Util["confluence-std-util (Queues, PacketPool, TokenBucket, Clock Helpers)"]
        Core["confluence-core (Zero-Privilege Public API Only)"]
    end

    Util --> Core
    Tokio --> Core
    Net --> Core
    Net --> Util
    Transport --> Core
    Transport --> Util
    Policy --> Core
    Policy --> Util
    Routing --> Core
    Routing --> Util
    Relay --> Core
    Relay --> Util
    Relay -. "feature: net" .-> Net
    Edge --> Core
    Edge --> Util
    Host --> Core
    Host -. "optional" .-> Util
    Host -. "opt-in features only" .-> Tokio
    Host -. "opt-in features only" .-> Net
    Host -. "opt-in features only" .-> Transport
    Host -. "opt-in features only" .-> Policy
    Host -. "opt-in features only" .-> Routing
    Host -. "opt-in features only" .-> Relay
    Host -. "opt-in features only" .-> Edge
```

**Key Topological Invariants:**

* **Strictly Pure Across ALL Features (`util`, `transport`, `policy`, `routing`):** Even with `--all-features`, `confluence-std-util`, `confluence-std-transport`, `confluence-std-policy`, and `confluence-std-routing` have **zero dependency** on `tokio`, `async-std`, `smol`, `socket2`, or `confluence-std-net`.
* **Pure by Default (`relay`, `edge`, `host`):** With `--no-default-features`, `confluence-std-relay`, `confluence-std-edge`, and `confluence-std-host` also have **zero dependency** on any async executor or OS socket crate. Every pure crate and default-feature crate is unit- and integration-tested deterministically under `confluence_core::testing::{TestRuntime, VirtualClock, memory_stream_channel, memory_datagram_channel}` in `[dev-dependencies]`.
* **Leaf-Isolated `confluence-std-tokio`:** No Layer 1–3 crate depends on `confluence-std-tokio`. `confluence-std-net` (`feature = "tokio"`) and `confluence-std-edge` (`feature = "tokio"`) consume `tokio::net` / `tokio::io` alongside Core's `Runtime` (`Arc<dyn Clock>`, `Arc<dyn TaskSpawner>`), so embedders may supply `TokioClock`/`TokioSpawner` from `confluence-std-tokio` or bring their own `Clock`/`TaskSpawner` wrapper.
* **Zero Cross-Seam Coupling:** `confluence-std-edge` never depends on `confluence-std-policy`, `confluence-std-routing`, or `confluence-std-relay`; `confluence-std-routing` never depends on `confluence-std-policy` or `confluence-std-net`; `confluence-std-transport` never depends on `confluence-std-net`.
* **Zero Monolith Lock-In:** `confluence-std-host` sits at the top of the DAG; no lower crate imports it. Embedders can use any combination of Layers 0–3 while bypassing `confluence-std-host` completely.

---

### 3.2 Workspace Feature Matrix

Every crate compiles cleanly with `--no-default-features` and gates heavyweight or platform-specific dependencies behind explicit opt-in features:

| Crate | `#![forbid(unsafe_code)]` | Default Features | Opt-In Features | Heavyweight Deps Behind Opt-In Features |
| --- | --- | --- | --- | --- |
| `confluence-std-util` | **Yes (100%)** | `[]` | `[]` | None (`confluence-core`, `blake3`, `futures-core` only). |
| `confluence-std-tokio` | **Yes (100%)** | `[]` | `[]` | `tokio` (`rt`, `time` only; no `full`, no `net`, no `fs`). |
| `confluence-std-net` | **Yes** *(except allowlisted `src/sys/sockopts.rs`)* | `[]` | `tokio`, `df-sockopts`, `dns`, `serde` | `tokio` (`net`, `rt`, `time`), `socket2`, `serde`. *(Depends on `confluence-std-util`; zero dep on `confluence-std-tokio`.)* |
| `confluence-std-transport` | **Yes (100%)** | `[]` | `noise`, `tls`, `mux`, `dgram-over-stream`, `stream-over-dgram`, `pmtu` | `x25519-dalek` / `chacha20poly1305` (`noise`), `rustls` (`tls`). Zero `tokio` / OS sockets under any feature! |
| `confluence-std-policy` | **Yes (100%)** | `[]` | `cap-token`, `acl`, `qos`, `config-toml`, `serde` | `ed25519-dalek` (`cap-token`), `subtle`, `toml` (`config-toml`), `serde` (`confluence-core/serde`). Zero `tokio` / OS I/O under any feature! |
| `confluence-std-routing` | **Yes (100%)** | `[]` | `failover`, `racer`, `dns`, `serde` | `serde` (`confluence-core/serde`). Zero `tokio` / OS I/O under any feature! *(Opt-in `dns` defines an executor-agnostic async `HostResolver` trait.)* |
| `confluence-std-relay` | **Yes (100%)** | `[]` | `client`, `server`, `net`, `serde` | `x25519-dalek` / `chacha20poly1305` (Noise_IK + XChaCha20-Poly1305 stateless cookie), `confluence-std-net` (`net`). Zero `tokio` in core! |
| `confluence-std-edge` | **Yes (100%)** | `[]` | `nested`, `tcp-forward`, `udp-forward`, `socks5`, `tun`, `tokio` | `tokio` (`net`, `io-util`), platform TUN driver (`tun`, explicitly documents OS privilege requirement). Zero dep on `confluence-std-tokio`! |
| `confluence-std-host` | **Yes (100%)** | `[]` | `serde`, `config-toml`, `admin-local`, `cli-keygen`, `bundle-tokio`, `bundle-net`, `bundle-transport`, `bundle-policy`, `bundle-routing`, `bundle-relay`, `bundle-edge` | `toml`, `serde_json`, `confluence-core/serde`, `tokio` (`net` for Unix `admin-local`), plus optional crate adapters. Zero closed schemas! |

---

### 3.3 Detailed Crate Specifications

#### 3.3.1 `confluence-std-tokio` — Leaf Executor & Runtime Adapter

* **Core Seam Contract:** Implements `confluence_core::runtime::{Clock, TaskSpawner}` (`TokioClock`, `TokioSpawner`) and constructs a `confluence_core::runtime::Runtime`.
* **Key Behavioral Guarantees:**
  * **Single Shared Clock Domain:** `tokio_runtime(handle: tokio::runtime::Handle) -> Runtime` constructs a single `Arc<TokioClock>` anchored at one `tokio::time::Instant` epoch so cloning `Runtime` into `Node::builder(rt.clone())` and every `ScopeInstance::builder(kp, rt.clone())` always satisfies `Node::add_scope`'s `Arc::ptr_eq(&node.runtime.clock, &scope.runtime.clock)` check.
  * **Immediate Past/Zero Deadline Resolution:** `TokioClock::sleep_until(deadline)` checks `deadline <= self.now()` synchronously and returns an immediately ready future (`core::future::ready(())`) without allocating or registering a Tokio timer wheel entry.
  * **Cancellation Cleanliness:** Dropping the `BoxFuture` returned by `sleep_until` immediately drops the underlying `tokio::time::Sleep`, releasing its timer wheel slot without leaking wakers.
  * **Wall Clock Separation:** Uses `SystemWallClock` by default for cross-node setup freshness (`±30_000 ms`) while keeping all local leases, replay caches, CID quarantines, and retries strictly on `TokioClock`.

#### 3.3.2 `confluence-std-net` — Native OS Transport Carriers & Open Shared-Socket Demux

* **Core Seam Contracts:** Implements Seam 1 `StreamCarrier`, `StreamListener`, `IntoStreamHalves` (`StreamRead` + `StreamWrite`), `DatagramCarrier`, `DatagramListener`, `DatagramLink`, and consumes `confluence_core::wire::outer::*`, `Node::precheck_datagram_setup` / `ScopeInstance::precheck_datagram_setup`, `DatagramIngress::{admission, detach, closed}`, and `detach_datagram(LinkId)`.
* **Strict Literal Locators (SSRF Protection) & Dual-Stack Canonicalization:**
  * **Zero Implicit DNS in Base Carriers:** `TcpCarrier::dial_stream(locator)` and `UdpSocketMux::open_link(locator)` parse **strict literal UTF-8 `SocketAddr`** bytes only (e.g., `"192.0.2.10:9000"` or `"[2001:db8::1]:9000"`). Any hostname, whitespace-padded string, or non-`SocketAddr` byte sequence fails immediately with `CoreError::InvalidParameter`. This guarantees zero hidden DNS blocking and prevents SSRF or internal-DNS exfiltration even when wrapped directly in Core's `DynamicTransit<TcpCarrier>` or `DynamicTransit<UdpSocketMux>`. Optional DNS resolution is strictly opt-in via `DnsResolvingPathSource` in `confluence-std-routing` (paired with an optional `TokioHostResolver` under `confluence-std-net`'s `dns` feature), running solely on the Originator's Seam 2 side before dialing.
  * **Mandatory IPv4-Mapped IPv6 Canonicalization:** Every inbound and outbound `SocketAddr` passes through `canonicalize_addr(addr)` converting `SocketAddr::V6(::ffff:a.b.c.d:port)` to `SocketAddr::V4(a.b.c.d:port)` before looking up peer tables (`IP:port`-keyed) or deduplicating `LinkId`. This prevents dual-stack sockets from splitting one remote peer across two separate `DatagramPort`s and two `SlabTable`s while keeping distinct peers behind one shared NAT IP isolated by `(canonical_ip, port)`.
  * `IPV6_V6ONLY` is explicitly configurable (configured safely via `socket2::Socket::set_only_v6`).
* **Flood-Cookie-Safe `source_tag()` Policy (IP-Only Default):**
  * **TCP (`TcpCarrier` / `TcpListener`):** Derives `source_tag()` **strictly from canonical peer IP address only** (`ip_to_source_tag("confluence-std-tcp-source-tag", canonical_ip)` — hashing the canonical 16-byte IPv6 / IPv4-mapped IPv6 address octets, **never** the TCP ephemeral port!). When Core challenges an overloaded Stream setup with `SETUP_COOKIE`, the Originator opens a fresh TCP connection from a brand-new OS ephemeral port carrying `mac2`; omitting the ephemeral port ensures 100% of legitimate TCP `MAC2` flood-cookie retries succeed under load.
  * **UDP (`UdpSocketMux`):** Defaults to **`SourceTagMode::IpOnly`** (`ip_to_source_tag("confluence-std-udp-source-tag", canonical_ip)`), so UDP `MAC2` cookies also survive port-symmetric NAT rebinding, with an explicit opt-in `SourceTagMode::IpAndPort` toggle for deployments behind dense shared CGNATs that prefer per-port cookie isolation. Peer-table keys and `LinkId` deduplication **always** use full canonical `(canonical_ip, port)`.
* **`TcpCarrier` & `TcpListener` (Stream Plane):**
  * Concrete `TcpConfig` defaults: `TcpConfig { nodelay: true, connect_timeout: Duration::from_secs(5), keepalive: Some(Duration::from_secs(30)) }`, with `connect_timeout` enforced via injected `Arc<dyn Clock>`.
  * Splits sockets into independent `Unpin` `TcpStreamRead` and `TcpStreamWrite` halves with zero shared mutexes ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §6.1 Half-Splitting Independence).
  * Exports `ChannelCaps::fixed(STREAM_CHUNK as u16, true)` and the canonical IP-only 16-byte `source_tag()`.
  * **Error Mapping:** `WouldBlock` / `Interrupted` -> `Poll::Pending` (or `CarrierFailure { transient: true, .. }` if surfaced synchronously); `ConnectionRefused` -> `CoreError::TargetUnreachable`; `BrokenPipe` / `ConnectionReset` -> `CoreError::UnexpectedEof` or `CarrierFailure { transient: false, .. }`; clean TCP FIN -> `Ok(0)` from `poll_read`.
* **`UdpSocketMux` (`DatagramCarrier` + `DatagramListener` + Dual Pattern A / Pattern B Modes):**
  * **Single Shared Socket, 1:N Deduplicated Peer Links:** Maps each canonical peer `SocketAddr` (`IP:port`) within a mux domain to one shared `UdpPeerLink` carrying a stable `LinkId::allocate()` and stable `source_tag()`. Repeated `DatagramCarrier::open_link(locator)` calls to the same peer return a handle to the same `UdpPeerLink` (same `LinkId`), allowing Core to multiplex up to `SLAB_MAX_ACTIVE = 4096` circuits on one `DatagramPort`.
  * **Cross-Platform DF Bit, `EMSGSIZE`, & Dual MTU Modes (`src/sys/sockopts.rs`):**
    * Configures Don't-Fragment socket options inside the single allowlisted `src/sys/sockopts.rs` module (each `#[allow(unsafe_code)]` block accompanied by a `// SAFETY:` proof):
      * **Linux / Android:** `IP_MTU_DISCOVER = IP_PMTUDISC_DO` (IPv4), `IPV6_MTU_DISCOVER = IPV6_PMTUDISC_DO` (IPv6), plus `IP_RECVERR` / `IPV6_RECVERR` and `IP_MTU` / `IPV6_MTU` kernel PMTU extraction.
      * **macOS / FreeBSD:** `IP_DONTFRAG = 1` (IPv4), `IPV6_DONTFRAG = 1` (IPv6).
      * **Windows:** `IP_DONTFRAGMENT = 1` (IPv4), `IPV6_DONTFRAGMENT = 1` (IPv6), mapping `WSAEMSGSIZE` (`10040`) identically to `EMSGSIZE`.
    * Interface UDP payload defaults: **IPv4 `1472 B`** (`1500 - 20 - 8`), **IPv6 `1452 B`** (`1500 - 40 - 8`), governed by explicit `UdpMtuMode`:
      * `UdpMtuMode::ConservativeBase` (default for bare Core UDP links): initializes `MtuWatch` at `DATAGRAM_MTU` (`1232 B`).
      * `UdpMtuMode::InterfaceCeiling` (used beneath `PmtuCarrier`, including stacked `PmtuCarrier<NoiseLink<UdpCarrier>>`): initializes `MtuWatch` at the interface ceiling (`1472 B` IPv4 / `1452 B` IPv6, or operator-configured ceiling) so upper `PmtuCarrier` automatically discovers the exact probeable ceiling through `inner.caps().mtu()` after subtracting any intermediate wrapper overhead (see Section 6.3).
    * On `try_send(pkt)`:
      * `EAGAIN` / `EWOULDBLOCK` / `ENOBUFS` -> returns `Err(TrySendError::new(CoreError::WouldBlock, pkt))` with `pkt` completely untouched.
      * `EMSGSIZE` / `WSAEMSGSIZE` -> if kernel PMTU is reported via `IP_RECVERR` / `IP_MTU`, publishes that bound to the link's `MtuSender` and returns `Err(TrySendError::new(CoreError::MtuTooSmall(bound), pkt))`; if no kernel PMTU is available, reports `Err(TrySendError::new(CoreError::MtuTooSmall(pkt.len().saturating_sub(1).min(u16::MAX as usize) as u16), pkt))` **without** collapsing `MtuSender` down to `1232 B` (so speculative DPLPMTUD probes above the path MTU never poison steady-state MTU).
      * Permanent socket closure -> `Err(TrySendError::new(CoreError::Closed, pkt))`.
    * On RX: recycles `PacketBuf` from `PacketPool`, reads directly into `pkt.spare_payload()`, calls `pkt.advance_payload(n)` (preserving 64 B headroom + 64 B tailroom with zero copies), and swallows transient per-datagram ICMP errors (`ECONNREFUSED` on unconnected UDP) rather than killing the entire socket mux.
  * **Cleanly Separated Pattern B vs. Pattern A Composition Modes:**
    1. **Raw-Core Shared-Socket Mode (Pattern B):**
       * Supports stateless `NonCoreDatagramHandler`s claiming disjoint byte-0 predicates verified `!wire::outer::is_core(b)` at registration (e.g., STUN `0x00..=0x03`, passive-relay control `0x50..=0x5F`, NAT keepalive `0x60`).
       * Supports **byte-0-scoped virtual `(DatagramCarrier, DatagramListener)` sub-multiplexers** sharing the same physical UDP socket! Each virtual sub-mux claims a disjoint non-Core byte-0 set (e.g., `NoiseLink` `0x40..=0x43`, `Pmtu` `0x4C..=0x4E`, `StreamOverDgram` `0x48..=0x4B`) with its own peer table and opening predicate, coexisting seamlessly alongside `CoreUdpDemux` (`wire::outer::is_datagram(b0)` with unknown-source creation gated by `(b0 == SETUP_FWD || b0 == SETUP_FRAG) && precheck(&pkt)`).
       * Unmatched or failed-precheck packets are dropped immediately with **zero heap allocation**.
    2. **Opaque Wrapped Listener Mode (Pattern A):**
       * Accepts unknown peers on a dedicated or virtual-muxed `UdpSocketMux` using a pluggable stack-only `opening_predicate: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>` (`&wire -> bool`, zero allocation), so encapsulating Seam 1 listeners compose cleanly without inspecting Core headers:
         * `NoiseLinkListener<UdpSocketMux>` supplies a stack-only `NOISE_LINK_HS_INIT (0x40)` length + pre-DH `mac1` predicate;
         * `PmtuListener<UdpSocketMux>` supplies `|wire| strip_pmtu_data(wire).is_some_and(|inner| precheck_datagram_setup(inner))` (dropping unsolicited `PMTU_PROBE` from unknown peers);
         * `StreamOverDgramListener<UdpSocketMux>` supplies a `ST_OVER_DG_SYN (0x48)` header validation predicate.
  * **Concrete `UdpIngressLimits` & Accept-and-Track Janitor Attachment Driver:**
    * Default ingress bounds: `UdpIngressLimits { max_peers: 4096, max_provisional_peers: 512, per_peer_queue_cap: 64, provisional_ttl: Duration::from_secs(10), idle_ttl: Duration::from_secs(120) }`.
    * **Mandatory `DatagramIngress` Tracking Driver:** Because `Node::serve_datagram_listener` and `ScopeInstance::serve_datagram_listener` discard the returned `DatagramIngress` handle, `confluence-std-net` provides explicit accept-and-track drivers **`UdpSocketMux::serve_on_node(Arc<Node>)`** and **`UdpSocketMux::serve_on_scope(Arc<ScopeInstance>)`** (and `confluence-std-host`'s `IngressDemuxRegistry` likewise drives `accept_link()` + `attach_datagram(link)` directly). Each accepted link's `DatagramIngress` handle is registered immediately with the `Clock`-driven janitor.
    * Links remaining `DatagramAdmission::Idle` or `DatagramAdmission::Rejected` past `provisional_ttl` (`10 s`) — or `Admitted` links exceeding `idle_ttl` (`120 s`) with no activity — are explicitly detached via `ingress.detach()` (or `detach_datagram(link_id)`), and the mux awaits **`ingress.closed().await`** before releasing or reusing the same `LinkId`, strictly preventing same-tick `CoreError::Busy` re-attachment races ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §6.1).
* **`SharedStreamDemuxListener` (Open Stream Byte-0 Demux + Encapsulating Listener Feeds):**
  * Peeks 1 byte on accepted TCP streams using a non-destructive 1-byte replay prefix wrapper (`PeekedStream`) so the first byte is delivered **unread** to whichever handler or encapsulating Seam 1 listener claims the stream.
  * **Mandatory TLS `0x16` Ordering ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §5.2):** Guards non-Core stream route registration against `wire::outer::is_stream(b) || wire::outer::is_reserved(b)` — rejecting Core Stream opcodes (`0x11..=0x14`, `0x30`, `0x33..=0x35`) and reserved opcodes (`0x21`, `0x22`, `0x31`, `0x32`) while **explicitly permitting TLS ClientHello (`0x16`)** (`is_stream(0x16) == false && is_reserved(0x16) == false`).
  * **Pattern A Feeder Support:** Non-Core byte-0 stream routes (`0x16` TLS, `0x40` `NoiseLink`, `0x46` `MuxStream`, `0x44`/`0x45` `DgramOverStream`, `0x56` `RELAY_STREAM_CLAIM`) can feed bounded sub-`StreamListener` channels consumed by encapsulating Seam 1 listeners (`TlsStreamListener`, `NoiseLinkListener`, `MuxStreamListener`, `DgramOverStreamListener`), whose unwrapped inner streams or datagram links attach cleanly into `Node::accept_stream` / `Node::attach_datagram`. Raw `b0 == wire::outer::SETUP_FWD` (`0x11`) routes directly to Core's `StreamListener`. Never interleaves out-of-band bytes once Core owns the stream.

#### 3.3.3 `confluence-std-transport` — Runtime-Agnostic Transport Wrappers, Cross-Plane Adapters & DPLPMTUD

Every component in `confluence-std-transport` is **100% runtime-agnostic (`#![forbid(unsafe_code)]`, zero `tokio`, zero OS sockets under every feature)** and strictly obeys Seam 1 Pattern A (opaque layering, [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §5.2 & §6.1).

1. **`NoiseLinkCarrier` / `NoiseLinkListener` (`noise` feature — `0x40..=0x43`):**
   * **Protocol & Handshake:** Full `Noise_IK` (`X25519 + BLAKE3 + ChaCha20-Poly1305`) with distinct protocol domain `"Noise_IK_25519_ChaChaPoly_BLAKE3+confluence-link-v1"` (disjoint from Core v1 and `std-relay`).
   * **Pre-DH `mac1` on `0x40` (`NOISE_LINK_HS_INIT`):** Carries a 16-byte `mac1` keyed by `BLAKE3_derive_key("confluence-link-v1-mac1", responder_pk)` so `UdpSocketMux` Pattern A opening predicates filter invalid or unaddressed handshakes stack-only before allocating peer state or computing X25519 DH. `0x41` (`NOISE_LINK_HS_RESP`) carries the Noise Message 2 reply establishing directional transport keys and a 32-bit `sid`.
   * **Datagram Plane Framing (`0x42`, `0x43` — Datagram-only):**
     * `0x42` (`NOISE_LINK_DATA`): `[0x42 | sid:4B | seq:8B | ct | tag:16B]` = `13 B` header + `16 B` Poly1305 tag = **`29 B`** overhead (`inner.caps().with_overhead(29)`).
     * `0x43` (`NOISE_LINK_REKEY`): encrypted keepalive / `sid:4B` rekey rotation trigger (old `sid` retained briefly in a bounded grace window for in-flight datagrams).
     * Enforces a 64-packet sliding anti-replay window per `sid`, delegates `inner.link_id()` unchanged, and transforms inner `MtuTooSmall(m)` to `MtuTooSmall(m.saturating_sub(29))`.
     * **Nonce-Safe `TrySendError` Rollback:** Consumes the monotonic `seq` counter on every attempt (never reusing a ChaCha20 nonce for distinct plaintext), decrypts payload in place on `inner.try_send` failure, and strips `13 B` header + `16 B` tag to restore exact `payload()`, `headroom()`, and `tailroom()`.
   * **Stream Plane Framing (post-handshake records):**
     * Uses `0x40`/`0x41` for the initial Noise_IK handshake, then switches to AEAD length-prefixed records `[len:u16 BE | ct | tag:16B]` = **`18 B`** overhead (`inner.caps().with_overhead(18)`), with `len == 0` serving as an authenticated keepalive record (`0x42`/`0x43` are strictly Datagram-only).
   * **Sensitive Buffer Hygiene:** Ephemeral/transport keys live strictly inside `Zeroizing<...>` structs. **Never** calls `PacketBuf::mark_payload_sensitive()` on outbound wire handshake `PacketBuf`s handed to `inner.try_send` (since unsealed sensitive `PacketBuf`s cause inner carriers calling `into_vec()` to fail closed with `CoreError::InvalidParameter`); `mark_payload_sensitive()` is restricted strictly to local decrypted-plaintext RX buffers that never traverse lower wire carriers.

2. **`TlsStreamCarrier` / `TlsStreamListener` (`tls` feature — `Stream -> Stream`):**
   * Drives sans-IO `rustls::Connection` over any `IntoStreamHalves` (zero `tokio`).
   * **Shared-Writer Waker Coordination:** Coordinates `StreamRead` and `StreamWrite` access to the underlying `StreamWrite` via an internal dual-waker `BiLock` state machine so when `poll_read` must flush TLS 1.3 post-handshake messages (`KeyUpdate`, `NewSessionTicket`, or fatal alerts), it wakes any parked `StreamWrite` waker rather than clobbering it — guaranteeing independent read/write progress with zero lost-wakeup deadlocks.
   * Exports `inner.caps().with_cap(STREAM_CHUNK as u16)`, preserving `inner.reliable_underlay()`.

3. **`MuxStreamCarrier` / `MuxStreamListener` (`mux` feature — `1 IntoStreamHalves -> N StreamCarrier/StreamListener`):**
   * `12 B` frame header (`[0x46 | flags:1B | stream_id:4B | len:2B | credit:4B]`) plus keepalive ping/pong (`0x47`, `MUX_ST_PING`) driven by injected `Clock` + `TaskSpawner`.
   * Credit-based per-substream flow control prevents one stalled Core `E2eStream` from stalling sibling substreams; enforces clean per-substream `FIN`/`RST`; exports `inner.caps().with_overhead(12)`.

4. **`PmtuCarrier` / `PmtuListener` (`pmtu` feature — RFC 8899 DPLPMTUD, `0x4C..=0x4E`):**
   * **Exact 3-Frame Wire Layout:**
     * `PMTU_DATA (0x4C)`: `[0x4C | opaque_inner_payload]` (`1 B` prefix; exposes `strip_pmtu_data(wire: &[u8]) -> Option<&[u8]>` so `UdpSocketMux` Pattern A opening predicates validate Core setups stack-only).
     * `PMTU_PROBE (0x4D)`: `[0x4D | token:8B | probe_wire_len:u16 BE | zero_padding...]` padded to exact `probe_wire_len`.
     * `PMTU_ACK (0x4E)`: `[0x4E | token:8B | echoed_wire_len:u16 BE]` = exact **`11 B`** minimal unpadded anti-spoof receipt echoing the 64-bit random probe `token` and `probe_wire_len`.
     * *(Zero-overhead `0 B` data mode is also supported when `0x4D`/`0x4E` are wired directly as a Pattern B `UdpSocketMux` byte-0 companion.)*
   * **RFC 8899 Algorithm & Defaults:** `BASE -> SEARCHING -> SEARCH_COMPLETE -> ERROR` state machine driven by injected `Clock` + `TaskSpawner`; step/binary search across `[DATAGRAM_MTU (1232), inner.caps().mtu().saturating_sub(1)]` with **`16 B` granularity**; `max_probes = 3`, `probe_timeout = 500 ms`, `reprobe_interval = 30 s`, `blackhole_threshold = 3` consecutive probe/validation losses dropping cleanly back to `DATAGRAM_MTU` (`1232 B`).
   * **Composable Both Below AND Above `NoiseLink` (Zero Core PR):** Publishes verified PLPMTU via its own fresh `(MtuSender, MtuWatch)` initialized conservatively at `DATAGRAM_MTU` (`1232 B`) -> `ChannelCaps::dynamic(DATAGRAM_MTU, false, pmtu_watch)`. When stacked above `NoiseLink<UdpCarrier>` with `UdpMtuMode::InterfaceCeiling` (`1472 B` IPv4), `inner.caps().mtu()` automatically evaluates to `1472 - 29 = 1443 B`, letting `PmtuCarrier` probe encrypted frames up to `1442 B` cleanly with zero Core PR and zero byte-peeking! Delegates `inner.link_id()` unchanged and adjusts inner `MtuTooSmall(m)` to `m.saturating_sub(1)` in inline mode.

5. **`DgramOverStreamCarrier` / `DgramOverStreamListener` (`dgram-over-stream` feature — Explicit Cross-Plane `Stream -> Datagram`, `0x44..=0x45` + `0x4F`):**
   * **Decoupled `ChannelCaps` Export:** Exports **`ChannelCaps::fixed(max_dgram, !dropping_enabled)`** (decoupled from inner Stream chunk MTU, which may be `< 1155 B`, because the stream underlay frames arbitrary-length discrete datagrams up to `max_dgram >= DATAGRAM_MIN_MTU`). Sets `reliable_underlay = false` whenever TTL shedding, drop-tail queueing, or lane replacement is active, and `true` only in strict non-dropping mode. Assigns one stable `LinkId::allocate()` per peer lane pool.
   * **Multi-Lane Striping & Anti-HoL Protocol:**
     * Opens $K \in 2..=6$ parallel underlying streams (default **`4`**, staggered ramp-up from 1 -> $K$ as traffic requires; optional `K = 1` single-lane mode). Safe under Core's `REPLAY_WINDOW_PACKETS = 64` reordering window.
     * `STRIPE_BIND (0x45)`: `[0x45 | pool_id:16B | lane_id:1B | generation:4B]` (`22 B` lane association preamble sent once per opened lane).
     * `DG_OVER_ST_FRAME (0x44)`: `[0x44 | len:u16 BE | tx_ts_ms:u16 BE | opaque_datagram]` (`5 B` per-frame header carrying wrapping `u16` sender millisecond timestamp).
     * `DG_OVER_ST_PING_PONG (0x4F)`: `[0x4F | is_pong:1B | nonce:8B]` (`10 B`) lane liveness probe driven by injected `Clock`.
     * **Sender Pacing & Freshness:** Bounded **`64`-packet** per-peer TX queue (returning `TrySendError::WouldBlock` on full), **`150 ms`** pre-write freshness TTL dropping stale queued packets before lane transmission, and EWMA / least-loaded lane selection.
     * **Clock-Sync-Free Receiver Relative-Delay Shedding & Lane Replacement:** Tracks rolling minimum `(rx_mono_ms - tx_ts_ms)` baseline per pool (requiring zero cross-node clock sync) to shed excessively delayed datagrams from stalled lanes cleanly, and replaces any lane stalled past **`4 s`** with an incremented `generation: u32` in `STRIPE_BIND`. Never parses Core headers.

6. **`StreamOverDgramCarrier` / `StreamOverDgramListener` (`stream-over-dgram` feature — Explicit Cross-Plane `Datagram -> Stream`, `0x48..=0x4B`):**
   * **Concrete 5-Frame Wire Spec:**
     * `SYN` / `SYN_ACK (0x48)`: `[0x48 | flags:1B (bit0=ACK) | conn_id:4B | isn:4B | win:4B | mss:2B]` (`16 B`) — 3-way handshake (`SYN -> SYN_ACK -> ACK`) with `5 s` connect timeout on injected `Clock`.
     * `DATA (0x49)`: `[0x49 | flags:1B (bit0=FIN) | conn_id:4B | byte_seq:4B | len:2B | payload...]` (`12 B` header; `FIN` bit signals half-close at `byte_seq + len`).
     * `ACK (0x4A)`: `[0x4A | sack_count:1B | conn_id:4B | cum_ack:4B | rcv_win:4B | (sack_start:4B, sack_end:4B)*]` (`14 B + 8*N` bytes, up to `4` SACK blocks).
     * `RST (0x4B)`: `[0x4B | reason:1B | conn_id:4B | byte_seq:4B]` (`10 B`) — immediate connection abort.
   * **32-Bit Byte-Offset Sequence Numbers & Live-PMTU Re-Segmentation:** Unacked outbound bytes live in a contiguous byte ring indexed by wrapping 32-bit `byte_seq` offsets rather than frozen packet buffers. Whenever `inner.caps().mtu_watch().changed()` drops mid-stream, retransmissions and new segments dynamically **re-segment** to `live_mtu.saturating_sub(12)` — completely eliminating PMTU-shrink deadlocks!
   * **Loss Recovery, Congestion Control & Lifecycle:** Jacobson/Karels SRTT/RTTVAR RTO (`min = 50 ms`, `max = 5 s`, `init = 200 ms`), 3-SACK fast retransmit, AIMD congestion window, delayed ACK (`10 ms` or every `2` full segments), `15 s` idle timeout with keepalives, clean `FIN`-ACK completion in `StreamWrite::poll_shutdown`, driven strictly by injected `Clock` + `TaskSpawner`, exporting `ChannelCaps::fixed(STREAM_CHUNK as u16, true)`.

**Stacked Headroom/Tailroom Budget Verification:**
After Core seals a Datagram packet (`9 B` E2E header + `5 B` `DG_DATA` header = `14 B` headroom; `16 B` E2E tag = `16 B` tailroom), **`50 B` headroom and `48 B` tailroom remain** inside `PacketBuf` with zero heap reallocations ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §3.1).
Even a deeply stacked reference Datagram composition:
`Core` (`14 B` H, `16 B` T) + `NoiseLink` (`13 B` H, `16 B` T) + `PmtuCarrier` inline (`1 B` H, `0 B` T) + `Relay` multiplexed envelope (`5 B` H, `0 B` T)
= **`33 / 64 B` headroom** (`31 B` spare) and **`32 / 64 B` tailroom** (`32 B` = 2 more AEAD tags spare) — executing the entire steady-state send/receive pipeline with **zero heap allocations**.

#### 3.3.4 `confluence-std-policy` — Seam 3 Identity, Credentials, ACLs, QoS & Revocation

100% runtime-agnostic (`#![forbid(unsafe_code)]`, zero `tokio`, zero OS I/O under every feature). Demonstrates every Seam 3A/3B feature cleanly:

1. **Identity & Key Management (`KeyStore` trait + `MemoryKeyStore`):**
   * Pluggable key loading/persistence over `ScopeKeypair::{generate, from_secret_bytes, from_secret_hex, to_secret_hex, public_key, scope_kid}`. Never logs `SecretHex`.
2. **125-Byte Ed25519 Signed Capability Tokens (`cap-token` feature):**
   * **Wire Layout (`125 B <= CREDENTIAL_MAX (128 B)`):**
     ```text
     [version:1B (0x01) | flags:1B | prefix_len:1B | serial:8B | not_before:8B | expires_at:8B |
      target_hash:16B | role_id:4B | tenant_id:4B | qos_profile:2B | issuer_kid:8B | signature:64B]
     Header (signed body) = 1+1+1+8+8+8+16+4+4+2+8 = 61 bytes (token[0..61])
     Signature            = 64 bytes (Ed25519)
     Total                = 125 bytes (strictly <= 128 B CREDENTIAL_MAX)
     ```
   * **Implicit Signed Transcript (Zero Wasted Wire Bytes):**
     ```text
     transcript = b"confluence-cap-v1" || verifier_scope_kid(8B) || subject_peer_pubkey(32B) || token[0..61]
     ```
     Because the verifier binds its own `verifier_scope_kid` at `TokenAuthorizer` construction and Core already authenticates the 32-byte `subject_peer_pubkey` (`req.peer`) via `Noise_IK`, binding both implicitly into the signed transcript prevents cross-scope and cross-peer replay while spending zero bytes of the `128 B` credential budget on redundant key IDs.
   * **6 Explicit Flags & Fail-Closed Validation:**
     * Bit 0: `ALLOW_ENDPOINT`, Bit 1: `ALLOW_TRANSIT`, Bit 2: `ALLOW_STREAM`, Bit 3: `ALLOW_DATAGRAM`, Bit 4: `TARGET_IS_WILDCARD`, Bit 5: `TARGET_IS_PREFIX`, Bits 6–7: reserved (MUST be `0`).
     * Verifier **rejects fail-closed (`AuthDenied::Denied`)** on any invalid/contradictory combination: `TARGET_IS_WILDCARD && TARGET_IS_PREFIX`, zero kind bits (`!(ALLOW_ENDPOINT | ALLOW_TRANSIT)`), zero plane bits (`!(ALLOW_STREAM | ALLOW_DATAGRAM)`), non-zero reserved bits, `TARGET_IS_PREFIX` with `prefix_len == 0`, `!TARGET_IS_PREFIX` with `prefix_len != 0`, or non-zero `target_hash` under `TARGET_IS_WILDCARD`.
     * `target_hash` (128-bit) equals `BLAKE3_derive_key("confluence-cap-target-v1", target_slice)[..16]` (exact full `req.target.name()` bytes, or `&req.target.name().as_bytes()[..prefix_len]` when `TARGET_IS_PREFIX` is set).
   * **Cryptographic & Temporal Checks (`TokenAuthorizer` + Standalone `TokenIssuer`):**
     * Mandatory **`ed25519_dalek::VerifyingKey::verify_strict`** (rejecting small-order / malleable signatures).
     * Validates `not_before`, `expires_at`, `max_token_ttl`, and configurable `clock_skew` (default `30 s`) against injected `Arc<dyn WallClock>`, clamping granted `Lease::ttl` to remaining token lifetime.
     * Supports hot-swappable multi-key CA bundles (zero-downtime rotation via `issuer_kid`), **per-peer `serial` high-watermark CRL** (rejecting `serial <= revoked_watermark[subject]`), and revoked `issuer_kid` blocklists.
     * Standalone **`TokenIssuer`** produces compliant 125-byte tokens using an Ed25519 `SigningKey` and monotonic serial generator (usable in CLI tools, tests, and control-plane brokers).
     * Emits `Revocation::Peer` / `Revocation::All` over a generously sized `revocation_channel(1024)` (preventing `RevocationRecvError::Lagged` fail-closed scope wipes under bursts), and supports attaching external CRL streams post-build via `ScopeInstance::add_revocation_stream(rx)`.
     * Attaches typed `VerifiedClaims { subject, issuer_kid, serial, role_id, tenant_id, qos_profile, expires_at }` via `Lease::with_context(claims)` so Seam 4 handlers observe live claim updates via `SessionAuth::context::<VerifiedClaims>()` and `SessionAuth::changed().await`.
3. **Originator Credential Providers (Seam 3A):**
   * **`StaticCredentials`:** Precedence resolution `exact (verifier, target) -> longest prefix (verifier, prefix) -> verifier default -> empty` (or `CoreError::Unpublished` under `strict_missing = true`), wrapping bytes in auto-zeroizing `Credential::new(...)`.
   * **`RefreshingCredentials<F>`:** Wraps any async token-acquisition function/client `F` with per-`(verifier, target)` caching, **single-flight coalescing** (deduplicating concurrent refreshes for the same key across many active sessions), proactive refresh ahead of `refresh_margin` on injected `WallClock`/`Clock`, honoring `CredentialRequest::{is_refresh, prior}`, mapping transient broker outages to `CoreError::Timeout` / `CoreError::CarrierFailure { transient: true, .. }` (triggering Core's renewal retry backoff) and permanent rejections to `CoreError::Denied`.
4. **Static & Hot-Reloadable ACL Authorizers (`StaticAuthorizer`, `AclAuthorizer`, `acl` & `config-toml` features):**
   * **`StaticAuthorizer`:** Constant-time (`subtle::ConstantTimeEq` / `ct_eq`) static peer-and-shared-secret verifier with opt-in `toml` policy loader (`feature = "config-toml"`).
   * **`AclAuthorizer`:** Uses `RwLock<Arc<AclRules>>` for atomic hot-reloading without rebuilding `ScopeInstance` ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §8 item 7). Matches `req.peer`, `req.target` (explicitly matching the **full** requested transit name such as `"relay/bob"`, never stripped), `req.target.plane()`, and `req.publication_id`. On policy tightening/rule removal, emits targeted `Revocation::Peer`, `Revocation::Endpoint`, `Revocation::Transit`, or `Revocation::All` events automatically.
5. **Stateful QoS, Rate-Limiting & Concurrency Decorator (`QosAuthorizer`, `qos` feature):**
   * Wraps any inner `Authorizer` using the **mandatory copy-and-mutate idiom** (`let mut fwd: AuthRequest<'_> = req;`) — never calling `AuthRequest::new(...)` — preserving `session_id`, `publication_id`, and future `#[non_exhaustive]` fields.
   * **Bounded-Memory `ConcurrencyLimiter<K>`:** Acquires session-scoped RAII `SessionSlot` permits strictly when **`!req.is_renewal`** and attaches via `Lease::with_guard(slot)`. On `SessionSlot::drop`, decrements the active counter and **removes zero-count entries immediately** so limiter map memory remains strictly bounded to currently active peers/tenants/publications.
   * **Epoch-Scoped Quota Permits (`Lease::lease_guards`):** Acquires tier-dependent quota/entitlement reservations on **both** initial setup and renewal and attaches via `Lease::with_lease_guard(tier_permit)`. Core atomically swaps committed epoch permits (dropping retired permits outside internal locks) and drops uncommitted permits immediately on failed renewal.
   * **Session-Correlated Accounting & Shared `Arc<RateGate>` Shaping:** Tracks per-session state keyed by `req.session_id` and supports both per-session and **shared `Arc<RateGate>`** per-peer / per-tenant aggregate shaping (keyed off `VerifiedClaims::tenant_id` / `qos_profile` or `req.peer`).
   * **Atomic Dual-Bucket `TokenBucketGate` & Correct Error Semantics:** Injects `Arc::clone(&runtime.clock)` at construction. Checks **both** byte and packet token buckets **atomically before consuming tokens from either bucket** (preventing partial token burn on rejected packets). Enforces independent `Direction::Ingress` / `Direction::Egress` budgets:
     * Datagram: `DatagramAction::Allow` / `Drop` / `Close(CoreError::Revoked)` (only on explicit abuse/revocation threshold).
     * Stream: `StreamAction::Allow` / `Delay(dur)` — and if pacing delay exceeds `max_stream_delay` (default **`2 s`**), returns **`StreamAction::Close(CoreError::Busy)`** (`FailureClass::DestinationApp`, retryable), strictly reserving `CoreError::Revoked` for explicit policy/abuse revocation!
6. **Host-Sovereign Composition:** Exposes `compose_sovereign(local: Arc<dyn Authorizer>, external: Arc<dyn Authorizer>) -> Arc<IntersectAuthorizer>` directly over Core's `IntersectAuthorizer::new`, guaranteeing local veto precedence, shorter TTL, fail-closed `TrafficGate` intersection, concatenated `guards` & `lease_guards`, and local-precedence `AuthExtensions`.

#### 3.3.5 `confluence-std-routing` — Seam 2 Path Selection, Failover, Racing & Opt-In DNS Wrapper

100% runtime-agnostic (`#![forbid(unsafe_code)]`, zero `tokio`, zero OS I/O under every feature). Implements Seam 2 purely with zero credentials and zero raw downstream hop addresses:

1. **`StaticPathTable` (`PathSource`):**
   * Interior-mutable (`RwLock<Arc<RouteTable>>`) hot-reloadable multi-candidate routing table mapping `(PublicKey, Option<endpoint>, Plane)` to ranked candidate templates (`first_channel`, `first_locator`, `hops: Vec<HopSpec>`, static priority, configured MTU).
   * Allocates monotonically unique non-zero `ExplicitPath::id` per dial attempt (never reusing a template ID across concurrent dials, [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §6.2).
   * **Implements `resolve_path_with_min_mtu`:** Filters out any candidate whose configured or observed live MTU is `< min_mtu` before returning the highest-ranked viable `ExplicitPath`, failing cleanly with `CoreError::NoPath` if none qualify.
2. **`FailoverPathSource<P>` (`PathSource` combinator, `failover` feature):**
   * **Explicitly overrides `resolve_path_with_min_mtu`** to forward `min_mtu` and keeps the returned future strictly **cancellation-safe** under `scope.setup_timeout()` and `ScopeInstance::begin_shutdown()`.
   * Maintains per-candidate health scores, observed live MTU ceilings, per-hop penalty scores, and exponential cooldowns driven strictly by injected `Arc<dyn Clock>`.
   * **All-in-Cooldown Earliest-Expiry Recovery Probe Rule:** If *every* MTU-eligible candidate for `(peer, endpoint, plane)` is currently in cooldown, rather than starving with `CoreError::NoPath` after a synchronized transient outage, selects the single candidate with the **earliest cooldown expiry** as a bounded recovery probe.
   * **Structured `PathOutcome` & `FailureClass` Reaction (Strictly Non-Blocking in `report_outcome`):**
     * `PathOutcome::Established { mtu }`: clears cooldowns, records authenticated `mtu`.
     * `PathOutcome::MtuChanged { mtu }`: updates observed live MTU ceiling so subsequent dials with higher `min_mtu` automatically select wider paths.
     * `PathOutcome::Closed`: clears active dial tracking with zero penalty.
     * `PathOutcome::Failed(err)` branched strictly by `err.failure_class()`:
       * `FailureClass::PathFailure`: applies exponential cooldown to the failing candidate; if `CoreError::HopRejected { index, .. }`, additionally penalizes intermediate hop `hops[index as usize]` across all routes traversing it; if `CoreError::MtuTooSmall(mtu)`, records the tighter MTU ceiling for that candidate.
       * `FailureClass::DestinationPolicy` / `FailureClass::DestinationApp` / `FailureClass::LocalInvalid`: leaves transport path health intact (never falsely poisons healthy paths).
       * `FailureClass::LocalAuth`: records local credential health telemetry without penalizing transport paths.
   * Gracefully ignores unrecognized `path_id`s from ad-hoc `dial_*_via` calls ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §8 item 8).
3. **`PathRacer` / `StagedPathRacer` (Happy Eyeballs Originator Helper, `racer` feature):**
   * Races ranked candidate `ExplicitPath`s concurrently via `ScopeInstance::dial_stream_staged_via` / `ScopeInstance::dial_datagram_staged_via` on injected `Clock`:
     * **Staggered Schedule:** Launches candidate `0`, then staggers subsequent candidates by `head_start` (default `150 ms`) up to **`max_parallel = 3`** concurrent in-flight attempts.
     * **Immediate Launch on Early Failure:** If an active attempt fails with `FailureClass::PathFailure` before `head_start` elapses, launches the next queued candidate immediately without waiting out the remainder of `head_start`.
     * **Fail-Fast Stop on Terminal Destination Errors:** Immediately halts launching further candidates (and aborts in-flight attempts) upon `FailureClass::DestinationPolicy` or `FailureClass::DestinationApp`.
     * **Clean Separation of Winning-Race Drop vs. Fallback Re-Dial:** Selects the winner before 1.0 RTT confirmation (comparing RTT and authenticated `StagedStream::mtu()` / `StagedDatagram::mtu()`), drops losing staged handles immediately (zero destination `EndpointHandler::open` side effects, reporting `PathOutcome::Closed`), and invokes `winner.confirm().await`. If `confirm()` itself fails with `FailureClass::PathFailure`, `PathRacer` cleanly re-dials the next viable candidate rather than aborting prematurely.
4. **`DnsResolvingPathSource<P>` (`dns` feature — Opt-In Originator DNS Wrapper):**
   * Wraps an inner `PathSource` using an executor-agnostic async `HostResolver` trait (with an optional Tokio implementation in `confluence-std-net` under `feature = "dns"`), resolving symbolic `"hostname:port"` first-hop locators strictly on the Originator into literal `SocketAddr` bytes (with optional loopback/private-CIDR policy filters, TTL caching on injected `Clock`, and full cancellation safety under `scope.setup_timeout()`) while keeping base `confluence-std-net` carriers strictly literal-only and SSRF-safe.

#### 3.3.6 `confluence-std-relay` — Out-of-Core Blind Passive Relay

Strictly separates **Passive Relay** from **Active Transit** per Core Invariant #5:

* **Architectural Decoupling (Runtime-Agnostic Core + Optional Socket Adapter):**
  * Default `confluence-std-relay` is **100% runtime-agnostic (`#![forbid(unsafe_code)]`, zero `tokio`, zero OS sockets)**. All presence tables, Noise_IK registration, cookie challenges, replay caches, standby stream pools, datagram bindings, and Seam 4 `StreamTransitHandler` / `DatagramTransitHandler` implementations depend only on `confluence-core` (`Runtime`, Seam 1, Seam 4, `PublicKey::scope_kid()`, `Authorizer`, `TransitRevoker`) and `confluence-std-util`.
  * The optional `net` feature registers the relay's byte-0 handlers (`0x50..=0x59`) onto `confluence-std-net`'s `UdpSocketMux` and `SharedStreamDemuxListener`.
* **Structurally Zero Outbound Dialing:**
  * `RelayServer` holds **no** `StreamCarrier` and **no** `DatagramCarrier` capable of dialing arbitrary peer addresses — it can only accept inbound connections/packets from NAT-traversing passive clients and match them to inbound Core transit opens.
* **Mandatory Separate Registration `Authorizer` & Stateless Flood Defense:**
  * `RelayServer` requires a dedicated **registration `Authorizer`** (distinct from the Core Scope's transit `Authorizer`!) evaluating whether a passive client is permitted to claim a presence slot — preventing open relay registration DoS and memory/FD exhaustion.
  * **Explicit Distinct Domain Separation Strings** (disjoint from Core v1 and `NoiseLink`):
    * `"Noise_IK_25519_ChaChaPoly_BLAKE3+confluence-relay-v1"` — registration `Noise_IK` handshake;
    * `"confluence-relay-v1-mac1"` — pre-DH `mac1` on `RELAY_HELLO (0x50)` / `RELAY_REGISTER (0x52)`;
    * `"confluence-relay-v1-wake"` — authenticated stream activation MAC derivation;
    * `"confluence-relay-v1-unreg"` — authenticated presence withdrawal MAC derivation.
  * **Stateless Cookie Challenge & Replay Protection:** Under registration load, `RELAY_CHALLENGE (0x51)` emits a stateless **XChaCha20-Poly1305** encrypted cookie bound to the client's canonical source tag (rotating server cookie secret on injected `Clock`). Registration enforces `SetupReplay`-equivalent ephemeral deduplication + `±30 s` wall-clock timestamp freshness via injected `WallClock` / `Clock`.
  * **Single Forward-Secret Noise Msg 2 Reply & Ownership Isolation:** `RELAY_REGISTER_OK (0x53)` returns the single forward-secret `Noise_IK` Message 2 reply establishing per-presence session keys for keepalives, activation MACs, NAT rebinds, and deregistration. Presence slots are bound strictly to the registering client's `PublicKey` (default target suffix: `PublicKey::scope_kid()` lowercase hex); no distinct or unauthenticated keypair can overwrite, hijack, or deregister an active presence.
* **Named Transit Exposure & Instant Circuit Revocation via `TransitRevoker`:**
  * Exposes Stream and Datagram presence pools strictly as Seam 4 `StreamTransitHandler` (`PassiveStreamTransit`) and `DatagramTransitHandler` (`PassiveDatagramTransit`), published via `scope.publish_stream_transit_prefix("relay/", ...)` and `scope.publish_datagram_transit_prefix("relay/", ...)`.
  * Passing `guard.revoker()` (`Option<TransitRevoker>`) into the relay registry ensures that whenever a passive client sends authenticated `RELAY_DEREGISTER (0x55)` (`"confluence-relay-v1-unreg"`), drops its control link, or expires its keepalive TTL on the injected `Clock`, the relay **immediately invokes `revoker.revoke_target(suffix)`** — terminating only active Core circuits targeting that exact withdrawn presence without disturbing any sibling presences!
* **Blind Forwarding, Authenticated Activation, NAT Rebind & Pool Bounds:**
  * **Stream Plane:** Passive clients maintain a bounded standby pool (**`target_standby = 4`**, **`max_standby_per_target = 16`**, plus periodic `Clock`-driven idle sweep) checked in with `RELAY_STREAM_CLAIM (0x56)`. On `PassiveStreamTransit::open(target, auth)`, the relay pops one idle stream, writes the **authenticated 17-byte `RELAY_STREAM_ACTIVATE (0x57)`** (`[0x57 | mac:16B]` derived under `"confluence-relay-v1-wake"` + stream claim nonce), and hands the raw stream immediately to Core as `BoxedStream`. Core writes raw `SETUP_FWD (0x11)` afterward; the passive client verifies and consumes the 17-byte activation header and feeds the untouched stream directly into `Node::accept_stream`!
  * **Datagram Plane:** Passive clients establish and refresh NAT pinholes via `RELAY_DG_BIND (0x58)` and `RELAY_KEEPALIVE (0x54)`.
    * **NAT-Rebind Handling:** An authenticated `RELAY_DG_BIND (0x58)` carrying a valid control MAC and higher monotonic sequence atomically updates the presence's remote `SocketAddr` without tearing down active Core circuits.
    * **Multiplexed Envelope & Exact `TrySendError` Rollback:** `RELAY_DG_FORWARD (0x59)` frames packets as `[0x59 | binding_id:4B | opaque_dgram]` (`5 B` overhead, subtracted via `ChannelCaps::with_overhead(5)`). On inner `try_send` failure, the relay strips the `5 B` header restoring exact `payload()`, `headroom()`, and `tailroom()`, and transforms inner `MtuTooSmall(m)` to **`MtuTooSmall(m.saturating_sub(5))`**.
    * **Optional 0-Byte Direct-Link Mode:** When a presence owns a dedicated unshared UDP link/socket, forwards opaque Core `PacketBuf`s directly with `0 B` overhead.
* **Client-Side Passive Connector (`PassivePresenceClient`, `client` feature):**
  * Runtime-agnostic background task (`Runtime` clock + spawner) managing registration, **`RelayStartup::{Degraded (default), Strict}`** (`probe_only` flag, `10 s` initial registration timeout), exponential reconnect backoff, standby stream replenishment, NAT keepalives, NAT-rebind updates, direct handoff of activated streams/links into `Node::accept_stream` / `Node::attach_datagram`, and lock-free **`RelayLinkStats`** telemetry.

#### 3.3.7 `confluence-std-edge` — Seam 4 Application Edge Adapters

Demonstrates every Seam 4 capability with zero coupling to `confluence-std-policy`, `confluence-std-routing`, `confluence-std-relay`, or `confluence-std-tokio`:

* **Pluggable App-Layer RBAC Hook (`SessionPolicyHook`):**
  * Accepts an optional `Arc<dyn Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync>` callback evaluated both on `open()` (mapping rejection to `CoreError::Denied` -> `TARGET_DENIED`) and reactively inside a task observing `auth.changed().await` (spawned via injected `TaskSpawner`), automatically terminating or downgrading sessions if live claims change on in-band renewal — **zero double-auth inside the application protocol**.
* **Multi-Target Dispatch, Session Correlation & Pluggable Origin Dialer Closure:**
  * Single handler instances can be published under multiple endpoint names and dispatch directly on `auth.target()` (`Some(TargetRef::Endpoint { name, plane })`), correlating logs/metrics via `auth.session_id()`.
  * Originator forwarders (`TcpForwardOrigin`, `UdpForwardOrigin`, `Socks5OriginProxy`) accept a caller-supplied async dialer closure (defaulting to `scope.dial_stream` / `scope.dial_datagram`), allowing embedders to plug in `PathRacer` / `StagedPathRacer` or explicit `dial_*_via` calls with zero dependency from `std-edge` on `std-routing`.
* **`E2eStreamIo` / `E2eStreamReadIo` / `E2eStreamWriteIo` (`tokio` feature):**
  * Zero-overhead `tokio::io::AsyncRead` / `AsyncWrite` adapters over `E2eStream`, `E2eStreamRead`, and `E2eStreamWrite` mapping `CoreError` to semantic `std::io::ErrorKind` (`UnexpectedEof`, `TimedOut`, `WouldBlock`, `ConnectionRefused`, `PermissionDenied`, `BrokenPipe`, etc.) while **preserving the original `CoreError` inside `std::io::Error::new(kind, err)`** so callers inspect the exact cause via `std::error::Error::source()` / `downcast_ref::<CoreError>()`.
* **Reference Edge Adapters:**
  1. **`TcpForwardEndpoint` (`StreamEndpointHandler`) & `TcpForwardOrigin` (`tcp-forward` + `tokio`):**
     * `TcpForwardOrigin::bind(...)` returns a **`BoundForward`** handle exposing the bound local `SocketAddr` (supporting ephemeral `:0` binding), graceful shutdown trigger, and lock-free **`ForwardStats`**.
     * Bridges local TCP sockets with 1:1 `E2eStream`s, preserving independent half-close (`ST_FIN` <-> TCP `shutdown(Write)`), cleanly surfacing `CoreError::UnexpectedEof` as TCP reset vs. `Ok(0)` as clean FIN, and mapping local open errors accurately (`ECONNREFUSED` -> `TargetRefused`, concurrency cap -> `Busy`, RBAC denial -> `Denied`, route/connect failure -> `TargetUnreachable`).
  2. **`UdpForwardEndpoint` (`DatagramEndpointHandler`) & `UdpForwardOrigin` (`udp-forward` + `tokio`):**
     * `UdpForwardOrigin::bind(...)` returns `BoundForward` (`SocketAddr`, shutdown, `ForwardStats`) and manages per-local-client flows with **`max_flows = 256`**, **dial-in-flight packet coalescing (`per_flow_queue_cap = 32`)** so initial datagram bursts arriving while `dial_datagram` is completing are delivered in order once established, and **`60 s` `Clock`-driven idle flow eviction** (zero `std::time::Instant`).
     * Destination `open(auth, mut payload_mtu: MtuWatch)` calls `let mut max_app = payload_mtu.sample()` on open and spawns a watcher on `payload_mtu.changed().await` that dynamically enforces live payload bounds and immediately closes the local UDP session socket once `changed().await` returns `None`. Originator tracks `e2e.payload_mtu_watch()` and handles `CoreError::MessageTooLarge(max)` cleanly without closing the flow.
  3. **`Socks5OriginProxy` (`socks5` + `tokio`):**
     * Local SOCKS5 listener supporting `CONNECT` and `UDP ASSOCIATE`, resolving targets via a pluggable `TargetResolver` trait returning `(PublicKey, endpoint_name, Plane)` and dialing through the pluggable dialer closure.
  4. **`TunL3Adapter` (`tun`, explicitly opt-in privileged):**
     * Bridges raw IPv4/IPv6 L3 packets from an OS TUN device over `E2eDatagram` / `DatagramEndpointHandler`, tracking live `payload_mtu_watch()` / `payload_mtu: MtuWatch` to update interface MTU or synthesize ICMPv4 Fragmentation Needed / ICMPv6 Packet Too Big on oversize packets. Explicitly documents its root/`CAP_NET_ADMIN` OS requirement ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §9), keeping all other `std` crates strictly rootless.
  5. **`NestedOverlayAdapter` (`nested`, 100% runtime-agnostic, zero OS deps):**
     * Demonstrates zero-cost Core-over-Core nesting on **both** Originator and Destination sides:
       * **Originator Datagram:** Wraps an outer `E2eDatagram` via **`E2eDatagram::into_link() -> E2eDatagramLink`** (inheriting live `payload_mtu_watch`, stable `LinkId`, and Core's domain-separated per-peer `source_tag()`).
       * **Originator Stream (`NestedE2eStream`):** Wraps outer `E2eStream` in a thin `IntoStreamHalves` newtype that derives a domain-separated 16-byte **`source_tag()`** from `e2e.peer()` (`derive_source_tag("confluence-std-nested-stream-source-tag", e2e.peer().as_bytes())`), isolating inner Stream flood cookies per outer peer (since `E2eStream`'s built-in `IntoStreamHalves` defaults `source_tag()` to `[0; 16]`).
       * **Server-Side Seam 4 Bridge:** On the outer Destination (where Seam 4 returns `BoxedStream` / `Arc<dyn DatagramLink>`), `NestedOverlayAdapter` allocates a local `ByteRingPipe` (Stream) or paired `BoundedPacketQueue` `DatagramLink` (Datagram, deriving `source_tag()` from `auth.peer()` and inheriting `payload_mtu: MtuWatch`), returns one end to the outer Scope's Seam 4 bridge, and feeds the opposite end directly into `inner_node.accept_stream(...)` / `inner_node.attach_datagram(...)`!
       * **Explicit 2-Level Headroom/Tailroom Math & Safe Re-Copy Fallback:**
         * Inner Core (`14 B` H, `16 B` T) + outer Core (`14 B` H, `16 B` T) + outer `NoiseLink` (`13 B` H, `16 B` T) + outer `Pmtu` (`1 B` H, `0 B` T) + outer `Relay` (`5 B` H, `0 B` T) = **`47 / 64 B` headroom, `48 / 64 B` tailroom** (zero-copy).
         * Adding an inner `NoiseLink` (`+13 B` H, `+16 B` T) = **`60 / 64 B` headroom, `64 / 64 B` tailroom** (exact fit, zero-copy).
         * Whenever remaining `pkt.headroom()` or `pkt.tailroom()` at the nesting boundary is below the required outer margin (e.g., deeper >2-level stacking), `NestedOverlayAdapter` **re-buffers into a fresh `PacketBuf::from_payload(pkt.payload())`** (restoring full `64 B` H / `64 B` T) before calling `try_send`, guaranteeing the outer `E2eDatagram` session never terminates with `CoreError::InvalidParameter`.
       * **Explicit Outer Physical Wire MTU Floors** (for inner Datagram Plane `DATAGRAM_MIN_MTU = 1152 B` + outer `DG_OVERHEAD = 30 B`):
         * **Bare outer `E2eDatagram`:** `>= 1182 B` (`1152 + 30`).
         * **Outer wrapped (`NoiseLink` `29` + `Pmtu` `1` + `Relay` `5` = `35 B`):** `>= 1217 B` (`1182 + 35`, fitting comfortably inside the `1232 B` `DATAGRAM_MTU` baseline).
         * **Outer wrapped + inner `NoiseLink` (`+29 B`):** `>= 1246 B` (`1217 + 29`, enabled seamlessly via DPLPMTUD above `1232 B`).

#### 3.3.8 `confluence-std-host` — Open, Pluggable Host Assembly & Lifecycle Framework

`confluence-std-host` is an **open, trait-driven composition framework** — strictly optional for embedders, zero closed protocol or plugin enums, two-phase transactional startup, and zero default network control endpoints.

```mermaid
flowchart LR
    subgraph OpenRegistries["confluence-std-host (Open Trait Registries)"]
        Demux["IngressDemuxRegistry (Byte-0 Predicate -> Handler / Sub-Listener)"]
        Carriers["CarrierFactoryRegistry (Dyn*Carrier + Shared*Carrier + ListenerStarter)"]
        Plugins["PluginRegistry (Kind -> PathSource / Authorizer / Creds / Revocations)"]
        Edges["EdgeRegistry (Kind -> Seam 4 Handlers + PublishGuard Lifecycle)"]
        Admin["Admin & Telemetry Registry (Core Stats + Local 0600 AdminSocket)"]
    end

    subgraph CoreHost["confluence-core"]
        Node["Node (Shared Runtime / Clock)"]
        Scopes["ScopeInstance(s) (Unlinkable ScopeKids)"]
    end

    Demux -->|"SETUP_FWD / SETUP_FRAG + precheck + DatagramIngress"| Node
    Demux -->|"Non-Core Byte-0 (!is_stream/!is_core, TLS 0x16)"| ExtProto["Any Outer Protocol or Encapsulating Seam 1 Listener"]
    Carriers -->|"register_*_carrier / StaticTransit / DynamicTransit"| Scopes
    Plugins -->|"ScopeBuilder + add_revocation_stream"| Scopes
    Edges -->|"publish_* -> PublishGuard / TransitRevoker"| Scopes
    Admin -->|"node.stats() / scope.stats()"| Node
    Admin -->|"In-Process API / 0600 Unix Socket"| LocalAdmin["Local-Only Admin Control"]
```

**Six Open Composition & Operational Contracts (Zero Closed Enums):**

1. **Open Byte-0 Ingress Demuxing (`IngressDemuxRegistry`):**
   * Accepts arbitrary `StreamIngressRoute` and `DatagramIngressRoute` registrations keyed by unique route ID, byte-0 predicate, and priority order — supporting both stateless non-Core handlers and **Pattern A encapsulating Seam 1 listeners** whose unwrapped inner streams/links attach back into `Node::accept_stream` / `Node::attach_datagram` (capturing and janitor-tracking every `DatagramIngress` handle directly rather than calling `Node::serve_datagram_listener`).
   * **Mechanical Conflict Validation at Registration Time:**
     * On Datagram listeners: Core's route claims `wire::outer::is_datagram(b)` (unknown-source creation gated by `(b == SETUP_FWD || b == SETUP_FRAG) && node.precheck_datagram_setup(&pkt)`). Any non-Core route claiming a byte `b` where `wire::outer::is_core(b)` is `true` is rejected immediately (`CoreError::InvalidParameter`).
     * On Stream listeners: Core's route claims `b == wire::outer::SETUP_FWD` (`0x11`). Any non-Core route claiming a byte `b` where **`wire::outer::is_stream(b) || wire::outer::is_reserved(b)`** is `true` is rejected immediately, while **TLS `0x16`** (`!is_stream(0x16) && !is_reserved(0x16)`) is explicitly permitted and evaluated before fallback rules.
   * There is **NO** closed `enum Mode { Core, Relay }` anywhere in `confluence-std-host`.
2. **Open Object-Safe Carrier & Listener Registry (`CarrierFactoryRegistry`):**
   * Because Seam 1 `StreamCarrier` / `DatagramCarrier` use RPITIT and are non-object-safe, `confluence-std-host` defines narrow host-local erasure traits plus zero-privilege wrapper newtypes implementing Core's Seam 1 traits directly:
     ```rust
     pub trait DynStreamCarrier: Send + Sync + 'static {
         fn caps(&self) -> ChannelCaps;
         fn dial_stream<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
     }
     #[derive(Clone)]
     pub struct SharedStreamCarrier(Arc<dyn DynStreamCarrier>);
     // impl StreamCarrier for SharedStreamCarrier { type Stream = BoxedStream; ... }

     pub trait DynDatagramCarrier: Send + Sync + 'static {
         fn caps(&self) -> ChannelCaps;
         fn open_link<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
     }
     #[derive(Clone)]
     pub struct SharedDatagramCarrier(Arc<dyn DynDatagramCarrier>);
     // impl DatagramCarrier for SharedDatagramCarrier { type Link = Arc<dyn DatagramLink>; ... }

     pub trait StreamListenerStarter: Send + Sync + 'static {
         fn start(&self, node: Arc<Node>) -> BoxFuture<'_, Result<ListenerHandle, CoreError>>;
     }
     pub trait DatagramListenerStarter: Send + Sync + 'static {
         fn start(&self, node: Arc<Node>) -> BoxFuture<'_, Result<ListenerHandle, CoreError>>;
     }
     ```
   * Blanket impls `impl<C: StreamCarrier> DynStreamCarrier for C` and `impl<C: DatagramCarrier> DynDatagramCarrier for C` let any statically stacked carrier (`NoiseLinkCarrier<PmtuCarrier<UdpSocketMux>>`, third-party `QuinnCarrier`, etc.) register under an arbitrary string name, install into `ScopeInstance::register_*_carrier`, **and** be retrieved by carrier name as `Arc<SharedStreamCarrier>` / `Arc<SharedDatagramCarrier>` so `EdgeRegistry` constructs Core's **`StaticTransit::new(carrier, locator)`** and **`DynamicTransit::new(carrier)`** directly with zero type-system impedance! Every `StreamListenerStarter` / `DatagramListenerStarter` returns a stoppable `ListenerHandle` for transactional rollback and clean shutdown.
3. **Open Policy, Credential & Routing Registry (`PluginRegistry`):**
   * Trait factories constructing `Arc<dyn PathSource>`, `Arc<dyn CredentialProvider>`, `Arc<dyn Authorizer>`, and post-build `RevocationReceiver` streams (wired via `ScopeInstance::add_revocation_stream`).
   * Passes `(keypair.public_key(), keypair.scope_kid(), &runtime)` into every `AuthorizerFactory` so per-scope verifiers bind `scope_kid` and `Arc::clone(&runtime.clock)` cleanly at build time, supporting declarative `IntersectAuthorizer::new(local, external)` composition.
4. **Open Endpoint, Transit & Originator Registry (`EdgeRegistry`):**
   * Trait factories producing `Arc<dyn StreamEndpointHandler>`, `Arc<dyn DatagramEndpointHandler>`, `Arc<dyn StreamTransitHandler>`, `Arc<dyn DatagramTransitHandler>` (including `StaticTransit<SharedStreamCarrier>` / `DynamicTransit<SharedDatagramCarrier>` looked up by carrier name), or managed originator tasks (`BoundForward`).
   * Owns a keyed handle table holding every `PublishGuard` (plus its `PublicationId` and `Option<TransitRevoker>`) so publications can be inspected, live-reloaded, or cleanly unpublished individually at runtime. Holds strictly `WeakNode` / `WeakScope` inside all callbacks and background tasks to prevent `Arc` cycles.
5. **Two-Phase `prepare()` (`--check`) & Transactional `start()`:**
   * **`HostPlan::prepare(config) -> Result<PreparedHost, HostError>`:** Parses and validates every config section, keyfile reference, ACL/capability policy, route table, byte-0 predicate disjointness, and carrier/plugin/edge factory resolution with **zero OS side effects** (zero bound sockets, zero spawned tasks, zero filesystem mutations) — directly backing `--check` / dry-run validation.
   * **`PreparedHost::start() -> Result<HostRuntime, HostError>`:** Binds listeners, installs carriers, mounts scopes, publishes endpoints/transits, and launches managed originators **transactionally**. If any step fails (e.g., port conflict on listener #3 or strict relay probe failure), `start()` immediately rolls back every prior step (stopping already-started `ListenerHandle`s, dropping `PublishGuard`s, calling `node.begin_shutdown_all()`, and removing mounted scopes) without leaking sockets or tasks.
6. **Open Telemetry, Local-Only Unix `AdminSocket` (`admin-local`), `confluence-keygen` & Graceful Drain:**
   * **Telemetry:** Exports `node.stats()` (`NodeStats`) and per-scope `scope.stats()` (`ScopeStats` via `node.scopes()`) verbatim alongside an open map of `TelemetryContributor` trait objects (each emitting its own namespaced schema).
   * **Portable Owner-Only Unix `AdminSocket` (`feature = "admin-local"`):** Strictly local Unix domain socket (never listening on TCP by default; honoring Core Invariant #10). Enforces mode **`0600`**, verifies **`peer_cred().uid() == socket_metadata.uid()`** on every accepted connection, bounds command lines to **`1024 B`** with a **`2 s`** read/write timeout, and exposes concrete local admin commands: `stats`, `scopes`, `revoke-peer <pk>`, `unrevoke-peer <pk>`, `is-vetoed <pk>`, `revoke-endpoint <scope> <name>`, `revoke-transit <scope> <name>`, `set-under-load <scope> <auto|on|off>`, `reload`, and `shutdown`.
   * **`confluence-keygen` CLI Tool (`cli-keygen` feature):** Zero-privilege CLI generating X25519 `ScopeKeypair`s (writing `0600` secret files, printing public key + `ScopeKid`, never logging `SecretHex`) and Ed25519 CA issuer keypairs / signed 125-byte capability tokens via `TokenIssuer`.
   * **Coordinated Graceful Shutdown (`HostRuntime::shutdown(deadline: Duration)` — Keep-UDP-Links-Alive-During-Drain Rule):**
     1. Calls `node.begin_shutdown_all()` (fences `add_scope`, closes node ingress, cancels Category I setups in `0 ms`, initiates `ST_FIN` on active streams while keeping `AuthGate` open for draining Stream Destination renewals, closes Datagram sessions & Transits).
     2. Signals outer listeners to stop accepting *new* connections/peers — **explicitly keeping active `UdpSocketMux` TX/RX pumps and attached `DatagramLink` sockets alive during drain** so Core's best-effort `50 ms` `DG_CLOSE` / `e2e::DG_CLOSE` and `ST_FIN` close frames actually flush onto the wire!
     3. Polls `node.is_drained()` on the injected `Clock` until drained or `deadline` elapses.
     4. Stops UDP mux pumps, drops all held `PublishGuard`s, detaches remaining idle `DatagramPort`s, closes `AdminSocket`, and releases `Arc<Node>` / `Arc<ScopeInstance>`.

---

## 4. Mandatory Replacement Boundaries (Per Crate)

### 4.1 Suite-Wide Replacement Matrix

| Reference Crate | Core Seam(s) Implemented / Consumed | Concrete Third-Party Drop-In Replacements | Sibling `std` Crates Impacted on Swap-Out |
| --- | --- | --- | --- |
| **`confluence-std-util`** | None (internal helper only; consumes `Clock`, `PacketBuf`) | Standard `async-channel`, `crossbeam`, `governor`, or crate-local helpers in third-party crates | **0** *(never appears in cross-crate public trait signatures)* |
| **`confluence-std-tokio`** | `runtime::{Clock, TaskSpawner, Runtime}` | `smol` / `async-io` adapter, `compio` / `monoio` adapter, `embassy` timer/executor, or `confluence_core::testing::TestRuntime` | **0** *(leaf-isolated; zero Layer 1–3 crates depend on it)* |
| **`confluence-std-net`** | Seam 1 (`StreamCarrier`, `StreamListener`, `IntoStreamHalves`, `DatagramCarrier`, `DatagramListener`, `DatagramLink`, `DatagramIngress`, `wire::outer`, `precheck_datagram_setup`) | QUIC (`quinn` streams + RFC 9221 datagrams), WebSocket / HTTP/3 carrier, AF_XDP / io_uring UDP carrier, Bluetooth / serial carrier, or `memory_*_channel` | **0** *(all wrappers, relay core, policy, routing, edge, and host speak strictly Seam 1 traits)* |
| **`confluence-std-transport`** | Seam 1 vertical decorators (`StreamCarrier`/`DatagramCarrier` -> `StreamCarrier`/`DatagramCarrier`, `MtuWatch`, `ChannelCaps`, `TrySendError`, `PacketBuf`) | Custom DTLS/WireGuard-style link wrapper, `yamux`/`smux` muxer, KCP/QUIC Stream-over-Datagram, or raw unwrapped carriers | **0** *(every wrapper is transparent over Seam 1 traits and `LinkId`)* |
| **`confluence-std-policy`** | Seam 3A (`CredentialProvider`), Seam 3B (`Authorizer`, `IntersectAuthorizer`, `Lease`, `TrafficGate`, `SessionGuard`, `AuthExtensions`, `Revocation*`, `add_revocation_stream`) | OIDC / OAuth2 / JWT token broker & verifier, SPIFFE/SPIRE SVID verifier, OPA / Cedar policy engine, Redis-backed distributed concurrency/quota shaper, or mTLS CA | **0** *(Core mediates Seam 3A/3B; edge endpoints inspect claims via pluggable `SessionPolicyHook`)* |
| **`confluence-std-routing`** | Seam 2 (`PathSource::{resolve_path, resolve_path_with_min_mtu, report_outcome}`, `ExplicitPath`, `HopSpec`, `PathOutcome`, `StagedStream`, `StagedDatagram`) | Kademlia DHT peer router, centralized SDN / control-plane route controller, DNS-SRV / Consul service mesh router, or static inline `ExplicitPath` calls (`dial_*_via`) | **0** *(Core mediates Seam 2 exclusively through `PathSource` and `ExplicitPath`)* |
| **`confluence-std-relay`** | Seam 4 (`StreamTransitHandler`, `DatagramTransitHandler`, `PublishGuard`, `TransitRevoker`), Seam 1 (`accept_stream`, `attach_datagram`), Seam 3B (`Authorizer` for registration), `PublicKey::scope_kid()`, `wire::outer` | Tailscale DERP-style HTTP/TLS relay, TURN (RFC 8656) relay, custom enterprise rendezvous broker, or omitted entirely in direct-routed networks | **0** *(Core sees only named prefix transits and normal inbound streams/links)* |
| **`confluence-std-edge`** | Seam 4 (`StreamEndpointHandler`, `DatagramEndpointHandler`, `SessionAuth`, `E2eStream`, `E2eDatagram`, `E2eDatagramLink`, `payload_mtu: MtuWatch`) | Embedded gRPC / HTTP/2 / Cap'n Proto server, Postgres/SSH proxy, custom VPN / WireGuard L3 bridge, or direct in-process application handlers | **0** *(Core mediates Seam 4 via endpoint handler traits and `E2e*` handles)* |
| **`confluence-std-host`** | `Node`, `ScopeInstance`, `NodeBuilder`, `ScopeBuilder`, `ScopeStats`, `NodeStats`, `wire::outer`, `PublishGuard`, `StaticTransit`, `DynamicTransit` | Bespoke application `main()` / daemon framework, systemd/Kubernetes operator controller, or mobile/browser SDK driving `Node` & `ScopeInstance` directly | **0** *(top of DAG; zero lower crates depend on it)* |

### 4.2 Per-Crate Seam Contracts & Swap-Out Guarantees

1. **Swapping `confluence-std-tokio` (Leaf Runtime Adapter):**
   * *Boundary:* Every `std` protocol/policy/routing/relay/edge/host component accepts `confluence_core::runtime::Runtime` (or `Arc<dyn Clock>` / `Arc<dyn TaskSpawner>`).
   * *Proof:* Substituting a `smol` runtime adapter or `confluence_core::testing::TestRuntime` requires changing a single line at process bootstrap; all `transport`, `policy`, `routing`, `relay` (core), `edge` (core), and `host` (core) crates compile and pass tests unmodified.
2. **Swapping `confluence-std-net` (Native OS Carriers):**
   * *Boundary:* Upper layers interact solely through `StreamCarrier`, `StreamListener`, `DatagramCarrier`, `DatagramListener`, `IntoStreamHalves`, and `DatagramLink`.
   * *Proof:* Replacing `TcpCarrier`/`UdpSocketMux` with a QUIC carrier (`quinn`) or WebSocket carrier plugs directly into `NoiseLinkCarrier<C>`, `PmtuCarrier<C>`, `StaticTransit<C>`, `DynamicTransit<C>`, `ScopeInstance::register_*_carrier`, and `CarrierFactoryRegistry` with zero changes to any sibling crate.
3. **Swapping `confluence-std-transport` (Wrappers & Cross-Plane Adapters):**
   * *Boundary:* Each wrapper consumes and exports standard Seam 1 traits, preserving `LinkId` transparency and `ChannelCaps`/`MtuWatch` algebraic composition.
   * *Proof:* Removing `NoiseLink` or replacing `DgramOverStreamCarrier` with a third-party SCTP/QUIC datagram carrier changes only the carrier stack type at registration time; `net`, `policy`, `routing`, `relay`, `edge`, and `host` remain completely unaware of intermediate wrappers.
4. **Swapping `confluence-std-policy` (Seam 3A/3B):**
   * *Boundary:* `ScopeBuilder::with_credentials(Arc<dyn CredentialProvider>)` and `ScopeBuilder::with_authorizer(Arc<dyn Authorizer>)` plus `ScopeInstance::add_revocation_stream(RevocationReceiver)`.
   * *Proof:* Dropping in an OIDC/SPIFFE/OPA authorizer and token provider requires zero changes in `net`, `transport`, `routing`, `relay`, `edge`, or `host` — even `confluence-std-edge`'s live RBAC enforcement works unchanged via its closure-based `SessionPolicyHook` reading `SessionAuth::context::<CustomOidcClaims>()`.
5. **Swapping `confluence-std-routing` (Seam 2):**
   * *Boundary:* `ScopeBuilder::with_path_source(Arc<dyn PathSource>)` or explicit `dial_*_via` calls (and pluggable dialer closures in `std-edge`).
   * *Proof:* Substituting a DHT or centralized control-plane router implementing `PathSource::resolve_path_with_min_mtu` and `report_outcome` requires zero edits to `net`, `transport`, `policy`, `relay`, `edge`, or `host`.
6. **Swapping or Omitting `confluence-std-relay` (Passive Relay):**
   * *Boundary:* Relay server publishes via `ScopeInstance::publish_*_transit_prefix` (Seam 4) and registers optional byte-0 handlers in `UdpSocketMux`/`IngressDemuxRegistry`; relay client feeds `Node::accept_stream`/`Node::attach_datagram`.
   * *Proof:* Replacing `confluence-std-relay` with a DERP/TURN carrier or removing it entirely leaves every sibling crate untouched; Core has zero concept of passive relays (Core Invariant #5).
7. **Swapping `confluence-std-edge` (Seam 4 Edge Adapters):**
   * *Boundary:* `StreamEndpointHandler`, `DatagramEndpointHandler`, and originator calls to `ScopeInstance::dial_*`.
   * *Proof:* Replacing TCP/UDP/SOCKS5/TUN forwarders with embedded RPC/application endpoints (e.g., gRPC over `E2eStream`) breaks zero sibling crates.
8. **Bypassing `confluence-std-host` (Host Assembly):**
   * *Boundary:* `confluence-std-host` has zero reverse dependents anywhere in the workspace.
   * *Proof:* Example 0 and Example 1 (Section 7.1) run complete multi-scope nodes directly on `confluence-core` without adding `confluence-std-host` to `Cargo.toml`.

---

## 5. Reference Wire & Byte-0 Opcode Allocation Registry

### 5.1 Complete Byte-0 Space Map

All non-Core protocols demonstrated in `std` occupy strictly non-overlapping byte-0 opcodes in `0x40..=0x7F`, leaving `0x00..=0x03` free for STUN/ICE, `0x10..=0x3F` conservatively reserved for Confluence Core v1 (plus the special TLS `0x16` Stream-plane rule), and `0x80..=0xFF` completely unallocated for third-party outer crates.

| Byte-0 Range | Owner / Protocol | `wire::outer::is_core(b)` | Plane / Coexistence Notes |
| --- | --- | --- | --- |
| `0x00..=0x03` | **STUN / ICE** (RFC 5389/8489) | `false` | Left completely free for NAT traversal / ICE coexistence on shared UDP sockets. |
| `0x04..=0x0F` | *(unassigned external space)* | `false` | Unused by Core and `std`. |
| `0x10` | *(reserved Core v1 block)* | `false` | Conservatively avoided by `std` (`0x10..=0x3F` left exclusively for Core v1). |
| `0x11..=0x16` | **Confluence Core v1 Setup** (`0x11` `SETUP_FWD`, `0x15` `SETUP_FRAG`, etc.) | **`true`** | **TLS `0x16` Stream Rule:** On Datagram, `0x16` is Core `SETUP_FRAG_ACK` (`is_datagram(0x16) == true`). On Stream, `is_stream(0x16) == false && is_reserved(0x16) == false`; shared Stream listeners guard non-Core routes with `!is_stream(b) && !is_reserved(b)` and match TLS ClientHello (`0x16`) before fallback rules. |
| `0x17..=0x1F` | *(reserved Core v1 block)* | `false` | Conservatively avoided by `std`. |
| `0x20..=0x27` | **Confluence Core v1 Datagram** (`0x20`, `0x23..=0x27`; `0x21..=0x22` `is_reserved`) | **`true`** | Owned exclusively by Core (`is_core == true`). |
| `0x28..=0x2F` | *(reserved Core v1 block)* | `false` | Conservatively avoided by `std`. |
| `0x30..=0x35` | **Confluence Core v1 Stream** (`0x30`, `0x33..=0x35`; `0x31..=0x32` `is_reserved`) | **`true`** | Owned exclusively by Core (`is_core == true`). |
| `0x36..=0x3F` | *(reserved Core v1 block)* | `false` | Conservatively avoided by `std`. |
| **`0x40`** | `std-transport`: `NOISE_LINK_HS_INIT` | `false` | Link-layer `Noise_IK` handshake Message 1 + pre-DH `mac1` (Stream & Datagram). |
| **`0x41`** | `std-transport`: `NOISE_LINK_HS_RESP` | `false` | Link-layer `Noise_IK` handshake Message 2 reply (Stream & Datagram). |
| **`0x42`** | `std-transport`: `NOISE_LINK_DATA` | `false` | Datagram-only AEAD-sealed opaque payload (`13 B` header + `16 B` tag = `29 B`). *(Stream uses `[len:u16 \| ct \| tag]` = `18 B` post-handshake.)* |
| **`0x43`** | `std-transport`: `NOISE_LINK_REKEY` | `false` | Datagram-only encrypted keepalive / `sid:4B` rekey rotation trigger. |
| **`0x44`** | `std-transport`: `DG_OVER_ST_FRAME` | `false` | `DgramOverStream` framed opaque datagram (`[0x44 \| len:u16 BE \| tx_ts_ms:u16 BE \| body]`). |
| **`0x45`** | `std-transport`: `STRIPE_BIND` | `false` | `DgramOverStream` multi-lane association preamble (`[0x45 \| pool_id:16B \| lane_id:1B \| gen:4B]`). |
| **`0x46`** | `std-transport`: `MUX_ST_FRAME` | `false` | `MuxStreamCarrier` substream open/data/window/fin/rst frame (`12 B` header). |
| **`0x47`** | `std-transport`: `MUX_ST_PING` | `false` | `MuxStreamCarrier` keepalive ping/pong frame. |
| **`0x48`** | `std-transport`: `ST_OVER_DG_SYN` | `false` | `StreamOverDgram` ARQ `SYN` / `SYN_ACK` 3-way handshake frame (`16 B`). |
| **`0x49`** | `std-transport`: `ST_OVER_DG_DATA` | `false` | `StreamOverDgram` ARQ 32-bit byte-offset data segment + `FIN` flag (`12 B` header). |
| **`0x4A`** | `std-transport`: `ST_OVER_DG_ACK` | `false` | `StreamOverDgram` cumulative ACK + SACK blocks + receive window (`14 B + 8*N`). |
| **`0x4B`** | `std-transport`: `ST_OVER_DG_RST` | `false` | `StreamOverDgram` immediate connection reset (`10 B`). |
| **`0x4C`** | `std-transport`: `PMTU_DATA` | `false` | `PmtuCarrier` inline pass-through data tag (`1 B` overhead). |
| **`0x4D`** | `std-transport`: `PMTU_PROBE` | `false` | `PmtuCarrier` RFC 8899 padded probe (`[0x4D \| token:8B \| probe_wire_len:2B \| padding]`). |
| **`0x4E`** | `std-transport`: `PMTU_ACK` | `false` | `PmtuCarrier` anti-spoof probe receipt (`[0x4E \| token:8B \| echoed_wire_len:2B]` = `11 B`). |
| **`0x4F`** | `std-transport`: `DG_OVER_ST_PING_PONG` | `false` | `DgramOverStream` per-lane liveness `PING`/`PONG` (`[0x4F \| is_pong:1B \| nonce:8B]` = `10 B`). |
| **`0x50`** | `std-relay`: `RELAY_HELLO` | `false` | Passive relay client initial `Noise_IK` hello + pre-DH `mac1`. |
| **`0x51`** | `std-relay`: `RELAY_CHALLENGE` | `false` | Passive relay stateless XChaCha20-Poly1305 anti-spoof cookie challenge. |
| **`0x52`** | `std-relay`: `RELAY_REGISTER` | `false` | Passive relay authenticated `Noise_IK` presence registration (with optional cookie + timestamp). |
| **`0x53`** | `std-relay`: `RELAY_REGISTER_OK` | `false` | Passive relay single forward-secret `Noise_IK` Msg 2 reply + presence TTL. |
| **`0x54`** | `std-relay`: `RELAY_KEEPALIVE` | `false` | Passive relay authenticated NAT pinhole / lease heartbeat. |
| **`0x55`** | `std-relay`: `RELAY_DEREGISTER` | `false` | Passive relay authenticated withdrawal (`"confluence-relay-v1-unreg"`, triggers `TransitRevoker::revoke_target`). |
| **`0x56`** | `std-relay`: `RELAY_STREAM_CLAIM` | `false` | Passive relay standby stream pool check-in (Stream plane). |
| **`0x57`** | `std-relay`: `RELAY_STREAM_ACTIVATE` | `false` | Passive relay authenticated 17-byte activation marker (`[0x57 \| mac:16B]`, `"confluence-relay-v1-wake"`) preceding raw Core `SETUP_FWD`. |
| **`0x58`** | `std-relay`: `RELAY_DG_BIND` | `false` | Passive relay authenticated datagram binding / atomic NAT-rebind update. |
| **`0x59`** | `std-relay`: `RELAY_DG_FORWARD` | `false` | Passive relay multiplexed datagram envelope (`[0x59 \| binding_id:4B \| opaque_dgram]`, `5 B` overhead). |
| **`0x5A..=0x5F`** | `std-relay`: *(reserved)* | `false` | Reserved for future `confluence-std-relay` control extensions. |
| **`0x60`** | `std-net`: `NET_NAT_KEEPALIVE` | `false` | Minimal 1-byte UDP NAT pinhole keepalive consumed by `UdpSocketMux`. |
| **`0x61..=0x6F`** | `std-net`: *(reserved)* | `false` | Reserved for `confluence-std-net` transport diagnostics. |
| `0x70..=0x7F` | *(reserved `std` expansion)* | `false` | Reserved for future `std` reference protocols. |
| **`0x80..=0xFF`** | **Open Third-Party Outer Space** | `false` | Guaranteed 128-value collision-free space for third-party & custom application outer protocols. |

### 5.2 Compile-Time Disjointness Proof & Opaque-Layering Rules

Every `std` crate defining outer wire opcodes includes a `const` verification block evaluated at compile time against `confluence_core::wire::outer`:

```rust
use confluence_core::wire::outer::{is_core, is_datagram, is_reserved, is_stream};

const STD_OPCODES: &[u8] = &[
    // confluence-std-transport
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
    // confluence-std-relay
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    // confluence-std-net
    0x60,
];

const _: () = {
    let mut i = 0;
    while i < STD_OPCODES.len() {
        let op = STD_OPCODES[i];
        // Disjoint from Core v1, conservative 0x10..=0x3F block, STUN 0x00..=0x03, and TLS 0x16.
        assert!(!is_core(op));
        assert!(!is_datagram(op));
        assert!(!is_stream(op));
        assert!(!is_reserved(op));
        assert!(op >= 0x40 && op <= 0x7F);
        // Pairwise uniqueness across the entire std suite.
        let mut j = i + 1;
        while j < STD_OPCODES.len() {
            assert!(op != STD_OPCODES[j]);
            j += 1;
        }
        i += 1;
    }
};
```

**Opaque-Layering Guarantees (Zero Peeking Across Layers):**

1. **Encapsulating Wrappers Never Inspect Inner Bytes:** `NoiseLink`, `TlsStream`, `MuxStream`, `DgramOverStream`, `StreamOverDgram`, and `PmtuCarrier` treat every inner payload byte as opaque binary data — they never read byte 0 of Core frames, never parse CIDs, and never decode `SETUP_FWD`.
2. **Shared-Socket Demuxers Read Strictly Byte 0 (+ Core's `precheck_datagram_setup` / Pattern A Predicates):** `UdpSocketMux` and `SharedStreamDemuxListener` classify exclusively on byte 0 using `wire::outer::*` and call Core's public `precheck_datagram_setup(&pkt)` (or a Pattern A listener's stack-only `opening_predicate(&wire)`) for unknown UDP sources; they never parse post-opening Core frames or steady-state CIDs.
3. **Passive Relay Never Inspects Core Payloads:** Once the 17-byte `RELAY_STREAM_ACTIVATE (0x57)` header is verified and consumed on a pooled passive stream or `RELAY_DG_FORWARD (0x59)`'s 5-byte envelope is stripped, the relay never inspects the forwarded Core bytes; Core performs direct end-to-end and per-hop `Noise_IK` auth independently.

---

## 6. Honest Seam Audit — Core Boundary & PR-Gate Posture

Designing the complete 9-crate `std` reference suite strictly on top of [docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) and `confluence-core`'s public API confirms that **`confluence-core` v1 closes every hard architectural seam across Seams 1–4 cleanly** — including blanket `Arc<T>` seam impls, `PublicKey::scope_kid()`, `wire::outer`, `Node`/`ScopeInstance` lifecycle and shutdown fencing, `DatagramIngress::detach()`, `TrySendError` buffer recovery, `PacketBuf` sensitivity and `from_vec`/`into_vec`, `resolve_path_with_min_mtu`, Destination `payload_mtu: MtuWatch` + `E2eDatagram::into_link()`, `SessionId`/`PublicationId`/`add_revocation_stream`/`SessionAuth::target()`, `Lease::lease_guards`, and configurable `setup_timeout`.

### 6.1 Audit Result — Zero Tier-1 Core Blockers

Honest architectural verification yields **zero Tier-1 Core PR blockers**: every requirement across all 9 `std` crates — including stacked encrypted DPLPMTUD (`PmtuCarrier<NoiseLink<UdpCarrier>>`), dual Pattern A / Pattern B shared-socket demuxing, janitor-managed `DatagramIngress`, object-safe carrier/transit registries, split-task edge forwarders, and 2-level Core-over-Core nesting — is achieved cleanly through `confluence-core`'s documented public API with zero byte-peeking and zero privilege.

Should any future requirement surface a genuine seam wall, it **MUST** follow the full isolated review process in [docs/core-prs/README.md](core-prs/README.md).

### 6.2 Tier-2 Ergonomic Symmetry Candidates (Non-Blocking, Strict Rubric Scrutiny)

The following three additive ergonomic candidates have clean, complete outer-crate solutions today and are **NOT** blockers; they are recorded strictly for future PR-Gate evaluation if broad third-party ecosystem demand warrants them:

1. **`E2eDatagram::closed(&self) -> CoreError` (and optionally `E2eDatagramLink::closed(&self) -> CoreError`):**
   * *Ergonomic Symmetry:* Mirrors `DatagramIngress::closed(&self) -> CoreError` for split-task Originator adapters that want to observe the exact terminal `CoreError` (`Revoked` vs. `Expired` vs. `MtuTooSmall` vs. `Closed`) independently of the `recv()` task.
   * *Clean Outer-Crate Solution Today:* `E2eDatagram::payload_mtu_watch().changed().await` already resolves promptly to `None` on close onset, split-task RX loops already receive and forward the exact terminal `CoreError` from `recv()` to their supervisor channel, and `PathSource::report_outcome` already delivers the terminal `PathOutcome::Failed(err)` / `Closed`.
2. **`ScopeKeypair::to_secret_bytes()`:**
   * *Ergonomic Symmetry:* Mirrors `ScopeKeypair::from_secret_bytes([u8; 32])` for binary/HSM keystores without an intermediate hex round-trip.
   * *Clean Outer-Crate Solution Today:* Decode `ScopeKeypair::to_secret_hex()` directly into a stack-allocated `Zeroizing<[u8; 32]>`.
3. **Opt-In `serde` on `ExplicitPath` & `HopSpec`:**
   * *Ergonomic Symmetry:* Mirrors the `serde` derives already present on `PublicKey`, `ScopeKid`, `Plane`, `Direction`, `Role`, `FailureClass`, and `stats::*`.
   * *Clean Outer-Crate Solution Today:* `confluence-std-routing` and `confluence-std-host` map thin local serde DTO structs cleanly to/from `ExplicitPath` and `HopSpec`.

### 6.3 Explicitly Outer-Crate-Solvable Items (PR-Gate Restraint)

To uphold the Zero-Privilege Rule, the following concerns are solved strictly inside outer crates and **MUST NOT** be proposed as Core PRs:

* **Encrypted DPLPMTUD Probe Ceiling (`PmtuCarrier<NoiseLink<UdpCarrier>>`):** Solved completely outside Core with zero byte-peeking and zero Core changes via two clean outer-crate rules in `confluence-std-net` and `confluence-std-transport`:
  1. Configure `UdpCarrier` / `UdpSocketMux` with `UdpMtuMode::ConservativeBase(1232)` (default for bare Core links) vs. `UdpMtuMode::InterfaceCeiling(1472 IPv4 / 1452 IPv6)` (used beneath `PmtuCarrier`).
  2. On `EMSGSIZE` / `WSAEMSGSIZE` without kernel `IP_MTU` / `IP_RECVERR`, return `TrySendError::new(CoreError::MtuTooSmall(pkt.len().saturating_sub(1) as u16), pkt)` **without** collapsing the link's `MtuSender` down to `1232 B`.
  3. Under `PmtuCarrier<NoiseLink<UdpCarrier>>`, `NoiseLink<UdpCarrier>::caps().mtu()` automatically evaluates to `1472 - 29 = 1443 B` via standard `ChannelCaps::with_overhead(29)`, and upper `PmtuCarrier` exports its **own** conservative `1232 B` `MtuWatch` upward to Core while probing encrypted frames cleanly up to `1442 B`!
* **Carrier / Publication Enumeration on `ScopeInstance`:** Tracked cleanly in `confluence-std-host`'s `CarrierFactoryRegistry` and `EdgeRegistry` alongside `PublishGuard` ownership.
* **Clock Parameter on `TrafficGate`:** `confluence-std-policy` injects `Arc::clone(&runtime.clock)` at `QosAuthorizer` / `TokenBucketGate` construction time cleanly.
* **Verifier `scope_kid` on `AuthRequest`:** `confluence-std-policy` binds `keypair.public_key()` and `keypair.scope_kid()` in per-scope `Authorizer` constructors.
* **`PacketBuf::capacity()` Getter:** `confluence-std-util::pool::PacketPool` computes exact reusable capacity via `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`.
* **`DatagramLink::poll_flush`:** Batching or ARQ wrappers use injected `TaskSpawner` for autonomous flushing, while zero-task wrappers (`NoiseLink`, `PmtuCarrier`, `Relay`) roll back mutations and return `TrySendError` ([docs/outer-crate-dev-guide.md](outer-crate-dev-guide.md) §6.1).

---

## 7. Reference Examples, Verification Matrices & Mechanical CI Checks

### 7.1 Reference Example Topologies (`examples/`)

Every reference example compiles against the exact same public `confluence-core` API (zero `__conformance`, zero `test-support` in normal dependencies):

| Example | Crates Used | Architectural Property Proved |
| --- | --- | --- |
| **`00-pure-core-minimal`** | **`confluence-core` ONLY** *(zero `std` crates!)* | Proves `confluence-core` is 100% self-sufficient with ~50 lines of inline `Clock`/`TaskSpawner`, in-process carrier, `Authorizer`, and `StreamEndpointHandler`. |
| **`01-direct-no-host`** | `confluence-core`, `std-tokio`, `std-net`, `std-policy`, `std-edge` *(NO `std-host`!)* | Proves `confluence-std-host` is strictly optional; embeds `Node`, `ScopeInstance`, TCP/UDP carriers (`serve_on_node`), ACL+QoS, and TCP/UDP forwarders directly. |
| **`02-multihop-stacked-transport`** | `std-tokio`, `std-net`, `std-transport` (`noise`, `pmtu`, `dgram-over-stream`, `stream-over-dgram`, `mux`), `std-routing` (`failover`, `racer`) | Exercises A -> H0 -> B over stacked `PmtuCarrier<NoiseLink<UdpSocketMux>>`, cross-plane adapters, `EMSGSIZE` live clamping, `PathRacer` Happy Eyeballs with zero destination side effects on losing paths, and `HopRejected` hop-specific cooldowns. |
| **`03-passive-relay-nat`** | `std-tokio`, `std-net`, `std-relay` (`server`, `client`, `net`), `std-policy` | Exercises blind passive relay behind a shared UDP+TCP port (`0x50..=0x59` demuxed alongside Core `0x11`/`0x15`), separate registration `Authorizer`, zero outbound dialing, `PublicKey::scope_kid()` targeting, NAT rebind, and instant revocation via `TransitRevoker::revoke_target`. |
| **`04-open-host-multiscope`** | `std-host` + opt-in bundles + **inline custom 3rd-party plugins** | Exercises `prepare()` (`--check`) + transactional `start()`, mounts 2 unlinkable Trust Scopes on one `Node`, registers custom third-party byte-0 ingress handlers (TLS `0x16` + custom `0x80` probe) in `IngressDemuxRegistry`, demonstrates `StaticTransit<SharedStreamCarrier>`, `Lease::guards` + `Lease::lease_guards` + `add_revocation_stream` + live `SessionAuth` RBAC downgrade on renewal, `0600` Unix `AdminSocket`, and clean UDP-alive `begin_shutdown_all()` -> `is_drained()`. |
| **`05-nested-overlay`** | `confluence-core`, `std-edge` (`nested`), `std-tokio` | Mounts an inner `ScopeInstance` directly over outer `E2eDatagram::into_link()` and `NestedE2eStream` (plus server-side Seam 4 bridge), proving zero-cost Core-over-Core plane symmetry, re-copy margin safety, and per-peer `source_tag()` flood-cookie isolation. |

### 7.2 Automated Swap-Out & Adversarial Verification Matrices

All deterministic tests run under `confluence_core::testing` in `[dev-dependencies]` (plus real loopback socket tests for OS-net/admin proofs).

#### 7.2.1 Swap-Out Proof Matrix (`tests/swap_out_proofs.rs`)

| Proof ID | Reference Crate Swapped Out | Independent Replacement Used in Test | Assertion Proved |
| --- | --- | --- | --- |
| **`SWAP-01`** | `confluence-std-tokio` | `confluence_core::testing::TestRuntime` (`VirtualClock` + `TestSpawner`) | `std-transport`, `std-policy`, `std-routing`, `std-relay` (core), `std-edge` (nested), and `std-host` (core) pass full end-to-end Stream + Datagram sessions with deterministic virtual time and zero `tokio`. |
| **`SWAP-02`** | `confluence-std-net` | `memory_stream_channel` / `memory_datagram_channel` (simulating a custom QUIC/WebSocket carrier) | Full `NoiseLink` + `PmtuCarrier` + `DgramOverStream` + `StreamOverDgram` + `Relay` + `Policy` + `Routing` stack runs unmodified over a non-`std-net` Seam 1 carrier. |
| **`SWAP-03`** | `confluence-std-transport` | Inline 30-line XOR-framing custom `DatagramLink` wrapper (`with_overhead(8)`, `TrySendError` rollback) | `std-net`, `std-policy`, `std-routing`, `std-edge`, and `std-host` interoperate identically with a non-`std-transport` decorator. |
| **`SWAP-04`** | `confluence-std-policy` | Inline 25-line mock OIDC JWT `Authorizer` + `CredentialProvider` emitting custom `OidcRole` claims | `std-edge`'s `SessionPolicyHook` enforces live `OidcRole` updates on renewal; `std-host` composes it via `IntersectAuthorizer` with zero dependency on `std-policy`. |
| **`SWAP-05`** | `confluence-std-routing` | Inline 20-line mock DHT `PathSource` overriding `resolve_path_with_min_mtu` | Multi-hop dials, MTU floor filtering, and `PathOutcome` delivery work identically without `std-routing`. |
| **`SWAP-06`** | `confluence-std-relay` | Custom in-memory `DatagramTransitHandler` / `StreamTransitHandler` published under `"custom-relay/"` | Prefix transit publication, `TransitRevoker::revoke_target`, and shared ingress work identically with zero `std-relay`. |
| **`SWAP-07`** | `confluence-std-edge` | Inline 20-line custom `StreamEndpointHandler` & `DatagramEndpointHandler` inspecting `SessionAuth::{session_id, target}` and `payload_mtu: MtuWatch` | Full stack serves bespoke embedded application endpoints without `std-edge`. |
| **`SWAP-08`** | `confluence-std-host` | Direct `Node::builder` + `ScopeInstance::builder` assembly | All `std` Layer 1–3 crates compose cleanly with zero reference to `std-host`. |
| **`SWAP-09`** | `confluence-std-util` | Standalone third-party crate implementing Seam 1–4 traits using only `confluence-core` + `std` | Proves `std-util` is completely absent from all cross-crate replacement contracts. |

#### 7.2.2 Adversarial Protocol, Socket & Rollback Verification Matrix (`tests/adversarial_std.rs`)

| Test ID | Target Crate(s) | Scenario & Failure Mode Verified |
| --- | --- | --- |
| **`ADV-01`** | `std-net` | **TCP `MAC2` Flood-Cookie Retry Across Fresh Ephemeral Ports:** With `scope.set_under_load(Some(true))`, Originator receives `SETUP_COOKIE` on TCP socket #1 and retries on TCP socket #2 (distinct OS ephemeral port) -> 100% handshake success proving IP-only `source_tag()` correctness. Also verifies base `TcpCarrier`/`UdpSocketMux` reject hostname locators with `CoreError::InvalidParameter` (SSRF protection). |
| **`ADV-02`** | `std-net` | **Dual-Stack Canonicalization, Pattern A/B Demux & `DatagramIngress` Janitor:** Verifies `::ffff:127.0.0.1:p` canonicalizes identically to `127.0.0.1:p`; verifies Pattern A (`NoiseLink`/`Pmtu`/`StreamOverDgram`) and Pattern B shared-socket virtual sub-muxes coexist cleanly; verifies janitor evicts `Idle`/`Rejected` links after `provisional_ttl`, awaits `ingress.closed().await`, and re-attaches without same-tick `CoreError::Busy`. |
| **`ADV-03`** | `std-transport`, `std-net` | **Encrypted DPLPMTUD Above `1232 B` With Zero Core PR:** `PmtuCarrier<NoiseLink<UdpCarrier>>` configured with `UdpMtuMode::InterfaceCeiling(1472)` probes encrypted frames cleanly from `1232 B` up to `1442 B`, propagates wider MTU end-to-end through Core's `DG_MTU`, survives uninformative `EMSGSIZE` without collapsing `MtuSender` to `1232 B`, and drops cleanly back to `1232 B` upon simulated blackhole (`3` lost probes). |
| **`ADV-04`** | `std-transport` | **`StreamOverDgram` Live-PMTU Shrink Re-Segmentation:** Drops live inner `MtuWatch` mid-transfer (`1440 B -> 1200 B`) with unacked bytes in flight -> 32-bit byte-offset retransmission re-segments cleanly to the narrower MSS with zero deadlock, completing ordered delivery and `FIN`-ACK `poll_shutdown`. |
| **`ADV-05`** | `std-transport` | **`DgramOverStream` Multi-Lane HoL Mitigation & `NoiseLink` Rollback:** Stalls 1 of 4 lanes past `4 s` -> sender drops expired `> 150 ms` frames, sibling lanes continue uninterrupted, stalled lane replaces cleanly with incremented `generation`; separately verifies `NoiseLink` `TrySendError` restores exact `payload()`/`headroom()`/`tailroom()`, never reuses ChaCha20 nonces across retries, and never marks outbound wire packets sensitive. |
| **`ADV-06`** | `std-policy` | **125-Byte Capability Token & Atomic Dual-Bucket QoS:** Verifies `verify_strict` signature check, implicit `(verifier_scope_kid, subject_pk)` transcript binding (cross-scope/cross-peer replay fails), contradictory flag rejection (`wildcard && prefix`, 0 plane/kind bits), per-peer serial watermark CRL, atomic byte+packet bucket check (no partial token burn), `CoreError::Busy` (never `Revoked`) on stream delay `> 2 s`, and `ConcurrencyLimiter` zero-count entry cleanup on `Drop`. |
| **`ADV-07`** | `std-relay` | **Relay Registration DoS Defense, Activation MAC & NAT Rebind:** Unapproved client rejected by separate registration `Authorizer`; load triggers stateless XChaCha20-Poly1305 cookie challenge; forged `0x57` stream activation MAC rejected before `Node::accept_stream`; authenticated `0x58` NAT rebind migrates client `SocketAddr` without dropping active Core circuits; `0x55` deregister immediately triggers `TransitRevoker::revoke_target`. |
| **`ADV-08`** | `std-edge`, `std-routing` | **Nested Overlay Margin Fallback, `E2eStreamIo` & Happy Eyeballs:** Deeply stacked nested packet with insufficient headroom re-buffers safely without closing outer `E2eDatagram`; `NestedE2eStream` isolates inner flood cookies per outer peer; `E2eStreamIo` preserves `CoreError` via `Error::source()`; `FailoverPathSource` probes earliest-expiry candidate when all routes are in cooldown; `PathRacer` launches immediately on early `PathFailure` and halts immediately on `DestinationPolicy`. |
| **`ADV-09`** | `std-host` | **Transactional Startup Rollback & UDP-Alive Graceful Drain:** `prepare()` (`--check`) performs zero OS binds; `start()` failing on listener #3 rolls back listeners #1–2, drops all `PublishGuard`s, and leaks zero tasks/FDs; `HostRuntime::shutdown()` keeps UDP mux pumps alive during `is_drained()` so peer receives authenticated `DG_CLOSE`/`ST_FIN` frames cleanly. |
| **`ADV-10`** | `std-host` | **`AdminSocket` `0600` & Peer-UID Enforcement:** Verifies Unix admin socket is created with mode `0600`, rejects oversized `> 1024 B` lines and `> 2 s` stalled writers, and enforces `peer_cred().uid() == socket_metadata.uid()`. |

### 7.3 Mechanical CI Enforcement Gates

The workspace CI pipeline **MUST** fail any pull request that violates the Zero-Privilege Contract, runtime independence, unsafe isolation, or feature hygiene:

```bash
#!/usr/bin/env bash
set -euo pipefail

# 1. Zero `test-support` in production `[dependencies]` of any outer crate
#    (Checked under `--all-features` so no opt-in feature can sneak `test-support` in!)
if cargo tree --workspace --all-features --edges normal -i confluence-core -f "{p} [{f}]" \
    | grep -q "test-support"; then
  echo "FAIL: confluence-core/test-support found in normal [dependencies]" >&2
  exit 1
fi

# 2. Zero `__conformance` imports anywhere in outer crates or examples (including tests!)
if rg -n "(__conformance|confluence_core::__)" crates/confluence-std-* examples/; then
  echo "FAIL: forbidden __conformance import detected" >&2
  exit 1
fi

# 3a. Strict zero-executor check on ALL features of unconditionally pure crates
for crate in \
  confluence-std-util \
  confluence-std-transport \
  confluence-std-policy \
  confluence-std-routing; do
  if cargo tree -p "$crate" --all-features --edges normal \
      | grep -E "(tokio|async-std|smol|socket2)"; then
    echo "FAIL: executor or OS socket crate leaked into pure crate $crate (--all-features)" >&2
    exit 1
  fi
done

# 3b. Strict runtime-independence check on default (no-default-features) builds
for crate in \
  confluence-std-relay \
  confluence-std-edge \
  confluence-std-host; do
  if cargo tree -p "$crate" --no-default-features --edges normal \
      | grep -E "(tokio|async-std|smol|socket2)"; then
    echo "FAIL: executor or OS socket crate leaked into $crate (--no-default-features)" >&2
    exit 1
  fi
done

# 4. `#![forbid(unsafe_code)]` & isolated `unsafe` audit (doc-comment-safe)
#    Every crate root MUST declare `#![forbid(unsafe_code)]` (except `confluence-std-net/src/lib.rs`,
#    which MUST declare `#![deny(unsafe_code)]`). `allow(unsafe_code)` and `unsafe` items/blocks
#    may appear ONLY inside `crates/confluence-std-net/src/sys/sockopts.rs`.
for lib in crates/confluence-std-*/src/lib.rs; do
  if ! grep -q '#!\[forbid(unsafe_code)\]' "$lib"; then
    if [ "$lib" != "crates/confluence-std-net/src/lib.rs" ] \
        || ! grep -q '#!\[deny(unsafe_code)\]' "$lib"; then
      echo "FAIL: missing #![forbid(unsafe_code)] in $lib" >&2
      exit 1
    fi
  fi
done
if rg -n 'allow\([^)]*unsafe_code|\bunsafe\s*(\{|fn\b|trait\b|impl\b)' \
    crates/confluence-std-* \
    --glob '!crates/confluence-std-net/src/sys/sockopts.rs'; then
  echo "FAIL: unsafe code or allow(unsafe_code) outside allowlisted sockopts.rs" >&2
  exit 1
fi

# 5. Feature-flag hygiene & compilation matrix (minimal, individual, all-features)
cargo check --workspace --no-default-features
cargo check --workspace --all-features
cargo check --examples

# 6. Lint, documentation, opcode disjointness, swap-out proofs & full workspace test suite
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace --all-features
```
