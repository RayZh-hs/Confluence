# PR-0006: Expose `PacketBuf` Sensitivity Marking, Owned `Vec<u8>` Conversions, and Payload-Scoped `PartialEq`

| Field | Value |
| --- | --- |
| **PR ID** | `PR-0006` |
| **Title** | `Expose PacketBuf sensitivity marking, owned Vec<u8> conversions, and payload-scoped PartialEq` |
| **Status** | `IMPLEMENTED` |
| **Originating Gap(s)** | `Seam 1 (Channels) & Seam 4 (Endpoints/Transits) — PacketBuf keeps mark_payload_sensitive crate-private, lacks owned Vec<u8> conversion, and implements PartialEq over unused headroom/tailroom bytes` |
| **Breaking Change?** | `No (additive public API + PartialEq behavioral bugfix; see Section 2)` |
| **Wire Compatibility** | `Preserved (v1 byte-for-byte compatible; zero wire changes)` |

> **Self-Containment Rule:** This document will be audited by an isolated read-only reviewer who sees ONLY `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and this file—never any outer-crate code. Every claim, API signature, and proof below stands completely on its own.

---

## 1. Exact Seam Failure

- **Affected Seam(s):** Seam 1 — Pure Composable Channels (`DatagramLink`) & Seam 4 — Endpoints/Sessions (`E2eDatagram`, `DatagramEndpointHandler`)
- **Affected Core Surface:**
  - `crates/confluence-core/src/packet.rs`: `PacketBuf` (L14–L297) — specifically `PartialEq` (L34–L40), constructors/extractors (L49–L82), `mark_payload_sensitive` (L239–L249), and `#[cfg(test)] has_sensitive_range` (L276–L279).
  - `crates/confluence-core/src/crypto/cipher.rs`: `DatagramTx::seal` (L199–L221) — internal post-encryption residual zeroization and sensitivity clearing so marked Seam 4 payloads compose cleanly over Seam 1 carriers using `into_vec()`.
- **Concrete Failure Mode:**
  `PacketBuf` is the sole owned datagram buffer type crossing both Seam 1 (`DatagramLink::try_send` / `poll_recv`) and Seam 4 (`E2eDatagram::send` / `send_wait` / `recv`). Three tightly coupled defects on `PacketBuf` create hard architectural walls that no outer crate can bypass because all four fields (`buf`, `head`, `tail`, `sensitive_range`) are private and Rust's orphan rules forbid external `PartialEq` overrides:

  1. **Impossible drop/cancellation secret zeroization across Seam 1 & Seam 4 (`mark_payload_sensitive` is `pub(crate)`):**
     Core itself relies on `PacketBuf::mark_payload_sensitive(&mut self)` (`src/packet.rs:239`, called by `DatagramRx::open` at `src/crypto/cipher.rs:285`) to attach zero-allocation RAII zeroization (`Drop` and `reset()`) to credential-bearing datagrams (Spec §1.4). Because `mark_payload_sensitive` is `pub(crate)`, outer crates placing secrets into a `PacketBuf`—such as Seam 1 link-handshake/rekeying carriers or Seam 4 credential-broker/RPC endpoints sending sensitive tokens over `E2eDatagram`—can only call manual `zeroize_payload()` *while they still own the buffer*. The moment a future cancels at an `.await` point, exits early via `?`, or transfers ownership of `PacketBuf` into Core (`E2eDatagram::send`, `DatagramLink::try_send`), the outer crate structurally loses the ability to wipe the buffer if it is dropped on queue eviction, link failure, or session teardown (`session.rs:1229`). Furthermore, `zeroize_payload()` only wipes the *current* `[head..tail]`, whereas `mark_payload_sensitive()` tracks the raw backing envelope across subsequent `strip_header`/`strip_tail`/`truncate` calls. Keeping this primitive `pub(crate)` also violates Zero-Privilege parity between Core and third-party outer crates.

  2. **Unavoidable heap-allocation & copy wall at owned-`Vec<u8>` boundaries:**
     `PacketBuf` currently constructs only from `&[u8]` (`from_payload`) or zero-filled fresh allocations (`with_capacity`, `with_payload_len`), and exposes payloads only as borrowed `&[u8]` / `&mut [u8]`. Consequently:
     - **Exit boundary (Seam 4 / Seam 1):** An application receiving `PacketBuf` from `E2eDatagram::recv()` (or a carrier submitting an owned buffer to an external `Vec<u8>`/`Bytes`/completion-I/O API) must call `pkt.payload().to_vec()`—forcing a second heap allocation + full copy on every datagram—and immediately free `pkt`'s backing `Vec<u8>`.
     - **Entry boundary (Seam 4 / Seam 1):** An application or carrier that already owns a `Vec<u8>` (including a `Vec<u8>` recycled from a previous packet or pre-reserved with `+ HEADROOM_BYTES + TAILROOM_BYTES`) must call `PacketBuf::from_payload(&vec)`—holding two live heap allocations simultaneously and copying every byte—even when `vec` already has sufficient capacity for in-place headroom/tailroom framing.

  3. **Broken `PartialEq` over private unused headroom/tailroom storage (`src/packet.rs:34–38`):**
     Currently:
     ```rust
     impl PartialEq for PacketBuf {
         fn eq(&self, other: &Self) -> bool {
             self.head == other.head && self.tail == other.tail && self.buf == other.buf
         }
     }
     ```
     This compares private cursor offsets and unused backing bytes outside `[head..tail]`. As a result, two `PacketBuf`s with identical `payload()` bytes evaluate as **unequal** (`a != b`) in routine Core/outer-crate paths:
     - After zero-copy framing unwrap (`strip_header` / `strip_tail` shifts `head` and leaves stripped header/tag residue in headroom/tailroom),
     - After `DatagramTx::seal` + `DatagramRx::open` (the opened buffer retains stripped 9-byte header and 16-byte Poly1305 tag bytes outside `[head..tail]`),
     - After pooled reuse via `PacketBuf::with_capacity(1500)` + `reset()` (stale tail bytes from prior packets and differing backing capacities).
     Because `PartialEq` is a foreign-trait impl on a Core type, outer crates cannot fix it; generic containers, deduplicators, and assertions comparing `PacketBuf` (or structs containing `PacketBuf`) silently produce wrong results.

  These three fixes are tightly coupled inside `src/packet.rs` (and `DatagramTx::seal` in `src/crypto/cipher.rs`): `mark_payload_sensitive()` / `is_sensitive()` govern the fail-closed zeroization guard on `into_vec()`, E2E post-encryption residual wiping + sensitivity clearing in `DatagramTx::seal` (preserving Seam 4-over-Seam 1 composability), and constant-time equality in `PartialEq`, while owned `Vec<u8>` conversions must uphold `HEADROOM_BYTES`/`TAILROOM_BYTES` and payload-scoped `PartialEq` equivalence.

---

## 2. Minimal Public API Diff

### Exact Public Rust Diff

```rust
// --- File: crates/confluence-core/src/packet.rs ---
// (Re-exported at crate root via existing `pub use crate::packet::PacketBuf;` in src/lib.rs)

use subtle::ConstantTimeEq;

impl PartialEq for PacketBuf {
    /// Compares active payload bytes only (ignoring capacity, cursor offsets, and unused
    /// headroom/tailroom residue). Uses constant-time comparison if either buffer is marked
    /// sensitive via [`Self::mark_payload_sensitive`].
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        if self.sensitive_range.is_some() || other.sensitive_range.is_some() {
            bool::from(self.payload().ct_eq(other.payload()))
        } else {
            self.payload() == other.payload()
        }
    }
}

impl PacketBuf {
    /// Constructs a `PacketBuf` taking ownership of `payload` while reserving
    /// [`HEADROOM_BYTES`] (`64 B`) leading headroom and [`TAILROOM_BYTES`] (`64 B`)
    /// trailing tailroom so the buffer is immediately valid for in-place E2E sealing
    /// and stacked Seam 1 framing.
    ///
    /// Performs **zero heap allocations** whenever
    /// `payload.capacity() >= payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` (such as a
    /// pre-reserved `Vec<u8>` or one previously returned by [`Self::into_vec`]); otherwise
    /// reallocates `payload` to reserve framing margins, which may free the prior backing
    /// buffer without zeroizing it. Shifts `payload` right by `HEADROOM_BYTES` in place
    /// and zeroizes any overlapping leading headroom prefix.
    ///
    /// The resulting buffer has `headroom() == HEADROOM_BYTES` (`64 B`),
    /// `tailroom() == TAILROOM_BYTES` (`64 B`), and reusable [`Self::spare_payload`]
    /// length after [`Self::reset`] equal to `payload.len()` (not `payload.capacity()`),
    /// while the underlying `Vec::capacity()` is preserved across [`Self::into_vec`].
    ///
    /// # Security
    ///
    /// Callers holding pre-existing secrets that must never be left in a freed prior
    /// allocation should construct the buffer directly via [`Self::with_capacity`] or
    /// pre-reserve at least `payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` capacity
    /// before calling `from_vec`.
    #[must_use]
    pub fn from_vec(mut payload: Vec<u8>) -> Self {
        let len = payload.len();
        let total = HEADROOM_BYTES
            .saturating_add(len)
            .saturating_add(TAILROOM_BYTES);
        payload.resize(total, 0);
        if len > 0 {
            payload.copy_within(0..len, HEADROOM_BYTES);
            payload[..HEADROOM_BYTES.min(len)].zeroize();
        }
        Self {
            buf: payload,
            head: HEADROOM_BYTES,
            tail: HEADROOM_BYTES + len,
            sensitive_range: None,
        }
    }

    /// Consumes `self` and returns its active payload as an owned `Vec<u8>` with
    /// **zero heap allocations** (reusing the backing allocation in place and preserving
    /// its `Vec::capacity()`).
    ///
    /// # Security (Fail-Closed Zeroization Invariant)
    ///
    /// If this buffer has a tracked sensitive range (`self.is_sensitive() == true`),
    /// `into_vec` **fails closed** with `Err(CoreError::InvalidParameter)` and drops `self`,
    /// automatically zeroizing the sensitive backing range in place. Sensitive buffers
    /// cannot silently escape into an unguarded non-zeroizing `Vec<u8>`.
    ///
    /// When a sensitive `PacketBuf` is transmitted through Core's E2E encryption
    /// (`E2eDatagram::send` / `E2eDatagram::send_wait`), Core wipes any residual
    /// out-of-payload sensitive bytes and clears sensitivity once the plaintext is sealed
    /// in place into authenticated ciphertext—allowing downstream Seam 1 carriers to call
    /// `into_vec()` on the sealed wire packet cleanly. Conversely, a
    /// [`DatagramLink::try_send`](crate::channel::DatagramLink::try_send) receiving
    /// unsealed sensitive plaintext (e.g., a Seam 4 local application link or unencrypted
    /// link-handshake frame) must expect `into_vec()` to fail closed with
    /// `Err(CoreError::InvalidParameter)`.
    ///
    /// To recycle a sensitive buffer's allocation after reading its payload via
    /// [`Self::payload`], explicitly wipe it first with [`Self::zeroize_payload`] or
    /// [`Self::reset`], which clears [`Self::is_sensitive`].
    pub fn into_vec(mut self) -> Result<Vec<u8>, CoreError> {
        if self.sensitive_range.is_some() {
            // `self` drops here, invoking `PacketBuf::drop` -> `wipe_sensitive()`.
            return Err(CoreError::InvalidParameter);
        }
        let head = self.head;
        let tail = self.tail;
        let len = tail - head;
        let mut buf = core::mem::take(&mut self.buf);
        if head > 0 && len > 0 {
            buf.copy_within(head..tail, 0);
        }
        buf.truncate(len);
        Ok(buf)
    }

    /// Marks the current active payload range as sensitive so [`Self::reset`] and [`Drop`]
    /// automatically zeroize those backing bytes in place with zero heap allocations.
    ///
    /// Repeated calls expand the tracked backing-buffer envelope (`min(start)..max(end)`),
    /// ensuring bytes later stripped into headroom or truncated into tailroom are still
    /// wiped on `reset()` or `Drop`. No-op if [`Self::is_empty`] is `true`.
    /// Clones inherit the tracked sensitive range.
    ///
    /// # Interaction with E2E Encryption & [`Self::into_vec`]
    ///
    /// While sensitive (`self.is_sensitive() == true`), [`Self::into_vec`] fails closed
    /// with `Err(CoreError::InvalidParameter)` and wipes the buffer on drop. When sent via
    /// Core's E2E encryption (`E2eDatagram::send` / `E2eDatagram::send_wait`), Core's
    /// in-place AEAD seal wipes any residual out-of-payload sensitive bytes and clears
    /// sensitivity once plaintext has been replaced with authenticated ciphertext, so
    /// downstream Seam 1 carriers may safely call [`Self::into_vec`]. Any
    /// [`DatagramLink::try_send`](crate::channel::DatagramLink::try_send) receiving
    /// unsealed sensitive plaintext (e.g., Seam 4 local application links) still sees
    /// `is_sensitive() == true` and must expect [`Self::into_vec`] to fail closed.
    #[inline]
    pub fn mark_payload_sensitive(&mut self) {
        let start = self.head;
        let end = self.tail;
        if start >= end {
            return;
        }
        self.sensitive_range = Some(match self.sensitive_range {
            Some((prev_start, prev_end)) => (prev_start.min(start), prev_end.max(end)),
            None => (start, end),
        });
    }

    /// Returns `true` if this buffer has an active tracked sensitive range that will be
    /// automatically zeroized on [`Self::reset`] or [`Drop`].
    #[must_use]
    #[inline]
    pub const fn is_sensitive(&self) -> bool {
        self.sensitive_range.is_some()
    }
}

impl From<Vec<u8>> for PacketBuf {
    #[inline]
    fn from(payload: Vec<u8>) -> Self {
        Self::from_vec(payload)
    }
}

impl TryFrom<PacketBuf> for Vec<u8> {
    type Error = CoreError;

    #[inline]
    fn try_from(pkt: PacketBuf) -> Result<Self, Self::Error> {
        pkt.into_vec()
    }
}
```

### Internal Core Diff (Non-Public — E2E Seal Composability & Residual Zeroization)

```rust
// --- Internal: crates/confluence-core/src/packet.rs ---

impl PacketBuf {
    /// Wipes any residual tracked sensitive bytes lying outside `[self.head..self.tail]`
    /// and clears `sensitive_range`.
    ///
    /// Invoked exclusively at the end of [`crate::crypto::DatagramTx::seal`] strictly AFTER
    /// in-place AEAD encryption, `prepend_header(&aad)`, and `append_tag(&tag_bytes)` succeed,
    /// guaranteeing zero unencrypted sensitive residue remains anywhere in `self.buf`.
    #[inline]
    pub(crate) fn clear_sensitive_after_in_place_encrypt(&mut self) {
        if let Some((s, e)) = self.sensitive_range {
            let left_end = e.min(self.head);
            if s < left_end {
                self.buf[s..left_end].zeroize();
            }
            let right_start = s.max(self.tail);
            let right_end = e.min(self.buf.len());
            if right_start < right_end {
                self.buf[right_start..right_end].zeroize();
            }
            self.sensitive_range = None;
        }
    }
}

// --- Internal: crates/confluence-core/src/crypto/cipher.rs (DatagramTx::seal, L199-L221) ---

pub fn seal(&mut self, opcode: u8, pkt: &mut PacketBuf) -> Result<u64, CoreError> {
    if pkt.headroom() < 9 || pkt.tailroom() < MAC_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let seq = take_seq(&mut self.seq)?;
    let aad = seq.to_be_bytes();

    pkt.prepend_header(&[opcode])?;
    let tag = match self
        .cipher
        .encrypt_in_place_detached(&nonce_from_seq(seq), &aad, pkt.payload_mut())
    {
        Ok(tag) => tag,
        Err(_) => {
            pkt.zeroize_payload();
            return Err(CoreError::Authentication);
        }
    };
    pkt.prepend_header(&aad)?;
    let tag_bytes: [u8; 16] = tag.into();
    pkt.append_tag(&tag_bytes)?;
    pkt.clear_sensitive_after_in_place_encrypt();
    Ok(seq)
}
```

*(Internal cleanup: `#[cfg(test)] pub(crate) fn has_sensitive_range(&self) -> bool` in `src/packet.rs:277` is superseded by public `is_sensitive(&self)`.)*

### Behavioral, Error & Semver Contract

- **Semantics & Framing Invariant Preservation:**
  - **Why `from_vec` reserves `HEADROOM_BYTES` + `TAILROOM_BYTES` (instead of setting `head = 0, tail = len`):**
    `DatagramTx::seal` (`src/crypto/cipher.rs:200`) requires `headroom() >= 9 && tailroom() >= 16`, `prepend_dg_data_header` (`src/wire/datagram.rs:19`) requires `5 B` headroom, and `E2eDatagram`'s outbound worker (`src/engine/datagram/session.rs:910–915`) terminates the entire session on `InvalidParameter` from `tx.seal`. Setting `head = 0` in `from_vec` would turn `E2eDatagram::send(PacketBuf::from(vec))` into a silent session-killing footgun. Shifting in place by `64 B` guarantees every `PacketBuf` produced by `from_vec` / `From<Vec<u8>>` upholds `headroom() == 64`, `tailroom() == 64`, and post-`reset()` `spare_payload().len() == payload.len()` (not `payload.capacity()`), while preserving `Vec::capacity()` across `into_vec()` and performing **0 heap allocations** whenever `vec.capacity() >= vec.len() + 128` (otherwise reallocating `payload` to reserve framing margins, which may free the prior backing buffer without zeroizing it).
  - **Why `from_vec` zeroizes `0..min(64, len)` and documents `# Security`:** After `copy_within(0..len, 64)`, the original leading bytes at `0..min(64, len)` remain in headroom; wiping them with `zeroize()` ensures no shifted prefix bytes linger in headroom if the caller subsequently marks the buffer sensitive. Because a reallocation inside `payload.resize(total, 0)` may free the old backing buffer without zeroizing it, `from_vec`'s `# Security` rustdoc explicitly instructs callers holding pre-existing secrets to allocate via `PacketBuf::with_capacity` or pre-reserve `payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` beforehand.
  - **Sensitivity, E2E Sealing & Zeroization Matrix on `into_vec()`:**
    | Buffer State | `is_sensitive()` | `into_vec()` Result | Backing Memory Behavior |
    | --- | --- | --- | --- |
    | Normal non-sensitive packet | `false` | `Ok(Vec<u8>)` (0 allocs) | Backing `Vec` moved out, active slice shifted to `0..len`, `Vec::capacity()` preserved |
    | Marked via `mark_payload_sensitive()` (including after `truncate(0)`, `strip_header`, `strip_tail`, or partial `zeroize_range`), unsealed | `true` | `Err(CoreError::InvalidParameter)` | Fail-closed: `self` drops immediately and `wipe_sensitive()` zeroizes full tracked range in place |
    | Marked via `mark_payload_sensitive()`, then E2E-sealed via `DatagramTx::seal` (`E2eDatagram::send` / `send_wait`) | `false` | `Ok(Vec<u8>)` (0 allocs) | Active `[head..tail]` holds `aad \|\| ciphertext \|\| tag`; `clear_sensitive_after_in_place_encrypt()` wiped all residual tracked bytes outside `[head..tail]` (`s..e.min(head)` and `s.max(tail)..e.min(buf.len())`) before clearing `sensitive_range` |
    | Previously marked, then wiped via `zeroize_payload()` or `reset()` | `false` | `Ok(Vec<u8>)` (0 allocs) | Sensitive range already zeroized and cleared; safe to extract/recycle backing `Vec` |
  - **`DatagramTx::seal` Error-Path Preservation Proof (`src/crypto/cipher.rs:199–221`):**
    1. `headroom() < 9 || tailroom() < MAC_LEN` (`Err(InvalidParameter)`): returns before mutation; `sensitive_range` stays `Some(...)`.
    2. `take_seq(&mut self.seq)?` (`Err(Closed)` on sequence exhaustion): returns before mutation; `sensitive_range` stays `Some(...)`.
    3. `encrypt_in_place_detached` failure (`Err(Authentication)`): immediately executes `pkt.zeroize_payload()` (which zeroizes `[self.head..self.tail]` AND runs `wipe_sensitive()`, zeroizing the entire tracked envelope).
    4. Defensive `prepend_header` / `append_tag` `?` returns: `clear_sensitive_after_in_place_encrypt()` is never reached; `sensitive_range` stays `Some(...)` so `Drop`/`reset()` wipes the full envelope and `into_vec()` fails closed.
    5. Only strictly after AEAD encryption, `prepend_header(&aad)`, and `append_tag(&tag_bytes)` all succeed does `clear_sensitive_after_in_place_encrypt()` wipe all residual out-of-payload sensitive bytes (`s..e.min(self.head)` and `s.max(self.tail)..e.min(self.buf.len())`) and clear `sensitive_range = None`.
  - **`PartialEq` / `Eq` mathematical properties:** Comparing only `payload()` (with `ct_eq` iff either operand is sensitive) satisfies reflexivity, symmetry, and transitivity across all `PacketBuf` values regardless of capacity, cursor offset, stripped framing residue, or sensitivity state.
- **Alternatives Considered & Rejected:**
  1. *`into_vec()` silent wipe + return zeroed `Vec<u8>` on sensitive buffers:* **Rejected.** Silently corrupts payload bytes into zeros (or half-zeros if partially marked), violating fail-closed design.
  2. *`into_vec()` returning `zeroize::Zeroizing<Vec<u8>>`:* **Rejected.** Leaks private dependency `zeroize` into `confluence-core`'s semver public API, imposes volatile zeroization on 100% of non-sensitive data packets, and prevents zero-allocation handoff to plain `Vec<u8>` / `Bytes` consumers.
  3. *`into_vec()` returning `Result<Vec<u8>, PacketBuf>`:* **Rejected.** Inconsistent with all 8 existing fallible methods on `PacketBuf` (all return `Result<_, CoreError>`), breaks `?` in `Result<_, CoreError>` functions, and keeps the sensitive buffer alive on error rather than failing closed immediately; callers wanting to inspect before extracting simply check `pkt.is_sensitive()`.
  4. *`PacketBuf::capacity(&self) -> usize` getter:* **Rejected / Dropped.** Reusable payload capacity is already computable behind `&self` via existing public getters and constants: `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`. Adding a dedicated `capacity()` method would expand the public surface purely for convenience without solving a genuine seam wall.
- **Error Taxonomy (`CoreError` / `FailureClass` / `is_retryable()`):** Unchanged. `into_vec` reuses existing `CoreError::InvalidParameter` (`FailureClass::LocalInvalid`, `is_retryable() == false`).
- **Object Safety / Zero-Cost Composition / Feature Gating:** `PacketBuf` is a concrete value type (`Send + Sync + 'static`); no trait object-safety or `serde` feature gating impact. `subtle` and `zeroize` are already non-optional dependencies in `crates/confluence-core/Cargo.toml` (L28, L31).
- **Semver & Breaking-Change Discipline:**
  - All new methods and trait impls (`mark_payload_sensitive`, `is_sensitive`, `from_vec`, `into_vec`, `From<Vec<u8>>`, `TryFrom<PacketBuf> for Vec<u8>`) are strictly **additive**.
  - Fixing `PartialEq` is a **behavioral bugfix** aligning `==` with `PacketBuf`'s documented public value (`payload()` / `AsRef<[u8]>`). Verification across all of `crates/confluence-core/` confirms zero source or test sites depend on the broken headroom/tailroom comparison.

---

## 3. Generality Test

1. **Archetype 1 — Link-Layer Encrypted Seam 1 Carrier with Out-of-Core Handshake & Rekeying:**
   - *Use case:* A third-party Seam 1 `DatagramLink` wrapper performing an out-of-core link handshake (exchanging ephemeral keys and link auth tokens inside datagram frames) and comparing unwrapped control frames in deduplication/state logic.
   - *How it uses the exact proposed API:* When decrypting link-handshake or auth-token frames into a `PacketBuf`, the wrapper immediately calls `pkt.mark_payload_sensitive()` so any early error return, async timeout cancellation, or drop automatically wipes the secret bytes in place (even across subsequent `strip_header`/`strip_tail` calls). It checks `pkt.is_sensitive()` to avoid passing unsealed secret frames to owned-`Vec<u8>` extraction paths, and relies on payload-scoped constant-time `PartialEq` when validating stripped handshake payloads.

2. **Archetype 2 — Embedded Datagram RPC / Capability-Broker Endpoint (Seam 4):**
   - *Use case:* An application service published via `DatagramEndpointHandler` or consuming `E2eDatagram` that exchanges serialized protobuf/CBOR messages (as owned `Vec<u8>` / `bytes::Bytes`) and occasionally transmits sensitive short-lived bearer tokens over the datagram plane.
   - *How it uses the exact proposed API:* For normal RPC traffic, the service receives `pkt = dg.recv().await?` and extracts the owned payload via `let body: Vec<u8> = pkt.into_vec()?;` (0 heap allocations) to pass directly to `Bytes::from(body)` or an async worker channel, and encodes responses into a recycled `Vec<u8>` (which retains `>= len + 128` capacity) handed back via `dg.send(PacketBuf::from_vec(resp))` (0 heap allocations). For token-bearing datagrams, it calls `pkt.mark_payload_sensitive()` before `dg.send(pkt)` so Core's `tx_queue` teardown (`session.rs:1229`) or mailbox eviction guarantees zeroization on drop; once `DatagramTx::seal` encrypts the payload in place, Core wipes any residual out-of-payload sensitive bytes and clears sensitivity so the encrypted wire packet composes cleanly with any underlying Seam 1 carrier (such as Archetype 3).

3. **Archetype 3 — Completion-Based Async I/O Carrier (`io_uring` / `IOCP`) or Virtual L3/TUN Edge Adapter:**
   - *Use case:* A runtime-independent Seam 1 carrier running on a completion-based I/O driver (or an external QUIC/WebRTC datagram transport) whose kernel/library boundary strictly takes and returns owned `Vec<u8>` buffers rather than `&mut [u8]` borrows, plus test/deduplication logic comparing packet equality across framing layers.
   - *How it uses the exact proposed API:* Uses `PacketBuf::from_vec(owned_rx_vec)` on ingress and `pkt.into_vec()?` on egress to recycle the same backing `Vec<u8>` allocations across the kernel/library boundary with 0 heap allocations per packet once warmed—succeeding seamlessly on E2E-sealed traffic produced by Archetype 2 while failing closed if ever handed unsealed sensitive plaintext—and relies on payload-scoped `PacketBuf::PartialEq` when asserting or comparing stripped/pooled packets.

---

## 4. Core Invariant & Spec Audit

- **10 Core Invariants ([DESIGN.md §5](../../DESIGN.md#5-core-invariants-checklist), [docs/core-spec.md §2.4](../core-spec.md#24-the-10-core-invariants)):**
  - *Invariant 1 (Opaque Payloads Only):* `PacketBuf` remains 100% payload-agnostic; sensitivity marking is an opaque byte-range zeroization hint with zero protocol parsing.
  - *Invariant 3 (Pure Composable Channels):* Strengthens Seam 1 buffer lifecycle, `HEADROOM_BYTES`/`TAILROOM_BYTES` preservation across wrappers, and Seam 4-over-Seam 1 composition via post-seal sensitivity clearing.
  - *All other invariants (2, 4–10):* Untouched and fully preserved.
- **Core Non-Goals ([DESIGN.md §1](../../DESIGN.md#non-goals-for-the-core), [docs/core-spec.md §2.3](../core-spec.md#23-non-goals-for-core)):**
  Introduces zero application/L3/L4 parsing, QoS, passive-relay, cross-plane conversion, multiplexing, routing, credential issuance, or OS/runtime assumptions.
- **Memory Safety (`#![forbid(unsafe_code)]`) & Secret Zeroization ([docs/core-spec.md §1.4](../core-spec.md#14-safety-portability--dependency-constraints)):**
  - 100% safe Rust (`#![forbid(unsafe_code)]`; uses only safe `Vec::resize`, `slice::copy_within`, `Vec::truncate`, `core::mem::take`, `Zeroize::zeroize`, and `ConstantTimeEq::ct_eq`).
  - **Zeroization invariant rigorously enforced:**
    1. `into_vec()` checks `self.sensitive_range.is_some()` **before** moving `self.buf`; any unsealed sensitive buffer (including after `truncate(0)`, `strip_header`, `strip_tail`, or partial `zeroize_range`) fails closed with `Err(CoreError::InvalidParameter)` and runs `PacketBuf::drop` -> `wipe_sensitive()`.
    2. `DatagramTx::seal` calls crate-private `PacketBuf::clear_sensitive_after_in_place_encrypt()` strictly after AEAD encryption, `prepend_header(&aad)`, and `append_tag(&tag_bytes)` succeed—volatile-zeroizing all residual out-of-payload sensitive bytes (`s..e.min(self.head)` and `s.max(self.tail)..e.min(self.buf.len())`) before clearing `sensitive_range = None`. Every `DatagramTx::seal` error path preserves `sensitive_range` (or immediately calls `zeroize_payload()` + `wipe_sensitive()` on AEAD failure).
    3. `Clone` preserves `sensitive_range` (`src/packet.rs:29`), so clones cannot launder sensitivity to bypass `into_vec()`.
    4. `from_vec()` calls `zeroize()` on `0..HEADROOM_BYTES.min(len)` after shifting right so no shifted prefix lingers in headroom, and documents in `# Security` that callers with pre-existing secrets should use `PacketBuf::with_capacity` or pre-reserve `payload.len() + HEADROOM_BYTES + TAILROOM_BYTES` to avoid unzeroized reallocation.
    5. `PartialEq` switches to `subtle::ConstantTimeEq` whenever either operand has `sensitive_range.is_some()`.
- **Runtime Independence ([docs/core-spec.md §1.4, §8.1](../core-spec.md#14-safety-portability--dependency-constraints)):**
  Pure synchronous memory operations; zero runtime/executor/timer dependency.
- **Hot-Path Allocation, Lock Hierarchy & Safe Logging ([docs/core-spec.md §4.8, §8.3, §9.3, §9.4](../core-spec.md#83-zero-copy-packet-buffer-packetbuf-contract)):**
  - *Hot-Path Allocations:* Zero regression to Core's 0-alloc `DatagramTx::seal` / `DatagramRx::open` / `Transit` / `mac1` paths; `clear_sensitive_after_in_place_encrypt()` is strictly 0-alloc; `into_vec()` is strictly 0-alloc; and `into_vec()` -> `from_vec()` round-trips are strictly 0-alloc.
  - *Lock Hierarchy:* No locks exist in `PacketBuf`.
  - *Safe Logging:* `PacketBuf::Debug` continues to print only `(len, headroom, tailroom)`—never payload bytes or secret contents.
- **v1 Wire Compatibility ([docs/core-spec.md §1.2, §4, §5](../core-spec.md#12-normative-vs-redesignable-boundary)):**
  100% byte-for-byte compatible; zero wire changes.

---

## 5. Zero-Privilege Check

- **Public Surface Only:** All new public methods (`mark_payload_sensitive`, `is_sensitive`, `from_vec`, `into_vec`) and trait impls (`From<Vec<u8>>`, `TryFrom<PacketBuf> for Vec<u8>`, fixed `PartialEq`) are standard public items on `confluence_core::PacketBuf`. Eliminates an existing privilege asymmetry where only Core could call `mark_payload_sensitive()`.
- **Zero Hidden Hooks:** Zero `#[doc(hidden)]` APIs, zero private hooks, zero consumer-specific special cases, and removes the `#[cfg(test)]` `has_sensitive_range` shim in favor of public `is_sensitive()`. (`clear_sensitive_after_in_place_encrypt` is purely an internal implementation detail of Core's own `DatagramTx::seal` ciphertext transition, whose observable contract is fully documented on `mark_payload_sensitive` and `into_vec`.)
- **Self-Sufficient Documentation:** Rustdoc on `PacketBuf` and `docs/outer-crate-dev-guide.md §3.1` completely specify headroom/tailroom preservation and reallocation security guidance in `from_vec`, fail-closed `into_vec` sensitivity behavior, E2E `DatagramTx::seal` post-seal residual wiping & sensitivity clearing, Seam 4 local-link unsealed sensitivity expectations, and payload-scoped `PartialEq`.

---

## 6. Why Not an Outer Crate

1. **Workaround A — Wrapping `PacketBuf` in a newtype `struct SensitivePacketBuf(PacketBuf)` with a custom `Drop` and custom `PartialEq`:**
   - *Attempted design:* Build an outer wrapper type that calls `self.0.zeroize_payload()` in `Drop` and implements `PartialEq` via `self.0.payload() == other.0.payload()`.
   - *Concrete failure (seam boundary & safety):* Every Seam 1 (`DatagramLink`) and Seam 4 (`E2eDatagram`) signature takes and returns `confluence_core::PacketBuf` directly—not an outer newtype! Unwrapping `SensitivePacketBuf` to pass `PacketBuf` into `E2eDatagram::send(pkt)` or `DatagramLink::try_send(pkt)` strips the outer `Drop` guard right at the seam boundary, leaving the buffer unzeroized if Core's queues or an inner link drop it. Likewise, `SensitivePacketBuf` cannot fix `PartialEq` on `PacketBuf` returned by Core or embedded in Core types (and Rust's orphan rules forbid implementing `PartialEq` directly on `PacketBuf` from an outer crate).

2. **Workaround B — Copying via `pkt.payload().to_vec()` and `PacketBuf::from_payload(&vec)`:**
   - *Attempted design:* Convert to/from owned `Vec<u8>` via slice copies at Seam 1 and Seam 4 boundaries.
   - *Concrete failure (zero-allocation boundary):* Forces an unconditional heap allocation and full buffer copy on **every single datagram** crossing an owned-`Vec<u8>` boundary (double-allocating on both ingress and egress, violating Spec §8.3's zero-allocation buffer discipline at the seam boundary).

3. **Workaround C — Calling `zeroize_payload()` manually in outer crates:**
   - *Attempted design:* Rely on manual `pkt.zeroize_payload()` calls before every return path.
   - *Concrete failure (async cancellation & ownership transfer safety):* Fails whenever an async task is cancelled at an `.await` point (e.g., `select!`, timeout, or `ScopeInstance::begin_shutdown()`), whenever `?` returns early, whenever `strip_header`/`truncate` moved secret bytes outside `[head..tail]`, or whenever ownership of `pkt` has already been moved into Core (`E2eDatagram::send` / `DatagramLink::try_send`).

---

## Verification & Test Plan

- **Unit & Protocol-State Tests (`crates/confluence-core/src/packet.rs` & `crates/confluence-core/src/crypto/cipher.rs`):**
  - `mark_payload_sensitive` & `is_sensitive`: verify drop wipes backing storage, `reset()` wipes backing storage and clears `is_sensitive()`, repeated calls expand envelope across `strip_header`/`strip_tail`/`truncate`, empty payload is a no-op, and `Clone` inherits sensitivity.
  - `from_vec` / `From<Vec<u8>>`: verify `headroom() == HEADROOM_BYTES` (`64`), `tailroom() == TAILROOM_BYTES` (`64`), post-`reset()` `spare_payload().len() == payload.len()` (even when `v.capacity() > v.len() + 128`), preserved `Vec::capacity()` across `into_vec()`, leading `0..min(64, len)` headroom is zeroized, empty `Vec::new()` works, and resulting `PacketBuf` succeeds end-to-end through `DatagramTx::seal` + `prepend_dg_data_header` + `DatagramRx::open`.
  - `into_vec` / `TryFrom<PacketBuf> for Vec<u8>`:
    - Non-sensitive packet (fresh, after `prepend_header`, after `strip_header`/`strip_tail`, empty) returns `Ok(vec)` matching exact `payload()` and preserving `Vec::capacity()`.
    - **Sensitive security proofs:** marked packet -> `Err(CoreError::InvalidParameter)`; marked then `truncate(0)` -> `Err(CoreError::InvalidParameter)`; marked then `strip_header(len)` -> `Err(CoreError::InvalidParameter)`; marked then partial `zeroize_range(0..half)` -> `Err(CoreError::InvalidParameter)`; cloned marked packet -> `Err(CoreError::InvalidParameter)`; marked then `zeroize_payload()` or `reset()` -> `is_sensitive() == false` and `into_vec()` returns `Ok(...)` with all-zero sensitive bytes.
  - **`DatagramTx::seal` Sensitivity Transition & Residual Zeroization Proofs:**
    - `mark_payload_sensitive()` -> `DatagramTx::seal` -> `is_sensitive() == false` and `into_vec()` returns `Ok(sealed_vec)` matching wire ciphertext (0 heap allocations) and opening cleanly via `DatagramRx::open`.
    - **Truncated / stripped out-of-payload residual zeroization:** mark sensitive -> `strip_header(k)` and `truncate(m)` / `strip_tail(t)` so `sensitive_range` extends strictly before `head` and strictly after `tail` -> `DatagramTx::seal` -> inspect `raw_backing_bytes()` to prove every residual byte in `s..e.min(head)` and `s.max(tail)..e.min(buf.len())` is `0x00`, `is_sensitive() == false`, and `into_vec()` returns `Ok(...)`.
    - **`DatagramTx::seal` failure-path sensitivity preservation:** insufficient headroom (`< 9`) -> `Err(InvalidParameter)` with `is_sensitive() == true` and `into_vec() == Err(InvalidParameter)`; insufficient tailroom (`< 16`) -> `Err(InvalidParameter)` with `is_sensitive() == true`; exhausted sequence (`set_seq_for_test(u64::MAX)`) -> `Err(Closed)` with `is_sensitive() == true`; verify subsequent `reset()` / `Drop` wipes the full sensitive backing range.
  - `PartialEq` / `Eq`: verify equality holds across different backing capacities (`with_capacity(1500)` vs `from_payload`), different `head`/`tail` offsets after `strip_header`/`strip_tail`, stale tail bytes after `reset()`, post-`DatagramTx::seal` + `DatagramRx::open` round-trip, and mixed sensitive vs. non-sensitive buffers with identical payloads (reflexivity, symmetry, transitivity).
- **E2E Integration & Zero-Alloc Tests (`crates/confluence-core/tests/primitives.rs` & `tests/conformance_datagram.rs`):**
  - **Archetype 2 over Archetype 3 E2E composition test:** compose a Seam 4 caller marking payloads with `pkt.mark_payload_sensitive()` and transmitting via `E2eDatagram::send` / `send_wait` over a Seam 1 `DatagramLink` whose `try_send` extracts wire bytes via `pkt.into_vec()?` (and whose ingress constructs `PacketBuf::from_vec`), verifying full E2E encrypted delivery succeeds cleanly without triggering fail-closed `InvalidParameter`; additionally verify that passing an **unsealed** sensitive `PacketBuf` directly to that same `DatagramLink::try_send` fails closed with `Err(CoreError::InvalidParameter)` and zeroizes its backing bytes.
  - Counting `#[global_allocator]` test proving **0 heap allocations and 0 deallocations** for:
    1. `PacketBuf::into_vec()` on a non-sensitive buffer (and on a marked buffer after `DatagramTx::seal`),
    2. `PacketBuf::from_vec(v)` when `v.capacity() >= v.len() + HEADROOM_BYTES + TAILROOM_BYTES`,
    3. Full `into_vec()` -> mutate in place -> `from_vec()` -> `DatagramTx::seal` -> `DatagramRx::open` -> `into_vec()` cycle,
    4. `mark_payload_sensitive()` + `reset()` / `Drop`.
- **v1 Wire-Compatibility Verification:**
  - All existing conformance suites (`primitives`, `conformance_stream`, `conformance_datagram`, `conformance_trust_node`) pass with zero regressions.
- **Documentation Updates:**
  - [x] Update `docs/outer-crate-dev-guide.md` (§3.1, §8 #3–#5, §9) documenting public `mark_payload_sensitive`, `is_sensitive`, `from_vec`/`From<Vec<u8>>` (including `# Security` pre-reserve guidance), fail-closed `into_vec`/`TryFrom`, E2E `DatagramTx::seal` residual zeroization & sensitivity clearing, and fixed payload-scoped `PartialEq`.
  - [x] Update `docs/core-spec.md` Section 8.3 if needed to note owned `Vec<u8>` conversion and fail-closed sensitivity invariant (zero wire changes).
- **Workspace Gate:**
  - [x] `cargo test --workspace` and `cargo test --workspace --all-features` pass with zero warnings or regressions.

---

## Review Record

> *Filled in exclusively after isolated read-only review (see [README.md](README.md#stage-2--in-review-isolated-reviewer-protocol)).*

- **Review Round:** `2` *(Round 1: `REVISE` — all 4 findings resolved below; Round 2: `APPROVE`)*
- **Reviewer Verdict:** `APPROVE` *(6/6 `PASS`; `capacity()` dropped)*
- **Context Isolation Attestation:** `Confirmed — Round-2 isolated read-only reviewer inspected ONLY DESIGN.md, docs/core-spec.md, crates/confluence-core/, and docs/core-prs/PR-0006-packetbuf-sensitivity-and-ownership.md.`

### Per-Rubric Scores (Round 2)

| # | Rubric Item | Score (`PASS` / `CONCERN` / `FAIL`) | Notes |
| --- | --- | --- | --- |
| 1 | Exact Seam Failure | `PASS` | Private `mark_payload_sensitive`, owned `Vec<u8>` entry/exit copy wall, and unused-headroom/tailroom `PartialEq` bug accurately verified in `src/packet.rs` and `src/crypto/cipher.rs`. |
| 2 | Minimal Public API Diff | `PASS` | `PacketBuf::capacity()` cleanly dropped; remaining methods (`mark_payload_sensitive`, `is_sensitive`, `from_vec`/`From<Vec<u8>>`, fail-closed `into_vec`/`TryFrom<PacketBuf> for Vec<u8>`, payload-scoped constant-time `PartialEq`) plus accurate `from_vec` rustdoc (`# Security`, reallocation, `tailroom()`, `spare_payload()`) are tight and minimal. |
| 3 | Generality Test | `PASS` | Three distinct consumer-agnostic archetypes cleanly substantiated, including Seam 4 marked payloads composing cleanly over Seam 1 `into_vec()` carriers. |
| 4 | Core Invariant & Spec Audit | `PASS` | `DatagramTx::seal` post-encryption residual zeroization + sensitivity clearing resolves the Round-1 composability/security defect while preserving sensitivity on every `seal` failure path; constant-time `PartialEq`, zero-alloc hot paths, and v1 wire compatibility verified. |
| 5 | Zero-Privilege Check | `PASS` | Brings outer crates to full parity with Core's RAII secret zeroization (`mark_payload_sensitive`) with zero hidden hooks or `__conformance` dependencies. |
| 6 | Why Not an Outer Crate | `PASS` | Workarounds A–C soundly refuted (`PacketBuf` fields private; foreign-trait `PartialEq` orphan rules); Verification Plan covers `DatagramTx::seal` residual wiping, failure-path preservation, E2E Seam 4-over-Seam 1 composition, and 0-alloc proofs. |

### Required Revisions / Rejection Rationale (Round 2)

- None — approved as written (6/6 `PASS`; `capacity()` dropped).
- **Non-blocking implementation notes:**
  1. Ensure rustdoc does not break `cargo doc` with an unresolved intra-doc link to private `crate::crypto::cipher::DatagramTx::seal` (use backticked prose rather than a broken `[...]` link to a private item).
  2. In `CountingAlloc` tests covering `mark_payload_sensitive()` + `Drop`, remember that dropping a `PacketBuf` performs the expected backing `Vec<u8>` deallocation (verify 0 *extra* allocations and 0 unexpected allocs/deallocs on `reset()` / `into_vec()` / `from_vec()` reuse paths).

### Round 1 Review History (`REVISE` — All Findings Resolved)

- **Round 1 Verdict:** `REVISE` (isolated read-only review against `DESIGN.md`, `docs/core-spec.md`, `crates/confluence-core/`, and `PR-0006`).
- **Resolved Round 1 Findings:**
  1. **Dropped `PacketBuf::capacity(&self)` completely:** Recorded as rejected/dropped in §2 because `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)` already computes it via existing `&self` getters. Removed all "Pool sizing wall" and sidecar-tuple claims across Title, §1, §2, §3 (Archetype 1), §5, §6, and Verification Plan.
  2. **Fixed `DatagramTx::seal` <-> `into_vec()` composability & residual-zeroization bug:** Specified internal `pub(crate) fn clear_sensitive_after_in_place_encrypt(&mut self)` invoked exclusively at the end of `DatagramTx::seal` (`src/crypto/cipher.rs:199-221`) strictly after AEAD encryption, `prepend_header(&aad)`, and `append_tag(&tag_bytes)` succeed—volatile-zeroizing residual out-of-payload sensitive bytes (`s..e.min(self.head)` and `s.max(self.tail)..e.min(self.buf.len())`) before clearing `sensitive_range = None`. Audited all `DatagramTx::seal` error paths to confirm sensitivity/zeroization preservation, and documented E2E-sealed vs. unsealed Seam 1 / Seam 4 `into_vec()` behavior in `mark_payload_sensitive()` and `into_vec()` rustdoc.
  3. **Fixed `from_vec` rustdoc & §2 prose:** Replaced "otherwise grows `payload` in place once" with accurate reallocation wording (noting potential unzeroized free of prior backing buffer); added `# Security` guidance in `from_vec` rustdoc (`PacketBuf::with_capacity` or pre-reserving `payload.len() + HEADROOM_BYTES + TAILROOM_BYTES`); documented `tailroom() == TAILROOM_BYTES`, post-`reset()` `spare_payload()` equal to `payload.len()` (not `payload.capacity()`), and `Vec::capacity()` preservation across `into_vec()`; changed "zero-copy handoff" to "zero-allocation handoff".
  4. **Expanded `## Verification & Test Plan`:** Added unit tests for `mark_payload_sensitive() -> DatagramTx::seal -> is_sensitive() == false & into_vec() == Ok`, out-of-payload residual zeroization on truncated/stripped buffers during `DatagramTx::seal`, `DatagramTx::seal` failure-path sensitivity preservation, and an E2E integration test composing Archetype 2 (`mark_payload_sensitive` + `E2eDatagram::send`) over Archetype 3 (`DatagramLink::try_send` calling `pkt.into_vec()?`).

### Implementation Commit & Verification Notes

- **Implementation Commit / Diff:** Implemented in `crates/confluence-core/` (`src/packet.rs`, `src/crypto/cipher.rs`, `tests/primitives.rs` — public `mark_payload_sensitive`/`is_sensitive`, `from_vec`/`From<Vec<u8>>`, fail-closed `into_vec`/`TryFrom<PacketBuf> for Vec<u8>`, payload-scoped constant-time `PartialEq`, `DatagramTx::seal` residual zeroization & sensitivity clearing, and `CountingAlloc` zero-alloc proofs; `PacketBuf::capacity()` remains dropped).
- **Documentation Updated:** `docs/core-spec.md` & `docs/outer-crate-dev-guide.md` refreshed.
- **Verification Gates:**
  - `cargo test --workspace`: **231 passed** (0 failed); **22 doc-tests** passed.
  - `cargo test --workspace --all-features`: **232 passed** (0 failed); **22 doc-tests** passed.
  - `cargo check --no-default-features`: passed.
  - `cargo clippy --all-targets --all-features -- -D warnings` & `cargo clippy --all-targets --no-default-features -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features`: **0 warnings**.
