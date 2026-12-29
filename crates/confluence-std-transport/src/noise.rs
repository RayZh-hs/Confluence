//! Runtime-agnostic hop-by-hop `Noise_IK` link encryption (`0x01..=0x04`, extension
//! [`NOISE_LINK_EXTENSION`]) for both Datagram and Stream Seam 1 channels.
//!
//! # Wire Protocol (`0x01..=0x04`)
//!
//! - **Protocol Domain:** `"Noise_IK_25519_ChaChaPoly_BLAKE3+confluence-link-v1"` (disjoint from
//!   Confluence Core v1 and `confluence-std-relay`).
//! - **`0x01` (`NOISE_LINK_HS_INIT`, `133 B`):**
//!   `[0x01 | e_i:32B | enc_s_i:32B + tag:16B | enc_payload:20B + tag:16B | mac1:16B]`
//!   carrying pre-DH `mac1 = BLAKE3_keyed(BLAKE3_derive_key("confluence-link-v1-mac1", responder_pk), msg[..117])[..16]`
//!   so Pattern A UDP listeners filter unaddressed packets stack-only via [`NoiseOpeningPredicate`].
//! - **`0x02` (`NOISE_LINK_HS_RESP`, `69 B`):**
//!   `[0x02 | e_r:32B | enc_payload:20B + tag:16B]` establishing directional transport keys and
//!   an initial 32-bit `sid`.
//! - **Datagram Plane (`0x03`, `0x04` — Datagram-only, `29 B` overhead):**
//!   - `0x03` (`NOISE_LINK_DATA`): `[0x03 | sid:4B | seq:8B | ct | tag:16B]` sealed/opened in
//!     place inside [`PacketBuf`] headroom (`13 B`) and tailroom (`16 B`) with zero heap
//!     allocations, a 64-packet sliding anti-replay window per `sid`, and **nonce-safe
//!     [`TrySendError`] rollback** (never reusing a ChaCha20 nonce, restoring exact `payload()`,
//!     `headroom()`, and `tailroom()`, and scaling `MtuTooSmall(m) -> MtuTooSmall(m.saturating_sub(29))`).
//!   - `0x04` (`NOISE_LINK_REKEY`): `[0x04 | sid:4B | seq:8B | ct | tag:16B]` carrying either an
//!     encrypted keepalive (`kind = 0`) or forward-secret `sid:4B` key rotation (`kind = 1`),
//!     keeping the prior RX `sid` alive in a bounded grace window for in-flight datagrams.
//! - **Stream Plane (post-handshake records, `18 B` overhead):**
//!   - `[len:u16 BE | ct(len) | tag:16B]` (`len == 0` is an authenticated keepalive record;
//!     `0x03`/`0x04` are strictly Datagram-only).
//!
//! # Sensitive Buffer Hygiene
//!
//! Ephemeral and transport keys live exclusively in `Zeroizing` / `ZeroizeOnDrop` structs.
//! Outbound wire handshake and encrypted `PacketBuf`s **never** call
//! [`PacketBuf::mark_payload_sensitive`], guaranteeing compatibility with lower carriers that
//! call [`PacketBuf::into_vec`].

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use confluence_core::auth::{PresharedKey, PskProvider};
use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, IntoStreamHalves, PadFrameKind,
    PadPolicy, StreamCarrier, StreamListener, StreamRead, StreamReadExt, StreamWrite,
    StreamWriteExt, TrySendError,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::runtime::{Clock, MonotonicTime, Runtime};
use confluence_core::{CoreError, LinkId, PacketBuf, PublicKey, ScopeKeypair};
use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
use confluence_std_util::pad::{
    ExtPadPolicy, ExtPadRxGuard, append_ext_pad_frame, strip_ext_datagram_pad,
    strip_ext_datagram_pad_slice, wrap_ext_datagram_pad, wrap_ext_datagram_pad_alloc,
};
use confluence_std_util::time::with_clock_timeout;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::TransportError;
use crate::sync::{
    BoundedQueue, NotifyFlag, PermitPool, QueuePushError, SharedPadPolicyOverride, lock_unpoisoned,
    sleep_or_shutdown,
};

/// Extension name used when multiplexing `NoiseLink` over a `0xFF` extension demuxer.
pub const NOISE_LINK_EXTENSION: &str = "confluence-std-noise-v1";
/// Local `NoiseLink` opcode: `Noise_IK` handshake Message 1 + pre-DH `mac1`.
pub const NOISE_LINK_HS_INIT: u8 = 0x01;
/// Local `NoiseLink` opcode: `Noise_IK` handshake Message 2 reply.
pub const NOISE_LINK_HS_RESP: u8 = 0x02;
/// Local `NoiseLink` opcode: Datagram-only AEAD-sealed opaque payload.
pub const NOISE_LINK_DATA: u8 = 0x03;
/// Local `NoiseLink` opcode: Datagram-only encrypted keepalive / `sid:4B` rekey rotation trigger.
pub const NOISE_LINK_REKEY: u8 = 0x04;

/// Per-packet framing overhead in bytes for [`NoiseDatagramLink`]
/// (`1 B op + 4 B sid + 8 B seq + 16 B tag = 29 B`).
pub const NOISE_LINK_DATAGRAM_OVERHEAD: u16 = 29;

/// Required leading [`PacketBuf::headroom`] in bytes for zero-allocation datagram sealing (`13 B`).
pub const NOISE_LINK_DATAGRAM_HEADROOM: usize = DG_HEADER_LEN;

/// Required trailing [`PacketBuf::tailroom`] in bytes for zero-allocation datagram sealing (`16 B`).
pub const NOISE_LINK_DATAGRAM_TAILROOM: usize = TAG_LEN;

/// Per-record framing overhead in bytes for [`NoiseStream`] (`2 B len + 16 B tag = 18 B`).
pub const NOISE_LINK_STREAM_OVERHEAD: u16 = 18;

/// Maximum plaintext payload length per [`NoiseStream`] AEAD record.
pub const NOISE_LINK_MAX_STREAM_PLAINTEXT: usize = STREAM_CHUNK;

const _: () = {
    assert!(NOISE_LINK_HS_INIT != EXT_PAD_OPCODE);
    assert!(NOISE_LINK_HS_RESP != EXT_PAD_OPCODE);
    assert!(NOISE_LINK_DATA != EXT_PAD_OPCODE);
    assert!(NOISE_LINK_REKEY != EXT_PAD_OPCODE);
    // Stream records start with [len:u16 BE] where len <= 16_384 (0x4000), so the first byte
    // is strictly in 0x00..=0x40 and can never collide with EXT_PAD_OPCODE (0xFE).
    assert!((NOISE_LINK_MAX_STREAM_PLAINTEXT >> 8) < EXT_PAD_OPCODE as usize);
};

const LINK_PROTOCOL_NAME: &[u8] = b"Noise_IKpsk1_25519_ChaChaPoly_BLAKE3+confluence-link-v2";
const MAC1_DERIVE_CONTEXT: &str = "confluence-link-v1-mac1";
const LABEL_CK: &[u8] = b"confluence-link-v1 ck";
const LABEL_PSK_HASH: &[u8] = b"confluence-link-v2 psk hash";
const LABEL_K: &[u8] = b"confluence-link-v1 k";
const LABEL_I2R: &[u8] = b"confluence-link-v1 i2r";
const LABEL_R2I: &[u8] = b"confluence-link-v1 r2i";
const LABEL_REKEY_KEY: &[u8] = b"confluence-link-v1-rekey-key";

const TAG_LEN: usize = 16;
const MAC1_LEN: usize = 16;
const SESSION_NONCE_LEN: usize = 16;
const HS_PAYLOAD_LEN: usize = 4 + SESSION_NONCE_LEN; // 20 B: sid(4) + nonce(16)
const HS_INIT_MAC_INPUT_LEN: usize = 1 + 32 + (32 + TAG_LEN) + (HS_PAYLOAD_LEN + TAG_LEN); // 117 B
const HS_INIT_WIRE_LEN: usize = HS_INIT_MAC_INPUT_LEN + MAC1_LEN; // 133 B
const HS_RESP_WIRE_LEN: usize = 1 + 32 + (HS_PAYLOAD_LEN + TAG_LEN); // 69 B

const DG_HEADER_LEN: usize = 1 + 4 + 8; // 13 B: [op:1B | sid:4B | seq:8B]
const REKEY_KIND_KEEPALIVE: u8 = 0;
const REKEY_KIND_ROTATE: u8 = 1;
const REKEY_KIND_ACK: u8 = 2;
const REKEY_KIND_RESYNC: u8 = 3;
const REKEY_SALT_LEN: usize = 32;
const REKEY_ROTATE_BODY_LEN: usize = 1 + 4 + REKEY_SALT_LEN; // 37 B
const REKEY_ACK_BODY_LEN: usize = 1 + 4; // 5 B: [kind:1B | sid:4B]
const MAX_PENDING_REKEYS: usize = 4;
const MAX_IMMEDIATE_REKEY_RETRIES: u32 = 2;
const HS_REPLAY_CACHE_CAP: usize = 4096;

const REPLAY_WINDOW_WIDTH: u64 = 64;
const MAX_RX_WORK_PER_POLL: usize = 32;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_REKEY_GRACE_WINDOW: Duration = Duration::from_secs(15);
const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 256;
const DEFAULT_ACCEPT_QUEUE_CAP: usize = 256;
const DEFAULT_MAX_CACHED_LINKS: usize = 4096;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// Keys, Peer Policy, Opening Predicate & Configuration
// ---------------------------------------------------------------------------

/// X25519 static keypair for link-layer `Noise_IK` authentication.
///
/// The private scalar is stored inside `x25519_dalek::StaticSecret` and zeroized automatically
/// on drop.
#[derive(Clone)]
pub struct LinkKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl LinkKeypair {
    /// Generates a fresh random X25519 link keypair using OS entropy.
    #[must_use]
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from_bytes(*X25519PublicKey::from(&secret).as_bytes());
        Self { secret, public }
    }

    /// Constructs a link keypair from 32 raw X25519 secret bytes.
    #[must_use]
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from_bytes(*X25519PublicKey::from(&secret).as_bytes());
        Self { secret, public }
    }

    /// Parses a link keypair from a 64-character hex secret string.
    pub fn from_secret_hex(hex: &str) -> Result<Self, TransportError> {
        let trimmed = hex.trim();
        if trimmed.len() != 64 {
            return Err(TransportError::InvalidHexKey);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        let bytes = trimmed.as_bytes();
        for i in 0..32 {
            let hi = decode_hex_nibble(bytes[i * 2]).ok_or(TransportError::InvalidHexKey)?;
            let lo = decode_hex_nibble(bytes[i * 2 + 1]).ok_or(TransportError::InvalidHexKey)?;
            raw[i] = (hi << 4) | lo;
        }
        Ok(Self::from_secret_bytes(*raw))
    }

    /// Derives a [`LinkKeypair`] matching a Confluence [`ScopeKeypair`].
    pub fn from_scope_keypair(scope: &ScopeKeypair) -> Result<Self, TransportError> {
        let hex = scope.to_secret_hex();
        Self::from_secret_hex(hex.as_str())
    }

    /// Returns the 32-byte X25519 public key.
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Returns a zeroizing copy of the 32-byte X25519 secret key.
    #[must_use]
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Builds a stack-only [`NoiseOpeningPredicate`] matching `0x01` handshakes addressed to
    /// this keypair's public key.
    #[must_use]
    pub fn opening_predicate(&self) -> NoiseOpeningPredicate {
        NoiseOpeningPredicate::new(self.public)
    }

    fn dh(&self, peer_pk: &[u8; 32]) -> [u8; 32] {
        let peer = X25519PublicKey::from(*peer_pk);
        *self.secret.diffie_hellman(&peer).as_bytes()
    }
}

impl fmt::Debug for LinkKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Custom predicate callback deciding whether a link responder accepts a peer's static public key.
pub type PeerKeyPredicate = Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>;

/// Peer link-key acceptance policy for [`NoiseLinkDatagramListener`] and [`NoiseLinkStreamListener`].
#[derive(Clone, Default)]
pub enum PeerKeyPolicy {
    /// Accepts any valid `Noise_IK` peer static key (link encryption only; Core still enforces
    /// end-to-end authentication and Seam 3B authorization).
    #[default]
    AllowAny,
    /// Accepts only peers whose static public key is in the allowlist (constant-time scan).
    AllowedKeys(Vec<PublicKey>),
    /// Delegates peer static key filtering to a custom callback.
    Custom(PeerKeyPredicate),
}

impl PeerKeyPolicy {
    fn allows(&self, peer: &PublicKey) -> bool {
        match self {
            Self::AllowAny => true,
            Self::AllowedKeys(keys) => {
                let mut matched = false;
                for k in keys {
                    matched |= k.ct_eq(peer);
                }
                matched
            }
            Self::Custom(pred) => pred(peer),
        }
    }
}

impl fmt::Debug for PeerKeyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllowAny => f.write_str("PeerKeyPolicy::AllowAny"),
            Self::AllowedKeys(keys) => f
                .debug_tuple("PeerKeyPolicy::AllowedKeys")
                .field(&keys.len())
                .finish(),
            Self::Custom(_) => f.write_str("PeerKeyPolicy::Custom(..)"),
        }
    }
}

/// Stack-only, zero-allocation opening predicate for Pattern A UDP listeners (such as
/// `UdpSocketMux::bind_opaque` or `UdpSocketMux::register_sub_mux`) wrapping
/// [`NoiseLinkDatagramListener`].
///
/// Validates byte 0 (`0x01` `NOISE_LINK_HS_INIT`), exact handshake wire length (`133 B`), and
/// the 16-byte pre-DH BLAKE3 `mac1` keyed to the responder's public key before allocating any
/// peer table slot or performing X25519 Diffie-Hellman.
#[derive(Clone)]
pub struct NoiseOpeningPredicate {
    mac1_key: Zeroizing<[u8; 32]>,
}

impl NoiseOpeningPredicate {
    /// Creates an opening predicate bound to `responder_pk`.
    #[must_use]
    pub fn new(responder_pk: PublicKey) -> Self {
        Self {
            mac1_key: Zeroizing::new(derive_mac1_key(&responder_pk)),
        }
    }

    /// Returns `true` iff `wire` is a well-sized `0x01` `Noise_IK` initiation packet (optionally
    /// wrapped in a single-level `EXT_PAD (0xFE)` envelope) carrying a valid pre-DH `mac1`
    /// addressed to the configured responder public key.
    #[must_use]
    pub fn matches(&self, wire: &[u8]) -> bool {
        let Ok((inner, _)) = strip_ext_datagram_pad_slice(wire, MAX_EXT_PAD_LEN) else {
            return false;
        };
        verify_hs_init_mac1(&self.mac1_key, inner)
    }

    /// Converts this predicate into a closure suitable for Pattern A UDP listener constructors.
    pub fn into_fn(self) -> impl Fn(&[u8]) -> bool + Send + Sync + 'static {
        move |wire: &[u8]| self.matches(wire)
    }
}

impl fmt::Debug for NoiseOpeningPredicate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseOpeningPredicate")
            .finish_non_exhaustive()
    }
}

/// Timing, concurrency, and cache bounds for `NoiseLink` carriers and listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoiseLinkConfig {
    /// Maximum duration permitted for a `Noise_IK` handshake (default: `5 s`).
    pub handshake_timeout: Duration,
    /// Retransmission interval for Datagram `0x01` initiation retries (default: `250 ms`).
    pub retry_interval: Duration,
    /// Grace window retaining the prior RX `sid` after a `0x04` rekey rotation (default: `15 s`).
    pub rekey_grace_window: Duration,
    /// Maximum concurrent in-flight listener handshakes (default: `256`).
    pub max_pending_handshakes: usize,
    /// Bounded ready-link/stream listener accept queue capacity (default: `256`).
    pub accept_queue_cap: usize,
    /// Maximum cached active outbound Datagram links per carrier (default: `4096`).
    pub max_cached_links: usize,
}

impl Default for NoiseLinkConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            retry_interval: DEFAULT_RETRY_INTERVAL,
            rekey_grace_window: DEFAULT_REKEY_GRACE_WINDOW,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            accept_queue_cap: DEFAULT_ACCEPT_QUEUE_CAP,
            max_cached_links: DEFAULT_MAX_CACHED_LINKS,
        }
    }
}

impl NoiseLinkConfig {
    /// Returns a copy with all fields clamped to safe positive minimums.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            handshake_timeout: self.handshake_timeout.max(Duration::from_millis(1)),
            retry_interval: self.retry_interval.max(Duration::from_millis(1)),
            rekey_grace_window: self.rekey_grace_window.max(Duration::from_millis(1)),
            max_pending_handshakes: self.max_pending_handshakes.max(1),
            accept_queue_cap: self.accept_queue_cap.max(1),
            max_cached_links: self.max_cached_links.max(1),
        }
    }
}

// ---------------------------------------------------------------------------
// Noise_IK Cryptographic Core ("confluence-link-v1")
// ---------------------------------------------------------------------------

#[inline]
fn derive_mac1_key(responder_pk: &PublicKey) -> [u8; 32] {
    blake3::derive_key(MAC1_DERIVE_CONTEXT, responder_pk.as_bytes())
}

#[inline]
fn compute_mac1(mac1_key: &[u8; 32], prefix: &[u8]) -> [u8; MAC1_LEN] {
    let hash = blake3::keyed_hash(mac1_key, prefix);
    let mut out = [0u8; MAC1_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC1_LEN]);
    out
}

#[inline]
fn verify_hs_init_mac1(mac1_key: &[u8; 32], wire: &[u8]) -> bool {
    if wire.len() != HS_INIT_WIRE_LEN || wire[0] != NOISE_LINK_HS_INIT {
        return false;
    }
    let expected = compute_mac1(mac1_key, &wire[..HS_INIT_MAC_INPUT_LEN]);
    bool::from(expected.ct_eq(&wire[HS_INIT_MAC_INPUT_LEN..HS_INIT_WIRE_LEN]))
}

#[inline]
fn nonce_from_seq(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n.into()
}

#[inline]
fn take_seq(seq: &mut u64) -> Result<u64, CoreError> {
    let next = seq.checked_add(1).ok_or(CoreError::Closed)?;
    let current = *seq;
    *seq = next;
    Ok(current)
}

fn random_nonzero_sid(avoid: Option<u32>) -> u32 {
    loop {
        let v = OsRng.next_u32();
        if v != 0 && avoid != Some(v) {
            return v;
        }
    }
}

fn derive_rekey_key(prev_key: &[u8; 32], next_sid: u32, salt: &[u8; REKEY_SALT_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(prev_key);
    hasher.update(LABEL_REKEY_KEY);
    hasher.update(&next_sid.to_be_bytes());
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct NoiseState {
    ck: [u8; 32],
    h: [u8; 32],
    k: [u8; 32],
    n: u64,
}

impl NoiseState {
    fn initialize(responder_static_pk: &PublicKey) -> Self {
        let initial = *blake3::hash(LINK_PROTOCOL_NAME).as_bytes();
        let mut st = Self {
            ck: initial,
            h: initial,
            k: [0u8; 32],
            n: 0,
        };
        st.mix_hash(responder_static_pk.as_bytes());
        st
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = *hasher.finalize().as_bytes();
    }

    fn mix_ciphertext(&mut self, ct: &[u8], tag: &[u8; TAG_LEN]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.h);
        hasher.update(ct);
        hasher.update(tag);
        self.h = *hasher.finalize().as_bytes();
    }

    fn mix_key(&mut self, dh_output: [u8; 32]) -> Result<(), CoreError> {
        let dh = Zeroizing::new(dh_output);
        if bool::from(dh.ct_eq(&[0u8; 32])) {
            return Err(CoreError::Authentication);
        }
        let prk = Zeroizing::new(*blake3::keyed_hash(&self.ck, &*dh).as_bytes());
        self.ck = *blake3::keyed_hash(&prk, LABEL_CK).as_bytes();
        self.k = *blake3::keyed_hash(&prk, LABEL_K).as_bytes();
        self.n = 0;
        Ok(())
    }

    fn mix_key_and_hash(&mut self, psk: &PresharedKey) -> Result<(), CoreError> {
        let raw = psk.as_bytes();
        if bool::from(raw.ct_eq(&[0u8; 32])) {
            return Err(CoreError::Authentication);
        }
        let prk = Zeroizing::new(*blake3::keyed_hash(&self.ck, raw).as_bytes());
        self.ck = *blake3::keyed_hash(&prk, LABEL_CK).as_bytes();
        let temp_h = Zeroizing::new(*blake3::keyed_hash(&prk, LABEL_PSK_HASH).as_bytes());
        self.k = *blake3::keyed_hash(&prk, LABEL_K).as_bytes();
        self.mix_hash(&*temp_h);
        self.n = 0;
        Ok(())
    }

    fn encrypt_into(&mut self, pt: &[u8], out_ct: &mut [u8]) -> Result<[u8; TAG_LEN], CoreError> {
        let seq = take_seq(&mut self.n)?;
        out_ct.copy_from_slice(pt);
        let cipher = ChaCha20Poly1305::new((&self.k).into());
        let tag = cipher
            .encrypt_in_place_detached(&nonce_from_seq(seq), &self.h, out_ct)
            .map_err(|_| CoreError::Authentication)?;
        let tag_bytes: [u8; TAG_LEN] = tag.into();
        self.mix_ciphertext(out_ct, &tag_bytes);
        Ok(tag_bytes)
    }

    fn decrypt_into(
        &mut self,
        ct: &[u8],
        tag: &[u8; TAG_LEN],
        out_pt: &mut [u8],
    ) -> Result<(), CoreError> {
        let seq = take_seq(&mut self.n)?;
        out_pt.copy_from_slice(ct);
        let cipher = ChaCha20Poly1305::new((&self.k).into());
        if cipher
            .decrypt_in_place_detached(&nonce_from_seq(seq), &self.h, out_pt, Tag::from_slice(tag))
            .is_err()
        {
            out_pt.zeroize();
            return Err(CoreError::Authentication);
        }
        self.mix_ciphertext(ct, tag);
        Ok(())
    }

    fn split(&self, is_initiator: bool, sid: u32) -> LinkSessionKeys {
        let root = Zeroizing::new(*blake3::keyed_hash(&self.ck, &self.h).as_bytes());
        let i2r = *blake3::keyed_hash(&root, LABEL_I2R).as_bytes();
        let r2i = *blake3::keyed_hash(&root, LABEL_R2I).as_bytes();
        if is_initiator {
            LinkSessionKeys {
                tx: i2r,
                rx: r2i,
                sid,
            }
        } else {
            LinkSessionKeys {
                tx: r2i,
                rx: i2r,
                sid,
            }
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct LinkSessionKeys {
    tx: [u8; 32],
    rx: [u8; 32],
    sid: u32,
}

struct InitiatorHandshake {
    state: NoiseState,
    ephemeral: StaticSecret,
    responder_pk: PublicKey,
}

impl InitiatorHandshake {
    fn start(
        local: &LinkKeypair,
        responder_pk: PublicKey,
        psk: &PresharedKey,
    ) -> Result<(Self, [u8; HS_INIT_WIRE_LEN]), CoreError> {
        let mut state = NoiseState::initialize(&responder_pk);
        let ephemeral = StaticSecret::random_from_rng(OsRng);
        let e_pub = *X25519PublicKey::from(&ephemeral).as_bytes();

        let mut wire = [0u8; HS_INIT_WIRE_LEN];
        wire[0] = NOISE_LINK_HS_INIT;
        wire[1..33].copy_from_slice(&e_pub);
        state.mix_hash(&e_pub);

        let r_pk_x = X25519PublicKey::from(*responder_pk.as_bytes());
        let es = *ephemeral.diffie_hellman(&r_pk_x).as_bytes();
        state.mix_key(es)?;

        let mut enc_s = [0u8; 32];
        let tag_s = state.encrypt_into(local.public_key().as_bytes(), &mut enc_s)?;
        wire[33..65].copy_from_slice(&enc_s);
        wire[65..81].copy_from_slice(&tag_s);

        let ss = local.dh(responder_pk.as_bytes());
        state.mix_key(ss)?;
        state.mix_key_and_hash(psk)?;

        let mut payload = Zeroizing::new([0u8; HS_PAYLOAD_LEN]);
        let hint_sid = random_nonzero_sid(None);
        payload[..4].copy_from_slice(&hint_sid.to_be_bytes());
        OsRng.fill_bytes(&mut payload[4..]);

        let mut enc_pl = [0u8; HS_PAYLOAD_LEN];
        let tag_pl = state.encrypt_into(&*payload, &mut enc_pl)?;
        wire[81..101].copy_from_slice(&enc_pl);
        wire[101..117].copy_from_slice(&tag_pl);

        let mac1_key = Zeroizing::new(derive_mac1_key(&responder_pk));
        let mac1 = compute_mac1(&mac1_key, &wire[..HS_INIT_MAC_INPUT_LEN]);
        wire[117..133].copy_from_slice(&mac1);

        Ok((
            Self {
                state,
                ephemeral,
                responder_pk,
            },
            wire,
        ))
    }

    fn finish(
        mut self,
        local: &LinkKeypair,
        resp_wire: &[u8],
    ) -> Result<LinkSessionKeys, CoreError> {
        if resp_wire.len() != HS_RESP_WIRE_LEN || resp_wire[0] != NOISE_LINK_HS_RESP {
            return Err(CoreError::Malformed);
        }
        let mut e_r = [0u8; 32];
        e_r.copy_from_slice(&resp_wire[1..33]);
        self.state.mix_hash(&e_r);

        let e_r_x = X25519PublicKey::from(e_r);
        let ee = *self.ephemeral.diffie_hellman(&e_r_x).as_bytes();
        self.state.mix_key(ee)?;

        let se = local.dh(&e_r);
        self.state.mix_key(se)?;

        let mut tag_pl = [0u8; TAG_LEN];
        tag_pl.copy_from_slice(&resp_wire[53..69]);
        let mut pt = Zeroizing::new([0u8; HS_PAYLOAD_LEN]);
        self.state
            .decrypt_into(&resp_wire[33..53], &tag_pl, &mut *pt)?;

        let sid = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
        if sid == 0 {
            return Err(CoreError::Malformed);
        }
        let _ = self.responder_pk;
        Ok(self.state.split(true, sid))
    }
}

fn respond_handshake(
    local: &LinkKeypair,
    policy: &PeerKeyPolicy,
    psk_provider: &dyn PskProvider,
    init_wire: &[u8],
) -> Result<(PublicKey, LinkSessionKeys, [u8; HS_RESP_WIRE_LEN]), CoreError> {
    let mac1_key = Zeroizing::new(derive_mac1_key(&local.public_key()));
    if !verify_hs_init_mac1(&mac1_key, init_wire) {
        return Err(CoreError::BadMac);
    }

    let mut state = NoiseState::initialize(&local.public_key());
    let mut e_i = [0u8; 32];
    e_i.copy_from_slice(&init_wire[1..33]);
    state.mix_hash(&e_i);

    let es = local.dh(&e_i);
    state.mix_key(es)?;

    let mut tag_s = [0u8; TAG_LEN];
    tag_s.copy_from_slice(&init_wire[65..81]);
    let mut peer_pk_bytes = [0u8; 32];
    state.decrypt_into(&init_wire[33..65], &tag_s, &mut peer_pk_bytes)?;
    let peer_pk = PublicKey::from_bytes(peer_pk_bytes);

    if !policy.allows(&peer_pk) {
        return Err(CoreError::Denied);
    }

    let ss = local.dh(&peer_pk_bytes);
    state.mix_key(ss)?;

    let psk = psk_provider
        .psk_for(&peer_pk)
        .ok_or(CoreError::Authentication)?;
    state.mix_key_and_hash(&psk)?;

    let mut tag_pl = [0u8; TAG_LEN];
    tag_pl.copy_from_slice(&init_wire[101..117]);
    let mut pt1 = Zeroizing::new([0u8; HS_PAYLOAD_LEN]);
    state.decrypt_into(&init_wire[81..101], &tag_pl, &mut *pt1)?;

    // Message 2 (Responder -> Initiator)
    let e_r = StaticSecret::random_from_rng(OsRng);
    let e_r_pub = *X25519PublicKey::from(&e_r).as_bytes();
    let mut resp_wire = [0u8; HS_RESP_WIRE_LEN];
    resp_wire[0] = NOISE_LINK_HS_RESP;
    resp_wire[1..33].copy_from_slice(&e_r_pub);
    state.mix_hash(&e_r_pub);

    let e_i_x = X25519PublicKey::from(e_i);
    let ee = *e_r.diffie_hellman(&e_i_x).as_bytes();
    state.mix_key(ee)?;

    let s_i_x = X25519PublicKey::from(peer_pk_bytes);
    let se = *e_r.diffie_hellman(&s_i_x).as_bytes();
    state.mix_key(se)?;

    let initial_sid = random_nonzero_sid(None);
    let mut pt2 = Zeroizing::new([0u8; HS_PAYLOAD_LEN]);
    pt2[..4].copy_from_slice(&initial_sid.to_be_bytes());
    OsRng.fill_bytes(&mut pt2[4..]);

    let mut enc_pl2 = [0u8; HS_PAYLOAD_LEN];
    let tag_pl2 = state.encrypt_into(&*pt2, &mut enc_pl2)?;
    resp_wire[33..53].copy_from_slice(&enc_pl2);
    resp_wire[53..69].copy_from_slice(&tag_pl2);

    let keys = state.split(false, initial_sid);
    Ok((peer_pk, keys, resp_wire))
}

// ---------------------------------------------------------------------------
// 64-Packet Sliding Anti-Replay Window
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        let delta = self.highest - seq;
        if delta >= REPLAY_WINDOW_WIDTH {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    fn commit(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= REPLAY_WINDOW_WIDTH {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
        } else {
            let delta = self.highest - seq;
            if delta < REPLAY_WINDOW_WIDTH {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded Anti-Replay Cache for `Noise_IK` Message 1 (`0x01`)
// ---------------------------------------------------------------------------

struct HsInitReplayCache {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    cap: usize,
}

impl HsInitReplayCache {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            seen: HashSet::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
            cap,
        }
    }

    fn contains(&self, hash: &[u8; 32]) -> bool {
        self.seen.contains(hash)
    }

    fn insert_if_absent(&mut self, hash: [u8; 32]) -> bool {
        if self.seen.contains(&hash) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.order.push_back(hash);
        self.seen.insert(hash);
        true
    }
}

struct ResponderRehandshaker {
    local_key: LinkKeypair,
    mac1_key: Zeroizing<[u8; 32]>,
    policy: PeerKeyPolicy,
    psk_provider: Arc<dyn PskProvider>,
    replay_cache: Arc<Mutex<HsInitReplayCache>>,
}

// ---------------------------------------------------------------------------
// Datagram Plane (`0x01..=0x04`)
// ---------------------------------------------------------------------------

struct PendingRekey {
    old_sid: u32,
    old_key: Zeroizing<[u8; 32]>,
    old_seq: u64,
    next_sid: u32,
    salt: Zeroizing<[u8; REKEY_SALT_LEN]>,
    started_at: MonotonicTime,
    last_sent_at: MonotonicTime,
    retries_sent: u32,
}

struct TxEpoch {
    sid: u32,
    key: Zeroizing<[u8; 32]>,
    seq: u64,
    pending_rekeys: VecDeque<PendingRekey>,
}

struct RxEpoch {
    sid: u32,
    key: Zeroizing<[u8; 32]>,
    replay: ReplayWindow,
}

struct PrevRxEpoch {
    epoch: RxEpoch,
    retired_at: MonotonicTime,
}

struct DatagramRxState {
    cur: RxEpoch,
    prev: Option<PrevRxEpoch>,
    cached_hs_init: Option<([u8; 32], PacketBuf)>,
    last_resync_sent_at: Option<MonotonicTime>,
}

struct NoiseDatagramLinkInner<D: DatagramLink> {
    inner: D,
    peer_pk: PublicKey,
    clock: Arc<dyn Clock>,
    retry_interval: Duration,
    rekey_grace_window: Duration,
    ext_pad: Option<ExtPadPolicy>,
    responder: Option<ResponderRehandshaker>,
    tx: Mutex<TxEpoch>,
    rx: Mutex<DatagramRxState>,
    closed: AtomicBool,
}

/// Encrypted Seam 1 [`DatagramLink`] produced by [`NoiseLinkDatagramCarrier`] or
/// [`NoiseLinkDatagramListener`].
///
/// Adds `29 B` framing overhead (`[0x03 | sid:4B | seq:8B]` + `16 B` Poly1305 tag), enforces a
/// 64-packet sliding anti-replay window per `sid`, supports forward-secret `sid` key rotation
/// via [`Self::rekey`], delegates `inner.link_id()`, `inner.source_tag()`, and `inner.pad_policy()`
/// unchanged (unless overridden), and performs nonce-safe [`TrySendError`] rollback on every inner
/// send failure.
pub struct NoiseDatagramLink<D: DatagramLink> {
    shared: Arc<NoiseDatagramLinkInner<D>>,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
}

impl<D: DatagramLink> Clone for NoiseDatagramLink<D> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            pad_policy_override: self.pad_policy_override.clone(),
        }
    }
}

impl<D: DatagramLink> NoiseDatagramLink<D> {
    #[allow(clippy::too_many_arguments)]
    fn from_keys(
        inner: D,
        peer_pk: PublicKey,
        keys: LinkSessionKeys,
        clock: Arc<dyn Clock>,
        retry_interval: Duration,
        rekey_grace_window: Duration,
        ext_pad: Option<ExtPadPolicy>,
        pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
        cached_hs_init: Option<([u8; 32], PacketBuf)>,
        responder: Option<ResponderRehandshaker>,
    ) -> Self {
        Self {
            shared: Arc::new(NoiseDatagramLinkInner {
                inner,
                peer_pk,
                clock,
                retry_interval,
                rekey_grace_window,
                ext_pad,
                responder,
                tx: Mutex::new(TxEpoch {
                    sid: keys.sid,
                    key: Zeroizing::new(keys.tx),
                    seq: 0,
                    pending_rekeys: VecDeque::new(),
                }),
                rx: Mutex::new(DatagramRxState {
                    cur: RxEpoch {
                        sid: keys.sid,
                        key: Zeroizing::new(keys.rx),
                        replay: ReplayWindow::default(),
                    },
                    prev: None,
                    cached_hs_init,
                    last_resync_sent_at: None,
                }),
                closed: AtomicBool::new(false),
            }),
            pad_policy_override,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by [`DatagramLink::pad_policy`] instead of
    /// forwarding `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Returns the authenticated remote peer's static X25519 [`PublicKey`].
    #[must_use]
    pub fn peer_public_key(&self) -> PublicKey {
        self.shared.peer_pk
    }

    /// Returns the currently active outbound 32-bit `sid`.
    #[must_use]
    pub fn current_tx_sid(&self) -> u32 {
        lock_unpoisoned(&self.shared.tx).sid
    }

    /// Returns the currently active inbound primary 32-bit `sid`.
    #[must_use]
    pub fn current_rx_sid(&self) -> u32 {
        lock_unpoisoned(&self.shared.rx).cur.sid
    }

    /// Borrows the underlying [`DatagramLink`].
    #[must_use]
    pub fn inner(&self) -> &D {
        &self.shared.inner
    }

    /// Marks this link closed locally.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
    }

    /// Sends an authenticated `0x04` (`NOISE_LINK_REKEY`) keepalive frame.
    pub fn send_keepalive(&self) -> Result<(), CoreError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }
        self.maybe_retransmit_pending_rekeys();
        let (sid, seq, key_snapshot) = {
            let mut tx = lock_unpoisoned(&self.shared.tx);
            let seq = take_seq(&mut tx.seq)?;
            (tx.sid, seq, tx.key.clone())
        };
        let pkt = seal_control_frame(
            NOISE_LINK_REKEY,
            sid,
            seq,
            &key_snapshot,
            &[REKEY_KIND_KEEPALIVE],
        )?;
        let inner_mtu = self.shared.inner.caps().mtu();
        let pad_len = self
            .shared
            .ext_pad
            .as_ref()
            .and_then(|ext| ext.next_datagram_pad_len(PadFrameKind::HopControl, pkt.len(), inner_mtu));
        try_send_wrapped_dg_control(&self.shared.inner, pkt, pad_len, inner_mtu)
    }

    fn send_rekey_control(&self, kind: u8, sid_arg: u32) {
        if self.shared.closed.load(Ordering::Acquire) {
            return;
        }
        let (sid, seq, key_snapshot) = {
            let mut tx = lock_unpoisoned(&self.shared.tx);
            let Ok(seq) = take_seq(&mut tx.seq) else {
                return;
            };
            (tx.sid, seq, tx.key.clone())
        };
        let mut body = [0u8; REKEY_ACK_BODY_LEN];
        body[0] = kind;
        body[1..5].copy_from_slice(&sid_arg.to_be_bytes());
        if let Ok(pkt) = seal_control_frame(NOISE_LINK_REKEY, sid, seq, &key_snapshot, &body) {
            let _ = self.shared.inner.try_send(pkt);
        }
    }

    fn seal_pending_rotate(pr: &mut PendingRekey) -> Result<PacketBuf, CoreError> {
        let seq = take_seq(&mut pr.old_seq)?;
        let mut body = Zeroizing::new([0u8; REKEY_ROTATE_BODY_LEN]);
        body[0] = REKEY_KIND_ROTATE;
        body[1..5].copy_from_slice(&pr.next_sid.to_be_bytes());
        body[5..37].copy_from_slice(&*pr.salt);
        seal_control_frame(NOISE_LINK_REKEY, pr.old_sid, seq, &pr.old_key, &*body)
    }

    fn maybe_retransmit_pending_rekeys(&self) {
        let now = self.shared.clock.now();
        let grace = self.shared.rekey_grace_window;
        let retry_iv = self.shared.retry_interval;
        let to_send: Vec<PacketBuf> = {
            let mut tx = lock_unpoisoned(&self.shared.tx);
            if tx.pending_rekeys.is_empty() {
                return;
            }
            while let Some(front) = tx.pending_rekeys.front() {
                if now.saturating_duration_since(front.started_at) >= grace {
                    tx.pending_rekeys.pop_front();
                } else {
                    break;
                }
            }
            let mut pkts = Vec::new();
            for pr in &mut tx.pending_rekeys {
                let due = pr.retries_sent < MAX_IMMEDIATE_REKEY_RETRIES
                    || now.saturating_duration_since(pr.last_sent_at) >= retry_iv;
                if due {
                    if let Ok(pkt) = Self::seal_pending_rotate(pr) {
                        pr.retries_sent = pr.retries_sent.saturating_add(1);
                        pr.last_sent_at = now;
                        pkts.push(pkt);
                    }
                }
            }
            pkts
        };
        for pkt in to_send {
            let _ = self.shared.inner.try_send(pkt);
        }
    }

    /// Initiates a forward-secret `sid:4B` TX key rotation by transmitting an authenticated
    /// `0x04` (`NOISE_LINK_REKEY`) frame and advancing the outbound epoch on send success.
    ///
    /// Retains a bounded retransmission record until acknowledged by the peer's authenticated
    /// `REKEY_ACK` (or until `rekey_grace_window` expires), so a dropped UDP rekey packet never
    /// blackholes the link.
    ///
    /// Returns the newly installed outbound 32-bit `sid`. The remote receiver retains the
    /// previous `sid` inside its grace window so in-flight datagrams continue decrypting cleanly.
    pub fn rekey(&self) -> Result<u32, CoreError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }

        let mut salt = Zeroizing::new([0u8; REKEY_SALT_LEN]);
        OsRng.fill_bytes(&mut *salt);
        let now = self.shared.clock.now();

        // Compute `EXT_PAD` length BEFORE locking `self.shared.tx` so a custom `PadPolicy`
        // querying link state (e.g. `current_tx_sid()`) can never deadlock (zero-internal-locks
        // `PadPolicy` contract).
        const REKEY_WIRE_LEN: usize = DG_HEADER_LEN + REKEY_ROTATE_BODY_LEN + TAG_LEN;
        let inner_mtu = self.shared.inner.caps().mtu();
        let pad_len = self.shared.ext_pad.as_ref().and_then(|ext| {
            ext.next_datagram_pad_len(PadFrameKind::HopControl, REKEY_WIRE_LEN, inner_mtu)
        });

        let mut tx = lock_unpoisoned(&self.shared.tx);
        let old_sid = tx.sid;
        let next_sid = random_nonzero_sid(Some(old_sid));
        let seq = take_seq(&mut tx.seq)?;

        let mut body = Zeroizing::new([0u8; REKEY_ROTATE_BODY_LEN]);
        body[0] = REKEY_KIND_ROTATE;
        body[1..5].copy_from_slice(&next_sid.to_be_bytes());
        body[5..37].copy_from_slice(&*salt);

        let pkt = seal_control_frame(NOISE_LINK_REKEY, old_sid, seq, &tx.key, &*body)?;
        debug_assert_eq!(pkt.len(), REKEY_WIRE_LEN);
        let next_key = Zeroizing::new(derive_rekey_key(&tx.key, next_sid, &salt));

        // Send under current epoch before switching TX state so a WouldBlock leaves TX epoch
        // intact while NEVER reusing the consumed `seq` nonce.
        try_send_wrapped_dg_control(&self.shared.inner, pkt, pad_len, inner_mtu)?;

        let old_key = core::mem::replace(&mut tx.key, next_key);
        let old_seq = tx.seq;
        tx.sid = next_sid;
        tx.seq = 0;
        if tx.pending_rekeys.len() >= MAX_PENDING_REKEYS {
            tx.pending_rekeys.pop_front();
        }
        tx.pending_rekeys.push_back(PendingRekey {
            old_sid,
            old_key,
            old_seq,
            next_sid,
            salt,
            started_at: now,
            last_sent_at: now,
            retries_sent: 0,
        });
        Ok(next_sid)
    }

    fn handle_rekey_rx(&self, wire: &[u8]) {
        if wire.len() < DG_HEADER_LEN + TAG_LEN {
            return;
        }
        let sid = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]);
        let seq = u64::from_be_bytes([
            wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11], wire[12],
        ]);
        let ct_end = wire.len() - TAG_LEN;
        let aad = &wire[..DG_HEADER_LEN];
        let tag = Tag::from_slice(&wire[ct_end..]);

        enum RekeyAction {
            None,
            SendAck(u32),
            ClearPending(u32),
            ResendFrom(u32),
        }

        let now = self.shared.clock.now();
        let action = {
            let mut rx = lock_unpoisoned(&self.shared.rx);
            expire_prev_epoch(&mut rx, now, self.shared.rekey_grace_window);

            let is_cur = if rx.cur.sid == sid {
                true
            } else if rx.prev.as_ref().is_some_and(|p| p.epoch.sid == sid) {
                false
            } else {
                return;
            };

            let key_snapshot = if is_cur {
                if !rx.cur.replay.check(seq) {
                    return;
                }
                rx.cur.key.clone()
            } else {
                let Some(prev) = rx.prev.as_ref() else {
                    return;
                };
                if !prev.epoch.replay.check(seq) {
                    return;
                }
                prev.epoch.key.clone()
            };

            let mut pt = Zeroizing::new(wire[DG_HEADER_LEN..ct_end].to_vec());
            let cipher = ChaCha20Poly1305::new((&*key_snapshot).into());
            if cipher
                .decrypt_in_place_detached(&nonce_from_seq(seq), aad, &mut pt, tag)
                .is_err()
            {
                return;
            }

            if is_cur {
                rx.cur.replay.commit(seq);
            } else if let Some(prev) = rx.prev.as_mut() {
                prev.epoch.replay.commit(seq);
            }
            rx.cached_hs_init = None;

            if pt.len() == REKEY_ROTATE_BODY_LEN && pt[0] == REKEY_KIND_ROTATE {
                let next_sid = u32::from_be_bytes([pt[1], pt[2], pt[3], pt[4]]);
                if next_sid == 0 {
                    RekeyAction::None
                } else if !is_cur {
                    // Strictly forbid retired `prev` epochs from overwriting `rx.cur`.
                    // Only acknowledge idempotent retransmissions matching the already-installed `rx.cur.sid`.
                    if next_sid == rx.cur.sid {
                        RekeyAction::SendAck(rx.cur.sid)
                    } else {
                        RekeyAction::None
                    }
                } else if next_sid == rx.cur.sid {
                    RekeyAction::SendAck(rx.cur.sid)
                } else {
                    let mut salt = Zeroizing::new([0u8; REKEY_SALT_LEN]);
                    salt.copy_from_slice(&pt[5..37]);
                    let next_key = Zeroizing::new(derive_rekey_key(&key_snapshot, next_sid, &salt));
                    let old = core::mem::replace(
                        &mut rx.cur,
                        RxEpoch {
                            sid: next_sid,
                            key: next_key,
                            replay: ReplayWindow::default(),
                        },
                    );
                    rx.prev = Some(PrevRxEpoch {
                        epoch: old,
                        retired_at: now,
                    });
                    rx.last_resync_sent_at = None;
                    RekeyAction::SendAck(next_sid)
                }
            } else if pt.len() == REKEY_ACK_BODY_LEN && pt[0] == REKEY_KIND_ACK {
                let acked_sid = u32::from_be_bytes([pt[1], pt[2], pt[3], pt[4]]);
                RekeyAction::ClearPending(acked_sid)
            } else if pt.len() == REKEY_ACK_BODY_LEN && pt[0] == REKEY_KIND_RESYNC {
                let peer_rx_sid = u32::from_be_bytes([pt[1], pt[2], pt[3], pt[4]]);
                RekeyAction::ResendFrom(peer_rx_sid)
            } else {
                RekeyAction::None
            }
        };

        // Execute any TX action strictly AFTER releasing `self.shared.rx` (preserving lock order).
        match action {
            RekeyAction::None => {}
            RekeyAction::SendAck(acked_sid) => {
                self.send_rekey_control(REKEY_KIND_ACK, acked_sid);
            }
            RekeyAction::ClearPending(acked_sid) => {
                let mut tx = lock_unpoisoned(&self.shared.tx);
                if let Some(pos) = tx
                    .pending_rekeys
                    .iter()
                    .position(|pr| pr.next_sid == acked_sid)
                {
                    tx.pending_rekeys.drain(..=pos);
                }
            }
            RekeyAction::ResendFrom(peer_rx_sid) => {
                let pkts: Vec<PacketBuf> = {
                    let mut tx = lock_unpoisoned(&self.shared.tx);
                    if let Some(start) = tx
                        .pending_rekeys
                        .iter()
                        .position(|pr| pr.old_sid == peer_rx_sid)
                    {
                        let mut out = Vec::new();
                        for pr in tx.pending_rekeys.iter_mut().skip(start) {
                            if let Ok(pkt) = Self::seal_pending_rotate(pr) {
                                pr.last_sent_at = now;
                                out.push(pkt);
                            }
                        }
                        out
                    } else {
                        Vec::new()
                    }
                };
                for pkt in pkts {
                    let _ = self.shared.inner.try_send(pkt);
                }
            }
        }
    }
}

fn expire_prev_epoch(rx: &mut DatagramRxState, now: MonotonicTime, grace: Duration) {
    if let Some(prev) = rx.prev.as_ref() {
        if now.saturating_duration_since(prev.retired_at) >= grace {
            rx.prev = None;
        }
    }
}

fn maybe_wrap_dg_control(
    mut pkt: PacketBuf,
    ext_pad: Option<&ExtPadPolicy>,
    kind: PadFrameKind,
    inner_mtu: u16,
) -> PacketBuf {
    let Some(ext) = ext_pad else {
        return pkt;
    };
    let Some(pad_len) = ext.next_datagram_pad_len(kind, pkt.len(), inner_mtu) else {
        return pkt;
    };
    if wrap_ext_datagram_pad(&mut pkt, pad_len, inner_mtu).is_ok() {
        return pkt;
    }
    wrap_ext_datagram_pad_alloc(pkt.payload(), pad_len, inner_mtu).unwrap_or(pkt)
}

fn try_send_wrapped_dg_control<D: DatagramLink>(
    inner: &D,
    mut pkt: PacketBuf,
    pad_len: Option<usize>,
    inner_mtu: u16,
) -> Result<(), CoreError> {
    let unpadded_len = pkt.len();
    if let Some(pad_len) = pad_len {
        if pkt.headroom() >= EXT_PAD_HEADER_LEN && pkt.tailroom() >= pad_len {
            if let Ok(effective_pad) = wrap_ext_datagram_pad(&mut pkt, pad_len, inner_mtu) {
                return match inner.try_send(pkt) {
                    Ok(()) => Ok(()),
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(bound),
                        packet: mut returned,
                    }) if unpadded_len <= usize::from(bound) => {
                        let _ = returned.strip_header(EXT_PAD_HEADER_LEN);
                        let _ = returned.strip_tail(effective_pad);
                        inner.try_send(returned).map_err(|e| e.error)
                    }
                    Err(e) => Err(e.error),
                };
            }
        }
        if let Ok(padded_pkt) = wrap_ext_datagram_pad_alloc(pkt.payload(), pad_len, inner_mtu) {
            return match inner.try_send(padded_pkt) {
                Ok(()) => Ok(()),
                Err(TrySendError {
                    error: CoreError::MtuTooSmall(bound),
                    ..
                }) if unpadded_len <= usize::from(bound) => {
                    inner.try_send(pkt).map_err(|e| e.error)
                }
                Err(e) => Err(e.error),
            };
        }
    }
    inner.try_send(pkt).map_err(|e| e.error)
}

fn seal_control_frame(
    opcode: u8,
    sid: u32,
    seq: u64,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<PacketBuf, CoreError> {
    let mut pkt = PacketBuf::from_payload(plaintext);
    let mut hdr = [0u8; DG_HEADER_LEN];
    hdr[0] = opcode;
    hdr[1..5].copy_from_slice(&sid.to_be_bytes());
    hdr[5..13].copy_from_slice(&seq.to_be_bytes());

    let cipher = ChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_in_place_detached(&nonce_from_seq(seq), &hdr, pkt.payload_mut())
        .map_err(|_| CoreError::Authentication)?;
    let tag_bytes: [u8; TAG_LEN] = tag.into();
    pkt.prepend_header(&hdr)?;
    pkt.append_tag(&tag_bytes)?;
    Ok(pkt)
}

impl<D: DatagramLink> DatagramLink for NoiseDatagramLink<D> {
    fn caps(&self) -> ChannelCaps {
        self.shared
            .inner
            .caps()
            .with_overhead(NOISE_LINK_DATAGRAM_OVERHEAD)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(CoreError::Closed));
        }
        self.shared.inner.poll_send_ready(cx)
    }

    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }

        let live_mtu = self.caps().mtu();
        if packet.len() > usize::from(live_mtu) {
            return Err(TrySendError::new(CoreError::MtuTooSmall(live_mtu), packet));
        }
        if packet.headroom() < DG_HEADER_LEN || packet.tailroom() < TAG_LEN {
            return Err(TrySendError::new(CoreError::InvalidParameter, packet));
        }

        // Retransmit any unacknowledged `0x04` rekey rotation before sealing new data so a
        // dropped rekey datagram recovers seamlessly without blackholing the link.
        self.maybe_retransmit_pending_rekeys();

        // Monotonically consume `seq` BEFORE encrypting so no ChaCha20 nonce is ever reused
        // even if `inner.try_send` fails and the caller retries.
        let (sid, seq, key_snapshot) = {
            let mut tx = lock_unpoisoned(&self.shared.tx);
            let Ok(seq) = take_seq(&mut tx.seq) else {
                return Err(TrySendError::new(CoreError::Closed, packet));
            };
            (tx.sid, seq, tx.key.clone())
        };

        let mut hdr = [0u8; DG_HEADER_LEN];
        hdr[0] = NOISE_LINK_DATA;
        hdr[1..5].copy_from_slice(&sid.to_be_bytes());
        hdr[5..13].copy_from_slice(&seq.to_be_bytes());

        let cipher = ChaCha20Poly1305::new((&*key_snapshot).into());
        let nonce = nonce_from_seq(seq);
        let Ok(tag) = cipher.encrypt_in_place_detached(&nonce, &hdr, packet.payload_mut()) else {
            return Err(TrySendError::new(CoreError::Authentication, packet));
        };
        let tag_bytes: [u8; TAG_LEN] = tag.into();

        if packet.prepend_header(&hdr).is_err() {
            let _ = cipher.decrypt_in_place_detached(
                &nonce,
                &hdr,
                packet.payload_mut(),
                Tag::from_slice(&tag_bytes),
            );
            return Err(TrySendError::new(CoreError::InvalidParameter, packet));
        }
        if packet.append_tag(&tag_bytes).is_err() {
            let _ = packet.strip_header(DG_HEADER_LEN);
            let _ = cipher.decrypt_in_place_detached(
                &nonce,
                &hdr,
                packet.payload_mut(),
                Tag::from_slice(&tag_bytes),
            );
            return Err(TrySendError::new(CoreError::InvalidParameter, packet));
        }

        let unpadded_noise_len = packet.len();
        let inner_mtu = self.shared.inner.caps().mtu();
        let pad_len = self.shared.ext_pad.as_ref().and_then(|ext| {
            ext.next_datagram_pad_len(PadFrameKind::Data, unpadded_noise_len, inner_mtu)
        });

        let rollback = |mut pkt: PacketBuf, error: CoreError| -> TrySendError {
            // Roll back framing and decrypt in place so `payload()`, `headroom()`, and
            // `tailroom()` match the caller's exact input while `seq` remains advanced.
            let mut rolled_tag = [0u8; TAG_LEN];
            if let Ok(stripped_tag) = pkt.strip_tail(TAG_LEN) {
                rolled_tag.copy_from_slice(stripped_tag);
            }
            let _ = pkt.strip_header(DG_HEADER_LEN);
            let _ = cipher.decrypt_in_place_detached(
                &nonce,
                &hdr,
                pkt.payload_mut(),
                Tag::from_slice(&rolled_tag),
            );
            let mapped_error = match error {
                CoreError::MtuTooSmall(m) => {
                    CoreError::MtuTooSmall(m.saturating_sub(NOISE_LINK_DATAGRAM_OVERHEAD))
                }
                other => other,
            };
            TrySendError::new(mapped_error, pkt)
        };

        if let Some(pad_len) = pad_len {
            if packet.headroom() >= EXT_PAD_HEADER_LEN && packet.tailroom() >= pad_len {
                if let Ok(effective_pad) = wrap_ext_datagram_pad(&mut packet, pad_len, inner_mtu) {
                    return match self.shared.inner.try_send(packet) {
                        Ok(()) => Ok(()),
                        Err(TrySendError { error, mut packet }) => {
                            let _ = packet.strip_header(EXT_PAD_HEADER_LEN);
                            let _ = packet.strip_tail(effective_pad);
                            // Mirror PR-0012: on concurrent MTU shrink (`MtuTooSmall(bound)`) where
                            // the unpadded ciphertext still fits inside `bound`, peel `0xFE` and
                            // retry once with the exact same sealed packet (zero nonce reuse).
                            if let CoreError::MtuTooSmall(bound) = error {
                                if unpadded_noise_len <= usize::from(bound) {
                                    return match self.shared.inner.try_send(packet) {
                                        Ok(()) => Ok(()),
                                        Err(TrySendError { error, packet }) => {
                                            Err(rollback(packet, error))
                                        }
                                    };
                                }
                            }
                            Err(rollback(packet, error))
                        }
                    };
                }
            }
            if let Ok(padded_pkt) = wrap_ext_datagram_pad_alloc(packet.payload(), pad_len, inner_mtu)
            {
                return match self.shared.inner.try_send(padded_pkt) {
                    Ok(()) => Ok(()),
                    Err(TrySendError { error, .. }) => {
                        if let CoreError::MtuTooSmall(bound) = error {
                            if unpadded_noise_len <= usize::from(bound) {
                                return match self.shared.inner.try_send(packet) {
                                    Ok(()) => Ok(()),
                                    Err(TrySendError { error, packet }) => {
                                        Err(rollback(packet, error))
                                    }
                                };
                            }
                        }
                        Err(rollback(packet, error))
                    }
                };
            }
        }

        match self.shared.inner.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError { error, packet }) => Err(rollback(packet, error)),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(CoreError::Closed));
        }

        for _ in 0..MAX_RX_WORK_PER_POLL {
            let mut pkt = match self.shared.inner.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(pkt)) => pkt,
            };

            if pkt.payload().first() == Some(&EXT_PAD_OPCODE)
                && strip_ext_datagram_pad(&mut pkt, MAX_EXT_PAD_LEN).is_err()
            {
                continue;
            }

            let payload = pkt.payload();
            let Some(&op) = payload.first() else {
                continue;
            };

            match op {
                NOISE_LINK_DATA => {
                    if payload.len() < DG_HEADER_LEN + TAG_LEN {
                        continue;
                    }
                    let mut aad = [0u8; DG_HEADER_LEN];
                    aad.copy_from_slice(&payload[..DG_HEADER_LEN]);
                    let sid = u32::from_be_bytes([aad[1], aad[2], aad[3], aad[4]]);
                    let seq = u64::from_be_bytes([
                        aad[5], aad[6], aad[7], aad[8], aad[9], aad[10], aad[11], aad[12],
                    ]);

                    let now = self.shared.clock.now();
                    let (matched, resync_sid) = {
                        let mut rx = lock_unpoisoned(&self.shared.rx);
                        expire_prev_epoch(&mut rx, now, self.shared.rekey_grace_window);
                        if rx.cur.sid == sid && rx.cur.replay.check(seq) {
                            (Some((true, rx.cur.key.clone())), None)
                        } else if let Some(prev) = rx.prev.as_ref() {
                            if prev.epoch.sid == sid && prev.epoch.replay.check(seq) {
                                (Some((false, prev.epoch.key.clone())), None)
                            } else {
                                (None, None)
                            }
                        } else {
                            // Unknown `sid`: peer may have rotated TX keys while `0x04` was dropped.
                            // Rate-limit authenticated `REKEY_KIND_RESYNC` prompt.
                            let should_resync = rx.last_resync_sent_at.is_none_or(|t| {
                                now.saturating_duration_since(t) >= self.shared.retry_interval
                            });
                            if should_resync {
                                rx.last_resync_sent_at = Some(now);
                                (None, Some(rx.cur.sid))
                            } else {
                                (None, None)
                            }
                        }
                    };
                    if let Some(cur_rx_sid) = resync_sid {
                        self.send_rekey_control(REKEY_KIND_RESYNC, cur_rx_sid);
                    }
                    let Some((is_cur, key_snapshot)) = matched else {
                        continue;
                    };

                    let mut tag_bytes = [0u8; TAG_LEN];
                    if let Ok(t) = pkt.strip_tail(TAG_LEN) {
                        tag_bytes.copy_from_slice(t);
                    } else {
                        continue;
                    }
                    if pkt.strip_header(DG_HEADER_LEN).is_err() {
                        continue;
                    }

                    let cipher = ChaCha20Poly1305::new((&*key_snapshot).into());
                    if cipher
                        .decrypt_in_place_detached(
                            &nonce_from_seq(seq),
                            &aad,
                            pkt.payload_mut(),
                            Tag::from_slice(&tag_bytes),
                        )
                        .is_err()
                    {
                        continue;
                    }

                    // Commit replay state only AFTER AEAD authentication succeeds.
                    let accepted = {
                        let mut rx = lock_unpoisoned(&self.shared.rx);
                        let ok = if is_cur && rx.cur.sid == sid && rx.cur.replay.check(seq) {
                            rx.cur.replay.commit(seq);
                            true
                        } else if !is_cur {
                            if let Some(prev) = rx.prev.as_mut() {
                                if prev.epoch.sid == sid && prev.epoch.replay.check(seq) {
                                    prev.epoch.replay.commit(seq);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if ok {
                            rx.cached_hs_init = None;
                        }
                        ok
                    };
                    if accepted {
                        return Poll::Ready(Ok(pkt));
                    }
                }
                NOISE_LINK_REKEY => {
                    self.handle_rekey_rx(payload);
                }
                // Resend cached `0x02` response if the initiator missed our initial reply, OR
                // re-key an existing responder link in-place when the same authenticated peer
                // reconnects over the still-live underlying peer link (ST-09).
                NOISE_LINK_HS_INIT if payload.len() == HS_INIT_WIRE_LEN => {
                    let hash = *blake3::hash(payload).as_bytes();
                    let resend = {
                        let rx = lock_unpoisoned(&self.shared.rx);
                        rx.cached_hs_init.as_ref().and_then(|(expected, resp)| {
                            if bool::from(expected.ct_eq(&hash)) {
                                Some(resp.clone())
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(resp_pkt) = resend {
                        let _ = self.shared.inner.try_send(resp_pkt);
                        continue;
                    }

                    if let Some(ref resp_ctx) = self.shared.responder {
                        if !verify_hs_init_mac1(&resp_ctx.mac1_key, payload) {
                            continue;
                        }
                        if lock_unpoisoned(&resp_ctx.replay_cache).contains(&hash) {
                            continue;
                        }
                        if let Ok((peer_pk, keys, resp_wire)) = respond_handshake(
                            &resp_ctx.local_key,
                            &resp_ctx.policy,
                            &*resp_ctx.psk_provider,
                            payload,
                        ) {
                            // Strictly require the reconnecting peer to authenticate with the
                            // exact same static key as the existing link.
                            if !bool::from(peer_pk.as_bytes().ct_eq(self.shared.peer_pk.as_bytes()))
                            {
                                continue;
                            }
                            if !lock_unpoisoned(&resp_ctx.replay_cache).insert_if_absent(hash) {
                                continue;
                            }
                            let now = self.shared.clock.now();
                            let resp_pkt = maybe_wrap_dg_control(
                                PacketBuf::from_payload(&resp_wire),
                                self.shared.ext_pad.as_ref(),
                                PadFrameKind::Setup,
                                self.shared.inner.caps().mtu(),
                            );
                            {
                                // Canonical lock order: `tx` before `rx`.
                                let mut tx = lock_unpoisoned(&self.shared.tx);
                                let mut rx = lock_unpoisoned(&self.shared.rx);
                                tx.sid = keys.sid;
                                tx.key = Zeroizing::new(keys.tx);
                                tx.seq = 0;
                                tx.pending_rekeys.clear();

                                let old_cur = core::mem::replace(
                                    &mut rx.cur,
                                    RxEpoch {
                                        sid: keys.sid,
                                        key: Zeroizing::new(keys.rx),
                                        replay: ReplayWindow::default(),
                                    },
                                );
                                rx.prev = Some(PrevRxEpoch {
                                    epoch: old_cur,
                                    retired_at: now,
                                });
                                rx.cached_hs_init = Some((hash, resp_pkt.clone()));
                                rx.last_resync_sent_at = None;
                            }
                            let _ = self.shared.inner.try_send(resp_pkt);
                        }
                    }
                }
                _ => {}
            }
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn source_tag(&self) -> [u8; 16] {
        self.shared.inner.source_tag()
    }

    fn link_id(&self) -> LinkId {
        self.shared.inner.link_id()
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => self.shared.inner.pad_policy(),
        }
    }
}

impl<D: DatagramLink> fmt::Debug for NoiseDatagramLink<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseDatagramLink")
            .field("link_id", &self.shared.inner.link_id())
            .field("peer_pk", &self.shared.peer_pk)
            .field("tx_sid", &self.current_tx_sid())
            .field("rx_sid", &self.current_rx_sid())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// NoiseLinkDatagramCarrier & NoiseLinkDatagramListener
// ---------------------------------------------------------------------------

enum CachedDgSlot<D: DatagramLink> {
    Handshaking(Arc<NotifyFlag>),
    Established(Weak<NoiseDatagramLinkInner<D>>),
}

struct ConnectingDgGuard<D: DatagramLink> {
    cache: Arc<Mutex<HashMap<LinkId, CachedDgSlot<D>>>>,
    link_id: LinkId,
    signal: Arc<NotifyFlag>,
    committed: bool,
}

impl<D: DatagramLink> Drop for ConnectingDgGuard<D> {
    fn drop(&mut self) {
        if !self.committed {
            let mut cache = lock_unpoisoned(&self.cache);
            if let Some(CachedDgSlot::Handshaking(existing)) = cache.get(&self.link_id) {
                if Arc::ptr_eq(existing, &self.signal) {
                    cache.remove(&self.link_id);
                }
            }
            drop(cache);
            self.signal.trigger();
        }
    }
}

/// Composable Seam 1 [`DatagramCarrier`] layering 1-RTT `Noise_IKpsk1` link encryption over any
/// inner [`DatagramCarrier`].
pub struct NoiseLinkDatagramCarrier<C: DatagramCarrier> {
    inner: C,
    local_key: LinkKeypair,
    responder_pk: PublicKey,
    psk: PresharedKey,
    config: NoiseLinkConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    ext_pad: Option<ExtPadPolicy>,
    cache: Arc<Mutex<HashMap<LinkId, CachedDgSlot<C::Link>>>>,
}

impl<C: DatagramCarrier + Clone> Clone for NoiseLinkDatagramCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            local_key: self.local_key.clone(),
            responder_pk: self.responder_pk,
            psk: self.psk.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            ext_pad: self.ext_pad.clone(),
            cache: Arc::clone(&self.cache),
        }
    }
}

impl<C: DatagramCarrier> NoiseLinkDatagramCarrier<C> {
    /// Wraps `inner` with `Noise_IKpsk1` Datagram encryption authenticated to `responder_pk`
    /// using pairwise `psk`.
    #[must_use]
    pub fn new(
        inner: C,
        local_key: LinkKeypair,
        responder_pk: PublicKey,
        psk: PresharedKey,
        config: NoiseLinkConfig,
        runtime: Runtime,
    ) -> Self {
        Self {
            inner,
            local_key,
            responder_pk,
            psk,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            ext_pad: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by opened [`NoiseDatagramLink`]s instead of
    /// forwarding `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` padding on `NoiseLink` Datagram handshake,
    /// keepalive/rekey, and data packets (clamped strictly to live inner MTU).
    #[must_use]
    pub fn with_ext_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.ext_pad = policy.map(ExtPadPolicy::new);
        self
    }

    /// Borrows the underlying [`DatagramCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`NoiseLinkConfig`].
    #[must_use]
    pub const fn config(&self) -> NoiseLinkConfig {
        self.config
    }
}

async fn send_datagram_reliable<D: DatagramLink>(
    link: &D,
    mut pkt: PacketBuf,
) -> Result<(), CoreError> {
    loop {
        poll_fn(|cx| link.poll_send_ready(cx)).await?;
        match link.try_send(pkt) {
            Ok(()) => return Ok(()),
            Err(TrySendError {
                error: CoreError::WouldBlock,
                packet,
            }) => {
                pkt = packet;
            }
            Err(TrySendError { error, .. }) => return Err(error),
        }
    }
}

async fn perform_dg_initiator_handshake<D: DatagramLink>(
    inner: &D,
    local_key: &LinkKeypair,
    responder_pk: PublicKey,
    psk: &PresharedKey,
    config: NoiseLinkConfig,
    clock: &dyn Clock,
    ext_pad: Option<&ExtPadPolicy>,
) -> Result<LinkSessionKeys, CoreError> {
    let (hs, init_wire) = InitiatorHandshake::start(local_key, responder_pk, psk)?;
    let init_pkt = maybe_wrap_dg_control(
        PacketBuf::from_payload(&init_wire),
        ext_pad,
        PadFrameKind::Setup,
        inner.caps().mtu(),
    );

    let fut = async {
        send_datagram_reliable(inner, init_pkt.clone()).await?;
        let mut next_retry = clock.now().saturating_add(config.retry_interval);
        let mut timer = clock.sleep_until(next_retry);

        loop {
            enum Step {
                Recv(Result<PacketBuf, CoreError>),
                Retry,
            }

            let step = poll_fn(|cx| {
                if let Poll::Ready(res) = inner.poll_recv(cx) {
                    return Poll::Ready(Step::Recv(res));
                }
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Step::Retry);
                }
                Poll::Pending
            })
            .await;

            match step {
                Step::Retry => {
                    let _ = inner.try_send(init_pkt.clone());
                    next_retry = clock.now().saturating_add(config.retry_interval);
                    timer = clock.sleep_until(next_retry);
                }
                Step::Recv(Err(err)) => return Err(err),
                Step::Recv(Ok(pkt)) => {
                    let Ok((bytes, _)) =
                        strip_ext_datagram_pad_slice(pkt.payload(), MAX_EXT_PAD_LEN)
                    else {
                        continue;
                    };
                    if bytes.len() == HS_RESP_WIRE_LEN && bytes[0] == NOISE_LINK_HS_RESP {
                        // Clone handshake state attempt only if needed? Noise_IK Message 2 is
                        // consumed once; validate strictly or reject invalid packet cleanly.
                        // Wait: to prevent an unauthenticated spoofed `0x02` packet from aborting
                        // the handshake, attempt decryption on a cloned `NoiseState` first!
                        let probe = InitiatorHandshake {
                            state: hs.state.clone(),
                            ephemeral: StaticSecret::from(hs.ephemeral.to_bytes()),
                            responder_pk: hs.responder_pk,
                        };
                        if let Ok(keys) = probe.finish(local_key, bytes) {
                            return Ok(keys);
                        }
                    }
                }
            }
        }
    };

    with_clock_timeout(clock, config.handshake_timeout, fut).await?
}

impl<C: DatagramCarrier> DatagramCarrier for NoiseLinkDatagramCarrier<C> {
    type Link = NoiseDatagramLink<C::Link>;

    fn caps(&self) -> ChannelCaps {
        self.inner
            .caps()
            .with_overhead(NOISE_LINK_DATAGRAM_OVERHEAD)
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let inner_link = self.inner.open_link(locator).await?;
        let link_id = inner_link.link_id();

        loop {
            let wait_sig = {
                let mut cache = lock_unpoisoned(&self.cache);
                if let Some(slot) = cache.get(&link_id) {
                    match slot {
                        CachedDgSlot::Established(weak) => {
                            if let Some(shared) = weak.upgrade() {
                                if !shared.closed.load(Ordering::Acquire) {
                                    return Ok(NoiseDatagramLink {
                                        shared,
                                        pad_policy_override: self.pad_policy_override.clone(),
                                    });
                                }
                            }
                            cache.remove(&link_id);
                            None
                        }
                        CachedDgSlot::Handshaking(sig) => Some(Arc::clone(sig)),
                    }
                } else {
                    None
                }
            };

            if let Some(sig) = wait_sig {
                sig.wait().await;
                continue;
            }

            let signal = Arc::new(NotifyFlag::new());
            let mut guard = {
                let mut cache = lock_unpoisoned(&self.cache);
                if cache.contains_key(&link_id) {
                    continue;
                }
                if cache.len() >= self.config.max_cached_links {
                    cache.retain(|_, v| match v {
                        CachedDgSlot::Handshaking(_) => true,
                        CachedDgSlot::Established(w) => w
                            .upgrade()
                            .is_some_and(|s| !s.closed.load(Ordering::Acquire)),
                    });
                }
                if cache.len() >= self.config.max_cached_links {
                    return Err(CoreError::Busy);
                }
                cache.insert(link_id, CachedDgSlot::Handshaking(Arc::clone(&signal)));
                ConnectingDgGuard {
                    cache: Arc::clone(&self.cache),
                    link_id,
                    signal: Arc::clone(&signal),
                    committed: false,
                }
            };

            let keys = perform_dg_initiator_handshake(
                &inner_link,
                &self.local_key,
                self.responder_pk,
                &self.psk,
                self.config,
                self.runtime.clock.as_ref(),
                self.ext_pad.as_ref(),
            )
            .await?;

            let link = NoiseDatagramLink::from_keys(
                inner_link,
                self.responder_pk,
                keys,
                Arc::clone(&self.runtime.clock),
                self.config.retry_interval,
                self.config.rekey_grace_window,
                self.ext_pad.clone(),
                self.pad_policy_override.clone(),
                None,
                None,
            );

            {
                let mut cache = lock_unpoisoned(&self.cache);
                cache.insert(
                    link_id,
                    CachedDgSlot::Established(Arc::downgrade(&link.shared)),
                );
            }
            guard.committed = true;
            signal.trigger();
            return Ok(link);
        }
    }
}

impl<C: DatagramCarrier> fmt::Debug for NoiseLinkDatagramCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseLinkDatagramCarrier")
            .field("local_pk", &self.local_key.public_key())
            .field("responder_pk", &self.responder_pk)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct DgListenerShared<L: DatagramListener> {
    inner: Arc<L>,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    psk_provider: Arc<dyn PskProvider>,
    config: NoiseLinkConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ext_pad: Arc<Mutex<Option<ExtPadPolicy>>>,
    ready: Arc<BoundedQueue<NoiseDatagramLink<L::Link>>>,
    permits: Arc<PermitPool>,
    replay_cache: Arc<Mutex<HsInitReplayCache>>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: DatagramListener> Drop for DgListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Composable Seam 1 [`DatagramListener`] terminating inbound `Noise_IKpsk1` Datagram handshakes.
pub struct NoiseLinkDatagramListener<L: DatagramListener> {
    shared: Arc<DgListenerShared<L>>,
}

impl<L: DatagramListener> Clone for NoiseLinkDatagramListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: DatagramListener> NoiseLinkDatagramListener<L> {
    /// Wraps `inner` with a `Noise_IKpsk1` Datagram handshake listener driven on `runtime`.
    #[must_use]
    pub fn new(
        inner: L,
        local_key: LinkKeypair,
        policy: PeerKeyPolicy,
        psk_provider: Arc<dyn PskProvider>,
        config: NoiseLinkConfig,
        runtime: Runtime,
    ) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(DgListenerShared {
                inner: Arc::new(inner),
                local_key,
                policy,
                psk_provider,
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ext_pad: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                permits: PermitPool::new(config.max_pending_handshakes),
                replay_cache: Arc::new(Mutex::new(HsInitReplayCache::new(HS_REPLAY_CACHE_CAP))),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`NoiseDatagramLink`]s instead of
    /// forwarding `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` padding on `NoiseLink` Datagram handshake
    /// responses, keepalives, rekeys, and data packets (clamped strictly to live inner MTU).
    #[must_use]
    pub fn with_ext_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.ext_pad) = policy.map(ExtPadPolicy::new);
        self
    }

    /// Returns a stack-only [`NoiseOpeningPredicate`] matching `0x01` handshakes addressed to
    /// this listener's static public key.
    #[must_use]
    pub fn opening_predicate(&self) -> NoiseOpeningPredicate {
        self.shared.local_key.opening_predicate()
    }

    /// Returns this listener's static X25519 [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.shared.local_key.public_key()
    }

    /// Stops accepting new links and closes the ready accept queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let local_key = self.shared.local_key.clone();
        let policy = self.shared.policy.clone();
        let psk_provider = Arc::clone(&self.shared.psk_provider);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);
        let ext_pad = Arc::clone(&self.shared.ext_pad);
        let ready = Arc::clone(&self.shared.ready);
        let permits = Arc::clone(&self.shared.permits);
        let replay_cache = Arc::clone(&self.shared.replay_cache);
        let shutdown = Arc::clone(&self.shared.shutdown);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            let mac1_key = Zeroizing::new(derive_mac1_key(&local_key.public_key()));
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<T> {
                    Closed,
                    Accepted(Result<T, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept_link());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let link = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(l)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        l
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let Some(permit) = permits.try_acquire() else {
                    tracing::debug!("noise datagram listener pending handshake cap reached");
                    continue;
                };

                let local_key_t = local_key.clone();
                let mac1_key_t = mac1_key.clone();
                let policy_t = policy.clone();
                let psk_provider_t = Arc::clone(&psk_provider);
                let clock_t = Arc::clone(&runtime.clock);
                let ready_t = Arc::clone(&ready);
                let replay_cache_t = Arc::clone(&replay_cache);
                let shutdown_t = Arc::clone(&shutdown);
                let policy_override_t = lock_unpoisoned(&pad_policy_override).clone();
                let ext_pad_t = lock_unpoisoned(&ext_pad).clone();

                runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    let hs_res =
                        with_clock_timeout(clock_t.as_ref(), config.handshake_timeout, async {
                            loop {
                                let pkt = poll_fn(|cx| link.poll_recv(cx)).await?;
                                let Ok((wire, _)) =
                                    strip_ext_datagram_pad_slice(pkt.payload(), MAX_EXT_PAD_LEN)
                                else {
                                    continue;
                                };
                                if wire.len() == HS_INIT_WIRE_LEN && wire[0] == NOISE_LINK_HS_INIT {
                                    if !verify_hs_init_mac1(&mac1_key_t, wire) {
                                        continue;
                                    }
                                    let init_hash = *blake3::hash(wire).as_bytes();
                                    // Reject replayed Message 1 strictly BEFORE executing X25519 DH!
                                    if lock_unpoisoned(&replay_cache_t).contains(&init_hash) {
                                        continue;
                                    }
                                    if let Ok((peer_pk, keys, resp_wire)) = respond_handshake(
                                        &local_key_t,
                                        &policy_t,
                                        &*psk_provider_t,
                                        wire,
                                    ) {
                                        if !lock_unpoisoned(&replay_cache_t)
                                            .insert_if_absent(init_hash)
                                        {
                                            continue;
                                        }
                                        let resp_pkt = maybe_wrap_dg_control(
                                            PacketBuf::from_payload(&resp_wire),
                                            ext_pad_t.as_ref(),
                                            PadFrameKind::Setup,
                                            link.caps().mtu(),
                                        );
                                        send_datagram_reliable(&link, resp_pkt.clone()).await?;
                                        return Ok::<_, CoreError>((
                                            peer_pk, keys, init_hash, resp_pkt,
                                        ));
                                    }
                                }
                            }
                        })
                        .await;

                    if let Ok(Ok((peer_pk, keys, init_hash, resp_pkt))) = hs_res {
                        if !shutdown_t.is_triggered() {
                            let responder = ResponderRehandshaker {
                                local_key: local_key_t,
                                mac1_key: mac1_key_t,
                                policy: policy_t,
                                psk_provider: psk_provider_t,
                                replay_cache: replay_cache_t,
                            };
                            let noise_link = NoiseDatagramLink::from_keys(
                                link,
                                peer_pk,
                                keys,
                                clock_t,
                                config.retry_interval,
                                config.rekey_grace_window,
                                ext_pad_t,
                                policy_override_t,
                                Some((init_hash, resp_pkt)),
                                Some(responder),
                            );
                            if let Err(QueuePushError::Full(_) | QueuePushError::Closed(_)) =
                                ready_t.try_push(noise_link)
                            {
                                tracing::debug!("noise datagram listener ready queue full");
                            }
                        }
                    }
                }));
            }
            ready.close();
        }));
    }
}

impl<L: DatagramListener> DatagramListener for NoiseLinkDatagramListener<L> {
    type Link = NoiseDatagramLink<L::Link>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: DatagramListener> fmt::Debug for NoiseLinkDatagramListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseLinkDatagramListener")
            .field("public_key", &self.shared.local_key.public_key())
            .field("policy", &self.shared.policy)
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Stream Plane (`0x01`/`0x02` handshake -> `[len:u16 BE | ct | tag:16B]`, 18 B)
// ---------------------------------------------------------------------------

enum ReadPhase {
    FirstByte,
    RecordLenSecondByte { first: u8 },
    ExtPadLen { buf: [u8; 2], pos: usize },
    ExtPadDrain { rem: usize },
    Body { expected_len: usize, pos: usize },
    Plaintext { len: usize, pos: usize },
    Eof,
}

/// Independent read half of an encrypted [`NoiseStream`].
pub struct NoiseStreamRead<R: StreamRead> {
    inner: R,
    key: Zeroizing<[u8; 32]>,
    seq: u64,
    phase: ReadPhase,
    pad_guard: ExtPadRxGuard,
    scratch: Zeroizing<Vec<u8>>,
    failed: Option<CoreError>,
}

impl<R: StreamRead> NoiseStreamRead<R> {
    fn new(inner: R, rx_key: [u8; 32]) -> Self {
        Self {
            inner,
            key: Zeroizing::new(rx_key),
            seq: 0,
            phase: ReadPhase::FirstByte,
            // Handshake (`0x01`/`0x02`) was the initial real frame on this stream, so a single
            // trailing `EXT_PAD (0xFE)` immediately after handshake is valid.
            pad_guard: ExtPadRxGuard::after_real_frame(MAX_EXT_PAD_LEN),
            scratch: Zeroizing::new(Vec::new()),
            failed: None,
        }
    }
}

impl<R: StreamRead> StreamRead for NoiseStreamRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if let Some(ref err) = this.failed {
            return Poll::Ready(Err(err.clone()));
        }
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match &mut this.phase {
                ReadPhase::Eof => return Poll::Ready(Ok(0)),
                ReadPhase::Plaintext { len, pos } => {
                    let avail = *len - *pos;
                    let n = avail.min(out.len());
                    out[..n].copy_from_slice(&this.scratch[*pos..*pos + n]);
                    *pos += n;
                    if *pos == *len {
                        this.scratch[..*len].zeroize();
                        this.phase = ReadPhase::FirstByte;
                    }
                    return Poll::Ready(Ok(n));
                }
                ReadPhase::FirstByte => {
                    let mut b = [0u8; 1];
                    match Pin::new(&mut this.inner).poll_read(cx, &mut b) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            if !err.is_retryable() {
                                this.failed = Some(err.clone());
                            }
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(0));
                        }
                        Poll::Ready(Ok(_)) => {
                            if b[0] == EXT_PAD_OPCODE {
                                this.phase = ReadPhase::ExtPadLen {
                                    buf: [0u8; 2],
                                    pos: 0,
                                };
                            } else {
                                this.phase = ReadPhase::RecordLenSecondByte { first: b[0] };
                            }
                        }
                    }
                }
                ReadPhase::ExtPadLen { buf, pos } => {
                    while *pos < 2 {
                        match Pin::new(&mut this.inner).poll_read(cx, &mut buf[*pos..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    this.failed = Some(err.clone());
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.failed = Some(CoreError::UnexpectedEof);
                                return Poll::Ready(Err(CoreError::UnexpectedEof));
                            }
                            Poll::Ready(Ok(n)) => *pos += n,
                        }
                    }
                    let pad_len = usize::from(u16::from_be_bytes(*buf));
                    if let Err(err) = this.pad_guard.on_ext_pad(pad_len) {
                        this.failed = Some(err.clone());
                        return Poll::Ready(Err(err));
                    }
                    if pad_len == 0 {
                        this.phase = ReadPhase::FirstByte;
                    } else {
                        this.phase = ReadPhase::ExtPadDrain { rem: pad_len };
                    }
                }
                ReadPhase::ExtPadDrain { rem } => {
                    let mut sink = [0u8; 256];
                    while *rem > 0 {
                        let take = (*rem).min(sink.len());
                        match Pin::new(&mut this.inner).poll_read(cx, &mut sink[..take]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    this.failed = Some(err.clone());
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.failed = Some(CoreError::UnexpectedEof);
                                return Poll::Ready(Err(CoreError::UnexpectedEof));
                            }
                            Poll::Ready(Ok(n)) => *rem -= n,
                        }
                    }
                    this.phase = ReadPhase::FirstByte;
                }
                ReadPhase::RecordLenSecondByte { first } => {
                    let mut b = [0u8; 1];
                    match Pin::new(&mut this.inner).poll_read(cx, &mut b) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            if !err.is_retryable() {
                                this.failed = Some(err.clone());
                            }
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.failed = Some(CoreError::UnexpectedEof);
                            return Poll::Ready(Err(CoreError::UnexpectedEof));
                        }
                        Poll::Ready(Ok(_)) => {}
                    }
                    let pt_len = usize::from(u16::from_be_bytes([*first, b[0]]));
                    if pt_len > NOISE_LINK_MAX_STREAM_PLAINTEXT {
                        this.failed = Some(CoreError::Malformed);
                        return Poll::Ready(Err(CoreError::Malformed));
                    }
                    this.pad_guard.on_real_frame();
                    let wire_body_len = pt_len + TAG_LEN;
                    if this.scratch.len() < wire_body_len {
                        this.scratch.resize(wire_body_len, 0);
                    }
                    this.phase = ReadPhase::Body {
                        expected_len: pt_len,
                        pos: 0,
                    };
                }
                ReadPhase::Body { expected_len, pos } => {
                    let pt_len = *expected_len;
                    let total = pt_len + TAG_LEN;
                    while *pos < total {
                        match Pin::new(&mut this.inner)
                            .poll_read(cx, &mut this.scratch[*pos..total])
                        {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    this.failed = Some(err.clone());
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.failed = Some(CoreError::UnexpectedEof);
                                return Poll::Ready(Err(CoreError::UnexpectedEof));
                            }
                            Poll::Ready(Ok(n)) => *pos += n,
                        }
                    }

                    let seq = match take_seq(&mut this.seq) {
                        Ok(s) => s,
                        Err(err) => {
                            this.failed = Some(err.clone());
                            return Poll::Ready(Err(err));
                        }
                    };
                    let aad = (pt_len as u16).to_be_bytes();
                    let mut tag_bytes = [0u8; TAG_LEN];
                    tag_bytes.copy_from_slice(&this.scratch[pt_len..total]);

                    let cipher = ChaCha20Poly1305::new((&*this.key).into());
                    if cipher
                        .decrypt_in_place_detached(
                            &nonce_from_seq(seq),
                            &aad,
                            &mut this.scratch[..pt_len],
                            Tag::from_slice(&tag_bytes),
                        )
                        .is_err()
                    {
                        this.scratch[..total].zeroize();
                        this.failed = Some(CoreError::Authentication);
                        return Poll::Ready(Err(CoreError::Authentication));
                    }

                    if pt_len == 0 {
                        // Authenticated `len == 0` keepalive record: consume transparently.
                        this.phase = ReadPhase::FirstByte;
                        continue;
                    }

                    this.phase = ReadPhase::Plaintext {
                        len: pt_len,
                        pos: 0,
                    };
                }
            }
        }
    }
}

impl<R: StreamRead> fmt::Debug for NoiseStreamRead<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseStreamRead")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Independent write half of an encrypted [`NoiseStream`].
pub struct NoiseStreamWrite<W: StreamWrite> {
    inner: W,
    key: Zeroizing<[u8; 32]>,
    seq: u64,
    ext_pad: Option<ExtPadPolicy>,
    out_buf: Vec<u8>,
    out_pos: usize,
    shutdown: bool,
    failed: Option<CoreError>,
}

impl<W: StreamWrite> NoiseStreamWrite<W> {
    fn new(inner: W, tx_key: [u8; 32], ext_pad: Option<ExtPadPolicy>) -> Self {
        Self {
            inner,
            key: Zeroizing::new(tx_key),
            seq: 0,
            ext_pad,
            out_buf: Vec::new(),
            out_pos: 0,
            shutdown: false,
            failed: None,
        }
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    if !err.is_retryable() {
                        self.failed = Some(err.clone());
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(0)) => {
                    self.failed = Some(CoreError::UnexpectedEof);
                    return Poll::Ready(Err(CoreError::UnexpectedEof));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn seal_record_into_out(
        &mut self,
        plaintext: &[u8],
        kind: PadFrameKind,
    ) -> Result<(), CoreError> {
        let len_u16 = u16::try_from(plaintext.len()).map_err(|_| CoreError::InvalidParameter)?;
        let seq = take_seq(&mut self.seq)?;
        let aad = len_u16.to_be_bytes();

        self.out_buf.clear();
        self.out_pos = 0;
        self.out_buf.reserve(2 + plaintext.len() + TAG_LEN);
        self.out_buf.extend_from_slice(&aad);
        self.out_buf.extend_from_slice(plaintext);

        let cipher = ChaCha20Poly1305::new((&*self.key).into());
        let tag = cipher
            .encrypt_in_place_detached(
                &nonce_from_seq(seq),
                &aad,
                &mut self.out_buf[2..2 + plaintext.len()],
            )
            .map_err(|_| CoreError::Authentication)?;
        self.out_buf.extend_from_slice(&tag);

        if let Some(pad_len) = self
            .ext_pad
            .as_ref()
            .and_then(|ext| ext.next_stream_pad_len(kind, self.out_buf.len()))
        {
            append_ext_pad_frame(&mut self.out_buf, pad_len)?;
        }
        Ok(())
    }

    /// Sends and flushes an authenticated zero-length (`len == 0`) keepalive record.
    pub async fn send_keepalive(&mut self) -> Result<(), CoreError> {
        poll_fn(|cx| {
            if let Some(ref err) = self.failed {
                return Poll::Ready(Err(err.clone()));
            }
            if self.shutdown {
                return Poll::Ready(Err(CoreError::Closed));
            }
            match self.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if let Err(e) = self.seal_record_into_out(&[], PadFrameKind::HopControl) {
                self.failed = Some(e.clone());
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(()))
        })
        .await?;
        poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }
}

impl<W: StreamWrite> StreamWrite for NoiseStreamWrite<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if let Some(ref err) = this.failed {
            return Poll::Ready(Err(err.clone()));
        }
        if this.shutdown {
            return Poll::Ready(Err(CoreError::Closed));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Drain any previously sealed record before accepting new plaintext.
        match this.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }

        let chunk_len = buf.len().min(NOISE_LINK_MAX_STREAM_PLAINTEXT);
        if let Err(err) = this.seal_record_into_out(&buf[..chunk_len], PadFrameKind::Data) {
            this.failed = Some(err.clone());
            return Poll::Ready(Err(err));
        }

        // Best-effort immediate write onto the underlay; bytes are already accepted into the
        // encrypted record so we MUST report `Ok(chunk_len)` once sealed.
        let _ = this.poll_drain_out(cx);
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        if let Some(ref err) = this.failed {
            return Poll::Ready(Err(err.clone()));
        }
        match this.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        if let Some(ref err) = this.failed {
            return Poll::Ready(Err(err.clone()));
        }
        this.shutdown = true;
        match this.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                if !err.is_retryable() {
                    this.failed = Some(err.clone());
                }
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<W: StreamWrite> fmt::Debug for NoiseStreamWrite<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseStreamWrite")
            .field("seq", &self.seq)
            .field(
                "buffered",
                &(self.out_buf.len().saturating_sub(self.out_pos)),
            )
            .finish_non_exhaustive()
    }
}

/// Encrypted Seam 1 stream implementing [`IntoStreamHalves`] over any underlying stream.
///
/// Splits into completely independent [`NoiseStreamRead`] and [`NoiseStreamWrite`] halves with
/// zero shared locks.
pub struct NoiseStream<S: IntoStreamHalves> {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    peer_pk: PublicKey,
    read: NoiseStreamRead<S::Read>,
    write: NoiseStreamWrite<S::Write>,
}

impl<S: IntoStreamHalves> NoiseStream<S> {
    /// Overrides the Core [`PadPolicy`] reported by [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the authenticated remote peer's static X25519 [`PublicKey`].
    #[must_use]
    pub const fn peer_public_key(&self) -> PublicKey {
        self.peer_pk
    }
}

impl<S: IntoStreamHalves> IntoStreamHalves for NoiseStream<S> {
    type Read = NoiseStreamRead<S::Read>;
    type Write = NoiseStreamWrite<S::Write>;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl<S: IntoStreamHalves> fmt::Debug for NoiseStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseStream")
            .field("peer_pk", &self.peer_pk)
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

/// Composable Seam 1 [`StreamCarrier`] layering `Noise_IKpsk1` link encryption over any inner
/// [`StreamCarrier`].
pub struct NoiseLinkStreamCarrier<C: StreamCarrier> {
    inner: C,
    local_key: LinkKeypair,
    responder_pk: PublicKey,
    psk: PresharedKey,
    config: NoiseLinkConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    ext_pad: Option<ExtPadPolicy>,
}

impl<C: StreamCarrier + Clone> Clone for NoiseLinkStreamCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            local_key: self.local_key.clone(),
            responder_pk: self.responder_pk,
            psk: self.psk.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            ext_pad: self.ext_pad.clone(),
        }
    }
}

impl<C: StreamCarrier> NoiseLinkStreamCarrier<C> {
    /// Wraps `inner` with `Noise_IKpsk1` Stream encryption authenticated to `responder_pk`
    /// using pairwise `psk`.
    #[must_use]
    pub fn new(
        inner: C,
        local_key: LinkKeypair,
        responder_pk: PublicKey,
        psk: PresharedKey,
        config: NoiseLinkConfig,
        runtime: Runtime,
    ) -> Self {
        Self {
            inner,
            local_key,
            responder_pk,
            psk,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            ext_pad: None,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by dialed [`NoiseStream`]s instead of forwarding
    /// the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `NoiseLink` Stream
    /// handshake (`0x01`), keepalive, and data records.
    #[must_use]
    pub fn with_ext_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.ext_pad = policy.map(ExtPadPolicy::new);
        self
    }

    /// Borrows the underlying [`StreamCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`NoiseLinkConfig`].
    #[must_use]
    pub const fn config(&self) -> NoiseLinkConfig {
        self.config
    }
}

impl<C: StreamCarrier> StreamCarrier for NoiseLinkStreamCarrier<C> {
    type Stream = NoiseStream<C::Stream>;

    fn caps(&self) -> ChannelCaps {
        self.inner
            .caps()
            .with_overhead(NOISE_LINK_STREAM_OVERHEAD)
            .with_cap(NOISE_LINK_MAX_STREAM_PLAINTEXT as u16)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let raw = self.inner.dial_stream(locator).await?;
        let caps = raw
            .caps()
            .with_overhead(NOISE_LINK_STREAM_OVERHEAD)
            .with_cap(NOISE_LINK_MAX_STREAM_PLAINTEXT as u16);
        let source_tag = raw.source_tag();
        let pad_policy = match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => raw.pad_policy(),
        };
        let (mut rd, mut wr) = raw.into_halves();

        let (hs, init_wire) =
            InitiatorHandshake::start(&self.local_key, self.responder_pk, &self.psk)?;
        let hs_pad_len = self
            .ext_pad
            .as_ref()
            .and_then(|ext| ext.next_stream_pad_len(PadFrameKind::Setup, HS_INIT_WIRE_LEN));
        let keys = with_clock_timeout(
            self.runtime.clock.as_ref(),
            self.config.handshake_timeout,
            async {
                if let Some(hs_pad_len) = hs_pad_len {
                    let mut buf =
                        Vec::with_capacity(HS_INIT_WIRE_LEN + EXT_PAD_HEADER_LEN + hs_pad_len);
                    buf.extend_from_slice(&init_wire);
                    append_ext_pad_frame(&mut buf, hs_pad_len)?;
                    wr.write_all(&buf).await?;
                } else {
                    wr.write_all(&init_wire).await?;
                }
                wr.flush().await?;
                let mut resp_wire = [0u8; HS_RESP_WIRE_LEN];
                rd.read_exact(&mut resp_wire).await?;
                hs.finish(&self.local_key, &resp_wire)
            },
        )
        .await??;

        let read = NoiseStreamRead::new(rd, keys.rx);
        let write = NoiseStreamWrite::new(wr, keys.tx, self.ext_pad.clone());
        Ok(NoiseStream {
            caps,
            source_tag,
            pad_policy,
            peer_pk: self.responder_pk,
            read,
            write,
        })
    }
}

impl<C: StreamCarrier> fmt::Debug for NoiseLinkStreamCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseLinkStreamCarrier")
            .field("local_pk", &self.local_key.public_key())
            .field("responder_pk", &self.responder_pk)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct StreamListenerShared<L: StreamListener> {
    inner: Arc<L>,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    psk_provider: Arc<dyn PskProvider>,
    config: NoiseLinkConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ext_pad: Arc<Mutex<Option<ExtPadPolicy>>>,
    ready: Arc<BoundedQueue<NoiseStream<L::Stream>>>,
    permits: Arc<PermitPool>,
    replay_cache: Arc<Mutex<HsInitReplayCache>>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: StreamListener> Drop for StreamListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Composable Seam 1 [`StreamListener`] terminating inbound `Noise_IKpsk1` Stream handshakes.
pub struct NoiseLinkStreamListener<L: StreamListener> {
    shared: Arc<StreamListenerShared<L>>,
}

impl<L: StreamListener> Clone for NoiseLinkStreamListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: StreamListener> NoiseLinkStreamListener<L> {
    /// Wraps `inner` with a `Noise_IKpsk1` Stream handshake listener driven on `runtime`.
    #[must_use]
    pub fn new(
        inner: L,
        local_key: LinkKeypair,
        policy: PeerKeyPolicy,
        psk_provider: Arc<dyn PskProvider>,
        config: NoiseLinkConfig,
        runtime: Runtime,
    ) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(StreamListenerShared {
                inner: Arc::new(inner),
                local_key,
                policy,
                psk_provider,
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ext_pad: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                permits: PermitPool::new(config.max_pending_handshakes),
                replay_cache: Arc::new(Mutex::new(HsInitReplayCache::new(HS_REPLAY_CACHE_CAP))),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`NoiseStream`]s instead of forwarding
    /// the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Enables opt-in extension-level `EXT_PAD (0xFE)` trailing padding after `NoiseLink` Stream
    /// handshake responses (`0x02`), keepalives, and data records.
    #[must_use]
    pub fn with_ext_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.ext_pad) = policy.map(ExtPadPolicy::new);
        self
    }

    /// Returns this listener's static X25519 [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.shared.local_key.public_key()
    }

    /// Stops accepting new streams and closes the ready accept queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let local_key = self.shared.local_key.clone();
        let policy = self.shared.policy.clone();
        let psk_provider = Arc::clone(&self.shared.psk_provider);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);
        let ext_pad = Arc::clone(&self.shared.ext_pad);
        let ready = Arc::clone(&self.shared.ready);
        let permits = Arc::clone(&self.shared.permits);
        let replay_cache = Arc::clone(&self.shared.replay_cache);
        let shutdown = Arc::clone(&self.shared.shutdown);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            let mac1_key = Zeroizing::new(derive_mac1_key(&local_key.public_key()));
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<T> {
                    Closed,
                    Accepted(Result<T, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let raw = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(s)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        s
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let Some(permit) = permits.try_acquire() else {
                    tracing::debug!("noise stream listener pending handshake cap reached");
                    continue;
                };

                let local_key_t = local_key.clone();
                let mac1_key_t = mac1_key.clone();
                let policy_t = policy.clone();
                let psk_provider_t = Arc::clone(&psk_provider);
                let clock_t = Arc::clone(&runtime.clock);
                let ready_t = Arc::clone(&ready);
                let replay_cache_t = Arc::clone(&replay_cache);
                let shutdown_t = Arc::clone(&shutdown);
                let policy_override_t = lock_unpoisoned(&pad_policy_override).clone();
                let ext_pad_t = lock_unpoisoned(&ext_pad).clone();

                runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    let caps = raw
                        .caps()
                        .with_overhead(NOISE_LINK_STREAM_OVERHEAD)
                        .with_cap(NOISE_LINK_MAX_STREAM_PLAINTEXT as u16);
                    let source_tag = raw.source_tag();
                    let pad_policy = match policy_override_t {
                        Some(override_policy) => override_policy,
                        None => raw.pad_policy(),
                    };
                    let (mut rd, mut wr) = raw.into_halves();

                    let res =
                        with_clock_timeout(clock_t.as_ref(), config.handshake_timeout, async {
                            let mut init_wire = [0u8; HS_INIT_WIRE_LEN];
                            rd.read_exact(&mut init_wire).await?;
                            if !verify_hs_init_mac1(&mac1_key_t, &init_wire) {
                                return Err(CoreError::BadMac);
                            }
                            let init_hash = *blake3::hash(&init_wire).as_bytes();
                            // Reject replayed Message 1 strictly BEFORE executing X25519 DH!
                            if lock_unpoisoned(&replay_cache_t).contains(&init_hash) {
                                return Err(CoreError::Authentication);
                            }
                            let (peer_pk, keys, resp_wire) = respond_handshake(
                                &local_key_t,
                                &policy_t,
                                &*psk_provider_t,
                                &init_wire,
                            )?;
                            if !lock_unpoisoned(&replay_cache_t).insert_if_absent(init_hash) {
                                return Err(CoreError::Authentication);
                            }
                            let hs_pad_len = ext_pad_t.as_ref().and_then(|ext| {
                                ext.next_stream_pad_len(PadFrameKind::Setup, HS_RESP_WIRE_LEN)
                            });
                            if let Some(hs_pad_len) = hs_pad_len {
                                let mut buf = Vec::with_capacity(
                                    HS_RESP_WIRE_LEN + EXT_PAD_HEADER_LEN + hs_pad_len,
                                );
                                buf.extend_from_slice(&resp_wire);
                                append_ext_pad_frame(&mut buf, hs_pad_len)?;
                                wr.write_all(&buf).await?;
                            } else {
                                wr.write_all(&resp_wire).await?;
                            }
                            wr.flush().await?;
                            Ok::<_, CoreError>((peer_pk, keys))
                        })
                        .await;

                    if let Ok(Ok((peer_pk, keys))) = res {
                        if !shutdown_t.is_triggered() {
                            let stream = NoiseStream {
                                caps,
                                source_tag,
                                pad_policy,
                                peer_pk,
                                read: NoiseStreamRead::new(rd, keys.rx),
                                write: NoiseStreamWrite::new(wr, keys.tx, ext_pad_t),
                            };
                            if let Err(QueuePushError::Full(_) | QueuePushError::Closed(_)) =
                                ready_t.try_push(stream)
                            {
                                tracing::debug!("noise stream listener accept queue full");
                            }
                        }
                    }
                }));
            }
            ready.close();
        }));
    }
}

impl<L: StreamListener> StreamListener for NoiseLinkStreamListener<L> {
    type Stream = NoiseStream<L::Stream>;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: StreamListener> fmt::Debug for NoiseLinkStreamListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseLinkStreamListener")
            .field("public_key", &self.shared.local_key.public_key())
            .field("policy", &self.shared.policy)
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_64_boundary_and_wrap_behavior() {
        let mut w = ReplayWindow::default();
        assert!(w.check(0));
        w.commit(0);
        assert!(!w.check(0), "duplicate seq 0 rejected");

        // Jump ahead to 64: seq 0 is now 64 behind (outside 64-slot window [1..=64]).
        assert!(w.check(64));
        w.commit(64);
        assert!(!w.check(0), "seq 64 behind highest must be rejected");
        assert!(w.check(1), "seq 63 behind highest must still be accepted");
        w.commit(1);
        assert!(!w.check(1), "replayed seq 1 rejected");

        // Huge jump resets window cleanly.
        assert!(w.check(500));
        w.commit(500);
        assert!(!w.check(436));
        assert!(w.check(437));
    }

    #[test]
    fn link_keypair_hex_and_scope_keypair_conversion() {
        let scope_kp = ScopeKeypair::generate();
        let link_kp = LinkKeypair::from_scope_keypair(&scope_kp).unwrap();
        assert_eq!(link_kp.public_key(), scope_kp.public_key());

        assert_eq!(
            LinkKeypair::from_secret_hex("short").unwrap_err(),
            TransportError::InvalidHexKey
        );
        assert_eq!(
            LinkKeypair::from_secret_hex(&"zz".repeat(32)).unwrap_err(),
            TransportError::InvalidHexKey
        );
    }

    /// Regression test for `ST-10` (part b): a `REKEY_KIND_ROTATE` frame authenticated under a
    /// retired `prev` epoch MUST NEVER overwrite `rx.cur` with a different `next_sid`.
    #[test]
    fn st10_retired_prev_epoch_cannot_overwrite_rx_cur() {
        use confluence_core::testing::{TestRuntime, memory_datagram_channel};

        let tr = TestRuntime::new();
        let (mem_c, mem_l, _mtu) = memory_datagram_channel(1400);
        let c_raw = tr
            .spawner
            .try_block_on(mem_c.open_link(b"rekey-sec"))
            .unwrap()
            .unwrap();
        let s_raw = tr
            .spawner
            .try_block_on(mem_l.accept_link())
            .unwrap()
            .unwrap();

        let init_sid = 0x1111_2222u32;
        let tx_key = [0xAAu8; 32];
        let rx_key = [0xBBu8; 32];
        let server_pk = LinkKeypair::generate().public_key();
        let client_pk = LinkKeypair::generate().public_key();

        let _c_link = NoiseDatagramLink::from_keys(
            c_raw,
            server_pk,
            LinkSessionKeys {
                tx: tx_key,
                rx: rx_key,
                sid: init_sid,
            },
            Arc::clone(&tr.runtime.clock),
            Duration::from_millis(250),
            Duration::from_secs(15),
            None,
            None,
            None,
            None,
        );
        let s_link = NoiseDatagramLink::from_keys(
            s_raw,
            client_pk,
            LinkSessionKeys {
                tx: rx_key,
                rx: tx_key,
                sid: init_sid,
            },
            Arc::clone(&tr.runtime.clock),
            Duration::from_millis(250),
            Duration::from_secs(15),
            None,
            None,
            None,
            None,
        );

        // Rotate once legitimately from `init_sid` -> `sid_1`.
        let sid_1 = 0x3333_4444u32;
        let salt_1 = [0x11u8; REKEY_SALT_LEN];
        let mut body1 = [0u8; REKEY_ROTATE_BODY_LEN];
        body1[0] = REKEY_KIND_ROTATE;
        body1[1..5].copy_from_slice(&sid_1.to_be_bytes());
        body1[5..37].copy_from_slice(&salt_1);
        let frame1 = seal_control_frame(NOISE_LINK_REKEY, init_sid, 0, &tx_key, &body1).unwrap();
        s_link.handle_rekey_rx(frame1.payload());
        assert_eq!(s_link.current_rx_sid(), sid_1);

        // Now send a SECOND `REKEY_KIND_ROTATE` sealed under the retired `prev` epoch (`init_sid`)
        // attempting to overwrite `rx.cur` with `sid_2` -> MUST be ignored!
        let sid_2 = 0x5555_6666u32;
        let salt_2 = [0x22u8; REKEY_SALT_LEN];
        let mut body2 = [0u8; REKEY_ROTATE_BODY_LEN];
        body2[0] = REKEY_KIND_ROTATE;
        body2[1..5].copy_from_slice(&sid_2.to_be_bytes());
        body2[5..37].copy_from_slice(&salt_2);
        let frame2 = seal_control_frame(NOISE_LINK_REKEY, init_sid, 1, &tx_key, &body2).unwrap();
        s_link.handle_rekey_rx(frame2.payload());
        assert_eq!(
            s_link.current_rx_sid(),
            sid_1,
            "retired prev epoch MUST NOT overwrite rx.cur with a different sid"
        );
    }
}
