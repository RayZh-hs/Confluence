//! Passive relay identity keypairs, domain-separated `Noise_IK` handshakes,
//! stateless XChaCha20-Poly1305 flood cookies, PoP verification, and replay protection.
//!
//! Uses `PublicKey::scope_kid()` directly from `confluence-core` with zero duplicated KDFs
//! and zero `SecretHex` hex roundtrips.

use core::fmt;
use core::time::Duration;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag, XChaCha20Poly1305, XNonce};
use confluence_core::auth::{PresharedKey, PskProvider};
use confluence_core::constants::{
    CHALLENGE_LEN, COOKIE_LEN, COOKIE_ROTATION_INTERVAL, COOKIE_ROTATION_MIN, MAC_LEN,
    SETUP_FRESHNESS_WINDOW_MS, SETUP_REPLAY_BUCKETS, SETUP_REPLAY_WAYS,
};
use confluence_core::runtime::MonotonicTime;
use confluence_core::{PublicKey, ScopeKid};
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::MIN_REPLAY_SAFETY_MARGIN_MS;
use crate::error::{RelayError, wire_err};
use crate::wire::{
    RELAY_ERR, RELAY_ERR_LEN, RELAY_ERR_PLAINTEXT_LEN, RELAY_MSG2_EPHEMERAL_LEN,
    RELAY_OK_PLAINTEXT_LEN, RELAY_REGISTER_OK, RELAY_REGISTER_OK_LEN,
};

// ---------------------------------------------------------------------------
// Explicit Relay-Only Domain Separation Strings (Disjoint from Core v1 & NoiseLink)
// ---------------------------------------------------------------------------

/// Relay-domain-separated `Noise_IKpsk1` protocol name (v2).
pub const RELAY_NOISE_PROTOCOL_NAME: &[u8] =
    b"Noise_IKpsk1_25519_ChaChaPoly_BLAKE3+confluence-relay-v2";
/// Relay-domain-separated pre-DH `mac1` context.
pub const RELAY_MAC1_CONTEXT: &str = "confluence-relay-v1-mac1";
/// Relay-domain-separated stateless cookie encryption key context.
pub const RELAY_COOKIE_ENC_CONTEXT: &str = "confluence-relay-v1-cookie";
/// Relay-domain-separated `mac2` key context.
pub const RELAY_MAC2_CONTEXT: &str = "confluence-relay-v1-mac2";
/// Relay-domain-separated stream activation MAC context.
pub const RELAY_WAKE_CONTEXT: &str = "confluence-relay-v1-wake";
/// Relay-domain-separated UDP deregistration MAC context.
pub const RELAY_UNREG_CONTEXT: &str = "confluence-relay-v1-unreg";
/// Relay-domain-separated keepalive and datagram-rebind MAC context.
pub const RELAY_CTRL_CONTEXT: &str = "confluence-relay-v1-ctrl";

const LABEL_CHAINING_KEY: &[u8] = b"confluence-relay-v1 ck";
const LABEL_PSK_HASH: &[u8] = b"confluence-relay-v2 psk hash";
const LABEL_CIPHER_KEY: &[u8] = b"confluence-relay-v1 k";

// ---------------------------------------------------------------------------
// Canonical X25519 Validation & `RelayKeypair`
// ---------------------------------------------------------------------------

/// Returns `true` iff `bytes` is a canonical RFC 7748 X25519 field element (`bit 255 == 0`
/// and value `< 2^255 - 19`).
#[inline]
#[must_use]
pub(crate) fn is_canonical_x25519_bytes(bytes: &[u8; 32]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    if bytes[31] == 0x7F && bytes[1..31].iter().all(|&b| b == 0xFF) && bytes[0] >= 0xED {
        return false;
    }
    true
}

/// Returns `true` iff `pk` uses a canonical X25519 public key encoding.
#[inline]
#[must_use]
pub fn is_canonical_public_key(pk: &PublicKey) -> bool {
    is_canonical_x25519_bytes(pk.as_bytes())
}

/// Verified Proof-of-Possession binding an authenticated client `PublicKey` to its
/// `PublicKey::scope_kid()` before any relay presence slot or binding is allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPoP {
    /// Cryptographically authenticated X25519 static public key of the client.
    pub peer_public_key: PublicKey,
    /// Unlinkable 8-byte `ScopeKid` derived via `PublicKey::scope_kid()`.
    pub scope_kid: ScopeKid,
}

impl PeerPoP {
    /// Constructs a `PeerPoP` for `peer_public_key`, deriving `scope_kid` via Core's
    /// [`PublicKey::scope_kid`].
    #[must_use]
    pub fn from_public_key(peer_public_key: PublicKey) -> Self {
        Self {
            peer_public_key,
            scope_kid: peer_public_key.scope_kid(),
        }
    }
}

/// Dedicated zeroizing X25519 static identity keypair for `confluence-std-relay` servers and
/// clients.
///
/// Uses Core's [`PublicKey::scope_kid`] directly (never duplicating KDFs or `SecretHex`
/// roundtrips). All secret scalars and precomputed keys are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RelayKeypair {
    secret: StaticSecret,
    #[zeroize(skip)]
    public: PublicKey,
    #[zeroize(skip)]
    kid: ScopeKid,
    mac1_key: Zeroizing<[u8; 32]>,
    cookie_enc_key: Zeroizing<[u8; 32]>,
}

impl RelayKeypair {
    /// Generates a fresh random X25519 `RelayKeypair` using OS entropy.
    #[must_use]
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        Self::from_static_secret(secret)
    }

    /// Constructs a `RelayKeypair` from 32 raw X25519 secret bytes.
    #[must_use]
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let mut owned = Zeroizing::new(bytes);
        let secret = StaticSecret::from(*owned);
        owned.zeroize();
        Self::from_static_secret(secret)
    }

    fn from_static_secret(secret: StaticSecret) -> Self {
        let x_pub = X25519PublicKey::from(&secret);
        let public = PublicKey::from_bytes(x_pub.to_bytes());
        let kid = public.scope_kid();
        let mac1_key = Zeroizing::new(derive_mac1_key(&public));
        let cookie_enc_key = Zeroizing::new(derive_cookie_enc_key(&public));
        Self {
            secret,
            public,
            kid,
            mac1_key,
            cookie_enc_key,
        }
    }

    /// Clones this keypair while preserving zeroization invariants.
    #[must_use]
    pub fn clone_keypair(&self) -> Self {
        let raw = Zeroizing::new(self.secret.to_bytes());
        Self::from_secret_bytes(*raw)
    }

    /// Returns the 32-byte X25519 static public key.
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Returns the 8-byte `ScopeKid` derived via [`PublicKey::scope_kid`].
    #[must_use]
    pub const fn scope_kid(&self) -> ScopeKid {
        self.kid
    }

    /// Returns the precomputed 32-byte `mac1` key for stack-only flood precheck.
    #[must_use]
    pub fn mac1_key(&self) -> &[u8; 32] {
        &self.mac1_key
    }

    pub(crate) fn cookie_enc_key(&self) -> &[u8; 32] {
        &self.cookie_enc_key
    }

    fn dh(&self, peer_bytes: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let peer = X25519PublicKey::from(*peer_bytes);
        let shared = Zeroizing::new(self.secret.diffie_hellman(&peer).to_bytes());
        if bool::from(shared.ct_eq(&[0u8; 32])) {
            return None;
        }
        Some(shared)
    }
}

impl Clone for RelayKeypair {
    fn clone(&self) -> Self {
        self.clone_keypair()
    }
}

impl fmt::Debug for RelayKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayKeypair")
            .field("public_key", &self.public)
            .field("scope_kid", &self.kid)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Pre-DH `mac1`, `mac2` & Session Purpose MAC Helpers
// ---------------------------------------------------------------------------

/// Derives the 32-byte relay `mac1` key for `relay_pk`.
#[must_use]
pub fn derive_mac1_key(relay_pk: &PublicKey) -> [u8; 32] {
    blake3::derive_key(RELAY_MAC1_CONTEXT, relay_pk.as_bytes())
}

/// Computes a 16-byte `mac1` tag using a precomputed `mac1_key`.
#[must_use]
pub fn compute_mac1_with_key(mac1_key: &[u8; 32], data: &[u8]) -> [u8; MAC_LEN] {
    let hash = blake3::keyed_hash(mac1_key, data);
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Computes a 16-byte `mac1` tag for `relay_pk`.
#[must_use]
pub fn compute_mac1(relay_pk: &PublicKey, data: &[u8]) -> [u8; MAC_LEN] {
    let key = Zeroizing::new(derive_mac1_key(relay_pk));
    compute_mac1_with_key(&key, data)
}

/// Constant-time verification of `mac1` using a precomputed `mac1_key`.
#[must_use]
pub fn verify_mac1_with_key(mac1_key: &[u8; 32], data: &[u8], sent_mac1: &[u8; MAC_LEN]) -> bool {
    let expected = compute_mac1_with_key(mac1_key, data);
    bool::from(expected.ct_eq(sent_mac1))
}

/// Derives the 32-byte cookie encryption key for `relay_pk`.
#[must_use]
pub fn derive_cookie_enc_key(relay_pk: &PublicKey) -> [u8; 32] {
    blake3::derive_key(RELAY_COOKIE_ENC_CONTEXT, relay_pk.as_bytes())
}

/// Computes a 16-byte `mac2` tag from an unsealed 16-byte flood cookie.
#[must_use]
pub fn compute_mac2(cookie: &[u8; COOKIE_LEN], data: &[u8]) -> [u8; MAC_LEN] {
    let key = Zeroizing::new(blake3::derive_key(RELAY_MAC2_CONTEXT, cookie));
    let hash = blake3::keyed_hash(&key, data);
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Constant-time verification of `mac2` from a cookie.
#[must_use]
pub fn verify_mac2(cookie: &[u8; COOKIE_LEN], data: &[u8], sent_mac2: &[u8; MAC_LEN]) -> bool {
    let expected = compute_mac2(cookie, data);
    bool::from(expected.ct_eq(sent_mac2))
}

/// Computes the 16-byte authenticated `RELAY_STREAM_ACTIVATE` wake MAC under
/// `"confluence-relay-v1-wake"`.
#[must_use]
pub fn compute_stream_activate_mac(
    wake_key: &[u8; 32],
    claim_nonce: &[u8; 16],
    target: &[u8],
) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(wake_key);
    hasher.update(RELAY_WAKE_CONTEXT.as_bytes());
    hasher.update(claim_nonce);
    hasher.update(target);
    let hash = hasher.finalize();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Constant-time verification of the 16-byte `RELAY_STREAM_ACTIVATE` wake MAC.
#[must_use]
pub fn verify_stream_activate_mac(
    wake_key: &[u8; 32],
    claim_nonce: &[u8; 16],
    target: &[u8],
    sent_mac: &[u8; MAC_LEN],
) -> bool {
    let expected = compute_stream_activate_mac(wake_key, claim_nonce, target);
    bool::from(expected.ct_eq(sent_mac))
}

/// Computes the 16-byte authenticated `RELAY_DEREGISTER` MAC under
/// `"confluence-relay-v1-unreg"`.
#[must_use]
pub fn compute_deregister_mac(unreg_key: &[u8; 32], session_token: u64) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(unreg_key);
    hasher.update(RELAY_UNREG_CONTEXT.as_bytes());
    hasher.update(&session_token.to_be_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Constant-time verification of the 16-byte `RELAY_DEREGISTER` MAC.
#[must_use]
pub fn verify_deregister_mac(
    unreg_key: &[u8; 32],
    session_token: u64,
    sent_mac: &[u8; MAC_LEN],
) -> bool {
    let expected = compute_deregister_mac(unreg_key, session_token);
    bool::from(expected.ct_eq(sent_mac))
}

/// Computes the 16-byte authenticated `RELAY_KEEPALIVE` MAC (request or ack).
#[must_use]
pub fn compute_keepalive_mac(
    ctrl_key: &[u8; 32],
    session_token: u64,
    seq: u64,
    is_ack: bool,
) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(ctrl_key);
    hasher.update(RELAY_CTRL_CONTEXT.as_bytes());
    hasher.update(if is_ack { b"ka-ack" } else { b"ka-req" });
    hasher.update(&session_token.to_be_bytes());
    hasher.update(&seq.to_be_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Constant-time verification of `RELAY_KEEPALIVE` MAC.
#[must_use]
pub fn verify_keepalive_mac(
    ctrl_key: &[u8; 32],
    session_token: u64,
    seq: u64,
    is_ack: bool,
    sent_mac: &[u8; MAC_LEN],
) -> bool {
    let expected = compute_keepalive_mac(ctrl_key, session_token, seq, is_ack);
    bool::from(expected.ct_eq(sent_mac))
}

/// Computes the 16-byte authenticated `RELAY_DG_BIND` MAC (request or ack).
#[must_use]
pub fn compute_dg_bind_mac(
    ctrl_key: &[u8; 32],
    session_token: u64,
    binding_id: u32,
    seq: u64,
    is_ack: bool,
) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(ctrl_key);
    hasher.update(RELAY_CTRL_CONTEXT.as_bytes());
    hasher.update(if is_ack { b"bind-ack" } else { b"bind-req" });
    hasher.update(&session_token.to_be_bytes());
    hasher.update(&binding_id.to_be_bytes());
    hasher.update(&seq.to_be_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&hash.as_bytes()[..MAC_LEN]);
    out
}

/// Constant-time verification of `RELAY_DG_BIND` MAC.
#[must_use]
pub fn verify_dg_bind_mac(
    ctrl_key: &[u8; 32],
    session_token: u64,
    binding_id: u32,
    seq: u64,
    is_ack: bool,
    sent_mac: &[u8; MAC_LEN],
) -> bool {
    let expected = compute_dg_bind_mac(ctrl_key, session_token, binding_id, seq, is_ack);
    bool::from(expected.ct_eq(sent_mac))
}

// ---------------------------------------------------------------------------
// Relay `Noise_IK` Handshake (`Noise_IK_25519_ChaChaPoly_BLAKE3+confluence-relay-v1`)
// ---------------------------------------------------------------------------

#[inline]
fn mix_hash(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(h);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn kdf2(ck: &[u8; 32], ikm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut prk_hasher = blake3::Hasher::new_keyed(ck);
    prk_hasher.update(ikm);
    let prk = Zeroizing::new(*prk_hasher.finalize().as_bytes());

    let mut ck_hasher = blake3::Hasher::new_keyed(&prk);
    ck_hasher.update(LABEL_CHAINING_KEY);
    let next_ck = Zeroizing::new(*ck_hasher.finalize().as_bytes());

    let mut k_hasher = blake3::Hasher::new_keyed(&prk);
    k_hasher.update(LABEL_CIPHER_KEY);
    let key = Zeroizing::new(*k_hasher.finalize().as_bytes());

    (next_ck, key)
}

fn kdf3_psk(
    ck: &[u8; 32],
    psk: &PresharedKey,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), RelayError> {
    let raw = psk.as_bytes();
    if bool::from(raw.ct_eq(&[0u8; 32])) {
        return Err(RelayError::Authentication);
    }
    let mut prk_hasher = blake3::Hasher::new_keyed(ck);
    prk_hasher.update(raw);
    let prk = Zeroizing::new(*prk_hasher.finalize().as_bytes());

    let mut ck_hasher = blake3::Hasher::new_keyed(&prk);
    ck_hasher.update(LABEL_CHAINING_KEY);
    let next_ck = Zeroizing::new(*ck_hasher.finalize().as_bytes());

    let mut th_hasher = blake3::Hasher::new_keyed(&prk);
    th_hasher.update(LABEL_PSK_HASH);
    let temp_h = Zeroizing::new(*th_hasher.finalize().as_bytes());

    let mut k_hasher = blake3::Hasher::new_keyed(&prk);
    k_hasher.update(LABEL_CIPHER_KEY);
    let key = Zeroizing::new(*k_hasher.finalize().as_bytes());

    Ok((next_ck, temp_h, key))
}

fn derive_purpose_key(context: &str, ck: &[u8; 32], h: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(ck);
    material[32..].copy_from_slice(h);
    Zeroizing::new(blake3::derive_key(context, &*material))
}

fn init_noise_state(responder_pk: &PublicKey) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let ck = Zeroizing::new(*blake3::hash(RELAY_NOISE_PROTOCOL_NAME).as_bytes());
    let h = mix_hash(&ck, responder_pk.as_bytes());
    (ck, h)
}

fn dh_secret_with_bytes(
    secret: &StaticSecret,
    peer_bytes: &[u8; 32],
) -> Option<Zeroizing<[u8; 32]>> {
    let peer = X25519PublicKey::from(*peer_bytes);
    let shared = Zeroizing::new(secret.diffie_hellman(&peer).to_bytes());
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(shared)
}

fn aead_seal_nonce0(key: &[u8; 32], aad: &[u8], buf: &mut Vec<u8>) -> Result<(), RelayError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| RelayError::Authentication)?;
    let nonce = Nonce::default();
    cipher
        .encrypt_in_place(&nonce, aad, buf)
        .map_err(|_| RelayError::Authentication)
}

fn aead_open_nonce0(
    key: &[u8; 32],
    aad: &[u8],
    ct_with_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayError> {
    if ct_with_tag.len() < 16 {
        return Err(RelayError::Malformed);
    }
    let split = ct_with_tag.len() - 16;
    let mut pt = Zeroizing::new(ct_with_tag[..split].to_vec());
    let tag = Tag::from_slice(&ct_with_tag[split..]);
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| RelayError::Authentication)?;
    let nonce = Nonce::default();
    cipher
        .decrypt_in_place_detached(&nonce, aad, &mut pt, tag)
        .map_err(|_| RelayError::Authentication)?;
    Ok(pt)
}

/// Forward-secret purpose keys derived from the single `Noise_IK` Msg 2 completion.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RelaySessionKeys {
    /// Key for `RELAY_STREAM_ACTIVATE (0x08)` under `"confluence-relay-v1-wake"`.
    pub wake_key: Zeroizing<[u8; 32]>,
    /// Key for `RELAY_DEREGISTER (0x06)` under `"confluence-relay-v1-unreg"`.
    pub unreg_key: Zeroizing<[u8; 32]>,
    /// Key for `RELAY_KEEPALIVE (0x05)` and `RELAY_DG_BIND (0x09)` under `"confluence-relay-v1-ctrl"`.
    pub ctrl_key: Zeroizing<[u8; 32]>,
}

/// Decrypted `RELAY_REGISTER_OK` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterOkPayload {
    /// Granted lease TTL in milliseconds.
    pub lease_ttl_ms: u64,
    /// Server-assigned session token for deregistration, keepalives, and NAT rebinds.
    pub session_token: u64,
    /// Assigned datagram binding identifier (`0` on stream registrations or probes).
    pub binding_id: u32,
}

/// Client-side `Noise_IK` registration initiator state awaiting Msg 2 (`0x04` or `0x0B`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RelayNoiseInitiator {
    e_i: StaticSecret,
    s_i: StaticSecret,
    ck: Zeroizing<[u8; 32]>,
    #[zeroize(skip)]
    h: [u8; 32],
}

impl RelayNoiseInitiator {
    /// Builds `Noise_IKpsk1` Message 1 bytes (`e_i:32B | enc_s_i:48B | enc_pt:(pt.len()+16)B`).
    pub fn build_msg1(
        client_kp: &RelayKeypair,
        relay_pk: &PublicKey,
        psk: &PresharedKey,
        plaintext: &[u8],
    ) -> Result<(Self, Vec<u8>), RelayError> {
        if !is_canonical_public_key(relay_pk) {
            return Err(RelayError::InvalidConfig("non-canonical relay public key"));
        }
        let (mut ck, mut h) = init_noise_state(relay_pk);
        let e_i = StaticSecret::random_from_rng(OsRng);
        let e_i_pub = X25519PublicKey::from(&e_i).to_bytes();
        h = mix_hash(&h, &e_i_pub);

        let es =
            dh_secret_with_bytes(&e_i, relay_pk.as_bytes()).ok_or(RelayError::Authentication)?;
        let (next_ck, k1) = kdf2(&ck, &*es);
        ck = next_ck;

        let mut enc_s_i = client_kp.public_key().as_bytes().to_vec();
        aead_seal_nonce0(&k1, &h, &mut enc_s_i)?;
        h = mix_hash(&h, &enc_s_i);

        let ss = client_kp
            .dh(relay_pk.as_bytes())
            .ok_or(RelayError::Authentication)?;
        let (ck_after_ss, _) = kdf2(&ck, &*ss);
        let (next_ck, temp_h, k2) = kdf3_psk(&ck_after_ss, psk)?;
        ck = next_ck;
        h = mix_hash(&h, &*temp_h);

        let mut enc_pt = plaintext.to_vec();
        aead_seal_nonce0(&k2, &h, &mut enc_pt)?;
        h = mix_hash(&h, &enc_pt);

        let mut msg1 = Vec::with_capacity(32 + enc_s_i.len() + enc_pt.len());
        msg1.extend_from_slice(&e_i_pub);
        msg1.extend_from_slice(&enc_s_i);
        msg1.extend_from_slice(&enc_pt);

        let raw_s_i = Zeroizing::new(client_kp.secret.to_bytes());
        let initiator = Self {
            e_i,
            s_i: StaticSecret::from(*raw_s_i),
            ck,
            h,
        };
        Ok((initiator, msg1))
    }

    /// Completes the single forward-secret `Noise_IK` Msg 2 step for either `RELAY_REGISTER_OK`
    /// (`0x04`) or `RELAY_ERR` (`0x0B`).
    fn decrypt_msg2(
        &self,
        e_r_bytes: &[u8; 32],
        ct_with_tag: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, RelaySessionKeys), RelayError> {
        if !is_canonical_x25519_bytes(e_r_bytes) {
            return Err(RelayError::Authentication);
        }
        let mut h = mix_hash(&self.h, e_r_bytes);
        let ee = dh_secret_with_bytes(&self.e_i, e_r_bytes).ok_or(RelayError::Authentication)?;
        let (ck_after_ee, _) = kdf2(&self.ck, &*ee);
        let se = dh_secret_with_bytes(&self.s_i, e_r_bytes).ok_or(RelayError::Authentication)?;
        let (final_ck, k_msg2) = kdf2(&ck_after_ee, &*se);

        let pt = aead_open_nonce0(&k_msg2, &h, ct_with_tag)?;
        h = mix_hash(&h, ct_with_tag);

        let keys = RelaySessionKeys {
            wake_key: derive_purpose_key(RELAY_WAKE_CONTEXT, &final_ck, &h),
            unreg_key: derive_purpose_key(RELAY_UNREG_CONTEXT, &final_ck, &h),
            ctrl_key: derive_purpose_key(RELAY_CTRL_CONTEXT, &final_ck, &h),
        };
        Ok((pt, keys))
    }

    /// Non-consuming verification of `RELAY_REGISTER_OK (0x04)` or `RELAY_ERR (0x0B)` returning
    /// `None` if `frame` fails length or Noise Msg 2 AEAD authentication (so forged UDP packets
    /// can be silently dropped without aborting an in-flight handshake).
    #[cfg(feature = "datagram")]
    pub(crate) fn try_open_reply(
        &self,
        frame: &[u8],
    ) -> Option<Result<(RegisterOkPayload, RelaySessionKeys), RelayError>> {
        if frame.is_empty() {
            return None;
        }
        match frame[0] {
            RELAY_REGISTER_OK => {
                if frame.len() != RELAY_REGISTER_OK_LEN {
                    return None;
                }
                let e_r: &[u8; 32] = frame[1..1 + RELAY_MSG2_EPHEMERAL_LEN].try_into().ok()?;
                let ct = &frame[1 + RELAY_MSG2_EPHEMERAL_LEN..];
                let (pt, keys) = self.decrypt_msg2(e_r, ct).ok()?;
                if pt.len() != RELAY_OK_PLAINTEXT_LEN {
                    return Some(Err(RelayError::Malformed));
                }
                let lease_ttl_ms = u64::from_be_bytes(pt[0..8].try_into().ok()?);
                let session_token = u64::from_be_bytes(pt[8..16].try_into().ok()?);
                let binding_id = u32::from_be_bytes(pt[16..20].try_into().ok()?);
                Some(Ok((
                    RegisterOkPayload {
                        lease_ttl_ms,
                        session_token,
                        binding_id,
                    },
                    keys,
                )))
            }
            RELAY_ERR => {
                if frame.len() != RELAY_ERR_LEN {
                    return None;
                }
                let e_r: &[u8; 32] = frame[1..1 + RELAY_MSG2_EPHEMERAL_LEN].try_into().ok()?;
                let ct = &frame[1 + RELAY_MSG2_EPHEMERAL_LEN..];
                let (pt, _) = self.decrypt_msg2(e_r, ct).ok()?;
                if pt.len() != RELAY_ERR_PLAINTEXT_LEN {
                    return Some(Err(RelayError::Malformed));
                }
                let code = u16::from_be_bytes([pt[0], pt[1]]);
                let arg = u16::from_be_bytes([pt[2], pt[3]]);
                match wire_err::decode(code, arg) {
                    Ok(err) => Some(Err(err)),
                    Err(malformed) => Some(Err(malformed)),
                }
            }
            _ => None,
        }
    }

    /// Verifies and decrypts `RELAY_REGISTER_OK (0x04)` (`69 B`) or `RELAY_ERR (0x0B)` (`53 B`).
    pub fn open_reply(
        &self,
        frame: &[u8],
    ) -> Result<(RegisterOkPayload, RelaySessionKeys), RelayError> {
        if frame.is_empty() {
            return Err(RelayError::Malformed);
        }
        match frame[0] {
            RELAY_REGISTER_OK => {
                if frame.len() != RELAY_REGISTER_OK_LEN {
                    return Err(RelayError::Malformed);
                }
                let e_r: &[u8; 32] = frame[1..1 + RELAY_MSG2_EPHEMERAL_LEN]
                    .try_into()
                    .map_err(|_| RelayError::Malformed)?;
                let ct = &frame[1 + RELAY_MSG2_EPHEMERAL_LEN..];
                let (pt, keys) = self.decrypt_msg2(e_r, ct)?;
                if pt.len() != RELAY_OK_PLAINTEXT_LEN {
                    return Err(RelayError::Malformed);
                }
                let lease_ttl_ms =
                    u64::from_be_bytes(pt[0..8].try_into().map_err(|_| RelayError::Malformed)?);
                let session_token =
                    u64::from_be_bytes(pt[8..16].try_into().map_err(|_| RelayError::Malformed)?);
                let binding_id =
                    u32::from_be_bytes(pt[16..20].try_into().map_err(|_| RelayError::Malformed)?);
                Ok((
                    RegisterOkPayload {
                        lease_ttl_ms,
                        session_token,
                        binding_id,
                    },
                    keys,
                ))
            }
            RELAY_ERR => {
                if frame.len() != RELAY_ERR_LEN {
                    return Err(RelayError::Malformed);
                }
                let e_r: &[u8; 32] = frame[1..1 + RELAY_MSG2_EPHEMERAL_LEN]
                    .try_into()
                    .map_err(|_| RelayError::Malformed)?;
                let ct = &frame[1 + RELAY_MSG2_EPHEMERAL_LEN..];
                let (pt, _) = self.decrypt_msg2(e_r, ct)?;
                if pt.len() != RELAY_ERR_PLAINTEXT_LEN {
                    return Err(RelayError::Malformed);
                }
                let code = u16::from_be_bytes([pt[0], pt[1]]);
                let arg = u16::from_be_bytes([pt[2], pt[3]]);
                Err(wire_err::decode(code, arg)?)
            }
            _ => Err(RelayError::Malformed),
        }
    }
}

/// Server-side `Noise_IK` responder state produced by opening Message 1.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RelayNoiseResponder {
    ck: Zeroizing<[u8; 32]>,
    #[zeroize(skip)]
    h: [u8; 32],
    #[zeroize(skip)]
    e_i_pub: [u8; 32],
    #[zeroize(skip)]
    s_i_pub: [u8; 32],
}

/// Decrypted `Noise_IK` Msg 1 output: `(responder_state, verified_pop, ephemeral_pk, plaintext)`.
pub type OpenedMsg1 = (RelayNoiseResponder, PeerPoP, [u8; 32], Zeroizing<Vec<u8>>);

impl RelayNoiseResponder {
    /// Opens and authenticates `Noise_IKpsk1` Message 1, returning the responder state, verified
    /// [`PeerPoP`], ephemeral key `e_i`, and decrypted registration plaintext.
    pub fn open_msg1(
        relay_kp: &RelayKeypair,
        psk_provider: &dyn PskProvider,
        msg1: &[u8],
    ) -> Result<OpenedMsg1, RelayError> {
        // 32 (e_i) + 48 (enc_s_i) + 16 (min tag) = 96 B
        if msg1.len() < 96 {
            return Err(RelayError::Malformed);
        }
        let e_i_pub: [u8; 32] = msg1[0..32].try_into().map_err(|_| RelayError::Malformed)?;
        if !is_canonical_x25519_bytes(&e_i_pub) {
            return Err(RelayError::Authentication);
        }

        let (mut ck, mut h) = init_noise_state(&relay_kp.public_key());
        h = mix_hash(&h, &e_i_pub);

        let es = relay_kp.dh(&e_i_pub).ok_or(RelayError::Authentication)?;
        let (next_ck, k1) = kdf2(&ck, &*es);
        ck = next_ck;

        let enc_s_i = &msg1[32..80];
        let s_i_vec = aead_open_nonce0(&k1, &h, enc_s_i)?;
        if s_i_vec.len() != 32 {
            return Err(RelayError::Authentication);
        }
        let mut s_i_pub = [0u8; 32];
        s_i_pub.copy_from_slice(&s_i_vec);
        if !is_canonical_x25519_bytes(&s_i_pub) {
            return Err(RelayError::Authentication);
        }
        h = mix_hash(&h, enc_s_i);

        let peer_pk = PublicKey::from_bytes(s_i_pub);
        let ss = relay_kp.dh(&s_i_pub).ok_or(RelayError::Authentication)?;
        let (ck_after_ss, _) = kdf2(&ck, &*ss);
        let psk = psk_provider
            .psk_for(&peer_pk)
            .ok_or(RelayError::Authentication)?;
        let (next_ck, temp_h, k2) = kdf3_psk(&ck_after_ss, &psk)?;
        ck = next_ck;
        h = mix_hash(&h, &*temp_h);

        let enc_pt = &msg1[80..];
        let pt = aead_open_nonce0(&k2, &h, enc_pt)?;
        h = mix_hash(&h, enc_pt);

        let pop = PeerPoP::from_public_key(peer_pk);
        let responder = Self {
            ck,
            h,
            e_i_pub,
            s_i_pub,
        };
        Ok((responder, pop, e_i_pub, pt))
    }

    fn seal_msg2(
        &self,
        opcode: u8,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, RelaySessionKeys), RelayError> {
        let e_r = StaticSecret::random_from_rng(OsRng);
        let e_r_pub = X25519PublicKey::from(&e_r).to_bytes();

        let mut h = mix_hash(&self.h, &e_r_pub);
        let ee = dh_secret_with_bytes(&e_r, &self.e_i_pub).ok_or(RelayError::Authentication)?;
        let (ck_after_ee, _) = kdf2(&self.ck, &*ee);
        let se = dh_secret_with_bytes(&e_r, &self.s_i_pub).ok_or(RelayError::Authentication)?;
        let (final_ck, k_msg2) = kdf2(&ck_after_ee, &*se);

        let mut ct = plaintext.to_vec();
        aead_seal_nonce0(&k_msg2, &h, &mut ct)?;
        h = mix_hash(&h, &ct);

        let mut frame = Vec::with_capacity(1 + 32 + ct.len());
        frame.push(opcode);
        frame.extend_from_slice(&e_r_pub);
        frame.extend_from_slice(&ct);

        let keys = RelaySessionKeys {
            wake_key: derive_purpose_key(RELAY_WAKE_CONTEXT, &final_ck, &h),
            unreg_key: derive_purpose_key(RELAY_UNREG_CONTEXT, &final_ck, &h),
            ctrl_key: derive_purpose_key(RELAY_CTRL_CONTEXT, &final_ck, &h),
        };
        Ok((frame, keys))
    }

    /// Produces a single forward-secret `RELAY_REGISTER_OK (0x04)` (`69 B`) reply and derives
    /// the forward-secret session purpose keys.
    pub fn seal_ok_reply(
        self,
        payload: RegisterOkPayload,
    ) -> Result<([u8; RELAY_REGISTER_OK_LEN], RelaySessionKeys), RelayError> {
        let mut pt = [0u8; RELAY_OK_PLAINTEXT_LEN];
        pt[0..8].copy_from_slice(&payload.lease_ttl_ms.to_be_bytes());
        pt[8..16].copy_from_slice(&payload.session_token.to_be_bytes());
        pt[16..20].copy_from_slice(&payload.binding_id.to_be_bytes());
        let (vec, keys) = self.seal_msg2(RELAY_REGISTER_OK, &pt)?;
        let out: [u8; RELAY_REGISTER_OK_LEN] =
            vec.try_into().map_err(|_| RelayError::Authentication)?;
        Ok((out, keys))
    }

    /// Produces a single forward-secret `RELAY_ERR (0x0B)` (`53 B`) reply.
    pub fn seal_err_reply(self, err: &RelayError) -> Result<[u8; RELAY_ERR_LEN], RelayError> {
        let (code, arg) = wire_err::encode(err);
        let mut pt = [0u8; RELAY_ERR_PLAINTEXT_LEN];
        pt[0..2].copy_from_slice(&code.to_be_bytes());
        pt[2..4].copy_from_slice(&arg.to_be_bytes());
        let (vec, _) = self.seal_msg2(RELAY_ERR, &pt)?;
        vec.try_into().map_err(|_| RelayError::Authentication)
    }
}

// ---------------------------------------------------------------------------
// Stateless XChaCha20-Poly1305 Cookie Protector (`RELAY_CHALLENGE` 0x02)
// ---------------------------------------------------------------------------

struct CookieSecrets {
    current: Zeroizing<[u8; 32]>,
    previous: Option<Zeroizing<[u8; 32]>>,
    rotated_at: MonotonicTime,
}

/// Stateless XChaCha20-Poly1305 flood-cookie issuer and verifier keyed to `source_tag`.
pub struct RelayCookieProtector {
    relay_pk: PublicKey,
    cookie_enc_key: Zeroizing<[u8; 32]>,
    rotation_interval: Duration,
    secrets: Mutex<CookieSecrets>,
}

impl RelayCookieProtector {
    /// Creates a new `RelayCookieProtector` for `relay_kp`.
    #[must_use]
    pub fn new(relay_kp: &RelayKeypair, rotation_interval: Duration, now: MonotonicTime) -> Self {
        let interval = if rotation_interval < COOKIE_ROTATION_MIN {
            COOKIE_ROTATION_INTERVAL
        } else {
            rotation_interval
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *secret);
        Self {
            relay_pk: relay_kp.public_key(),
            cookie_enc_key: Zeroizing::new(*relay_kp.cookie_enc_key()),
            rotation_interval: interval,
            secrets: Mutex::new(CookieSecrets {
                current: secret,
                previous: None,
                rotated_at: now,
            }),
        }
    }

    fn maybe_rotate(&self, now: MonotonicTime, guard: &mut CookieSecrets) {
        let elapsed = now.saturating_duration_since(guard.rotated_at);
        if elapsed < self.rotation_interval {
            return;
        }
        let mut next = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *next);
        if elapsed >= self.rotation_interval.saturating_mul(2) {
            guard.previous = None;
            guard.current = next;
        } else {
            guard.previous = Some(core::mem::replace(&mut guard.current, next));
        }
        guard.rotated_at = now;
    }

    fn cookie_for_secret(
        relay_pk: &PublicKey,
        secret: &[u8; 32],
        source_tag: &[u8; 16],
    ) -> Zeroizing<[u8; COOKIE_LEN]> {
        let mut hasher = blake3::Hasher::new_keyed(secret);
        hasher.update(RELAY_COOKIE_ENC_CONTEXT.as_bytes());
        hasher.update(relay_pk.as_bytes());
        hasher.update(source_tag);
        let hash = hasher.finalize();
        let mut cookie = Zeroizing::new([0u8; COOKIE_LEN]);
        cookie.copy_from_slice(&hash.as_bytes()[..COOKIE_LEN]);
        cookie
    }

    /// Generates a stateless 56-byte XChaCha20-Poly1305 encrypted cookie challenge bound to
    /// `source_tag` and `mac1`.
    pub fn issue_challenge(
        &self,
        source_tag: &[u8; 16],
        mac1: &[u8; MAC_LEN],
        now: MonotonicTime,
    ) -> Result<[u8; CHALLENGE_LEN], RelayError> {
        let cookie = {
            let mut guard = self.secrets.lock();
            self.maybe_rotate(now, &mut guard);
            Self::cookie_for_secret(&self.relay_pk, &guard.current, source_tag)
        };

        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = XChaCha20Poly1305::new_from_slice(&*self.cookie_enc_key)
            .map_err(|_| RelayError::Authentication)?;
        let mut buf = cookie.to_vec();
        cipher
            .encrypt_in_place(XNonce::from_slice(&nonce_bytes), mac1, &mut buf)
            .map_err(|_| RelayError::Authentication)?;

        let mut challenge = [0u8; CHALLENGE_LEN];
        challenge[..24].copy_from_slice(&nonce_bytes);
        challenge[24..].copy_from_slice(&buf);
        Ok(challenge)
    }

    /// Verifies `mac2` bound to `source_tag` against current and previous rotating secrets.
    #[must_use]
    pub fn verify_mac2(
        &self,
        source_tag: &[u8; 16],
        mac2_input: &[u8],
        sent_mac2: &[u8; MAC_LEN],
        now: MonotonicTime,
    ) -> bool {
        let (curr, prev) = {
            let mut guard = self.secrets.lock();
            self.maybe_rotate(now, &mut guard);
            (guard.current.clone(), guard.previous.clone())
        };

        let c_curr = Self::cookie_for_secret(&self.relay_pk, &curr, source_tag);
        if verify_mac2(&c_curr, mac2_input, sent_mac2) {
            return true;
        }
        if let Some(prev_sec) = prev {
            let c_prev = Self::cookie_for_secret(&self.relay_pk, &prev_sec, source_tag);
            if verify_mac2(&c_prev, mac2_input, sent_mac2) {
                return true;
            }
        }
        false
    }
}

/// Client-side XChaCha20-Poly1305 unsealing of a 56-byte `RELAY_CHALLENGE` payload.
pub fn unseal_cookie_challenge(
    relay_pk: &PublicKey,
    mac1: &[u8; MAC_LEN],
    challenge: &[u8; CHALLENGE_LEN],
) -> Result<Zeroizing<[u8; COOKIE_LEN]>, RelayError> {
    let enc_key = Zeroizing::new(derive_cookie_enc_key(relay_pk));
    let cipher =
        XChaCha20Poly1305::new_from_slice(&*enc_key).map_err(|_| RelayError::Authentication)?;
    let nonce = XNonce::from_slice(&challenge[..24]);
    let mut pt = Zeroizing::new(challenge[24..40].to_vec());
    let tag = Tag::from_slice(&challenge[40..56]);
    cipher
        .decrypt_in_place_detached(nonce, mac1, &mut pt, tag)
        .map_err(|_| RelayError::Authentication)?;
    let mut cookie = Zeroizing::new([0u8; COOKIE_LEN]);
    cookie.copy_from_slice(&pt);
    Ok(cookie)
}

// ---------------------------------------------------------------------------
// Wall-Clock Freshness (±30 s) & Bounded 4-Way Set-Associative `RelayReplay`
// ---------------------------------------------------------------------------

/// Verifies `|now_ms - ts_ms| <= clock_skew_ms` (default `±30_000 ms`).
#[inline]
#[must_use]
pub fn check_wall_clock_freshness(now_ms: u64, ts_ms: u64, clock_skew_ms: u64) -> bool {
    now_ms.abs_diff(ts_ms) <= clock_skew_ms
}

#[derive(Clone, Copy)]
struct ReplaySlot {
    tag: [u8; 16],
    expires_at: MonotonicTime,
    occupied: bool,
}

impl Default for ReplaySlot {
    fn default() -> Self {
        Self {
            tag: [0u8; 16],
            expires_at: MonotonicTime::ZERO,
            occupied: false,
        }
    }
}

/// Bounded 4-way set-associative registration replay filter keyed by `e_i` ephemeral key.
pub struct RelayReplay {
    ttl: Duration,
    buckets: Mutex<Vec<[ReplaySlot; SETUP_REPLAY_WAYS]>>,
}

impl RelayReplay {
    /// Creates a new `RelayReplay` filter retaining seen ephemerals for `ttl`.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        let min_ttl = Duration::from_millis(
            SETUP_FRESHNESS_WINDOW_MS
                .saturating_mul(2)
                .saturating_add(MIN_REPLAY_SAFETY_MARGIN_MS),
        );
        let ttl = ttl.max(min_ttl);
        Self {
            ttl,
            buckets: Mutex::new(vec![
                [ReplaySlot::default(); SETUP_REPLAY_WAYS];
                SETUP_REPLAY_BUCKETS
            ]),
        }
    }

    /// Checks and inserts `e_i` at `now`. Returns `false` if replayed or bucket saturated.
    pub fn check_and_insert(&self, e_i: &[u8; 32], now: MonotonicTime) -> bool {
        let hash = blake3::hash(e_i);
        let h_bytes = hash.as_bytes();
        let idx = (usize::from(u16::from_be_bytes([h_bytes[0], h_bytes[1]])))
            & (SETUP_REPLAY_BUCKETS - 1);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&h_bytes[2..18]);

        let expires_at = now.saturating_add(self.ttl);
        let mut buckets = self.buckets.lock();
        let bucket = &mut buckets[idx];

        let mut free_slot: Option<usize> = None;
        for (i, slot) in bucket.iter_mut().enumerate() {
            if slot.occupied && now >= slot.expires_at {
                slot.occupied = false;
            }
            if slot.occupied {
                if bool::from(slot.tag.ct_eq(&tag)) {
                    return false;
                }
            } else if free_slot.is_none() {
                free_slot = Some(i);
            }
        }

        if let Some(i) = free_slot {
            bucket[i] = ReplaySlot {
                tag,
                expires_at,
                occupied: true,
            };
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ikpsk1_single_forward_secret_reply_and_purpose_keys() {
        let relay = RelayKeypair::generate();
        let client = RelayKeypair::generate();
        let psk = PresharedKey::generate();
        let psks = confluence_core::PskStore::new().with_pair(client.public_key(), psk.clone());

        let (init, msg1) =
            RelayNoiseInitiator::build_msg1(&client, &relay.public_key(), &psk, b"hello-reg")
                .unwrap();
        // Missing PSK fails closed.
        assert!(RelayNoiseResponder::open_msg1(&relay, &confluence_core::NoPsk, &msg1).is_err());

        let (resp, pop, e_i, pt) = RelayNoiseResponder::open_msg1(&relay, &psks, &msg1).unwrap();
        assert_eq!(pop.peer_public_key, client.public_key());
        assert_eq!(pop.scope_kid, client.public_key().scope_kid());
        assert_eq!(&*pt, b"hello-reg");
        assert_ne!(e_i, [0u8; 32]);

        let (reply_wire, resp_keys) = resp
            .seal_ok_reply(RegisterOkPayload {
                lease_ttl_ms: 60_000,
                session_token: 0xDEAD_BEEF,
                binding_id: 7,
            })
            .unwrap();
        let (ok_payload, init_keys) = init.open_reply(&reply_wire).unwrap();
        assert_eq!(ok_payload.lease_ttl_ms, 60_000);
        assert_eq!(ok_payload.session_token, 0xDEAD_BEEF);
        assert_eq!(ok_payload.binding_id, 7);
        assert_eq!(&*resp_keys.wake_key, &*init_keys.wake_key);
        assert_eq!(&*resp_keys.unreg_key, &*init_keys.unreg_key);
        assert_eq!(&*resp_keys.ctrl_key, &*init_keys.ctrl_key);

        let nonce = [9u8; 16];
        let mac = compute_stream_activate_mac(&resp_keys.wake_key, &nonce, b"target-a");
        assert!(verify_stream_activate_mac(
            &init_keys.wake_key,
            &nonce,
            b"target-a",
            &mac
        ));
        assert!(!verify_stream_activate_mac(
            &init_keys.wake_key,
            &nonce,
            b"target-b",
            &mac
        ));

        let unreg_mac = compute_deregister_mac(&init_keys.unreg_key, 0xDEAD_BEEF);
        assert!(verify_deregister_mac(
            &resp_keys.unreg_key,
            0xDEAD_BEEF,
            &unreg_mac
        ));
    }

    #[test]
    fn stateless_cookie_bound_to_source_tag_and_replay_filter() {
        let relay = RelayKeypair::generate();
        let protector =
            RelayCookieProtector::new(&relay, Duration::from_secs(120), MonotonicTime::ZERO);

        let tag_a = [1u8; 16];
        let tag_b = [2u8; 16];
        let mac1 = compute_mac1(&relay.public_key(), b"reg-body");
        let challenge = protector
            .issue_challenge(&tag_a, &mac1, MonotonicTime::ZERO)
            .unwrap();
        let cookie = unseal_cookie_challenge(&relay.public_key(), &mac1, &challenge).unwrap();
        let mac2 = compute_mac2(&cookie, b"reg-body-with-mac1");

        assert!(protector.verify_mac2(&tag_a, b"reg-body-with-mac1", &mac2, MonotonicTime::ZERO));
        assert!(!protector.verify_mac2(&tag_b, b"reg-body-with-mac1", &mac2, MonotonicTime::ZERO));

        let replay = RelayReplay::new(Duration::from_secs(61));
        let ephem = [7u8; 32];
        assert!(replay.check_and_insert(&ephem, MonotonicTime::ZERO));
        assert!(!replay.check_and_insert(&ephem, MonotonicTime::from_nanos(1_000)));
        assert!(replay.check_and_insert(&ephem, MonotonicTime::from_nanos(62_000_000_000)));
    }

    #[test]
    fn sp12_cookie_rotation_rejects_stale_secret_after_idle_jump() {
        let relay = RelayKeypair::generate();
        let interval = Duration::from_secs(120);
        let protector = RelayCookieProtector::new(&relay, interval, MonotonicTime::ZERO);

        let tag = [0x33u8; 16];
        let mac1 = compute_mac1(&relay.public_key(), b"reg-body");
        let challenge = protector
            .issue_challenge(&tag, &mac1, MonotonicTime::ZERO)
            .unwrap();
        let cookie = unseal_cookie_challenge(&relay.public_key(), &mac1, &challenge).unwrap();
        let mac2 = compute_mac2(&cookie, b"reg-body-with-mac1");

        // At t = 0: valid.
        assert!(protector.verify_mac2(&tag, b"reg-body-with-mac1", &mac2, MonotonicTime::ZERO));

        // After 1 * rotation_interval: grace period via `previous` still accepts.
        let t1 = MonotonicTime::ZERO.saturating_add(interval);
        assert!(protector.verify_mac2(&tag, b"reg-body-with-mac1", &mac2, t1));

        // Issue a fresh cookie at t1, then jump 3 * rotation_interval without intermediate traffic:
        // stale secret MUST NOT be promoted into `previous`!
        let challenge2 = protector.issue_challenge(&tag, &mac1, t1).unwrap();
        let cookie2 = unseal_cookie_challenge(&relay.public_key(), &mac1, &challenge2).unwrap();
        let mac2_t1 = compute_mac2(&cookie2, b"reg-body-with-mac1");
        assert!(protector.verify_mac2(&tag, b"reg-body-with-mac1", &mac2_t1, t1));

        let t_idle = t1.saturating_add(interval.saturating_mul(3));
        assert!(
            !protector.verify_mac2(&tag, b"reg-body-with-mac1", &mac2_t1, t_idle),
            "cookie issued 3*rotation_interval ago must be rejected after idle period"
        );
        assert!(
            !protector.verify_mac2(&tag, b"reg-body-with-mac1", &mac2, t_idle),
            "older cookie must also be rejected"
        );
    }

    #[test]
    fn sp10_open_reply_non_consuming_survives_forged_packets() {
        let relay = RelayKeypair::generate();
        let client = RelayKeypair::generate();
        let psk = PresharedKey::generate();
        let psks = confluence_core::PskStore::new().with_pair(client.public_key(), psk.clone());

        let (init, msg1) =
            RelayNoiseInitiator::build_msg1(&client, &relay.public_key(), &psk, b"hello").unwrap();
        let (resp, _, _, _) = RelayNoiseResponder::open_msg1(&relay, &psks, &msg1).unwrap();

        // Forged packets fail without consuming `init`.
        assert!(init.open_reply(&[RELAY_REGISTER_OK]).is_err());
        assert!(init.open_reply(&[RELAY_ERR]).is_err());
        let mut forged_ok = [0xAAu8; RELAY_REGISTER_OK_LEN];
        forged_ok[0] = RELAY_REGISTER_OK;
        assert!(init.open_reply(&forged_ok).is_err());

        // Genuine reply still succeeds afterwards!
        let (reply_wire, _) = resp
            .seal_ok_reply(RegisterOkPayload {
                lease_ttl_ms: 30_000,
                session_token: 77,
                binding_id: 9,
            })
            .unwrap();
        let (ok, _) = init.open_reply(&reply_wire).unwrap();
        assert_eq!(ok.session_token, 77);
        assert_eq!(ok.binding_id, 9);
    }
}
