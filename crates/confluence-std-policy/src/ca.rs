//! 93-byte per-verifier derived symmetric BLAKE3 MAC capability tokens (`CapabilityToken`,
//! `TokenIssuer`, `VerifierKey`, `CaAuthorizer`, `CapabilityClaims`).
//!
//! Fits natively within Confluence Core's `CREDENTIAL_MAX = 128` byte credential budget with zero
//! asymmetric signature overhead while implicitly binding `verifier_scope_kid` and
//! `subject_peer_pubkey` inside the MAC transcript and deriving a distinct [`VerifierKey`] per
//! `verifier_scope_kid` so a compromised verifier cannot forge tokens for any other Trust Scope.

use core::fmt;
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, Lease, Revocation, RevocationReceiver, RevocationSender,
    revocation_channel,
};
use confluence_core::constants::MAX_WIRE_LEASE_TTL;
use confluence_core::runtime::{BoxFuture, WallClock};
use confluence_core::{Credential, Plane, PublicKey, ScopeKid, TargetRef, ValidatedName};
use parking_lot::RwLock;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::PolicyError;

/// Exact canonical wire length of a [`CapabilityToken`] in bytes (`<= CREDENTIAL_MAX = 128`).
pub const CAPABILITY_TOKEN_LEN: usize = 93;

/// Byte length of the authenticated header prefix (`token[0..61]`) preceding the 32-byte MAC.
pub const CAPABILITY_TOKEN_HEADER_LEN: usize = 61;

/// Byte length of the trailing BLAKE3 keyed MAC tag (`token[61..93]`).
pub const CAPABILITY_TOKEN_MAC_LEN: usize = 32;

/// Normative capability token wire format version (`0x02`, symmetric BLAKE3 MAC).
pub const CAPABILITY_TOKEN_VERSION: u8 = 0x02;

/// Domain separation prefix for v2 symmetric capability token MAC transcripts.
const MAC_DOMAIN: &[u8; 17] = b"confluence-cap-v2";

/// Length of the stack-allocated MAC transcript (`17 + 8 + 32 + 61 = 118` bytes).
const TRANSCRIPT_LEN: usize = MAC_DOMAIN.len() + 8 + 32 + CAPABILITY_TOKEN_HEADER_LEN;

/// BLAKE3 KDF context for deriving 8-byte issuer key identifiers from the issuer root key.
const ISSUER_KID_CONTEXT: &str = "confluence-cap-v2-issuer";

/// BLAKE3 KDF context for deriving isolated 32-byte per-verifier symmetric MAC keys.
const VERIFIER_KEY_CONTEXT: &str = "confluence-cap-v2-verifier";

/// BLAKE3 KDF context for deriving 16-byte truncated target hashes.
const TARGET_HASH_CONTEXT: &str = "confluence-cap-target-v1";

/// Default wall-clock skew tolerance for `not_before` validation (`30 s`).
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(30);

/// Default maximum permitted token lifetime (`expires_at - not_before`, `1 h`).
pub const DEFAULT_MAX_TOKEN_TTL: Duration = Duration::from_secs(3_600);

/// Default maximum lease TTL granted by [`CaAuthorizer`] (`5 min`).
pub const DEFAULT_CA_MAX_LEASE_TTL: Duration = Duration::from_secs(300);

/// Default bounded capacity of [`CaAuthorizer`]'s live revocation channel (`1024`).
pub const DEFAULT_CA_REVOCATION_CAPACITY: usize = 1024;

/// Default maximum pinned CA issuer keys.
pub const DEFAULT_MAX_ISSUERS: usize = 256;

/// Default maximum revoked CA issuer keys.
pub const DEFAULT_MAX_REVOKED_ISSUERS: usize = 1_024;

/// Default maximum per-peer CRL entries in [`CaAuthorizer`].
pub const DEFAULT_MAX_CRL_ENTRIES: usize = 65_536;

// ---------------------------------------------------------------------------
// Normative Cryptographic Helpers
// ---------------------------------------------------------------------------

/// Derives the 8-byte issuer key identifier for a 32-byte issuer root secret:
/// `BLAKE3_derive_key("confluence-cap-v2-issuer", root_key)[0..8]`.
#[must_use]
pub fn derive_issuer_kid(root_key: &[u8; 32]) -> [u8; 8] {
    let full = blake3::derive_key(ISSUER_KID_CONTEXT, root_key);
    let mut kid = [0u8; 8];
    kid.copy_from_slice(&full[0..8]);
    kid
}

/// Derives the isolated 32-byte per-verifier symmetric MAC key:
/// `BLAKE3_derive_key("confluence-cap-v2-verifier", root_key || verifier_scope_kid)`.
#[must_use]
pub fn derive_verifier_key_bytes(root_key: &[u8; 32], verifier_scope_kid: ScopeKid) -> [u8; 32] {
    let mut material = Zeroizing::new([0u8; 40]);
    material[0..32].copy_from_slice(root_key);
    material[32..40].copy_from_slice(verifier_scope_kid.as_bytes());
    blake3::derive_key(VERIFIER_KEY_CONTEXT, &*material)
}

/// Computes the 16-byte truncated BLAKE3 target binding hash:
/// `BLAKE3_derive_key("confluence-cap-target-v1", target_slice)[0..16]`.
#[must_use]
pub fn compute_target_hash(target_slice: &[u8]) -> [u8; 16] {
    let full = blake3::derive_key(TARGET_HASH_CONTEXT, target_slice);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[0..16]);
    out
}

fn build_mac_transcript(
    verifier_scope_kid: ScopeKid,
    subject_peer: PublicKey,
    header: &[u8; CAPABILITY_TOKEN_HEADER_LEN],
) -> [u8; TRANSCRIPT_LEN] {
    let mut msg = [0u8; TRANSCRIPT_LEN];
    msg[0..17].copy_from_slice(MAC_DOMAIN);
    msg[17..25].copy_from_slice(verifier_scope_kid.as_bytes());
    msg[25..57].copy_from_slice(subject_peer.as_bytes());
    msg[57..118].copy_from_slice(header);
    msg
}

/// Scope-isolated 256-bit symmetric verification key provisioned to one verifier Trust Scope.
///
/// Derived from an offline [`TokenIssuer`] root key and bound exclusively to one verifier's
/// [`ScopeKid`], so compromising one verifier never allows forging tokens for any other scope.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VerifierKey {
    #[zeroize(skip)]
    issuer_kid: [u8; 8],
    key: [u8; 32],
}

impl VerifierKey {
    /// Constructs a [`VerifierKey`] from `(issuer_kid, key)`, rejecting all-zero keys.
    pub fn from_parts(issuer_kid: [u8; 8], key: [u8; 32]) -> Result<Self, PolicyError> {
        let mut owned = Zeroizing::new(key);
        if bool::from(owned.ct_eq(&[0u8; 32])) {
            return Err(PolicyError::InvalidToken(
                "refusing all-zero symmetric verifier key".into(),
            ));
        }
        let vk = Self {
            issuer_kid,
            key: *owned,
        };
        owned.zeroize();
        Ok(vk)
    }

    /// Returns the 8-byte issuer key identifier.
    #[must_use]
    pub const fn issuer_kid(&self) -> [u8; 8] {
        self.issuer_kid
    }

    /// Returns the raw 32-byte verifier MAC key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Constant-time comparison against `other`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.issuer_kid.ct_eq(&other.issuer_kid) & self.key.ct_eq(&other.key))
    }
}

impl PartialEq for VerifierKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for VerifierKey {}

impl fmt::Debug for VerifierKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierKey")
            .field("issuer_kid", &self.issuer_kid)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TokenFlags, CapabilityClaims & CapabilityToken
// ---------------------------------------------------------------------------

/// Capability token permission and target-matching bitflags (byte 1 of wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TokenFlags(u8);

impl TokenFlags {
    /// Bit 0 (`0x01`): allows authorizing Endpoint targets.
    pub const ALLOW_ENDPOINT: u8 = 1 << 0;
    /// Bit 1 (`0x02`): allows authorizing Transit targets.
    pub const ALLOW_TRANSIT: u8 = 1 << 1;
    /// Bit 2 (`0x04`): allows Stream plane targets.
    pub const ALLOW_STREAM: u8 = 1 << 2;
    /// Bit 3 (`0x08`): allows Datagram plane targets.
    pub const ALLOW_DATAGRAM: u8 = 1 << 3;
    /// Bit 4 (`0x10`): wildcard target match (`target_hash` MUST be `[0u8; 16]`).
    pub const TARGET_IS_WILDCARD: u8 = 1 << 4;
    /// Bit 5 (`0x20`): prefix transit match (Transits only; mutually exclusive with wildcard).
    pub const TARGET_IS_PREFIX: u8 = 1 << 5;
    /// Mask of all defined v1 flag bits (`0x3F`); bits 6 and 7 are reserved and must be `0`.
    pub const KNOWN_MASK: u8 = 0x3F;

    /// Parses raw wire flag bits fail-closed, rejecting reserved bits (`6..=7`), conflicting
    /// `TARGET_IS_WILDCARD && TARGET_IS_PREFIX`, zero target-kind bits, and zero plane bits.
    pub const fn from_bits(bits: u8) -> Result<Self, &'static str> {
        if (bits & !Self::KNOWN_MASK) != 0 {
            return Err("reserved capability token flag bits set");
        }
        if (bits & Self::TARGET_IS_WILDCARD) != 0 && (bits & Self::TARGET_IS_PREFIX) != 0 {
            return Err("target_is_wildcard and target_is_prefix are mutually exclusive");
        }
        if (bits & (Self::ALLOW_ENDPOINT | Self::ALLOW_TRANSIT)) == 0 {
            return Err("at least one of allow_endpoint or allow_transit must be set");
        }
        if (bits & (Self::ALLOW_STREAM | Self::ALLOW_DATAGRAM)) == 0 {
            return Err("at least one of allow_stream or allow_datagram must be set");
        }
        if (bits & Self::TARGET_IS_PREFIX) != 0 && (bits & Self::ALLOW_TRANSIT) == 0 {
            return Err("target_is_prefix requires allow_transit");
        }
        Ok(Self(bits))
    }

    /// Creates empty [`TokenFlags`] (`0x00`).
    ///
    /// Note: empty flags are rejected by [`Self::from_bits`] until at least one kind bit and one
    /// plane bit are set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Sets `ALLOW_ENDPOINT` (bit 0).
    #[must_use]
    pub const fn with_endpoint(self) -> Self {
        Self(self.0 | Self::ALLOW_ENDPOINT)
    }

    /// Sets `ALLOW_TRANSIT` (bit 1).
    #[must_use]
    pub const fn with_transit(self) -> Self {
        Self(self.0 | Self::ALLOW_TRANSIT)
    }

    /// Sets `ALLOW_STREAM` (bit 2).
    #[must_use]
    pub const fn with_stream(self) -> Self {
        Self(self.0 | Self::ALLOW_STREAM)
    }

    /// Sets `ALLOW_DATAGRAM` (bit 3).
    #[must_use]
    pub const fn with_datagram(self) -> Self {
        Self(self.0 | Self::ALLOW_DATAGRAM)
    }

    /// Returns the raw wire flag byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if `ALLOW_ENDPOINT` (bit 0) is set.
    #[must_use]
    pub const fn allow_endpoint(self) -> bool {
        (self.0 & Self::ALLOW_ENDPOINT) != 0
    }

    /// Returns `true` if `ALLOW_TRANSIT` (bit 1) is set.
    #[must_use]
    pub const fn allow_transit(self) -> bool {
        (self.0 & Self::ALLOW_TRANSIT) != 0
    }

    /// Returns `true` if `ALLOW_STREAM` (bit 2) is set.
    #[must_use]
    pub const fn allow_stream(self) -> bool {
        (self.0 & Self::ALLOW_STREAM) != 0
    }

    /// Returns `true` if `ALLOW_DATAGRAM` (bit 3) is set.
    #[must_use]
    pub const fn allow_datagram(self) -> bool {
        (self.0 & Self::ALLOW_DATAGRAM) != 0
    }

    /// Returns `true` if `TARGET_IS_WILDCARD` (bit 4) is set.
    #[must_use]
    pub const fn target_is_wildcard(self) -> bool {
        (self.0 & Self::TARGET_IS_WILDCARD) != 0
    }

    /// Returns `true` if `TARGET_IS_PREFIX` (bit 5) is set.
    #[must_use]
    pub const fn target_is_prefix(self) -> bool {
        (self.0 & Self::TARGET_IS_PREFIX) != 0
    }
}

/// Verified application claims extracted from a [`CapabilityToken`] and inserted into
/// [`Lease::extensions`] by [`CaAuthorizer`].
///
/// Endpoint and Transit handlers read live updated claims across Core in-band renewals via
/// `SessionAuth::context::<CapabilityClaims>()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct CapabilityClaims {
    /// Authenticated originator public key bound into the token transcript.
    pub subject: PublicKey,
    /// 8-byte issuer CA key identifier.
    pub issuer_kid: [u8; 8],
    /// Monotonic per-peer token serial number.
    pub serial: u64,
    /// Application RBAC role identifier.
    pub role_id: u32,
    /// Application tenant/organization identifier.
    pub tenant_id: u32,
    /// QoS tier profile selector for `QosAuthorizer`.
    pub qos_profile: u16,
    /// Exclusive token expiration timestamp (Unix epoch seconds).
    pub expires_at: u64,
}

/// Convenience alias for [`CapabilityClaims`].
pub type VerifiedClaims = CapabilityClaims;

/// Canonical 93-byte symmetric BLAKE3 MAC capability token fitting natively inside Confluence
/// Setup & Renewal frames (`<= CREDENTIAL_MAX`).
///
/// Layout: `version(1) | flags(1) | prefix_len(1) | serial(8) | not_before(8) | expires_at(8) |
/// target_hash(16) | role_id(4) | tenant_id(4) | qos_profile(2) | issuer_kid(8) | mac(32)`.
///
/// Redacts its cryptographic MAC in `Debug` and zeroizes sensitive bytes on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CapabilityToken {
    /// Wire format version (must be [`CAPABILITY_TOKEN_VERSION`] = `0x02`).
    pub version: u8,
    /// Raw permission & target flags byte (validated via [`TokenFlags`]).
    flags_raw: u8,
    /// Exact UTF-8 prefix byte length when `TARGET_IS_PREFIX` is set (`0` otherwise).
    pub prefix_len: u8,
    /// Monotonic per-peer serial number for CRL revocation.
    pub serial: u64,
    /// Inclusive validity start timestamp (Unix epoch seconds).
    pub not_before: u64,
    /// Exclusive validity end timestamp (Unix epoch seconds).
    pub expires_at: u64,
    /// Truncated 16-byte BLAKE3 target binding hash (`[0u8; 16]` for wildcard tokens).
    pub target_hash: [u8; 16],
    /// Application RBAC role identifier.
    pub role_id: u32,
    /// Application tenant/organization identifier.
    pub tenant_id: u32,
    /// QoS tier profile selector.
    pub qos_profile: u16,
    /// 8-byte issuer key identifier.
    pub issuer_kid: [u8; 8],
    /// 32-byte BLAKE3 keyed MAC over the implicit scope+peer+header transcript.
    pub mac: [u8; CAPABILITY_TOKEN_MAC_LEN],
}

impl CapabilityToken {
    /// Returns the validated [`TokenFlags`] for this token.
    #[must_use]
    pub const fn flags(&self) -> TokenFlags {
        TokenFlags(self.flags_raw)
    }

    /// Extracts the [`CapabilityClaims`] view of this token's fields for `subject`.
    #[must_use]
    pub const fn claims(&self, subject: PublicKey) -> CapabilityClaims {
        CapabilityClaims {
            subject,
            issuer_kid: self.issuer_kid,
            serial: self.serial,
            role_id: self.role_id,
            tenant_id: self.tenant_id,
            qos_profile: self.qos_profile,
            expires_at: self.expires_at,
        }
    }

    /// Encodes the 61-byte unsigned header (`token[0..61]`) in canonical big-endian wire order.
    #[must_use]
    pub fn encode_header(&self) -> [u8; CAPABILITY_TOKEN_HEADER_LEN] {
        let mut hdr = [0u8; CAPABILITY_TOKEN_HEADER_LEN];
        hdr[0] = self.version;
        hdr[1] = self.flags_raw;
        hdr[2] = self.prefix_len;
        hdr[3..11].copy_from_slice(&self.serial.to_be_bytes());
        hdr[11..19].copy_from_slice(&self.not_before.to_be_bytes());
        hdr[19..27].copy_from_slice(&self.expires_at.to_be_bytes());
        hdr[27..43].copy_from_slice(&self.target_hash);
        hdr[43..47].copy_from_slice(&self.role_id.to_be_bytes());
        hdr[47..51].copy_from_slice(&self.tenant_id.to_be_bytes());
        hdr[51..53].copy_from_slice(&self.qos_profile.to_be_bytes());
        hdr[53..61].copy_from_slice(&self.issuer_kid);
        hdr
    }

    /// Encodes this token into its exact 93-byte canonical big-endian wire representation.
    #[must_use]
    pub fn encode(&self) -> [u8; CAPABILITY_TOKEN_LEN] {
        let mut out = [0u8; CAPABILITY_TOKEN_LEN];
        out[0..CAPABILITY_TOKEN_HEADER_LEN].copy_from_slice(&self.encode_header());
        out[CAPABILITY_TOKEN_HEADER_LEN..CAPABILITY_TOKEN_LEN].copy_from_slice(&self.mac);
        out
    }

    /// Decodes and structurally validates a 93-byte canonical capability token.
    ///
    /// Structural decoding does NOT verify the BLAKE3 MAC, wall clock, or CRL; use
    /// [`CaAuthorizer`] to perform cryptographic and policy verification.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() != CAPABILITY_TOKEN_LEN {
            return Err(PolicyError::InvalidToken(
                "capability token must be exactly 93 bytes".into(),
            ));
        }

        let version = bytes[0];
        if version != CAPABILITY_TOKEN_VERSION {
            return Err(PolicyError::InvalidToken(
                "unsupported capability token version".into(),
            ));
        }

        let flags =
            TokenFlags::from_bits(bytes[1]).map_err(|msg| PolicyError::InvalidToken(msg.into()))?;

        let prefix_len = bytes[2];
        if flags.target_is_prefix() {
            if prefix_len == 0 {
                return Err(PolicyError::InvalidToken(
                    "prefix token must have non-zero prefix_len".into(),
                ));
            }
            if flags.allow_endpoint() {
                return Err(PolicyError::InvalidToken(
                    "target_is_prefix cannot allow endpoint targets".into(),
                ));
            }
        } else if prefix_len != 0 {
            return Err(PolicyError::InvalidToken(
                "non-prefix token must have zero prefix_len".into(),
            ));
        }

        let mut serial_b = [0u8; 8];
        serial_b.copy_from_slice(&bytes[3..11]);
        let serial = u64::from_be_bytes(serial_b);

        let mut nbf_b = [0u8; 8];
        nbf_b.copy_from_slice(&bytes[11..19]);
        let not_before = u64::from_be_bytes(nbf_b);

        let mut exp_b = [0u8; 8];
        exp_b.copy_from_slice(&bytes[19..27]);
        let expires_at = u64::from_be_bytes(exp_b);

        if expires_at <= not_before {
            return Err(PolicyError::InvalidToken(
                "expires_at must be strictly greater than not_before".into(),
            ));
        }

        let mut target_hash = [0u8; 16];
        target_hash.copy_from_slice(&bytes[27..43]);
        if flags.target_is_wildcard() && !bool::from(target_hash.ct_eq(&[0u8; 16])) {
            return Err(PolicyError::InvalidToken(
                "wildcard token must have zeroed target_hash".into(),
            ));
        }

        let mut role_b = [0u8; 4];
        role_b.copy_from_slice(&bytes[43..47]);
        let role_id = u32::from_be_bytes(role_b);

        let mut tenant_b = [0u8; 4];
        tenant_b.copy_from_slice(&bytes[47..51]);
        let tenant_id = u32::from_be_bytes(tenant_b);

        let mut qos_b = [0u8; 2];
        qos_b.copy_from_slice(&bytes[51..53]);
        let qos_profile = u16::from_be_bytes(qos_b);

        let mut issuer_kid = [0u8; 8];
        issuer_kid.copy_from_slice(&bytes[53..61]);

        let mut mac = [0u8; CAPABILITY_TOKEN_MAC_LEN];
        mac.copy_from_slice(&bytes[61..CAPABILITY_TOKEN_LEN]);

        Ok(Self {
            version,
            flags_raw: flags.bits(),
            prefix_len,
            serial,
            not_before,
            expires_at,
            target_hash,
            role_id,
            tenant_id,
            qos_profile,
            issuer_kid,
            mac,
        })
    }

    /// Wraps this encoded 93-byte token into a Confluence Core [`Credential`].
    pub fn to_credential(&self) -> Result<Credential, PolicyError> {
        let raw = Zeroizing::new(self.encode());
        Credential::from_slice(&raw[..])
            .map_err(|_| PolicyError::InvalidCredential("encoded token exceeded 128 bytes".into()))
    }
}

impl fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityToken")
            .field("version", &self.version)
            .field("flags", &self.flags())
            .field("prefix_len", &self.prefix_len)
            .field("serial", &self.serial)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("role_id", &self.role_id)
            .field("tenant_id", &self.tenant_id)
            .field("qos_profile", &self.qos_profile)
            .field("issuer_kid", &self.issuer_kid)
            .field("mac", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Standalone TokenIssuer
// ---------------------------------------------------------------------------

/// Target binding selector supplied to [`TokenIssuer::issue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTarget<'a> {
    /// Exact Endpoint target name (`target_hash = H(name)`).
    Endpoint(&'a str),
    /// Exact Transit target name (`target_hash = H(name)`).
    TransitExact(&'a str),
    /// Prefix Transit target (`target_is_prefix = 1`, `prefix_len = prefix.len()`, `target_hash = H(prefix)`).
    TransitPrefix(&'a str),
    /// Wildcard target (`target_is_wildcard = 1`, `target_hash = [0u8; 16]`).
    Wildcard,
}

/// Parameters describing a capability token to be minted by [`TokenIssuer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenSpec<'a> {
    /// 8-byte [`ScopeKid`] of the verifier Trust Scope that will accept this token.
    pub verifier_scope_kid: ScopeKid,
    /// 32-byte static X25519 public key of the subject originator peer `A`.
    pub subject_peer: PublicKey,
    /// Target binding (exact endpoint, exact transit, prefix transit, or wildcard).
    pub target: TokenTarget<'a>,
    /// Grants `ALLOW_ENDPOINT` flag (bit 0).
    pub allow_endpoint: bool,
    /// Grants `ALLOW_TRANSIT` flag (bit 1).
    pub allow_transit: bool,
    /// Grants `ALLOW_STREAM` flag (bit 2).
    pub allow_stream: bool,
    /// Grants `ALLOW_DATAGRAM` flag (bit 3).
    pub allow_datagram: bool,
    /// Monotonic per-peer serial number.
    pub serial: u64,
    /// Inclusive validity start timestamp (Unix epoch seconds).
    pub not_before: u64,
    /// Exclusive validity end timestamp (Unix epoch seconds).
    pub expires_at: u64,
    /// Application RBAC role identifier.
    pub role_id: u32,
    /// Application tenant/organization identifier.
    pub tenant_id: u32,
    /// QoS profile tier selector.
    pub qos_profile: u16,
}

impl<'a> TokenSpec<'a> {
    /// Creates a token specification bound to one exact Endpoint on `plane`.
    #[must_use]
    pub const fn endpoint(
        verifier_scope_kid: ScopeKid,
        subject_peer: PublicKey,
        name: &'a str,
        plane: Plane,
        serial: u64,
        not_before: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            verifier_scope_kid,
            subject_peer,
            target: TokenTarget::Endpoint(name),
            allow_endpoint: true,
            allow_transit: false,
            allow_stream: matches!(plane, Plane::Stream),
            allow_datagram: matches!(plane, Plane::Datagram),
            serial,
            not_before,
            expires_at,
            role_id: 0,
            tenant_id: 0,
            qos_profile: 0,
        }
    }

    /// Creates a token specification bound to one exact Transit on `plane`.
    #[must_use]
    pub const fn transit(
        verifier_scope_kid: ScopeKid,
        subject_peer: PublicKey,
        name: &'a str,
        plane: Plane,
        serial: u64,
        not_before: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            verifier_scope_kid,
            subject_peer,
            target: TokenTarget::TransitExact(name),
            allow_endpoint: false,
            allow_transit: true,
            allow_stream: matches!(plane, Plane::Stream),
            allow_datagram: matches!(plane, Plane::Datagram),
            serial,
            not_before,
            expires_at,
            role_id: 0,
            tenant_id: 0,
            qos_profile: 0,
        }
    }

    /// Creates a token specification bound to a Transit prefix on `plane`.
    #[must_use]
    pub const fn transit_prefix(
        verifier_scope_kid: ScopeKid,
        subject_peer: PublicKey,
        prefix: &'a str,
        plane: Plane,
        serial: u64,
        not_before: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            verifier_scope_kid,
            subject_peer,
            target: TokenTarget::TransitPrefix(prefix),
            allow_endpoint: false,
            allow_transit: true,
            allow_stream: matches!(plane, Plane::Stream),
            allow_datagram: matches!(plane, Plane::Datagram),
            serial,
            not_before,
            expires_at,
            role_id: 0,
            tenant_id: 0,
            qos_profile: 0,
        }
    }

    /// Creates a wildcard token specification using endpoint/transit/plane bits from `flags`.
    #[must_use]
    pub const fn wildcard(
        verifier_scope_kid: ScopeKid,
        subject_peer: PublicKey,
        flags: TokenFlags,
        serial: u64,
        not_before: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            verifier_scope_kid,
            subject_peer,
            target: TokenTarget::Wildcard,
            allow_endpoint: flags.allow_endpoint(),
            allow_transit: flags.allow_transit(),
            allow_stream: flags.allow_stream(),
            allow_datagram: flags.allow_datagram(),
            serial,
            not_before,
            expires_at,
            role_id: 0,
            tenant_id: 0,
            qos_profile: 0,
        }
    }

    /// Sets the application RBAC `role_id`.
    #[must_use]
    pub const fn with_role(mut self, role_id: u32) -> Self {
        self.role_id = role_id;
        self
    }

    /// Sets the application `tenant_id`.
    #[must_use]
    pub const fn with_tenant(mut self, tenant_id: u32) -> Self {
        self.tenant_id = tenant_id;
        self
    }

    /// Sets the `qos_profile` tier selector.
    #[must_use]
    pub const fn with_qos_profile(mut self, qos_profile: u16) -> Self {
        self.qos_profile = qos_profile;
        self
    }

    /// Explicitly configures allowed Stream and Datagram plane flags.
    #[must_use]
    pub const fn with_planes(mut self, allow_stream: bool, allow_datagram: bool) -> Self {
        self.allow_stream = allow_stream;
        self.allow_datagram = allow_datagram;
        self
    }
}

/// Out-of-core symmetric capability token issuer wrapping a zeroizing 256-bit root key.
///
/// Derives an isolated [`VerifierKey`] for each verifier [`ScopeKid`] so verifier nodes only hold
/// their own scope-specific key and cannot forge tokens targeting any other Trust Scope.
/// Includes a built-in monotonic serial generator (`allocate_serial()` / `issue_next()`).
pub struct TokenIssuer {
    root_key: Zeroizing<[u8; 32]>,
    issuer_kid: [u8; 8],
    next_serial: AtomicU64,
}

impl TokenIssuer {
    /// Generates a fresh random non-zero 256-bit issuer root key from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut root = [0u8; 32];
        loop {
            OsRng.fill_bytes(&mut root);
            if !bool::from(root.ct_eq(&[0u8; 32])) {
                let issuer_kid = derive_issuer_kid(&root);
                return Self {
                    root_key: Zeroizing::new(root),
                    issuer_kid,
                    next_serial: AtomicU64::new(1),
                };
            }
        }
    }

    /// Constructs a `TokenIssuer` from a 32-byte raw root secret, rejecting all-zero keys and
    /// zeroizing the local copy.
    pub fn from_root_bytes(seed: [u8; 32]) -> Result<Self, PolicyError> {
        let mut owned = Zeroizing::new(seed);
        if bool::from(owned.ct_eq(&[0u8; 32])) {
            return Err(PolicyError::InvalidConfig(
                "refusing all-zero issuer root key".into(),
            ));
        }
        let issuer_kid = derive_issuer_kid(&owned);
        let root_key = Zeroizing::new(*owned);
        owned.zeroize();
        Ok(Self {
            root_key,
            issuer_kid,
            next_serial: AtomicU64::new(1),
        })
    }

    /// Derives the isolated [`VerifierKey`] provisioned to the verifier identified by
    /// `verifier_scope_kid`.
    #[must_use]
    pub fn derive_verifier_key(&self, verifier_scope_kid: ScopeKid) -> VerifierKey {
        let key = derive_verifier_key_bytes(&self.root_key, verifier_scope_kid);
        VerifierKey {
            issuer_kid: self.issuer_kid,
            key,
        }
    }

    /// Returns the derived 8-byte issuer key identifier.
    #[must_use]
    pub const fn issuer_kid(&self) -> [u8; 8] {
        self.issuer_kid
    }

    /// Allocates and returns the next monotonic non-zero serial number (`1, 2, ...`).
    pub fn allocate_serial(&self) -> u64 {
        loop {
            let s = self.next_serial.fetch_add(1, Ordering::Relaxed);
            if s != 0 {
                return s;
            }
        }
    }

    /// Mints and authenticates a canonical 93-byte [`CapabilityToken`] matching `spec`.
    pub fn issue(&self, spec: &TokenSpec<'_>) -> Result<CapabilityToken, PolicyError> {
        if spec.expires_at <= spec.not_before {
            return Err(PolicyError::InvalidToken(
                "expires_at must be strictly greater than not_before".into(),
            ));
        }

        let mut flag_bits: u8 = 0;
        if spec.allow_endpoint {
            flag_bits |= TokenFlags::ALLOW_ENDPOINT;
        }
        if spec.allow_transit {
            flag_bits |= TokenFlags::ALLOW_TRANSIT;
        }
        if spec.allow_stream {
            flag_bits |= TokenFlags::ALLOW_STREAM;
        }
        if spec.allow_datagram {
            flag_bits |= TokenFlags::ALLOW_DATAGRAM;
        }

        let (prefix_len, target_hash) = match spec.target {
            TokenTarget::Endpoint(name) => {
                ValidatedName::validate_str(name).map_err(|_| {
                    PolicyError::InvalidToken("endpoint target name must be 1..=255 bytes".into())
                })?;
                (0u8, compute_target_hash(name.as_bytes()))
            }
            TokenTarget::TransitExact(name) => {
                ValidatedName::validate_str(name).map_err(|_| {
                    PolicyError::InvalidToken("transit target name must be 1..=255 bytes".into())
                })?;
                (0u8, compute_target_hash(name.as_bytes()))
            }
            TokenTarget::TransitPrefix(prefix) => {
                ValidatedName::validate_str(prefix).map_err(|_| {
                    PolicyError::InvalidToken("transit prefix must be 1..=255 bytes".into())
                })?;
                if spec.allow_endpoint {
                    return Err(PolicyError::InvalidToken(
                        "target_is_prefix is only valid for Transit targets".into(),
                    ));
                }
                let plen = u8::try_from(prefix.len()).map_err(|_| {
                    PolicyError::InvalidToken("transit prefix exceeds 255 bytes".into())
                })?;
                flag_bits |= TokenFlags::TARGET_IS_PREFIX;
                (plen, compute_target_hash(prefix.as_bytes()))
            }
            TokenTarget::Wildcard => {
                flag_bits |= TokenFlags::TARGET_IS_WILDCARD;
                (0u8, [0u8; 16])
            }
        };

        let flags = TokenFlags::from_bits(flag_bits)
            .map_err(|msg| PolicyError::InvalidToken(msg.into()))?;

        let mut token = CapabilityToken {
            version: CAPABILITY_TOKEN_VERSION,
            flags_raw: flags.bits(),
            prefix_len,
            serial: spec.serial,
            not_before: spec.not_before,
            expires_at: spec.expires_at,
            target_hash,
            role_id: spec.role_id,
            tenant_id: spec.tenant_id,
            qos_profile: spec.qos_profile,
            issuer_kid: self.issuer_kid,
            mac: [0u8; CAPABILITY_TOKEN_MAC_LEN],
        };

        let header = token.encode_header();
        let transcript =
            build_mac_transcript(spec.verifier_scope_kid, spec.subject_peer, &header);
        let verifier_key = self.derive_verifier_key(spec.verifier_scope_kid);
        token.mac = *blake3::keyed_hash(verifier_key.as_bytes(), &transcript).as_bytes();

        Ok(token)
    }

    /// Mints a [`CapabilityToken`] using an automatically allocated monotonic serial number.
    pub fn issue_next(&self, mut spec: TokenSpec<'_>) -> Result<CapabilityToken, PolicyError> {
        spec.serial = self.allocate_serial();
        self.issue(&spec)
    }

    /// Mints a [`CapabilityToken`] and encodes it directly into a Confluence Core [`Credential`].
    pub fn issue_credential(&self, spec: &TokenSpec<'_>) -> Result<Credential, PolicyError> {
        self.issue(spec)?.to_credential()
    }
}

impl fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("issuer_kid", &self.issuer_kid)
            .field("root_key", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// CaAuthorizer (Symmetric Per-Verifier MAC + Multi-Issuer Rotation + CRL + Live Revocations)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrlWatermark {
    /// Rejects any token with `serial <= watermark`.
    UpTo(u64),
    /// Rejects every token from this peer regardless of serial.
    AllRevoked,
}

struct CaState {
    issuers: HashMap<[u8; 8], VerifierKey>,
    revoked_issuers: HashSet<[u8; 8]>,
    peer_crl: HashMap<PublicKey, CrlWatermark>,
}

/// Fail-closed symmetric BLAKE3 MAC capability token [`Authorizer`] bound to a specific
/// `(scope_pk, scope_kid)`.
///
/// Enforces:
/// - Canonical 93-byte decoding & fail-closed 6-flag / `prefix_len` validation,
/// - Constant-time per-verifier 256-bit BLAKE3 keyed MAC verification over the implicit
///   `scope_kid + subject_peer + header` transcript,
/// - `not_before`, `expires_at`, `max_token_ttl`, and `clock_skew` against injected [`WallClock`],
/// - Multi-issuer key rotation keyed by `issuer_kid` and revoked `issuer_kid` blocklist,
/// - Monotonic per-peer `serial` high-watermark CRL (rejecting `serial <= watermark`),
/// - Live [`Revocation`] broadcasting via `revocation_channel(1024)` (compatible with
///   [`confluence_core::ScopeInstance::add_revocation_stream`]), and
/// - Typed [`CapabilityClaims`] injection into [`Lease::extensions`].
pub struct CaAuthorizer {
    scope_public_key: PublicKey,
    scope_kid: ScopeKid,
    wall_clock: Arc<dyn WallClock>,
    clock_skew: Duration,
    max_token_ttl: Duration,
    max_lease_ttl: Duration,
    max_issuers: usize,
    max_revoked_issuers: usize,
    max_crl_entries: usize,
    state: RwLock<CaState>,
    revocations: RevocationSender,
}

impl CaAuthorizer {
    /// Creates a fail-closed `CaAuthorizer` bound to `(scope_public_key, scope_kid)` using `wall_clock`.
    #[must_use]
    pub fn new(
        scope_public_key: PublicKey,
        scope_kid: ScopeKid,
        wall_clock: Arc<dyn WallClock>,
    ) -> Self {
        let (revocations, _rx) = revocation_channel(DEFAULT_CA_REVOCATION_CAPACITY);
        Self {
            scope_public_key,
            scope_kid,
            wall_clock,
            clock_skew: DEFAULT_CLOCK_SKEW,
            max_token_ttl: DEFAULT_MAX_TOKEN_TTL,
            max_lease_ttl: DEFAULT_CA_MAX_LEASE_TTL,
            max_issuers: DEFAULT_MAX_ISSUERS,
            max_revoked_issuers: DEFAULT_MAX_REVOKED_ISSUERS,
            max_crl_entries: DEFAULT_MAX_CRL_ENTRIES,
            state: RwLock::new(CaState {
                issuers: HashMap::new(),
                revoked_issuers: HashSet::new(),
                peer_crl: HashMap::new(),
            }),
            revocations,
        }
    }

    /// Creates a fail-closed `CaAuthorizer` deriving `ScopeKid` directly from `scope_public_key`.
    #[must_use]
    pub fn for_scope_key(scope_public_key: PublicKey, wall_clock: Arc<dyn WallClock>) -> Self {
        Self::new(scope_public_key, scope_public_key.scope_kid(), wall_clock)
    }

    /// Pins a trusted per-verifier symmetric [`VerifierKey`] during builder setup.
    pub fn with_issuer(self, key: VerifierKey) -> Result<Self, PolicyError> {
        self.add_issuer(key)?;
        Ok(self)
    }

    /// Sets the wall-clock skew tolerance for `not_before` (`now + skew >= not_before`).
    #[must_use]
    pub const fn with_clock_skew(mut self, skew: Duration) -> Self {
        self.clock_skew = skew;
        self
    }

    /// Sets the maximum allowed token lifetime (`expires_at - not_before`).
    #[must_use]
    pub const fn with_max_token_ttl(mut self, ttl: Duration) -> Self {
        self.max_token_ttl = ttl;
        self
    }

    /// Sets the maximum granted lease TTL (clamped to `<= MAX_WIRE_LEASE_TTL`).
    #[must_use]
    pub fn with_max_lease_ttl(mut self, ttl: Duration) -> Self {
        self.max_lease_ttl = ttl.min(MAX_WIRE_LEASE_TTL);
        self
    }

    /// Configures the bounded live revocation channel capacity (clamped to `>= 1`).
    #[must_use]
    pub fn with_revocation_capacity(mut self, capacity: usize) -> Self {
        let (revocations, _rx) = revocation_channel(capacity.max(1));
        self.revocations = revocations;
        self
    }

    /// Configures the upper bound on simultaneously pinned CA verifying keys (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_issuers(mut self, max_issuers: usize) -> Self {
        let current = self.state.read().issuers.len();
        self.max_issuers = max_issuers.max(current).max(1);
        self
    }

    /// Configures the upper bound on revoked CA issuer tombstones (clamped so every already-pinned
    /// issuer retains a reserved revocation slot).
    #[must_use]
    pub fn with_max_revoked_issuers(mut self, max_revoked_issuers: usize) -> Self {
        let min_reserved = {
            let st = self.state.read();
            st.issuers.len().saturating_add(st.revoked_issuers.len())
        };
        self.max_revoked_issuers = max_revoked_issuers.max(min_reserved).max(1);
        self
    }

    /// Returns the bound verifier [`PublicKey`].
    #[must_use]
    pub const fn scope_public_key(&self) -> PublicKey {
        self.scope_public_key
    }

    /// Returns the bound verifier [`ScopeKid`].
    #[must_use]
    pub const fn scope_kid(&self) -> ScopeKid {
        self.scope_kid
    }

    /// Pins a trusted per-verifier symmetric [`VerifierKey`] at runtime (supports zero-downtime
    /// issuer rotation), returning its 8-byte `issuer_kid`.
    ///
    /// Rejects all-zero keys and previously revoked `issuer_kid`s.
    pub fn add_issuer(&self, key: VerifierKey) -> Result<[u8; 8], PolicyError> {
        if bool::from(key.as_bytes().ct_eq(&[0u8; 32])) {
            return Err(PolicyError::InvalidToken(
                "refusing all-zero symmetric verifier key".into(),
            ));
        }
        let kid = key.issuer_kid();
        let mut st = self.state.write();
        if st.revoked_issuers.contains(&kid) {
            return Err(PolicyError::InvalidConfig(
                "issuer key identifier is revoked".into(),
            ));
        }
        if !st.issuers.contains_key(&kid) {
            if st.issuers.len() >= self.max_issuers {
                return Err(PolicyError::InvalidConfig(
                    "pinned CA issuer table capacity exceeded".into(),
                ));
            }
            if st.revoked_issuers.len().saturating_add(st.issuers.len()) >= self.max_revoked_issuers
            {
                return Err(PolicyError::InvalidConfig(
                    "revoked issuer set capacity exhausted; cannot reserve revocation slot".into(),
                ));
            }
        }
        st.issuers.insert(kid, key);
        Ok(kid)
    }

    /// Retires a pinned CA key cleanly without marking it revoked (useful after key rotation
    /// once old tokens have naturally expired).
    pub fn remove_issuer(&self, issuer_kid: [u8; 8]) -> bool {
        self.state.write().issuers.remove(&issuer_kid).is_some()
    }

    /// Permanently revokes `issuer_kid`, atomically removing it from the active issuer map and
    /// recording its tombstone before broadcasting [`Revocation::All`].
    pub fn revoke_issuer(&self, issuer_kid: [u8; 8]) -> Result<(), PolicyError> {
        {
            let mut st = self.state.write();
            if !st.revoked_issuers.contains(&issuer_kid) {
                let is_pinned = st.issuers.contains_key(&issuer_kid);
                let remaining_pinned = st.issuers.len().saturating_sub(usize::from(is_pinned));
                let required = st
                    .revoked_issuers
                    .len()
                    .saturating_add(1)
                    .saturating_add(remaining_pinned);
                if required > self.max_revoked_issuers {
                    return Err(PolicyError::InvalidConfig(
                        "revoked issuer set capacity exceeded".into(),
                    ));
                }
            }
            st.issuers.remove(&issuer_kid);
            st.revoked_issuers.insert(issuer_kid);
        }
        self.revocations.send(Revocation::All);
        Ok(())
    }

    /// Advances the monotonic per-peer serial high-watermark CRL so all tokens with
    /// `serial <= watermark_serial` are rejected, and broadcasts [`Revocation::Peer`].
    pub fn revoke_peer_serial(
        &self,
        peer: PublicKey,
        watermark_serial: u64,
    ) -> Result<(), PolicyError> {
        {
            let mut st = self.state.write();
            if !st.peer_crl.contains_key(&peer) && st.peer_crl.len() >= self.max_crl_entries {
                return Err(PolicyError::InvalidConfig(
                    "per-peer CRL table capacity exceeded".into(),
                ));
            }
            let updated = match st.peer_crl.get(&peer).copied() {
                Some(CrlWatermark::AllRevoked) => CrlWatermark::AllRevoked,
                Some(CrlWatermark::UpTo(prev)) => CrlWatermark::UpTo(prev.max(watermark_serial)),
                None => CrlWatermark::UpTo(watermark_serial),
            };
            st.peer_crl.insert(peer, updated);
        }
        self.revocations.send(Revocation::Peer(peer));
        Ok(())
    }

    /// Revokes every token (all serials) for `peer` and broadcasts [`Revocation::Peer`].
    pub fn revoke_peer(&self, peer: PublicKey) -> Result<(), PolicyError> {
        {
            let mut st = self.state.write();
            if !st.peer_crl.contains_key(&peer) && st.peer_crl.len() >= self.max_crl_entries {
                return Err(PolicyError::InvalidConfig(
                    "per-peer CRL table capacity exceeded".into(),
                ));
            }
            st.peer_crl.insert(peer, CrlWatermark::AllRevoked);
        }
        self.revocations.send(Revocation::Peer(peer));
        Ok(())
    }

    /// Returns a reference to the underlying live [`RevocationSender`].
    #[must_use]
    pub fn revocation_sender(&self) -> &RevocationSender {
        &self.revocations
    }

    /// Subscribes a new [`RevocationReceiver`] compatible with
    /// [`confluence_core::ScopeInstance::add_revocation_stream`].
    #[must_use]
    pub fn revocation_stream(&self) -> RevocationReceiver {
        self.revocations.subscribe()
    }

    fn check_wall_clock(&self, not_before: u64, expires_at: u64) -> Result<Duration, AuthDenied> {
        let now_ms = self.wall_clock.unix_millis();
        let now_secs = now_ms / 1_000;
        let now_ms_u128 = u128::from(now_ms);
        let skew_ms_u128 = self.clock_skew.as_millis();
        let nbf_ms_u128 = u128::from(not_before) * 1_000;
        let exp_ms_u128 = u128::from(expires_at) * 1_000;

        if now_ms_u128.saturating_add(skew_ms_u128) < nbf_ms_u128 {
            return Err(AuthDenied::Denied);
        }
        if now_secs >= expires_at || exp_ms_u128 <= now_ms_u128 {
            return Err(AuthDenied::Denied);
        }

        let remaining_ms = exp_ms_u128 - now_ms_u128;
        let remaining = Duration::from_millis(u64::try_from(remaining_ms).unwrap_or(u64::MAX));
        let granted_ttl = remaining.min(self.max_lease_ttl).min(MAX_WIRE_LEASE_TTL);
        if granted_ttl.as_millis() == 0 {
            return Err(AuthDenied::Denied);
        }
        Ok(granted_ttl)
    }

    /// Synchronously verifies a raw 93-byte capability token for `(peer, target)` and returns its
    /// [`CapabilityClaims`] and granted lease TTL on success.
    pub fn verify_token(
        &self,
        peer: PublicKey,
        target: TargetRef<'_>,
        raw: &[u8],
    ) -> Result<(CapabilityClaims, Duration), AuthDenied> {
        // 1. Structural & wire-format checks (93 B, version 0x02, 6 flags, prefix_len, exp > nbf).
        let token = CapabilityToken::decode(raw).map_err(|_| AuthDenied::Denied)?;
        let flags = token.flags();

        // 2. Maximum token lifetime check (`expires_at - not_before <= max_token_ttl`).
        let token_lifetime = Duration::from_secs(token.expires_at.saturating_sub(token.not_before));
        if token_lifetime > self.max_token_ttl {
            return Err(AuthDenied::Denied);
        }

        // 3. Target kind and plane permission checks.
        match target {
            TargetRef::Endpoint { plane, .. } => {
                if !flags.allow_endpoint() || flags.target_is_prefix() {
                    return Err(AuthDenied::Denied);
                }
                match plane {
                    Plane::Stream if !flags.allow_stream() => return Err(AuthDenied::Denied),
                    Plane::Datagram if !flags.allow_datagram() => return Err(AuthDenied::Denied),
                    _ => {}
                }
            }
            TargetRef::Transit { plane, .. } => {
                if !flags.allow_transit() {
                    return Err(AuthDenied::Denied);
                }
                match plane {
                    Plane::Stream if !flags.allow_stream() => return Err(AuthDenied::Denied),
                    Plane::Datagram if !flags.allow_datagram() => return Err(AuthDenied::Denied),
                    _ => {}
                }
            }
        }

        // 4. Target binding check using `target_hash` and `prefix_len`.
        if flags.target_is_wildcard() {
            // `CapabilityToken::decode` already verified `target_hash == [0; 16]`.
        } else if flags.target_is_prefix() {
            let TargetRef::Transit { name, .. } = target else {
                return Err(AuthDenied::Denied);
            };
            let plen = usize::from(token.prefix_len);
            // Prefix transit requires a strictly non-empty suffix (`name.len() > plen`) and a
            // valid UTF-8 prefix boundary.
            if plen == 0 || name.len() <= plen || !name.is_char_boundary(plen) {
                return Err(AuthDenied::Denied);
            }
            let expected = compute_target_hash(&name.as_bytes()[..plen]);
            if !bool::from(token.target_hash.ct_eq(&expected)) {
                return Err(AuthDenied::Denied);
            }
        } else {
            let expected = compute_target_hash(target.name().as_bytes());
            if !bool::from(token.target_hash.ct_eq(&expected)) {
                return Err(AuthDenied::Denied);
            }
        }

        // 5. Fast pre-verification wall-clock check before MAC verification.
        let _ = self.check_wall_clock(token.not_before, token.expires_at)?;

        // 6. Issuer lookup, issuer revocation, and monotonic per-peer CRL check.
        let verifier_key = {
            let st = self.state.read();

            if st.revoked_issuers.contains(&token.issuer_kid) {
                return Err(AuthDenied::Denied);
            }

            let vk = st
                .issuers
                .get(&token.issuer_kid)
                .ok_or(AuthDenied::Denied)?
                .clone();

            if let Some(floor) = st.peer_crl.get(&peer) {
                match *floor {
                    CrlWatermark::AllRevoked => return Err(AuthDenied::Denied),
                    CrlWatermark::UpTo(watermark) if token.serial <= watermark => {
                        return Err(AuthDenied::Denied);
                    }
                    CrlWatermark::UpTo(_) => {}
                }
            }

            vk
        };

        // 7. Constant-time BLAKE3 keyed MAC verification over implicit scope+peer+header transcript.
        let mut header = [0u8; CAPABILITY_TOKEN_HEADER_LEN];
        header.copy_from_slice(&raw[0..CAPABILITY_TOKEN_HEADER_LEN]);
        let transcript = build_mac_transcript(self.scope_kid, peer, &header);
        let expected_mac = blake3::keyed_hash(verifier_key.as_bytes(), &transcript);
        if !bool::from(expected_mac.as_bytes().ct_eq(&token.mac)) {
            return Err(AuthDenied::Denied);
        }

        // 8. Authoritative post-verification wall-clock recheck and remaining TTL calculation.
        let granted_ttl = self.check_wall_clock(token.not_before, token.expires_at)?;

        Ok((token.claims(peer), granted_ttl))
    }
}

impl Authorizer for CaAuthorizer {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async move {
            let (claims, ttl) = self.verify_token(req.peer, req.target, req.credential)?;
            Ok(Lease::new(ttl).with_context(claims))
        })
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        vec![self.revocations.subscribe()]
    }
}

impl fmt::Debug for CaAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read();
        f.debug_struct("CaAuthorizer")
            .field("scope_public_key", &self.scope_public_key)
            .field("scope_kid", &self.scope_kid)
            .field("clock_skew", &self.clock_skew)
            .field("max_token_ttl", &self.max_token_ttl)
            .field("max_lease_ttl", &self.max_lease_ttl)
            .field("issuers", &st.issuers.len())
            .field("revoked_issuers", &st.revoked_issuers.len())
            .field("crl_entries", &st.peer_crl.len())
            .finish_non_exhaustive()
    }
}
