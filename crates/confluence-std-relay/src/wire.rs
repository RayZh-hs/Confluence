//! Self-contained passive relay wire opcodes (`0x01..=0x0B`, extension `"confluence-std-relay-v1"`)
//! and pure zero-copy codecs.
//!
//! All opcodes are verified at compile time to be completely disjoint from
//! `confluence_core::wire::outer` (so [`crate::config::RelayDgMode::DirectZeroOverhead`] can
//! multiplex Core and relay frames on one `DatagramLink`) and from the `0xFF` extension escape.

use confluence_core::constants::{
    CHALLENGE_LEN, CREDENTIAL_MAX, MAC_LEN, NAME_MAX_LEN, NAME_MIN_LEN,
};
use confluence_core::wire::outer::{is_core, is_datagram, is_reserved, is_stream};
use confluence_core::{CoreError, Credential, PacketBuf, Plane, ValidatedName};
use confluence_std_util::opcodes::{EXT_PAD_OPCODE, EXTENSION_ESCAPE, MAX_EXT_PAD_LEN};
use confluence_std_util::pad::strip_ext_datagram_pad_slice;
use zeroize::Zeroizing;

use crate::error::RelayError;

/// Extension name registered on `0xFF` shared-socket/listener demuxers (`confluence-std-net`).
pub const RELAY_EXTENSION: &str = "confluence-std-relay-v1";

/// Passive relay client initial `Noise_IK` hello + pre-DH `mac1`.
pub const RELAY_HELLO: u8 = 0x01;
/// Passive relay stateless XChaCha20-Poly1305 anti-spoof cookie challenge.
pub const RELAY_CHALLENGE: u8 = 0x02;
/// Passive relay authenticated `Noise_IK` presence registration.
pub const RELAY_REGISTER: u8 = 0x03;
/// Passive relay single forward-secret `Noise_IK` Message 2 reply + presence TTL.
pub const RELAY_REGISTER_OK: u8 = 0x04;
/// Passive relay authenticated NAT pinhole / lease heartbeat.
pub const RELAY_KEEPALIVE: u8 = 0x05;
/// Passive relay authenticated presence withdrawal triggering `TransitRevoker::revoke_target`.
pub const RELAY_DEREGISTER: u8 = 0x06;
/// Passive relay standby stream pool check-in (Stream plane).
pub const RELAY_STREAM_CLAIM: u8 = 0x07;
/// Passive relay authenticated 17-byte activation marker (`[0x08 | mac:16B]`).
pub const RELAY_STREAM_ACTIVATE: u8 = 0x08;
/// Passive relay authenticated datagram binding / atomic NAT-rebind update.
pub const RELAY_DG_BIND: u8 = 0x09;
/// Passive relay multiplexed datagram envelope (`[0x0A | binding_id:4B | opaque_dgram]`, `5 B`).
pub const RELAY_DG_FORWARD: u8 = 0x0A;
/// Single forward-secret Noise Msg 2 error reply.
pub const RELAY_ERR: u8 = 0x0B;
/// Lower inclusive boundary of reserved passive relay extension opcodes.
pub const RELAY_RESERVED_START: u8 = 0x0C;
/// Upper inclusive boundary of reserved passive relay extension opcodes.
pub const RELAY_RESERVED_END: u8 = 0x0F;

// Compile-time disjointness proof against Core v1 (`confluence_core::wire::outer`) and `0xFF`.
const _: () = {
    let ops = [
        RELAY_HELLO,
        RELAY_CHALLENGE,
        RELAY_REGISTER,
        RELAY_REGISTER_OK,
        RELAY_KEEPALIVE,
        RELAY_DEREGISTER,
        RELAY_STREAM_CLAIM,
        RELAY_STREAM_ACTIVATE,
        RELAY_DG_BIND,
        RELAY_DG_FORWARD,
        RELAY_ERR,
    ];
    let mut i = 0;
    while i < ops.len() {
        let op = ops[i];
        assert!(!is_core(op));
        assert!(!is_datagram(op));
        assert!(!is_stream(op));
        assert!(!is_reserved(op));
        assert!(op != EXTENSION_ESCAPE);
        assert!(op != EXT_PAD_OPCODE);
        let mut j = i + 1;
        while j < ops.len() {
            assert!(op != ops[j]);
            j += 1;
        }
        i += 1;
    }
};

// ---------------------------------------------------------------------------
// Flags & Exact Frame Size Constants
// ---------------------------------------------------------------------------

/// Registration plaintext flag bit 0: verify authorization without occupying a slot or binding.
pub const RELAY_FLAG_PROBE_ONLY: u8 = 0x01;
/// Registration plaintext flag bit 1: replace oldest standby slot owned by same peer when full.
pub const RELAY_FLAG_REPLACE: u8 = 0x02;
/// Registration plaintext flag bit 2: request 0-byte direct dedicated datagram forwarding.
pub const RELAY_FLAG_DIRECT_DG: u8 = 0x04;
const RELAY_KNOWN_PT_FLAGS: u8 = RELAY_FLAG_PROBE_ONLY | RELAY_FLAG_REPLACE | RELAY_FLAG_DIRECT_DG;

/// Outer datagram/stream registration flag bit 0: trailing 16-byte `mac2` flood cookie tag present.
pub const RELAY_DG_FLAG_HAS_MAC2: u8 = 0x01;

/// Noise_IK Msg 1 framing overhead (`e_i:32B + enc_s_i:48B + pt_tag:16B = 96B`).
pub const RELAY_MSG1_OVERHEAD: usize = 32 + (32 + 16) + 16;

/// Noise_IK Msg 2 ephemeral key length (`32 B`).
pub const RELAY_MSG2_EPHEMERAL_LEN: usize = 32;

/// Plaintext body length of `RELAY_REGISTER_OK` (`8B ttl + 8B session_token + 4B binding_id = 20B`).
pub const RELAY_OK_PLAINTEXT_LEN: usize = 8 + 8 + 4;

/// Total wire length of `RELAY_REGISTER_OK` (`1B op + 32B e_r + 20B pt + 16B tag = 69B`).
pub const RELAY_REGISTER_OK_LEN: usize = 1 + RELAY_MSG2_EPHEMERAL_LEN + RELAY_OK_PLAINTEXT_LEN + 16;

/// Plaintext body length of `RELAY_ERR` (`2B code + 2B arg = 4B`).
pub const RELAY_ERR_PLAINTEXT_LEN: usize = 4;

/// Total wire length of `RELAY_ERR` (`1B op + 32B e_r + 4B pt + 16B tag = 53B`).
pub const RELAY_ERR_LEN: usize = 1 + RELAY_MSG2_EPHEMERAL_LEN + RELAY_ERR_PLAINTEXT_LEN + 16;

/// Exact wire length of `RELAY_CHALLENGE` (`1B op + 56B challenge = 57B`).
pub const RELAY_CHALLENGE_LEN: usize = 1 + CHALLENGE_LEN;

/// Exact wire length of `RELAY_KEEPALIVE` (`1B op + 8B token + 8B seq + 16B mac = 33B`).
pub const RELAY_KEEPALIVE_LEN: usize = 1 + 8 + 8 + MAC_LEN;

/// Exact wire length of `RELAY_DEREGISTER` (`1B op + 8B token + 16B mac = 25B`).
pub const RELAY_DEREGISTER_LEN: usize = 1 + 8 + MAC_LEN;

/// Exact wire length of authenticated `RELAY_STREAM_ACTIVATE` (`1B op + 16B mac = 17B`).
pub const RELAY_STREAM_ACTIVATE_LEN: usize = 1 + MAC_LEN;

/// Exact wire length of `RELAY_DG_BIND` (`1B op + 8B token + 4B binding_id + 8B seq + 16B mac = 37B`).
pub const RELAY_DG_BIND_LEN: usize = 1 + 8 + 4 + 8 + MAC_LEN;

/// Framing overhead in bytes of `RELAY_DG_FORWARD` (`1B op + 4B binding_id = 5B`).
pub const RELAY_DG_FORWARD_HEADER_LEN: usize = 5;

/// Registration nonce length inside registration plaintext (`16 B`).
pub const RELAY_CLAIM_NONCE_LEN: usize = 16;

/// Minimum registration plaintext length:
/// `8B ts + 1B plane + 1B flags + 1B target_len + 1B target + 2B cred_len + 16B nonce = 30B`.
pub const RELAY_PT_MIN: usize = 8 + 1 + 1 + 1 + NAME_MIN_LEN + 2 + RELAY_CLAIM_NONCE_LEN;

/// Maximum registration plaintext length:
/// `8B ts + 1B plane + 1B flags + 1B target_len + 255B target + 2B cred_len + 128B cred + 16B nonce = 412B`.
pub const RELAY_PT_MAX: usize =
    8 + 1 + 1 + 1 + NAME_MAX_LEN + 2 + CREDENTIAL_MAX + RELAY_CLAIM_NONCE_LEN;

/// Minimum Noise_IK Msg1 + `mac1` body length (`96 + 30 + 16 = 142B`).
pub const RELAY_REG_BODY_MIN: usize = RELAY_MSG1_OVERHEAD + RELAY_PT_MIN + MAC_LEN;

/// Maximum Noise_IK Msg1 + `mac1` body length (`96 + 412 + 16 = 524B`).
pub const RELAY_REG_BODY_MAX: usize = RELAY_MSG1_OVERHEAD + RELAY_PT_MAX + MAC_LEN;

/// Minimum datagram `RELAY_HELLO` (`0x01`) wire length (`2B header + 142B = 144B`).
pub const RELAY_DG_HELLO_MIN_LEN: usize = 2 + RELAY_REG_BODY_MIN;

/// Maximum datagram `RELAY_HELLO` (`0x01`) wire length (`2B header + 524B = 526B`).
pub const RELAY_DG_HELLO_MAX_LEN: usize = 2 + RELAY_REG_BODY_MAX;

/// Minimum datagram `RELAY_REGISTER` (`0x03`) wire length (`2B header + 142B + 16B mac2 = 160B`).
pub const RELAY_DG_REGISTER_MIN_LEN: usize = 2 + RELAY_REG_BODY_MIN + MAC_LEN;

/// Maximum datagram `RELAY_REGISTER` (`0x03`) wire length (`2B header + 524B + 16B mac2 = 542B`).
pub const RELAY_DG_REGISTER_MAX_LEN: usize = 2 + RELAY_REG_BODY_MAX + MAC_LEN;

/// Minimum stream frame body length (`1B flags + RELAY_REG_BODY_MIN`).
pub const RELAY_ST_FRAME_MIN: usize = 1 + RELAY_REG_BODY_MIN;

/// Maximum stream frame body length (`1B flags + RELAY_REG_BODY_MAX`).
pub const RELAY_ST_FRAME_MAX: usize = 1 + RELAY_REG_BODY_MAX;

// ---------------------------------------------------------------------------
// Opcode Classification Helpers
// ---------------------------------------------------------------------------

/// Returns `true` iff `op` is a valid Stream-plane relay opening opcode (`0x01`, `0x03`, `0x07`).
#[must_use]
#[inline]
pub const fn is_relay_stream_reg_opcode(op: u8) -> bool {
    matches!(op, RELAY_HELLO | RELAY_REGISTER | RELAY_STREAM_CLAIM)
}

/// Returns `true` iff `op` is any passive relay protocol byte (`0x01..=0x0B`).
#[must_use]
#[inline]
pub const fn is_relay_opcode(op: u8) -> bool {
    op >= RELAY_HELLO && op <= RELAY_ERR
}

// ---------------------------------------------------------------------------
// Registration Plaintext Codec
// ---------------------------------------------------------------------------

/// Decoded passive relay registration plaintext carried inside `Noise_IK` Msg 1.
pub struct RegPlaintext {
    /// Sender wall-clock timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Target plane (`Plane::Stream` or `Plane::Datagram`).
    pub plane: Plane,
    /// Plaintext registration flags (`RELAY_FLAG_*`).
    pub flags: u8,
    /// Validated target suffix (`1..=255` UTF-8 bytes).
    pub target: ValidatedName,
    /// Opaque authorization credential (`0..=128` bytes, zeroized on drop).
    pub credential: Credential,
    /// Unique 16-byte claim/registration nonce.
    pub claim_nonce: [u8; RELAY_CLAIM_NONCE_LEN],
}

/// Encodes registration plaintext into a zeroizing buffer.
pub fn encode_reg_plaintext(
    timestamp_ms: u64,
    plane: Plane,
    flags: u8,
    target: &str,
    credential: &[u8],
    claim_nonce: [u8; RELAY_CLAIM_NONCE_LEN],
) -> Result<Zeroizing<Vec<u8>>, RelayError> {
    if (flags & !RELAY_KNOWN_PT_FLAGS) != 0 {
        return Err(RelayError::Malformed);
    }
    ValidatedName::validate_str(target).map_err(|_| RelayError::Malformed)?;
    if credential.len() > CREDENTIAL_MAX {
        return Err(RelayError::Malformed);
    }
    let plane_byte = match plane {
        Plane::Datagram => 1u8,
        Plane::Stream => 2u8,
    };

    let mut out = Zeroizing::new(Vec::with_capacity(
        8 + 1 + 1 + 1 + target.len() + 2 + credential.len() + RELAY_CLAIM_NONCE_LEN,
    ));
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.push(plane_byte);
    out.push(flags);
    out.push(target.len() as u8);
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_be_bytes());
    out.extend_from_slice(credential);
    out.extend_from_slice(&claim_nonce);
    Ok(out)
}

/// Decodes and validates registration plaintext.
pub fn decode_reg_plaintext(bytes: &[u8]) -> Result<RegPlaintext, RelayError> {
    if bytes.len() < RELAY_PT_MIN || bytes.len() > RELAY_PT_MAX {
        return Err(RelayError::Malformed);
    }
    let timestamp_ms = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let plane = match bytes[8] {
        1 => Plane::Datagram,
        2 => Plane::Stream,
        _ => return Err(RelayError::Malformed),
    };
    let flags = bytes[9];
    if (flags & !RELAY_KNOWN_PT_FLAGS) != 0 {
        return Err(RelayError::Malformed);
    }
    let target_len = usize::from(bytes[10]);
    if target_len < NAME_MIN_LEN || 11 + target_len + 2 + RELAY_CLAIM_NONCE_LEN > bytes.len() {
        return Err(RelayError::Malformed);
    }
    let target_str =
        core::str::from_utf8(&bytes[11..11 + target_len]).map_err(|_| RelayError::Malformed)?;
    let target = ValidatedName::new(target_str).map_err(|_| RelayError::Malformed)?;

    let cred_off = 11 + target_len;
    let cred_len = usize::from(u16::from_be_bytes([bytes[cred_off], bytes[cred_off + 1]]));
    if cred_len > CREDENTIAL_MAX {
        return Err(RelayError::Malformed);
    }
    let nonce_off = cred_off + 2 + cred_len;
    if nonce_off + RELAY_CLAIM_NONCE_LEN != bytes.len() {
        return Err(RelayError::Malformed);
    }
    let credential = Credential::from_slice(&bytes[cred_off + 2..nonce_off])
        .map_err(|_| RelayError::Malformed)?;
    let mut claim_nonce = [0u8; RELAY_CLAIM_NONCE_LEN];
    claim_nonce.copy_from_slice(&bytes[nonce_off..]);

    Ok(RegPlaintext {
        timestamp_ms,
        plane,
        flags,
        target,
        credential,
        claim_nonce,
    })
}

// ---------------------------------------------------------------------------
// Datagram Registration Precheck & Parsing (Zero-Alloc Stack Checks)
// ---------------------------------------------------------------------------

/// Parsed view of an inbound `RELAY_HELLO (0x01)` or `RELAY_REGISTER (0x03)` datagram.
pub struct ParsedDatagramReg<'a> {
    /// Opcode (`RELAY_HELLO` or `RELAY_REGISTER`).
    pub opcode: u8,
    /// Outer flags byte.
    pub flags: u8,
    /// Byte slice covered by `mac1` (`[op, flags, msg1...]`).
    pub mac1_input: &'a [u8],
    /// Noise_IK Message 1 payload slice.
    pub msg1: &'a [u8],
    /// 16-byte pre-DH `mac1`.
    pub mac1: &'a [u8; MAC_LEN],
    /// Optional 16-byte `mac2` flood cookie tag.
    pub mac2: Option<&'a [u8; MAC_LEN]>,
    /// Byte slice covered by `mac2` (`[op, flags, msg1..., mac1...]`).
    pub mac2_input: &'a [u8],
}

/// Zero-allocation parser for `RELAY_HELLO (0x01)` and `RELAY_REGISTER (0x03)` datagrams.
pub fn parse_datagram_reg_frame(wire: &[u8]) -> Result<ParsedDatagramReg<'_>, RelayError> {
    if wire.len() < RELAY_DG_HELLO_MIN_LEN {
        return Err(RelayError::Malformed);
    }
    let op = wire[0];
    let flags = wire[1];
    match op {
        RELAY_HELLO => {
            if flags != 0 || wire.len() > RELAY_DG_HELLO_MAX_LEN {
                return Err(RelayError::Malformed);
            }
            let mac1_off = wire.len() - MAC_LEN;
            let mac1: &[u8; MAC_LEN] = wire[mac1_off..]
                .try_into()
                .map_err(|_| RelayError::Malformed)?;
            Ok(ParsedDatagramReg {
                opcode: op,
                flags,
                mac1_input: &wire[..mac1_off],
                msg1: &wire[2..mac1_off],
                mac1,
                mac2: None,
                mac2_input: &wire[..mac1_off],
            })
        }
        RELAY_REGISTER => {
            if flags != RELAY_DG_FLAG_HAS_MAC2
                || wire.len() < RELAY_DG_REGISTER_MIN_LEN
                || wire.len() > RELAY_DG_REGISTER_MAX_LEN
            {
                return Err(RelayError::Malformed);
            }
            let mac2_off = wire.len() - MAC_LEN;
            let mac1_off = mac2_off - MAC_LEN;
            let mac1: &[u8; MAC_LEN] = wire[mac1_off..mac2_off]
                .try_into()
                .map_err(|_| RelayError::Malformed)?;
            let mac2: &[u8; MAC_LEN] = wire[mac2_off..]
                .try_into()
                .map_err(|_| RelayError::Malformed)?;
            Ok(ParsedDatagramReg {
                opcode: op,
                flags,
                mac1_input: &wire[..mac1_off],
                msg1: &wire[2..mac1_off],
                mac1,
                mac2: Some(mac2),
                mac2_input: &wire[..mac2_off],
            })
        }
        _ => Err(RelayError::Malformed),
    }
}

/// Zero-allocation stack precheck for flood-cookie and `mac1` validation on `0x01` / `0x03`
/// (accepting an optional single-level `EXT_PAD (0xFE)` wrapper with `pad_len <= 2048`).
///
/// Validates frame structure, length bounds, and constant-time BLAKE3 `mac1` keyed with
/// `mac1_key` (`BLAKE3_derive_key("confluence-relay-v1-mac1", relay_pk)`).
#[must_use]
pub fn precheck_datagram_reg(wire: &[u8], mac1_key: &[u8; 32]) -> bool {
    let Ok((inner, _)) = strip_ext_datagram_pad_slice(wire, MAX_EXT_PAD_LEN) else {
        return false;
    };
    let Ok(parsed) = parse_datagram_reg_frame(inner) else {
        return false;
    };
    crate::crypto::verify_mac1_with_key(mac1_key, parsed.mac1_input, parsed.mac1)
}

// ---------------------------------------------------------------------------
// Control Frame Encoders & Decoders (`0x02..=0x0A`)
// ---------------------------------------------------------------------------

/// Encodes a 57-byte `RELAY_CHALLENGE` (`0x02 | challenge:56B`) datagram.
#[must_use]
pub fn encode_challenge(challenge: &[u8; CHALLENGE_LEN]) -> [u8; RELAY_CHALLENGE_LEN] {
    let mut out = [0u8; RELAY_CHALLENGE_LEN];
    out[0] = RELAY_CHALLENGE;
    out[1..].copy_from_slice(challenge);
    out
}

/// Parses a 57-byte `RELAY_CHALLENGE` (`0x02 | challenge:56B`) datagram.
pub fn parse_challenge(wire: &[u8]) -> Result<&[u8; CHALLENGE_LEN], RelayError> {
    if wire.len() != RELAY_CHALLENGE_LEN || wire[0] != RELAY_CHALLENGE {
        return Err(RelayError::Malformed);
    }
    wire[1..].try_into().map_err(|_| RelayError::Malformed)
}

/// Encodes a 17-byte `RELAY_STREAM_ACTIVATE` (`0x08 | mac:16B`) wake marker.
#[must_use]
pub fn encode_stream_activate(mac: &[u8; MAC_LEN]) -> [u8; RELAY_STREAM_ACTIVATE_LEN] {
    let mut out = [0u8; RELAY_STREAM_ACTIVATE_LEN];
    out[0] = RELAY_STREAM_ACTIVATE;
    out[1..].copy_from_slice(mac);
    out
}

/// Parses a 17-byte `RELAY_STREAM_ACTIVATE` (`0x08 | mac:16B`) wake marker.
pub fn parse_stream_activate(wire: &[u8]) -> Result<[u8; MAC_LEN], RelayError> {
    if wire.len() != RELAY_STREAM_ACTIVATE_LEN || wire[0] != RELAY_STREAM_ACTIVATE {
        return Err(RelayError::Malformed);
    }
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&wire[1..]);
    Ok(mac)
}

/// Encodes a 33-byte `RELAY_KEEPALIVE` (`0x05 | session_token:8B | seq:8B | mac:16B`).
#[must_use]
pub fn encode_keepalive(
    session_token: u64,
    seq: u64,
    mac: &[u8; MAC_LEN],
) -> [u8; RELAY_KEEPALIVE_LEN] {
    let mut out = [0u8; RELAY_KEEPALIVE_LEN];
    out[0] = RELAY_KEEPALIVE;
    out[1..9].copy_from_slice(&session_token.to_be_bytes());
    out[9..17].copy_from_slice(&seq.to_be_bytes());
    out[17..].copy_from_slice(mac);
    out
}

/// Parses a 33-byte `RELAY_KEEPALIVE` (`0x05 | session_token:8B | seq:8B | mac:16B`).
pub fn parse_keepalive(wire: &[u8]) -> Result<(u64, u64, [u8; MAC_LEN]), RelayError> {
    if wire.len() != RELAY_KEEPALIVE_LEN || wire[0] != RELAY_KEEPALIVE {
        return Err(RelayError::Malformed);
    }
    let session_token =
        u64::from_be_bytes(wire[1..9].try_into().map_err(|_| RelayError::Malformed)?);
    let seq = u64::from_be_bytes(wire[9..17].try_into().map_err(|_| RelayError::Malformed)?);
    let mac: [u8; MAC_LEN] = wire[17..].try_into().map_err(|_| RelayError::Malformed)?;
    Ok((session_token, seq, mac))
}

/// Encodes a 25-byte `RELAY_DEREGISTER` (`0x06 | session_token:8B | mac:16B`).
#[must_use]
pub fn encode_deregister(session_token: u64, mac: &[u8; MAC_LEN]) -> [u8; RELAY_DEREGISTER_LEN] {
    let mut out = [0u8; RELAY_DEREGISTER_LEN];
    out[0] = RELAY_DEREGISTER;
    out[1..9].copy_from_slice(&session_token.to_be_bytes());
    out[9..].copy_from_slice(mac);
    out
}

/// Parses a 25-byte `RELAY_DEREGISTER` (`0x06 | session_token:8B | mac:16B`).
pub fn parse_deregister(wire: &[u8]) -> Result<(u64, [u8; MAC_LEN]), RelayError> {
    if wire.len() != RELAY_DEREGISTER_LEN || wire[0] != RELAY_DEREGISTER {
        return Err(RelayError::Malformed);
    }
    let session_token =
        u64::from_be_bytes(wire[1..9].try_into().map_err(|_| RelayError::Malformed)?);
    let mac: [u8; MAC_LEN] = wire[9..].try_into().map_err(|_| RelayError::Malformed)?;
    Ok((session_token, mac))
}

/// Encodes a 37-byte `RELAY_DG_BIND` (`0x09 | session_token:8B | binding_id:4B | seq:8B | mac:16B`).
#[must_use]
pub fn encode_dg_bind(
    session_token: u64,
    binding_id: u32,
    seq: u64,
    mac: &[u8; MAC_LEN],
) -> [u8; RELAY_DG_BIND_LEN] {
    let mut out = [0u8; RELAY_DG_BIND_LEN];
    out[0] = RELAY_DG_BIND;
    out[1..9].copy_from_slice(&session_token.to_be_bytes());
    out[9..13].copy_from_slice(&binding_id.to_be_bytes());
    out[13..21].copy_from_slice(&seq.to_be_bytes());
    out[21..].copy_from_slice(mac);
    out
}

/// Parses a 37-byte `RELAY_DG_BIND` (`0x09 | session_token:8B | binding_id:4B | seq:8B | mac:16B`).
pub fn parse_dg_bind(wire: &[u8]) -> Result<(u64, u32, u64, [u8; MAC_LEN]), RelayError> {
    if wire.len() != RELAY_DG_BIND_LEN || wire[0] != RELAY_DG_BIND {
        return Err(RelayError::Malformed);
    }
    let session_token =
        u64::from_be_bytes(wire[1..9].try_into().map_err(|_| RelayError::Malformed)?);
    let binding_id = u32::from_be_bytes(wire[9..13].try_into().map_err(|_| RelayError::Malformed)?);
    let seq = u64::from_be_bytes(wire[13..21].try_into().map_err(|_| RelayError::Malformed)?);
    let mac: [u8; MAC_LEN] = wire[21..].try_into().map_err(|_| RelayError::Malformed)?;
    Ok((session_token, binding_id, seq, mac))
}

// ---------------------------------------------------------------------------
// Zero-Copy `RELAY_DG_FORWARD` (`0x0A | binding_id:4B | inner_frame`)
// ---------------------------------------------------------------------------

/// Prepends the 5-byte `RELAY_DG_FORWARD` header `[0x0A | binding_id:4B BE]` into `pkt` headroom
/// with zero heap allocations.
pub fn prepend_dg_forward_header(pkt: &mut PacketBuf, binding_id: u32) -> Result<(), CoreError> {
    let b = binding_id.to_be_bytes();
    let header = [RELAY_DG_FORWARD, b[0], b[1], b[2], b[3]];
    pkt.prepend_header(&header)
}

/// Validates and strips the 5-byte `RELAY_DG_FORWARD` header `[0x0A | binding_id:4B BE]` from `pkt`
/// in place with zero heap allocations, returning `binding_id`.
pub fn strip_dg_forward_header(pkt: &mut PacketBuf) -> Result<u32, CoreError> {
    let payload = pkt.payload();
    if payload.len() <= RELAY_DG_FORWARD_HEADER_LEN || payload[0] != RELAY_DG_FORWARD {
        return Err(CoreError::Malformed);
    }
    let binding_id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    pkt.strip_header(RELAY_DG_FORWARD_HEADER_LEN)?;
    Ok(binding_id)
}

/// Zero-copy slice parser for `[0x0A | binding_id:4B BE | inner_frame]`.
pub fn parse_dg_forward_slice(wire: &[u8]) -> Result<(u32, &[u8]), RelayError> {
    if wire.len() <= RELAY_DG_FORWARD_HEADER_LEN || wire[0] != RELAY_DG_FORWARD {
        return Err(RelayError::Malformed);
    }
    let binding_id = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]);
    Ok((binding_id, &wire[RELAY_DG_FORWARD_HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use confluence_core::constants::{HEADROOM_BYTES, TAILROOM_BYTES};

    use super::*;

    #[test]
    fn reg_plaintext_roundtrip_and_bounds() {
        let nonce = [0x42u8; RELAY_CLAIM_NONCE_LEN];
        let pt = encode_reg_plaintext(
            1_700_000_000_000,
            Plane::Stream,
            RELAY_FLAG_PROBE_ONLY | RELAY_FLAG_REPLACE,
            "alice-node",
            b"tok-123",
            nonce,
        )
        .unwrap();
        let dec = decode_reg_plaintext(&pt).unwrap();
        assert_eq!(dec.timestamp_ms, 1_700_000_000_000);
        assert_eq!(dec.plane, Plane::Stream);
        assert_eq!(dec.flags, RELAY_FLAG_PROBE_ONLY | RELAY_FLAG_REPLACE);
        assert_eq!(dec.target.as_str(), "alice-node");
        assert_eq!(dec.credential.as_bytes(), b"tok-123");
        assert_eq!(dec.claim_nonce, nonce);

        // Unknown flags rejected.
        let mut bad = (*pt).clone();
        bad[9] = 0x80;
        assert_eq!(
            decode_reg_plaintext(&bad).err(),
            Some(RelayError::Malformed)
        );
    }

    #[test]
    fn dg_forward_zero_copy_prepend_strip_and_rollback() {
        let mut pkt = PacketBuf::from_payload(b"opaque-core-frame");
        let orig_hr = pkt.headroom();
        let orig_tr = pkt.tailroom();
        assert_eq!(orig_hr, HEADROOM_BYTES);
        assert_eq!(orig_tr, TAILROOM_BYTES);

        prepend_dg_forward_header(&mut pkt, 0x1234_5678).unwrap();
        assert_eq!(pkt.len(), 5 + b"opaque-core-frame".len());
        assert_eq!(pkt.payload()[0], RELAY_DG_FORWARD);
        assert_eq!(pkt.headroom(), HEADROOM_BYTES - 5);

        let (bid, inner) = parse_dg_forward_slice(pkt.payload()).unwrap();
        assert_eq!(bid, 0x1234_5678);
        assert_eq!(inner, b"opaque-core-frame");

        let stripped_id = strip_dg_forward_header(&mut pkt).unwrap();
        assert_eq!(stripped_id, 0x1234_5678);
        assert_eq!(pkt.payload(), b"opaque-core-frame");
        assert_eq!(pkt.headroom(), orig_hr);
        assert_eq!(pkt.tailroom(), orig_tr);
    }

    #[test]
    fn control_frames_roundtrip() {
        let ch = [0x11u8; CHALLENGE_LEN];
        let ch_wire = encode_challenge(&ch);
        assert_eq!(ch_wire.len(), RELAY_CHALLENGE_LEN);
        assert_eq!(parse_challenge(&ch_wire).unwrap(), &ch);

        let mac = [0xABu8; MAC_LEN];
        let act = encode_stream_activate(&mac);
        assert_eq!(act.len(), RELAY_STREAM_ACTIVATE_LEN);
        assert_eq!(parse_stream_activate(&act).unwrap(), mac);

        let ka = encode_keepalive(99, 7, &mac);
        assert_eq!(ka.len(), RELAY_KEEPALIVE_LEN);
        assert_eq!(parse_keepalive(&ka).unwrap(), (99, 7, mac));

        let unreg = encode_deregister(99, &mac);
        assert_eq!(unreg.len(), RELAY_DEREGISTER_LEN);
        assert_eq!(parse_deregister(&unreg).unwrap(), (99, mac));

        let bind = encode_dg_bind(99, 12, 8, &mac);
        assert_eq!(bind.len(), RELAY_DG_BIND_LEN);
        assert_eq!(parse_dg_bind(&bind).unwrap(), (99, 12, 8, mac));
    }
}
