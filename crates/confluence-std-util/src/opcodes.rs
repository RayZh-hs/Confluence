//! Outer wire demultiplexing constants and collision-free `0xFF` extension identifiers.
//!
//! Instead of reserving a fixed byte-0 opcode range for `std` protocols, shared-socket and
//! shared-listener demuxers use [`EXTENSION_ESCAPE`] (`0xFF`) as a universal extension envelope
//! (`[0xFF | ext_id:8B | ext_payload...]`), where `ext_id` is an 8-byte BLAKE3 identifier derived
//! from a unique extension name (`"confluence-ext-v1"`).
//!
//! Each extension owns its full 256-value inner opcode space (`ext_payload[0]`) without risking
//! collisions with other extensions, Confluence Core v1 (`0x11..=0x16`, `0x20..=0x27`,
//! `0x30..=0x35`), STUN/ICE (`0x00..=0x03`), or TLS ClientHello (`0x16`).

use core::fmt;

use confluence_core::CoreError;
use confluence_core::wire::outer::{is_core, is_datagram, is_reserved, is_stream};

// ---------------------------------------------------------------------------
// Well-Known Coexisting External Protocol Constants
// ---------------------------------------------------------------------------

/// Lower bound of STUN/ICE RFC 5389/8489 byte-0 space (`0x00..=0x03`).
pub const STUN_RANGE_START: u8 = 0x00;
/// Upper bound of STUN/ICE RFC 5389/8489 byte-0 space (`0x00..=0x03`).
pub const STUN_RANGE_END: u8 = 0x03;
/// TLS handshake record byte-0 discriminator (`0x16`).
pub const TLS_HANDSHAKE: u8 = 0x16;

/// Returns `true` iff `op` falls inside the STUN/ICE byte-0 band (`0x00..=0x03`).
#[must_use]
#[inline]
pub const fn is_stun(op: u8) -> bool {
    op <= STUN_RANGE_END
}

// ---------------------------------------------------------------------------
// Universal `0xFF` Extension Demux Envelope
// ---------------------------------------------------------------------------

/// Shared outer byte-0 escape code (`0xFF`) reserved for collision-free extension demuxing.
///
/// Wire layout for extension-multiplexed frames and stream preambles:
/// `[0xFF | ext_id: 8B | inner_payload...]` where `inner_payload[0]` is the extension's own
/// local opcode.
pub const EXTENSION_ESCAPE: u8 = 0xFF;

// ---------------------------------------------------------------------------
// Universal Extension Opcode Padding (`0xFE`)
// ---------------------------------------------------------------------------

/// Universal extension-level padding opcode (`0xFE`) shared across outer Confluence extensions
/// (`confluence-std-transport`, `confluence-std-relay`, and third-party extensions).
///
/// - **Stream plane:** Trailing `[0xFE | len:u16 BE | zero_pad[len]]` atomically coalesced
///   immediately after a real extension frame (never emitted as byte 0 of a new stream).
/// - **Datagram plane:** Single-level `[0xFE | pad_len:u16 BE | inner_frame | zero_pad[pad_len]]`
///   clamped strictly to live link MTU (non-recursive: `inner_frame[0] != 0xFE`).
pub const EXT_PAD_OPCODE: u8 = 0xFE;

/// Wire header length in bytes for [`EXT_PAD_OPCODE`] frames (`1 B opcode + 2 B u16 BE length = 3 B`).
pub const EXT_PAD_HEADER_LEN: usize = 3;

/// Maximum consecutive [`EXT_PAD_OPCODE`] frames permitted without an intervening real frame
/// (and maximum nesting depth on datagrams) before failing with [`CoreError::Malformed`].
pub const MAX_CONSECUTIVE_EXT_PAD: usize = 1;

/// Hard upper bound on extension pad payload bytes (`2048 B`, matching Core's `MAX_SETUP_PAD`).
pub const MAX_EXT_PAD_LEN: usize = 2048;

/// Encodes the 3-byte [`EXT_PAD_OPCODE`] wire header `[0xFE | pad_len:u16 BE]`.
#[must_use]
#[inline]
pub const fn encode_ext_pad_header(pad_len: u16) -> [u8; EXT_PAD_HEADER_LEN] {
    let [hi, lo] = pad_len.to_be_bytes();
    [EXT_PAD_OPCODE, hi, lo]
}

/// Parses a 3-byte [`EXT_PAD_OPCODE`] wire header `[0xFE | pad_len:u16 BE]`.
#[must_use]
#[inline]
pub const fn parse_ext_pad_header(header: [u8; EXT_PAD_HEADER_LEN]) -> Option<u16> {
    if header[0] != EXT_PAD_OPCODE {
        return None;
    }
    Some(u16::from_be_bytes([header[1], header[2]]))
}

/// Length in bytes of a derived [`ExtensionId`] (`8 B`).
pub const EXTENSION_ID_LEN: usize = 8;

/// Length in bytes of the `0xFF` extension demux envelope (`1 B escape + 8 B ExtensionId = 9 B`).
pub const EXTENSION_HEADER_LEN: usize = 1 + EXTENSION_ID_LEN;

/// Domain separation context passed to `blake3::derive_key` when deriving an [`ExtensionId`].
pub const EXTENSION_CONTEXT: &str = "confluence-ext-v1";

/// 8-byte collision-resistant identifier derived from an extension name via
/// `BLAKE3_derive_key("confluence-ext-v1", name.as_bytes())[0..8]`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionId([u8; EXTENSION_ID_LEN]);

impl ExtensionId {
    /// Derives an [`ExtensionId`] from `name`, rejecting empty or whitespace-only names.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if `name.trim().is_empty()`.
    pub fn derive(name: &str) -> Result<Self, CoreError> {
        if name.trim().is_empty() {
            return Err(CoreError::InvalidParameter);
        }
        Ok(Self::from_name(name))
    }

    /// Deterministically derives an [`ExtensionId`] from `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let key = blake3::derive_key(EXTENSION_CONTEXT, name.as_bytes());
        let mut out = [0u8; EXTENSION_ID_LEN];
        out.copy_from_slice(&key[..EXTENSION_ID_LEN]);
        Self(out)
    }

    /// Wraps an explicit 8-byte extension identifier.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; EXTENSION_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 8-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; EXTENSION_ID_LEN] {
        &self.0
    }

    /// Encodes the 9-byte extension envelope header `[0xFF | ext_id: 8B]`.
    #[must_use]
    pub const fn wire_header(&self) -> [u8; EXTENSION_HEADER_LEN] {
        [
            EXTENSION_ESCAPE,
            self.0[0],
            self.0[1],
            self.0[2],
            self.0[3],
            self.0[4],
            self.0[5],
            self.0[6],
            self.0[7],
        ]
    }

    /// Parses a `0xFF` extension envelope from `wire`, returning `(ext_id, inner_payload)`.
    #[must_use]
    pub fn parse_wire_header(wire: &[u8]) -> Option<(Self, &[u8])> {
        if wire.len() < EXTENSION_HEADER_LEN || wire[0] != EXTENSION_ESCAPE {
            return None;
        }
        let mut id = [0u8; EXTENSION_ID_LEN];
        id.copy_from_slice(&wire[1..EXTENSION_HEADER_LEN]);
        Some((Self(id), &wire[EXTENSION_HEADER_LEN..]))
    }
}

impl From<[u8; EXTENSION_ID_LEN]> for ExtensionId {
    fn from(value: [u8; EXTENSION_ID_LEN]) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for ExtensionId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ExtensionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExtensionId({self})")
    }
}

impl fmt::Display for ExtensionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Compile-Time Disjointness Proof (`0xFF`, `0xFE` & STUN vs Core v1 & TLS)
// ---------------------------------------------------------------------------

const _: () = {
    assert!(!is_core(EXTENSION_ESCAPE));
    assert!(!is_datagram(EXTENSION_ESCAPE));
    assert!(!is_stream(EXTENSION_ESCAPE));
    assert!(!is_reserved(EXTENSION_ESCAPE));
    assert!(!is_stun(EXTENSION_ESCAPE));
    assert!(EXTENSION_ESCAPE != TLS_HANDSHAKE);

    assert!(!is_core(EXT_PAD_OPCODE));
    assert!(!is_datagram(EXT_PAD_OPCODE));
    assert!(!is_stream(EXT_PAD_OPCODE));
    assert!(!is_reserved(EXT_PAD_OPCODE));
    assert!(!is_stun(EXT_PAD_OPCODE));
    assert!(EXT_PAD_OPCODE != EXTENSION_ESCAPE);
    assert!(EXT_PAD_OPCODE != TLS_HANDSHAKE);

    let mut s = STUN_RANGE_START;
    while s <= STUN_RANGE_END {
        assert!(!is_core(s));
        assert!(s != EXTENSION_ESCAPE);
        assert!(s != EXT_PAD_OPCODE);
        s += 1;
    }

    assert!(is_core(TLS_HANDSHAKE));
    assert!(is_datagram(TLS_HANDSHAKE));
    assert!(!is_stream(TLS_HANDSHAKE));
    assert!(!is_reserved(TLS_HANDSHAKE));
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_id_derivation_and_wire_header_roundtrip() {
        assert_eq!(ExtensionId::derive(""), Err(CoreError::InvalidParameter));
        assert_eq!(ExtensionId::derive("   "), Err(CoreError::InvalidParameter));

        let id_a = ExtensionId::derive("confluence-std-noise-v1").unwrap();
        let id_b = ExtensionId::derive("confluence-std-relay-v1").unwrap();
        assert_ne!(id_a, id_b);
        assert_eq!(id_a, ExtensionId::from_name("confluence-std-noise-v1"));

        let hdr = id_a.wire_header();
        assert_eq!(hdr.len(), EXTENSION_HEADER_LEN);
        assert_eq!(hdr[0], EXTENSION_ESCAPE);
        assert_eq!(&hdr[1..], id_a.as_bytes());

        let mut frame = hdr.to_vec();
        frame.extend_from_slice(&[0x01, 0xAA, 0xBB]);
        let (parsed, rest) = ExtensionId::parse_wire_header(&frame).unwrap();
        assert_eq!(parsed, id_a);
        assert_eq!(rest, &[0x01, 0xAA, 0xBB]);

        // Truncated or non-0xFF headers return None.
        assert_eq!(ExtensionId::parse_wire_header(&hdr[..8]), None);
        let mut wrong_escape = frame.clone();
        wrong_escape[0] = 0x80;
        assert_eq!(ExtensionId::parse_wire_header(&wrong_escape), None);
    }

    #[test]
    fn extension_escape_and_ext_pad_disjoint_from_core_stun_and_tls() {
        assert!(!is_core(EXTENSION_ESCAPE));
        assert!(!is_datagram(EXTENSION_ESCAPE));
        assert!(!is_stream(EXTENSION_ESCAPE));
        assert!(!is_reserved(EXTENSION_ESCAPE));
        assert!(!is_stun(EXTENSION_ESCAPE));
        assert_ne!(EXTENSION_ESCAPE, TLS_HANDSHAKE);

        assert!(!is_core(EXT_PAD_OPCODE));
        assert!(!is_datagram(EXT_PAD_OPCODE));
        assert!(!is_stream(EXT_PAD_OPCODE));
        assert!(!is_reserved(EXT_PAD_OPCODE));
        assert!(!is_stun(EXT_PAD_OPCODE));
        assert_ne!(EXT_PAD_OPCODE, EXTENSION_ESCAPE);
        assert_ne!(EXT_PAD_OPCODE, TLS_HANDSHAKE);

        let hdr = encode_ext_pad_header(512);
        assert_eq!(hdr, [EXT_PAD_OPCODE, 0x02, 0x00]);
        assert_eq!(parse_ext_pad_header(hdr), Some(512));
        assert_eq!(parse_ext_pad_header([0x01, 0x02, 0x00]), None);
    }
}
