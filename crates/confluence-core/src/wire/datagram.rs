//! Datagram hop framing (`DG_DATA` 5 B, control 6 B) and MTU/Renewal payload codecs (Spec §5.7.1, §5.8.1, §6.6–6.7).

use core::time::Duration;

use zeroize::Zeroizing;

use crate::constants::{
    CREDENTIAL_MAX, DG_E2E_PAD_HEADER, DG_HOP_CTRL_HEADER, DG_HOP_DATA_HEADER, DG_PADDED_HEADER,
    MAC_LEN, MAX_CONTROL, MAX_WIRE_LEASE_TTL_MS, MIN_CONTROL, MIN_WIRE_LEASE_TTL_MS,
    TAILROOM_BYTES,
};
use crate::error::CoreError;
use crate::packet::PacketBuf;
use crate::types::Cid;
use crate::wire::opcodes::outer;

/// Minimum tailroom preserved after wrapping `DG_PADDED (0x21)` (`48 B`, matching unpadded
/// `DG_DATA` after the 16 B E2E tag — space for 3 stacked 16 B outer Seam 1 AEAD tags).
const DG_PADDED_MIN_TAILROOM: usize = TAILROOM_BYTES - MAC_LEN;

/// Minimum headroom required before preparing `e2e::DG_DATA_PADDED (0x02)`
/// (`2 B` pad_len + `9 B` E2E seq/opcode + `5 B` `DG_DATA` hop header = `16 B`).
pub const DG_E2E_PAD_MIN_HEADROOM: usize = DG_E2E_PAD_HEADER + 9 + DG_HOP_DATA_HEADER;

/// Zero-allocation, strictly non-recursive slice unwrap of a hop-local `DG_PADDED` (`0x21`) packet.
///
/// Layout: `[0x21 | 0x00 | pad_len: u16 BE | inner_frame (>= 1 B, inner[0] != 0x21) | pad[pad_len]]`.
/// Returns `Some(inner_frame)` if valid, or `None` if malformed, truncated, or nested `0x21`.
#[inline]
#[must_use]
pub fn unwrap_dg_padded_slice(wire: &[u8]) -> Option<&[u8]> {
    if wire.len() <= DG_PADDED_HEADER || wire[0] != outer::DG_PADDED || wire[1] != 0x00 {
        return None;
    }
    let pad_len = usize::from(u16::from_be_bytes([wire[2], wire[3]]));
    let inner_end = wire.len().checked_sub(pad_len)?;
    if inner_end <= DG_PADDED_HEADER {
        return None;
    }
    // Strictly non-recursive: nested `DG_PADDED` is forbidden (O(1) single-peel guarantee).
    if wire[DG_PADDED_HEADER] == outer::DG_PADDED {
        return None;
    }
    Some(&wire[DG_PADDED_HEADER..inner_end])
}

/// Peels a hop-local `DG_PADDED` (`0x21`) wrapper in place with **zero heap allocations**.
///
/// Returns `Ok(false)` when `pkt` does not start with `0x21` (leaving `pkt` untouched),
/// `Ok(true)` after stripping the 4 B header and `pad_len` trailing bytes, or
/// `Err(CoreError::Malformed)` if byte 0 is `0x21` and the wrapper is malformed or nested.
#[inline]
pub fn unwrap_dg_padded_in_place(pkt: &mut PacketBuf) -> Result<bool, CoreError> {
    let payload = pkt.payload();
    if payload.first().copied() != Some(outer::DG_PADDED) {
        return Ok(false);
    }
    if unwrap_dg_padded_slice(payload).is_none() {
        return Err(CoreError::Malformed);
    }
    let pad_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    pkt.strip_header(DG_PADDED_HEADER)?;
    pkt.strip_tail(pad_len)?;
    Ok(true)
}

/// Wraps a non-empty, non-`0x21` Datagram outer packet in hop-local `DG_PADDED` (`0x21`)
/// with `pad_len` explicit zero bytes while preserving at least `48 B` of tailroom.
pub fn wrap_dg_padded(pkt: &mut PacketBuf, pad_len: usize) -> Result<(), CoreError> {
    let payload = pkt.payload();
    if payload.is_empty()
        || payload[0] == outer::DG_PADDED
        || pad_len > usize::from(u16::MAX)
        || pkt.headroom() < DG_PADDED_HEADER
    {
        return Err(CoreError::InvalidParameter);
    }
    pkt.append_zero_pad_preserving_tailroom(pad_len, DG_PADDED_MIN_TAILROOM);
    let pad_be = (pad_len as u16).to_be_bytes();
    pkt.prepend_header(&[outer::DG_PADDED, 0x00, pad_be[0], pad_be[1]])
}

/// Attempts to wrap `pkt` in hop-local `DG_PADDED` (`0x21`) for `requested_extra` additional
/// wire bytes, clamped strictly to `effective_mtu`.
///
/// Returns `true` if `pkt` was wrapped, or `false` (leaving `pkt` completely unmodified) when
/// `requested_extra == 0`, `pkt` is empty/already wrapped, `pkt.headroom() < 4` (low-headroom
/// graceful fallback), or `pkt.len() + 4 > effective_mtu`.
#[inline]
pub fn try_wrap_dg_padded(
    pkt: &mut PacketBuf,
    requested_extra: usize,
    effective_mtu: u16,
) -> bool {
    if requested_extra == 0 {
        return false;
    }
    let inner_len = pkt.len();
    if inner_len == 0
        || pkt.payload()[0] == outer::DG_PADDED
        || pkt.headroom() < DG_PADDED_HEADER
    {
        return false;
    }
    let max_wire = usize::from(effective_mtu);
    if inner_len.saturating_add(DG_PADDED_HEADER) > max_wire {
        return false;
    }
    let max_pad = max_wire - DG_PADDED_HEADER - inner_len;
    let pad_len = requested_extra
        .saturating_sub(DG_PADDED_HEADER)
        .min(max_pad)
        .min(usize::from(u16::MAX));
    wrap_dg_padded(pkt, pad_len).is_ok()
}

/// Prepares `pkt` in place for encrypted `e2e::DG_DATA_PADDED` (`0x02`) sealing:
/// prepends `pad_bytes: u16 BE` and appends `pad_bytes` explicit zero bytes while preserving
/// full `TAILROOM_BYTES` (`64 B`).
pub fn prepare_dg_data_padded(pkt: &mut PacketBuf, pad_bytes: usize) -> Result<(), CoreError> {
    if pad_bytes > usize::from(u16::MAX) || pkt.headroom() < DG_E2E_PAD_MIN_HEADROOM {
        return Err(CoreError::InvalidParameter);
    }
    pkt.append_zero_pad_preserving_tailroom(pad_bytes, TAILROOM_BYTES);
    let pad_be = (pad_bytes as u16).to_be_bytes();
    pkt.prepend_header(&pad_be)
}

/// Strips `e2e::DG_DATA_PADDED` (`0x02`) framing (`[pad_len: u16 BE | payload | pad[pad_len]]`)
/// in place with **zero heap allocations** and **zero copies**.
#[inline]
pub fn unwrap_dg_data_padded_in_place(pkt: &mut PacketBuf) -> Result<(), CoreError> {
    if pkt.len() < DG_E2E_PAD_HEADER {
        return Err(CoreError::Malformed);
    }
    let pad_len = usize::from(u16::from_be_bytes([pkt.payload()[0], pkt.payload()[1]]));
    if pkt.len() < DG_E2E_PAD_HEADER.saturating_add(pad_len) {
        return Err(CoreError::Malformed);
    }
    pkt.strip_header(DG_E2E_PAD_HEADER)?;
    pkt.strip_tail(pad_len)?;
    Ok(())
}

/// Prepends the 5-byte `DG_DATA` hop header (`[0x20 | cid: u32 BE]`) in place with zero allocations.
#[allow(dead_code)]
#[inline]
pub fn prepend_dg_data_header(pkt: &mut PacketBuf, cid: Cid) -> Result<(), CoreError> {
    let mut hdr = [0u8; DG_HOP_DATA_HEADER];
    hdr[0] = outer::DG_DATA;
    hdr[1..5].copy_from_slice(&cid.raw().to_be_bytes());
    pkt.prepend_header(&hdr)
}

/// Rewrites bytes `1..5` of an in-place `DG_DATA` packet to `new_cid` (zero-copy transit switching).
#[allow(dead_code)]
#[inline]
pub fn rewrite_dg_data_cid(pkt: &mut PacketBuf, new_cid: Cid) -> Result<(), CoreError> {
    let payload = pkt.payload_mut();
    if payload.len() < DG_HOP_DATA_HEADER || payload[0] != outer::DG_DATA {
        return Err(CoreError::Malformed);
    }
    payload[1..5].copy_from_slice(&new_cid.raw().to_be_bytes());
    Ok(())
}

/// Strips the 5-byte `DG_DATA` hop header in place and returns the embedded `Cid`.
#[allow(dead_code)]
#[inline]
pub fn strip_dg_data_header(pkt: &mut PacketBuf) -> Result<Cid, CoreError> {
    if pkt.len() < DG_HOP_DATA_HEADER || pkt.payload()[0] != outer::DG_DATA {
        return Err(CoreError::Malformed);
    }
    let hdr = pkt.strip_header(DG_HOP_DATA_HEADER)?;
    Ok(Cid::from_raw(u32::from_be_bytes([
        hdr[1], hdr[2], hdr[3], hdr[4],
    ])))
}

/// 6-byte Datagram hop control header (`0x23..=0x27`, Spec §5.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DgHopControlHeader {
    pub kind: u8,
    pub ttl_or_dist: u8,
    pub cid: Cid,
}

#[allow(dead_code)]
impl DgHopControlHeader {
    #[must_use]
    pub fn encode(self) -> [u8; DG_HOP_CTRL_HEADER] {
        let mut out = [0u8; DG_HOP_CTRL_HEADER];
        out[0] = self.kind;
        out[1] = self.ttl_or_dist;
        out[2..6].copy_from_slice(&self.cid.raw().to_be_bytes());
        out
    }

    /// Parses a complete Datagram hop control packet (`6 B` header + `24..=160 B` body).
    pub fn parse(packet: &[u8]) -> Result<(Self, &[u8]), CoreError> {
        if packet.len() < DG_HOP_CTRL_HEADER || !outer::is_dg_control(packet[0]) {
            return Err(CoreError::Malformed);
        }
        let body = &packet[DG_HOP_CTRL_HEADER..];
        if !(MIN_CONTROL..=MAX_CONTROL).contains(&body.len()) {
            return Err(CoreError::Malformed);
        }
        let cid = Cid::from_raw(u32::from_be_bytes([
            packet[2], packet[3], packet[4], packet[5],
        ]));
        Ok((
            Self {
                kind: packet[0],
                ttl_or_dist: packet[1],
                cid,
            },
            body,
        ))
    }

    /// Encodes a complete hop control frame into a [`PacketBuf`].
    #[must_use]
    pub fn encode_packet(self, body: &[u8]) -> PacketBuf {
        let mut pkt = PacketBuf::with_capacity(DG_HOP_CTRL_HEADER + body.len());
        let hdr = self.encode();
        let spare = pkt.spare_payload();
        spare[..DG_HOP_CTRL_HEADER].copy_from_slice(&hdr);
        spare[DG_HOP_CTRL_HEADER..DG_HOP_CTRL_HEADER + body.len()].copy_from_slice(body);
        let _ = pkt.advance_payload(DG_HOP_CTRL_HEADER + body.len());
        pkt
    }
}

// ---------------------------------------------------------------------------
// Shared MTU & Lease Renewal Control Payloads (Spec §5.8.1, §6.6, §6.7)
// ---------------------------------------------------------------------------

/// Encodes `[epoch: u32 BE | mtu: u16 BE]` (6 bytes).
#[allow(dead_code)]
#[must_use]
pub fn encode_mtu_payload(epoch: u32, mtu: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0..4].copy_from_slice(&epoch.to_be_bytes());
    out[4..6].copy_from_slice(&mtu.to_be_bytes());
    out
}

/// Decodes an exact 6-byte MTU advertisement payload into `(epoch, mtu)`.
#[allow(dead_code)]
pub fn decode_mtu_payload(bytes: &[u8]) -> Result<(u32, u16), CoreError> {
    if bytes.len() != 6 {
        return Err(CoreError::Malformed);
    }
    let epoch = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mtu = u16::from_be_bytes([bytes[4], bytes[5]]);
    Ok((epoch, mtu))
}

/// Encodes `[epoch: u32 BE]` (4 bytes).
#[allow(dead_code)]
#[must_use]
pub fn encode_mtu_ack_payload(epoch: u32) -> [u8; 4] {
    epoch.to_be_bytes()
}

/// Decodes an exact 4-byte MTU ACK payload into `epoch`.
#[allow(dead_code)]
pub fn decode_mtu_ack_payload(bytes: &[u8]) -> Result<u32, CoreError> {
    if bytes.len() != 4 {
        return Err(CoreError::Malformed);
    }
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Encodes `[renewal_id: u64 BE | credential: 0..=128 B]` into a zeroizing buffer (Spec §6.7).
#[allow(dead_code)]
pub fn encode_renew_payload(
    renewal_id: u64,
    credential: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if renewal_id == 0 || credential.len() > CREDENTIAL_MAX {
        return Err(CoreError::InvalidParameter);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(8 + credential.len()));
    out.extend_from_slice(&renewal_id.to_be_bytes());
    out.extend_from_slice(credential);
    Ok(out)
}

/// Decodes `[renewal_id: u64 BE | credential: 0..=128 B]`, rejecting `renewal_id == 0` or `> 128 B`.
#[allow(dead_code)]
pub fn decode_renew_payload(bytes: &[u8]) -> Result<(u64, &[u8]), CoreError> {
    if bytes.len() < 8 || bytes.len() > 8 + CREDENTIAL_MAX {
        return Err(CoreError::Malformed);
    }
    let id = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    if id == 0 {
        return Err(CoreError::Malformed);
    }
    Ok((id, &bytes[8..]))
}

/// Encodes `[renewal_id: u64 BE | remaining_ttl_ms: u64 BE]` (16 bytes).
#[allow(dead_code)]
#[must_use]
pub fn encode_renew_ok_payload(renewal_id: u64, ttl_ms: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&renewal_id.to_be_bytes());
    out[8..16].copy_from_slice(&ttl_ms.to_be_bytes());
    out
}

/// Decodes `[renewal_id: u64 BE | remaining_ttl_ms: u64 BE]` (Spec §6.7).
///
/// `renewal_id == 0` or `ttl_ms == 0` returns [`CoreError::Malformed`];
/// `ttl_ms > 24 h` returns [`CoreError::Denied`].
#[allow(dead_code)]
pub fn decode_renew_ok_payload(bytes: &[u8]) -> Result<(u64, Duration), CoreError> {
    if bytes.len() != 16 {
        return Err(CoreError::Malformed);
    }
    let id = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let ttl_ms = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    if id == 0 || ttl_ms < MIN_WIRE_LEASE_TTL_MS {
        return Err(CoreError::Malformed);
    }
    if ttl_ms > MAX_WIRE_LEASE_TTL_MS {
        return Err(CoreError::Denied);
    }
    Ok((id, Duration::from_millis(ttl_ms)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn renewal_and_mtu_payload_codecs() {
        let mtu = encode_mtu_payload(42, 1200);
        assert_eq!(decode_mtu_payload(&mtu), Ok((42, 1200)));
        assert_eq!(decode_mtu_payload(&mtu[..5]), Err(CoreError::Malformed));

        let ack = encode_mtu_ack_payload(42);
        assert_eq!(decode_mtu_ack_payload(&ack), Ok(42));

        let req = encode_renew_payload(1, b"abc").unwrap();
        assert_eq!(decode_renew_payload(&req), Ok((1, &b"abc"[..])));
        assert_eq!(decode_renew_payload(&[0u8; 8]), Err(CoreError::Malformed));

        let ok = encode_renew_ok_payload(1, 5000);
        assert_eq!(
            decode_renew_ok_payload(&ok),
            Ok((1, Duration::from_millis(5000)))
        );
        // ttl_ms == 0 -> Malformed; ttl_ms > 24h -> Denied.
        assert_eq!(
            decode_renew_ok_payload(&encode_renew_ok_payload(1, 0)),
            Err(CoreError::Malformed)
        );
        assert_eq!(
            decode_renew_ok_payload(&encode_renew_ok_payload(1, MAX_WIRE_LEASE_TTL_MS + 1)),
            Err(CoreError::Denied)
        );
    }

    #[test]
    fn dg_padded_and_e2e_padded_roundtrip_non_recursion_and_margins() {
        use crate::constants::{HEADROOM_BYTES, TAILROOM_BYTES};
        use crate::crypto::cipher::{DatagramRx, DatagramTx};
        use crate::wire::opcodes::e2e_dg;

        // 1. All 12 active non-0x21 Datagram outer opcodes round-trip through 0x21 DG_PADDED.
        let inner_ops = [
            outer::SETUP_FWD,
            outer::SETUP_OK,
            outer::SETUP_ERR,
            outer::SETUP_COOKIE,
            outer::SETUP_FRAG,
            outer::SETUP_FRAG_ACK,
            outer::DG_DATA,
            outer::DG_CLOSE,
            outer::DG_MTU,
            outer::DG_RENEW,
            outer::DG_RENEW_OK,
            outer::DG_MTU_ACK,
        ];
        for op in inner_ops {
            let raw_inner = [op, 1, 2, 3, 4, 5, 6, 7];
            let mut pkt = PacketBuf::from_payload(&raw_inner);
            wrap_dg_padded(&mut pkt, 19).unwrap();
            assert_eq!(pkt.payload()[0], outer::DG_PADDED);
            assert_eq!(pkt.payload()[1], 0x00);
            assert_eq!(u16::from_be_bytes([pkt.payload()[2], pkt.payload()[3]]), 19);
            assert!(pkt.payload()[4 + raw_inner.len()..].iter().all(|&b| b == 0));
            assert_eq!(unwrap_dg_padded_slice(pkt.payload()), Some(&raw_inner[..]));
            assert_eq!(unwrap_dg_padded_in_place(&mut pkt), Ok(true));
            assert_eq!(pkt.payload(), &raw_inner);
            // Non-0x21 returns Ok(false) untouched.
            assert_eq!(unwrap_dg_padded_in_place(&mut pkt), Ok(false));
        }

        // 2. Reject non-zero byte 1, truncated pad_len, empty inner, and nested 0x21.
        assert_eq!(unwrap_dg_padded_slice(&[0x21, 0x01, 0, 0, 0x11]), None);
        assert_eq!(unwrap_dg_padded_slice(&[0x21, 0x00, 0, 1, 0x11]), None);
        assert_eq!(unwrap_dg_padded_slice(&[0x21, 0x00, 0, 0]), None);
        assert_eq!(
            unwrap_dg_padded_slice(&[0x21, 0x00, 0, 0, 0x21, 0x00, 0, 0, 0x11]),
            None
        );
        let mut nested = PacketBuf::from_payload(&[0x21, 0x00, 0, 0, 0x21, 0x00, 0, 0, 0x11]);
        assert_eq!(unwrap_dg_padded_in_place(&mut nested), Err(CoreError::Malformed));

        // 3. `try_wrap_dg_padded`: req == 0 -> false, req in 1..=3 -> 4 B header-only,
        //    MTU clamping, and low-headroom (< 4 B) graceful fallback.
        let mut pkt = PacketBuf::from_payload(&[outer::DG_DATA, 0, 0, 0, 1]);
        assert!(!try_wrap_dg_padded(&mut pkt, 0, 1200));
        assert!(try_wrap_dg_padded(&mut pkt, 2, 1200));
        assert_eq!(pkt.len(), 5 + 4);
        assert_eq!(u16::from_be_bytes([pkt.payload()[2], pkt.payload()[3]]), 0);

        let mut tight_mtu = PacketBuf::from_payload(&[outer::DG_DATA; 100]);
        assert!(!try_wrap_dg_padded(&mut tight_mtu, 10, 103));
        assert!(try_wrap_dg_padded(&mut tight_mtu, 500, 120));
        assert_eq!(tight_mtu.len(), 120);

        let mut low_hr = PacketBuf::from_payload(&[outer::DG_DATA, 1, 2, 3, 4]);
        low_hr.prepend_header(&[0xAA; HEADROOM_BYTES - 3]).unwrap();
        assert_eq!(low_hr.headroom(), 3);
        let orig_len = low_hr.len();
        assert!(!try_wrap_dg_padded(&mut low_hr, 64, 1400));
        assert_eq!(low_hr.len(), orig_len);

        // 4. Stacked `0x02 e2e::DG_DATA_PADDED` + `0x21 DG_PADDED` preserves >= 44 B headroom
        //    and >= 48 B tailroom and round-trips cleanly.
        let key = [0x99u8; 32];
        let mut tx = DatagramTx::new(&key);
        let mut rx = DatagramRx::new(&key);
        let cid = Cid::from_parts(1, 7).unwrap();
        let mut stacked = PacketBuf::with_capacity(1400);
        stacked.spare_payload()[..11].copy_from_slice(b"hello world");
        stacked.advance_payload(11).unwrap();
        assert_eq!(stacked.headroom(), HEADROOM_BYTES);
        assert!(stacked.tailroom() >= TAILROOM_BYTES);

        prepare_dg_data_padded(&mut stacked, 40).unwrap();
        assert_eq!(stacked.headroom(), 62);
        assert!(stacked.tailroom() >= TAILROOM_BYTES);
        tx.seal(e2e_dg::DG_DATA_PADDED, &mut stacked).unwrap();
        assert_eq!(stacked.headroom(), 53);
        prepend_dg_data_header(&mut stacked, cid).unwrap();
        assert_eq!(stacked.headroom(), 48);
        assert!(try_wrap_dg_padded(&mut stacked, 50, 1400));
        assert_eq!(stacked.headroom(), 44);
        assert!(stacked.tailroom() >= 48);

        assert_eq!(unwrap_dg_padded_in_place(&mut stacked), Ok(true));
        assert_eq!(strip_dg_data_header(&mut stacked), Ok(cid));
        let (seq, op) = rx.open(&mut stacked).unwrap();
        assert_eq!((seq, op), (0, e2e_dg::DG_DATA_PADDED));
        unwrap_dg_data_padded_in_place(&mut stacked).unwrap();
        assert_eq!(stacked.payload(), b"hello world");

        // Malformed 0x02 truncation -> Malformed.
        let mut bad_e2e = PacketBuf::from_payload(&[0x00, 0x05, 1, 2]);
        assert_eq!(
            unwrap_dg_data_padded_in_place(&mut bad_e2e),
            Err(CoreError::Malformed)
        );
    }
}
