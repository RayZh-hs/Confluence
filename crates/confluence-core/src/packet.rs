//! Zero-copy packet buffer with reserved headroom and tailroom for in-place framing.

use core::fmt;
use core::ops::Range;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::constants::{HEADROOM_BYTES, TAILROOM_BYTES};
use crate::error::CoreError;

/// Contiguous packet buffer with [`HEADROOM_BYTES`] (`64 B`) leading headroom and
/// [`TAILROOM_BYTES`] (`64 B`) trailing tailroom for zero-allocation in-place framing
/// and stacked AEAD encryption.
pub struct PacketBuf {
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    /// Optional raw backing-buffer range `[start..end]` containing sensitive credential plaintext
    /// that MUST be zeroized in place before buffer reuse (`reset`) or drop (Spec §1.4 & §6.7).
    sensitive_range: Option<(usize, usize)>,
}

impl Clone for PacketBuf {
    fn clone(&self) -> Self {
        Self {
            buf: self.buf.clone(),
            head: self.head,
            tail: self.tail,
            sensitive_range: self.sensitive_range,
        }
    }
}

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

impl Eq for PacketBuf {}

impl Drop for PacketBuf {
    #[inline]
    fn drop(&mut self) {
        self.wipe_sensitive();
    }
}

impl PacketBuf {
    /// Allocates an empty `PacketBuf` with room for `payload_capacity` payload bytes plus
    /// `64 B` headroom and `64 B` tailroom.
    #[must_use]
    pub fn with_capacity(payload_capacity: usize) -> Self {
        let total = HEADROOM_BYTES
            .saturating_add(payload_capacity)
            .saturating_add(TAILROOM_BYTES);
        Self {
            buf: vec![0u8; total],
            head: HEADROOM_BYTES,
            tail: HEADROOM_BYTES,
            sensitive_range: None,
        }
    }

    /// Allocates a `PacketBuf` with `payload_len` zeroed payload bytes plus headroom and tailroom.
    #[must_use]
    pub fn with_payload_len(payload_len: usize) -> Self {
        let mut pkt = Self::with_capacity(payload_len);
        pkt.tail = HEADROOM_BYTES + payload_len;
        pkt
    }

    /// Allocates a `PacketBuf` initialized with a copy of `payload`, preserving `64 B`
    /// headroom before and `64 B` tailroom after the payload.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Self {
        let mut pkt = Self::with_capacity(payload.len());
        let end = HEADROOM_BYTES + payload.len();
        pkt.buf[HEADROOM_BYTES..end].copy_from_slice(payload);
        pkt.tail = end;
        pkt
    }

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

    /// Returns the active payload bytes.
    #[must_use]
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.buf[self.head..self.tail]
    }

    /// Returns a mutable slice of the active payload bytes.
    #[must_use]
    #[inline]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.head..self.tail]
    }

    /// Returns the active payload length in bytes.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.tail - self.head
    }

    /// Returns `true` when the active payload length is zero.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns the remaining leading headroom available for [`Self::prepend_header`].
    #[must_use]
    #[inline]
    pub const fn headroom(&self) -> usize {
        self.head
    }

    /// Returns the remaining trailing tailroom available for [`Self::extend_tail`] / [`Self::append_tag`].
    #[must_use]
    #[inline]
    pub fn tailroom(&self) -> usize {
        self.buf.len() - self.tail
    }

    /// Prepends `header` into reserved headroom without copying the payload or reallocating.
    pub fn prepend_header(&mut self, header: &[u8]) -> Result<(), CoreError> {
        if header.len() > self.head {
            return Err(CoreError::InvalidParameter);
        }
        let new_head = self.head - header.len();
        self.buf[new_head..self.head].copy_from_slice(header);
        self.head = new_head;
        Ok(())
    }

    /// Reserves `len` bytes in front of the current payload and returns them for in-place writes.
    pub fn prepend_mut(&mut self, len: usize) -> Result<&mut [u8], CoreError> {
        if len > self.head {
            return Err(CoreError::InvalidParameter);
        }
        let new_head = self.head - len;
        let old_head = self.head;
        self.head = new_head;
        Ok(&mut self.buf[new_head..old_head])
    }

    /// Strips `len` bytes from the front of the active payload and returns the stripped slice.
    pub fn strip_header(&mut self, len: usize) -> Result<&[u8], CoreError> {
        if len > self.len() {
            return Err(CoreError::Malformed);
        }
        let start = self.head;
        self.head += len;
        Ok(&self.buf[start..self.head])
    }

    /// Appends `data` into reserved tailroom without copying the payload or reallocating.
    pub fn extend_tail(&mut self, data: &[u8]) -> Result<(), CoreError> {
        if data.len() > self.tailroom() {
            return Err(CoreError::InvalidParameter);
        }
        let new_tail = self.tail + data.len();
        self.buf[self.tail..new_tail].copy_from_slice(data);
        self.tail = new_tail;
        Ok(())
    }

    /// Appends a 16-byte AEAD authentication tag into reserved tailroom in place.
    pub fn append_tag(&mut self, tag: &[u8; 16]) -> Result<(), CoreError> {
        self.extend_tail(tag)
    }

    /// Strips `len` bytes from the end of the active payload and returns the stripped slice.
    pub fn strip_tail(&mut self, len: usize) -> Result<&[u8], CoreError> {
        if len > self.len() {
            return Err(CoreError::Malformed);
        }
        let old_tail = self.tail;
        self.tail -= len;
        Ok(&self.buf[self.tail..old_tail])
    }

    /// Returns the writable spare payload region after `tail` while preserving [`TAILROOM_BYTES`].
    #[must_use]
    pub fn spare_payload(&mut self) -> &mut [u8] {
        let limit = self.buf.len().saturating_sub(TAILROOM_BYTES);
        if self.tail >= limit {
            &mut []
        } else {
            &mut self.buf[self.tail..limit]
        }
    }

    /// Advances `tail` by `written` bytes after writing into [`Self::spare_payload`].
    pub fn advance_payload(&mut self, written: usize) -> Result<(), CoreError> {
        let limit = self.buf.len().saturating_sub(TAILROOM_BYTES);
        let available = limit.saturating_sub(self.tail);
        if written > available {
            return Err(CoreError::InvalidParameter);
        }
        self.tail += written;
        Ok(())
    }

    /// Truncates the active payload to `new_len` bytes without moving `head`.
    pub fn truncate(&mut self, new_len: usize) -> Result<(), CoreError> {
        if new_len > self.len() {
            return Err(CoreError::InvalidParameter);
        }
        self.tail = self.head + new_len;
        Ok(())
    }

    /// Zeroizes the active payload bytes (plus any tracked sensitive range) in place with
    /// zero heap allocations.
    #[inline]
    pub fn zeroize_payload(&mut self) {
        self.buf[self.head..self.tail].zeroize();
        self.wipe_sensitive();
    }

    /// Zeroizes a payload-relative byte `range` in place with zero heap allocations.
    ///
    /// Out-of-bounds endpoints are clamped to the active payload length without panicking.
    #[inline]
    pub fn zeroize_range(&mut self, range: Range<usize>) {
        let len = self.len();
        let start = range.start.min(len);
        let end = range.end.min(len);
        if start < end {
            self.buf[self.head + start..self.head + end].zeroize();
        }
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

    /// Wipes any residual tracked sensitive bytes lying outside `[self.head..self.tail]`
    /// and clears `sensitive_range`.
    ///
    /// Invoked exclusively at the end of [`crate::crypto::cipher::DatagramTx::seal`] strictly AFTER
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

    #[inline]
    fn wipe_sensitive(&mut self) {
        if let Some((start, end)) = self.sensitive_range.take() {
            let clamped_end = end.min(self.buf.len());
            if start < clamped_end {
                self.buf[start..clamped_end].zeroize();
            }
        }
    }

    /// Appends `pad_len` explicit zero bytes (`0x00`) at `self.tail` while ensuring at least
    /// `min_tailroom` trailing bytes remain after the padded payload.
    ///
    /// - Fast path (`self.tailroom() >= pad_len + min_tailroom`): performs **zero heap
    ///   allocations**, explicitly zeroes `self.buf[self.tail..self.tail + pad_len]` (preventing
    ///   stale residue leaks on reused `reset()` / `strip_tail()` buffers), and advances `self.tail`.
    /// - Reallocation path: grows the backing buffer while keeping `self.head` unchanged.
    ///   If `self.is_sensitive()`, copies active payload into a fresh zero-initialized buffer,
    ///   explicitly calls `self.wipe_sensitive()` on the old backing buffer BEFORE freeing it,
    ///   swaps in the new buffer, and sets `self.sensitive_range` to
    ///   `(old_head < old_tail).then_some((old_head, old_tail))`.
    pub(crate) fn append_zero_pad_preserving_tailroom(
        &mut self,
        pad_len: usize,
        min_tailroom: usize,
    ) {
        let needed = pad_len.saturating_add(min_tailroom);
        if self.tailroom() >= needed {
            if pad_len > 0 {
                let new_tail = self.tail + pad_len;
                self.buf[self.tail..new_tail].fill(0u8);
                self.tail = new_tail;
            }
            return;
        }
        let new_total = self.tail.saturating_add(needed);
        if self.sensitive_range.is_some() {
            let mut new_buf = vec![0u8; new_total];
            let old_head = self.head;
            let old_tail = self.tail;
            if old_head < old_tail {
                new_buf[old_head..old_tail].copy_from_slice(&self.buf[old_head..old_tail]);
            }
            // Fail-closed zeroization: wipe the old sensitive backing buffer BEFORE freeing it.
            self.wipe_sensitive();
            self.buf = new_buf;
            self.sensitive_range = (old_head < old_tail).then_some((old_head, old_tail));
            self.tail = old_tail + pad_len;
        } else {
            self.buf.resize(new_total, 0u8);
            if pad_len > 0 {
                let new_tail = self.tail + pad_len;
                self.buf[self.tail..new_tail].fill(0u8);
                self.tail = new_tail;
            }
        }
    }

    /// Resets cursors back to the default `HEADROOM_BYTES` origin so the backing buffer can be reused.
    ///
    /// Automatically zeroizes any tracked sensitive range before releasing cursors.
    pub fn reset(&mut self) {
        self.wipe_sensitive();
        let origin = HEADROOM_BYTES.min(self.buf.len());
        self.head = origin;
        self.tail = origin;
    }

    #[cfg(test)]
    pub(crate) fn raw_backing_bytes(&self) -> &[u8] {
        &self.buf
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

impl AsRef<[u8]> for PacketBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.payload()
    }
}

impl fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketBuf")
            .field("len", &self.len())
            .field("headroom", &self.headroom())
            .field("tailroom", &self.tailroom())
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn packet_buf_preserves_pointer_and_bounds() {
        let mut pkt = PacketBuf::from_payload(b"hello confluence");
        let orig_ptr = pkt.payload().as_ptr();
        assert_eq!(pkt.headroom(), HEADROOM_BYTES);
        assert_eq!(pkt.tailroom(), TAILROOM_BYTES);

        // Prepend 9B E2E header + 5B hop header + 12B outer wrapper, append 4 x 16B tags.
        pkt.prepend_header(&[1u8; 9]).unwrap();
        pkt.prepend_header(&[2u8; 5]).unwrap();
        pkt.prepend_header(&[3u8; 12]).unwrap();
        for i in 0..4u8 {
            pkt.append_tag(&[i; 16]).unwrap();
        }
        assert_eq!(pkt.tailroom(), 0);
        assert_eq!(pkt.append_tag(&[0; 16]), Err(CoreError::InvalidParameter));

        // Strip everything back and confirm original payload pointer is identical.
        assert_eq!(pkt.strip_header(12).unwrap(), &[3u8; 12]);
        assert_eq!(pkt.strip_header(5).unwrap(), &[2u8; 5]);
        assert_eq!(pkt.strip_header(9).unwrap(), &[1u8; 9]);
        for i in (0..4u8).rev() {
            assert_eq!(pkt.strip_tail(16).unwrap(), &[i; 16]);
        }
        assert_eq!(pkt.payload(), b"hello confluence");
        assert_eq!(pkt.payload().as_ptr(), orig_ptr);
    }

    #[test]
    fn spare_payload_preserves_tailroom() {
        let mut pkt = PacketBuf::with_capacity(128);
        assert_eq!(pkt.spare_payload().len(), 128);
        pkt.spare_payload()[..5].copy_from_slice(b"abcde");
        pkt.advance_payload(5).unwrap();
        assert_eq!(pkt.payload(), b"abcde");
        assert_eq!(pkt.tailroom(), 123 + TAILROOM_BYTES);
        assert_eq!(pkt.advance_payload(124), Err(CoreError::InvalidParameter));
    }

    #[test]
    fn packet_buf_zeroize_payload_range_and_sensitive_reset() {
        let secret = b"01234567secret-cred-bytes";
        let mut pkt = PacketBuf::from_payload(secret);
        let orig_ptr = pkt.payload().as_ptr();

        // Partial range wipe (with out-of-bounds clamp safety).
        pkt.zeroize_range(8..100);
        assert_eq!(&pkt.payload()[..8], b"01234567");
        assert!(pkt.payload()[8..].iter().all(|&b| b == 0));
        assert_eq!(pkt.payload().as_ptr(), orig_ptr);

        // Full payload wipe.
        pkt.zeroize_payload();
        assert!(pkt.payload().iter().all(|&b| b == 0));

        // Sensitive range automatically wipes backing storage on reset().
        let mut sens = PacketBuf::from_payload(b"sensitive-renew-token");
        sens.mark_payload_sensitive();
        assert!(sens.is_sensitive());
        sens.reset();
        assert!(!sens.is_sensitive());
        assert!(
            sens.raw_backing_bytes().iter().all(|&b| b == 0),
            "backing storage must be zeroed on reset of sensitive PacketBuf"
        );
    }

    #[test]
    fn mark_payload_sensitive_envelope_empty_noop_and_clone_inheritance() {
        // Empty payload is a no-op.
        let mut empty = PacketBuf::with_capacity(64);
        empty.mark_payload_sensitive();
        assert!(!empty.is_sensitive());

        // Repeated calls expand tracked envelope across prepend/strip/extend/truncate.
        let mut pkt = PacketBuf::from_payload(b"middle-secret");
        pkt.mark_payload_sensitive();
        assert!(pkt.is_sensitive());
        pkt.prepend_header(b"HEAD-SECRET").unwrap();
        pkt.extend_tail(b"TAIL-SECRET").unwrap();
        pkt.mark_payload_sensitive();
        // Strip header & truncate payload so secrets reside outside active [head..tail].
        pkt.strip_header(11).unwrap();
        pkt.strip_tail(11).unwrap();
        pkt.truncate(4).unwrap();
        assert!(pkt.is_sensitive());

        // Clone inherits tracked sensitive range independently.
        let mut cloned = pkt.clone();
        assert!(cloned.is_sensitive());
        pkt.reset();
        assert!(!pkt.is_sensitive());
        assert!(
            pkt.raw_backing_bytes().iter().all(|&b| b == 0),
            "expanded sensitive envelope (stripped headroom + truncated tail) MUST be zeroed"
        );
        // Clone stays sensitive and still wipes its own backing storage on reset.
        assert!(cloned.is_sensitive());
        cloned.reset();
        assert!(!cloned.is_sensitive());
        assert!(cloned.raw_backing_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn from_vec_margins_prefix_zeroize_spare_payload_and_capacity_preservation() {
        // Empty Vec::new() reserves full headroom and tailroom.
        let mut empty = PacketBuf::from_vec(Vec::new());
        assert_eq!(empty.headroom(), HEADROOM_BYTES);
        assert_eq!(empty.tailroom(), TAILROOM_BYTES);
        assert!(empty.is_empty());
        empty.reset();
        assert_eq!(empty.spare_payload().len(), 0);

        // Short payload (< HEADROOM_BYTES): leading 0..len prefix in headroom is zeroized.
        let short_data = vec![0xAAu8; 17];
        let short_pkt = PacketBuf::from_vec(short_data.clone());
        assert_eq!(short_pkt.headroom(), HEADROOM_BYTES);
        assert_eq!(short_pkt.tailroom(), TAILROOM_BYTES);
        assert_eq!(short_pkt.payload(), short_data.as_slice());
        assert!(
            short_pkt.raw_backing_bytes()[..HEADROOM_BYTES]
                .iter()
                .all(|&b| b == 0),
            "leading headroom prefix must be zeroized after right-shift"
        );
        assert!(
            short_pkt.raw_backing_bytes()[HEADROOM_BYTES + 17..]
                .iter()
                .all(|&b| b == 0)
        );

        // Long payload (> HEADROOM_BYTES) with pre-reserved capacity > len + 128.
        let mut pre_reserved = Vec::with_capacity(512);
        let long_payload: Vec<u8> = (0..100u8).map(|i| i.wrapping_add(1)).collect();
        pre_reserved.extend_from_slice(&long_payload);
        let orig_cap = pre_reserved.capacity();
        assert!(orig_cap >= long_payload.len() + HEADROOM_BYTES + TAILROOM_BYTES);

        let long_pkt: PacketBuf = pre_reserved.into();
        assert_eq!(long_pkt.headroom(), HEADROOM_BYTES);
        assert_eq!(long_pkt.tailroom(), TAILROOM_BYTES);
        assert_eq!(long_pkt.payload(), long_payload.as_slice());
        assert!(
            long_pkt.raw_backing_bytes()[..HEADROOM_BYTES]
                .iter()
                .all(|&b| b == 0),
            "overlapping leading headroom bytes must be zeroized after shift"
        );

        // Post-reset spare_payload() equals payload.len() (100), not Vec::capacity() (512).
        let mut reset_copy = long_pkt.clone();
        reset_copy.reset();
        assert_eq!(reset_copy.spare_payload().len(), long_payload.len());

        // Preserves Vec::capacity() across into_vec().
        let extracted = long_pkt.into_vec().unwrap();
        assert_eq!(extracted, long_payload);
        assert_eq!(extracted.capacity(), orig_cap);
    }

    #[test]
    fn into_vec_non_sensitive_and_fail_closed_sensitive_security_proofs() {
        // Non-sensitive: fresh, prepended, stripped, empty, and TryFrom.
        let mut pkt = PacketBuf::with_capacity(256);
        pkt.spare_payload()[..8].copy_from_slice(b"12345678");
        pkt.advance_payload(8).unwrap();
        pkt.prepend_header(b"HDR:").unwrap();
        pkt.extend_tail(b":TAG").unwrap();
        let expected_cap = pkt.raw_backing_bytes().len();
        let v1: Vec<u8> = Vec::try_from(pkt).unwrap();
        assert_eq!(v1, b"HDR:12345678:TAG");
        assert!(v1.capacity() >= expected_cap);

        let mut stripped = PacketBuf::from_payload(b"XXpayloadYY");
        stripped.strip_header(2).unwrap();
        stripped.strip_tail(2).unwrap();
        assert_eq!(stripped.into_vec().unwrap(), b"payload");

        let empty = PacketBuf::with_capacity(32);
        assert_eq!(empty.into_vec().unwrap(), Vec::<u8>::new());

        // Sensitive fail-closed security proofs:
        // 1. Marked packet -> InvalidParameter.
        let mut s1 = PacketBuf::from_payload(b"secret-1");
        s1.mark_payload_sensitive();
        assert_eq!(s1.into_vec(), Err(CoreError::InvalidParameter));

        // 2. Marked then truncate(0) -> InvalidParameter.
        let mut s2 = PacketBuf::from_payload(b"secret-2");
        s2.mark_payload_sensitive();
        s2.truncate(0).unwrap();
        assert!(s2.is_empty());
        assert!(s2.is_sensitive());
        assert_eq!(s2.into_vec(), Err(CoreError::InvalidParameter));

        // 3. Marked then strip_header(len) -> InvalidParameter.
        let mut s3 = PacketBuf::from_payload(b"secret-3");
        s3.mark_payload_sensitive();
        let n3 = s3.len();
        s3.strip_header(n3).unwrap();
        assert!(s3.is_empty());
        assert!(s3.is_sensitive());
        assert_eq!(s3.into_vec(), Err(CoreError::InvalidParameter));

        // 4. Marked then strip_tail(len) -> InvalidParameter.
        let mut s3b = PacketBuf::from_payload(b"secret-3b");
        s3b.mark_payload_sensitive();
        let n3b = s3b.len();
        s3b.strip_tail(n3b).unwrap();
        assert!(s3b.is_sensitive());
        assert_eq!(s3b.into_vec(), Err(CoreError::InvalidParameter));

        // 5. Marked then partial zeroize_range(0..half) -> InvalidParameter.
        let mut s4 = PacketBuf::from_payload(b"secret-4");
        s4.mark_payload_sensitive();
        let half = s4.len() / 2;
        s4.zeroize_range(0..half);
        assert!(s4.is_sensitive());
        assert_eq!(s4.into_vec(), Err(CoreError::InvalidParameter));

        // 6. Cloned marked packet -> InvalidParameter.
        let mut s5 = PacketBuf::from_payload(b"secret-5");
        s5.mark_payload_sensitive();
        let s5_clone = s5.clone();
        assert_eq!(Vec::try_from(s5_clone), Err(CoreError::InvalidParameter));
        assert_eq!(s5.into_vec(), Err(CoreError::InvalidParameter));

        // 7. Marked then zeroize_payload() -> is_sensitive() == false, into_vec() returns all-zero Ok.
        let mut s6 = PacketBuf::from_payload(b"secret-6");
        s6.mark_payload_sensitive();
        s6.zeroize_payload();
        assert!(!s6.is_sensitive());
        let wiped = s6.into_vec().unwrap();
        assert_eq!(wiped, vec![0u8; 8]);

        // 8. Marked then reset() -> is_sensitive() == false, into_vec() returns empty Ok.
        let mut s7 = PacketBuf::from_payload(b"secret-7");
        s7.mark_payload_sensitive();
        s7.reset();
        assert!(!s7.is_sensitive());
        let recycled = s7.into_vec().unwrap();
        assert!(recycled.is_empty());
    }

    #[test]
    fn partial_eq_is_payload_scoped_and_equivalence_relation_across_sensitivity() {
        let a = PacketBuf::from_payload(b"same-payload");

        // Different backing capacity (with_capacity(1500) + stale tail bytes after reset).
        let mut b = PacketBuf::with_capacity(1500);
        b.spare_payload()[..24].copy_from_slice(b"STALE-DATA-THAT-LINGERS!");
        b.advance_payload(24).unwrap();
        b.reset();
        b.spare_payload()[..12].copy_from_slice(b"same-payload");
        b.advance_payload(12).unwrap();

        // Different head/tail offsets with dirty stripped headroom/tailroom residue.
        let mut c = PacketBuf::from_payload(b"DIRTY-HDR-same-payload-DIRTY-TAG");
        c.strip_header(10).unwrap();
        c.strip_tail(10).unwrap();

        // Sensitive copy of identical payload.
        let mut d = PacketBuf::from_payload(b"same-payload");
        d.mark_payload_sensitive();

        // Reflexivity, symmetry, transitivity across all four representations.
        let all = [&a, &b, &c, &d];
        for x in all {
            assert_eq!(x, x);
            for y in all {
                assert_eq!(x, y);
                assert_eq!(y, x);
            }
        }

        // Different payload content and different lengths with sensitive and non-sensitive operands.
        let mut diff_same_len = PacketBuf::from_payload(b"same-payloaX");
        let diff_len = PacketBuf::from_payload(b"same-payload!");
        assert_ne!(a, diff_same_len);
        assert_ne!(d, diff_same_len);
        assert_ne!(diff_same_len, d);
        assert_ne!(d, diff_len);
        assert_ne!(diff_len, d);
        diff_same_len.mark_payload_sensitive();
        assert_ne!(d, diff_same_len);
        assert_ne!(a, diff_same_len);
    }

    #[test]
    fn append_zero_pad_zero_fills_reused_buffer_and_preserves_sensitive_zeroization() {
        // 1. Reused `reset()` buffer with dirty 0xAA tail residue MUST be explicitly zero-filled
        //    on the non-reallocating fast path (keeping interior payload pointer identical).
        let mut reused = PacketBuf::with_capacity(512);
        reused.spare_payload()[..256].fill(0xAA);
        reused.advance_payload(256).unwrap();
        reused.reset();
        reused.spare_payload()[..8].copy_from_slice(b"PAYLOAD!");
        reused.advance_payload(8).unwrap();
        let orig_ptr = reused.payload().as_ptr();

        reused.append_zero_pad_preserving_tailroom(64, TAILROOM_BYTES);
        assert_eq!(reused.payload().as_ptr(), orig_ptr);
        assert_eq!(&reused.payload()[..8], b"PAYLOAD!");
        assert!(
            reused.payload()[8..].iter().all(|&b| b == 0),
            "reused PacketBuf fast path MUST zero-fill dirty tail residue"
        );
        assert!(reused.tailroom() >= TAILROOM_BYTES);

        // 2. Non-sensitive reallocation path when dirty bytes exist between tail and buf.len().
        let mut dirty_realloc = PacketBuf::from_payload(b"0123456789ABCDEF");
        dirty_realloc.truncate(4).unwrap();
        assert_eq!(dirty_realloc.payload(), b"0123");
        dirty_realloc.append_zero_pad_preserving_tailroom(128, TAILROOM_BYTES);
        assert_eq!(&dirty_realloc.payload()[..4], b"0123");
        assert!(dirty_realloc.payload()[4..].iter().all(|&b| b == 0));
        assert!(dirty_realloc.tailroom() >= TAILROOM_BYTES);

        // 3. Sensitive reallocation path preserves sensitivity, copies active bytes, and zeroes pad.
        let mut sens = PacketBuf::from_payload(b"TOP-SECRET-TOKEN");
        sens.mark_payload_sensitive();
        assert!(sens.is_sensitive());
        sens.append_zero_pad_preserving_tailroom(256, TAILROOM_BYTES);
        assert!(sens.is_sensitive());
        assert_eq!(&sens.payload()[..16], b"TOP-SECRET-TOKEN");
        assert!(sens.payload()[16..].iter().all(|&b| b == 0));
        assert!(sens.tailroom() >= TAILROOM_BYTES);
        // `into_vec()` still fails closed while sensitive!
        assert_eq!(sens.clone().into_vec(), Err(CoreError::InvalidParameter));
        sens.reset();
        assert!(!sens.is_sensitive());
        assert!(sens.raw_backing_bytes().iter().all(|&b| b == 0));

        // 4. Truncated-empty sensitive buffer reallocation wipes old sensitive bytes and clears
        //    `sensitive_range` cleanly (`(head < tail).then_some(...)`).
        let mut empty_sens = PacketBuf::from_payload(b"WIPED-BEFORE-FREE");
        empty_sens.mark_payload_sensitive();
        empty_sens.truncate(0).unwrap();
        assert!(empty_sens.is_sensitive());
        empty_sens.append_zero_pad_preserving_tailroom(128, TAILROOM_BYTES);
        assert!(!empty_sens.is_sensitive());
        assert!(empty_sens.payload().iter().all(|&b| b == 0));
        assert!(empty_sens.raw_backing_bytes().iter().all(|&b| b == 0));
    }
}
