//! Runtime-agnostic [`PadPolicy`] implementations and universal `EXT_PAD` (`0xFE`) wire helpers.
//!
//! Provides zero-extra-dependency, deterministic padding policies built on `confluence-core`'s
//! [`PadPolicy`] / [`PadFrameKind`] seam and keyed BLAKE3 XOF (zero OS entropy required),
//! alongside stream and datagram wire helpers for the universal extension padding opcode
//! [`EXT_PAD_OPCODE`] (`0xFE`):
//!
//! - **Policies:** [`FixedPadPolicy`], [`DeterministicPadPolicy`], [`AdaptivePadPolicy`], and
//!   per-link/per-stream [`ExtPadPolicy`] helper with built-in frame indexing and MTU/cap clamping.
//! - **Stream helpers:** [`append_ext_pad_frame`], [`write_ext_pad_frame`], and
//!   [`drain_ext_pad_payload`] using explicit `0x00` zero-fill and fixed stack buffers.
//! - **Datagram helpers:** [`wrap_ext_datagram_pad`] (zero-copy in-place),
//!   [`wrap_ext_datagram_pad_alloc`], [`wrap_ext_datagram_pad_vec`], [`strip_ext_datagram_pad`]
//!   (zero-copy in-place), and [`strip_ext_datagram_pad_slice`].
//! - **Receiver DoS guard:** [`ExtPadRxGuard`] enforcing [`MAX_CONSECUTIVE_EXT_PAD`] (`1`) and
//!   per-frame pad-length caps (`<= MAX_EXT_PAD_LEN = 2048 B`).

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::channel::{
    PadFrameKind, PadPolicy, StreamRead, StreamReadExt, StreamWrite, StreamWriteExt,
};
use confluence_core::{CoreError, PacketBuf};

pub use crate::opcodes::{
    EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE, MAX_CONSECUTIVE_EXT_PAD, MAX_EXT_PAD_LEN,
    encode_ext_pad_header, parse_ext_pad_header,
};

const PAD_XOF_DOMAIN: &[u8] = b"confluence-std-pad-v1";
const ZERO_STACK_CHUNK: [u8; 512] = [0u8; 512];

#[inline]
const fn kind_tag(kind: PadFrameKind) -> u8 {
    match kind {
        PadFrameKind::Setup => 1,
        PadFrameKind::HopControl => 2,
        PadFrameKind::E2eControl => 3,
        PadFrameKind::Data => 4,
    }
}

/// Deterministically samples a uniform integer in `[min, max]` using keyed BLAKE3.
#[inline]
fn blake3_uniform_inclusive(
    seed: &[u8; 32],
    counter: u64,
    kind: PadFrameKind,
    frame_index: u64,
    wire_len: usize,
    min: usize,
    max: usize,
) -> usize {
    let low = min.min(max);
    let high = min.max(max);
    let span = high - low;
    if span == 0 {
        return low;
    }

    let mut hasher = blake3::Hasher::new_keyed(seed);
    hasher.update(PAD_XOF_DOMAIN);
    hasher.update(&counter.to_be_bytes());
    hasher.update(&[kind_tag(kind)]);
    hasher.update(&frame_index.to_be_bytes());
    hasher.update(&(wire_len as u64).to_be_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let r = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);

    let range = u128::from(span as u64).saturating_add(1);
    let offset = ((u128::from(r).saturating_mul(range)) >> 64) as usize;
    low.saturating_add(offset.min(span))
}

// ---------------------------------------------------------------------------
// FixedPadPolicy
// ---------------------------------------------------------------------------

/// Constant per-frame-kind [`PadPolicy`] emitting fixed additional byte counts.
///
/// Useful for deterministic conformance tests and predictable traffic profiles where control
/// frames or the initial `first_n_data` data frames receive fixed padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedPadPolicy {
    /// Additional wire bytes requested for [`PadFrameKind::Setup`] frames.
    pub setup_pad: usize,
    /// Additional wire bytes requested for [`PadFrameKind::HopControl`] frames.
    pub hop_control_pad: usize,
    /// Additional wire bytes requested for [`PadFrameKind::E2eControl`] frames.
    pub e2e_control_pad: usize,
    /// Additional wire bytes requested for [`PadFrameKind::Data`] frames.
    pub data_pad: usize,
    /// Optional cap restricting `data_pad` to `frame_index < n` (`None` pads all data frames).
    pub first_n_data: Option<u64>,
}

impl FixedPadPolicy {
    /// Creates a [`FixedPadPolicy`] with explicit per-kind byte counts.
    #[must_use]
    pub const fn new(
        setup_pad: usize,
        hop_control_pad: usize,
        e2e_control_pad: usize,
        data_pad: usize,
    ) -> Self {
        Self {
            setup_pad,
            hop_control_pad,
            e2e_control_pad,
            data_pad,
            first_n_data: None,
        }
    }

    /// Creates a [`FixedPadPolicy`] requesting `bytes` for every frame kind.
    #[must_use]
    pub const fn uniform(bytes: usize) -> Self {
        Self::new(bytes, bytes, bytes, bytes)
    }

    /// Creates a [`FixedPadPolicy`] padding only setup and control frames (`Data` = `0 B`).
    #[must_use]
    pub const fn control_only(bytes: usize) -> Self {
        Self::new(bytes, bytes, bytes, 0)
    }

    /// Restricts [`Self::data_pad`] to frames with `frame_index < limit` (`None` = all frames).
    #[must_use]
    pub const fn with_first_n_data(mut self, limit: Option<u64>) -> Self {
        self.first_n_data = limit;
        self
    }
}

impl PadPolicy for FixedPadPolicy {
    #[inline]
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, _wire_len: usize) -> usize {
        match kind {
            PadFrameKind::Setup => self.setup_pad,
            PadFrameKind::HopControl => self.hop_control_pad,
            PadFrameKind::E2eControl => self.e2e_control_pad,
            PadFrameKind::Data => {
                if self.first_n_data.is_some_and(|n| frame_index >= n) {
                    0
                } else {
                    self.data_pad
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DeterministicPadPolicy (Keyed BLAKE3 XOF + Atomic Counter)
// ---------------------------------------------------------------------------

/// Seeded, lock-free [`PadPolicy`] deriving uniform randomized pad lengths via keyed BLAKE3 XOF.
///
/// Requires zero OS RNG dependencies: identical `[u8; 32]` seeds produce 100% reproducible
/// sequences in tests while mixing a wait-free atomic call counter so repeated stateless replies
/// (e.g., `frame_index == 0`) still receive distinct pad lengths.
pub struct DeterministicPadPolicy {
    seed: [u8; 32],
    counter: AtomicU64,
    setup_range: (usize, usize),
    hop_control_range: (usize, usize),
    e2e_control_range: (usize, usize),
    data_range: (usize, usize),
    first_n_data: Option<u64>,
}

impl Clone for DeterministicPadPolicy {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed,
            counter: AtomicU64::new(self.counter.load(Ordering::Relaxed)),
            setup_range: self.setup_range,
            hop_control_range: self.hop_control_range,
            e2e_control_range: self.e2e_control_range,
            data_range: self.data_range,
            first_n_data: self.first_n_data,
        }
    }
}

impl fmt::Debug for DeterministicPadPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeterministicPadPolicy")
            .field("setup_range", &self.setup_range)
            .field("hop_control_range", &self.hop_control_range)
            .field("e2e_control_range", &self.e2e_control_range)
            .field("data_range", &self.data_range)
            .field("first_n_data", &self.first_n_data)
            .finish_non_exhaustive()
    }
}

impl DeterministicPadPolicy {
    /// Creates a [`DeterministicPadPolicy`] seeded by `seed` with default control-focused ranges
    /// (`Setup`: `32..=256`, `HopControl`/`E2eControl`: `16..=128`, `Data`: `0..=0`).
    #[must_use]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: AtomicU64::new(0),
            setup_range: (32, 256),
            hop_control_range: (16, 128),
            e2e_control_range: (16, 128),
            data_range: (0, 0),
            first_n_data: None,
        }
    }

    /// Creates a [`DeterministicPadPolicy`] using the same inclusive `[min, max]` range for every
    /// frame kind.
    #[must_use]
    pub const fn uniform_range(seed: [u8; 32], min: usize, max: usize) -> Self {
        Self {
            seed,
            counter: AtomicU64::new(0),
            setup_range: (min, max),
            hop_control_range: (min, max),
            e2e_control_range: (min, max),
            data_range: (min, max),
            first_n_data: None,
        }
    }

    /// Sets the inclusive `[min, max]` pad byte range for [`PadFrameKind::Setup`].
    #[must_use]
    pub const fn with_setup_range(mut self, min: usize, max: usize) -> Self {
        self.setup_range = (min, max);
        self
    }

    /// Sets the inclusive `[min, max]` pad byte range for [`PadFrameKind::HopControl`].
    #[must_use]
    pub const fn with_hop_control_range(mut self, min: usize, max: usize) -> Self {
        self.hop_control_range = (min, max);
        self
    }

    /// Sets the inclusive `[min, max]` pad byte range for [`PadFrameKind::E2eControl`].
    #[must_use]
    pub const fn with_e2e_control_range(mut self, min: usize, max: usize) -> Self {
        self.e2e_control_range = (min, max);
        self
    }

    /// Sets the inclusive `[min, max]` pad byte range for [`PadFrameKind::Data`].
    #[must_use]
    pub const fn with_data_range(mut self, min: usize, max: usize) -> Self {
        self.data_range = (min, max);
        self
    }

    /// Restricts [`PadFrameKind::Data`] padding to `frame_index < limit` (`None` = all frames).
    #[must_use]
    pub const fn with_first_n_data(mut self, limit: Option<u64>) -> Self {
        self.first_n_data = limit;
        self
    }
}

impl PadPolicy for DeterministicPadPolicy {
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize {
        let (min, max) = match kind {
            PadFrameKind::Setup => self.setup_range,
            PadFrameKind::HopControl => self.hop_control_range,
            PadFrameKind::E2eControl => self.e2e_control_range,
            PadFrameKind::Data => {
                if self.first_n_data.is_some_and(|n| frame_index >= n) {
                    return 0;
                }
                self.data_range
            }
        };
        if min == 0 && max == 0 {
            return 0;
        }
        let c = self.counter.fetch_add(1, Ordering::Relaxed);
        blake3_uniform_inclusive(&self.seed, c, kind, frame_index, wire_len, min, max)
    }
}

// ---------------------------------------------------------------------------
// AdaptivePadPolicy (Bucket Alignment + Keyed BLAKE3 Jitter + Bulk Decay)
// ---------------------------------------------------------------------------

/// Adaptive bucket-aligned [`PadPolicy`] seeded by `[u8; 32]` via keyed BLAKE3 XOF.
///
/// Quantizes small handshake/control frames up to a configurable `bucket_size` quantum plus
/// randomized jitter to mask fixed control frame lengths, while decaying steady-state bulk data
/// frames (`frame_index >= first_n_data` or `wire_len >= data_size_threshold`) to `0 B`.
pub struct AdaptivePadPolicy {
    seed: [u8; 32],
    counter: AtomicU64,
    bucket_size: usize,
    control_jitter: (usize, usize),
    data_jitter: (usize, usize),
    first_n_data: Option<u64>,
    data_size_threshold: usize,
}

impl Clone for AdaptivePadPolicy {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed,
            counter: AtomicU64::new(self.counter.load(Ordering::Relaxed)),
            bucket_size: self.bucket_size,
            control_jitter: self.control_jitter,
            data_jitter: self.data_jitter,
            first_n_data: self.first_n_data,
            data_size_threshold: self.data_size_threshold,
        }
    }
}

impl fmt::Debug for AdaptivePadPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdaptivePadPolicy")
            .field("bucket_size", &self.bucket_size)
            .field("control_jitter", &self.control_jitter)
            .field("data_jitter", &self.data_jitter)
            .field("first_n_data", &self.first_n_data)
            .field("data_size_threshold", &self.data_size_threshold)
            .finish_non_exhaustive()
    }
}

impl AdaptivePadPolicy {
    /// Creates an [`AdaptivePadPolicy`] with recommended defaults:
    /// - `bucket_size = 64 B`
    /// - `control_jitter = (16, 128)`
    /// - `data_jitter = (0, 64)`
    /// - `first_n_data = Some(8)`
    /// - `data_size_threshold = 512 B`
    #[must_use]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: AtomicU64::new(0),
            bucket_size: 64,
            control_jitter: (16, 128),
            data_jitter: (0, 64),
            first_n_data: Some(8),
            data_size_threshold: 512,
        }
    }

    /// Sets the alignment quantum in bytes (`0` disables bucket alignment).
    #[must_use]
    pub const fn with_bucket_size(mut self, bucket_size: usize) -> Self {
        self.bucket_size = bucket_size;
        self
    }

    /// Sets the inclusive `[min, max]` randomized extra bytes added to `Setup`/`HopControl`/`E2eControl`.
    #[must_use]
    pub const fn with_control_jitter(mut self, min: usize, max: usize) -> Self {
        self.control_jitter = (min, max);
        self
    }

    /// Sets the inclusive `[min, max]` randomized extra bytes added to eligible `Data` frames.
    #[must_use]
    pub const fn with_data_jitter(mut self, min: usize, max: usize) -> Self {
        self.data_jitter = (min, max);
        self
    }

    /// Limits `Data` padding to the first `limit` data frames (`None` = no index cutoff).
    #[must_use]
    pub const fn with_first_n_data(mut self, limit: Option<u64>) -> Self {
        self.first_n_data = limit;
        self
    }

    /// Disables padding on `Data` frames whose unpadded `wire_len >= threshold`.
    #[must_use]
    pub const fn with_data_size_threshold(mut self, threshold: usize) -> Self {
        self.data_size_threshold = threshold;
        self
    }

    #[inline]
    fn bucket_align(&self, wire_len: usize) -> usize {
        if self.bucket_size == 0 {
            return 0;
        }
        let rem = wire_len % self.bucket_size;
        if rem == 0 { 0 } else { self.bucket_size - rem }
    }
}

impl PadPolicy for AdaptivePadPolicy {
    fn pad_len(&self, kind: PadFrameKind, frame_index: u64, wire_len: usize) -> usize {
        match kind {
            PadFrameKind::Setup | PadFrameKind::HopControl | PadFrameKind::E2eControl => {
                let align = self.bucket_align(wire_len);
                let c = self.counter.fetch_add(1, Ordering::Relaxed);
                let jitter = blake3_uniform_inclusive(
                    &self.seed,
                    c,
                    kind,
                    frame_index,
                    wire_len,
                    self.control_jitter.0,
                    self.control_jitter.1,
                );
                align.saturating_add(jitter)
            }
            PadFrameKind::Data => {
                if self.first_n_data.is_some_and(|n| frame_index >= n)
                    || wire_len >= self.data_size_threshold
                {
                    return 0;
                }
                let align = self.bucket_align(wire_len);
                let c = self.counter.fetch_add(1, Ordering::Relaxed);
                let jitter = blake3_uniform_inclusive(
                    &self.seed,
                    c,
                    kind,
                    frame_index,
                    wire_len,
                    self.data_jitter.0,
                    self.data_jitter.1,
                );
                align.saturating_add(jitter)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ExtPadPolicy & Receiver DoS Guard
// ---------------------------------------------------------------------------

/// Extension-level `EXT_PAD` (`0xFE`) helper pairing a [`PadPolicy`] with a monotonic per-stream
/// or per-link frame index and hard [`MAX_EXT_PAD_LEN`] (`2048 B`) / live-MTU clamping.
pub struct ExtPadPolicy {
    policy: Arc<dyn PadPolicy>,
    max_pad_len: usize,
    frame_index: AtomicU64,
}

impl Clone for ExtPadPolicy {
    fn clone(&self) -> Self {
        Self {
            policy: Arc::clone(&self.policy),
            max_pad_len: self.max_pad_len,
            frame_index: AtomicU64::new(0),
        }
    }
}

impl fmt::Debug for ExtPadPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtPadPolicy")
            .field("max_pad_len", &self.max_pad_len)
            .field("frame_index", &self.frame_index.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ExtPadPolicy {
    /// Creates an [`ExtPadPolicy`] wrapping `policy` with the default [`MAX_EXT_PAD_LEN`] (`2048 B`) cap.
    #[must_use]
    pub fn new(policy: Arc<dyn PadPolicy>) -> Self {
        Self {
            policy,
            max_pad_len: MAX_EXT_PAD_LEN,
            frame_index: AtomicU64::new(0),
        }
    }

    /// Overrides the maximum pad payload length (clamped to `<= MAX_EXT_PAD_LEN`).
    #[must_use]
    pub fn with_max_pad_len(mut self, max_pad_len: usize) -> Self {
        self.max_pad_len = max_pad_len.min(MAX_EXT_PAD_LEN);
        self
    }

    /// Borrows the underlying [`PadPolicy`].
    #[must_use]
    pub fn policy(&self) -> &Arc<dyn PadPolicy> {
        &self.policy
    }

    /// Returns the configured maximum pad payload length (`<= MAX_EXT_PAD_LEN`).
    #[must_use]
    pub const fn max_pad_len(&self) -> usize {
        self.max_pad_len
    }

    /// Computes the trailing `[0xFE | pad_len:u16 BE | zero_pad[pad_len]]` payload length for an
    /// outbound extension stream frame of length `wire_len`, or `None` when no padding should be
    /// emitted (`pad_len == 0`).
    #[must_use]
    pub fn next_stream_pad_len(&self, kind: PadFrameKind, wire_len: usize) -> Option<usize> {
        let idx = self.frame_index.fetch_add(1, Ordering::Relaxed);
        let req = self.policy.pad_len(kind, idx, wire_len);
        if req == 0 {
            return None;
        }
        Some(
            req.saturating_sub(EXT_PAD_HEADER_LEN)
                .min(self.max_pad_len)
                .min(usize::from(u16::MAX)),
        )
    }

    /// Computes the trailing zero-pad length for a `[0xFE | pad_len:u16 BE | inner | zero_pad]`
    /// datagram wrapper clamped strictly to `max_wire_mtu` and [`Self::max_pad_len`], or `None`
    /// when `pad_len == 0` or the 3-byte wrapper header does not fit within `max_wire_mtu`.
    #[must_use]
    pub fn next_datagram_pad_len(
        &self,
        kind: PadFrameKind,
        inner_wire_len: usize,
        max_wire_mtu: u16,
    ) -> Option<usize> {
        let idx = self.frame_index.fetch_add(1, Ordering::Relaxed);
        let req = self.policy.pad_len(kind, idx, inner_wire_len);
        if req == 0 {
            return None;
        }
        let mtu = usize::from(max_wire_mtu);
        if inner_wire_len.saturating_add(EXT_PAD_HEADER_LEN) > mtu {
            return None;
        }
        let room = mtu - EXT_PAD_HEADER_LEN - inner_wire_len;
        Some(
            req.saturating_sub(EXT_PAD_HEADER_LEN)
                .min(self.max_pad_len)
                .min(room)
                .min(usize::from(u16::MAX)),
        )
    }
}

/// Receiver-side DoS guard for stream [`EXT_PAD_OPCODE`] (`0xFE`) frames.
///
/// Enforces:
/// - No leading `0xFE` before the first real frame on a stream (unless initialized with
///   [`Self::after_real_frame`]);
/// - At most [`MAX_CONSECUTIVE_EXT_PAD`] (`1`) consecutive `0xFE` frame without an intervening
///   real frame;
/// - Pad payload length strictly bounded by `max_pad_len` (`<= MAX_EXT_PAD_LEN = 2048 B`).
#[derive(Debug, Clone, Copy)]
pub struct ExtPadRxGuard {
    seen_real_frame: bool,
    consecutive_pad: usize,
    max_pad_len: usize,
}

impl ExtPadRxGuard {
    /// Creates a guard requiring a real frame before any `0xFE` pad frame is accepted.
    #[must_use]
    pub const fn new(max_pad_len: usize) -> Self {
        let cap = if max_pad_len < MAX_EXT_PAD_LEN {
            max_pad_len
        } else {
            MAX_EXT_PAD_LEN
        };
        Self {
            seen_real_frame: false,
            consecutive_pad: 0,
            max_pad_len: cap,
        }
    }

    /// Creates a guard positioned immediately after an already-consumed real frame (e.g., right
    /// after `STRIPE_BIND` or `NOISE_LINK_HS_INIT`), permitting at most one trailing `0xFE` frame.
    #[must_use]
    pub const fn after_real_frame(max_pad_len: usize) -> Self {
        let mut g = Self::new(max_pad_len);
        g.seen_real_frame = true;
        g
    }

    /// Records receipt of a real non-pad frame, resetting the consecutive pad counter to `0`.
    #[inline]
    pub fn on_real_frame(&mut self) {
        self.seen_real_frame = true;
        self.consecutive_pad = 0;
    }

    /// Validates receipt of an [`EXT_PAD_OPCODE`] frame carrying `pad_len` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Malformed`] if no real frame preceded it, if more than
    /// [`MAX_CONSECUTIVE_EXT_PAD`] (`1`) consecutive pad frames arrive, or if
    /// `pad_len > self.max_pad_len`.
    #[inline]
    pub fn on_ext_pad(&mut self, pad_len: usize) -> Result<(), CoreError> {
        if !self.seen_real_frame {
            return Err(CoreError::Malformed);
        }
        self.consecutive_pad = self.consecutive_pad.saturating_add(1);
        if self.consecutive_pad > MAX_CONSECUTIVE_EXT_PAD || pad_len > self.max_pad_len {
            return Err(CoreError::Malformed);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stream Plane Wire Helpers (`[0xFE | pad_len:u16 BE | 0x00 * pad_len]`)
// ---------------------------------------------------------------------------

/// Appends an explicitly zero-filled `[0xFE | pad_len:u16 BE | 0x00 * pad_len]` frame onto `buf`
/// for atomic coalescing with a preceding extension frame.
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] if `pad_len > MAX_EXT_PAD_LEN`.
#[inline]
pub fn append_ext_pad_frame(buf: &mut Vec<u8>, pad_len: usize) -> Result<(), CoreError> {
    if pad_len > MAX_EXT_PAD_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let hdr = encode_ext_pad_header(pad_len as u16);
    buf.reserve(EXT_PAD_HEADER_LEN + pad_len);
    buf.extend_from_slice(&hdr);
    buf.resize(buf.len() + pad_len, 0u8);
    Ok(())
}

/// Writes an explicitly zero-filled `[0xFE | pad_len:u16 BE | 0x00 * pad_len]` frame onto
/// `writer` using a fixed stack buffer (zero heap allocations).
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] if `pad_len > MAX_EXT_PAD_LEN`, or any underlying
/// [`StreamWrite`] error.
pub async fn write_ext_pad_frame<W: StreamWrite + ?Sized>(
    writer: &mut W,
    pad_len: usize,
) -> Result<(), CoreError> {
    if pad_len > MAX_EXT_PAD_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let hdr = encode_ext_pad_header(pad_len as u16);
    writer.write_all(&hdr).await?;
    let mut remaining = pad_len;
    while remaining > 0 {
        let step = remaining.min(ZERO_STACK_CHUNK.len());
        writer.write_all(&ZERO_STACK_CHUNK[..step]).await?;
        remaining -= step;
    }
    Ok(())
}

/// Drains and discards `pad_len` bytes of an [`EXT_PAD_OPCODE`] payload from `reader` using a
/// fixed stack buffer (zero heap allocations).
///
/// # Errors
///
/// Returns [`CoreError::UnexpectedEof`] on premature EOF or any underlying [`StreamRead`] error.
pub async fn drain_ext_pad_payload<R: StreamRead + ?Sized>(
    reader: &mut R,
    mut pad_len: usize,
) -> Result<(), CoreError> {
    let mut sink = [0u8; 512];
    while pad_len > 0 {
        let step = pad_len.min(sink.len());
        reader.read_exact(&mut sink[..step]).await?;
        pad_len -= step;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Datagram Plane Wire Helpers (`[0xFE | pad_len:u16 BE | inner | zero_pad]`)
// ---------------------------------------------------------------------------

/// Wraps a non-empty, non-`0xFE` datagram [`PacketBuf`] **in place** with zero heap allocations:
/// `[0xFE | pad_len:u16 BE | inner | 0x00 * pad_len]`, clamped strictly to `max_wire_mtu`.
///
/// Returns the exact trailing zero-pad byte count appended (so callers can roll back via
/// `pkt.strip_header(EXT_PAD_HEADER_LEN)` + `pkt.strip_tail(pad_len)` restoring exact
/// `payload()`, `headroom()`, and `tailroom()`).
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] if `pkt` is empty, already begins with `0xFE`,
/// `pad_len > MAX_EXT_PAD_LEN`, `pkt.len() + EXT_PAD_HEADER_LEN > max_wire_mtu`, or `pkt` lacks
/// sufficient headroom (`>= 3 B`) or tailroom (`>= effective_pad`).
pub fn wrap_ext_datagram_pad(
    pkt: &mut PacketBuf,
    pad_len: usize,
    max_wire_mtu: u16,
) -> Result<usize, CoreError> {
    let inner_len = pkt.len();
    if inner_len == 0 || pkt.payload()[0] == EXT_PAD_OPCODE || pad_len > MAX_EXT_PAD_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let mtu = usize::from(max_wire_mtu);
    if inner_len.saturating_add(EXT_PAD_HEADER_LEN) > mtu {
        return Err(CoreError::InvalidParameter);
    }
    let room = mtu - EXT_PAD_HEADER_LEN - inner_len;
    let effective_pad = pad_len.min(room).min(usize::from(u16::MAX));
    if pkt.headroom() < EXT_PAD_HEADER_LEN || pkt.tailroom() < effective_pad {
        return Err(CoreError::InvalidParameter);
    }

    let hdr = encode_ext_pad_header(effective_pad as u16);
    pkt.prepend_header(&hdr)?;
    let mut remaining = effective_pad;
    while remaining > 0 {
        let step = remaining.min(ZERO_STACK_CHUNK.len());
        pkt.extend_tail(&ZERO_STACK_CHUNK[..step])?;
        remaining -= step;
    }
    Ok(effective_pad)
}

/// Allocates a fresh [`PacketBuf`] (with full `64 B` headroom and `64 B` tailroom) wrapping
/// `inner` in `[0xFE | pad_len:u16 BE | inner | 0x00 * pad_len]`, clamped strictly to
/// `max_wire_mtu`.
///
/// Use when the caller's existing [`PacketBuf`] lacks spare tailroom for in-place padding while
/// keeping the original [`PacketBuf`] intact for exact `TrySendError` cursor rollback.
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] if `inner` is empty, already begins with `0xFE`,
/// `pad_len > MAX_EXT_PAD_LEN`, or `inner.len() + EXT_PAD_HEADER_LEN > max_wire_mtu`.
pub fn wrap_ext_datagram_pad_alloc(
    inner: &[u8],
    pad_len: usize,
    max_wire_mtu: u16,
) -> Result<PacketBuf, CoreError> {
    if inner.is_empty() || inner[0] == EXT_PAD_OPCODE || pad_len > MAX_EXT_PAD_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let mtu = usize::from(max_wire_mtu);
    if inner.len().saturating_add(EXT_PAD_HEADER_LEN) > mtu {
        return Err(CoreError::InvalidParameter);
    }
    let room = mtu - EXT_PAD_HEADER_LEN - inner.len();
    let effective_pad = pad_len.min(room).min(usize::from(u16::MAX));
    let total = EXT_PAD_HEADER_LEN + inner.len() + effective_pad;

    let mut pkt = PacketBuf::with_payload_len(total);
    let out = pkt.payload_mut();
    out[..EXT_PAD_HEADER_LEN].copy_from_slice(&encode_ext_pad_header(effective_pad as u16));
    out[EXT_PAD_HEADER_LEN..EXT_PAD_HEADER_LEN + inner.len()].copy_from_slice(inner);
    // `PacketBuf::with_payload_len` already zero-initialized trailing bytes, fill explicitly for clarity.
    out[EXT_PAD_HEADER_LEN + inner.len()..].fill(0u8);
    Ok(pkt)
}

/// Encodes `[0xFE | pad_len:u16 BE | inner | 0x00 * pad_len]` into an owned `Vec<u8>`, clamped
/// strictly to `max_wire_mtu`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] if `inner` is empty, already begins with `0xFE`,
/// `pad_len > MAX_EXT_PAD_LEN`, or `inner.len() + EXT_PAD_HEADER_LEN > max_wire_mtu`.
pub fn wrap_ext_datagram_pad_vec(
    inner: &[u8],
    pad_len: usize,
    max_wire_mtu: u16,
) -> Result<Vec<u8>, CoreError> {
    if inner.is_empty() || inner[0] == EXT_PAD_OPCODE || pad_len > MAX_EXT_PAD_LEN {
        return Err(CoreError::InvalidParameter);
    }
    let mtu = usize::from(max_wire_mtu);
    if inner.len().saturating_add(EXT_PAD_HEADER_LEN) > mtu {
        return Err(CoreError::InvalidParameter);
    }
    let room = mtu - EXT_PAD_HEADER_LEN - inner.len();
    let effective_pad = pad_len.min(room).min(usize::from(u16::MAX));
    let total = EXT_PAD_HEADER_LEN + inner.len() + effective_pad;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&encode_ext_pad_header(effective_pad as u16));
    out.extend_from_slice(inner);
    out.resize(total, 0u8);
    Ok(out)
}

/// Zero-allocation, strictly non-recursive slice unwrap of an [`EXT_PAD_OPCODE`] (`0xFE`)
/// datagram frame (`[0xFE | pad_len:u16 BE | inner (>= 1 B, inner[0] != 0xFE) | pad[pad_len]]`).
///
/// Returns `Ok((wire, false))` unchanged if `wire` does not begin with `0xFE`,
/// `Ok((inner, true))` if a valid single-level `0xFE` wrapper was stripped, or
/// `Err(CoreError::Malformed)` if byte 0 is `0xFE` and the wrapper is truncated, empty-inner,
/// nested (`inner[0] == 0xFE`, enforcing [`MAX_CONSECUTIVE_EXT_PAD`] = 1), or exceeds
/// `max_pad_len.min(MAX_EXT_PAD_LEN)`.
#[inline]
pub fn strip_ext_datagram_pad_slice(
    wire: &[u8],
    max_pad_len: usize,
) -> Result<(&[u8], bool), CoreError> {
    if wire.first().copied() != Some(EXT_PAD_OPCODE) {
        return Ok((wire, false));
    }
    if wire.len() <= EXT_PAD_HEADER_LEN {
        return Err(CoreError::Malformed);
    }
    let pad_len = usize::from(u16::from_be_bytes([wire[1], wire[2]]));
    let cap = max_pad_len.min(MAX_EXT_PAD_LEN);
    if pad_len > cap {
        return Err(CoreError::Malformed);
    }
    let inner_end = wire.len().checked_sub(pad_len).ok_or(CoreError::Malformed)?;
    if inner_end <= EXT_PAD_HEADER_LEN {
        return Err(CoreError::Malformed);
    }
    // Strictly non-recursive (`MAX_CONSECUTIVE_EXT_PAD = 1`).
    if wire[EXT_PAD_HEADER_LEN] == EXT_PAD_OPCODE {
        return Err(CoreError::Malformed);
    }
    Ok((&wire[EXT_PAD_HEADER_LEN..inner_end], true))
}

/// Peels a single-level [`EXT_PAD_OPCODE`] (`0xFE`) datagram wrapper from `pkt` **in place**
/// with zero heap allocations.
///
/// Returns `Ok(false)` when `pkt` does not begin with `0xFE` (leaving `pkt` untouched),
/// `Ok(true)` after stripping the 3-byte header and `pad_len` trailing pad bytes, or
/// `Err(CoreError::Malformed)` if byte 0 is `0xFE` and the frame is malformed, nested, or
/// exceeds `max_pad_len.min(MAX_EXT_PAD_LEN)`.
#[inline]
pub fn strip_ext_datagram_pad(pkt: &mut PacketBuf, max_pad_len: usize) -> Result<bool, CoreError> {
    let payload = pkt.payload();
    if payload.first().copied() != Some(EXT_PAD_OPCODE) {
        return Ok(false);
    }
    let _ = strip_ext_datagram_pad_slice(payload, max_pad_len)?;
    let pad_len = usize::from(u16::from_be_bytes([payload[1], payload[2]]));
    pkt.strip_header(EXT_PAD_HEADER_LEN)?;
    pkt.strip_tail(pad_len)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use confluence_core::constants::{HEADROOM_BYTES, TAILROOM_BYTES};
    use confluence_core::testing::TestRuntime;

    use super::*;
    use crate::queue::ByteRingPipe;
    use confluence_core::channel::IntoStreamHalves;

    #[test]
    fn fixed_pad_policy_respects_kinds_and_first_n_data() {
        let p = FixedPadPolicy::new(64, 32, 48, 128).with_first_n_data(Some(2));
        assert_eq!(p.pad_len(PadFrameKind::Setup, 0, 100), 64);
        assert_eq!(p.pad_len(PadFrameKind::HopControl, 5, 20), 32);
        assert_eq!(p.pad_len(PadFrameKind::E2eControl, 9, 40), 48);
        assert_eq!(p.pad_len(PadFrameKind::Data, 0, 50), 128);
        assert_eq!(p.pad_len(PadFrameKind::Data, 1, 50), 128);
        assert_eq!(p.pad_len(PadFrameKind::Data, 2, 50), 0);
        assert_eq!(p.pad_len(PadFrameKind::Data, 100, 50), 0);

        let ctrl = FixedPadPolicy::control_only(40);
        assert_eq!(ctrl.pad_len(PadFrameKind::Setup, 0, 10), 40);
        assert_eq!(ctrl.pad_len(PadFrameKind::Data, 0, 10), 0);
    }

    #[test]
    fn deterministic_pad_policy_is_reproducible_bounded_and_counter_varied() {
        let seed = [0x5Au8; 32];
        let a = DeterministicPadPolicy::new(seed)
            .with_setup_range(16, 128)
            .with_data_range(8, 64)
            .with_first_n_data(Some(3));
        let b = DeterministicPadPolicy::new(seed)
            .with_setup_range(16, 128)
            .with_data_range(8, 64)
            .with_first_n_data(Some(3));

        let mut setup_samples = Vec::new();
        for _ in 0..16 {
            let va = a.pad_len(PadFrameKind::Setup, 0, 64);
            let vb = b.pad_len(PadFrameKind::Setup, 0, 64);
            assert_eq!(va, vb);
            assert!((16..=128).contains(&va));
            setup_samples.push(va);
        }
        // Counter mixing ensures repeated `frame_index == 0` queries don't collapse to one value.
        assert!(setup_samples.iter().any(|&v| v != setup_samples[0]));

        for i in 0..3 {
            let va = a.pad_len(PadFrameKind::Data, i, 200);
            let vb = b.pad_len(PadFrameKind::Data, i, 200);
            assert_eq!(va, vb);
            assert!((8..=64).contains(&va));
        }
        assert_eq!(a.pad_len(PadFrameKind::Data, 3, 200), 0);
    }

    #[test]
    fn adaptive_pad_policy_aligns_control_and_decays_bulk_data() {
        let p = AdaptivePadPolicy::new([0x33u8; 32])
            .with_bucket_size(64)
            .with_control_jitter(16, 16)
            .with_data_jitter(8, 8)
            .with_first_n_data(Some(2))
            .with_data_size_threshold(256);

        // wire_len = 33 -> align = 31, + 16 jitter = 47
        assert_eq!(p.pad_len(PadFrameKind::HopControl, 0, 33), 47);
        // wire_len = 64 -> align = 0, + 16 jitter = 16
        assert_eq!(p.pad_len(PadFrameKind::Setup, 0, 64), 16);
        // Small early data -> align = 14 + 8 = 22
        assert_eq!(p.pad_len(PadFrameKind::Data, 0, 50), 22);
        // Large early data (>= 256) -> 0
        assert_eq!(p.pad_len(PadFrameKind::Data, 1, 256), 0);
        // Past first_n_data -> 0
        assert_eq!(p.pad_len(PadFrameKind::Data, 2, 50), 0);
    }

    #[test]
    fn ext_pad_policy_clamps_to_cap_and_mtu() {
        let ep = ExtPadPolicy::new(Arc::new(FixedPadPolicy::uniform(5000)));
        assert_eq!(
            ep.next_stream_pad_len(PadFrameKind::Setup, 50),
            Some(MAX_EXT_PAD_LEN)
        );
        // Datagram clamped to live MTU (100 - 3 - 80 = 17).
        assert_eq!(ep.next_datagram_pad_len(PadFrameKind::Data, 80, 100), Some(17));
        // Datagram that cannot fit 3 B header returns None.
        assert_eq!(ep.next_datagram_pad_len(PadFrameKind::Data, 98, 100), None);
        // Requested 1..=3 bytes -> 0-byte pad (3 B header only).
        let tiny = ExtPadPolicy::new(Arc::new(FixedPadPolicy::uniform(2)));
        assert_eq!(tiny.next_stream_pad_len(PadFrameKind::Setup, 10), Some(0));
        assert_eq!(tiny.next_datagram_pad_len(PadFrameKind::Setup, 10, 100), Some(0));
    }

    #[test]
    fn ext_pad_rx_guard_enforces_leading_consecutive_and_cap() {
        let mut g = ExtPadRxGuard::new(MAX_EXT_PAD_LEN);
        // Leading pad before any real frame MUST fail.
        assert_eq!(g.on_ext_pad(0), Err(CoreError::Malformed));

        let mut g = ExtPadRxGuard::new(MAX_EXT_PAD_LEN);
        g.on_real_frame();
        assert_eq!(g.on_ext_pad(128), Ok(()));
        // Second consecutive pad MUST fail (`MAX_CONSECUTIVE_EXT_PAD = 1`).
        assert_eq!(g.on_ext_pad(0), Err(CoreError::Malformed));

        let mut g = ExtPadRxGuard::after_real_frame(MAX_EXT_PAD_LEN);
        assert_eq!(g.on_ext_pad(MAX_EXT_PAD_LEN), Ok(()));
        g.on_real_frame();
        // Oversized pad (> 2048) MUST fail.
        assert_eq!(g.on_ext_pad(MAX_EXT_PAD_LEN + 1), Err(CoreError::Malformed));
    }

    #[test]
    fn datagram_wrap_strip_in_place_rollback_and_reject_nested() {
        let mut pkt = PacketBuf::from_payload(b"\x01hello");
        let orig_hr = pkt.headroom();
        let orig_tr = pkt.tailroom();
        assert_eq!(orig_hr, HEADROOM_BYTES);
        assert_eq!(orig_tr, TAILROOM_BYTES);

        // In-place wrap with 20 zero bytes.
        let pad = wrap_ext_datagram_pad(&mut pkt, 20, 1232).unwrap();
        assert_eq!(pad, 20);
        assert_eq!(pkt.len(), EXT_PAD_HEADER_LEN + 6 + 20);
        assert_eq!(pkt.payload()[0], EXT_PAD_OPCODE);
        assert_eq!(u16::from_be_bytes([pkt.payload()[1], pkt.payload()[2]]), 20);
        assert_eq!(&pkt.payload()[3..9], b"\x01hello");
        assert!(pkt.payload()[9..].iter().all(|&b| b == 0));

        // In-place strip restores exact payload, headroom, and tailroom!
        assert_eq!(strip_ext_datagram_pad(&mut pkt, MAX_EXT_PAD_LEN), Ok(true));
        assert_eq!(pkt.payload(), b"\x01hello");
        assert_eq!(pkt.headroom(), orig_hr);
        assert_eq!(pkt.tailroom(), orig_tr);

        // Unpadded packet passes untouched.
        assert_eq!(strip_ext_datagram_pad(&mut pkt, MAX_EXT_PAD_LEN), Ok(false));
        assert_eq!(pkt.payload(), b"\x01hello");

        // Alloc wrap supports pads larger than 64 B tailroom with explicit zero-fill.
        let mut big = wrap_ext_datagram_pad_alloc(b"\x03world", 300, 1232).unwrap();
        assert_eq!(big.headroom(), HEADROOM_BYTES);
        assert_eq!(big.tailroom(), TAILROOM_BYTES);
        assert_eq!(big.len(), EXT_PAD_HEADER_LEN + 6 + 300);
        assert!(big.payload()[9..].iter().all(|&b| b == 0));
        assert_eq!(strip_ext_datagram_pad(&mut big, MAX_EXT_PAD_LEN), Ok(true));
        assert_eq!(big.payload(), b"\x03world");

        // Nested 0xFE MUST be rejected (`MAX_CONSECUTIVE_EXT_PAD = 1`).
        let inner_padded = wrap_ext_datagram_pad_vec(b"\x01abc", 4, 1232).unwrap();
        let mut nested = Vec::new();
        nested.extend_from_slice(&encode_ext_pad_header(2));
        nested.extend_from_slice(&inner_padded);
        nested.extend_from_slice(&[0u8; 2]);
        assert_eq!(
            strip_ext_datagram_pad_slice(&nested, MAX_EXT_PAD_LEN),
            Err(CoreError::Malformed)
        );
        let mut nested_pkt = PacketBuf::from_payload(&nested);
        assert_eq!(
            strip_ext_datagram_pad(&mut nested_pkt, MAX_EXT_PAD_LEN),
            Err(CoreError::Malformed)
        );

        // Pad exceeding cap MUST be rejected.
        let mut over = Vec::new();
        over.extend_from_slice(&encode_ext_pad_header((MAX_EXT_PAD_LEN + 1) as u16));
        over.push(0x01);
        over.resize(over.len() + MAX_EXT_PAD_LEN + 1, 0);
        assert_eq!(
            strip_ext_datagram_pad_slice(&over, MAX_EXT_PAD_LEN),
            Err(CoreError::Malformed)
        );
    }

    #[test]
    fn stream_write_and_drain_ext_pad_zero_fill_roundtrip() {
        let tr = TestRuntime::new();
        let (a, b) = ByteRingPipe::pair(4096);
        let (_a_rd, mut wr) = a.into_halves();
        let (mut rd, _b_wr) = b.into_halves();

        tr.spawner
            .try_block_on(async {
                let mut coalesced = b"\x02bind".to_vec();
                append_ext_pad_frame(&mut coalesced, 600).unwrap();
                assert_eq!(coalesced.len(), 5 + EXT_PAD_HEADER_LEN + 600);
                assert!(coalesced[8..].iter().all(|&b| b == 0));

                wr.write_all(&coalesced).await.unwrap();
                write_ext_pad_frame(&mut wr, 700).await.unwrap();
                wr.write_all(b"END").await.unwrap();

                let mut prefix = [0u8; 5];
                rd.read_exact(&mut prefix).await.unwrap();
                assert_eq!(&prefix, b"\x02bind");

                let mut hdr = [0u8; EXT_PAD_HEADER_LEN];
                rd.read_exact(&mut hdr).await.unwrap();
                let len1 = parse_ext_pad_header(hdr).unwrap() as usize;
                assert_eq!(len1, 600);
                drain_ext_pad_payload(&mut rd, len1).await.unwrap();

                rd.read_exact(&mut hdr).await.unwrap();
                let len2 = parse_ext_pad_header(hdr).unwrap() as usize;
                assert_eq!(len2, 700);
                drain_ext_pad_payload(&mut rd, len2).await.unwrap();

                let mut end = [0u8; 3];
                rd.read_exact(&mut end).await.unwrap();
                assert_eq!(&end, b"END");
            })
            .unwrap();
    }
}
