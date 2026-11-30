//! Standalone symmetric fallback framing mode (`FramedTlsPadder`).
//!
//! When running against a peer without Core PR-0012's `e2e::ST_PAD` opcode or across a
//! non-Confluence byte stream, `FramedTlsPadder` (paired symmetrically with another
//! `FramedTlsPadder` or [`crate::TlsPaddedEndpoint::framed`]) frames opening writes with a
//! compact 5-byte header:
//!
//! ```text
//! +------------+------------------+------------------+----------------+---------------+
//! | flags (1B) | data_len (u16 BE)| pad_len (u16 BE) | data[data_len] | pad[pad_len]  |
//! +------------+------------------+------------------+----------------+---------------+
//! ```
//!
//! - `flags == 0x00` ([`FLAG_DATA`]): Framed data + random padding; stream remains framed
//!   (`data_len == 0` with `FLAG_DATA` is rejected with [`CoreError::Malformed`] to prevent
//!   unbounded zero-data padding loops).
//! - `flags == 0x01` ([`FLAG_END_PADDING`]): Final framed record (including an optional
//!   empty `data_len == 0` transition marker); immediately after `data_len + pad_len` bytes
//!   both sender and receiver transition **permanently** to 0-byte raw passthrough mode.
//! - Any unknown flag bits (`flags & !FLAG_END_PADDING != 0`) fail closed with
//!   [`CoreError::Malformed`].

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, StreamRead, StreamReadExt, StreamWrite, StreamWriteExt,
};
use confluence_core::constants::{ST_MAX_BODY, ST_OVERHEAD, STREAM_CHUNK};
use confluence_core::{CoreError, E2eStream, E2eStreamRead, E2eStreamWrite};

use crate::detector::{DetectionState, PadderEngine, TLS_RECORD_HEADER_LEN, WritePlan};
use crate::error::core_error_to_io;
use crate::policy::{PadderConfig, PadderStats};
use crate::rng::{OsPadRng, PadRng};

/// Size of the fallback framed record header (`1 B flags + 2 B data_len + 2 B pad_len`).
pub const FRAMED_HEADER_LEN: usize = 5;

/// Frame flag indicating additional framed records follow.
pub const FLAG_DATA: u8 = 0x00;

/// Frame flag indicating this is the final framed record; all subsequent wire bytes are
/// raw unframed application payload (0-byte passthrough).
pub const FLAG_END_PADDING: u8 = 0x01;

const PAD_DISCARD_BUF_LEN: usize = 512;

#[inline]
fn clamp_framed_max_write(max_write_size: usize) -> usize {
    // Each framed header encodes `data_len` and `pad_len` as u16; keeping total framed
    // record size in `[FRAMED_HEADER_LEN + TLS_RECORD_HEADER_LEN, u16::MAX]` guarantees:
    // 1. Both u16 length fields never overflow.
    // 2. Completing a 5-byte TLS probe header always consumes >= 1 byte from caller `buf`.
    // 3. Every framed record fits atomically inside `max_write_size` whenever `max_write_size >= 10`.
    max_write_size.clamp(
        FRAMED_HEADER_LEN + TLS_RECORD_HEADER_LEN,
        usize::from(u16::MAX),
    )
}

#[inline]
fn encode_header(flags: u8, data_len: usize, pad_len: usize) -> [u8; FRAMED_HEADER_LEN] {
    let d = (data_len as u16).to_be_bytes();
    let p = (pad_len as u16).to_be_bytes();
    [flags, d[0], d[1], p[0], p[1]]
}

#[inline]
fn decode_header(hdr: &[u8; FRAMED_HEADER_LEN]) -> Result<(bool, usize, usize), CoreError> {
    let flags = hdr[0];
    if (flags & !FLAG_END_PADDING) != 0 {
        return Err(CoreError::Malformed);
    }
    let end_after = (flags & FLAG_END_PADDING) != 0;
    let data_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
    let pad_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if data_len == 0 && !end_after {
        return Err(CoreError::Malformed);
    }
    Ok((end_after, data_len, pad_len))
}

// ---------------------------------------------------------------------------
// FramedTlsRead<R> (Deframer on Read)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum ReadFrameState {
    Header {
        buf: [u8; FRAMED_HEADER_LEN],
        filled: usize,
    },
    Data {
        data_rem: usize,
        pad_rem: usize,
        end_after: bool,
    },
    DiscardPad {
        pad_rem: usize,
        end_after: bool,
    },
    Passthrough,
}

/// Independent `Unpin` deframing read half of [`FramedTlsPadder`].
///
/// Streams plaintext directly into caller buffers with zero per-frame heap allocations,
/// discards padding into a fixed stack buffer, and transitions permanently to direct
/// 0-byte passthrough after receiving [`FLAG_END_PADDING`].
pub struct FramedTlsRead<R> {
    inner: R,
    state: ReadFrameState,
}

impl<R> FramedTlsRead<R> {
    /// Wraps a raw [`StreamRead`] expecting symmetric [`FramedTlsWrite`] frames.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            state: ReadFrameState::Header {
                buf: [0u8; FRAMED_HEADER_LEN],
                filled: 0,
            },
        }
    }

    /// Returns `true` once [`FLAG_END_PADDING`] has completed and reads are raw passthrough.
    #[must_use]
    pub const fn is_passthrough(&self) -> bool {
        matches!(self.state, ReadFrameState::Passthrough)
    }

    /// Unwraps and returns the inner read half.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Returns a shared reference to the inner read half.
    #[must_use]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the inner read half.
    #[must_use]
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: StreamRead> FramedTlsRead<R> {
    /// Asynchronously reads available plaintext bytes into `buf`, returning `Ok(0)` on clean EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError> {
        StreamReadExt::read(self, buf).await
    }

    /// Asynchronously reads exact `buf.len()` plaintext bytes.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        StreamReadExt::read_exact(self, buf).await
    }

    /// Runtime-agnostic poll read mapping [`CoreError`] via [`core_error_to_io`].
    pub fn poll_read_io(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_read(cx, buf).map_err(core_error_to_io)
    }
}

impl<R: StreamRead> StreamRead for FramedTlsRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match this.state {
                ReadFrameState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, dst);
                }
                ReadFrameState::Header {
                    mut buf,
                    mut filled,
                } => {
                    let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf[filled..]))?;
                    if n == 0 {
                        return if filled == 0 {
                            Poll::Ready(Ok(0))
                        } else {
                            Poll::Ready(Err(CoreError::UnexpectedEof))
                        };
                    }
                    filled += n;
                    if filled < FRAMED_HEADER_LEN {
                        this.state = ReadFrameState::Header { buf, filled };
                        continue;
                    }
                    let (end_after, data_len, pad_len) = decode_header(&buf)?;
                    this.state = if data_len > 0 {
                        ReadFrameState::Data {
                            data_rem: data_len,
                            pad_rem: pad_len,
                            end_after,
                        }
                    } else if pad_len > 0 {
                        ReadFrameState::DiscardPad { pad_rem: pad_len, end_after }
                    } else if end_after {
                        ReadFrameState::Passthrough
                    } else {
                        ReadFrameState::Header {
                            buf: [0u8; FRAMED_HEADER_LEN],
                            filled: 0,
                        }
                    };
                }
                ReadFrameState::Data {
                    data_rem,
                    pad_rem,
                    end_after,
                } => {
                    let want = dst.len().min(data_rem);
                    let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut dst[..want]))?;
                    if n == 0 {
                        return Poll::Ready(Err(CoreError::UnexpectedEof));
                    }
                    let left = data_rem - n;
                    this.state = if left > 0 {
                        ReadFrameState::Data {
                            data_rem: left,
                            pad_rem,
                            end_after,
                        }
                    } else if pad_rem > 0 {
                        ReadFrameState::DiscardPad { pad_rem, end_after }
                    } else if end_after {
                        ReadFrameState::Passthrough
                    } else {
                        ReadFrameState::Header {
                            buf: [0u8; FRAMED_HEADER_LEN],
                            filled: 0,
                        }
                    };
                    return Poll::Ready(Ok(n));
                }
                ReadFrameState::DiscardPad { pad_rem, end_after } => {
                    let mut discard = [0u8; PAD_DISCARD_BUF_LEN];
                    let want = pad_rem.min(discard.len());
                    let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut discard[..want]))?;
                    if n == 0 {
                        return Poll::Ready(Err(CoreError::UnexpectedEof));
                    }
                    let left = pad_rem - n;
                    this.state = if left > 0 {
                        ReadFrameState::DiscardPad {
                            pad_rem: left,
                            end_after,
                        }
                    } else if end_after {
                        ReadFrameState::Passthrough
                    } else {
                        ReadFrameState::Header {
                            buf: [0u8; FRAMED_HEADER_LEN],
                            filled: 0,
                        }
                    };
                }
            }
        }
    }
}

impl<R: StreamRead> futures_io::AsyncRead for FramedTlsRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_read_io(cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<R: StreamRead> tokio::io::AsyncRead for FramedTlsRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        match StreamRead::poll_read(Pin::new(&mut *self), cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_error_to_io(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<R: fmt::Debug> fmt::Debug for FramedTlsRead<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedTlsRead")
            .field("inner", &self.inner)
            .field("passthrough", &self.is_passthrough())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// FramedTlsWrite<W, G> (Framer on Write)
// ---------------------------------------------------------------------------

/// Independent `Unpin` framing write half of [`FramedTlsPadder`].
///
/// Emits 5-byte framed records `[flags | data_len:u16 | pad_len:u16 | data | pad]` while
/// TLS detection / padding is active, sets [`FLAG_END_PADDING`] on the final framed record,
/// and delegates directly to `inner` with 0-byte framing overhead thereafter.
pub struct FramedTlsWrite<W, G: PadRng = OsPadRng> {
    inner: W,
    max_write_size: usize,
    engine: PadderEngine<G>,
    /// True once a frame with `FLAG_END_PADDING` has been committed to the wire.
    wire_passthrough: bool,
    /// In-flight serialized frame bytes awaiting drain after a partial inner write.
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<W: StreamWrite> FramedTlsWrite<W, OsPadRng> {
    /// Creates a new `FramedTlsWrite` backed by [`OsPadRng`].
    #[must_use]
    pub fn new(inner: W, max_write_size: usize, config: PadderConfig) -> Self {
        Self::with_rng(inner, max_write_size, config, OsPadRng)
    }
}

impl<W: StreamWrite, G: PadRng> FramedTlsWrite<W, G> {
    /// Creates a new `FramedTlsWrite` with an explicit [`PadRng`].
    #[must_use]
    pub fn with_rng(inner: W, max_write_size: usize, config: PadderConfig, rng: G) -> Self {
        Self {
            inner,
            max_write_size: clamp_framed_max_write(max_write_size),
            engine: PadderEngine::new(&config, rng),
            wire_passthrough: false,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    /// Returns the current detection/padding state.
    #[must_use]
    pub const fn state(&self) -> DetectionState {
        self.engine.state()
    }

    /// Returns `true` once `FLAG_END_PADDING` has been sent and writes are raw 0-byte passthrough.
    #[must_use]
    pub fn is_passthrough(&self) -> bool {
        self.wire_passthrough && self.out_pos == self.out_buf.len()
    }

    /// Returns outbound padding telemetry.
    #[must_use]
    pub const fn stats(&self) -> PadderStats {
        self.engine.stats()
    }

    /// Unwraps and returns the inner write half.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Returns a shared reference to the inner write half.
    #[must_use]
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the inner write half.
    #[must_use]
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Asynchronously writes some prefix of `buf`.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, CoreError> {
        StreamWriteExt::write(self, buf).await
    }

    /// Asynchronously writes all bytes in `buf`.
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), CoreError> {
        StreamWriteExt::write_all(self, buf).await
    }

    /// Asynchronously flushes any buffered probe or framed bytes and flushes `inner`.
    pub async fn flush(&mut self) -> Result<(), CoreError> {
        StreamWriteExt::flush(self).await
    }

    /// Asynchronously flushes any buffered probe or framed bytes and half-closes `inner`.
    pub async fn shutdown(&mut self) -> Result<(), CoreError> {
        StreamWriteExt::shutdown(self).await
    }

    /// Runtime-agnostic poll write mapping [`CoreError`] via [`core_error_to_io`].
    pub fn poll_write_io(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_write(cx, buf).map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll flush mapping [`CoreError`] via [`core_error_to_io`].
    pub fn poll_flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self).poll_flush(cx).map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll shutdown mapping [`CoreError`] via [`core_error_to_io`].
    pub fn poll_shutdown_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self).poll_shutdown(cx).map_err(core_error_to_io)
    }

    fn poll_drain_out_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        while self.out_pos < self.out_buf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(CoreError::UnexpectedEof));
            }
            self.out_pos += n;
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn stage_probe_flush(&mut self, force_end_padding: bool) {
        if self.out_pos < self.out_buf.len() || self.engine.probe_len() == 0 {
            return;
        }
        let (probe, len, end_after) = self.engine.take_probe_for_flush();
        if len == 0 {
            return;
        }
        let end_padding = end_after || force_end_padding;
        let flags = if end_padding {
            FLAG_END_PADDING
        } else {
            FLAG_DATA
        };
        let hdr = encode_header(flags, len, 0);
        self.out_buf.clear();
        self.out_buf.extend_from_slice(&hdr);
        self.out_buf.extend_from_slice(&probe[..len]);
        self.out_pos = 0;
        self.engine.record_drained_probe_bytes(&probe[..len], false);
        if end_padding {
            self.wire_passthrough = true;
        }
    }
}

impl<W: StreamWrite, G: PadRng> StreamWrite for FramedTlsWrite<W, G> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // First drain any partially written in-flight frame.
        if this.out_pos < this.out_buf.len() {
            ready!(this.poll_drain_out_buf(cx))?;
        }

        // Permanent 0-byte raw passthrough fast path.
        if this.wire_passthrough {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
            if n > 0 {
                this.engine.record_drained_probe_bytes(&buf[..n], false);
            }
            return Poll::Ready(Ok(n));
        }

        match this
            .engine
            .plan_write(buf, this.max_write_size, FRAMED_HEADER_LEN, true, true)
        {
            WritePlan::BufferProbe { take } => {
                this.engine.push_probe_bytes(&buf[..take]);
                Poll::Ready(Ok(take))
            }
            WritePlan::Emit {
                from_buf,
                pad_len,
                end_padding_after,
                commit,
            } => {
                let probe_len = this.engine.probe_len();
                let data_len = probe_len + from_buf;
                let flags = if end_padding_after {
                    FLAG_END_PADDING
                } else {
                    FLAG_DATA
                };
                let hdr = encode_header(flags, data_len, pad_len);

                this.out_buf.clear();
                this.out_buf
                    .reserve(FRAMED_HEADER_LEN + data_len + pad_len);
                this.out_buf.extend_from_slice(&hdr);
                if probe_len > 0 {
                    this.out_buf.extend_from_slice(this.engine.probe_bytes());
                }
                this.out_buf.extend_from_slice(&buf[..from_buf]);
                if pad_len > 0 {
                    let pad_start = this.out_buf.len();
                    this.out_buf.resize(pad_start + pad_len, 0);
                    this.engine.fill_pad_bytes(&mut this.out_buf[pad_start..]);
                }

                // Attempt first write before committing so `Poll::Pending` stays cancellation-safe!
                match Pin::new(&mut this.inner).poll_write(cx, &this.out_buf) {
                    Poll::Pending => {
                        this.out_buf.clear();
                        this.out_pos = 0;
                        Poll::Pending
                    }
                    Poll::Ready(Err(err)) => {
                        this.out_buf.clear();
                        this.out_pos = 0;
                        Poll::Ready(Err(err))
                    }
                    Poll::Ready(Ok(0)) => {
                        this.out_buf.clear();
                        this.out_pos = 0;
                        Poll::Ready(Ok(0))
                    }
                    Poll::Ready(Ok(written)) => {
                        // Frame is now committed on the wire.
                        this.engine.commit_emit(data_len, pad_len, commit, None);
                        if end_padding_after {
                            this.wire_passthrough = true;
                        }
                        if written >= this.out_buf.len() {
                            this.out_buf.clear();
                            this.out_pos = 0;
                        } else {
                            this.out_pos = written;
                        }
                        Poll::Ready(Ok(from_buf))
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        ready!(this.poll_drain_out_buf(cx))?;
        this.stage_probe_flush(false);
        ready!(this.poll_drain_out_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        ready!(this.poll_drain_out_buf(cx))?;
        this.stage_probe_flush(true);
        ready!(this.poll_drain_out_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<W: StreamWrite, G: PadRng> futures_io::AsyncWrite for FramedTlsWrite<W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_io(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_io(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_io(cx)
    }
}

#[cfg(feature = "tokio")]
impl<W: StreamWrite, G: PadRng> tokio::io::AsyncWrite for FramedTlsWrite<W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_io(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_io(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown_io(cx)
    }
}

impl<W: fmt::Debug, G: PadRng> fmt::Debug for FramedTlsWrite<W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedTlsWrite")
            .field("inner", &self.inner)
            .field("state", &self.engine.state())
            .field("wire_passthrough", &self.wire_passthrough)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// FramedTlsPadder<R, W, G> (Bidirectional Symmetric Fallback Stream)
// ---------------------------------------------------------------------------

/// Bidirectional symmetric fallback-framed TLS-padding stream.
///
/// Wraps any [`IntoStreamHalves`] stream (including [`E2eStream`]) and pairs symmetrically
/// with another `FramedTlsPadder` or [`crate::TlsPaddedEndpoint::framed`]. Splits with zero
/// shared mutexes into independent `Unpin` [`FramedTlsRead`] and [`FramedTlsWrite`] halves.
pub struct FramedTlsPadder<R, W, G: PadRng = OsPadRng> {
    read: FramedTlsRead<R>,
    write: FramedTlsWrite<W, G>,
    caps: ChannelCaps,
    source_tag: [u8; 16],
}

impl FramedTlsPadder<E2eStreamRead, E2eStreamWrite, OsPadRng> {
    /// Wraps a Confluence Core [`E2eStream`] using its exact negotiated `max_write_size()`
    /// and [`OsPadRng`].
    #[must_use]
    pub fn from_e2e(stream: E2eStream, config: PadderConfig) -> Self {
        Self::from_e2e_with_rng(stream, config, OsPadRng)
    }
}

impl<G: PadRng> FramedTlsPadder<E2eStreamRead, E2eStreamWrite, G> {
    /// Wraps a Confluence Core [`E2eStream`] using its exact negotiated `max_write_size()`
    /// and an explicit [`PadRng`].
    #[must_use]
    pub fn from_e2e_with_rng(stream: E2eStream, config: PadderConfig, rng: G) -> Self {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let max_write_size = stream.max_write_size();
        let (read, write) = stream.split();
        Self {
            read: FramedTlsRead::new(read),
            write: FramedTlsWrite::with_rng(write, max_write_size, config, rng),
            caps,
            source_tag,
        }
    }
}

impl<R: StreamRead, W: StreamWrite> FramedTlsPadder<R, W, OsPadRng> {
    /// Wraps any [`IntoStreamHalves`] stream using [`OsPadRng`].
    #[must_use]
    pub fn new<S>(stream: S, config: PadderConfig) -> Self
    where
        S: IntoStreamHalves<Read = R, Write = W>,
    {
        Self::new_with_rng(stream, config, OsPadRng)
    }

    /// Wraps separate `read` and `write` halves with an explicit `max_write_size` ceiling.
    #[must_use]
    pub fn from_halves(read: R, write: W, max_write_size: usize, config: PadderConfig) -> Self {
        Self::from_halves_with_rng(read, write, max_write_size, config, OsPadRng)
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> FramedTlsPadder<R, W, G> {
    /// Wraps any [`IntoStreamHalves`] stream with an explicit [`PadRng`].
    #[must_use]
    pub fn new_with_rng<S>(stream: S, config: PadderConfig, rng: G) -> Self
    where
        S: IntoStreamHalves<Read = R, Write = W>,
    {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let max_write_size = usize::from(caps.mtu())
            .min(STREAM_CHUNK)
            .saturating_sub(ST_OVERHEAD)
            .max(FRAMED_HEADER_LEN + 1);
        let (read, write) = stream.into_halves();
        Self {
            read: FramedTlsRead::new(read),
            write: FramedTlsWrite::with_rng(write, max_write_size, config, rng),
            caps,
            source_tag,
        }
    }

    /// Wraps separate `read` and `write` halves with explicit `max_write_size` and [`PadRng`].
    #[must_use]
    pub fn from_halves_with_rng(
        read: R,
        write: W,
        max_write_size: usize,
        config: PadderConfig,
        rng: G,
    ) -> Self {
        let mtu = max_write_size.min(usize::from(u16::MAX)) as u16;
        Self {
            read: FramedTlsRead::new(read),
            write: FramedTlsWrite::with_rng(write, max_write_size, config, rng),
            caps: ChannelCaps::fixed(mtu, true),
            source_tag: [0u8; 16],
        }
    }

    /// Splits into independent concurrent `Unpin` [`FramedTlsRead`] and [`FramedTlsWrite`] halves.
    #[must_use]
    pub fn split(self) -> (FramedTlsRead<R>, FramedTlsWrite<W, G>) {
        (self.read, self.write)
    }

    /// Returns outbound detection/padding state.
    #[must_use]
    pub const fn state(&self) -> DetectionState {
        self.write.state()
    }

    /// Returns `true` when the outbound write half is in permanent 0-byte passthrough.
    #[must_use]
    pub fn is_write_passthrough(&self) -> bool {
        self.write.is_passthrough()
    }

    /// Returns `true` when the inbound read half has transitioned to permanent 0-byte passthrough.
    #[must_use]
    pub const fn is_read_passthrough(&self) -> bool {
        self.read.is_passthrough()
    }

    /// Returns outbound padding telemetry.
    #[must_use]
    pub const fn stats(&self) -> PadderStats {
        self.write.stats()
    }

    /// Asynchronously reads available plaintext bytes into `buf`, returning `Ok(0)` on clean EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.read.read(buf).await
    }

    /// Asynchronously reads exact `buf.len()` plaintext bytes.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        self.read.read_exact(buf).await
    }

    /// Asynchronously writes some prefix of `buf`.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, CoreError> {
        self.write.write(buf).await
    }

    /// Asynchronously writes all bytes in `buf`.
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), CoreError> {
        self.write.write_all(buf).await
    }

    /// Asynchronously flushes any buffered probe or framed bytes and flushes the inner stream.
    pub async fn flush(&mut self) -> Result<(), CoreError> {
        self.write.flush().await
    }

    /// Asynchronously drains any buffered bytes and half-closes the outbound write direction.
    pub async fn shutdown(&mut self) -> Result<(), CoreError> {
        self.write.shutdown().await
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> StreamRead for FramedTlsPadder<R, W, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> StreamWrite for FramedTlsPadder<R, W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> IntoStreamHalves for FramedTlsPadder<R, W, G> {
    type Read = FramedTlsRead<R>;
    type Write = FramedTlsWrite<W, G>;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        self.split()
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> futures_io::AsyncRead for FramedTlsPadder<R, W, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.read.poll_read_io(cx, buf)
    }
}

impl<R: StreamRead, W: StreamWrite, G: PadRng> futures_io::AsyncWrite for FramedTlsPadder<R, W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write.poll_write_io(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.poll_flush_io(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.poll_shutdown_io(cx)
    }
}

#[cfg(feature = "tokio")]
impl<R: StreamRead, W: StreamWrite, G: PadRng> tokio::io::AsyncRead for FramedTlsPadder<R, W, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.read), cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<R: StreamRead, W: StreamWrite, G: PadRng> tokio::io::AsyncWrite for FramedTlsPadder<R, W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write.poll_write_io(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.poll_flush_io(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.poll_shutdown_io(cx)
    }
}

impl<R: fmt::Debug, W: fmt::Debug, G: PadRng> fmt::Debug for FramedTlsPadder<R, W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedTlsPadder")
            .field("read", &self.read)
            .field("write", &self.write)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Endpoint-Side Direction Adapters (Used by `TlsPaddedEndpoint`)
// ---------------------------------------------------------------------------

/// Destination-endpoint write adapter that accepts framed bytes from Core's bridge
/// (`Originator -> Destination`), decodes 5-byte headers, strips padding, and writes
/// plaintext to the local backend `W` before transitioning permanently to 0-byte passthrough.
pub(crate) struct FramedEndpointWrite<W> {
    inner: W,
    state: ReadFrameState,
}

impl<W> FramedEndpointWrite<W> {
    pub(crate) const fn new(inner: W) -> Self {
        Self {
            inner,
            state: ReadFrameState::Header {
                buf: [0u8; FRAMED_HEADER_LEN],
                filled: 0,
            },
        }
    }
}

impl<W: StreamWrite> StreamWrite for FramedEndpointWrite<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut consumed = 0usize;
        while consumed < buf.len() {
            match this.state {
                ReadFrameState::Passthrough => {
                    if consumed > 0 {
                        return Poll::Ready(Ok(consumed));
                    }
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                ReadFrameState::Header {
                    buf: mut hdr,
                    mut filled,
                } => {
                    let take = (FRAMED_HEADER_LEN - filled).min(buf.len() - consumed);
                    hdr[filled..filled + take].copy_from_slice(&buf[consumed..consumed + take]);
                    consumed += take;
                    filled += take;
                    if filled < FRAMED_HEADER_LEN {
                        this.state = ReadFrameState::Header { buf: hdr, filled };
                        continue;
                    }
                    let (end_after, data_len, pad_len) = decode_header(&hdr)?;
                    this.state = if data_len > 0 {
                        ReadFrameState::Data {
                            data_rem: data_len,
                            pad_rem: pad_len,
                            end_after,
                        }
                    } else if pad_len > 0 {
                        ReadFrameState::DiscardPad {
                            pad_rem: pad_len,
                            end_after,
                        }
                    } else if end_after {
                        ReadFrameState::Passthrough
                    } else {
                        ReadFrameState::Header {
                            buf: [0u8; FRAMED_HEADER_LEN],
                            filled: 0,
                        }
                    };
                }
                ReadFrameState::Data {
                    data_rem,
                    pad_rem,
                    end_after,
                } => {
                    let avail = (buf.len() - consumed).min(data_rem);
                    match Pin::new(&mut this.inner)
                        .poll_write(cx, &buf[consumed..consumed + avail])
                    {
                        Poll::Pending => {
                            if consumed > 0 {
                                return Poll::Ready(Ok(consumed));
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Ok(consumed));
                        }
                        Poll::Ready(Ok(n)) => {
                            let n = n.min(avail);
                            consumed += n;
                            let left = data_rem - n;
                            this.state = if left > 0 {
                                ReadFrameState::Data {
                                    data_rem: left,
                                    pad_rem,
                                    end_after,
                                }
                            } else if pad_rem > 0 {
                                ReadFrameState::DiscardPad { pad_rem, end_after }
                            } else if end_after {
                                ReadFrameState::Passthrough
                            } else {
                                ReadFrameState::Header {
                                    buf: [0u8; FRAMED_HEADER_LEN],
                                    filled: 0,
                                }
                            };
                            if n < avail {
                                return Poll::Ready(Ok(consumed));
                            }
                        }
                    }
                }
                ReadFrameState::DiscardPad { pad_rem, end_after } => {
                    let drop_n = (buf.len() - consumed).min(pad_rem);
                    consumed += drop_n;
                    let left = pad_rem - drop_n;
                    this.state = if left > 0 {
                        ReadFrameState::DiscardPad {
                            pad_rem: left,
                            end_after,
                        }
                    } else if end_after {
                        ReadFrameState::Passthrough
                    } else {
                        ReadFrameState::Header {
                            buf: [0u8; FRAMED_HEADER_LEN],
                            filled: 0,
                        }
                    };
                }
            }
        }

        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        match self.state {
            ReadFrameState::Header { filled: 0, .. } | ReadFrameState::Passthrough => {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
            _ => Poll::Ready(Err(CoreError::UnexpectedEof)),
        }
    }
}

/// Destination-endpoint read adapter that reads plaintext from the local backend `R`
/// (`ServerHello + Certificate`), detects TLS, splits large bursts, and yields either
/// 5-byte framed padded chunks (`framed = true`) or split unframed chunks (`framed = false`,
/// for native reverse-direction burst flattening) to Core's bridge.
pub(crate) struct EndpointPaddedRead<R, G: PadRng> {
    inner: R,
    max_write_size: usize,
    framed: bool,
    engine: PadderEngine<G>,
    wire_passthrough: bool,
    backend_eof: bool,
    backend_buf: Vec<u8>,
    backend_pos: usize,
    backend_len: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: StreamRead, G: PadRng> EndpointPaddedRead<R, G> {
    pub(crate) fn new(
        inner: R,
        max_write_size: usize,
        framed: bool,
        config: &PadderConfig,
        rng: G,
    ) -> Self {
        let engine = PadderEngine::new(config, rng);
        let wire_passthrough = !framed && engine.is_passthrough();
        let clamped = if framed {
            clamp_framed_max_write(max_write_size)
        } else {
            max_write_size.clamp(TLS_RECORD_HEADER_LEN, ST_MAX_BODY)
        };
        Self {
            inner,
            max_write_size: clamped,
            framed,
            engine,
            wire_passthrough,
            backend_eof: false,
            backend_buf: vec![0u8; clamped.clamp(256, 8192)],
            backend_pos: 0,
            backend_len: 0,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }
}

impl<R: StreamRead, G: PadRng> StreamRead for EndpointPaddedRead<R, G> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            // 1. Drain any already-emitted frame/chunk bytes first.
            if this.out_pos < this.out_buf.len() {
                let avail = this.out_buf.len() - this.out_pos;
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&this.out_buf[this.out_pos..this.out_pos + n]);
                this.out_pos += n;
                if this.out_pos == this.out_buf.len() {
                    this.out_buf.clear();
                    this.out_pos = 0;
                }
                return Poll::Ready(Ok(n));
            }

            // 2. If already in permanent 0-byte passthrough, drain any unread backend_buf
            //    tail first, then delegate directly zero-copy to `inner`.
            if this.wire_passthrough {
                if this.backend_pos < this.backend_len {
                    let avail = this.backend_len - this.backend_pos;
                    let n = avail.min(dst.len());
                    dst[..n].copy_from_slice(&this.backend_buf[this.backend_pos..this.backend_pos + n]);
                    this.backend_pos += n;
                    if this.backend_pos == this.backend_len {
                        this.backend_pos = 0;
                        this.backend_len = 0;
                    }
                    return Poll::Ready(Ok(n));
                }
                if this.backend_eof {
                    return Poll::Ready(Ok(0));
                }
                return Pin::new(&mut this.inner).poll_read(cx, dst);
            }

            // 3. Ensure `backend_buf` has plaintext bytes to inspect/frame.
            if this.backend_pos == this.backend_len {
                if this.backend_eof {
                    return Poll::Ready(Ok(0));
                }
                let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut this.backend_buf))?;
                if n == 0 {
                    this.backend_eof = true;
                    if this.engine.probe_len() > 0 {
                        let (probe, len, _) = this.engine.take_probe_for_flush();
                        this.out_buf.clear();
                        if this.framed {
                            let hdr = encode_header(FLAG_END_PADDING, len, 0);
                            this.out_buf.extend_from_slice(&hdr);
                        }
                        this.out_buf.extend_from_slice(&probe[..len]);
                        this.out_pos = 0;
                        this.wire_passthrough = true;
                        continue;
                    }
                    return Poll::Ready(Ok(0));
                }
                this.backend_pos = 0;
                this.backend_len = n;
            }

            // 4. Plan next emission from `&backend_buf[backend_pos..backend_len]`.
            //    `out_buf` buffers across arbitrarily small `dst` slices, so `cap` is always
            //    `this.max_write_size` (`>= TLS_RECORD_HEADER_LEN`), ensuring completing a
            //    5-byte probe header always consumes >= 1 byte of `slice` and never desyncs
            //    `tls_tracker`. In `Native` mode (`framed == false`), `emit_padding = false`
            //    avoids reserving discarded padding space.
            let slice = &this.backend_buf[this.backend_pos..this.backend_len];
            let overhead = if this.framed { FRAMED_HEADER_LEN } else { 0 };
            let cap = this.max_write_size;

            match this
                .engine
                .plan_write(slice, cap, overhead, this.framed, this.framed)
            {
                WritePlan::BufferProbe { take } => {
                    this.engine.push_probe_bytes(&slice[..take]);
                    this.backend_pos += take;
                    if this.backend_pos == this.backend_len {
                        this.backend_pos = 0;
                        this.backend_len = 0;
                    }
                    // Loop to read more bytes from backend so the 5-byte header completes.
                }
                WritePlan::Emit {
                    from_buf,
                    pad_len,
                    end_padding_after,
                    commit,
                } => {
                    let probe_len = this.engine.probe_len();
                    let data_len = probe_len + from_buf;
                    let emit_pad = if this.framed { pad_len } else { 0 };

                    this.out_buf.clear();
                    if this.framed {
                        let flags = if end_padding_after {
                            FLAG_END_PADDING
                        } else {
                            FLAG_DATA
                        };
                        let hdr = encode_header(flags, data_len, emit_pad);
                        this.out_buf
                            .reserve(FRAMED_HEADER_LEN + data_len + emit_pad);
                        this.out_buf.extend_from_slice(&hdr);
                    }
                    if probe_len > 0 {
                        this.out_buf.extend_from_slice(this.engine.probe_bytes());
                    }
                    this.out_buf.extend_from_slice(&slice[..from_buf]);
                    if emit_pad > 0 {
                        let start = this.out_buf.len();
                        this.out_buf.resize(start + emit_pad, 0);
                        this.engine.fill_pad_bytes(&mut this.out_buf[start..]);
                    }
                    this.out_pos = 0;

                    this.backend_pos += from_buf;
                    if this.backend_pos == this.backend_len {
                        this.backend_pos = 0;
                        this.backend_len = 0;
                    }

                    this.engine.commit_emit(data_len, emit_pad, commit, None);
                    if end_padding_after {
                        this.wire_passthrough = true;
                    }
                }
            }
        }
    }
}
