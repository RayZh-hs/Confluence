//! Opcode-level padded write sink abstraction (`PaddedWriteSink`).
//!
//! [`PaddedWriteSink`] bridges [`crate::TlsPaddedStream`] directly to Confluence Core's
//! opcode-level `e2e::ST_PAD` (`0x12`) primitives ([`E2eStream::poll_write_padded`] and
//! [`E2eStreamWrite::poll_write_padded`] from Core PR-0012), while remaining mockable for
//! deterministic unit tests and custom transport sinks.

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};

use confluence_core::channel::StreamWrite;
use confluence_core::constants::ST_OVERHEAD;
use confluence_core::{CoreError, E2eStream, E2eStreamWrite};

/// Object-safe poll-based write sink capable of emitting data + atomic padding in a single
/// sealed record (mapping directly to Confluence Core's `e2e::ST_PAD` opcode from PR-0012).
///
/// # Single-Write Atomicity Contract
///
/// Callers guarantee that whenever `pad_len > 0`,
/// `data.len() + pad_len + self.pad_overhead() <= self.max_write_size()` (and therefore
/// `data.len() + pad_len <= self.max_write_size()`), allowing the sink to coalesce
/// `[e2e::ST_DATA(data) || e2e::ST_PAD(pad_len)]` into a single outer `ST_DATA` chunk.
pub trait PaddedWriteSink: Send + Unpin + 'static {
    /// Returns the maximum single-record plaintext write size supported by this sink.
    fn max_write_size(&self) -> usize;

    /// Per-padded-write framing overhead (in bytes) consumed when `pad_len > 0`.
    ///
    /// Defaults to [`ST_OVERHEAD`] (`19` bytes), matching Core's coalesced
    /// `[e2e::ST_DATA || e2e::ST_PAD]` single-chunk budget:
    /// `(ST_OVERHEAD + data.len()) + (ST_OVERHEAD + pad_len) <= max_write_size + ST_OVERHEAD`
    /// `<=> data.len() + pad_len + ST_OVERHEAD <= max_write_size`.
    ///
    /// Sinks whose `max_write_size()` already accounts for padding overhead may override
    /// this method to return `0`.
    fn pad_overhead(&self) -> usize {
        ST_OVERHEAD
    }

    /// Attempts to write `data` coalesced atomically with `pad_len` padding bytes.
    ///
    /// Returns the number of **application `data` bytes** accepted (never counting `pad_len`).
    /// When `pad_len == 0`, no padding record is emitted (0-byte raw passthrough).
    fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>>;

    /// Flushes all buffered writes to the underlying transport.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;

    /// Half-closes the outbound write direction cleanly (e.g., emitting authenticated `ST_FIN`).
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
}

impl PaddedWriteSink for E2eStreamWrite {
    #[inline]
    fn max_write_size(&self) -> usize {
        E2eStreamWrite::max_write_size(self)
    }

    #[inline]
    fn pad_overhead(&self) -> usize {
        ST_OVERHEAD
    }

    #[inline]
    fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        E2eStreamWrite::poll_write_padded(self, cx, data, pad_len)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        StreamWrite::poll_flush(self, cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        StreamWrite::poll_shutdown(self, cx)
    }
}

impl PaddedWriteSink for E2eStream {
    #[inline]
    fn max_write_size(&self) -> usize {
        E2eStream::max_write_size(self)
    }

    #[inline]
    fn pad_overhead(&self) -> usize {
        ST_OVERHEAD
    }

    #[inline]
    fn poll_write_padded(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        E2eStream::poll_write_padded(self, cx, data, pad_len)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        StreamWrite::poll_flush(self, cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        StreamWrite::poll_shutdown(self, cx)
    }
}

impl PaddedWriteSink for Box<dyn PaddedWriteSink> {
    fn max_write_size(&self) -> usize {
        (**self).max_write_size()
    }

    fn pad_overhead(&self) -> usize {
        (**self).pad_overhead()
    }

    fn poll_write_padded(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut **self).poll_write_padded(cx, data, pad_len)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut **self).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut **self).poll_shutdown(cx)
    }
}

/// Zero-allocation async convenience helpers for any [`PaddedWriteSink`].
pub trait PaddedWriteSinkExt: PaddedWriteSink {
    /// Asynchronously writes `data` with `pad_len` atomic padding bytes.
    fn write_padded<'a>(
        &'a mut self,
        data: &'a [u8],
        pad_len: usize,
    ) -> impl Future<Output = Result<usize, CoreError>> + Send + 'a {
        poll_fn(move |cx| Pin::new(&mut *self).poll_write_padded(cx, data, pad_len))
    }

    /// Asynchronously flushes the sink.
    fn flush_padded(&mut self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(move |cx| Pin::new(&mut *self).poll_flush(cx))
    }

    /// Asynchronously half-closes the sink.
    fn shutdown_padded(&mut self) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        poll_fn(move |cx| Pin::new(&mut *self).poll_shutdown(cx))
    }
}

impl<S: PaddedWriteSink + ?Sized> PaddedWriteSinkExt for S {}

/// Adapter wrapping any plain [`StreamWrite`] as a [`PaddedWriteSink`] that discards
/// `pad_len` (emitting raw unpadded writes while still honoring chunk-size boundaries).
///
/// Useful for dry-run / shadow TLS detection or reverse-direction chunk-splitting
/// on streams without opcode-level padding support.
#[derive(Debug)]
pub struct UnpaddedSink<W> {
    inner: W,
    max_write_size: usize,
}

impl<W> UnpaddedSink<W> {
    /// Wraps `inner` with an explicit `max_write_size` ceiling.
    #[must_use]
    pub fn new(inner: W, max_write_size: usize) -> Self {
        Self {
            inner,
            max_write_size: max_write_size.max(1),
        }
    }

    /// Unwraps and returns the inner writer.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Returns a shared reference to the inner writer.
    #[must_use]
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the inner writer.
    #[must_use]
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

impl<W: StreamWrite> PaddedWriteSink for UnpaddedSink<W> {
    fn max_write_size(&self) -> usize {
        self.max_write_size
    }

    fn pad_overhead(&self) -> usize {
        0
    }

    fn poll_write_padded(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        _pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
