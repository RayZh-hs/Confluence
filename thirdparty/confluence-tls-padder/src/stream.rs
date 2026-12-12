//! Opcode-level TLS-detecting padded stream wrappers (`TlsPaddedStream`, `TlsPaddedRead`,
//! `TlsPaddedWrite`) over [`StreamRead`] + [`PaddedWriteSink`].
//!
//! Because Core's opcode-level `e2e::ST_PAD` (PR-0012) strips padding transparently after
//! E2E decryption, `TlsPaddedStream` requires **zero Destination-side framing wrapper** on
//! reads and splits with zero shared mutexes into independent `Unpin` read and write halves.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, StreamRead, StreamReadExt, StreamWrite, StreamWriteExt,
};
use confluence_core::{CoreError, E2eStream, E2eStreamRead, E2eStreamWrite};

use crate::detector::{
    CommitAction, DetectionState, PadderEngine, TLS_RECORD_HEADER_LEN, WritePlan,
};
use crate::error::core_error_to_io;
use crate::policy::{PadderConfig, PadderStats};
use crate::rng::{OsPadRng, PadRng};
use crate::sink::PaddedWriteSink;

// ---------------------------------------------------------------------------
// TlsPaddedRead<R>
// ---------------------------------------------------------------------------

/// Independent `Unpin` read half of a [`TlsPaddedStream`].
///
/// In opcode-level `PaddedWriteSink` mode (`e2e::ST_PAD`), Core strips padding before
/// delivering plaintext, so `TlsPaddedRead` is a zero-overhead passthrough adapter
/// implementing Core's [`StreamRead`], runtime-agnostic [`futures_io::AsyncRead`], and
/// (under `feature = "tokio"`) [`tokio::io::AsyncRead`].
pub struct TlsPaddedRead<R> {
    inner: R,
}

impl<R> TlsPaddedRead<R> {
    /// Wraps a read half.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self { inner }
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

impl<R: StreamRead> TlsPaddedRead<R> {
    /// Asynchronously reads available plaintext bytes into `buf`, returning `Ok(0)` on clean EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError> {
        StreamReadExt::read(self, buf).await
    }

    /// Asynchronously reads exact `buf.len()` bytes.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        StreamReadExt::read_exact(self, buf).await
    }

    /// Runtime-agnostic poll read mapping [`CoreError`] via [`core_error_to_io`].
    pub fn poll_read_io(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_read(cx, buf)
            .map_err(core_error_to_io)
    }
}

impl<R: StreamRead> StreamRead for TlsPaddedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<R: StreamRead> futures_io::AsyncRead for TlsPaddedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_read_io(cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<R: StreamRead> tokio::io::AsyncRead for TlsPaddedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        match Pin::new(&mut self.inner).poll_read(cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(core_error_to_io(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<R: fmt::Debug> fmt::Debug for TlsPaddedRead<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPaddedRead")
            .field("inner", &self.inner)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TlsPaddedWrite<W, G>
// ---------------------------------------------------------------------------

/// Independent `Unpin` write half of a [`TlsPaddedStream`].
///
/// Inspects outgoing plaintext application writes for TLS records (or applies `FirstN` /
/// `Disabled` policy) and emits atomic `(data, pad_len)` writes through [`PaddedWriteSink`]
/// while strictly upholding the Single-Write Atomicity Invariant
/// (`data.len() + pad_len + sink.pad_overhead() <= sink.max_write_size()`).
pub struct TlsPaddedWrite<W, G: PadRng = OsPadRng> {
    sink: W,
    engine: PadderEngine<G>,
    /// Leftover buffered probe bytes being drained on flush/shutdown or after partial sink write.
    probe_drain: [u8; TLS_RECORD_HEADER_LEN],
    probe_drain_pos: usize,
    probe_drain_len: usize,
    /// True if `probe_drain` holds remaining bytes of a detected TLS header that must also
    /// advance the engine's streaming TLS record tracker as they drain.
    probe_drain_is_tls: bool,
    /// Reusable scratch buffer used only when coalescing `< 5 B` buffered probe bytes with the
    /// completing write. Never allocates on steady-state or normal `>= 5 B` first writes.
    coalesce_scratch: Vec<u8>,
}

/// Staged 1.0 RTT confirmation planner for [`TlsPaddedWrite`] (paired with Confluence Core's
/// `StagedStream::confirm_with_data_padded`, PR-0013).
///
/// Inspects the opening application bytes (e.g., TLS `ClientHello`) before confirmation,
/// plans an atomic `(initial_slice_len, pad_len)` budget fitting within `max_app_write`, and
/// preserves the exact TLS detection / handshake-chunk state when converted into a
/// [`TlsPaddedWrite`] after confirmation completes.
pub struct StagedTlsPadder<G: PadRng = OsPadRng> {
    engine: PadderEngine<G>,
    planned_app_len: usize,
    planned_pad_len: usize,
    buffered_probe_len: usize,
    commit: Option<CommitAction>,
}

impl StagedTlsPadder<OsPadRng> {
    /// Plans an opening 1.0 RTT confirmation flight using [`OsPadRng`].
    #[must_use]
    pub fn plan_initial(
        config: PadderConfig,
        app_initial: &[u8],
        max_app_write: usize,
        pad_overhead: usize,
    ) -> Self {
        Self::plan_initial_with_rng(config, OsPadRng, app_initial, max_app_write, pad_overhead)
    }
}

impl<G: PadRng> StagedTlsPadder<G> {
    /// Plans an opening 1.0 RTT confirmation flight with an explicit [`PadRng`].
    #[must_use]
    pub fn plan_initial_with_rng(
        config: PadderConfig,
        rng: G,
        app_initial: &[u8],
        max_app_write: usize,
        pad_overhead: usize,
    ) -> Self {
        let mut engine = PadderEngine::new(&config, rng);
        if app_initial.is_empty() || max_app_write == 0 {
            return Self {
                engine,
                planned_app_len: 0,
                planned_pad_len: 0,
                buffered_probe_len: 0,
                commit: None,
            };
        }
        match engine.plan_write(app_initial, max_app_write, pad_overhead, false, true) {
            WritePlan::BufferProbe { take } => {
                engine.push_probe_bytes(&app_initial[..take]);
                Self {
                    engine,
                    planned_app_len: 0,
                    planned_pad_len: 0,
                    buffered_probe_len: take,
                    commit: None,
                }
            }
            WritePlan::Emit {
                from_buf,
                pad_len,
                commit,
                ..
            } => Self {
                engine,
                planned_app_len: from_buf,
                planned_pad_len: pad_len,
                buffered_probe_len: 0,
                commit: Some(commit),
            },
        }
    }

    /// Number of leading bytes from `app_initial` to include in the confirmation flight.
    #[must_use]
    pub const fn initial_slice_len(&self) -> usize {
        self.planned_app_len
    }

    /// Padding byte budget (`pad_len`) to pass to `StagedStream::confirm_with_data_padded`.
    #[must_use]
    pub const fn pad_len(&self) -> usize {
        self.planned_pad_len
    }

    /// Commits the confirmed opening flight (`app_sent` bytes actually accepted out of
    /// `&app_initial[..initial_slice_len()]`) and converts this planner into a steady-state
    /// [`TlsPaddedWrite`] along with the total prefix offset in `app_initial` already handled
    /// (transmitted or buffered for probing).
    #[must_use]
    pub fn commit_into_write<W: PaddedWriteSink>(
        mut self,
        sink: W,
        app_sent: &[u8],
    ) -> (TlsPaddedWrite<W, G>, usize) {
        let handled = if let Some(commit) = self.commit {
            let n = app_sent.len().min(self.planned_app_len);
            if n > 0 {
                let partial = (n < self.planned_app_len).then_some(&app_sent[..n]);
                self.engine
                    .commit_emit(n, self.planned_pad_len, commit, partial);
            }
            n
        } else {
            self.buffered_probe_len
        };
        (
            TlsPaddedWrite {
                sink,
                engine: self.engine,
                probe_drain: [0u8; TLS_RECORD_HEADER_LEN],
                probe_drain_pos: 0,
                probe_drain_len: 0,
                probe_drain_is_tls: false,
                coalesce_scratch: Vec::new(),
            },
            handled,
        )
    }
}

impl<W: PaddedWriteSink> TlsPaddedWrite<W, OsPadRng> {
    /// Creates a new `TlsPaddedWrite` backed by the OS CSPRNG ([`OsPadRng`]).
    #[must_use]
    pub fn new(sink: W, config: PadderConfig) -> Self {
        Self::with_rng(sink, config, OsPadRng)
    }
}

impl TlsPaddedWrite<E2eStreamWrite, OsPadRng> {
    /// Wraps a Confluence Core [`E2eStreamWrite`] half for native opcode-level
    /// `e2e::ST_PAD` (`0x12`) padding using [`OsPadRng`].
    #[must_use]
    pub fn from_e2e_write(write: E2eStreamWrite, config: PadderConfig) -> Self {
        Self::with_rng(write, config, OsPadRng)
    }
}

impl<G: PadRng> TlsPaddedWrite<E2eStreamWrite, G> {
    /// Wraps a Confluence Core [`E2eStreamWrite`] half for native opcode-level
    /// `e2e::ST_PAD` (`0x12`) padding with an explicit [`PadRng`].
    #[must_use]
    pub fn from_e2e_write_with_rng(write: E2eStreamWrite, config: PadderConfig, rng: G) -> Self {
        Self::with_rng(write, config, rng)
    }
}

impl<W: PaddedWriteSink, G: PadRng> TlsPaddedWrite<W, G> {
    /// Creates a new `TlsPaddedWrite` with an explicit [`PadRng`] (e.g., [`crate::SeededPadRng`]).
    #[must_use]
    pub fn with_rng(sink: W, config: PadderConfig, rng: G) -> Self {
        Self {
            sink,
            engine: PadderEngine::new(&config, rng),
            probe_drain: [0u8; TLS_RECORD_HEADER_LEN],
            probe_drain_pos: 0,
            probe_drain_len: 0,
            probe_drain_is_tls: false,
            coalesce_scratch: Vec::new(),
        }
    }

    /// Unwraps and returns the underlying [`PaddedWriteSink`].
    #[must_use]
    pub fn into_inner(self) -> W {
        self.sink
    }

    /// Returns a shared reference to the underlying [`PaddedWriteSink`].
    #[must_use]
    pub const fn get_ref(&self) -> &W {
        &self.sink
    }

    /// Returns a mutable reference to the underlying [`PaddedWriteSink`].
    #[must_use]
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.sink
    }

    /// Returns the maximum single-record write size reported by the underlying sink.
    #[must_use]
    pub fn max_write_size(&self) -> usize {
        self.sink.max_write_size()
    }

    /// Returns the current detection/padding state.
    #[must_use]
    pub const fn state(&self) -> DetectionState {
        self.engine.state()
    }

    /// Returns `true` once this write half has permanently switched to 0-byte passthrough.
    #[must_use]
    pub const fn is_passthrough(&self) -> bool {
        self.engine.is_passthrough()
    }

    /// Returns a snapshot of padding telemetry for this write half.
    #[must_use]
    pub const fn stats(&self) -> PadderStats {
        self.engine.stats()
    }

    /// Asynchronously writes some prefix of `buf`.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, CoreError> {
        StreamWriteExt::write(self, buf).await
    }

    /// Asynchronously writes all bytes in `buf`.
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), CoreError> {
        StreamWriteExt::write_all(self, buf).await
    }

    /// Asynchronously flushes any buffered `< 5 B` probe bytes and flushes the underlying sink.
    pub async fn flush(&mut self) -> Result<(), CoreError> {
        StreamWriteExt::flush(self).await
    }

    /// Asynchronously drains buffered probe bytes and half-closes the underlying sink cleanly.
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

    fn poll_drain_probe(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        while self.probe_drain_pos < self.probe_drain_len {
            let max_write = self.sink.max_write_size();
            if max_write == 0 {
                return Poll::Ready(Err(CoreError::InvalidParameter));
            }
            let rem = &self.probe_drain[self.probe_drain_pos..self.probe_drain_len];
            let chunk_len = rem.len().min(max_write);
            let n = ready!(Pin::new(&mut self.sink).poll_write_padded(cx, &rem[..chunk_len], 0))?;
            if n == 0 {
                return Poll::Ready(Err(CoreError::UnexpectedEof));
            }
            let n = n.min(chunk_len);
            let start = self.probe_drain_pos;
            self.probe_drain_pos += n;
            self.engine.record_drained_probe_bytes(
                &self.probe_drain[start..start + n],
                self.probe_drain_is_tls,
            );
        }
        self.probe_drain_pos = 0;
        self.probe_drain_len = 0;
        self.probe_drain_is_tls = false;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_buffered_for_control(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.probe_drain_pos == self.probe_drain_len && self.engine.probe_len() > 0 {
            let (buf, len, _) = self.engine.take_probe_for_flush();
            self.probe_drain = buf;
            self.probe_drain_pos = 0;
            self.probe_drain_len = len;
            self.probe_drain_is_tls = false;
        }
        self.poll_drain_probe(cx)
    }
}

impl<W: PaddedWriteSink, G: PadRng> StreamWrite for TlsPaddedWrite<W, G> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            // Drain any leftover probe prefix bytes from an earlier partial sink write first.
            if this.probe_drain_pos < this.probe_drain_len {
                match this.poll_drain_probe(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }
            }

            let max_write = this.sink.max_write_size();
            if max_write == 0 {
                return Poll::Ready(Err(CoreError::InvalidParameter));
            }
            let pad_overhead = this.sink.pad_overhead();

            match this
                .engine
                .plan_write(buf, max_write, pad_overhead, false, true)
            {
                WritePlan::BufferProbe { take } => {
                    this.engine.push_probe_bytes(&buf[..take]);
                    return Poll::Ready(Ok(take));
                }
                WritePlan::Emit {
                    from_buf,
                    pad_len,
                    commit,
                    ..
                } => {
                    let probe_len = this.engine.probe_len();
                    if probe_len == 0 {
                        // Zero-copy fast path.
                        let slice = &buf[..from_buf];
                        let n = ready!(Pin::new(&mut this.sink).poll_write_padded(
                            cx, slice, pad_len
                        ))?;
                        if n == 0 {
                            return Poll::Ready(Ok(0));
                        }
                        let n = n.min(from_buf);
                        let partial = (n < from_buf).then_some(&slice[..n]);
                        this.engine.commit_emit(n, pad_len, commit, partial);
                        return Poll::Ready(Ok(n));
                    }

                    // Coalesce buffered `< 5 B` probe prefix + completing slice into ONE atomic write,
                    // capping to `max_write` even on extreme tiny-MTU sinks (`max_write <= 4`).
                    let probe_take = probe_len.min(max_write);
                    let buf_take = from_buf.min(max_write.saturating_sub(probe_take));
                    this.coalesce_scratch.clear();
                    this.coalesce_scratch
                        .extend_from_slice(&this.engine.probe_bytes()[..probe_take]);
                    this.coalesce_scratch.extend_from_slice(&buf[..buf_take]);

                    let total_len = this.coalesce_scratch.len();
                    let n = ready!(Pin::new(&mut this.sink).poll_write_padded(
                        cx,
                        &this.coalesce_scratch,
                        pad_len
                    ))?;
                    if n == 0 {
                        return Poll::Ready(Ok(0));
                    }
                    let n = n.min(total_len);

                    if n < probe_len {
                        // Sink accepted only part of the buffered probe prefix; stash remainder
                        // in `probe_drain` (zero caller bytes retained!) and continue draining.
                        let rem_len = probe_len - n;
                        this.probe_drain[..rem_len]
                            .copy_from_slice(&this.engine.probe_bytes()[n..probe_len]);
                        this.probe_drain_pos = 0;
                        this.probe_drain_len = rem_len;
                        this.probe_drain_is_tls = matches!(commit, CommitAction::TlsEmit { .. });
                        this.engine.commit_emit(
                            n,
                            pad_len,
                            commit,
                            Some(&this.coalesce_scratch[..n]),
                        );
                        continue;
                    }

                    let partial = (n < total_len).then_some(&this.coalesce_scratch[..n]);
                    this.engine.commit_emit(n, pad_len, commit, partial);
                    let accepted_from_buf = n - probe_len;
                    if accepted_from_buf > 0 {
                        return Poll::Ready(Ok(accepted_from_buf));
                    }
                    // Sink accepted all buffered probe bytes and 0 bytes from `buf`; loop once to write `buf`.
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        ready!(this.poll_flush_buffered_for_control(cx))?;
        Pin::new(&mut this.sink).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = self.get_mut();
        ready!(this.poll_flush_buffered_for_control(cx))?;
        Pin::new(&mut this.sink).poll_shutdown(cx)
    }
}

impl<W: PaddedWriteSink, G: PadRng> futures_io::AsyncWrite for TlsPaddedWrite<W, G> {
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
impl<W: PaddedWriteSink, G: PadRng> tokio::io::AsyncWrite for TlsPaddedWrite<W, G> {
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

impl<W: fmt::Debug, G: PadRng> fmt::Debug for TlsPaddedWrite<W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPaddedWrite")
            .field("sink", &self.sink)
            .field("state", &self.engine.state())
            .field("stats", &self.engine.stats())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TlsPaddedStream<R, W, G>
// ---------------------------------------------------------------------------

/// Bidirectional TLS-detecting padded stream over [`StreamRead`] + [`PaddedWriteSink`].
///
/// Splits with zero shared mutexes via [`Self::split`] (or [`IntoStreamHalves::into_halves`])
/// into independent `Unpin` [`TlsPaddedRead`] and [`TlsPaddedWrite`] halves.
pub struct TlsPaddedStream<R, W, G: PadRng = OsPadRng> {
    read: TlsPaddedRead<R>,
    write: TlsPaddedWrite<W, G>,
    caps: ChannelCaps,
    source_tag: [u8; 16],
}

impl TlsPaddedStream<E2eStreamRead, E2eStreamWrite, OsPadRng> {
    /// Wraps a Confluence Core [`E2eStream`] directly in native opcode-level `e2e::ST_PAD`
    /// (`0x12`) padding mode using [`OsPadRng`].
    ///
    /// Splits `stream` via [`E2eStream::split`] with zero shared mutexes and requires
    /// **zero Destination-side Seam 4 wrapper** because Core strips `e2e::ST_PAD` after E2E
    /// decryption.
    #[must_use]
    pub fn from_e2e_native(stream: E2eStream, config: PadderConfig) -> Self {
        Self::from_e2e_native_with_rng(stream, config, OsPadRng)
    }
}

impl<G: PadRng> TlsPaddedStream<E2eStreamRead, E2eStreamWrite, G> {
    /// Wraps a Confluence Core [`E2eStream`] directly in native opcode-level `e2e::ST_PAD`
    /// (`0x12`) padding mode with an explicit [`PadRng`] (e.g., [`crate::SeededPadRng`]).
    #[must_use]
    pub fn from_e2e_native_with_rng(stream: E2eStream, config: PadderConfig, rng: G) -> Self {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let (read, write) = stream.split();
        Self {
            read: TlsPaddedRead::new(read),
            write: TlsPaddedWrite::with_rng(write, config, rng),
            caps,
            source_tag,
        }
    }
}

impl<R: StreamRead, W: PaddedWriteSink> TlsPaddedStream<R, W, OsPadRng> {
    /// Wraps any [`IntoStreamHalves`] stream whose write half implements [`PaddedWriteSink`]
    /// using [`OsPadRng`].
    #[must_use]
    pub fn new<S>(stream: S, config: PadderConfig) -> Self
    where
        S: IntoStreamHalves<Read = R, Write = W>,
    {
        Self::new_with_rng(stream, config, OsPadRng)
    }

    /// Wraps separate `read` and `write` halves using [`OsPadRng`].
    #[must_use]
    pub fn from_halves(read: R, write: W, config: PadderConfig) -> Self {
        Self::from_halves_with_rng(read, write, config, OsPadRng)
    }
}

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> TlsPaddedStream<R, W, G> {
    /// Wraps any [`IntoStreamHalves`] stream whose write half implements [`PaddedWriteSink`]
    /// with an explicit [`PadRng`].
    #[must_use]
    pub fn new_with_rng<S>(stream: S, config: PadderConfig, rng: G) -> Self
    where
        S: IntoStreamHalves<Read = R, Write = W>,
    {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let (read, write) = stream.into_halves();
        Self {
            read: TlsPaddedRead::new(read),
            write: TlsPaddedWrite::with_rng(write, config, rng),
            caps,
            source_tag,
        }
    }

    /// Wraps separate `read` and `write` halves with an explicit [`PadRng`].
    #[must_use]
    pub fn from_halves_with_rng(read: R, write: W, config: PadderConfig, rng: G) -> Self {
        let mtu = write.max_write_size().min(usize::from(u16::MAX)) as u16;
        Self {
            read: TlsPaddedRead::new(read),
            write: TlsPaddedWrite::with_rng(write, config, rng),
            caps: ChannelCaps::fixed(mtu, true),
            source_tag: [0u8; 16],
        }
    }

    /// Splits into independent concurrent `Unpin` read and write halves (zero shared mutexes).
    #[must_use]
    pub fn split(self) -> (TlsPaddedRead<R>, TlsPaddedWrite<W, G>) {
        (self.read, self.write)
    }

    /// Returns a shared reference to the read half.
    #[must_use]
    pub const fn read_ref(&self) -> &TlsPaddedRead<R> {
        &self.read
    }

    /// Returns a mutable reference to the read half.
    #[must_use]
    pub fn read_mut(&mut self) -> &mut TlsPaddedRead<R> {
        &mut self.read
    }

    /// Returns a shared reference to the write half.
    #[must_use]
    pub const fn write_ref(&self) -> &TlsPaddedWrite<W, G> {
        &self.write
    }

    /// Returns a mutable reference to the write half.
    #[must_use]
    pub fn write_mut(&mut self) -> &mut TlsPaddedWrite<W, G> {
        &mut self.write
    }

    /// Returns the current detection/padding state of the outbound write half.
    #[must_use]
    pub const fn state(&self) -> DetectionState {
        self.write.state()
    }

    /// Returns `true` once the outbound write half has entered permanent 0-byte passthrough.
    #[must_use]
    pub const fn is_passthrough(&self) -> bool {
        self.write.is_passthrough()
    }

    /// Returns outbound padding telemetry.
    #[must_use]
    pub const fn stats(&self) -> PadderStats {
        self.write.stats()
    }

    /// Asynchronously reads available bytes into `buf`, returning `Ok(0)` on clean EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.read.read(buf).await
    }

    /// Asynchronously reads exact `buf.len()` bytes.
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

    /// Asynchronously flushes any buffered probe bytes and flushes the underlying sink.
    pub async fn flush(&mut self) -> Result<(), CoreError> {
        self.write.flush().await
    }

    /// Asynchronously half-closes the outbound write direction cleanly.
    pub async fn shutdown(&mut self) -> Result<(), CoreError> {
        self.write.shutdown().await
    }
}

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> StreamRead for TlsPaddedStream<R, W, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> StreamWrite for TlsPaddedStream<R, W, G> {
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

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> IntoStreamHalves for TlsPaddedStream<R, W, G> {
    type Read = TlsPaddedRead<R>;
    type Write = TlsPaddedWrite<W, G>;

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

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> futures_io::AsyncRead
    for TlsPaddedStream<R, W, G>
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.read.poll_read_io(cx, buf)
    }
}

impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> futures_io::AsyncWrite
    for TlsPaddedStream<R, W, G>
{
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
impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> tokio::io::AsyncRead
    for TlsPaddedStream<R, W, G>
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.read), cx, buf)
    }
}

#[cfg(feature = "tokio")]
impl<R: StreamRead, W: PaddedWriteSink, G: PadRng> tokio::io::AsyncWrite
    for TlsPaddedStream<R, W, G>
{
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

impl<R: fmt::Debug, W: fmt::Debug, G: PadRng> fmt::Debug for TlsPaddedStream<R, W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPaddedStream")
            .field("read", &self.read)
            .field("write", &self.write)
            .finish()
    }
}
