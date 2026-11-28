//! Stream I/O adapters (`E2eStreamIo`, `ReadIo`, `WriteIo`) over Core's [`E2eStream`].
//!
//! Always implements Core's [`StreamRead`] / [`StreamWrite`] / [`IntoStreamHalves`] and
//! runtime-agnostic `futures_io::{AsyncRead, AsyncWrite}`. When any Tokio-backed feature
//! (`tcp-forward`, `udp-forward`, or `socks5`) is enabled, also implements
//! `tokio::io::{AsyncRead, AsyncWrite}` directly with zero intermediate copy tasks.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use confluence_core::channel::{ChannelCaps, IntoStreamHalves, StreamRead, StreamWrite};
use confluence_core::{CoreError, E2eStream, E2eStreamRead, E2eStreamWrite, PublicKey};

use crate::error::core_error_to_io;

/// Alias for [`ReadIo`].
pub type E2eStreamReadIo = ReadIo;

/// Alias for [`WriteIo`].
pub type E2eStreamWriteIo = WriteIo;

/// Bidirectional async I/O adapter wrapping an established [`E2eStream`].
///
/// Implements Core's [`StreamRead`] / [`StreamWrite`] / [`IntoStreamHalves`], runtime-agnostic
/// [`futures_io::AsyncRead`] / [`futures_io::AsyncWrite`], and (under `tcp-forward`,
/// `udp-forward`, or `socks5`) [`tokio::io::AsyncRead`] / [`tokio::io::AsyncWrite`].
pub struct E2eStreamIo {
    inner: E2eStream,
}

impl E2eStreamIo {
    /// Wraps an [`E2eStream`] for standard async I/O.
    #[must_use]
    pub const fn new(stream: E2eStream) -> Self {
        Self { inner: stream }
    }

    /// Unwraps and returns the underlying [`E2eStream`].
    #[must_use]
    pub fn into_inner(self) -> E2eStream {
        self.inner
    }

    /// Returns a shared reference to the underlying [`E2eStream`].
    #[must_use]
    pub const fn get_ref(&self) -> &E2eStream {
        &self.inner
    }

    /// Returns a mutable reference to the underlying [`E2eStream`].
    #[must_use]
    pub fn get_mut(&mut self) -> &mut E2eStream {
        &mut self.inner
    }

    /// Splits this stream into independent concurrent [`ReadIo`] and [`WriteIo`] halves.
    #[must_use]
    pub fn split(self) -> (ReadIo, WriteIo) {
        let (read, write) = self.inner.split();
        (ReadIo::new(read), WriteIo::new(write))
    }

    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.inner.peer()
    }

    /// Returns the authenticated wire MTU fixed at setup.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    /// Returns the maximum single-record E2E plaintext write size fixed at setup.
    #[must_use]
    pub const fn max_write_size(&self) -> usize {
        self.inner.max_write_size()
    }

    /// Runtime-agnostic poll read returning `std::io::Result<usize>` with [`core_error_to_io`].
    pub fn poll_read_io(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_read(cx, buf)
            .map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll write returning `std::io::Result<usize>` with [`core_error_to_io`].
    pub fn poll_write_io(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll flush returning `std::io::Result<()>` with [`core_error_to_io`].
    pub fn poll_flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll half-close shutdown returning `std::io::Result<()>` with
    /// [`core_error_to_io`].
    pub fn poll_shutdown_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(core_error_to_io)
    }
}

impl From<E2eStream> for E2eStreamIo {
    fn from(stream: E2eStream) -> Self {
        Self::new(stream)
    }
}

impl StreamRead for E2eStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl StreamWrite for E2eStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

impl IntoStreamHalves for E2eStreamIo {
    type Read = E2eStreamRead;
    type Write = E2eStreamWrite;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        self.inner.into_halves()
    }
}

impl futures_io::AsyncRead for E2eStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_read_io(cx, buf)
    }
}

impl futures_io::AsyncWrite for E2eStreamIo {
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

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
impl tokio::io::AsyncRead for E2eStreamIo {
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

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
impl tokio::io::AsyncWrite for E2eStreamIo {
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

impl fmt::Debug for E2eStreamIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eStreamIo")
            .field("peer", &self.inner.peer())
            .field("mtu", &self.inner.mtu())
            .field("max_write_size", &self.inner.max_write_size())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// ReadIo
// ---------------------------------------------------------------------------

/// Read half adapter around [`E2eStreamRead`] (obtained via [`E2eStreamIo::split`]).
pub struct ReadIo {
    inner: E2eStreamRead,
}

impl ReadIo {
    /// Wraps an [`E2eStreamRead`] for async reading.
    #[must_use]
    pub const fn new(read: E2eStreamRead) -> Self {
        Self { inner: read }
    }

    /// Unwraps and returns the underlying [`E2eStreamRead`].
    #[must_use]
    pub fn into_inner(self) -> E2eStreamRead {
        self.inner
    }

    /// Returns a shared reference to the underlying [`E2eStreamRead`].
    #[must_use]
    pub const fn get_ref(&self) -> &E2eStreamRead {
        &self.inner
    }

    /// Returns a mutable reference to the underlying [`E2eStreamRead`].
    #[must_use]
    pub fn get_mut(&mut self) -> &mut E2eStreamRead {
        &mut self.inner
    }

    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.inner.peer()
    }

    /// Runtime-agnostic poll read returning `std::io::Result<usize>` with [`core_error_to_io`].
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

impl From<E2eStreamRead> for ReadIo {
    fn from(read: E2eStreamRead) -> Self {
        Self::new(read)
    }
}

impl StreamRead for ReadIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl futures_io::AsyncRead for ReadIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_read_io(cx, buf)
    }
}

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
impl tokio::io::AsyncRead for ReadIo {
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

impl fmt::Debug for ReadIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadIo")
            .field("inner", &self.inner)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// WriteIo
// ---------------------------------------------------------------------------

/// Write half adapter around [`E2eStreamWrite`] (obtained via [`E2eStreamIo::split`]).
///
/// Driving shutdown / `poll_close` transmits an authenticated end-to-end `ST_FIN` record and
/// flushes it cleanly.
pub struct WriteIo {
    inner: E2eStreamWrite,
}

impl WriteIo {
    /// Wraps an [`E2eStreamWrite`] for async writing.
    #[must_use]
    pub const fn new(write: E2eStreamWrite) -> Self {
        Self { inner: write }
    }

    /// Unwraps and returns the underlying [`E2eStreamWrite`].
    #[must_use]
    pub fn into_inner(self) -> E2eStreamWrite {
        self.inner
    }

    /// Returns a shared reference to the underlying [`E2eStreamWrite`].
    #[must_use]
    pub const fn get_ref(&self) -> &E2eStreamWrite {
        &self.inner
    }

    /// Returns a mutable reference to the underlying [`E2eStreamWrite`].
    #[must_use]
    pub fn get_mut(&mut self) -> &mut E2eStreamWrite {
        &mut self.inner
    }

    /// Returns the authenticated remote peer's static public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.inner.peer()
    }

    /// Returns the maximum single-record E2E plaintext write size fixed at setup.
    #[must_use]
    pub const fn max_write_size(&self) -> usize {
        self.inner.max_write_size()
    }

    /// Runtime-agnostic poll write returning `std::io::Result<usize>` with [`core_error_to_io`].
    pub fn poll_write_io(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll flush returning `std::io::Result<()>` with [`core_error_to_io`].
    pub fn poll_flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(core_error_to_io)
    }

    /// Runtime-agnostic poll half-close shutdown returning `std::io::Result<()>` with
    /// [`core_error_to_io`].
    pub fn poll_shutdown_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(core_error_to_io)
    }
}

impl From<E2eStreamWrite> for WriteIo {
    fn from(write: E2eStreamWrite) -> Self {
        Self::new(write)
    }
}

impl StreamWrite for WriteIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

impl futures_io::AsyncWrite for WriteIo {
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

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
impl tokio::io::AsyncWrite for WriteIo {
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

impl fmt::Debug for WriteIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteIo")
            .field("inner", &self.inner)
            .finish()
    }
}
