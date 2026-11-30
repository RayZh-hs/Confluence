//! Native OS TCP Seam 1 carrier, listener, stream halves, and generic byte-0 stream demuxer.
//!
//! All connect timeouts, accept resource-pressure backoffs, and stream-demux byte-0 peek
//! deadlines execute strictly against Core's injected [`Clock`] / [`Runtime`] with zero
//! dependency on `tokio::time`, `tokio::spawn`, or `confluence-std-tokio`.
//!
//! # Flood-Cookie-Safe `source_tag()`
//!
//! [`TcpStream::source_tag`] derives its 16-byte tag strictly from the canonical peer IP address
//! via [`confluence_std_util::tag::ip_to_source_tag`] (**never** including the ephemeral TCP
//! source port), ensuring 100% of `MAC2` flood-cookie retries succeed across fresh client
//! connections when a server Scope is under load.

#![forbid(unsafe_code)]

use core::any::Any;
use core::fmt;
use core::future::{Future, poll_fn};
use core::ops::RangeInclusive;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use confluence_core::CoreError;
use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, PadPolicy, StreamCarrier, StreamListener, StreamRead,
    StreamWrite, StreamWriteExt,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::runtime::{Clock, Runtime};
use confluence_core::wire::outer::{SETUP_FWD, is_reserved, is_stream};
use confluence_std_util::opcodes::{EXTENSION_ESCAPE, EXTENSION_ID_LEN, ExtensionId};
use confluence_std_util::tag::{canonicalize_addr, ip_to_source_tag};
use confluence_std_util::time::{ExponentialBackoff, with_clock_timeout};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};

use crate::addr::parse_socket_addr_locator;
use crate::sync::{NotifyFlag, lock_unpoisoned};
use crate::sys::sockopts::{
    TcpAcceptErrorKind, bind_tcp_listener, classify_tcp_accept_error, configure_tcp_keepalive,
};

const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const DEFAULT_TCP_BACKLOG: i32 = 1024;
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

const DEFAULT_PEEK_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_PENDING_PEEKS: usize = 256;
const DEFAULT_ROUTE_QUEUE_CAP: usize = 128;

// ---------------------------------------------------------------------------
// Configuration & Error Mapping
// ---------------------------------------------------------------------------

/// Configuration options for [`TcpCarrier`], [`TcpListener`], and [`TcpStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConfig {
    /// Enables `TCP_NODELAY` (disables Nagle's algorithm) when `true` (default: `true`).
    pub nodelay: bool,
    /// Maximum time allowed for an outbound TCP connect attempt (default: `5 s`), enforced on
    /// Core's injected [`Clock`].
    pub connect_timeout: Duration,
    /// Optional TCP keepalive idle duration (default: `Some(30 s)`).
    ///
    /// When `None`, `SO_KEEPALIVE` is explicitly cleared on wrapped sockets.
    pub keepalive: Option<Duration>,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            nodelay: true,
            connect_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            keepalive: Some(DEFAULT_TCP_KEEPALIVE),
        }
    }
}

impl TcpConfig {
    /// Sets whether `TCP_NODELAY` is enabled on connected and accepted sockets.
    #[must_use]
    pub const fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }

    /// Sets the outbound TCP connect timeout enforced on Core's [`Clock`].
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets or disables the TCP keepalive idle duration.
    #[must_use]
    pub const fn with_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.keepalive = keepalive;
        self
    }
}

fn map_tcp_io_error(err: &io::Error) -> CoreError {
    match err.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable => CoreError::TargetUnreachable,
        io::ErrorKind::TimedOut => CoreError::Timeout,
        io::ErrorKind::WouldBlock => CoreError::WouldBlock,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => CoreError::UnexpectedEof,
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => CoreError::CarrierFailure {
            message: format!("tcp io error: {:?}", err.kind()),
            transient: true,
        },
        kind => CoreError::CarrierFailure {
            message: format!("tcp io error: {kind:?}"),
            transient: false,
        },
    }
}

/// Applies [`TcpConfig`] socket options (`TCP_NODELAY` and keepalive enable/disable) to `stream`.
pub fn configure_tcp_stream(stream: &TokioTcpStream, config: &TcpConfig) -> Result<(), CoreError> {
    stream
        .set_nodelay(config.nodelay)
        .map_err(|err| map_tcp_io_error(&err))?;
    configure_tcp_keepalive(stream, config.keepalive).map_err(|err| map_tcp_io_error(&err))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// TcpStreamRead, TcpStreamWrite, TcpStream
// ---------------------------------------------------------------------------

/// Independent `Unpin` Seam 1 [`StreamRead`] half wrapping Tokio's [`OwnedReadHalf`].
pub struct TcpStreamRead {
    inner: OwnedReadHalf,
}

impl StreamRead for TcpStreamRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }
}

impl fmt::Debug for TcpStreamRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStreamRead").finish_non_exhaustive()
    }
}

/// Independent `Unpin` Seam 1 [`StreamWrite`] half wrapping Tokio's [`OwnedWriteHalf`].
pub struct TcpStreamWrite {
    inner: OwnedWriteHalf,
}

impl StreamWrite for TcpStreamWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }
}

impl fmt::Debug for TcpStreamWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStreamWrite").finish_non_exhaustive()
    }
}

/// Connected native TCP stream implementing Seam 1 [`IntoStreamHalves`], [`StreamRead`], and
/// [`StreamWrite`].
pub struct TcpStream {
    inner: TokioTcpStream,
    peer_addr: SocketAddr,
    pad_policy: Option<Arc<dyn PadPolicy>>,
}

impl TcpStream {
    /// Applies `config` to `stream`, canonicalizes `peer_addr`, and wraps it as a [`TcpStream`].
    pub fn from_tokio(
        stream: TokioTcpStream,
        peer_addr: SocketAddr,
        config: &TcpConfig,
    ) -> Result<Self, CoreError> {
        configure_tcp_stream(&stream, config)?;
        Ok(Self {
            inner: stream,
            peer_addr: canonicalize_addr(peer_addr),
            pad_policy: None,
        })
    }

    /// Wraps an already-configured [`tokio::net::TcpStream`], canonicalizing `peer_addr`.
    #[must_use]
    pub const fn from_configured_tokio(stream: TokioTcpStream, peer_addr: SocketAddr) -> Self {
        Self {
            inner: stream,
            peer_addr: canonicalize_addr(peer_addr),
            pad_policy: None,
        }
    }

    /// Attaches or clears an optional hop-local [`PadPolicy`] reported via
    /// [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the canonical remote peer socket address (IPv4-mapped IPv6 normalized to IPv4).
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns the local socket address of this TCP connection.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr().map(canonicalize_addr)
    }

    /// Consumes this wrapper and returns the underlying [`tokio::net::TcpStream`].
    #[must_use]
    pub fn into_inner(self) -> TokioTcpStream {
        self.inner
    }
}

impl StreamRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }
}

impl StreamWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(map_tcp_io_error(&err))),
        }
    }
}

impl IntoStreamHalves for TcpStream {
    type Read = TcpStreamRead;
    type Write = TcpStreamWrite;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    fn source_tag(&self) -> [u8; 16] {
        // Strictly IP-only (NEVER includes ephemeral TCP source port) so MAC2 flood-cookie
        // retries succeed across fresh connections.
        ip_to_source_tag(self.peer_addr.ip())
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        let (read, write) = self.inner.into_split();
        (
            TcpStreamRead { inner: read },
            TcpStreamWrite { inner: write },
        )
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream")
            .field("peer_addr", &self.peer_addr)
            .field("has_pad_policy", &self.pad_policy.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TcpCarrier (`impl StreamCarrier`)
// ---------------------------------------------------------------------------

/// Outbound native TCP Seam 1 [`StreamCarrier`].
///
/// Parses strictly literal UTF-8 [`SocketAddr`] locators (never performing implicit DNS) and
/// enforces [`TcpConfig::connect_timeout`] on Core's injected [`Clock`].
#[derive(Clone)]
pub struct TcpCarrier {
    config: TcpConfig,
    clock: Arc<dyn Clock>,
    pad_policy: Option<Arc<dyn PadPolicy>>,
}

impl TcpCarrier {
    /// Creates a new `TcpCarrier` with explicit `config` and injected Core `clock`.
    #[must_use]
    pub fn new(config: TcpConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            clock,
            pad_policy: None,
        }
    }

    /// Creates a new `TcpCarrier` with [`TcpConfig::default`] and injected Core `clock`.
    #[must_use]
    pub fn with_defaults(clock: Arc<dyn Clock>) -> Self {
        Self::new(TcpConfig::default(), clock)
    }

    /// Configures an optional hop-local [`PadPolicy`] attached to every dialed [`TcpStream`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the carrier's configured hop-local [`PadPolicy`], if any.
    #[must_use]
    pub fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    /// Returns the carrier's active [`TcpConfig`].
    #[must_use]
    pub const fn config(&self) -> TcpConfig {
        self.config
    }
}

impl StreamCarrier for TcpCarrier {
    type Stream = TcpStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let addr = parse_socket_addr_locator(locator)?;
        let connect_fut = TokioTcpStream::connect(addr);
        let stream = with_clock_timeout(
            self.clock.as_ref(),
            self.config.connect_timeout,
            connect_fut,
        )
        .await?
        .map_err(|err| map_tcp_io_error(&err))?;
        let peer_addr = stream.peer_addr().unwrap_or(addr);
        Ok(TcpStream::from_tokio(stream, peer_addr, &self.config)?
            .with_pad_policy(self.pad_policy.clone()))
    }
}

impl fmt::Debug for TcpCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpCarrier")
            .field("config", &self.config)
            .field("has_pad_policy", &self.pad_policy.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TcpListener (`impl StreamListener`)
// ---------------------------------------------------------------------------

/// Inbound native TCP Seam 1 [`StreamListener`].
///
/// Retries transient per-peer accept errors immediately and temporary OS resource-pressure
/// errors (`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`) using bounded exponential backoff on Core's
/// injected [`Clock`].
pub struct TcpListener {
    inner: TokioTcpListener,
    config: TcpConfig,
    local_addr: SocketAddr,
    clock: Arc<dyn Clock>,
    pad_policy: Option<Arc<dyn PadPolicy>>,
}

impl TcpListener {
    /// Binds a new TCP listener on `addr` using `config` and injected Core `clock`.
    pub async fn bind(
        addr: SocketAddr,
        config: TcpConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let inner =
            bind_tcp_listener(addr, None, DEFAULT_TCP_BACKLOG).map_err(|e| map_tcp_io_error(&e))?;
        Self::from_tokio(inner, config, clock)
    }

    /// Binds a new TCP listener on `addr` with explicit `IPV6_V6ONLY` control via `socket2`.
    pub async fn bind_with_v6only(
        addr: SocketAddr,
        only_v6: bool,
        config: TcpConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let inner = bind_tcp_listener(addr, Some(only_v6), DEFAULT_TCP_BACKLOG)
            .map_err(|e| map_tcp_io_error(&e))?;
        Self::from_tokio(inner, config, clock)
    }

    /// Wraps an already-bound [`tokio::net::TcpListener`].
    pub fn from_tokio(
        listener: TokioTcpListener,
        config: TcpConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let local_addr = listener
            .local_addr()
            .map(canonicalize_addr)
            .map_err(|err| map_tcp_io_error(&err))?;
        Ok(Self {
            inner: listener,
            config,
            local_addr,
            clock,
            pad_policy: None,
        })
    }

    /// Configures an optional hop-local [`PadPolicy`] attached to every accepted [`TcpStream`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the listener's configured hop-local [`PadPolicy`], if any.
    #[must_use]
    pub fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    /// Converts and wraps a [`std::net::TcpListener`] (setting non-blocking mode automatically).
    pub fn from_std(
        listener: std::net::TcpListener,
        config: TcpConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        listener
            .set_nonblocking(true)
            .map_err(|err| map_tcp_io_error(&err))?;
        let tokio_listener =
            TokioTcpListener::from_std(listener).map_err(|err| map_tcp_io_error(&err))?;
        Self::from_tokio(tokio_listener, config, clock)
    }

    /// Returns the local address this listener is bound to.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the active [`TcpConfig`] applied to accepted sockets.
    #[must_use]
    pub const fn config(&self) -> TcpConfig {
        self.config
    }

    /// Borrows the underlying [`tokio::net::TcpListener`].
    #[must_use]
    pub const fn as_tokio(&self) -> &TokioTcpListener {
        &self.inner
    }

    /// Consumes this wrapper and returns the underlying [`tokio::net::TcpListener`].
    #[must_use]
    pub fn into_inner(self) -> TokioTcpListener {
        self.inner
    }
}

async fn accept_with_retry<T, F, Fut, C>(
    clock: &dyn Clock,
    mut next_accept: F,
    mut configure: C,
) -> Result<T, CoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(TokioTcpStream, SocketAddr)>>,
    C: FnMut(TokioTcpStream, SocketAddr) -> Result<T, CoreError>,
{
    let mut backoff = ExponentialBackoff::new(ACCEPT_BACKOFF_MIN, ACCEPT_BACKOFF_MAX);
    loop {
        match next_accept().await {
            Ok((stream, peer_addr)) => match configure(stream, peer_addr) {
                Ok(channel) => return Ok(channel),
                Err(err) => {
                    // Per-connection `setsockopt` errors on an accepted child socket (such as
                    // macOS/BSD `EINVAL` when a client sends an immediate TCP RST before
                    // `TCP_NODELAY` / `SO_KEEPALIVE` apply) must only drop that dead child stream
                    // and NEVER terminate the listener loop.
                    tracing::debug!(
                        error_code = err.static_code(),
                        "dropping accepted tcp child connection after per-connection socket configuration error"
                    );
                    continue;
                }
            },
            Err(err) => match classify_tcp_accept_error(&err) {
                TcpAcceptErrorKind::ImmediateRetry => continue,
                TcpAcceptErrorKind::BackoffRetry => {
                    let delay = backoff.next_delay();
                    tracing::warn!(
                        error_kind = ?err.kind(),
                        raw_os_error = ?err.raw_os_error(),
                        backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "temporary tcp accept resource-pressure error; retrying after clock backoff"
                    );
                    clock.sleep(delay).await;
                }
                TcpAcceptErrorKind::Fatal => return Err(map_tcp_io_error(&err)),
            },
        }
    }
}

impl StreamListener for TcpListener {
    type Stream = TcpStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        let pad_policy = self.pad_policy.clone();
        accept_with_retry(
            self.clock.as_ref(),
            || self.inner.accept(),
            move |stream, peer_addr| {
                Ok(TcpStream::from_tokio(stream, peer_addr, &self.config)?
                    .with_pad_policy(pad_policy.clone()))
            },
        )
        .await
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener")
            .field("local_addr", &self.local_addr)
            .field("config", &self.config)
            .field("has_pad_policy", &self.pad_policy.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Generic PeekedStream<S> (1-Byte Non-Destructive Replay Wrapper)
// ---------------------------------------------------------------------------

/// [`StreamRead`] wrapper replaying one peeked leading byte before reading from `R`.
pub struct PeekedStreamRead<R> {
    prefix: Option<u8>,
    inner: R,
}

impl<R> PeekedStreamRead<R> {
    /// Creates a new `PeekedStreamRead` that yields `prefix` as its first read byte before
    /// reading from `inner`.
    #[must_use]
    pub const fn new(prefix: u8, inner: R) -> Self {
        Self {
            prefix: Some(prefix),
            inner,
        }
    }

    /// Consumes this wrapper and returns the unconsumed prefix (if any) plus the inner reader.
    #[must_use]
    pub fn into_inner(self) -> (Option<u8>, R) {
        (self.prefix, self.inner)
    }
}

impl<R: StreamRead> StreamRead for PeekedStreamRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(b0) = self.prefix.take() {
            buf[0] = b0;
            return Poll::Ready(Ok(1));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<R> fmt::Debug for PeekedStreamRead<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeekedStreamRead")
            .field("has_prefix", &self.prefix.is_some())
            .finish_non_exhaustive()
    }
}

/// Generic Seam 1 [`IntoStreamHalves`] stream carrying a 1-byte replay prefix so byte-0 stream
/// demuxers deliver the peeked first byte **unread** to Core or any encapsulating Seam 1
/// listener (TLS, `NoiseLink`, `MuxStream`, `DgramOverStream`, passive relay, etc.).
pub struct PeekedStream<S: IntoStreamHalves> {
    read: PeekedStreamRead<S::Read>,
    write: S::Write,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    peeked_byte: u8,
}

impl<S: IntoStreamHalves> PeekedStream<S> {
    /// Constructs a [`PeekedStream`] from previously split halves and their peeked leading byte.
    #[must_use]
    pub fn from_halves(
        peeked_byte: u8,
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: S::Read,
        write: S::Write,
    ) -> Self {
        Self {
            read: PeekedStreamRead::new(peeked_byte, read),
            write,
            caps,
            source_tag,
            pad_policy: None,
            peeked_byte,
        }
    }

    /// Attaches or clears an optional hop-local [`PadPolicy`] reported via
    /// [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Reads byte 0 from any Seam 1 [`IntoStreamHalves`] stream under `timeout` on Core's
    /// injected [`Clock`] and returns a [`PeekedStream`] that replays that byte unread.
    ///
    /// # Errors
    ///
    /// - [`CoreError::Timeout`] if byte 0 does not arrive within `timeout`.
    /// - [`CoreError::UnexpectedEof`] if the peer closes cleanly before sending byte 0.
    /// - Any underlying [`StreamRead`] error.
    pub async fn peek(stream: S, clock: &dyn Clock, timeout: Duration) -> Result<Self, CoreError> {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let pad_policy = stream.pad_policy();
        let (mut read, write) = stream.into_halves();

        let b0 = with_clock_timeout(clock, timeout, read_first_byte(&mut read)).await??;
        Ok(Self::from_halves(b0, caps, source_tag, read, write).with_pad_policy(pad_policy))
    }

    /// Returns the leading byte that was peeked from the stream.
    #[must_use]
    pub const fn peeked_byte(&self) -> u8 {
        self.peeked_byte
    }
}

async fn read_first_byte<R: StreamRead>(read: &mut R) -> Result<u8, CoreError> {
    let mut byte = [0u8; 1];
    let n = poll_fn(|cx| Pin::new(&mut *read).poll_read(cx, &mut byte)).await?;
    if n == 0 {
        return Err(CoreError::UnexpectedEof);
    }
    Ok(byte[0])
}

async fn read_exact_bytes<R: StreamRead>(read: &mut R, dst: &mut [u8]) -> Result<(), CoreError> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let n = poll_fn(|cx| Pin::new(&mut *read).poll_read(cx, &mut dst[offset..])).await?;
        if n == 0 {
            return Err(CoreError::UnexpectedEof);
        }
        offset += n;
    }
    Ok(())
}

enum DemuxPeeked<S: IntoStreamHalves> {
    RawByte(PeekedStream<S>),
    Extension {
        ext_id: ExtensionId,
        stream: PeekedStream<S>,
    },
}

async fn peek_demux_stream<S: IntoStreamHalves>(
    stream: S,
    clock: &dyn Clock,
    timeout: Duration,
) -> Result<DemuxPeeked<S>, CoreError> {
    let caps = stream.caps();
    let source_tag = stream.source_tag();
    let pad_policy = stream.pad_policy();
    let (mut read, write) = stream.into_halves();

    let deadline = clock.now().saturating_add(timeout);
    let b0 = with_clock_timeout(clock, timeout, read_first_byte(&mut read)).await??;
    if b0 != EXTENSION_ESCAPE {
        return Ok(DemuxPeeked::RawByte(
            PeekedStream::from_halves(b0, caps, source_tag, read, write)
                .with_pad_policy(pad_policy),
        ));
    }

    let remaining = deadline.saturating_duration_since(clock.now());
    let mut tail = [0u8; EXTENSION_ID_LEN + 1];
    with_clock_timeout(clock, remaining, read_exact_bytes(&mut read, &mut tail)).await??;
    let mut ext_bytes = [0u8; EXTENSION_ID_LEN];
    ext_bytes.copy_from_slice(&tail[..EXTENSION_ID_LEN]);
    let ext_id = ExtensionId::from_bytes(ext_bytes);
    let ext_op = tail[EXTENSION_ID_LEN];
    Ok(DemuxPeeked::Extension {
        ext_id,
        stream: PeekedStream::from_halves(ext_op, caps, source_tag, read, write)
            .with_pad_policy(pad_policy),
    })
}

/// Client-side stream returned by [`ExtensionStreamCarrier`] after writing the 9-byte
/// `[0xFF | ext_id]` demux envelope.
pub struct ExtensionClientStream<S: IntoStreamHalves> {
    read: S::Read,
    write: S::Write,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
}

impl<S: IntoStreamHalves> IntoStreamHalves for ExtensionClientStream<S> {
    type Read = S::Read;
    type Write = S::Write;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl<S: IntoStreamHalves> StreamRead for ExtensionClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<S: IntoStreamHalves> StreamWrite for ExtensionClientStream<S> {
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

impl<S: IntoStreamHalves> fmt::Debug for ExtensionClientStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionClientStream")
            .finish_non_exhaustive()
    }
}

/// Seam 1 [`StreamCarrier`] decorator that prepends `[0xFF | ext_id]` once per dialed stream
/// so clients connect cleanly into a [`SharedStreamDemuxListener`] extension route.
#[derive(Clone)]
pub struct ExtensionStreamCarrier<C> {
    inner: C,
    ext_id: ExtensionId,
}

impl<C> ExtensionStreamCarrier<C> {
    /// Wraps `inner` to emit the `0xFF` extension envelope derived from `ext_name`.
    pub fn new(inner: C, ext_name: &str) -> Result<Self, CoreError> {
        let ext_id = ExtensionId::derive(ext_name)?;
        Ok(Self { inner, ext_id })
    }

    /// Wraps `inner` using a pre-derived [`ExtensionId`].
    #[must_use]
    pub const fn from_id(inner: C, ext_id: ExtensionId) -> Self {
        Self { inner, ext_id }
    }

    /// Returns the [`ExtensionId`] emitted on every dialed stream.
    #[must_use]
    pub const fn extension_id(&self) -> ExtensionId {
        self.ext_id
    }

    /// Borrows the inner [`StreamCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }
}

impl<C: StreamCarrier> StreamCarrier for ExtensionStreamCarrier<C> {
    type Stream = ExtensionClientStream<C::Stream>;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let stream = self.inner.dial_stream(locator).await?;
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let pad_policy = stream.pad_policy();
        let (read, mut write) = stream.into_halves();
        let hdr = self.ext_id.wire_header();
        write.write_all(&hdr).await?;
        Ok(ExtensionClientStream {
            read,
            write,
            caps,
            source_tag,
            pad_policy,
        })
    }
}

impl<C: fmt::Debug> fmt::Debug for ExtensionStreamCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionStreamCarrier")
            .field("ext_id", &self.ext_id)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S: IntoStreamHalves> IntoStreamHalves for PeekedStream<S> {
    type Read = PeekedStreamRead<S::Read>;
    type Write = S::Write;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl<S: IntoStreamHalves> StreamRead for PeekedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<S: IntoStreamHalves> StreamWrite for PeekedStream<S> {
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

impl<S: IntoStreamHalves> fmt::Debug for PeekedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeekedStream")
            .field("peeked_byte", &format_args!("{:#04x}", self.peeked_byte))
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Generic SharedStreamDemuxListener<L> & StreamSubListener<S>
// ---------------------------------------------------------------------------

/// Configuration for [`SharedStreamDemuxListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamDemuxConfig {
    /// Maximum duration to wait for byte 0 on an accepted stream before dropping it
    /// (default: `3 s`), enforced on Core's injected [`Clock`].
    pub peek_timeout: Duration,
    /// Maximum concurrent in-flight byte-0 peek tasks (default: `256`).
    pub max_pending_peeks: usize,
    /// Bounded accept backlog per route (Core route and each registered sub-route; default: `128`).
    pub route_queue_cap: usize,
}

impl Default for StreamDemuxConfig {
    fn default() -> Self {
        Self {
            peek_timeout: DEFAULT_PEEK_TIMEOUT,
            max_pending_peeks: DEFAULT_MAX_PENDING_PEEKS,
            route_queue_cap: DEFAULT_ROUTE_QUEUE_CAP,
        }
    }
}

impl StreamDemuxConfig {
    /// Sets the byte-0 peek timeout enforced on Core's [`Clock`].
    #[must_use]
    pub const fn with_peek_timeout(mut self, timeout: Duration) -> Self {
        self.peek_timeout = timeout;
        self
    }

    /// Sets the maximum concurrent in-flight peek tasks (clamped to `>= 1`).
    #[must_use]
    pub const fn with_max_pending_peeks(mut self, max_pending_peeks: usize) -> Self {
        self.max_pending_peeks = max_pending_peeks;
        self
    }

    /// Sets the bounded accept queue depth per route (clamped to `>= 1`).
    #[must_use]
    pub const fn with_route_queue_cap(mut self, cap: usize) -> Self {
        self.route_queue_cap = cap;
        self
    }

    #[must_use]
    fn clamped(self) -> Self {
        Self {
            peek_timeout: self.peek_timeout.max(Duration::from_millis(1)),
            max_pending_peeks: self.max_pending_peeks.max(1),
            route_queue_cap: self.route_queue_cap.max(1),
        }
    }
}

/// Lock-free atomic telemetry snapshot exported by [`SharedStreamDemuxListener::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamDemuxStats {
    /// Current number of streams actively awaiting byte 0.
    pub pending_peeks: usize,
    /// Total streams routed to Core (`SETUP_FWD = 0x11`).
    pub core_routed_total: u64,
    /// Total streams routed to registered non-Core byte-0 sub-listeners.
    pub custom_routed_total: u64,
    /// Total streams dropped because byte 0 matched neither Core nor any registered route.
    pub unmatched_drops_total: u64,
    /// Total streams dropped because byte 0 did not arrive within `peek_timeout`.
    pub peek_timeouts_total: u64,
    /// Total streams dropped due to EOF or read errors before byte 0 arrived.
    pub peek_errors_total: u64,
    /// Total streams dropped because `max_pending_peeks` was saturated.
    pub capacity_drops_total: u64,
    /// Total streams dropped because the target route's bounded accept queue was full or closed.
    pub queue_drops_total: u64,
}

#[derive(Default)]
struct StreamDemuxMetrics {
    pending_peeks: AtomicUsize,
    core_routed_total: AtomicU64,
    custom_routed_total: AtomicU64,
    unmatched_drops_total: AtomicU64,
    peek_timeouts_total: AtomicU64,
    peek_errors_total: AtomicU64,
    capacity_drops_total: AtomicU64,
    queue_drops_total: AtomicU64,
}

impl StreamDemuxMetrics {
    fn snapshot(&self) -> StreamDemuxStats {
        StreamDemuxStats {
            pending_peeks: self.pending_peeks.load(Ordering::Acquire),
            core_routed_total: self.core_routed_total.load(Ordering::Relaxed),
            custom_routed_total: self.custom_routed_total.load(Ordering::Relaxed),
            unmatched_drops_total: self.unmatched_drops_total.load(Ordering::Relaxed),
            peek_timeouts_total: self.peek_timeouts_total.load(Ordering::Relaxed),
            peek_errors_total: self.peek_errors_total.load(Ordering::Relaxed),
            capacity_drops_total: self.capacity_drops_total.load(Ordering::Relaxed),
            queue_drops_total: self.queue_drops_total.load(Ordering::Relaxed),
        }
    }
}

struct StreamSubQueueState<S: IntoStreamHalves> {
    buf: VecDeque<PeekedStream<S>>,
    cap: usize,
    closed: bool,
    close_error: CoreError,
    waiters: Vec<Waker>,
}

struct StreamSubQueue<S: IntoStreamHalves> {
    state: Mutex<StreamSubQueueState<S>>,
}

impl<S: IntoStreamHalves> StreamSubQueue<S> {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            state: Mutex::new(StreamSubQueueState {
                buf: VecDeque::with_capacity(cap.min(64)),
                cap,
                closed: false,
                close_error: CoreError::Closed,
                waiters: Vec::new(),
            }),
        }
    }

    fn try_push(&self, stream: PeekedStream<S>) -> bool {
        let to_wake = {
            let mut st = lock_unpoisoned(&self.state);
            if st.closed || st.buf.len() >= st.cap {
                return false;
            }
            st.buf.push_back(stream);
            core::mem::take(&mut st.waiters)
        };
        for waker in to_wake {
            waker.wake();
        }
        true
    }

    async fn accept(&self) -> Result<PeekedStream<S>, CoreError> {
        poll_fn(|cx| {
            let mut st = lock_unpoisoned(&self.state);
            if let Some(stream) = st.buf.pop_front() {
                return Poll::Ready(Ok(stream));
            }
            if st.closed {
                return Poll::Ready(Err(st.close_error.clone()));
            }
            for existing in st.waiters.iter_mut() {
                if existing.will_wake(cx.waker()) {
                    existing.clone_from(cx.waker());
                    return Poll::Pending;
                }
            }
            st.waiters.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    fn close_with_error(&self, err: CoreError) {
        let (discarded, to_wake) = {
            let mut st = lock_unpoisoned(&self.state);
            if !st.closed {
                st.closed = true;
                st.close_error = err;
            }
            (
                core::mem::take(&mut st.buf),
                core::mem::take(&mut st.waiters),
            )
        };
        drop(discarded);
        for waker in to_wake {
            waker.wake();
        }
    }
}

/// Bounded sub-[`StreamListener`] fed by [`SharedStreamDemuxListener`] for a registered non-Core
/// byte-0 or `0xFF` extension stream route (e.g., raw TLS `0x16`, open `0x40..=0xFE`, or `0xFF`
/// extensions such as `NoiseLink`, `DgramOverStream`, `MuxStream`, or passive relay).
///
/// Every accepted stream is a [`PeekedStream`] delivering byte 0 **unread**, so encapsulating
/// Seam 1 listeners (such as `TlsStreamListener` or `NoiseLinkListener`) can consume it directly
/// and attach unwrapped inner streams back into `Node::accept_stream`.
pub struct StreamSubListener<S: IntoStreamHalves> {
    queue: Arc<StreamSubQueue<S>>,
    starter: Arc<dyn Fn() + Send + Sync>,
    _keepalive: Arc<dyn Any + Send + Sync>,
}

impl<S: IntoStreamHalves> Clone for StreamSubListener<S> {
    fn clone(&self) -> Self {
        Self {
            queue: Arc::clone(&self.queue),
            starter: Arc::clone(&self.starter),
            _keepalive: Arc::clone(&self._keepalive),
        }
    }
}

impl<S: IntoStreamHalves> StreamListener for StreamSubListener<S> {
    type Stream = PeekedStream<S>;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        (self.starter)();
        self.queue.accept().await
    }
}

impl<S: IntoStreamHalves> fmt::Debug for StreamSubListener<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamSubListener").finish_non_exhaustive()
    }
}

type StreamRouteTable<S> = Box<[Option<Arc<StreamSubQueue<S>>>; 256]>;

enum ExtStreamEntry<S: IntoStreamHalves> {
    All(Arc<StreamSubQueue<S>>),
    ByOpcode(Box<[Option<Arc<StreamSubQueue<S>>>; 256]>),
}

struct SharedStreamDemuxInner<L: StreamListener> {
    listener: Arc<L>,
    runtime: Runtime,
    config: StreamDemuxConfig,
    core_queue: Arc<StreamSubQueue<L::Stream>>,
    routes: Mutex<StreamRouteTable<L::Stream>>,
    ext_routes: Mutex<HashMap<ExtensionId, ExtStreamEntry<L::Stream>>>,
    started: AtomicBool,
    shutdown: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
    metrics: Arc<StreamDemuxMetrics>,
}

impl<L: StreamListener> SharedStreamDemuxInner<L> {
    fn close_all_queues(&self, err: CoreError) {
        self.core_queue.close_with_error(err.clone());
        let mut queues: Vec<Arc<StreamSubQueue<L::Stream>>> = {
            let table = lock_unpoisoned(&self.routes);
            table.iter().filter_map(Clone::clone).collect()
        };
        {
            let ext = lock_unpoisoned(&self.ext_routes);
            for entry in ext.values() {
                match entry {
                    ExtStreamEntry::All(q) => queues.push(Arc::clone(q)),
                    ExtStreamEntry::ByOpcode(table) => {
                        queues.extend(table.iter().filter_map(Clone::clone));
                    }
                }
            }
        }
        for q in queues {
            q.close_with_error(err.clone());
        }
    }

    fn ensure_started(self: &Arc<Self>) {
        if self.shutdown.is_triggered() {
            return;
        }
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let listener = Arc::clone(&self.listener);
        let shutdown = Arc::clone(&self.shutdown);
        let stopped = Arc::clone(&self.stopped);
        let weak_inner = Arc::downgrade(self);

        self.runtime.spawner.spawn(Box::pin(async move {
            run_stream_demux_accept_loop(listener, shutdown, stopped, weak_inner).await;
        }));
    }
}

impl<L: StreamListener> Drop for SharedStreamDemuxInner<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.close_all_queues(CoreError::Closed);
    }
}

struct PendingPeekGuard {
    metrics: Arc<StreamDemuxMetrics>,
}

impl Drop for PendingPeekGuard {
    fn drop(&mut self) {
        self.metrics.pending_peeks.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_pending_peek(
    metrics: &Arc<StreamDemuxMetrics>,
    max: usize,
) -> Option<PendingPeekGuard> {
    let mut cur = metrics.pending_peeks.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return None;
        }
        match metrics.pending_peeks.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(PendingPeekGuard {
                    metrics: Arc::clone(metrics),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

async fn run_stream_demux_accept_loop<L: StreamListener>(
    listener: Arc<L>,
    shutdown: Arc<NotifyFlag>,
    stopped: Arc<NotifyFlag>,
    weak_inner: Weak<SharedStreamDemuxInner<L>>,
) {
    struct StopGuard(Arc<NotifyFlag>);
    impl Drop for StopGuard {
        fn drop(&mut self) {
            self.0.trigger();
        }
    }
    let _stop_guard = StopGuard(stopped);

    loop {
        if shutdown.is_triggered() {
            break;
        }

        enum AcceptEvent<S> {
            Shutdown,
            Accepted(Result<S, CoreError>),
        }

        let accept_outcome = {
            let mut accept_fut = pin!(listener.accept());
            poll_fn(|cx| {
                if shutdown.poll_triggered(cx).is_ready() {
                    return Poll::Ready(AcceptEvent::Shutdown);
                }
                match accept_fut.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(res) => Poll::Ready(AcceptEvent::Accepted(res)),
                }
            })
            .await
        };

        match accept_outcome {
            AcceptEvent::Shutdown => break,
            AcceptEvent::Accepted(Err(err)) => {
                if let Some(inner) = weak_inner.upgrade() {
                    inner.close_all_queues(err);
                }
                break;
            }
            AcceptEvent::Accepted(Ok(stream)) => {
                let Some(inner) = weak_inner.upgrade() else {
                    break;
                };
                if shutdown.is_triggered() {
                    break;
                }
                let Some(peek_guard) =
                    try_acquire_pending_peek(&inner.metrics, inner.config.max_pending_peeks)
                else {
                    inner
                        .metrics
                        .capacity_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                };

                let clock = Arc::clone(&inner.runtime.clock);
                let peek_timeout = inner.config.peek_timeout;
                let peek_shutdown = Arc::clone(&shutdown);
                let weak_for_peek = Arc::downgrade(&inner);

                inner.runtime.spawner.spawn(Box::pin(async move {
                    let _guard = peek_guard;
                    if peek_shutdown.is_triggered() {
                        return;
                    }

                    let peeked = {
                        let mut peek_fut =
                            pin!(peek_demux_stream(stream, clock.as_ref(), peek_timeout));
                        poll_fn(|cx| {
                            if peek_shutdown.poll_triggered(cx).is_ready() {
                                return Poll::Ready(Err(CoreError::Closed));
                            }
                            peek_fut.as_mut().poll(cx)
                        })
                        .await
                    };

                    let Some(inner) = weak_for_peek.upgrade() else {
                        return;
                    };

                    match peeked {
                        Ok(DemuxPeeked::RawByte(peeked_stream)) => {
                            let b0 = peeked_stream.peeked_byte();
                            if b0 == SETUP_FWD {
                                if inner.core_queue.try_push(peeked_stream) {
                                    inner
                                        .metrics
                                        .core_routed_total
                                        .fetch_add(1, Ordering::Relaxed);
                                } else {
                                    inner
                                        .metrics
                                        .queue_drops_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                let target = {
                                    let table = lock_unpoisoned(&inner.routes);
                                    table[usize::from(b0)].clone()
                                };
                                if let Some(sub_queue) = target {
                                    if sub_queue.try_push(peeked_stream) {
                                        inner
                                            .metrics
                                            .custom_routed_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        inner
                                            .metrics
                                            .queue_drops_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                } else {
                                    inner
                                        .metrics
                                        .unmatched_drops_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Ok(DemuxPeeked::Extension {
                            ext_id,
                            stream: peeked_stream,
                        }) => {
                            let ext_op = peeked_stream.peeked_byte();
                            let target = {
                                let ext = lock_unpoisoned(&inner.ext_routes);
                                match ext.get(&ext_id) {
                                    Some(ExtStreamEntry::All(q)) => Some(Arc::clone(q)),
                                    Some(ExtStreamEntry::ByOpcode(table)) => {
                                        table[usize::from(ext_op)].clone()
                                    }
                                    None => None,
                                }
                            };
                            if let Some(sub_queue) = target {
                                if sub_queue.try_push(peeked_stream) {
                                    inner
                                        .metrics
                                        .custom_routed_total
                                        .fetch_add(1, Ordering::Relaxed);
                                } else {
                                    inner
                                        .metrics
                                        .queue_drops_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                inner
                                    .metrics
                                    .unmatched_drops_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(CoreError::Timeout) => {
                            inner
                                .metrics
                                .peek_timeouts_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(CoreError::Closed) => {}
                        Err(_) => {
                            inner
                                .metrics
                                .peek_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }));
            }
        }
    }
}

/// Generic byte-0 shared stream demultiplexer wrapping **any** Seam 1 [`StreamListener`].
///
/// Peeks byte 0 of every accepted stream asynchronously under [`StreamDemuxConfig::peek_timeout`]
/// on Core's injected [`Clock`] without blocking the accept loop:
///
/// - Byte `0x11` (`SETUP_FWD`) is delivered unread as a [`PeekedStream`] through
///   `SharedStreamDemuxListener`'s own [`StreamListener`] implementation (ready for
///   `Node::serve_stream_listener` / `ScopeInstance::serve_stream_listener`).
/// - Registered non-Core routes receive unread [`PeekedStream`]s through their
///   [`StreamSubListener`] handles.
/// - Raw byte-0 registration rejects any byte `b` satisfying
///   `wire::outer::is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE` with
///   [`CoreError::InvalidParameter`], while **explicitly permitting TLS ClientHello (`0x16`)**
///   and open raw third-party bytes (`0x40..=0xFE`). Collision-free `0xFF` extensions
///   (`NoiseLink`, `DgramOverStream`, `MuxStream`, passive relay, and third-party extensions)
///   register via [`Self::register_extension_route`].
pub struct SharedStreamDemuxListener<L: StreamListener> {
    inner: Arc<SharedStreamDemuxInner<L>>,
}

impl<L: StreamListener> Clone for SharedStreamDemuxListener<L> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<L: StreamListener> SharedStreamDemuxListener<L> {
    /// Creates a new [`SharedStreamDemuxListener`] wrapping `listener` with Core `runtime` and
    /// `config`.
    ///
    /// Register any non-Core byte-0 routes before calling [`Self::start`] or `accept()` so early
    /// connections are routed deterministically.
    #[must_use]
    pub fn new(listener: L, runtime: Runtime, config: StreamDemuxConfig) -> Self {
        Self::from_arc(Arc::new(listener), runtime, config)
    }

    /// Creates a new [`SharedStreamDemuxListener`] wrapping an `Arc<L>`.
    #[must_use]
    pub fn from_arc(listener: Arc<L>, runtime: Runtime, config: StreamDemuxConfig) -> Self {
        let config = config.clamped();
        let routes: StreamRouteTable<L::Stream> = Box::new([const { None }; 256]);
        Self {
            inner: Arc::new(SharedStreamDemuxInner {
                listener,
                runtime,
                config,
                core_queue: Arc::new(StreamSubQueue::new(config.route_queue_cap)),
                routes: Mutex::new(routes),
                ext_routes: Mutex::new(HashMap::new()),
                started: AtomicBool::new(false),
                shutdown: Arc::new(NotifyFlag::new()),
                stopped: Arc::new(NotifyFlag::new()),
                metrics: Arc::new(StreamDemuxMetrics::default()),
            }),
        }
    }

    /// Borrows the underlying Seam 1 listener `L`.
    #[must_use]
    pub fn listener(&self) -> &Arc<L> {
        &self.inner.listener
    }

    /// Returns the active clamped [`StreamDemuxConfig`].
    #[must_use]
    pub fn config(&self) -> StreamDemuxConfig {
        self.inner.config
    }

    /// Captures a lock-free [`StreamDemuxStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> StreamDemuxStats {
        self.inner.metrics.snapshot()
    }

    /// Registers a single non-Core byte-0 stream route and returns its [`StreamSubListener`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if `is_stream(byte) || is_reserved(byte)` is
    /// `true`, or if `byte` is already claimed by another route.
    pub fn register_byte_route(&self, byte: u8) -> Result<StreamSubListener<L::Stream>, CoreError> {
        self.register_predicate_route(|b| b == byte)
    }

    /// Registers a non-Core stream route matching any byte in `bytes` and returns its
    /// [`StreamSubListener`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if `bytes` is empty, contains any byte where
    /// `is_stream(b) || is_reserved(b)` is `true`, or overlaps an already-registered route.
    pub fn register_bytes_route(
        &self,
        bytes: &[u8],
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        self.register_predicate_route(|b| bytes.contains(&b))
    }

    /// Registers a non-Core stream route matching `range` and returns its [`StreamSubListener`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidParameter`] if `range` is empty, includes any byte where
    /// `is_stream(b) || is_reserved(b)` is `true`, or overlaps an already-registered route.
    pub fn register_range_route(
        &self,
        range: RangeInclusive<u8>,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        self.register_predicate_route(|b| range.contains(&b))
    }

    /// Registers a non-Core stream route matching `predicate`, exhaustively validated across all
    /// `0u8..=255u8` at registration time.
    ///
    /// Rejects any predicate matching zero bytes, any Core Stream or reserved byte
    /// (`is_stream(b) || is_reserved(b)`), or any byte already claimed by another route with
    /// [`CoreError::InvalidParameter`]. Explicitly permits TLS ClientHello (`0x16`).
    pub fn register_predicate_route(
        &self,
        predicate: impl Fn(u8) -> bool,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        let mut matched = Vec::new();
        for b in 0u8..=255u8 {
            if predicate(b) {
                if is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE {
                    return Err(CoreError::InvalidParameter);
                }
                matched.push(b);
            }
        }
        if matched.is_empty() {
            return Err(CoreError::InvalidParameter);
        }

        let sub_queue = Arc::new(StreamSubQueue::new(self.inner.config.route_queue_cap));
        {
            let mut table = lock_unpoisoned(&self.inner.routes);
            for &b in &matched {
                if table[usize::from(b)].is_some() {
                    return Err(CoreError::InvalidParameter);
                }
            }
            for &b in &matched {
                table[usize::from(b)] = Some(Arc::clone(&sub_queue));
            }
        }

        Ok(self.build_sub_listener(sub_queue))
    }

    fn build_sub_listener(
        &self,
        sub_queue: Arc<StreamSubQueue<L::Stream>>,
    ) -> StreamSubListener<L::Stream> {
        let weak_inner = Arc::downgrade(&self.inner);
        let starter: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                inner.ensure_started();
            }
        });
        let keepalive: Arc<dyn Any + Send + Sync> =
            Arc::clone(&self.inner) as Arc<dyn Any + Send + Sync>;

        StreamSubListener {
            queue: sub_queue,
            starter,
            _keepalive: keepalive,
        }
    }

    /// Registers a `0xFF` extension stream route claiming all inner opcodes for `ext_name`.
    ///
    /// Accepted streams strip the 9-byte `[0xFF | ext_id]` envelope and deliver the extension's
    /// leading byte (`ext_op`) unread via [`PeekedStream`].
    pub fn register_extension_route(
        &self,
        ext_name: &str,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        let ext_id = ExtensionId::derive(ext_name)?;
        let sub_queue = Arc::new(StreamSubQueue::new(self.inner.config.route_queue_cap));
        {
            let mut ext = lock_unpoisoned(&self.inner.ext_routes);
            if ext.contains_key(&ext_id) {
                return Err(CoreError::InvalidParameter);
            }
            ext.insert(ext_id, ExtStreamEntry::All(Arc::clone(&sub_queue)));
        }
        Ok(self.build_sub_listener(sub_queue))
    }

    /// Registers a `0xFF` extension stream route matching a single inner opcode `op` under `ext_name`.
    pub fn register_extension_op_route(
        &self,
        ext_name: &str,
        op: u8,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        self.register_extension_predicate_route(ext_name, |b| b == op)
    }

    /// Registers a `0xFF` extension stream route matching any inner opcode in `ops` under `ext_name`.
    pub fn register_extension_ops_route(
        &self,
        ext_name: &str,
        ops: &[u8],
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        self.register_extension_predicate_route(ext_name, |b| ops.contains(&b))
    }

    /// Registers a `0xFF` extension stream route matching inner opcodes via `predicate` under
    /// `ext_name`.
    pub fn register_extension_predicate_route(
        &self,
        ext_name: &str,
        predicate: impl Fn(u8) -> bool,
    ) -> Result<StreamSubListener<L::Stream>, CoreError> {
        let ext_id = ExtensionId::derive(ext_name)?;
        let mut matched = Vec::new();
        for b in 0u8..=255u8 {
            if predicate(b) {
                matched.push(b);
            }
        }
        if matched.is_empty() {
            return Err(CoreError::InvalidParameter);
        }

        let sub_queue = Arc::new(StreamSubQueue::new(self.inner.config.route_queue_cap));
        {
            let mut ext = lock_unpoisoned(&self.inner.ext_routes);
            let entry = ext
                .entry(ext_id)
                .or_insert_with(|| ExtStreamEntry::ByOpcode(Box::new([const { None }; 256])));
            let ExtStreamEntry::ByOpcode(table) = entry else {
                return Err(CoreError::InvalidParameter);
            };
            for &b in &matched {
                if table[usize::from(b)].is_some() {
                    return Err(CoreError::InvalidParameter);
                }
            }
            for &b in &matched {
                table[usize::from(b)] = Some(Arc::clone(&sub_queue));
            }
        }
        Ok(self.build_sub_listener(sub_queue))
    }

    /// Explicitly starts the background accept-and-peek loop on Core's injected `TaskSpawner`.
    ///
    /// Idempotent; calling `accept()` on the demuxer or any [`StreamSubListener`] also starts the
    /// loop lazily if not yet started.
    pub fn start(&self) {
        self.inner.ensure_started();
    }

    /// Stops accepting new streams and closes the Core queue and all registered sub-listener
    /// queues with [`CoreError::Closed`].
    pub fn shutdown(&self) {
        self.inner.shutdown.trigger();
        self.inner.close_all_queues(CoreError::Closed);
        if !self.inner.started.load(Ordering::Acquire) {
            self.inner.stopped.trigger();
        }
    }

    /// Waits until the background accept loop has fully exited.
    pub async fn wait_stopped(&self) {
        if !self.inner.started.load(Ordering::Acquire) && self.inner.shutdown.is_triggered() {
            return;
        }
        self.inner.stopped.wait().await;
    }
}

impl<L: StreamListener> StreamListener for SharedStreamDemuxListener<L> {
    type Stream = PeekedStream<L::Stream>;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.inner.ensure_started();
        self.inner.core_queue.accept().await
    }
}

impl<L: StreamListener> fmt::Debug for SharedStreamDemuxListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamDemuxListener")
            .field("config", &self.inner.config)
            .field("stats", &self.stats())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use core::pin::pin;
    use core::task::{Context, Waker};
    use std::collections::VecDeque;

    use confluence_core::channel::{StreamReadExt, StreamWriteExt};
    use confluence_core::testing::{TestRuntime, memory_stream_channel};
    use confluence_std_util::opcodes::{EXTENSION_ESCAPE, TLS_HANDSHAKE};

    use super::*;

    fn poll_now<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        fut.poll(&mut cx)
    }

    #[tokio::test]
    async fn accept_retries_resource_pressure_with_clock_backoff_and_surfaces_fatal() {
        let tr = TestRuntime::new();
        let raw_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let _client = TokioTcpStream::connect(addr).await.unwrap();
        let (accepted_stream, peer_addr) = raw_listener.accept().await.unwrap();

        #[cfg(unix)]
        let mut results: VecDeque<io::Result<(TokioTcpStream, SocketAddr)>> = VecDeque::from([
            Err(io::Error::from(io::ErrorKind::ConnectionReset)),
            Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            Err(io::Error::from_raw_os_error(libc::EMFILE)),
            Err(io::Error::from_raw_os_error(libc::ENFILE)),
            Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            Err(io::Error::from_raw_os_error(libc::ENOMEM)),
            Err(io::Error::from_raw_os_error(libc::EMFILE)),
            Err(io::Error::from_raw_os_error(libc::EMFILE)),
            Ok((accepted_stream, peer_addr)),
        ]);

        #[cfg(not(unix))]
        let mut results: VecDeque<io::Result<(TokioTcpStream, SocketAddr)>> = VecDeque::from([
            Err(io::Error::from(io::ErrorKind::ConnectionReset)),
            Err(io::Error::from(io::ErrorKind::OutOfMemory)),
            Err(io::Error::from(io::ErrorKind::OutOfMemory)),
            Ok((accepted_stream, peer_addr)),
        ]);

        let clock = Arc::clone(&tr.runtime.clock);
        let mut fut = pin!(accept_with_retry(
            clock.as_ref(),
            move || {
                let next = results
                    .pop_front()
                    .unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::InvalidInput)));
                async move { next }
            },
            |stream, peer| TcpStream::from_tokio(stream, peer, &TcpConfig::default()),
        ));

        #[cfg(unix)]
        let expected_steps_ms = [10u64, 20, 40, 80, 160, 200];
        #[cfg(not(unix))]
        let expected_steps_ms = [10u64, 20];

        for &step_ms in &expected_steps_ms {
            assert!(poll_now(fut.as_mut()).is_pending());
            tr.clock.advance(Duration::from_millis(step_ms - 1));
            assert!(poll_now(fut.as_mut()).is_pending());
            tr.clock.advance(Duration::from_millis(1));
        }

        let ch = match poll_now(fut.as_mut()) {
            Poll::Ready(Ok(ch)) => ch,
            other => panic!("expected accepted channel, got {other:?}"),
        };
        assert_eq!(ch.peer_addr(), canonicalize_addr(peer_addr));
        assert_eq!(ch.source_tag(), ip_to_source_tag(peer_addr.ip()));

        #[cfg(unix)]
        for fatal_code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            let mut fatal_fut = pin!(accept_with_retry(
                clock.as_ref(),
                || async move { Err(io::Error::from_raw_os_error(fatal_code)) },
                |stream, peer| TcpStream::from_tokio(stream, peer, &TcpConfig::default()),
            ));
            let err = match poll_now(fatal_fut.as_mut()) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected immediate fatal error for {fatal_code}, got {other:?}"),
            };
            assert!(matches!(
                err,
                CoreError::CarrierFailure {
                    transient: false,
                    ..
                }
            ));
        }
    }

    #[tokio::test]
    async fn su_05_accept_with_retry_drops_per_connection_configure_errors_and_continues() {
        let tr = TestRuntime::new();
        let raw_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();

        let _client1 = TokioTcpStream::connect(addr).await.unwrap();
        let (stream1, peer1) = raw_listener.accept().await.unwrap();
        let _client2 = TokioTcpStream::connect(addr).await.unwrap();
        let (stream2, peer2) = raw_listener.accept().await.unwrap();

        let mut accepted = VecDeque::from([Ok((stream1, peer1)), Ok((stream2, peer2))]);
        let mut configure_calls = 0usize;

        let clock = Arc::clone(&tr.runtime.clock);
        let ch = accept_with_retry(
            clock.as_ref(),
            move || {
                let next = accepted
                    .pop_front()
                    .unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::InvalidInput)));
                async move { next }
            },
            |stream, peer| {
                configure_calls += 1;
                if configure_calls == 1 {
                    // Simulate macOS/BSD EINVAL on a fast-RST child socket.
                    Err(CoreError::CarrierFailure {
                        message: "tcp io error: InvalidInput".to_string(),
                        transient: false,
                    })
                } else {
                    TcpStream::from_tokio(stream, peer, &TcpConfig::default())
                }
            },
        )
        .await
        .expect("per-connection child configure error must drop first connection and accept second");

        assert_eq!(configure_calls, 2);
        assert_eq!(ch.peer_addr(), canonicalize_addr(peer2));
        assert_eq!(ch.source_tag(), ip_to_source_tag(peer2.ip()));
    }

    #[test]
    fn shared_stream_demux_validates_opcodes_and_routes_generically_over_memory_channel() {
        let tr = TestRuntime::new();
        let (carrier, listener, _mtu) = memory_stream_channel(STREAM_CHUNK as u16);

        let demux = SharedStreamDemuxListener::new(
            listener,
            tr.runtime.clone(),
            StreamDemuxConfig::default().with_peek_timeout(Duration::from_millis(200)),
        );

        // Every Core stream opcode, reserved opcode, and 0xFF extension escape MUST be rejected.
        for b in 0u8..=255u8 {
            if is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE {
                assert_eq!(
                    demux.register_byte_route(b).unwrap_err(),
                    CoreError::InvalidParameter,
                    "byte {b:#04x} must be rejected"
                );
            }
        }

        // Raw non-Core routes: TLS 0x16 and custom 0x80.
        let tls_sub = demux.register_byte_route(TLS_HANDSHAKE).unwrap();
        let custom_sub = demux.register_byte_route(0x80).unwrap();

        // Collision-free 0xFF extension routes (two independent extensions reusing opcode 0x01!).
        let noise_sub = demux
            .register_extension_route("confluence-std-noise-v1")
            .unwrap();
        let dos_sub = demux
            .register_extension_ops_route("confluence-std-dgram-over-stream-v1", &[0x01, 0x02])
            .unwrap();

        // Duplicate raw or extension route MUST fail.
        assert_eq!(
            demux.register_byte_route(TLS_HANDSHAKE).unwrap_err(),
            CoreError::InvalidParameter
        );
        assert_eq!(
            demux.register_bytes_route(&[]).unwrap_err(),
            CoreError::InvalidParameter
        );
        assert_eq!(
            demux
                .register_extension_route("confluence-std-noise-v1")
                .unwrap_err(),
            CoreError::InvalidParameter
        );
        assert_eq!(
            demux
                .register_extension_op_route("confluence-std-dgram-over-stream-v1", 0x01)
                .unwrap_err(),
            CoreError::InvalidParameter
        );

        demux.start();

        let ext_noise_carrier =
            ExtensionStreamCarrier::new(carrier.clone(), "confluence-std-noise-v1").unwrap();
        let ext_dos_carrier =
            ExtensionStreamCarrier::new(carrier.clone(), "confluence-std-dgram-over-stream-v1")
                .unwrap();
        let ext_unknown_carrier =
            ExtensionStreamCarrier::new(carrier.clone(), "unknown-ext-v1").unwrap();

        // Send SETUP_FWD (0x11), TLS (0x16), Noise (0xFF|ext_id|0x01), DgramOverStream (0xFF|ext_id|0x01),
        // Custom (0x80), an unmatched raw byte (0x99), and an unmatched extension through memory channel!
        let _c_silent = tr
            .spawner
            .try_block_on(async {
                let (_r, mut w) = carrier.dial_stream(b"srv").await.unwrap().into_halves();
                w.write_all(b"\x11core-payload").await.unwrap();
                let mut s_core = demux.accept().await.unwrap();
                assert_eq!(s_core.peeked_byte(), SETUP_FWD);
                let mut got = [0u8; 13];
                s_core.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"\x11core-payload");

                let (_r, mut w) = carrier.dial_stream(b"srv").await.unwrap().into_halves();
                w.write_all(b"\x16\x03\x01hello-tls").await.unwrap();
                let mut s_tls = tls_sub.accept().await.unwrap();
                assert_eq!(s_tls.peeked_byte(), TLS_HANDSHAKE);
                let mut got_tls = [0u8; 12];
                s_tls.read_exact(&mut got_tls).await.unwrap();
                assert_eq!(&got_tls, b"\x16\x03\x01hello-tls");

                let (_r, mut w) = ext_noise_carrier
                    .dial_stream(b"srv")
                    .await
                    .unwrap()
                    .into_halves();
                w.write_all(b"\x01noise-init").await.unwrap();
                let mut s_noise = noise_sub.accept().await.unwrap();
                assert_eq!(s_noise.peeked_byte(), 0x01);
                let mut got_noise = [0u8; 11];
                s_noise.read_exact(&mut got_noise).await.unwrap();
                assert_eq!(&got_noise, b"\x01noise-init");

                let (_r, mut w) = ext_dos_carrier
                    .dial_stream(b"srv")
                    .await
                    .unwrap()
                    .into_halves();
                w.write_all(b"\x01frame").await.unwrap();
                let mut s_dos = dos_sub.accept().await.unwrap();
                assert_eq!(s_dos.peeked_byte(), 0x01);
                let mut got_dos = [0u8; 6];
                s_dos.read_exact(&mut got_dos).await.unwrap();
                assert_eq!(&got_dos, b"\x01frame");

                let (_r, mut w) = carrier.dial_stream(b"srv").await.unwrap().into_halves();
                w.write_all(b"\x80abc").await.unwrap();
                let mut s_custom = custom_sub.accept().await.unwrap();
                assert_eq!(s_custom.peeked_byte(), 0x80);
                let mut got_custom = [0u8; 4];
                s_custom.read_exact(&mut got_custom).await.unwrap();
                assert_eq!(&got_custom, b"\x80abc");

                // Unmatched raw byte (0x99) and unmatched extension drop cleanly without stalling siblings.
                let (_r, mut w) = carrier.dial_stream(b"srv").await.unwrap().into_halves();
                w.write_all(b"\x99nope").await.unwrap();
                let (_r, mut w) = ext_unknown_carrier
                    .dial_stream(b"srv")
                    .await
                    .unwrap()
                    .into_halves();
                w.write_all(b"\x01nope").await.unwrap();

                // Keep silent slowloris peer open across `drive_until_idle` so VirtualClock times it out.
                carrier.dial_stream(b"srv").await.unwrap()
            })
            .unwrap();

        tr.spawner.drive_until_idle();
        assert_eq!(demux.stats().unmatched_drops_total, 2);
        assert_eq!(demux.stats().pending_peeks, 1);

        tr.clock.advance(Duration::from_millis(200));
        tr.spawner.drive_until_idle();
        assert_eq!(demux.stats().pending_peeks, 0);
        assert_eq!(demux.stats().peek_timeouts_total, 1);

        demux.shutdown();
        tr.spawner.drive_until_idle();
        assert_eq!(demux.stats().core_routed_total, 1);
        assert_eq!(demux.stats().custom_routed_total, 4);
    }
}
