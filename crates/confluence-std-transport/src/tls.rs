//! Executor-neutral sans-IO TLS 1.3 Seam 1 stream wrapper (`rustls` `ring` provider).
//!
//! Drives [`rustls::ClientConnection`] and [`rustls::ServerConnection`] directly over any Core
//! [`StreamCarrier`] / [`StreamListener`] / [`IntoStreamHalves`] with **zero** `tokio`
//! dependency. All handshake deadlines and listener background loops run strictly on Core's
//! injected [`confluence_core::runtime::Runtime`] (`Clock` + `TaskSpawner`).
//!
//! # Shared-Writer Dual-Waker Coordination
//!
//! When a [`TlsStream`] is split into concurrent [`TlsStreamRead`] and [`TlsStreamWrite`]
//! tasks, TLS 1.3 post-handshake messages (`KeyUpdate`, `NewSessionTicket`, or fatal alerts)
//! processed during `poll_read` may enqueue encrypted records onto the shared underlying
//! `StreamWrite`. Access to the underlying `StreamWrite` uses dual-waker fan-out so a
//! `poll_read` flush never clobbers `TlsStreamWrite`'s registered waker.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io::{self, Read as _, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::CoreError;
use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, PadPolicy, StreamCarrier, StreamListener, StreamRead,
    StreamWrite,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::runtime::Runtime;
use confluence_std_util::time::with_clock_timeout;
use rustls::ProtocolVersion;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::error::TransportError;
use crate::sync::{
    BoundedQueue, DualWaker, NotifyFlag, PermitPool, QueuePushError, SharedPadPolicyOverride,
    lock_unpoisoned, sleep_or_shutdown,
};

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TLS_MAX_PENDING: usize = 256;
const DEFAULT_TLS_ACCEPT_QUEUE_CAP: usize = 256;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);
const TLS_IN_BUF_LEN: usize = 16 * 1024;
const MAX_TLS_OUT_BUF: usize = 64 * 1024;
const SLOT_READ: usize = 0;
const SLOT_WRITE: usize = 1;

// ---------------------------------------------------------------------------
// Configuration & Strict TLS 1.3 Provider Builders
// ---------------------------------------------------------------------------

/// Timing and concurrency bounds for [`TlsStreamCarrier`] and [`TlsStreamListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsConfig {
    /// Maximum duration permitted for a TLS handshake (default: `10 s`).
    pub handshake_timeout: Duration,
    /// Maximum concurrent in-flight TLS handshakes on [`TlsStreamListener`] (default: `256`).
    pub max_pending_handshakes: usize,
    /// Bounded ready-stream accept queue capacity on [`TlsStreamListener`] (default: `256`).
    pub accept_queue_cap: usize,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            max_pending_handshakes: DEFAULT_TLS_MAX_PENDING,
            accept_queue_cap: DEFAULT_TLS_ACCEPT_QUEUE_CAP,
        }
    }
}

impl TlsConfig {
    /// Returns a copy with all fields clamped to safe positive minimums.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            handshake_timeout: self.handshake_timeout.max(Duration::from_millis(1)),
            max_pending_handshakes: self.max_pending_handshakes.max(1),
            accept_queue_cap: self.accept_queue_cap.max(1),
        }
    }
}

/// Builds a strict TLS 1.3 [`rustls::ClientConfig`] using the `ring` crypto provider and
/// `root_certs`.
pub fn tls13_client_config(
    root_certs: rustls::RootCertStore,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::TlsConfig(err.to_string()))?
        .with_root_certificates(root_certs)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Builds a strict TLS 1.3 [`rustls::ServerConfig`] using the `ring` crypto provider.
pub fn tls13_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::TlsConfig(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Callback selecting a TLS SNI [`ServerName`] from an opaque carrier locator.
pub type ServerNameFn = Arc<dyn Fn(&[u8]) -> Result<ServerName<'static>, CoreError> + Send + Sync>;

/// Strategy for selecting the TLS [`ServerName`] on outbound [`TlsStreamCarrier`] connections.
#[derive(Clone)]
pub enum ServerNameSelector {
    /// Always present a fixed [`ServerName`].
    Fixed(ServerName<'static>),
    /// Parse the UTF-8 locator as either a `SocketAddr` (using its IP) or `host[:port]` string.
    FromLocator,
    /// Delegate server-name selection to a custom callback.
    Custom(ServerNameFn),
}

impl ServerNameSelector {
    /// Resolves the [`ServerName`] for `locator`.
    pub fn select(&self, locator: &[u8]) -> Result<ServerName<'static>, CoreError> {
        match self {
            Self::Fixed(name) => Ok(name.clone()),
            Self::FromLocator => {
                let s = core::str::from_utf8(locator)
                    .map_err(|_| CoreError::InvalidParameter)?
                    .trim();
                if let Ok(sock) = s.parse::<std::net::SocketAddr>() {
                    return Ok(ServerName::IpAddress(sock.ip().into()));
                }
                let host = if let Some(rest) = s.strip_prefix('[') {
                    rest.split(']').next().unwrap_or(s)
                } else if let Some((h, _port)) = s.rsplit_once(':') {
                    h
                } else {
                    s
                };
                ServerName::try_from(host.to_owned()).map_err(|_| CoreError::InvalidParameter)
            }
            Self::Custom(f) => f(locator),
        }
    }
}

impl fmt::Debug for ServerNameSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixed(name) => f
                .debug_tuple("ServerNameSelector::Fixed")
                .field(name)
                .finish(),
            Self::FromLocator => f.write_str("ServerNameSelector::FromLocator"),
            Self::Custom(_) => f.write_str("ServerNameSelector::Custom(..)"),
        }
    }
}

// ---------------------------------------------------------------------------
// Sans-IO `rustls::Connection` Shared State & Dual-Waker Coordination
// ---------------------------------------------------------------------------

struct TlsState<R: StreamRead, W: StreamWrite> {
    conn: rustls::Connection,
    read_half: R,
    write_half: W,
    out_buf: Vec<u8>,
    out_pos: usize,
    in_buf: Box<[u8]>,
    peer_eof: bool,
    write_shutdown_queued: bool,
    write_shutdown_done: bool,
    fatal_error: Option<CoreError>,
    write_wakers: Arc<DualWaker>,
}

impl<R: StreamRead, W: StreamWrite> TlsState<R, W> {
    fn new(conn: rustls::Connection, read_half: R, write_half: W) -> Self {
        Self {
            conn,
            read_half,
            write_half,
            out_buf: Vec::with_capacity(8192),
            out_pos: 0,
            in_buf: vec![0u8; TLS_IN_BUF_LEN].into_boxed_slice(),
            peer_eof: false,
            write_shutdown_queued: false,
            write_shutdown_done: false,
            fatal_error: None,
            write_wakers: DualWaker::new(),
        }
    }

    fn compact_out_buf(&mut self) {
        if self.out_pos == 0 {
            return;
        }
        if self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        } else if self.out_pos >= MAX_TLS_OUT_BUF
            || self.out_pos.saturating_mul(2) >= self.out_buf.len()
        {
            let rem = self.out_buf.len() - self.out_pos;
            self.out_buf.copy_within(self.out_pos.., 0);
            self.out_buf.truncate(rem);
            self.out_pos = 0;
        }
    }

    fn pull_tls_outbound(&mut self) {
        self.compact_out_buf();
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.out_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    /// Drives encrypted outbound bytes to `write_half` using [`DualWaker`] so `ReadHalf` and
    /// `WriteHalf` never overwrite each other's waker.
    ///
    /// Returns `(Poll<Result<(), CoreError>>, Option<Waker>)` where the optional waker is the
    /// sibling half to wake strictly **after** releasing the mutex if outbound buffer space was
    /// freed.
    fn drive_write_tls(
        &mut self,
        slot: usize,
        caller_waker: &Waker,
    ) -> (Poll<Result<(), CoreError>>, Option<Waker>) {
        self.pull_tls_outbound();

        let mut made_progress = false;
        while self.out_pos < self.out_buf.len() {
            self.write_wakers.register(slot, caller_waker);
            let shared_waker = Waker::from(Arc::clone(&self.write_wakers));
            let mut wcx = Context::from_waker(&shared_waker);

            match Pin::new(&mut self.write_half).poll_write(&mut wcx, &self.out_buf[self.out_pos..])
            {
                Poll::Pending => {
                    self.compact_out_buf();
                    let wake_sibling = if made_progress {
                        self.write_wakers.take(1 - slot)
                    } else {
                        None
                    };
                    return (Poll::Pending, wake_sibling);
                }
                Poll::Ready(Ok(0)) => {
                    self.compact_out_buf();
                    self.fatal_error = Some(CoreError::UnexpectedEof);
                    let wake_sibling = self.write_wakers.take(1 - slot);
                    return (Poll::Ready(Err(CoreError::UnexpectedEof)), wake_sibling);
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                    made_progress = true;
                }
                Poll::Ready(Err(err)) => {
                    self.compact_out_buf();
                    let retryable = err.is_retryable();
                    if !retryable {
                        self.fatal_error = Some(err.clone());
                    }
                    let wake_sibling = if !retryable || made_progress {
                        self.write_wakers.take(1 - slot)
                    } else {
                        None
                    };
                    return (Poll::Ready(Err(err)), wake_sibling);
                }
            }
        }

        self.compact_out_buf();
        let wake_sibling = if made_progress {
            self.write_wakers.take(1 - slot)
        } else {
            None
        };
        (Poll::Ready(Ok(())), wake_sibling)
    }

    fn drive_flush(
        &mut self,
        slot: usize,
        caller_waker: &Waker,
    ) -> (Poll<Result<(), CoreError>>, Option<Waker>) {
        let (poll_wr, mut wake) = self.drive_write_tls(slot, caller_waker);
        match poll_wr {
            Poll::Pending => return (Poll::Pending, wake),
            Poll::Ready(Err(err)) => return (Poll::Ready(Err(err)), wake),
            Poll::Ready(Ok(())) => {}
        }

        self.write_wakers.register(slot, caller_waker);
        let shared_waker = Waker::from(Arc::clone(&self.write_wakers));
        let mut wcx = Context::from_waker(&shared_waker);
        match Pin::new(&mut self.write_half).poll_flush(&mut wcx) {
            Poll::Pending => (Poll::Pending, wake),
            Poll::Ready(Ok(())) => (Poll::Ready(Ok(())), wake),
            Poll::Ready(Err(err)) => {
                if !err.is_retryable() {
                    self.fatal_error = Some(err.clone());
                    if wake.is_none() {
                        wake = self.write_wakers.take(1 - slot);
                    }
                }
                (Poll::Ready(Err(err)), wake)
            }
        }
    }

    fn feed_ciphertext(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        let mut cursor = io::Cursor::new(bytes);
        while (cursor.position() as usize) < bytes.len() {
            let before = cursor.position();
            match self.conn.read_tls(&mut cursor) {
                Ok(0) => break,
                Ok(_) => {
                    if let Err(_tls_err) = self.conn.process_new_packets() {
                        // Pull any fatal TLS alert generated by rustls so it can be flushed.
                        self.pull_tls_outbound();
                        self.fatal_error = Some(CoreError::Authentication);
                        return Err(CoreError::Authentication);
                    }
                }
                Err(_) => {
                    self.fatal_error = Some(CoreError::Malformed);
                    return Err(CoreError::Malformed);
                }
            }
            if cursor.position() == before {
                break;
            }
        }
        Ok(())
    }
}

struct TlsShared<R: StreamRead, W: StreamWrite> {
    state: Mutex<TlsState<R, W>>,
}

/// Read half of a sans-IO TLS 1.3 [`TlsStream`].
///
/// Coordinates outbound TLS 1.3 control flushes (`KeyUpdate`, `NewSessionTicket`, alerts) with
/// [`TlsStreamWrite`] via dual-waker fan-out without clobbering write wakers.
pub struct TlsStreamRead<R: StreamRead, W: StreamWrite> {
    shared: Arc<TlsShared<R, W>>,
}

impl<R: StreamRead, W: StreamWrite> StreamRead for TlsStreamRead<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let (result, wake_writer) = {
            let mut st = lock_unpoisoned(&self.shared.state);
            let mut wake_writer: Option<Waker> = None;

            loop {
                // 1. Always drain any already-decrypted plaintext first so buffered records are
                //    delivered before EOF or transient errors.
                match st.conn.reader().read(buf) {
                    Ok(0) => {
                        // `rustls` returns `Ok(0)` ONLY after a verified `close_notify` alert.
                        st.peer_eof = true;
                        break (Poll::Ready(Ok(0)), wake_writer);
                    }
                    Ok(n) => {
                        // Opportunistically flush any pending TLS control writes (e.g., KeyUpdate).
                        if st.conn.wants_write() || st.out_pos < st.out_buf.len() {
                            let (_, w) = st.drive_write_tls(SLOT_READ, cx.waker());
                            if w.is_some() {
                                wake_writer = w;
                            }
                        }
                        break (Poll::Ready(Ok(n)), wake_writer);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        break (Poll::Ready(Err(CoreError::UnexpectedEof)), wake_writer);
                    }
                    Err(_) => {
                        st.fatal_error = Some(CoreError::Authentication);
                        break (Poll::Ready(Err(CoreError::Authentication)), wake_writer);
                    }
                }

                if let Some(ref err) = st.fatal_error {
                    break (Poll::Ready(Err(err.clone())), wake_writer);
                }

                // 2. Opportunistically flush any queued TLS 1.3 post-handshake messages without
                //    blocking plaintext reception or clobbering WriteHalf's waker.
                if st.conn.wants_write() || st.out_pos < st.out_buf.len() {
                    let (wr_poll, w) = st.drive_write_tls(SLOT_READ, cx.waker());
                    if w.is_some() {
                        wake_writer = w;
                    }
                    if let Poll::Ready(Err(err)) = wr_poll {
                        break (Poll::Ready(Err(err)), wake_writer);
                    }
                }

                if st.peer_eof {
                    break (Poll::Ready(Ok(0)), wake_writer);
                }

                // 3. Read ciphertext from the underlying `StreamRead`.
                let mut tmp = [0u8; TLS_IN_BUF_LEN];
                match Pin::new(&mut st.read_half).poll_read(cx, &mut tmp) {
                    Poll::Pending => break (Poll::Pending, wake_writer),
                    Poll::Ready(Err(err)) => {
                        if !err.is_retryable() {
                            st.fatal_error = Some(err.clone());
                            if wake_writer.is_none() {
                                wake_writer = st.write_wakers.take(SLOT_WRITE);
                            }
                        }
                        break (Poll::Ready(Err(err)), wake_writer);
                    }
                    Poll::Ready(Ok(0)) => {
                        // Underlying transport EOF without TLS `close_notify` -> UnexpectedEof.
                        st.fatal_error = Some(CoreError::UnexpectedEof);
                        break (Poll::Ready(Err(CoreError::UnexpectedEof)), wake_writer);
                    }
                    Poll::Ready(Ok(n)) => {
                        if let Err(err) = st.feed_ciphertext(&tmp[..n]) {
                            // Best-effort flush of any TLS fatal alert generated by rustls.
                            let (_, w) = st.drive_write_tls(SLOT_READ, cx.waker());
                            if w.is_some() {
                                wake_writer = w;
                            }
                            break (Poll::Ready(Err(err)), wake_writer);
                        }
                        // Flush any TLS 1.3 KeyUpdate / post-handshake response immediately.
                        if st.conn.wants_write() {
                            let (_, w) = st.drive_write_tls(SLOT_READ, cx.waker());
                            if w.is_some() {
                                wake_writer = w;
                            }
                        }
                    }
                }
            }
        };

        if let Some(w) = wake_writer {
            w.wake();
        }
        result
    }
}

impl<R: StreamRead, W: StreamWrite> fmt::Debug for TlsStreamRead<R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStreamRead").finish_non_exhaustive()
    }
}

/// Write half of a sans-IO TLS 1.3 [`TlsStream`].
pub struct TlsStreamWrite<R: StreamRead, W: StreamWrite> {
    shared: Arc<TlsShared<R, W>>,
}

#[cfg(test)]
impl<R: StreamRead, W: StreamWrite> TlsStreamWrite<R, W> {
    pub(crate) fn debug_out_buf_capacity(&self) -> usize {
        lock_unpoisoned(&self.shared.state).out_buf.capacity()
    }
}

impl<R: StreamRead, W: StreamWrite> StreamWrite for TlsStreamWrite<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let (result, wake_reader) = {
            let mut st = lock_unpoisoned(&self.shared.state);
            if let Some(ref err) = st.fatal_error {
                (Poll::Ready(Err(err.clone())), None)
            } else if st.write_shutdown_queued {
                (Poll::Ready(Err(CoreError::Closed)), None)
            } else {
                // Keep outbound ciphertext buffer bounded before encrypting more plaintext.
                let mut wake_reader = None;
                let buffered = st.out_buf.len().saturating_sub(st.out_pos);
                if buffered >= MAX_TLS_OUT_BUF {
                    let (poll_wr, w) = st.drive_write_tls(SLOT_WRITE, cx.waker());
                    wake_reader = w;
                    match poll_wr {
                        Poll::Pending => {
                            if st.out_buf.len().saturating_sub(st.out_pos) >= MAX_TLS_OUT_BUF {
                                return {
                                    drop(st);
                                    if let Some(wr) = wake_reader {
                                        wr.wake();
                                    }
                                    Poll::Pending
                                };
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            return {
                                drop(st);
                                if let Some(wr) = wake_reader {
                                    wr.wake();
                                }
                                Poll::Ready(Err(err))
                            };
                        }
                        Poll::Ready(Ok(())) => {}
                    }
                }

                let chunk_len = buf.len().min(STREAM_CHUNK);
                match st.conn.writer().write(&buf[..chunk_len]) {
                    Ok(n) => {
                        let (_, w) = st.drive_write_tls(SLOT_WRITE, cx.waker());
                        if w.is_some() {
                            wake_reader = w;
                        }
                        (Poll::Ready(Ok(n)), wake_reader)
                    }
                    Err(_) => {
                        st.fatal_error = Some(CoreError::Closed);
                        (Poll::Ready(Err(CoreError::Closed)), wake_reader)
                    }
                }
            }
        };

        if let Some(w) = wake_reader {
            w.wake();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let (result, wake_reader) = {
            let mut st = lock_unpoisoned(&self.shared.state);
            if let Some(ref err) = st.fatal_error {
                (Poll::Ready(Err(err.clone())), None)
            } else {
                st.drive_flush(SLOT_WRITE, cx.waker())
            }
        };
        if let Some(w) = wake_reader {
            w.wake();
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let (result, wake_reader) = {
            let mut st = lock_unpoisoned(&self.shared.state);
            if let Some(ref err) = st.fatal_error {
                (Poll::Ready(Err(err.clone())), None)
            } else if st.write_shutdown_done {
                (Poll::Ready(Ok(())), None)
            } else {
                if !st.write_shutdown_queued {
                    st.conn.send_close_notify();
                    st.write_shutdown_queued = true;
                }
                let (flush_res, mut wake) = st.drive_flush(SLOT_WRITE, cx.waker());
                match flush_res {
                    Poll::Pending => (Poll::Pending, wake),
                    Poll::Ready(Err(err)) => (Poll::Ready(Err(err)), wake),
                    Poll::Ready(Ok(())) => {
                        st.write_wakers.register(SLOT_WRITE, cx.waker());
                        let shared_waker = Waker::from(Arc::clone(&st.write_wakers));
                        let mut wcx = Context::from_waker(&shared_waker);
                        match Pin::new(&mut st.write_half).poll_shutdown(&mut wcx) {
                            Poll::Pending => (Poll::Pending, wake),
                            Poll::Ready(Ok(())) => {
                                st.write_shutdown_done = true;
                                (Poll::Ready(Ok(())), wake)
                            }
                            Poll::Ready(Err(err)) => {
                                if !err.is_retryable() {
                                    st.fatal_error = Some(err.clone());
                                    if wake.is_none() {
                                        wake = st.write_wakers.take(SLOT_READ);
                                    }
                                }
                                (Poll::Ready(Err(err)), wake)
                            }
                        }
                    }
                }
            }
        };
        if let Some(w) = wake_reader {
            w.wake();
        }
        result
    }
}

impl<R: StreamRead, W: StreamWrite> fmt::Debug for TlsStreamWrite<R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStreamWrite").finish_non_exhaustive()
    }
}

/// Sans-IO TLS 1.3 stream implementing [`IntoStreamHalves`] over any underlying Core stream.
pub struct TlsStream<S: IntoStreamHalves> {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    shared: Arc<TlsShared<S::Read, S::Write>>,
}

impl<S: IntoStreamHalves> TlsStream<S> {
    /// Drives a client-side TLS 1.3 handshake to completion over `raw` bounded by
    /// `handshake_timeout` on `runtime.clock`.
    pub async fn connect(
        raw: S,
        client_config: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
        handshake_timeout: Duration,
        runtime: &Runtime,
    ) -> Result<Self, CoreError> {
        let conn = rustls::ClientConnection::new(client_config, server_name)
            .map_err(|_| CoreError::InvalidParameter)?;
        Self::handshake(
            raw,
            rustls::Connection::Client(conn),
            handshake_timeout,
            runtime,
        )
        .await
    }

    /// Drives a server-side TLS 1.3 handshake to completion over `raw` bounded by
    /// `handshake_timeout` on `runtime.clock`.
    pub async fn accept(
        raw: S,
        server_config: Arc<rustls::ServerConfig>,
        handshake_timeout: Duration,
        runtime: &Runtime,
    ) -> Result<Self, CoreError> {
        let conn = rustls::ServerConnection::new(server_config)
            .map_err(|_| CoreError::InvalidParameter)?;
        Self::handshake(
            raw,
            rustls::Connection::Server(conn),
            handshake_timeout,
            runtime,
        )
        .await
    }

    async fn handshake(
        raw: S,
        conn: rustls::Connection,
        handshake_timeout: Duration,
        runtime: &Runtime,
    ) -> Result<Self, CoreError> {
        let caps = raw.caps().with_cap(STREAM_CHUNK as u16);
        let source_tag = raw.source_tag();
        let pad_policy = raw.pad_policy();
        let (read_half, write_half) = raw.into_halves();
        let mut st = TlsState::new(conn, read_half, write_half);

        with_clock_timeout(runtime.clock.as_ref(), handshake_timeout, async {
            while st.conn.is_handshaking() {
                // Flush any queued TLS flight first (e.g., ClientHello / ServerHello+Finished).
                if st.conn.wants_write() || st.out_pos < st.out_buf.len() {
                    poll_fn(|cx| st.drive_flush(SLOT_WRITE, cx.waker()).0).await?;
                }
                if !st.conn.is_handshaking() {
                    break;
                }
                if st.conn.wants_read() {
                    let n = poll_fn(|cx| {
                        let mut tmp = [0u8; TLS_IN_BUF_LEN];
                        match Pin::new(&mut st.read_half).poll_read(cx, &mut tmp) {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                            Poll::Ready(Ok(0)) => Poll::Ready(Err(CoreError::UnexpectedEof)),
                            Poll::Ready(Ok(n)) => {
                                st.in_buf[..n].copy_from_slice(&tmp[..n]);
                                Poll::Ready(Ok(n))
                            }
                        }
                    })
                    .await?;
                    let slice = st.in_buf[..n].to_vec();
                    if let Err(err) = st.feed_ciphertext(&slice) {
                        // Best-effort flush of any fatal TLS alert before failing.
                        let _ = poll_fn(|cx| st.drive_flush(SLOT_WRITE, cx.waker()).0).await;
                        return Err(err);
                    }
                }
            }

            // Flush final handshake flight (e.g., Client Finished).
            if st.conn.wants_write() || st.out_pos < st.out_buf.len() {
                poll_fn(|cx| st.drive_flush(SLOT_WRITE, cx.waker()).0).await?;
            }

            // Strictly enforce TLS 1.3 regardless of caller-supplied rustls config.
            if st.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
                st.conn.send_close_notify();
                let _ = poll_fn(|cx| st.drive_flush(SLOT_WRITE, cx.waker()).0).await;
                return Err(CoreError::Authentication);
            }
            Ok::<(), CoreError>(())
        })
        .await??;

        Ok(Self {
            caps,
            source_tag,
            pad_policy,
            shared: Arc::new(TlsShared {
                state: Mutex::new(st),
            }),
        })
    }

    /// Overrides the Core [`PadPolicy`] reported by [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the negotiated TLS protocol version (always `Some(ProtocolVersion::TLSv1_3)`).
    #[must_use]
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        lock_unpoisoned(&self.shared.state).conn.protocol_version()
    }
}

impl<S: IntoStreamHalves> IntoStreamHalves for TlsStream<S> {
    type Read = TlsStreamRead<S::Read, S::Write>;
    type Write = TlsStreamWrite<S::Read, S::Write>;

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
        (
            TlsStreamRead {
                shared: Arc::clone(&self.shared),
            },
            TlsStreamWrite {
                shared: self.shared,
            },
        )
    }
}

impl<S: IntoStreamHalves> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("caps", &self.caps)
            .field("protocol_version", &self.protocol_version())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// TlsStreamCarrier & TlsStreamListener
// ---------------------------------------------------------------------------

/// Executor-neutral Seam 1 [`StreamCarrier`] wrapping any inner [`StreamCarrier`] in TLS 1.3.
pub struct TlsStreamCarrier<C: StreamCarrier> {
    inner: C,
    client_config: Arc<rustls::ClientConfig>,
    server_name: ServerNameSelector,
    config: TlsConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
}

impl<C: StreamCarrier + Clone> Clone for TlsStreamCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            client_config: Arc::clone(&self.client_config),
            server_name: self.server_name.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
        }
    }
}

impl<C: StreamCarrier> TlsStreamCarrier<C> {
    /// Wraps `inner` with a sans-IO TLS 1.3 client handshake driver.
    #[must_use]
    pub fn new(
        inner: C,
        client_config: Arc<rustls::ClientConfig>,
        server_name: ServerNameSelector,
        config: TlsConfig,
        runtime: Runtime,
    ) -> Self {
        Self {
            inner,
            client_config,
            server_name,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
        }
    }

    /// Overrides the Core [`PadPolicy`] on dialed [`TlsStream`]s instead of forwarding the
    /// underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Borrows the underlying [`StreamCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`TlsConfig`].
    #[must_use]
    pub const fn config(&self) -> TlsConfig {
        self.config
    }
}

impl<C: StreamCarrier> StreamCarrier for TlsStreamCarrier<C> {
    type Stream = TlsStream<C::Stream>;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps().with_cap(STREAM_CHUNK as u16)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let server_name = self.server_name.select(locator)?;
        let raw = self.inner.dial_stream(locator).await?;
        let mut stream = TlsStream::connect(
            raw,
            Arc::clone(&self.client_config),
            server_name,
            self.config.handshake_timeout,
            &self.runtime,
        )
        .await?;
        if let Some(ref override_policy) = self.pad_policy_override {
            stream = stream.with_pad_policy(override_policy.clone());
        }
        Ok(stream)
    }
}

impl<C: StreamCarrier> fmt::Debug for TlsStreamCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStreamCarrier")
            .field("server_name", &self.server_name)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct TlsListenerShared<L: StreamListener> {
    inner: Arc<L>,
    server_config: Arc<rustls::ServerConfig>,
    config: TlsConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ready: Arc<BoundedQueue<TlsStream<L::Stream>>>,
    permits: Arc<PermitPool>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: StreamListener> Drop for TlsListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Executor-neutral Seam 1 [`StreamListener`] terminating inbound TLS 1.3 handshakes.
pub struct TlsStreamListener<L: StreamListener> {
    shared: Arc<TlsListenerShared<L>>,
}

impl<L: StreamListener> Clone for TlsStreamListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: StreamListener> TlsStreamListener<L> {
    /// Wraps `inner` with a sans-IO TLS 1.3 listener driven strictly on `runtime`.
    #[must_use]
    pub fn new(
        inner: L,
        server_config: Arc<rustls::ServerConfig>,
        config: TlsConfig,
        runtime: Runtime,
    ) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(TlsListenerShared {
                inner: Arc::new(inner),
                server_config,
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                permits: PermitPool::new(config.max_pending_handshakes),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] on accepted [`TlsStream`]s instead of forwarding the
    /// underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Stops accepting new streams and closes the ready accept queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let server_config = Arc::clone(&self.shared.server_config);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let ready = Arc::clone(&self.shared.ready);
        let permits = Arc::clone(&self.shared.permits);
        let shutdown = Arc::clone(&self.shared.shutdown);
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<T> {
                    Closed,
                    Accepted(Result<T, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let raw = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(s)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        s
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let Some(permit) = permits.try_acquire() else {
                    tracing::debug!("tls listener pending handshake cap reached");
                    continue;
                };

                let server_config_t = Arc::clone(&server_config);
                let runtime_t = runtime.clone();
                let ready_t = Arc::clone(&ready);
                let shutdown_t = Arc::clone(&shutdown);
                let policy_override_t = lock_unpoisoned(&pad_policy_override).clone();

                runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    match TlsStream::accept(
                        raw,
                        server_config_t,
                        config.handshake_timeout,
                        &runtime_t,
                    )
                    .await
                    {
                        Ok(mut tls_stream) => {
                            if let Some(override_policy) = policy_override_t {
                                tls_stream = tls_stream.with_pad_policy(override_policy);
                            }
                            if !shutdown_t.is_triggered() {
                                if let Err(QueuePushError::Full(_) | QueuePushError::Closed(_)) =
                                    ready_t.try_push(tls_stream)
                                {
                                    tracing::debug!("tls listener accept queue full");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::debug!(
                                code = err.static_code(),
                                "tls stream handshake rejected"
                            );
                        }
                    }
                }));
            }
            ready.close();
        }));
    }
}

impl<L: StreamListener> StreamListener for TlsStreamListener<L> {
    type Stream = TlsStream<L::Stream>;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: StreamListener> fmt::Debug for TlsStreamListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStreamListener")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use confluence_core::channel::{StreamReadExt, StreamWriteExt};
    use confluence_core::testing::TestRuntime;
    use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};
    use rustls_pki_types::PrivatePkcs8KeyDer;

    fn make_tls_configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let c_cfg = tls13_client_config(roots).unwrap();
        let s_cfg = tls13_server_config(vec![cert_der], key_der).unwrap();
        (c_cfg, s_cfg)
    }

    #[test]
    fn server_name_selector_parses_ip_hostname_and_rejects_invalid() {
        let sel = ServerNameSelector::FromLocator;
        assert!(matches!(
            sel.select(b"127.0.0.1:4433").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            sel.select(b"[::1]:4433").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            sel.select(b"node.example.com:9000").unwrap(),
            ServerName::DnsName(_)
        ));
        assert_eq!(sel.select(&[0xFF, 0xFE]), Err(CoreError::InvalidParameter));
    }

    /// Regression test for `ST-03`: streaming megabytes over a small bounded `ByteRingPipe`
    /// where `out_pos` trails `out_buf.len()` must compact `out_buf` and keep `out_buf.capacity()`
    /// bounded near `MAX_TLS_OUT_BUF` (never growing linearly with bytes transferred).
    #[test]
    fn st03_tls_out_buf_compacts_under_sustained_backpressure() {
        let tr = TestRuntime::new();
        let (c_cfg, s_cfg) = make_tls_configs();
        let caps = ChannelCaps::fixed(32_768, true);
        let (c_raw, s_raw) =
            ByteRingPipe::with_config(20 * 1024, caps.clone(), caps, [1; 16], [2; 16]);

        let c_slot = Arc::new(Mutex::new(None));
        let s_slot = Arc::new(Mutex::new(None));
        let c_slot2 = Arc::clone(&c_slot);
        let s_slot2 = Arc::clone(&s_slot);
        let rt1 = tr.runtime.clone();
        let rt2 = tr.runtime.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let s = TlsStream::accept(s_raw, s_cfg, Duration::from_secs(5), &rt1)
                .await
                .unwrap();
            *s_slot2.lock().unwrap() = Some(s);
        }));
        tr.runtime.spawner.spawn(Box::pin(async move {
            let c = TlsStream::connect(
                c_raw,
                c_cfg,
                ServerName::try_from("localhost".to_owned()).unwrap(),
                Duration::from_secs(5),
                &rt2,
            )
            .await
            .unwrap();
            *c_slot2.lock().unwrap() = Some(c);
        }));
        tr.drive_until_idle();

        let c_tls = c_slot.lock().unwrap().take().unwrap();
        let s_tls = s_slot.lock().unwrap().take().unwrap();
        let (_c_rd, mut c_wr) = c_tls.into_halves();
        let (mut s_rd, _s_wr) = s_tls.into_halves();

        let total_bytes: usize = 3 * 1024 * 1024; // 3 MiB over 20 KiB pipe
        let max_cap = Arc::new(Mutex::new(0usize));
        let max_cap_w = Arc::clone(&max_cap);
        let done_rx = Arc::new(AtomicBool::new(false));
        let done_rx2 = Arc::clone(&done_rx);

        tr.runtime.spawner.spawn(Box::pin(async move {
            let chunk = vec![0x5Au8; 12 * 1024];
            let mut sent = 0usize;
            while sent < total_bytes {
                let take = (total_bytes - sent).min(chunk.len());
                c_wr.write_all(&chunk[..take]).await.unwrap();
                let cap = c_wr.debug_out_buf_capacity();
                let mut mc = max_cap_w.lock().unwrap();
                if cap > *mc {
                    *mc = cap;
                }
                sent += take;
            }
            c_wr.shutdown().await.unwrap();
        }));

        tr.runtime.spawner.spawn(Box::pin(async move {
            let mut got = 0usize;
            let mut buf = [0u8; 4096];
            loop {
                let n = s_rd.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(buf[..n].iter().all(|&b| b == 0x5A));
                got += n;
            }
            assert_eq!(got, total_bytes);
            done_rx2.store(true, Ordering::Release);
        }));

        tr.drive_until_idle();
        assert!(done_rx.load(Ordering::Acquire), "3 MiB transfer must finish");
        let observed_max_cap = *max_cap.lock().unwrap();
        assert!(
            observed_max_cap <= MAX_TLS_OUT_BUF * 4,
            "TlsState::out_buf capacity grew unboundedly: {observed_max_cap} bytes (limit {})",
            MAX_TLS_OUT_BUF * 4
        );
    }

    struct FaultInjectRead {
        inner: PipeRead,
        fail_once: Arc<AtomicBool>,
    }

    impl StreamRead for FaultInjectRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, CoreError>> {
            if self.fail_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient read glitch".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    struct FaultInjectWrite {
        inner: PipeWrite,
        fail_write_once: Arc<AtomicBool>,
        fail_flush_once: Arc<AtomicBool>,
    }

    impl StreamWrite for FaultInjectWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            if self.fail_write_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient write glitch".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            if self.fail_flush_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient flush glitch".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct FaultInjectStream {
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: FaultInjectRead,
        write: FaultInjectWrite,
    }

    impl IntoStreamHalves for FaultInjectStream {
        type Read = FaultInjectRead;
        type Write = FaultInjectWrite;
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }
        fn source_tag(&self) -> [u8; 16] {
            self.source_tag
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }

    /// Regression test for `ST-12` (TLS): one-shot retryable underlay errors
    /// (`CarrierFailure { transient: true }`) on read/write/flush MUST NOT permanently poison
    /// `TlsStream`.
    #[test]
    fn st12_tls_stream_does_not_poison_on_retryable_errors() {
        let tr = TestRuntime::new();
        let (c_cfg, s_cfg) = make_tls_configs();
        let caps = ChannelCaps::fixed(32_768, true);
        let (c_raw, s_raw): (PipeStream, PipeStream) =
            ByteRingPipe::with_config(64 * 1024, caps.clone(), caps.clone(), [1; 16], [2; 16]);
        let (c_rd_raw, c_wr_raw) = c_raw.into_halves();
        let fail_read = Arc::new(AtomicBool::new(false));
        let fail_write = Arc::new(AtomicBool::new(false));
        let fail_flush = Arc::new(AtomicBool::new(false));

        let c_fault = FaultInjectStream {
            caps,
            source_tag: [1; 16],
            read: FaultInjectRead {
                inner: c_rd_raw,
                fail_once: Arc::clone(&fail_read),
            },
            write: FaultInjectWrite {
                inner: c_wr_raw,
                fail_write_once: Arc::clone(&fail_write),
                fail_flush_once: Arc::clone(&fail_flush),
            },
        };

        let c_slot = Arc::new(Mutex::new(None));
        let s_slot = Arc::new(Mutex::new(None));
        let c_slot2 = Arc::clone(&c_slot);
        let s_slot2 = Arc::clone(&s_slot);
        let rt1 = tr.runtime.clone();
        let rt2 = tr.runtime.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            *s_slot2.lock().unwrap() = Some(
                TlsStream::accept(s_raw, s_cfg, Duration::from_secs(5), &rt1)
                    .await
                    .unwrap(),
            );
        }));
        tr.runtime.spawner.spawn(Box::pin(async move {
            *c_slot2.lock().unwrap() = Some(
                TlsStream::connect(
                    c_fault,
                    c_cfg,
                    ServerName::try_from("localhost".to_owned()).unwrap(),
                    Duration::from_secs(5),
                    &rt2,
                )
                .await
                .unwrap(),
            );
        }));
        tr.drive_until_idle();

        let (mut c_rd, mut c_wr) = c_slot.lock().unwrap().take().unwrap().into_halves();
        let (mut s_rd, mut s_wr) = s_slot.lock().unwrap().take().unwrap().into_halves();

        // 1. Inject one-shot retryable error on write path (during opportunistic flush in write_all)
        //    AND on poll_flush; subsequent retry must succeed without poisoning or corruption.
        fail_write.store(true, Ordering::Release);
        fail_flush.store(true, Ordering::Release);
        tr.spawner
            .try_block_on(async {
                c_wr.write_all(b"tls-retry-write").await.unwrap();
                // First flush hits the transient flush error -> retryable!
                let err = c_wr.flush().await.unwrap_err();
                assert!(err.is_retryable());
                // Second flush succeeds!
                c_wr.flush().await.unwrap();
                let mut buf = [0u8; 32];
                let n = s_rd.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"tls-retry-write");
            })
            .unwrap();

        // 2. Inject one-shot retryable error on read path -> retry must deliver exact payload!
        tr.spawner
            .try_block_on(async {
                s_wr.write_all(b"tls-retry-read").await.unwrap();
                s_wr.flush().await.unwrap();

                fail_read.store(true, Ordering::Release);
                let mut buf = [0u8; 32];
                let err = c_rd.read(&mut buf).await.unwrap_err();
                assert!(err.is_retryable());
                let n = c_rd.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"tls-retry-read");
            })
            .unwrap();
    }
}
