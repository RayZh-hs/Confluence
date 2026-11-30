//! Local TCP and UDP Seam 4 edge forwarders and destination endpoint handlers.
//!
//! All accept backoffs, dial timeouts, connect timeouts, UDP idle evictions, and background flow
//! tasks execute strictly through Core's injected [`Clock`] and [`TaskSpawner`] with zero
//! `tokio::spawn` or `tokio::time` calls.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use confluence_core::runtime::Clock;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_core::runtime::TaskSpawner;
use tokio::sync::watch;

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
use core::pin::Pin;
#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
use std::net::Shutdown;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
use std::sync::atomic::AtomicBool;
#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
use tokio::net::TcpStream;

#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_core::auth::SessionAuth;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_core::channel::ChannelCaps;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_core::runtime::BoxFuture;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_core::{CoreError, PublicKey, ScopeInstance};
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use confluence_std_util::tag::ip_to_source_tag;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use tokio::sync::Semaphore;

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
use crate::io::E2eStreamIo;

#[cfg(feature = "tcp-forward")]
use confluence_core::E2eStream;
#[cfg(feature = "tcp-forward")]
use confluence_core::channel::{BoxedStream, IntoStreamHalves, StreamRead, StreamWrite};
#[cfg(feature = "tcp-forward")]
use confluence_core::constants::STREAM_CHUNK;
#[cfg(feature = "tcp-forward")]
use confluence_core::handler::StreamEndpointHandler;
#[cfg(feature = "tcp-forward")]
use confluence_std_util::time::with_clock_timeout;
#[cfg(feature = "tcp-forward")]
use tokio::net::TcpListener;

#[cfg(feature = "udp-forward")]
use confluence_core::channel::{DatagramLink, LinkId, MtuWatch, TrySendError};
#[cfg(feature = "udp-forward")]
use confluence_core::constants::DATAGRAM_MIN_MTU;
#[cfg(feature = "udp-forward")]
use confluence_core::handler::DatagramEndpointHandler;
#[cfg(feature = "udp-forward")]
use confluence_core::runtime::MonotonicTime;
#[cfg(feature = "udp-forward")]
use confluence_core::{E2eDatagram, PacketBuf};
#[cfg(feature = "udp-forward")]
use core::task::Waker;
#[cfg(feature = "udp-forward")]
use parking_lot::Mutex;
#[cfg(feature = "udp-forward")]
use std::collections::HashMap;
#[cfg(feature = "udp-forward")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "udp-forward")]
use std::sync::atomic::AtomicU16;
#[cfg(feature = "udp-forward")]
use std::task::Wake;
#[cfg(feature = "udp-forward")]
use tokio::net::UdpSocket;
#[cfg(feature = "udp-forward")]
use tokio::sync::mpsc;

#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use crate::error::EdgeError;
#[cfg(feature = "udp-forward")]
use crate::error::is_msg_too_long;
#[cfg(any(feature = "tcp-forward", feature = "udp-forward"))]
use crate::policy::{
    AuthWatchGuard, SessionPolicyHook, SharedAuthAbort, SharedPolicyHook, spawn_auth_watcher,
};

/// Default maximum number of concurrent forwarded TCP, UDP, or SOCKS5 flows (`256`).
pub const DEFAULT_MAX_FLOWS: usize = 256;

/// Default remote stream dial timeout for [`TcpForwardConfig`] (`10 s`).
#[cfg(feature = "tcp-forward")]
pub const DEFAULT_TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default outbound local TCP connect timeout for [`TcpForwardEndpoint`] (`5 s`).
#[cfg(feature = "tcp-forward")]
pub const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-flow pending datagram queue cap while a UDP dial or send is in flight (`32`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_PER_FLOW_QUEUE_CAP: usize = 32;

/// Default UDP flow inactivity eviction timeout (`60 s`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default UDP remote dial timeout (`10 s`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum client UDP datagram payload size accepted by [`UdpForwardConfig`] (`2048 B`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_UDP_MAX_DATAGRAM_BYTES: usize = 2048;

/// Default global pending byte budget across all buffered UDP forwarder outbound queues (`4 MiB`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_UDP_MAX_PENDING_BYTES_TOTAL: usize = 4 * 1024 * 1024;

/// Default local IPv4 UDP payload MTU advertised by [`UdpForwardEndpoint`] (`1500 - 20 - 8`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_LOCAL_UDP_MTU_V4: u16 = 1472;

/// Default local IPv6 UDP payload MTU advertised by [`UdpForwardEndpoint`] (`1500 - 40 - 8`).
#[cfg(feature = "udp-forward")]
pub const DEFAULT_LOCAL_UDP_MTU_V6: u16 = 1452;

#[cfg(feature = "udp-forward")]
const MAX_UDP_RECV_BUF: usize = 65_535;
#[cfg(feature = "udp-forward")]
const MIN_UDP_EVENT_CAP: usize = 64;
#[cfg(feature = "udp-forward")]
const MAX_UDP_EVENT_CAP: usize = 65_536;
#[cfg(feature = "udp-forward")]
const MAX_READINESS_WAITERS: usize = 64;
#[cfg(feature = "udp-forward")]
const FLOW_EXPIRED_SENTINEL: u64 = u64::MAX;

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
const TCP_COPY_BUF_SIZE: usize = 8192;
#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
const TCP_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

// ---------------------------------------------------------------------------
// Biased Zero-Macro Future Racing Helpers
// ---------------------------------------------------------------------------

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
pub(crate) enum Either2<A, B> {
    First(A),
    Second(B),
}

pub(crate) enum Either3<A, B, C> {
    First(A),
    Second(B),
    Third(C),
}

#[cfg(any(feature = "udp-forward", feature = "socks5"))]
pub(crate) enum Either4<A, B, C, D> {
    First(A),
    Second(B),
    Third(C),
    Fourth(D),
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
pub(crate) async fn race2_biased<A, B, FA, FB>(first: FA, second: FB) -> Either2<A, B>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    poll_fn(|cx| {
        if let Poll::Ready(val) = first.as_mut().poll(cx) {
            return Poll::Ready(Either2::First(val));
        }
        if let Poll::Ready(val) = second.as_mut().poll(cx) {
            return Poll::Ready(Either2::Second(val));
        }
        Poll::Pending
    })
    .await
}

pub(crate) async fn race3_biased<A, B, C, FA, FB, FC>(
    first: FA,
    second: FB,
    third: FC,
) -> Either3<A, B, C>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
    FC: Future<Output = C>,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    let mut third = pin!(third);
    poll_fn(|cx| {
        if let Poll::Ready(val) = first.as_mut().poll(cx) {
            return Poll::Ready(Either3::First(val));
        }
        if let Poll::Ready(val) = second.as_mut().poll(cx) {
            return Poll::Ready(Either3::Second(val));
        }
        if let Poll::Ready(val) = third.as_mut().poll(cx) {
            return Poll::Ready(Either3::Third(val));
        }
        Poll::Pending
    })
    .await
}

#[cfg(any(feature = "udp-forward", feature = "socks5"))]
pub(crate) async fn race4_biased<A, B, C, D, FA, FB, FC, FD>(
    first: FA,
    second: FB,
    third: FC,
    fourth: FD,
) -> Either4<A, B, C, D>
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
    FC: Future<Output = C>,
    FD: Future<Output = D>,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    let mut third = pin!(third);
    let mut fourth = pin!(fourth);
    poll_fn(|cx| {
        if let Poll::Ready(val) = first.as_mut().poll(cx) {
            return Poll::Ready(Either4::First(val));
        }
        if let Poll::Ready(val) = second.as_mut().poll(cx) {
            return Poll::Ready(Either4::Second(val));
        }
        if let Poll::Ready(val) = third.as_mut().poll(cx) {
            return Poll::Ready(Either4::Third(val));
        }
        if let Poll::Ready(val) = fourth.as_mut().poll(cx) {
            return Poll::Ready(Either4::Fourth(val));
        }
        Poll::Pending
    })
    .await
}

// ---------------------------------------------------------------------------
// ForwardStats & BoundForward
// ---------------------------------------------------------------------------

/// Immutable atomic telemetry snapshot for a local TCP, UDP, or SOCKS5 forwarder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardStats {
    /// Currently active established forwarded flows.
    pub active_flows: usize,
    /// Cumulative successfully established flows since startup.
    pub total_flows: u64,
    /// Cumulative application payload bytes forwarded from local clients to remote endpoints.
    pub bytes_in: u64,
    /// Cumulative application payload bytes forwarded from remote endpoints to local clients.
    pub bytes_out: u64,
    /// Cumulative remote dial failures (including timeouts and policy/target rejections).
    pub dial_failures: u64,
    /// Cumulative connections or datagrams dropped due to flow-cap, queue-cap, or byte-budget saturation.
    pub queue_drops_total: u64,
    /// Cumulative client datagrams dropped because they exceeded the forwarding or session MTU ceiling.
    pub mtu_drops_total: u64,
}

#[derive(Default)]
pub(crate) struct ForwardCounters {
    pub(crate) active_flows: AtomicUsize,
    pub(crate) total_flows: AtomicU64,
    pub(crate) bytes_in: AtomicU64,
    pub(crate) bytes_out: AtomicU64,
    pub(crate) dial_failures: AtomicU64,
    pub(crate) queue_drops_total: AtomicU64,
    pub(crate) mtu_drops_total: AtomicU64,
}

impl ForwardCounters {
    pub(crate) fn snapshot(&self) -> ForwardStats {
        ForwardStats {
            active_flows: self.active_flows.load(Ordering::Acquire),
            total_flows: self.total_flows.load(Ordering::Acquire),
            bytes_in: self.bytes_in.load(Ordering::Acquire),
            bytes_out: self.bytes_out.load(Ordering::Acquire),
            dial_failures: self.dial_failures.load(Ordering::Acquire),
            queue_drops_total: self.queue_drops_total.load(Ordering::Acquire),
            mtu_drops_total: self.mtu_drops_total.load(Ordering::Acquire),
        }
    }
}

pub(crate) struct ActiveFlowGuard {
    counters: Arc<ForwardCounters>,
}

impl ActiveFlowGuard {
    pub(crate) fn enter(counters: Arc<ForwardCounters>) -> Self {
        counters.active_flows.fetch_add(1, Ordering::AcqRel);
        counters.total_flows.fetch_add(1, Ordering::AcqRel);
        Self { counters }
    }
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        self.counters.active_flows.fetch_sub(1, Ordering::AcqRel);
    }
}

struct DrainState {
    remaining: AtomicUsize,
    drained_tx: watch::Sender<bool>,
}

pub(crate) struct DrainGuard(Arc<DrainState>);

impl DrainGuard {
    pub(crate) fn new() -> (Self, watch::Receiver<bool>) {
        let (drained_tx, drained_rx) = watch::channel(false);
        let state = Arc::new(DrainState {
            remaining: AtomicUsize::new(1),
            drained_tx,
        });
        (Self(state), drained_rx)
    }

    pub(crate) fn clone_guard(&self) -> Self {
        self.0.remaining.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(&self.0))
    }
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        if self.0.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = self.0.drained_tx.send(true);
        }
    }
}

pub(crate) async fn wait_shutdown_signal(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

/// Handle to a running local TCP, UDP, or SOCKS5 port forwarder.
///
/// Dropping `BoundForward` triggers [`Self::shutdown`] automatically so background tasks and
/// bound sockets are never leaked on early exit or transactional startup rollback.
pub struct BoundForward {
    local_addr: SocketAddr,
    counters: Arc<ForwardCounters>,
    shutdown_tx: watch::Sender<bool>,
    drained_rx: watch::Receiver<bool>,
}

impl BoundForward {
    pub(crate) fn new(
        local_addr: SocketAddr,
        counters: Arc<ForwardCounters>,
        shutdown_tx: watch::Sender<bool>,
        drained_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            local_addr,
            counters,
            shutdown_tx,
            drained_rx,
        }
    }

    /// Returns the OS-bound local socket address (resolving ephemeral port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Captures an immutable atomic telemetry snapshot for this forwarder.
    #[must_use]
    pub fn stats(&self) -> ForwardStats {
        self.counters.snapshot()
    }

    /// Stops accepting new local flows and signals active flows to close cleanly (idempotent).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Returns `true` once the listener/driver task and all active forwarded flows have exited.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        *self.drained_rx.borrow()
    }

    /// Waits until the listener/driver task and all active forwarded flows have completely exited.
    pub async fn wait_drained(&self) {
        let mut rx = self.drained_rx.clone();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
}

impl Drop for BoundForward {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl fmt::Debug for BoundForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundForward")
            .field("local_addr", &self.local_addr)
            .field("stats", &self.stats())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Shared TCP <-> E2eStream Bidirectional Pump (SO_LINGER(0) Abort Safe)
// ---------------------------------------------------------------------------

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
#[derive(Clone)]
struct SharedTcpHalf {
    stream: Arc<TcpStream>,
    clean_shutdown: Arc<AtomicBool>,
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
impl SharedTcpHalf {
    fn pair(stream: TcpStream) -> (Self, Self, Arc<TcpStream>) {
        let stream = Arc::new(stream);
        let clean = Arc::new(AtomicBool::new(false));
        let r = Self {
            stream: Arc::clone(&stream),
            clean_shutdown: Arc::clone(&clean),
        };
        let w = Self {
            stream: Arc::clone(&stream),
            clean_shutdown: clean,
        };
        (r, w, stream)
    }

    fn try_read_probe(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.try_read(buf)
    }
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
impl AsyncRead for SharedTcpHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            let unfilled = buf.initialize_unfilled();
            match self.stream.try_read(unfilled) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
impl AsyncWrite for SharedTcpHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.stream.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            match self.stream.try_write(buf) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = socket2::SockRef::from(&*self.stream).shutdown(Shutdown::Write);
        if res.is_ok() {
            self.clean_shutdown.store(true, Ordering::Release);
        }
        Poll::Ready(res)
    }
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
pub(crate) async fn pump_tcp_flow(
    tcp_stream: TcpStream,
    e2e_io: E2eStreamIo,
    counters: &ForwardCounters,
    clock: &Arc<dyn Clock>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), io::Error> {
    let (mut local_r, mut local_w, raw_tcp) = SharedTcpHalf::pair(tcp_stream);
    let (mut e2e_r, mut e2e_w) = e2e_io.split();
    let mut shutdown_in = shutdown_rx.clone();
    let mut shutdown_out = shutdown_rx;
    let clock_in = Arc::clone(clock);
    let clock_out = Arc::clone(clock);

    let mut dir_in = Some(Box::pin(async move {
        copy_one_way(
            &mut local_r,
            &mut e2e_w,
            &counters.bytes_in,
            clock_in.as_ref(),
            &mut shutdown_in,
            |r| {
                let mut probe = [0u8; 1];
                match r.try_read_probe(&mut probe) {
                    Ok(0) => true,
                    Ok(_) => false,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => true,
                    Err(_) => false,
                }
            },
        )
        .await
    }));
    let mut dir_out = Some(Box::pin(async move {
        copy_one_way(
            &mut e2e_r,
            &mut local_w,
            &counters.bytes_out,
            clock_out.as_ref(),
            &mut shutdown_out,
            |_| true,
        )
        .await
    }));

    let res = poll_fn(|cx| {
        if let Some(fut) = dir_in.as_mut() {
            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                dir_in = None;
                if let Err(err) = res {
                    dir_out = None;
                    return Poll::Ready(Err(err));
                }
            }
        }
        if let Some(fut) = dir_out.as_mut() {
            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                dir_out = None;
                if let Err(err) = res {
                    dir_in = None;
                    return Poll::Ready(Err(err));
                }
            }
        }
        if dir_in.is_none() && dir_out.is_none() {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    })
    .await;

    drop(dir_in);
    drop(dir_out);

    if res.is_err() {
        let _ = socket2::SockRef::from(&*raw_tcp).set_linger(Some(Duration::ZERO));
    }
    res
}

#[cfg(any(feature = "tcp-forward", feature = "socks5"))]
async fn copy_one_way<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    byte_counter: &AtomicU64,
    clock: &dyn Clock,
    shutdown_rx: &mut watch::Receiver<bool>,
    allow_clean_fin: F,
) -> Result<(), io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(&R) -> bool,
{
    let mut buf = vec![0u8; TCP_COPY_BUF_SIZE];
    let mut pos = 0usize;
    let mut len = 0usize;

    loop {
        if pos < len {
            match race2_biased(
                wait_shutdown_signal(shutdown_rx),
                writer.write(&buf[pos..len]),
            )
            .await
            {
                Either2::First(()) => break,
                Either2::Second(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "zero-byte write while forwarding tcp stream",
                    ));
                }
                Either2::Second(Ok(n)) => {
                    pos += n;
                    byte_counter.fetch_add(n as u64, Ordering::Release);
                    if pos == len {
                        pos = 0;
                        len = 0;
                    }
                }
                Either2::Second(Err(err)) => return Err(err),
            }
        } else {
            match race2_biased(wait_shutdown_signal(shutdown_rx), reader.read(&mut buf)).await {
                Either2::First(()) => break,
                Either2::Second(Ok(0)) => {
                    writer.flush().await?;
                    writer.shutdown().await?;
                    return Ok(());
                }
                Either2::Second(Ok(n)) => {
                    pos = 0;
                    len = n;
                }
                Either2::Second(Err(err)) => return Err(err),
            }
        }
    }

    let clean_fin_allowed = allow_clean_fin(reader);
    let drain = async {
        while pos < len {
            let n = writer.write(&buf[pos..len]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zero-byte write while draining tcp stream on shutdown",
                ));
            }
            pos += n;
            byte_counter.fetch_add(n as u64, Ordering::Release);
        }
        writer.flush().await?;
        if clean_fin_allowed {
            writer.shutdown().await?;
            Ok::<(), io::Error>(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tcp forwarder shutdown aborted active stream with unread input",
            ))
        }
    };

    match confluence_std_util::time::with_clock_timeout(clock, TCP_SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
    {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tcp forwarder shutdown drain timed out",
        )),
    }
}

// ---------------------------------------------------------------------------
// TcpForwardEndpoint (Destination Seam 4 Handler with SO_LINGER(0) + Policy)
// ---------------------------------------------------------------------------

/// Seam 4 [`StreamEndpointHandler`] forwarding admitted Stream sessions to a local TCP backend.
///
/// Enforces local connect timeouts strictly on the injected [`Clock`], optionally evaluates a
/// [`SessionPolicyHook`] on `open()` and reactively on `auth.changed().await` via
/// [`spawn_auth_watcher`], and propagates abnormal Core stream termination (`UnexpectedEof` /
/// revocation) as an immediate TCP RST (`SO_LINGER(Some(0))`) rather than a misleading clean FIN.
#[cfg(feature = "tcp-forward")]
#[derive(Clone)]
pub struct TcpForwardEndpoint {
    addr: SocketAddr,
    connect_timeout: Duration,
    nodelay: bool,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    policy_hook: Option<SharedPolicyHook>,
}

#[cfg(feature = "tcp-forward")]
impl TcpForwardEndpoint {
    /// Creates a `TcpForwardEndpoint` targeting `addr` with `TCP_NODELAY = true` and a `5 s`
    /// connect timeout driven by `clock` and `spawner`.
    #[must_use]
    pub fn new(addr: SocketAddr, clock: Arc<dyn Clock>, spawner: Arc<dyn TaskSpawner>) -> Self {
        Self {
            addr,
            connect_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            nodelay: true,
            clock,
            spawner,
            policy_hook: None,
        }
    }

    /// Returns the configured local TCP backend address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the configured local TCP connect timeout.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns whether `TCP_NODELAY` is enabled on local backend connections.
    #[must_use]
    pub const fn nodelay(&self) -> bool {
        self.nodelay
    }

    /// Overrides the outbound local TCP connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Configures whether `TCP_NODELAY` is enabled on accepted local TCP sockets.
    #[must_use]
    pub const fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }

    /// Attaches a [`SharedPolicyHook`] evaluated on `open()` and reactively on every committed
    /// in-band lease renewal (`SessionAuth::changed()`).
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }

    /// Attaches an inline closure as a [`SessionPolicyHook`].
    #[must_use]
    pub fn with_policy_fn<F>(self, f: F) -> Self
    where
        F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.with_policy_hook(crate::policy::policy_hook(f))
    }
}

#[cfg(feature = "tcp-forward")]
impl StreamEndpointHandler for TcpForwardEndpoint {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let shared_abort = if let Some(ref hook) = self.policy_hook {
                hook.evaluate(&auth)?;
                Some(SharedAuthAbort::new(Arc::clone(hook)))
            } else {
                None
            };

            let connect_res = with_clock_timeout(
                self.clock.as_ref(),
                self.connect_timeout,
                TcpStream::connect(self.addr),
            )
            .await;
            let stream = match connect_res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    tracing::debug!(target_addr = %self.addr, "local tcp target refused connection");
                    return Err(CoreError::TargetRefused);
                }
                Ok(Err(err)) => {
                    tracing::debug!(
                        target_addr = %self.addr,
                        error_kind = ?err.kind(),
                        "local tcp target connect failed"
                    );
                    return Err(CoreError::TargetUnreachable);
                }
                Err(_) => {
                    tracing::debug!(target_addr = %self.addr, "local tcp target connect timed out");
                    return Err(CoreError::TargetUnreachable);
                }
            };

            if self.nodelay {
                let _ = stream.set_nodelay(true);
            }

            let guard = if let Some(ref abort) = shared_abort {
                abort.hook.evaluate(&auth)?;
                let abort_clone = Arc::clone(abort);
                let g = spawn_auth_watcher(
                    self.spawner.as_ref(),
                    auth,
                    Arc::clone(&abort.hook),
                    move |err| {
                        abort_clone.record_abort(err);
                    },
                );
                Some(Arc::new(g))
            } else {
                None
            };

            Ok(BoxedStream::from_stream(LocalTcpStream::new(
                stream,
                shared_abort,
                guard,
            )))
        })
    }
}

#[cfg(feature = "tcp-forward")]
impl fmt::Debug for TcpForwardEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpForwardEndpoint")
            .field("addr", &self.addr)
            .field("connect_timeout", &self.connect_timeout)
            .field("nodelay", &self.nodelay)
            .field("has_policy_hook", &self.policy_hook.is_some())
            .finish()
    }
}

/// Local TCP [`IntoStreamHalves`] stream returned by [`TcpForwardEndpoint`].
#[cfg(feature = "tcp-forward")]
pub struct LocalTcpStream {
    stream: Arc<TcpStream>,
    source_tag: [u8; 16],
    abort: Option<Arc<SharedAuthAbort>>,
    watch_guard: Option<Arc<AuthWatchGuard>>,
}

#[cfg(feature = "tcp-forward")]
impl LocalTcpStream {
    fn new(
        stream: TcpStream,
        abort: Option<Arc<SharedAuthAbort>>,
        watch_guard: Option<Arc<AuthWatchGuard>>,
    ) -> Self {
        let source_tag = stream
            .peer_addr()
            .map_or([0u8; 16], |addr| ip_to_source_tag(addr.ip()));
        Self {
            stream: Arc::new(stream),
            source_tag,
            abort,
            watch_guard,
        }
    }
}

#[cfg(feature = "tcp-forward")]
impl IntoStreamHalves for LocalTcpStream {
    type Read = LocalTcpRead;
    type Write = LocalTcpWrite;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (
            LocalTcpRead {
                stream: Arc::clone(&self.stream),
                abort: self.abort.clone(),
                _guard: self.watch_guard.clone(),
            },
            LocalTcpWrite {
                stream: self.stream,
                clean_shutdown: false,
                abort: self.abort,
                _guard: self.watch_guard,
            },
        )
    }
}

/// Read half of [`LocalTcpStream`].
#[cfg(feature = "tcp-forward")]
pub struct LocalTcpRead {
    stream: Arc<TcpStream>,
    abort: Option<Arc<SharedAuthAbort>>,
    _guard: Option<Arc<AuthWatchGuard>>,
}

#[cfg(feature = "tcp-forward")]
impl StreamRead for LocalTcpRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                let _ = socket2::SockRef::from(&*self.stream).set_linger(Some(Duration::ZERO));
                return Poll::Ready(Err(err));
            }
            if abort.notify.poll_triggered(cx).is_ready() {
                let err = abort.current_abort().unwrap_or(CoreError::Denied);
                let _ = socket2::SockRef::from(&*self.stream).set_linger(Some(Duration::ZERO));
                return Poll::Ready(Err(err));
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match self.stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(map_local_tcp_io_error(&err))),
                Poll::Ready(Ok(())) => {}
            }
            match self.stream.try_read(buf) {
                Ok(n) => {
                    if let Some(ref abort) = self.abort {
                        if let Some(err) = abort.current_abort() {
                            let _ = socket2::SockRef::from(&*self.stream)
                                .set_linger(Some(Duration::ZERO));
                            return Poll::Ready(Err(err));
                        }
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(map_local_tcp_io_error(&err))),
            }
        }
    }
}

/// Write half of [`LocalTcpStream`].
///
/// Dropping `LocalTcpWrite` before [`StreamWrite::poll_shutdown`] completes (e.g., on
/// [`CoreError::UnexpectedEof`], revocation, or claim downgrade) sets `SO_LINGER(Some(0))` so
/// the local backend receives a TCP RST instead of a misleading clean TCP FIN.
#[cfg(feature = "tcp-forward")]
pub struct LocalTcpWrite {
    stream: Arc<TcpStream>,
    clean_shutdown: bool,
    abort: Option<Arc<SharedAuthAbort>>,
    _guard: Option<Arc<AuthWatchGuard>>,
}

#[cfg(feature = "tcp-forward")]
impl StreamWrite for LocalTcpWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                let _ = socket2::SockRef::from(&*self.stream).set_linger(Some(Duration::ZERO));
                return Poll::Ready(Err(err));
            }
            if abort.notify.poll_triggered(cx).is_ready() {
                let err = abort.current_abort().unwrap_or(CoreError::Denied);
                let _ = socket2::SockRef::from(&*self.stream).set_linger(Some(Duration::ZERO));
                return Poll::Ready(Err(err));
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match self.stream.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(map_local_tcp_io_error(&err))),
                Poll::Ready(Ok(())) => {}
            }
            match self.stream.try_write(buf) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Poll::Ready(Err(map_local_tcp_io_error(&err))),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Poll::Ready(Err(err));
            }
        }
        match socket2::SockRef::from(&*self.stream).shutdown(Shutdown::Write) {
            Ok(()) => {
                self.clean_shutdown = true;
                Poll::Ready(Ok(()))
            }
            Err(err) => Poll::Ready(Err(map_local_tcp_io_error(&err))),
        }
    }
}

#[cfg(feature = "tcp-forward")]
impl Drop for LocalTcpWrite {
    fn drop(&mut self) {
        if !self.clean_shutdown {
            let _ = socket2::SockRef::from(&*self.stream).set_linger(Some(Duration::ZERO));
        }
    }
}

#[cfg(feature = "tcp-forward")]
fn map_local_tcp_io_error(err: &io::Error) -> CoreError {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => CoreError::TargetRefused,
        io::ErrorKind::TimedOut => CoreError::Timeout,
        io::ErrorKind::WouldBlock => CoreError::WouldBlock,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => CoreError::UnexpectedEof,
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => CoreError::CarrierFailure {
            message: format!("local tcp error ({:?})", err.kind()),
            transient: true,
        },
        kind => CoreError::CarrierFailure {
            message: format!("local tcp error ({kind:?})"),
            transient: false,
        },
    }
}

// ---------------------------------------------------------------------------
// TcpForwardOrigin & serve_local_tcp
// ---------------------------------------------------------------------------

/// Configuration for [`TcpForwardOrigin`] and [`serve_local_tcp`].
#[cfg(feature = "tcp-forward")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpForwardConfig {
    /// Local address to bind and accept incoming TCP connections on.
    pub listen_addr: SocketAddr,
    /// Maximum number of concurrently active forwarded TCP flows (default `256`).
    pub max_flows: usize,
    /// Whether to set `TCP_NODELAY` on accepted local TCP connections (default `true`).
    pub nodelay: bool,
    /// Maximum duration allowed for dialing a remote [`E2eStream`] (must be non-zero; default `10 s`).
    pub dial_timeout: Duration,
}

#[cfg(feature = "tcp-forward")]
impl TcpForwardConfig {
    /// Creates a `TcpForwardConfig` bound to `listen_addr` with normative defaults.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_flows: DEFAULT_MAX_FLOWS,
            nodelay: true,
            dial_timeout: DEFAULT_TCP_DIAL_TIMEOUT,
        }
    }

    /// Overrides the maximum number of concurrently active TCP flows.
    #[must_use]
    pub const fn with_max_flows(mut self, max_flows: usize) -> Self {
        self.max_flows = max_flows;
        self
    }

    /// Configures whether `TCP_NODELAY` is enabled on accepted local TCP sockets.
    #[must_use]
    pub const fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }

    /// Overrides the maximum duration allowed for dialing a remote [`E2eStream`].
    #[must_use]
    pub const fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    fn validate(&self) -> Result<(), EdgeError> {
        if self.max_flows == 0 {
            return Err(EdgeError::InvalidConfig("max_flows must be at least 1"));
        }
        if self.max_flows > Semaphore::MAX_PERMITS {
            return Err(EdgeError::InvalidConfig(
                "max_flows exceeds runtime semaphore limit",
            ));
        }
        if self.dial_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig("dial_timeout must be non-zero"));
        }
        Ok(())
    }
}

/// Originator local TCP port forwarder factory.
#[cfg(feature = "tcp-forward")]
#[derive(Debug, Clone, Copy)]
pub struct TcpForwardOrigin;

#[cfg(feature = "tcp-forward")]
impl TcpForwardOrigin {
    /// Binds and starts a local TCP forwarder dialing `(peer, endpoint)` on `scope`.
    pub async fn bind(
        config: TcpForwardConfig,
        scope: Arc<ScopeInstance>,
        peer: PublicKey,
        endpoint: impl Into<String>,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
    ) -> Result<BoundForward, EdgeError> {
        serve_local_tcp(config, scope, peer, endpoint, clock, spawner).await
    }

    /// Binds and starts a local TCP forwarder using a caller-supplied dialer closure.
    pub async fn bind_with_dialer<F, Fut>(
        config: TcpForwardConfig,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
        dial: F,
    ) -> Result<BoundForward, EdgeError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<E2eStream, CoreError>> + Send + 'static,
    {
        serve_local_tcp_with_dialer(config, clock, spawner, dial).await
    }
}

/// Starts a local TCP port forwarder dialing `(peer, endpoint)` on `scope` for each accepted
/// client, driving all timers and background tasks through `clock` and `spawner`.
#[cfg(feature = "tcp-forward")]
pub async fn serve_local_tcp(
    config: TcpForwardConfig,
    scope: Arc<ScopeInstance>,
    peer: PublicKey,
    endpoint: impl Into<String>,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
) -> Result<BoundForward, EdgeError> {
    let endpoint = endpoint.into();
    serve_local_tcp_with_dialer(config, clock, spawner, move || {
        let scope = Arc::clone(&scope);
        let endpoint = endpoint.clone();
        async move { scope.dial_stream(peer, &endpoint).await }
    })
    .await
}

/// Starts a local TCP port forwarder using a caller-supplied async dialer closure (e.g., `PathRacer`),
/// driving all timers and background tasks strictly through `clock` and `spawner`.
#[cfg(feature = "tcp-forward")]
pub async fn serve_local_tcp_with_dialer<F, Fut>(
    config: TcpForwardConfig,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    dial: F,
) -> Result<BoundForward, EdgeError>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eStream, CoreError>> + Send + 'static,
{
    config.validate()?;

    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|source| EdgeError::Bind {
            addr: config.listen_addr,
            source,
        })?;
    let local_addr = listener.local_addr()?;

    let counters = Arc::new(ForwardCounters::default());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (drain_guard, drained_rx) = DrainGuard::new();
    let flow_sem = Arc::new(Semaphore::new(config.max_flows));
    let dial = Arc::new(dial);

    let driver_counters = Arc::clone(&counters);
    let driver_spawner = Arc::clone(&spawner);
    spawner.spawn(Box::pin(async move {
        let _driver_drain = drain_guard;
        loop {
            let accept_res =
                match race2_biased(wait_shutdown_signal(&mut shutdown_rx), listener.accept()).await
                {
                    Either2::First(()) => break,
                    Either2::Second(res) => res,
                };

            let (tcp_stream, _client_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::debug!(
                        listen_addr = %local_addr,
                        error_kind = ?err.kind(),
                        "local tcp forwarder accept error"
                    );
                    match race2_biased(
                        wait_shutdown_signal(&mut shutdown_rx),
                        clock.sleep(Duration::from_millis(10)),
                    )
                    .await
                    {
                        Either2::First(()) => break,
                        Either2::Second(()) => continue,
                    }
                }
            };

            if config.nodelay {
                let _ = tcp_stream.set_nodelay(true);
            }

            let permit = match Arc::clone(&flow_sem).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    driver_counters
                        .queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    drop(tcp_stream);
                    continue;
                }
            };

            let flow_counters = Arc::clone(&driver_counters);
            let flow_dial = Arc::clone(&dial);
            let mut flow_shutdown_rx = shutdown_rx.clone();
            let flow_drain = _driver_drain.clone_guard();
            let flow_clock = Arc::clone(&clock);
            let dial_timeout = config.dial_timeout;

            driver_spawner.spawn(Box::pin(async move {
                let _drain = flow_drain;
                let _permit = permit;

                let dial_res = match race3_biased(
                    wait_shutdown_signal(&mut flow_shutdown_rx),
                    flow_clock.sleep(dial_timeout),
                    flow_dial(),
                )
                .await
                {
                    Either3::First(()) => return,
                    Either3::Second(()) => Err(CoreError::Timeout),
                    Either3::Third(res) => res,
                };

                let e2e_stream = match dial_res {
                    Ok(stream) => stream,
                    Err(err) => {
                        flow_counters.dial_failures.fetch_add(1, Ordering::AcqRel);
                        tracing::debug!(
                            listen_addr = %local_addr,
                            error = err.static_code(),
                            "local tcp forwarder remote dial failed"
                        );
                        return;
                    }
                };

                let _active_guard = ActiveFlowGuard::enter(Arc::clone(&flow_counters));
                if let Err(err) = pump_tcp_flow(
                    tcp_stream,
                    E2eStreamIo::new(e2e_stream),
                    &flow_counters,
                    &flow_clock,
                    flow_shutdown_rx,
                )
                .await
                {
                    tracing::debug!(
                        listen_addr = %local_addr,
                        error_kind = ?err.kind(),
                        "local tcp forwarder flow ended with error"
                    );
                }
            }));
        }
    }));

    Ok(BoundForward::new(
        local_addr,
        counters,
        shutdown_tx,
        drained_rx,
    ))
}

// ---------------------------------------------------------------------------
// UdpForwardEndpoint & LocalUdpLink (Destination Seam 4 Handler + Live MtuWatch)
// ---------------------------------------------------------------------------

#[cfg(feature = "udp-forward")]
struct FanoutWaker {
    epoch: AtomicU64,
    wakers: Mutex<Vec<Waker>>,
}

#[cfg(feature = "udp-forward")]
impl Wake for FanoutWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let to_wake = {
            let mut guard = self.wakers.lock();
            self.epoch.fetch_add(1, Ordering::AcqRel);
            core::mem::take(&mut *guard)
        };
        for waker in to_wake {
            waker.wake();
        }
    }
}

#[cfg(feature = "udp-forward")]
struct SharedReadiness {
    fanout: Arc<FanoutWaker>,
    waker: Waker,
}

#[cfg(feature = "udp-forward")]
impl SharedReadiness {
    fn new() -> Self {
        let fanout = Arc::new(FanoutWaker {
            epoch: AtomicU64::new(0),
            wakers: Mutex::new(Vec::new()),
        });
        let waker = Waker::from(Arc::clone(&fanout));
        Self { fanout, waker }
    }

    #[inline]
    fn epoch(&self) -> u64 {
        self.fanout.epoch.load(Ordering::Acquire)
    }

    fn wake_all(&self) {
        self.fanout.wake_by_ref();
    }

    fn park_or_retry(&self, before_epoch: u64, caller: &Waker) -> Result<bool, CoreError> {
        let mut guard = self.fanout.wakers.lock();
        if self.fanout.epoch.load(Ordering::Acquire) != before_epoch {
            return Ok(true);
        }
        if !guard.iter().any(|w| w.will_wake(caller)) {
            if guard.len() >= MAX_READINESS_WAITERS {
                return Err(CoreError::Busy);
            }
            guard.push(caller.clone());
        }
        Ok(false)
    }
}

/// Seam 4 [`DatagramEndpointHandler`] forwarding admitted Datagram sessions to a local UDP backend.
///
/// Tracks the live `payload_mtu: MtuWatch` passed into [`DatagramEndpointHandler::open`], enforcing
/// dynamic payload bounds and closing the local UDP socket immediately once
/// `payload_mtu.changed().await` returns `None`. Optionally enforces [`SessionPolicyHook`] both
/// on `open()` and reactively via [`spawn_auth_watcher`].
#[cfg(feature = "udp-forward")]
#[derive(Clone)]
pub struct UdpForwardEndpoint {
    addr: SocketAddr,
    mtu: u16,
    spawner: Arc<dyn TaskSpawner>,
    policy_hook: Option<SharedPolicyHook>,
}

#[cfg(feature = "udp-forward")]
impl UdpForwardEndpoint {
    /// Creates a `UdpForwardEndpoint` targeting `addr` with a family-appropriate default payload MTU
    /// (`1472 B` IPv4, `1452 B` IPv6) and `spawner` for live `MtuWatch` / auth watcher tasks.
    #[must_use]
    pub fn new(addr: SocketAddr, spawner: Arc<dyn TaskSpawner>) -> Self {
        let mtu = match addr {
            SocketAddr::V4(_) => DEFAULT_LOCAL_UDP_MTU_V4,
            SocketAddr::V6(_) => DEFAULT_LOCAL_UDP_MTU_V6,
        };
        Self {
            addr,
            mtu,
            spawner,
            policy_hook: None,
        }
    }

    /// Returns the configured local UDP backend address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the local UDP payload MTU ceiling.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Overrides the local UDP payload MTU ceiling (clamped to `>= 1`).
    #[must_use]
    pub const fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = if mtu == 0 { 1 } else { mtu };
        self
    }

    /// Attaches a [`SharedPolicyHook`] evaluated on `open()` and reactively on `auth.changed()`.
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }

    /// Attaches an inline closure as a [`SessionPolicyHook`].
    #[must_use]
    pub fn with_policy_fn<F>(self, f: F) -> Self
    where
        F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.with_policy_hook(crate::policy::policy_hook(f))
    }
}

#[cfg(feature = "udp-forward")]
impl DatagramEndpointHandler for UdpForwardEndpoint {
    fn open(
        &self,
        auth: SessionAuth,
        mut payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let shared_abort = if let Some(ref hook) = self.policy_hook {
                hook.evaluate(&auth)?;
                Some(SharedAuthAbort::new(Arc::clone(hook)))
            } else {
                None
            };

            let bind_addr = ephemeral_bind_addr(self.addr);
            let socket = UdpSocket::bind(bind_addr).await.map_err(|err| {
                tracing::debug!(
                    bind_addr = %bind_addr,
                    error_kind = ?err.kind(),
                    "failed to bind local ephemeral udp socket"
                );
                CoreError::TargetUnreachable
            })?;

            socket.connect(self.addr).await.map_err(|err| {
                tracing::debug!(
                    target_addr = %self.addr,
                    error_kind = ?err.kind(),
                    "failed to connect local udp socket to target"
                );
                if err.kind() == io::ErrorKind::ConnectionRefused {
                    CoreError::TargetRefused
                } else {
                    CoreError::TargetUnreachable
                }
            })?;

            let initial_mtu = payload_mtu.sample().min(self.mtu).max(1);
            let (mtu_tx, link_mtu_watch) = MtuWatch::channel(initial_mtu);

            let watch_guard = if let Some(ref abort) = shared_abort {
                abort.hook.evaluate(&auth)?;
                let abort_clone = Arc::clone(abort);
                let g = spawn_auth_watcher(
                    self.spawner.as_ref(),
                    auth,
                    Arc::clone(&abort.hook),
                    move |err| {
                        abort_clone.record_abort(err);
                    },
                );
                Some(g)
            } else {
                None
            };

            let link = Arc::new(LocalUdpLink::new_with_watch(
                socket,
                self.addr,
                initial_mtu,
                link_mtu_watch,
                shared_abort,
                watch_guard,
            ));

            // Watch live `payload_mtu: MtuWatch` and react cleanly to both updates and `None`
            // (session teardown onset).
            let weak_link = Arc::downgrade(&link);
            let local_cap = self.mtu;
            self.spawner.spawn(Box::pin(async move {
                while let Some(next_mtu) = payload_mtu.changed().await {
                    let Some(link) = weak_link.upgrade() else {
                        return;
                    };
                    let effective = next_mtu.min(local_cap).max(1);
                    link.live_mtu.store(effective, Ordering::Release);
                    mtu_tx.set(effective);
                }
                if let Some(link) = weak_link.upgrade() {
                    link.close();
                }
            }));

            Ok(link as Arc<dyn DatagramLink>)
        })
    }
}

#[cfg(feature = "udp-forward")]
impl fmt::Debug for UdpForwardEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpForwardEndpoint")
            .field("addr", &self.addr)
            .field("mtu", &self.mtu)
            .field("has_policy_hook", &self.policy_hook.is_some())
            .finish()
    }
}

/// Lightweight connected [`UdpSocket`] wrapper implementing [`DatagramLink`] for local backends.
#[cfg(feature = "udp-forward")]
pub struct LocalUdpLink {
    socket: UdpSocket,
    peer_addr: SocketAddr,
    caps: ChannelCaps,
    live_mtu: AtomicU16,
    closed: AtomicBool,
    mtu_drops_total: AtomicU64,
    source_tag: [u8; 16],
    link_id: LinkId,
    recv_waiters: SharedReadiness,
    send_waiters: SharedReadiness,
    abort: Option<Arc<SharedAuthAbort>>,
    _watch_guard: Option<AuthWatchGuard>,
}

#[cfg(feature = "udp-forward")]
impl LocalUdpLink {
    /// Wraps a connected [`UdpSocket`] pointing at `peer_addr` with fixed payload limit `mtu`
    /// (clamped `>= 1`).
    #[must_use]
    pub fn new(socket: UdpSocket, peer_addr: SocketAddr, mtu: u16) -> Self {
        let clamped = mtu.max(1);
        Self::new_with_watch(
            socket,
            peer_addr,
            clamped,
            MtuWatch::fixed(clamped),
            None,
            None,
        )
    }

    fn new_with_watch(
        socket: UdpSocket,
        peer_addr: SocketAddr,
        initial_mtu: u16,
        mtu_watch: MtuWatch,
        abort: Option<Arc<SharedAuthAbort>>,
        watch_guard: Option<AuthWatchGuard>,
    ) -> Self {
        let clamped = initial_mtu.max(1);
        Self {
            socket,
            peer_addr,
            caps: ChannelCaps::dynamic(clamped, false, mtu_watch),
            live_mtu: AtomicU16::new(clamped),
            closed: AtomicBool::new(false),
            mtu_drops_total: AtomicU64::new(0),
            source_tag: ip_to_source_tag(peer_addr.ip()),
            link_id: LinkId::allocate(),
            recv_waiters: SharedReadiness::new(),
            send_waiters: SharedReadiness::new(),
            abort,
            _watch_guard: watch_guard,
        }
    }

    /// Marks this link closed and wakes any parked readiness waiters.
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.recv_waiters.wake_all();
            self.send_waiters.wake_all();
        }
    }

    /// Returns the number of oversized backend datagrams dropped due to exceeding live `payload_mtu`.
    #[must_use]
    pub fn mtu_drops_total(&self) -> u64 {
        self.mtu_drops_total.load(Ordering::Acquire)
    }

    /// Returns the local ephemeral address bound by this socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the connected local backend target address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    fn check_state(&self, cx: Option<&mut Context<'_>>) -> Result<(), CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Err(err);
            }
            if let Some(cx) = cx {
                if abort.notify.poll_triggered(cx).is_ready() {
                    return Err(abort.current_abort().unwrap_or(CoreError::Denied));
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "udp-forward")]
enum RecvIoDisposition {
    Continue,
    Fatal(CoreError),
}

#[cfg(feature = "udp-forward")]
fn classify_local_udp_recv_error(err: &io::Error) -> RecvIoDisposition {
    if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
        return RecvIoDisposition::Continue;
    }
    if is_msg_too_long(err) {
        return RecvIoDisposition::Continue;
    }
    RecvIoDisposition::Fatal(map_local_udp_recv_io_error(err))
}

#[cfg(feature = "udp-forward")]
impl DatagramLink for LocalUdpLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn current_mtu(&self) -> u16 {
        self.live_mtu.load(Ordering::Acquire)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Err(err) = self.check_state(Some(cx)) {
            return Poll::Ready(Err(err));
        }

        let mtu = self.current_mtu();
        let mut fanout_cx = Context::from_waker(&self.send_waiters.waker);

        loop {
            let before_epoch = self.send_waiters.epoch();
            if let Err(err) = self.check_state(Some(&mut fanout_cx)) {
                return Poll::Ready(Err(err));
            }

            match self.socket.poll_send_ready(&mut fanout_cx) {
                Poll::Pending => {
                    if let Err(err) = self.check_state(None) {
                        return Poll::Ready(Err(err));
                    }
                    match self.send_waiters.park_or_retry(before_epoch, cx.waker()) {
                        Ok(true) => continue,
                        Ok(false) => return Poll::Pending,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    return Poll::Ready(Err(map_local_udp_send_io_error(&err, mtu)));
                }
            }
        }
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if let Err(err) = self.check_state(None) {
            return Err(TrySendError::new(err, packet));
        }

        let mtu = self.current_mtu();
        if packet.len() > usize::from(mtu) {
            return Err(TrySendError::new(CoreError::MtuTooSmall(mtu), packet));
        }
        match self.socket.try_send(packet.payload()) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                Err(TrySendError::new(CoreError::WouldBlock, packet))
            }
            Err(err) => Err(TrySendError::new(
                map_local_udp_send_io_error(&err, mtu),
                packet,
            )),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Err(err) = self.check_state(Some(cx)) {
            return Poll::Ready(Err(err));
        }

        let mut fanout_cx = Context::from_waker(&self.recv_waiters.waker);

        loop {
            let before_epoch = self.recv_waiters.epoch();
            if let Err(err) = self.check_state(Some(&mut fanout_cx)) {
                return Poll::Ready(Err(err));
            }

            let mtu = self.current_mtu();
            let mtu_usize = usize::from(mtu);

            match self.socket.poll_recv_ready(&mut fanout_cx) {
                Poll::Pending => {
                    if let Err(err) = self.check_state(None) {
                        return Poll::Ready(Err(err));
                    }
                    match self.recv_waiters.park_or_retry(before_epoch, cx.waker()) {
                        Ok(true) => continue,
                        Ok(false) => return Poll::Pending,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    return Poll::Ready(Err(map_local_udp_recv_io_error(&err)));
                }
                Poll::Ready(Ok(())) => {}
            }

            let mut pkt = PacketBuf::with_capacity(mtu_usize.saturating_add(1));
            match self.socket.try_recv(pkt.spare_payload()) {
                Ok(n) => {
                    if let Err(err) = self.check_state(None) {
                        return Poll::Ready(Err(err));
                    }
                    if n > mtu_usize {
                        self.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                        tracing::trace!(
                            target_addr = %self.peer_addr,
                            mtu,
                            "dropping local udp datagram exceeding live payload_mtu"
                        );
                        continue;
                    }
                    if pkt.advance_payload(n).is_err() {
                        self.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    return Poll::Ready(Ok(pkt));
                }
                Err(err) => match classify_local_udp_recv_error(&err) {
                    RecvIoDisposition::Continue => {
                        if is_msg_too_long(&err) {
                            self.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    RecvIoDisposition::Fatal(core_err) => {
                        return Poll::Ready(Err(core_err));
                    }
                },
            }
        }
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

#[cfg(feature = "udp-forward")]
impl fmt::Debug for LocalUdpLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalUdpLink")
            .field("peer_addr", &self.peer_addr)
            .field("mtu", &self.current_mtu())
            .field("link_id", &self.link_id)
            .field("has_policy_hook", &self.abort.is_some())
            .finish()
    }
}

#[cfg(feature = "udp-forward")]
fn ephemeral_bind_addr(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        }
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        }
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

#[cfg(feature = "udp-forward")]
fn map_local_udp_send_io_error(err: &io::Error, mtu: u16) -> CoreError {
    if is_msg_too_long(err) {
        return CoreError::MtuTooSmall(mtu);
    }
    map_local_udp_recv_io_error(err)
}

#[cfg(feature = "udp-forward")]
fn map_local_udp_recv_io_error(err: &io::Error) -> CoreError {
    match err.kind() {
        io::ErrorKind::WouldBlock => CoreError::WouldBlock,
        io::ErrorKind::TimedOut => CoreError::Timeout,
        io::ErrorKind::ConnectionRefused => CoreError::TargetRefused,
        io::ErrorKind::Interrupted => CoreError::CarrierFailure {
            message: "local udp interrupted".into(),
            transient: true,
        },
        kind => CoreError::CarrierFailure {
            message: format!("local udp error ({kind:?})"),
            transient: false,
        },
    }
}

// ---------------------------------------------------------------------------
// UdpForwardOrigin & serve_local_udp
// ---------------------------------------------------------------------------

/// Configuration for [`UdpForwardOrigin`] and [`serve_local_udp`].
#[cfg(feature = "udp-forward")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpForwardConfig {
    /// Local address to bind the UDP socket on.
    pub listen_addr: SocketAddr,
    /// Maximum number of concurrent local client flows (default `256`).
    pub max_flows: usize,
    /// Maximum outbound packets queued per client flow while dial is in flight (default `32`).
    pub per_flow_queue_cap: usize,
    /// Inactivity duration after which an idle UDP flow is evicted via [`Clock`] (default `60 s`).
    pub idle_timeout: Duration,
    /// Maximum duration allowed for an initial remote datagram dial (default `10 s`).
    pub dial_timeout: Duration,
    /// Minimum effective path MTU required for dialed [`E2eDatagram`] sessions (default `1152 B`).
    pub min_mtu: u16,
    /// Maximum client UDP datagram payload size accepted before allocating packet buffers
    /// (default `2048 B`).
    pub max_datagram_bytes: usize,
    /// Global pending outbound queue byte ceiling across all dialing and active flows
    /// (default `4 MiB`).
    pub max_pending_bytes_total: usize,
}

#[cfg(feature = "udp-forward")]
impl UdpForwardConfig {
    /// Creates a `UdpForwardConfig` bound to `listen_addr` with normative defaults.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_flows: DEFAULT_MAX_FLOWS,
            per_flow_queue_cap: DEFAULT_PER_FLOW_QUEUE_CAP,
            idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            dial_timeout: DEFAULT_UDP_DIAL_TIMEOUT,
            min_mtu: DATAGRAM_MIN_MTU,
            max_datagram_bytes: DEFAULT_UDP_MAX_DATAGRAM_BYTES,
            max_pending_bytes_total: DEFAULT_UDP_MAX_PENDING_BYTES_TOTAL,
        }
    }

    /// Overrides the maximum number of concurrent client flows.
    #[must_use]
    pub const fn with_max_flows(mut self, max_flows: usize) -> Self {
        self.max_flows = max_flows;
        self
    }

    /// Overrides the per-flow pending packet queue cap across dialing and active backpressure.
    #[must_use]
    pub const fn with_per_flow_queue_cap(mut self, cap: usize) -> Self {
        self.per_flow_queue_cap = cap;
        self
    }

    /// Overrides the per-flow idle eviction timeout.
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Overrides the remote dial timeout.
    #[must_use]
    pub const fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    /// Overrides the required minimum path MTU (must be `>= DATAGRAM_MIN_MTU`).
    #[must_use]
    pub const fn with_min_mtu(mut self, min_mtu: u16) -> Self {
        self.min_mtu = min_mtu;
        self
    }

    /// Overrides the maximum accepted client UDP datagram payload bytes (`1..=65535`).
    #[must_use]
    pub const fn with_max_datagram_bytes(mut self, max_bytes: usize) -> Self {
        self.max_datagram_bytes = max_bytes;
        self
    }

    /// Overrides the global pending outbound queue byte budget across all flows (`>= 1`).
    #[must_use]
    pub const fn with_max_pending_bytes_total(mut self, max_bytes: usize) -> Self {
        self.max_pending_bytes_total = max_bytes;
        self
    }

    fn validate(&self) -> Result<(), EdgeError> {
        if self.max_flows == 0 {
            return Err(EdgeError::InvalidConfig("max_flows must be at least 1"));
        }
        if self.max_flows > Semaphore::MAX_PERMITS {
            return Err(EdgeError::InvalidConfig(
                "max_flows exceeds runtime semaphore limit",
            ));
        }
        if self.per_flow_queue_cap == 0 {
            return Err(EdgeError::InvalidConfig(
                "per_flow_queue_cap must be at least 1",
            ));
        }
        if self.per_flow_queue_cap > Semaphore::MAX_PERMITS {
            return Err(EdgeError::InvalidConfig(
                "per_flow_queue_cap exceeds runtime channel limit",
            ));
        }
        if self.idle_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig("idle_timeout must be non-zero"));
        }
        if self.dial_timeout.is_zero() {
            return Err(EdgeError::InvalidConfig("dial_timeout must be non-zero"));
        }
        if self.min_mtu < DATAGRAM_MIN_MTU {
            return Err(EdgeError::InvalidConfig(
                "min_mtu must be at least DATAGRAM_MIN_MTU (1152)",
            ));
        }
        if self.max_datagram_bytes == 0 || self.max_datagram_bytes > MAX_UDP_RECV_BUF {
            return Err(EdgeError::InvalidConfig(
                "max_datagram_bytes must be within 1..=65535",
            ));
        }
        if self.max_pending_bytes_total == 0 {
            return Err(EdgeError::InvalidConfig(
                "max_pending_bytes_total must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Originator local UDP port forwarder factory with dial-in-flight packet coalescing.
#[cfg(feature = "udp-forward")]
#[derive(Debug, Clone, Copy)]
pub struct UdpForwardOrigin;

#[cfg(feature = "udp-forward")]
impl UdpForwardOrigin {
    /// Binds and starts a local UDP forwarder dialing `(peer, endpoint)` on `scope`.
    pub async fn bind(
        config: UdpForwardConfig,
        scope: Arc<ScopeInstance>,
        peer: PublicKey,
        endpoint: impl Into<String>,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
    ) -> Result<BoundForward, EdgeError> {
        serve_local_udp(config, scope, peer, endpoint, clock, spawner).await
    }

    /// Binds and starts a local UDP forwarder using a caller-supplied async dialer closure.
    pub async fn bind_with_dialer<F, Fut>(
        config: UdpForwardConfig,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn TaskSpawner>,
        dial: F,
    ) -> Result<BoundForward, EdgeError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<E2eDatagram, CoreError>> + Send + 'static,
    {
        serve_local_udp_with_dialer(config, clock, spawner, dial).await
    }
}

/// Starts a local UDP port forwarder dialing `(peer, endpoint)` on `scope`, driving all idle
/// evictions, dial timeouts, and tasks strictly through `clock` and `spawner`.
#[cfg(feature = "udp-forward")]
pub async fn serve_local_udp(
    config: UdpForwardConfig,
    scope: Arc<ScopeInstance>,
    peer: PublicKey,
    endpoint: impl Into<String>,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
) -> Result<BoundForward, EdgeError> {
    let endpoint = endpoint.into();
    let min_mtu = config.min_mtu;
    serve_local_udp_with_dialer(config, clock, spawner, move || {
        let scope = Arc::clone(&scope);
        let endpoint = endpoint.clone();
        async move { scope.dial_datagram(peer, &endpoint, min_mtu).await }
    })
    .await
}

/// Starts a local UDP port forwarder using a caller-supplied async dialer closure (e.g., `PathRacer`),
/// coalescing initial client packets while dials are in flight (`max_flows = 256`,
/// `per_flow_queue_cap = 32`, `Clock`-driven `60 s` idle eviction).
#[cfg(feature = "udp-forward")]
pub async fn serve_local_udp_with_dialer<F, Fut>(
    config: UdpForwardConfig,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    dial: F,
) -> Result<BoundForward, EdgeError>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eDatagram, CoreError>> + Send + 'static,
{
    config.validate()?;

    let socket = UdpSocket::bind(config.listen_addr)
        .await
        .map_err(|source| EdgeError::Bind {
            addr: config.listen_addr,
            source,
        })?;
    let local_addr = socket.local_addr()?;
    let socket = Arc::new(socket);

    let counters = Arc::new(ForwardCounters::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (drain_guard, drained_rx) = DrainGuard::new();
    let dial = Arc::new(dial);

    let driver_counters = Arc::clone(&counters);
    let driver_spawner = Arc::clone(&spawner);
    spawner.spawn(Box::pin(async move {
        run_udp_forwarder(
            config,
            local_addr,
            socket,
            clock,
            driver_spawner,
            dial,
            driver_counters,
            shutdown_rx,
            drain_guard,
        )
        .await;
    }));

    Ok(BoundForward::new(
        local_addr,
        counters,
        shutdown_tx,
        drained_rx,
    ))
}

#[cfg(feature = "udp-forward")]
fn try_reserve_atomic(counter: &AtomicUsize, limit: usize, bytes: usize) -> bool {
    if bytes == 0 {
        return true;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(bytes) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(feature = "udp-forward")]
struct ByteGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

#[cfg(feature = "udp-forward")]
impl Drop for ByteGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

#[cfg(feature = "udp-forward")]
struct BudgetedPacket {
    pkt: PacketBuf,
    _global_guard: ByteGuard,
    _flow_guard: ByteGuard,
}

#[cfg(feature = "udp-forward")]
enum EnqueueError {
    Full,
    Closed,
}

#[cfg(feature = "udp-forward")]
fn try_enqueue_packet(
    tx: &mpsc::Sender<BudgetedPacket>,
    payload: &[u8],
    flow_bytes: &Arc<AtomicUsize>,
    flow_byte_limit: usize,
    global_bytes: &Arc<AtomicUsize>,
    global_byte_limit: usize,
) -> Result<(), EnqueueError> {
    let permit = match tx.try_reserve() {
        Ok(permit) => permit,
        Err(mpsc::error::TrySendError::Full(())) => return Err(EnqueueError::Full),
        Err(mpsc::error::TrySendError::Closed(())) => return Err(EnqueueError::Closed),
    };

    let bytes = payload.len();
    if !try_reserve_atomic(flow_bytes, flow_byte_limit, bytes) {
        return Err(EnqueueError::Full);
    }
    let flow_guard = ByteGuard {
        counter: Arc::clone(flow_bytes),
        bytes,
    };

    if !try_reserve_atomic(global_bytes, global_byte_limit, bytes) {
        return Err(EnqueueError::Full);
    }
    let global_guard = ByteGuard {
        counter: Arc::clone(global_bytes),
        bytes,
    };

    let pkt = PacketBuf::from_payload(payload);
    permit.send(BudgetedPacket {
        pkt,
        _global_guard: global_guard,
        _flow_guard: flow_guard,
    });
    Ok(())
}

#[cfg(feature = "udp-forward")]
#[inline]
fn clamp_activity_ns(t: MonotonicTime) -> u64 {
    t.as_nanos().min(FLOW_EXPIRED_SENTINEL - 1)
}

#[cfg(feature = "udp-forward")]
#[inline]
fn record_activity(last_activity: &AtomicU64, now: MonotonicTime) -> bool {
    let sample = clamp_activity_ns(now);
    last_activity.fetch_max(sample, Ordering::AcqRel) != FLOW_EXPIRED_SENTINEL
}

#[cfg(feature = "udp-forward")]
fn try_mark_expired(last_activity: &AtomicU64, now: MonotonicTime, idle_timeout: Duration) -> bool {
    let observed = last_activity.load(Ordering::Acquire);
    if observed == FLOW_EXPIRED_SENTINEL {
        return true;
    }
    let last = MonotonicTime::from_nanos(observed);
    if now < last.saturating_add(idle_timeout) {
        return false;
    }
    last_activity
        .compare_exchange(
            observed,
            FLOW_EXPIRED_SENTINEL,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
}

#[cfg(feature = "udp-forward")]
struct CancelOnDrop(watch::Sender<bool>);

#[cfg(feature = "udp-forward")]
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[cfg(feature = "udp-forward")]
enum UdpEvent {
    DialFinished {
        client_addr: SocketAddr,
        flow_id: u64,
        result: Result<E2eDatagram, CoreError>,
    },
    FlowClosed {
        client_addr: SocketAddr,
        flow_id: u64,
    },
}

#[cfg(feature = "udp-forward")]
struct DialingFlow {
    flow_id: u64,
    tx: mpsc::Sender<BudgetedPacket>,
    rx: mpsc::Receiver<BudgetedPacket>,
    flow_bytes: Arc<AtomicUsize>,
    _cancel: CancelOnDrop,
}

#[cfg(feature = "udp-forward")]
struct ActiveFlow {
    flow_id: u64,
    session: E2eDatagram,
    tx: mpsc::Sender<BudgetedPacket>,
    _flow_bytes: Arc<AtomicUsize>,
    last_activity: Arc<AtomicU64>,
    cancel_tx: watch::Sender<bool>,
    _active_guard: ActiveFlowGuard,
}

#[cfg(feature = "udp-forward")]
impl Drop for ActiveFlow {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
        self.session.close();
    }
}

#[cfg(feature = "udp-forward")]
enum FlowEntry {
    Dialing(DialingFlow),
    Active(ActiveFlow),
}

#[cfg(feature = "udp-forward")]
#[allow(clippy::too_many_arguments)]
async fn run_udp_forwarder<F, Fut>(
    config: UdpForwardConfig,
    local_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    clock: Arc<dyn Clock>,
    spawner: Arc<dyn TaskSpawner>,
    dial: Arc<F>,
    counters: Arc<ForwardCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_guard: DrainGuard,
) where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eDatagram, CoreError>> + Send + 'static,
{
    let _driver_drain = drain_guard;
    let event_cap = config
        .max_flows
        .saturating_mul(2)
        .clamp(MIN_UDP_EVENT_CAP, MAX_UDP_EVENT_CAP);
    let (event_tx, mut event_rx) = mpsc::channel::<UdpEvent>(event_cap);

    let global_pending_bytes = Arc::new(AtomicUsize::new(0));
    let per_flow_byte_cap = config
        .per_flow_queue_cap
        .saturating_mul(config.max_datagram_bytes);

    let mut flows: HashMap<SocketAddr, FlowEntry> = HashMap::new();
    let mut next_flow_id: u64 = 1;
    let recv_buf_len = config
        .max_datagram_bytes
        .saturating_add(1)
        .min(MAX_UDP_RECV_BUF);
    let mut recv_buf = vec![0u8; recv_buf_len];

    loop {
        let next_deadline = next_idle_deadline(&flows, config.idle_timeout);
        let sleep_fut = async {
            match next_deadline {
                Some(deadline) => clock.sleep_until(deadline).await,
                None => core::future::pending::<()>().await,
            }
        };

        match race4_biased(
            wait_shutdown_signal(&mut shutdown_rx),
            sleep_fut,
            event_rx.recv(),
            socket.recv_from(&mut recv_buf),
        )
        .await
        {
            Either4::First(()) => break,
            Either4::Second(()) => {
                evict_idle_flows(&mut flows, clock.now(), config.idle_timeout);
            }
            Either4::Third(ev) => {
                let Some(ev) = ev else {
                    break;
                };
                match ev {
                    UdpEvent::DialFinished {
                        client_addr,
                        flow_id,
                        result,
                    } => {
                        handle_dial_finished(
                            client_addr,
                            flow_id,
                            result,
                            &mut flows,
                            &socket,
                            &clock,
                            &spawner,
                            &counters,
                            &event_tx,
                            &shutdown_rx,
                            &_driver_drain,
                        );
                    }
                    UdpEvent::FlowClosed {
                        client_addr,
                        flow_id,
                    } => {
                        let should_remove = matches!(
                            flows.get(&client_addr),
                            Some(FlowEntry::Active(active)) if active.flow_id == flow_id
                        );
                        if should_remove {
                            flows.remove(&client_addr);
                        }
                    }
                }
            }
            Either4::Fourth(recv_res) => {
                let (n, client_addr) = match recv_res {
                    Ok(pair) => pair,
                    Err(err) if is_msg_too_long(&err) => {
                        counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(err) => {
                        tracing::debug!(
                            listen_addr = %local_addr,
                            error_kind = ?err.kind(),
                            "local udp forwarder recv_from error"
                        );
                        continue;
                    }
                };

                if n > config.max_datagram_bytes {
                    counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let now = clock.now();
                let payload = &recv_buf[..n];

                if let Some(entry) = flows.get_mut(&client_addr) {
                    match entry {
                        FlowEntry::Dialing(dialing) => {
                            if try_enqueue_packet(
                                &dialing.tx,
                                payload,
                                &dialing.flow_bytes,
                                per_flow_byte_cap,
                                &global_pending_bytes,
                                config.max_pending_bytes_total,
                            )
                            .is_err()
                            {
                                counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        FlowEntry::Active(active) => {
                            if payload.len() > active.session.max_payload() {
                                counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if !record_activity(&active.last_activity, now) {
                                flows.remove(&client_addr);
                                continue;
                            }
                            match try_enqueue_packet(
                                &active.tx,
                                payload,
                                &active._flow_bytes,
                                per_flow_byte_cap,
                                &global_pending_bytes,
                                config.max_pending_bytes_total,
                            ) {
                                Ok(()) => {}
                                Err(EnqueueError::Full) => {
                                    counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(EnqueueError::Closed) => {
                                    flows.remove(&client_addr);
                                }
                            }
                        }
                    }
                    continue;
                }

                evict_idle_flows(&mut flows, now, config.idle_timeout);
                if flows.len() >= config.max_flows {
                    counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let (tx, rx) = mpsc::channel::<BudgetedPacket>(config.per_flow_queue_cap);
                let flow_bytes = Arc::new(AtomicUsize::new(0));
                if try_enqueue_packet(
                    &tx,
                    payload,
                    &flow_bytes,
                    per_flow_byte_cap,
                    &global_pending_bytes,
                    config.max_pending_bytes_total,
                )
                .is_err()
                {
                    counters.queue_drops_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let flow_id = next_flow_id;
                next_flow_id = next_flow_id.wrapping_add(1);
                if next_flow_id == 0 {
                    next_flow_id = 1;
                }

                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                flows.insert(
                    client_addr,
                    FlowEntry::Dialing(DialingFlow {
                        flow_id,
                        tx,
                        rx,
                        flow_bytes,
                        _cancel: CancelOnDrop(cancel_tx),
                    }),
                );

                let dial_fut = dial();
                let dial_clock = Arc::clone(&clock);
                let dial_deadline = now.saturating_add(config.dial_timeout);
                let dial_event_tx = event_tx.clone();
                let mut dial_shutdown_rx = shutdown_rx.clone();
                let dial_drain = _driver_drain.clone_guard();

                spawner.spawn(Box::pin(async move {
                    let _drain = dial_drain;
                    let result = match race4_biased(
                        wait_shutdown_signal(&mut dial_shutdown_rx),
                        wait_shutdown_signal(&mut cancel_rx),
                        dial_clock.sleep_until(dial_deadline),
                        dial_fut,
                    )
                    .await
                    {
                        Either4::First(()) | Either4::Second(()) => return,
                        Either4::Third(()) => Err(CoreError::Timeout),
                        Either4::Fourth(res) => res,
                    };
                    let _ = race3_biased(
                        wait_shutdown_signal(&mut dial_shutdown_rx),
                        wait_shutdown_signal(&mut cancel_rx),
                        dial_event_tx.send(UdpEvent::DialFinished {
                            client_addr,
                            flow_id,
                            result,
                        }),
                    )
                    .await;
                }));
            }
        }
    }

    flows.clear();
}

#[cfg(feature = "udp-forward")]
#[allow(clippy::too_many_arguments)]
fn handle_dial_finished(
    client_addr: SocketAddr,
    flow_id: u64,
    result: Result<E2eDatagram, CoreError>,
    flows: &mut HashMap<SocketAddr, FlowEntry>,
    socket: &Arc<UdpSocket>,
    clock: &Arc<dyn Clock>,
    spawner: &Arc<dyn TaskSpawner>,
    counters: &Arc<ForwardCounters>,
    event_tx: &mpsc::Sender<UdpEvent>,
    shutdown_rx: &watch::Receiver<bool>,
    drain_guard: &DrainGuard,
) {
    let matches_dialing = matches!(
        flows.get(&client_addr),
        Some(FlowEntry::Dialing(d)) if d.flow_id == flow_id
    );
    if !matches_dialing {
        if let Ok(session) = result {
            session.close();
        }
        return;
    }

    let Some(FlowEntry::Dialing(dialing)) = flows.remove(&client_addr) else {
        if let Ok(session) = result {
            session.close();
        }
        return;
    };

    let DialingFlow {
        flow_id: _,
        tx,
        mut rx,
        flow_bytes,
        _cancel,
    } = dialing;

    let session = match result {
        Ok(session) => session,
        Err(err) => {
            counters.dial_failures.fetch_add(1, Ordering::AcqRel);
            tracing::debug!(
                error = err.static_code(),
                "local udp forwarder remote dial failed"
            );
            return;
        }
    };

    let active_guard = ActiveFlowGuard::enter(Arc::clone(counters));
    let now = clock.now();
    let last_activity = Arc::new(AtomicU64::new(clamp_activity_ns(now)));
    let (cancel_tx, mut rx_cancel) = watch::channel(false);
    let mut tx_cancel = cancel_tx.subscribe();

    let tx_session = session.clone();
    let tx_counters = Arc::clone(counters);
    let tx_event_tx = event_tx.clone();
    let mut tx_shutdown = shutdown_rx.clone();
    let tx_drain = drain_guard.clone_guard();

    let rx_socket = Arc::clone(socket);
    let rx_session = session.clone();
    let rx_counters = Arc::clone(counters);
    let rx_clock = Arc::clone(clock);
    let rx_last_activity = Arc::clone(&last_activity);
    let rx_event_tx = event_tx.clone();
    let mut rx_shutdown = shutdown_rx.clone();
    let rx_drain = drain_guard.clone_guard();

    flows.insert(
        client_addr,
        FlowEntry::Active(ActiveFlow {
            flow_id,
            session,
            tx,
            _flow_bytes: flow_bytes,
            last_activity,
            cancel_tx,
            _active_guard: active_guard,
        }),
    );

    spawner.spawn(Box::pin(async move {
        let _drain = tx_drain;
        loop {
            let budgeted = match race3_biased(
                wait_shutdown_signal(&mut tx_shutdown),
                wait_shutdown_signal(&mut tx_cancel),
                rx.recv(),
            )
            .await
            {
                Either3::First(()) | Either3::Second(()) => return,
                Either3::Third(Some(item)) => item,
                Either3::Third(None) => return,
            };

            let BudgetedPacket {
                pkt,
                _global_guard,
                _flow_guard,
            } = budgeted;
            let len = pkt.len();
            if len > tx_session.max_payload() {
                tx_counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let send_res = match race3_biased(
                wait_shutdown_signal(&mut tx_shutdown),
                wait_shutdown_signal(&mut tx_cancel),
                tx_session.send_wait(pkt),
            )
            .await
            {
                Either3::First(()) | Either3::Second(()) => return,
                Either3::Third(res) => res,
            };

            match send_res {
                Ok(()) => {
                    tx_counters
                        .bytes_in
                        .fetch_add(len as u64, Ordering::Release);
                }
                Err(CoreError::MessageTooLarge(_)) => {
                    tx_counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }

        let _ = race3_biased(
            wait_shutdown_signal(&mut tx_shutdown),
            wait_shutdown_signal(&mut tx_cancel),
            tx_event_tx.send(UdpEvent::FlowClosed {
                client_addr,
                flow_id,
            }),
        )
        .await;
    }));

    spawner.spawn(Box::pin(async move {
        let _drain = rx_drain;
        loop {
            let pkt = match race3_biased(
                wait_shutdown_signal(&mut rx_shutdown),
                wait_shutdown_signal(&mut rx_cancel),
                rx_session.recv(),
            )
            .await
            {
                Either3::First(()) | Either3::Second(()) => return,
                Either3::Third(Ok(pkt)) => pkt,
                Either3::Third(Err(_)) => break,
            };

            if !record_activity(&rx_last_activity, rx_clock.now()) {
                return;
            }

            let send_res = match race3_biased(
                wait_shutdown_signal(&mut rx_shutdown),
                wait_shutdown_signal(&mut rx_cancel),
                rx_socket.send_to(pkt.payload(), client_addr),
            )
            .await
            {
                Either3::First(()) | Either3::Second(()) => return,
                Either3::Third(res) => res,
            };

            match send_res {
                Ok(n) => {
                    rx_counters.bytes_out.fetch_add(n as u64, Ordering::Release);
                }
                Err(err) => {
                    tracing::debug!(
                        error_kind = ?err.kind(),
                        "local udp forwarder send_to client error"
                    );
                }
            }
        }

        let _ = race3_biased(
            wait_shutdown_signal(&mut rx_shutdown),
            wait_shutdown_signal(&mut rx_cancel),
            rx_event_tx.send(UdpEvent::FlowClosed {
                client_addr,
                flow_id,
            }),
        )
        .await;
    }));
}

#[cfg(feature = "udp-forward")]
fn next_idle_deadline(
    flows: &HashMap<SocketAddr, FlowEntry>,
    idle_timeout: Duration,
) -> Option<MonotonicTime> {
    flows
        .values()
        .filter_map(|entry| match entry {
            FlowEntry::Active(active) => {
                let raw = active.last_activity.load(Ordering::Acquire);
                if raw == FLOW_EXPIRED_SENTINEL {
                    Some(MonotonicTime::from_nanos(0))
                } else {
                    let last = MonotonicTime::from_nanos(raw);
                    Some(last.saturating_add(idle_timeout))
                }
            }
            FlowEntry::Dialing(_) => None,
        })
        .min()
}

#[cfg(feature = "udp-forward")]
fn evict_idle_flows(
    flows: &mut HashMap<SocketAddr, FlowEntry>,
    now: MonotonicTime,
    idle_timeout: Duration,
) {
    flows.retain(|_addr, entry| match entry {
        FlowEntry::Active(active) => !try_mark_expired(&active.last_activity, now, idle_timeout),
        FlowEntry::Dialing(_) => true,
    });
}
