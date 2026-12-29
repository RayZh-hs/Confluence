//! `00-pure-core-minimal`: proves `confluence-core` is 100% self-sufficient with **zero**
//! `confluence-std-*` crates and **zero** `tokio` or external executor dependencies.
//!
//! Uses only `confluence-core` + `std` (with a tiny ~60-line single-threaded local executor and
//! in-process channel pair right inside this module).

use core::future::{Future, poll_fn, ready};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, StreamCarrier, StreamListener, StreamRead, StreamReadExt, StreamWrite,
    StreamWriteExt, TrySendError,
};
use confluence_core::constants::{DATAGRAM_MTU, STREAM_CHUNK};
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime, TaskSpawner};
use confluence_core::{CoreError, LinkId, Node, PacketBuf, ScopeInstance, ScopeKeypair};

// ---------------------------------------------------------------------------
// Minimal Pure-Std Clock + Local Executor (Zero External Crates)
// ---------------------------------------------------------------------------

struct StdClock {
    origin: Instant,
}

impl StdClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for StdClock {
    fn now(&self) -> MonotonicTime {
        let ns = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        MonotonicTime::from_nanos(ns)
    }

    fn sleep_until(&self, deadline: MonotonicTime) -> BoxFuture<'_, ()> {
        if deadline <= self.now() {
            return Box::pin(ready(()));
        }
        let target = self.origin + Duration::from_nanos(deadline.as_nanos());
        Box::pin(poll_fn(move |cx| {
            if Instant::now() >= target {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }))
    }
}

type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

struct LocalExecutor {
    queue: Arc<Mutex<VecDeque<BoxedTask>>>,
}

impl LocalExecutor {
    fn new() -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn block_on<T>(&self, fut: impl Future<Output = T>) -> T {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut main_fut = Box::pin(fut);

        loop {
            if let Poll::Ready(out) = main_fut.as_mut().poll(&mut cx) {
                return out;
            }
            let batch: Vec<_> = {
                let Ok(mut q) = self.queue.lock() else {
                    return loop {
                        if let Poll::Ready(out) = main_fut.as_mut().poll(&mut cx) {
                            break out;
                        }
                    };
                };
                q.drain(..).collect()
            };
            for mut task in batch {
                if task.as_mut().poll(&mut cx).is_pending()
                    && let Ok(mut q) = self.queue.lock()
                {
                    q.push_back(task);
                }
            }
            thread::yield_now();
        }
    }
}

impl TaskSpawner for LocalExecutor {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(task);
        }
    }
}

// ---------------------------------------------------------------------------
// Tiny In-Process Pure-Std Stream & Datagram Channels (Zero std-* Crates)
// ---------------------------------------------------------------------------

struct StreamBuf {
    data: VecDeque<u8>,
    closed: bool,
}

struct InMemStream {
    rx: Arc<Mutex<StreamBuf>>,
    tx: Arc<Mutex<StreamBuf>>,
}

struct InMemRead(Arc<Mutex<StreamBuf>>);
struct InMemWrite(Arc<Mutex<StreamBuf>>);

impl StreamRead for InMemRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let Ok(mut guard) = self.0.lock() else {
            return Poll::Ready(Err(CoreError::Closed));
        };
        if !guard.data.is_empty() {
            let n = buf.len().min(guard.data.len());
            for slot in buf.iter_mut().take(n) {
                if let Some(b) = guard.data.pop_front() {
                    *slot = b;
                }
            }
            return Poll::Ready(Ok(n));
        }
        if guard.closed {
            return Poll::Ready(Ok(0));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl StreamWrite for InMemWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let Ok(mut guard) = self.0.lock() else {
            return Poll::Ready(Err(CoreError::Closed));
        };
        if guard.closed {
            return Poll::Ready(Err(CoreError::Closed));
        }
        guard.data.extend(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Ok(mut guard) = self.0.lock() {
            guard.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl IntoStreamHalves for InMemStream {
    type Read = InMemRead;
    type Write = InMemWrite;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (InMemRead(self.rx), InMemWrite(self.tx))
    }
}

fn stream_pair() -> (InMemStream, InMemStream) {
    let ab = Arc::new(Mutex::new(StreamBuf {
        data: VecDeque::new(),
        closed: false,
    }));
    let ba = Arc::new(Mutex::new(StreamBuf {
        data: VecDeque::new(),
        closed: false,
    }));
    (
        InMemStream {
            rx: Arc::clone(&ba),
            tx: Arc::clone(&ab),
        },
        InMemStream { rx: ab, tx: ba },
    )
}

#[derive(Clone)]
struct InMemStreamBus {
    pending: Arc<Mutex<VecDeque<InMemStream>>>,
}

impl InMemStreamBus {
    fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(VecDeque::new())),
        }
    }
}

impl StreamCarrier for InMemStreamBus {
    type Stream = InMemStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let (a, b) = stream_pair();
        if let Ok(mut q) = self.pending.lock() {
            q.push_back(b);
        }
        Ok(a)
    }
}

impl StreamListener for InMemStreamBus {
    type Stream = InMemStream;

    fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_ {
        poll_fn(|cx| {
            if let Ok(mut q) = self.pending.lock()
                && let Some(s) = q.pop_front()
            {
                return Poll::Ready(Ok(s));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

struct InMemDgramLink {
    id: LinkId,
    rx: Arc<Mutex<VecDeque<PacketBuf>>>,
    tx: Arc<Mutex<VecDeque<PacketBuf>>>,
}

impl DatagramLink for InMemDgramLink {
    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(DATAGRAM_MTU, false)
    }

    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(Ok(()))
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if packet.len() > usize::from(DATAGRAM_MTU) {
            return Err(TrySendError::new(
                CoreError::MtuTooSmall(DATAGRAM_MTU),
                packet,
            ));
        }
        match self.tx.lock() {
            Ok(mut q) => {
                q.push_back(packet);
                Ok(())
            }
            Err(_) => Err(TrySendError::new(CoreError::Closed, packet)),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Ok(mut q) = self.rx.lock()
            && let Some(pkt) = q.pop_front()
        {
            return Poll::Ready(Ok(pkt));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn link_id(&self) -> LinkId {
        self.id
    }
}

fn dgram_link_pair() -> (Arc<InMemDgramLink>, Arc<InMemDgramLink>) {
    let ab = Arc::new(Mutex::new(VecDeque::new()));
    let ba = Arc::new(Mutex::new(VecDeque::new()));
    (
        Arc::new(InMemDgramLink {
            id: LinkId::allocate(),
            rx: Arc::clone(&ba),
            tx: Arc::clone(&ab),
        }),
        Arc::new(InMemDgramLink {
            id: LinkId::allocate(),
            rx: ab,
            tx: ba,
        }),
    )
}

#[derive(Clone)]
struct InMemDgramBus {
    pending: Arc<Mutex<VecDeque<Arc<InMemDgramLink>>>>,
}

impl InMemDgramBus {
    fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(VecDeque::new())),
        }
    }
}

impl DatagramCarrier for InMemDgramBus {
    type Link = Arc<InMemDgramLink>;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(DATAGRAM_MTU, false)
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        let (a, b) = dgram_link_pair();
        if let Ok(mut q) = self.pending.lock() {
            q.push_back(b);
        }
        Ok(a)
    }
}

impl DatagramListener for InMemDgramBus {
    type Link = Arc<InMemDgramLink>;

    fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_ {
        poll_fn(|cx| {
            if let Ok(mut q) = self.pending.lock()
                && let Some(l) = q.pop_front()
            {
                return Poll::Ready(Ok(l));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct PureEchoStream {
    spawner: Arc<dyn TaskSpawner>,
}

impl StreamEndpointHandler for PureEchoStream {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async {
            let (a, b) = stream_pair();
            let (mut r, mut w) = b.into_halves();
            self.spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 128];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        let _ = w.shutdown().await;
                        break;
                    }
                    if w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(BoxedStream::from_stream(a))
        })
    }
}

struct PureEchoDatagram {
    spawner: Arc<dyn TaskSpawner>,
}

impl DatagramEndpointHandler for PureEchoDatagram {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: confluence_core::channel::MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let (a, b) = dgram_link_pair();
            let task_b = Arc::clone(&b);
            self.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = task_b.recv().await {
                    if task_b.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(a as Arc<dyn DatagramLink>)
        })
    }
}

/// Runs end-to-end Stream + Datagram echo using **only** `confluence-core` and `std`!
pub fn run_pure_core_minimal() -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let exec = Arc::new(LocalExecutor::new());
    let runtime = Runtime::new(
        Arc::new(StdClock::new()),
        Arc::clone(&exec) as Arc<dyn TaskSpawner>,
    );

    let origin_kp = ScopeKeypair::generate();
    let dest_kp = ScopeKeypair::generate();
    let pair_psk = confluence_core::PresharedKey::generate();
    let dest = ScopeInstance::builder(dest_kp.clone(), runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_kp.public_key(), pair_psk.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let origin = ScopeInstance::builder(origin_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(dest_kp.public_key(), pair_psk),
        ))
        .build();
    let node = Node::builder(runtime.clone()).build();
    node.add_scope(Arc::clone(&dest))?;

    let stream_bus = InMemStreamBus::new();
    let dgram_bus = InMemDgramBus::new();
    origin.register_stream_carrier("mem-st", stream_bus.clone())?;
    origin.register_datagram_carrier("mem-dg", dgram_bus.clone())?;

    let _st_guard = dest.publish_stream_endpoint(
        "echo-st",
        Arc::new(PureEchoStream {
            spawner: Arc::clone(&runtime.spawner),
        }),
    )?;
    let _dg_guard = dest.publish_datagram_endpoint(
        "echo-dg",
        DATAGRAM_MTU,
        Arc::new(PureEchoDatagram {
            spawner: Arc::clone(&runtime.spawner),
        }),
    )?;

    let n_st = Arc::clone(&node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = n_st.serve_stream_listener(stream_bus).await;
    }));
    let n_dg = Arc::clone(&node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = n_dg.serve_datagram_listener(dgram_bus).await;
    }));

    exec.block_on(async {
        let mut st = origin
            .dial_stream_via(
                dest.public_key(),
                "echo-st",
                ExplicitPath::direct(1, "mem-st", b"dest".to_vec()),
            )
            .await?;
        st.write_all(b"pure-core-stream").await?;
        st.shutdown().await?;
        let mut st_out = Vec::new();
        let mut tmp = [0u8; 64];
        loop {
            let n = st.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            st_out.extend_from_slice(&tmp[..n]);
        }

        let dg = origin
            .dial_datagram_via(
                dest.public_key(),
                "echo-dg",
                DATAGRAM_MTU,
                ExplicitPath::direct(2, "mem-dg", b"dest".to_vec()),
            )
            .await?;
        dg.send_wait(PacketBuf::from_payload(b"pure-core-dgram"))
            .await?;
        let dg_out = dg.recv().await?.payload().to_vec();

        dg.close();
        origin.begin_shutdown();
        node.begin_shutdown_all();
        Ok((st_out, dg_out))
    })
}
