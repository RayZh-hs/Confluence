//! `SWAP-01` .. `SWAP-09` Replaceability Proof Suite + End-to-End Reference Example Verification.
//!
//! Proves mechanically that every `confluence-std-*` crate (including `std-util` and `std-host`)
//! is an unprivileged, independently replaceable outer component over `confluence-core`'s public
//! Seams 1–4.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::future::{Future, poll_fn};
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, Credential, CredentialProvider, CredentialRequest, Lease,
    SessionAuth,
};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, MtuWatch, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt,
    TrySendError,
};
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, StreamEndpointHandler, StreamTransitHandler,
};
use confluence_core::path::{ExplicitPath, HopSpec, PathOutcome, PathSource};
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::testing::{
    MemoryDatagramPair, MemoryStreamPair, TestRuntime, memory_datagram_channel,
    memory_stream_channel,
};
use confluence_core::{
    CoreError, LinkId, Node, PacketBuf, Plane, PublicKey, ScopeKeypair, TargetRef,
};

// ===========================================================================
// Shared Minimal Helpers for Swap Tests
// ===========================================================================

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct MemEchoStream {
    runtime: Runtime,
}
impl StreamEndpointHandler for MemEchoStream {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async {
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            self.runtime.spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 256];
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
            Ok(BoxedStream::from_stream(pair.a))
        })
    }
}

struct MemEchoDgram {
    runtime: Runtime,
}
impl DatagramEndpointHandler for MemEchoDgram {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let pair = MemoryDatagramPair::pair(1500);
            let b = Arc::new(pair.b);
            let b_task = Arc::clone(&b);
            self.runtime.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b_task.recv().await {
                    if b_task.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
        })
    }
}

fn spawn_mem_stream_listener<L: StreamListener>(
    node: Arc<Node>,
    listener: L,
    runtime: &Runtime,
) -> confluence_std_host::ListenerHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let s1 = Arc::clone(&stop);
    let s2 = Arc::clone(&stop);
    let st1 = Arc::clone(&stopped);
    let st2 = Arc::clone(&stopped);

    runtime.spawner.spawn(Box::pin(async move {
        while !s1.load(Ordering::Acquire) {
            match listener.accept().await {
                Ok(stream) => {
                    let _ = node.accept_stream(stream);
                }
                Err(_) => break,
            }
        }
        st1.store(true, Ordering::Release);
    }));

    confluence_std_host::ListenerHandle::from_callbacks(
        || {},
        move || s2.store(true, Ordering::Release),
        move || Box::pin(async {}),
        move || st2.load(Ordering::Acquire),
    )
}

// ===========================================================================
// SWAP-01: Replace `confluence-std-tokio` with `TestRuntime` (Zero Tokio)
// ===========================================================================

#[test]
fn swap_01_replace_std_tokio_with_test_runtime() {
    use confluence_std_host::{HostPlan, PublicationPlan};
    use confluence_std_policy::qos::{QosAuthorizer, QosLimits, RateLimit};
    use confluence_std_policy::static_auth::{
        PeerMatch, StaticAuthorizer, StaticCredentials, StaticRule, TargetMatch,
    };
    use confluence_std_routing::{RouteCandidate, StaticPathTable};
    use confluence_std_transport::{
        LinkKeypair, NoiseLinkConfig,
        PeerKeyPolicy, PmtuCarrier, PmtuConfig, PmtuListener,
    };

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();

    let (st_carrier, st_listener, _) = memory_stream_channel(16_384);
    let (dg_raw_carrier, dg_raw_listener, _) = memory_datagram_channel(1500);

    let dest_link_kp = LinkKeypair::generate();
    let dest_link_pk = dest_link_kp.public_key();
    let orig_link_kp = LinkKeypair::generate();

    let dg_carrier = PmtuCarrier::new(
        test_noise_dg_carrier(
            dg_raw_carrier,
            orig_link_kp,
            dest_link_pk,
            NoiseLinkConfig::default(),
            rt.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(false),
        rt.clone(),
    );
    let dg_listener = PmtuListener::new(
        test_noise_dg_listener(
            dg_raw_listener,
            dest_link_kp,
            PeerKeyPolicy::AllowAny,
            NoiseLinkConfig::default(),
            rt.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(false),
        rt.clone(),
    );

    let orig_kp = ScopeKeypair::generate();
    let orig_pk = orig_kp.public_key();
    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let cred = Credential::from_slice(b"swap-01-cred").unwrap();

    let plan = HostPlan::new(rt.clone());
    let cred_clone = cred.clone();
    plan.plugins()
        .register_authorizer("policy-qos", move |ctx| {
            let st_auth = Arc::new(StaticAuthorizer::new());
            st_auth
                .add_rule(
                    StaticRule::new(PeerMatch::Exact(orig_pk), TargetMatch::endpoint("st", None))
                        .with_credential(cred_clone.clone()),
                )
                .unwrap();
            st_auth
                .add_rule(
                    StaticRule::new(PeerMatch::Exact(orig_pk), TargetMatch::endpoint("dg", None))
                        .with_credential(cred_clone.clone()),
                )
                .unwrap();
            Ok(Arc::new(QosAuthorizer::new(
                st_auth,
                Arc::clone(&ctx.runtime.clock),
                QosLimits::new().with_byte_rate(RateLimit::new(10_000_000, 1_000_000)),
            )) as Arc<dyn Authorizer>)
        })
        .unwrap();

    plan.edges()
        .register_stream_endpoint("echo-st", |ctx| {
            Ok(Arc::new(MemEchoStream {
                runtime: ctx.runtime.clone(),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();
    plan.edges()
        .register_datagram_endpoint("echo-dg", |ctx| {
            Ok((
                DATAGRAM_MIN_MTU,
                Arc::new(MemEchoDgram {
                    runtime: ctx.runtime.clone(),
                }) as Arc<dyn DatagramEndpointHandler>,
            ))
        })
        .unwrap();

    let st_listener = Arc::new(st_listener);
    plan.carriers()
        .register_stream_listener("mem-st-in", move |node, _demux, r| {
            let l = Arc::clone(&st_listener);
            async move { Ok(spawn_mem_stream_listener(node, l, &r)) }
        })
        .unwrap();
    plan.carriers()
        .register_datagram_listener("mem-dg-in", move |node, _demux, r| {
            let l = dg_listener.clone();
            async move {
                Ok(confluence_std_host::spawn_tracked_datagram_listener(
                    &node,
                    l,
                    &r,
                    Duration::from_secs(10),
                ))
            }
        })
        .unwrap();

    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("dest", dest_kp)
                    .with_authorizer("policy-qos")
                    .with_publication(PublicationPlan::StreamEndpoint {
                        name: "st".into(),
                        factory: "echo-st".into(),
                    })
                    .with_publication(PublicationPlan::DatagramEndpoint {
                        name: "dg".into(),
                        factory: "echo-dg".into(),
                    }),
            )
            .add_stream_listener("mem-st-in")
            .add_datagram_listener("mem-dg-in")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    let table = Arc::new(StaticPathTable::new());
    table
        .set_candidates(
            dest_pk,
            Some("st".into()),
            Plane::Stream,
            vec![RouteCandidate::new(ExplicitPath::direct(
                1,
                "mem-st",
                b"dest".to_vec(),
            ))],
        )
        .unwrap();
    table
        .set_candidates(
            dest_pk,
            Some("dg".into()),
            Plane::Datagram,
            vec![RouteCandidate::new(ExplicitPath::direct(
                2,
                "mem-dg",
                b"dest".to_vec(),
            ))],
        )
        .unwrap();

    let creds = StaticCredentials::new();
    creds.set_default(dest_pk, cred).unwrap();
    let origin = confluence_core::testing::test_scope_builder(orig_kp, rt)
        .with_credentials(Arc::new(creds))
        .with_path_source(table)
        .build();
    origin
        .register_stream_carrier("mem-st", st_carrier)
        .unwrap();
    origin
        .register_datagram_carrier("mem-dg", dg_carrier)
        .unwrap();

    let out = tr.spawner.try_block_on(async {
        let mut st = origin.dial_stream(dest_pk, "st").await.unwrap();
        st.write_all(b"swap01-stream").await.unwrap();
        st.shutdown().await.unwrap();
        let mut sbuf = [0u8; 13];
        st.read_exact(&mut sbuf).await.unwrap();

        let dg = origin
            .dial_datagram(dest_pk, "dg", DATAGRAM_MIN_MTU)
            .await
            .unwrap();
        dg.send_wait(PacketBuf::from_payload(b"swap01-dgram"))
            .await
            .unwrap();
        let dbuf = dg.recv().await.unwrap().payload().to_vec();
        dg.close();
        (sbuf.to_vec(), dbuf)
    });
    let (sbuf, dbuf) = out.unwrap();
    assert_eq!(&sbuf, b"swap01-stream");
    assert_eq!(&dbuf, b"swap01-dgram");

    origin.begin_shutdown();
    let report = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(2)))
        .unwrap();
    assert!(report.drained);
}

// ===========================================================================
// SWAP-02: Replace `confluence-std-net` with Custom `ByteRingPipe` / Queue Carrier
// ===========================================================================

#[test]
fn swap_02_replace_std_net_with_custom_byte_ring_and_memory_carrier() {
    use confluence_std_host::{HostPlan, PublicationPlan};
    use confluence_std_transport::{
        LinkKeypair, NoiseLinkConfig,
        PeerKeyPolicy, PmtuCarrier, PmtuConfig, PmtuListener,
    };
    use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe, PipeStream};

    struct RingQueue<T> {
        items: VecDeque<T>,
        waker: Option<core::task::Waker>,
    }

    #[derive(Clone)]
    struct CustomRingStreamCarrier {
        tx: Arc<Mutex<RingQueue<PipeStream>>>,
    }
    #[derive(Clone)]
    struct CustomRingStreamListener {
        rx: Arc<Mutex<RingQueue<PipeStream>>>,
    }
    impl StreamCarrier for CustomRingStreamCarrier {
        type Stream = PipeStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (a, b) = ByteRingPipe::pair(16_384);
            let wake = {
                let mut g = self.tx.lock().unwrap();
                g.items.push_back(b);
                g.waker.take()
            };
            if let Some(w) = wake {
                w.wake();
            }
            Ok(a)
        }
    }
    impl StreamListener for CustomRingStreamListener {
        type Stream = PipeStream;
        fn accept(&self) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + '_ {
            poll_fn(|cx| {
                let mut g = self.rx.lock().unwrap();
                if let Some(s) = g.items.pop_front() {
                    return Poll::Ready(Ok(s));
                }
                g.waker = Some(cx.waker().clone());
                Poll::Pending
            })
        }
    }

    struct CustomQueueLink {
        id: LinkId,
        mtu: u16,
        tx: Arc<BoundedPacketQueue>,
        rx: Arc<BoundedPacketQueue>,
    }
    impl DatagramLink for CustomQueueLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(self.mtu, false)
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.tx.poll_push_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            self.tx.try_push(packet)
        }
        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            self.rx.poll_pop(cx)
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }
    #[derive(Clone)]
    struct CustomQueueDgramCarrier {
        pending: Arc<Mutex<RingQueue<Arc<CustomQueueLink>>>>,
    }
    #[derive(Clone)]
    struct CustomQueueDgramListener {
        pending: Arc<Mutex<RingQueue<Arc<CustomQueueLink>>>>,
    }
    impl DatagramCarrier for CustomQueueDgramCarrier {
        type Link = Arc<CustomQueueLink>;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1472, false)
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            let q1 = Arc::new(BoundedPacketQueue::new(32));
            let q2 = Arc::new(BoundedPacketQueue::new(32));
            let a = Arc::new(CustomQueueLink {
                id: LinkId::allocate(),
                mtu: 1472,
                tx: Arc::clone(&q1),
                rx: Arc::clone(&q2),
            });
            let b = Arc::new(CustomQueueLink {
                id: LinkId::allocate(),
                mtu: 1472,
                tx: q2,
                rx: q1,
            });
            let wake = {
                let mut g = self.pending.lock().unwrap();
                g.items.push_back(b);
                g.waker.take()
            };
            if let Some(w) = wake {
                w.wake();
            }
            Ok(a)
        }
    }
    impl DatagramListener for CustomQueueDgramListener {
        type Link = Arc<CustomQueueLink>;
        fn accept_link(&self) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + '_ {
            poll_fn(|cx| {
                let mut g = self.pending.lock().unwrap();
                if let Some(l) = g.items.pop_front() {
                    return Poll::Ready(Ok(l));
                }
                g.waker = Some(cx.waker().clone());
                Poll::Pending
            })
        }
    }

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();

    let st_q = Arc::new(Mutex::new(RingQueue {
        items: VecDeque::new(),
        waker: None,
    }));
    let st_carrier = CustomRingStreamCarrier {
        tx: Arc::clone(&st_q),
    };
    let st_listener = CustomRingStreamListener { rx: st_q };

    let dg_q = Arc::new(Mutex::new(RingQueue {
        items: VecDeque::new(),
        waker: None,
    }));
    let dg_raw_carrier = CustomQueueDgramCarrier {
        pending: Arc::clone(&dg_q),
    };
    let dg_raw_listener = CustomQueueDgramListener { pending: dg_q };

    let dest_link_kp = LinkKeypair::generate();
    let dest_link_pk = dest_link_kp.public_key();
    let dg_carrier = PmtuCarrier::new(
        test_noise_dg_carrier(
            dg_raw_carrier,
            LinkKeypair::generate(),
            dest_link_pk,
            NoiseLinkConfig::default(),
            rt.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(false),
        rt.clone(),
    );
    let dg_listener = PmtuListener::new(
        test_noise_dg_listener(
            dg_raw_listener,
            dest_link_kp,
            PeerKeyPolicy::AllowAny,
            NoiseLinkConfig::default(),
            rt.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(false),
        rt.clone(),
    );

    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("allow", |_| Ok(Arc::new(AllowAll) as Arc<dyn Authorizer>))
        .unwrap();
    plan.edges()
        .register_stream_endpoint("st", |ctx| {
            Ok(Arc::new(MemEchoStream {
                runtime: ctx.runtime.clone(),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();
    plan.edges()
        .register_datagram_endpoint("dg", |ctx| {
            Ok((
                DATAGRAM_MIN_MTU,
                Arc::new(MemEchoDgram {
                    runtime: ctx.runtime.clone(),
                }) as Arc<dyn DatagramEndpointHandler>,
            ))
        })
        .unwrap();
    plan.carriers()
        .register_stream_listener("ring-in", move |node, _d, r| {
            let l = st_listener.clone();
            async move { Ok(spawn_mem_stream_listener(node, l, &r)) }
        })
        .unwrap();
    plan.carriers()
        .register_datagram_listener("pmtu-noise-in", move |node, _d, r| {
            let l = dg_listener.clone();
            async move {
                Ok(confluence_std_host::spawn_tracked_datagram_listener(
                    &node,
                    l,
                    &r,
                    Duration::from_secs(10),
                ))
            }
        })
        .unwrap();

    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("dest", dest_kp)
                    .with_authorizer("allow")
                    .with_publication(PublicationPlan::StreamEndpoint {
                        name: "echo-st".into(),
                        factory: "st".into(),
                    })
                    .with_publication(PublicationPlan::DatagramEndpoint {
                        name: "echo-dg".into(),
                        factory: "dg".into(),
                    }),
            )
            .add_stream_listener("ring-in")
            .add_datagram_listener("pmtu-noise-in")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
    origin.register_stream_carrier("ring", st_carrier).unwrap();
    origin
        .register_datagram_carrier("pmtu-noise", dg_carrier)
        .unwrap();

    let (sbuf, dbuf) = tr
        .spawner
        .try_block_on(async {
            let mut st = origin
                .dial_stream_via(
                    dest_pk,
                    "echo-st",
                    ExplicitPath::direct(1, "ring", b"b".to_vec()),
                )
                .await
                .unwrap();
            st.write_all(b"swap02-ring").await.unwrap();
            st.shutdown().await.unwrap();
            let mut sbuf = [0u8; 11];
            st.read_exact(&mut sbuf).await.unwrap();

            let dg = origin
                .dial_datagram_via(
                    dest_pk,
                    "echo-dg",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(2, "pmtu-noise", b"b".to_vec()),
                )
                .await
                .unwrap();
            dg.send_wait(PacketBuf::from_payload(b"swap02-dgram"))
                .await
                .unwrap();
            let dbuf = dg.recv().await.unwrap().payload().to_vec();
            dg.close();
            (sbuf.to_vec(), dbuf)
        })
        .unwrap();
    assert_eq!(&sbuf, b"swap02-ring");
    assert_eq!(&dbuf, b"swap02-dgram");

    origin.begin_shutdown();
    let _ = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(1)))
        .unwrap();
}

// ===========================================================================
// SWAP-03: Replace `confluence-std-transport` with Inline 30-line XOR Wrapper
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swap_03_replace_std_transport_with_custom_xor_link_wrapper() {
    use confluence_std_host::{HostPlan, ListenerHandle, PublicationPlan};
    use confluence_std_net::{UdpConfig, UdpSocketMux};
    use confluence_std_tokio::tokio_runtime;

    const XOR_OVERHEAD: u16 = 8;
    const XOR_TAG: [u8; 8] = *b"XORWRAP1";

    struct XorLink<L> {
        inner: L,
    }
    impl<L: DatagramLink> DatagramLink for XorLink<L> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps().with_overhead(XOR_OVERHEAD)
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
            if packet.prepend_header(&XOR_TAG).is_err() {
                return Err(TrySendError::new(CoreError::InvalidParameter, packet));
            }
            for b in packet.payload_mut()[XOR_TAG.len()..].iter_mut() {
                *b ^= 0x5A;
            }
            match self.inner.try_send(packet) {
                Ok(()) => Ok(()),
                Err(TrySendError { error, mut packet }) => {
                    let _ = packet.strip_header(XOR_TAG.len());
                    for b in packet.payload_mut().iter_mut() {
                        *b ^= 0x5A;
                    }
                    let mapped = match error {
                        CoreError::MtuTooSmall(m) => {
                            CoreError::MtuTooSmall(m.saturating_sub(XOR_OVERHEAD))
                        }
                        other => other,
                    };
                    Err(TrySendError::new(mapped, packet))
                }
            }
        }
        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            match self.inner.poll_recv(cx) {
                Poll::Ready(Ok(mut pkt)) => {
                    if pkt.len() < XOR_TAG.len() || pkt.payload()[..XOR_TAG.len()] != XOR_TAG {
                        return Poll::Ready(Err(CoreError::Malformed));
                    }
                    let _ = pkt.strip_header(XOR_TAG.len());
                    for b in pkt.payload_mut().iter_mut() {
                        *b ^= 0x5A;
                    }
                    Poll::Ready(Ok(pkt))
                }
                other => other,
            }
        }
        fn source_tag(&self) -> [u8; 16] {
            self.inner.source_tag()
        }
        fn link_id(&self) -> LinkId {
            self.inner.link_id()
        }
    }

    #[derive(Clone)]
    struct XorCarrier<C>(C);
    impl<C: DatagramCarrier> DatagramCarrier for XorCarrier<C> {
        type Link = XorLink<C::Link>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps().with_overhead(XOR_OVERHEAD)
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(XorLink {
                inner: self.0.open_link(locator).await?,
            })
        }
    }
    struct XorListener<L>(L);
    impl<L: DatagramListener> DatagramListener for XorListener<L> {
        type Link = XorLink<L::Link>;
        async fn accept_link(&self) -> Result<Self::Link, CoreError> {
            Ok(XorLink {
                inner: self.0.accept_link().await?,
            })
        }
    }

    // Verify TrySendError rollback restores exact payload(), headroom(), tailroom()!
    let (mem_c, _mem_l, _) = memory_datagram_channel(100);
    let mem_link = mem_c.open_link(b"x").await.unwrap();
    let wrapped = XorLink { inner: mem_link };
    let pkt_in = PacketBuf::from_payload(b"rollback-me");
    let orig_h = pkt_in.headroom();
    let orig_t = pkt_in.tailroom();
    // Fill queue (cap = 256) then trigger WouldBlock rollback on 257th send.
    for _ in 0..256 {
        wrapped.try_send(PacketBuf::from_payload(b"fill")).unwrap();
    }
    let err = wrapped.try_send(pkt_in).unwrap_err();
    assert_eq!(err.error, CoreError::WouldBlock);
    assert_eq!(err.packet.payload(), b"rollback-me");
    assert_eq!(err.packet.headroom(), orig_h);
    assert_eq!(err.packet.tailroom(), orig_t);

    // Full E2E over std-net UdpSocketMux wrapped in XorCarrier/XorListener + std-host!
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let dest_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
        |wire| wire.starts_with(&XOR_TAG),
    )
    .await
    .unwrap();
    let dest_addr = dest_udp.local_addr();
    let xor_listener = XorListener(dest_udp.clone());

    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("allow", |_| Ok(Arc::new(AllowAll) as Arc<dyn Authorizer>))
        .unwrap();
    plan.edges()
        .register_datagram_endpoint("echo", |ctx| {
            Ok((
                DATAGRAM_MIN_MTU,
                Arc::new(MemEchoDgram {
                    runtime: ctx.runtime.clone(),
                }) as Arc<dyn DatagramEndpointHandler>,
            ))
        })
        .unwrap();
    plan.carriers()
        .register_datagram_listener("xor-udp", move |node, _d, r| {
            let l = XorListener(xor_listener.0.clone());
            let u = dest_udp.clone();
            async move {
                let tracked = confluence_std_host::spawn_tracked_datagram_listener(
                    &node,
                    l,
                    &r,
                    Duration::from_secs(10),
                );
                let t_acc = tracked.clone();
                let t_stop = tracked.clone();
                let t_wait = tracked.clone();
                let t_is = tracked;
                Ok(ListenerHandle::from_callbacks(
                    move || t_acc.stop_accepting(),
                    move || {
                        t_stop.stop();
                        u.shutdown();
                    },
                    move || {
                        let t = t_wait.clone();
                        Box::pin(async move { t.wait_stopped().await })
                    },
                    move || t_is.is_stop_requested(),
                ))
            }
        })
        .unwrap();

    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let host = plan
        .add_scope(
            test_scope_plan("dest", dest_kp)
                .with_authorizer("allow")
                .with_publication(PublicationPlan::DatagramEndpoint {
                    name: "echo".into(),
                    factory: "echo".into(),
                }),
        )
        .add_datagram_listener("xor-udp")
        .prepare()
        .unwrap()
        .start()
        .await
        .unwrap();

    let orig_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
        |_| false,
    )
    .await
    .unwrap();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
    origin
        .register_datagram_carrier("xor-udp", XorCarrier(orig_udp.clone()))
        .unwrap();

    let dg = origin
        .dial_datagram_via(
            dest_pk,
            "echo",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(1, "xor-udp", dest_addr.to_string().into_bytes()),
        )
        .await
        .unwrap();
    dg.send_wait(PacketBuf::from_payload(b"swap03-xor"))
        .await
        .unwrap();
    assert_eq!(dg.recv().await.unwrap().payload(), b"swap03-xor");

    dg.close();
    origin.begin_shutdown();
    let _ = host.shutdown(Duration::from_secs(1)).await;
    orig_udp.shutdown();
}

// ===========================================================================
// SWAP-04: Replace `confluence-std-policy` with Mock OIDC Authorizer + Claims
// ===========================================================================

#[test]
fn swap_04_replace_std_policy_with_mock_oidc_authorizer() {
    use confluence_std_edge::{
        NestedIngressTarget, NestedOverlayConfig, NestedOverlayEndpoint, NestedStreamCarrier,
        stream_dialer,
    };
    use confluence_std_host::{HostPlan, PublicationPlan};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct OidcRole {
        role: String,
    }

    struct MockOidcAuthorizer {
        expected_jwt: String,
        role: String,
    }
    impl Authorizer for MockOidcAuthorizer {
        fn authorize<'a>(
            &'a self,
            req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async move {
                if req.credential == self.expected_jwt.as_bytes() {
                    Ok(Lease::new(Duration::from_secs(60)).with_context(OidcRole {
                        role: self.role.clone(),
                    }))
                } else {
                    Err(AuthDenied::Denied)
                }
            })
        }
    }

    struct MockOidcCreds(Credential);
    impl CredentialProvider for MockOidcCreds {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();
    let (st_carrier, st_listener, _) = memory_stream_channel(16_384);

    // Inner target scope behind std-edge NestedOverlayEndpoint enforcing OidcRole via SessionPolicyHook!
    let inner_node = Node::builder(rt.clone()).build();
    let inner_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let inner_pk = inner_scope.public_key();
    inner_node.add_scope(Arc::clone(&inner_scope)).unwrap();
    let _inner_guard = inner_scope
        .publish_stream_endpoint(
            "echo",
            Arc::new(MemEchoStream {
                runtime: rt.clone(),
            }),
        )
        .unwrap();

    // Outer host uses MockOidcAuthorizer + std-edge SessionPolicyHook checking OidcRole!
    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("oidc", |_ctx| {
            Ok(Arc::new(MockOidcAuthorizer {
                expected_jwt: "jwt.admin.token".into(),
                role: "admin".into(),
            }) as Arc<dyn Authorizer>)
        })
        .unwrap();
    let inner_node_edge = Arc::clone(&inner_node);
    plan.edges()
        .register_stream_endpoint("nested-oidc", move |ctx| {
            let ep = NestedOverlayEndpoint::new(
                NestedIngressTarget::node(&inner_node_edge),
                Arc::clone(&ctx.runtime.spawner),
                NestedOverlayConfig::default(),
            )
            .with_policy_fn(|auth| {
                let role = auth.context::<OidcRole>().ok_or(CoreError::Denied)?;
                if role.role == "admin" {
                    Ok(())
                } else {
                    Err(CoreError::Denied)
                }
            });
            Ok(Arc::new(ep) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();
    let st_listener = Arc::new(st_listener);
    plan.carriers()
        .register_stream_listener("mem-in", move |node, _d, r| {
            let l = Arc::clone(&st_listener);
            async move { Ok(spawn_mem_stream_listener(node, l, &r)) }
        })
        .unwrap();

    let outer_kp = ScopeKeypair::generate();
    let outer_pk = outer_kp.public_key();
    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("outer", outer_kp)
                    .with_authorizer("oidc")
                    .with_publication(PublicationPlan::StreamEndpoint {
                        name: "tunnel".into(),
                        factory: "nested-oidc".into(),
                    }),
            )
            .add_stream_listener("mem-in")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    // Unauthorized token fails closed with CoreError::Denied.
    let bad_origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_credentials(Arc::new(MockOidcCreds(
            Credential::from_slice(b"jwt.guest.token").unwrap(),
        )))
        .build();
    bad_origin
        .register_stream_carrier("mem", st_carrier.clone())
        .unwrap();
    let denied = tr
        .spawner
        .try_block_on(bad_origin.dial_stream_via(
            outer_pk,
            "tunnel",
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap();
    assert!(matches!(denied, Err(CoreError::Denied)));

    // Authorized OIDC token passes through NestedOverlayEndpoint into inner Scope!
    let good_outer = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_credentials(Arc::new(MockOidcCreds(
            Credential::from_slice(b"jwt.admin.token").unwrap(),
        )))
        .build();
    good_outer
        .register_stream_carrier("mem", st_carrier)
        .unwrap();

    let inner_origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
    inner_origin
        .register_stream_carrier(
            "nested",
            NestedStreamCarrier::fixed(
                stream_dialer(move |_peer, _ep| {
                    let s = Arc::clone(&good_outer);
                    async move {
                        s.dial_stream_via(
                            outer_pk,
                            "tunnel",
                            ExplicitPath::direct(2, "mem", b"b".to_vec()),
                        )
                        .await
                    }
                }),
                outer_pk,
                "tunnel",
            ),
        )
        .unwrap();

    let out = tr
        .spawner
        .try_block_on(async {
            let mut st = inner_origin
                .dial_stream_via(
                    inner_pk,
                    "echo",
                    ExplicitPath::direct(3, "nested", b"x".to_vec()),
                )
                .await
                .unwrap();
            st.write_all(b"swap04-oidc-ok").await.unwrap();
            st.shutdown().await.unwrap();
            let mut out = [0u8; 14];
            st.read_exact(&mut out).await.unwrap();
            out
        })
        .unwrap();
    assert_eq!(&out, b"swap04-oidc-ok");

    inner_origin.begin_shutdown();
    inner_node.begin_shutdown_all();
    let _ = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(1)))
        .unwrap();
}

// ===========================================================================
// SWAP-05: Replace `confluence-std-routing` with Custom Inline `PathSource`
// ===========================================================================

#[test]
fn swap_05_replace_std_routing_with_custom_single_hop_router() {
    struct SingleHopRouter {
        hop_pk: PublicKey,
        hop_locator: Vec<u8>,
        transit: String,
        outcomes: Mutex<Vec<(u64, String)>>,
    }

    impl PathSource for SingleHopRouter {
        fn resolve_path<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.resolve_path_with_min_mtu(peer, endpoint, plane, 0)
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            Box::pin(async move {
                if min_mtu > 1500 {
                    return Err(CoreError::MtuTooSmall(1500));
                }
                Ok(ExplicitPath::direct(77, "mem", self.hop_locator.clone())
                    .with_hops(vec![HopSpec::new(self.hop_pk, self.transit.clone())]))
            })
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes
                .lock()
                .unwrap()
                .push((path_id, format!("{outcome:?}")));
        }
    }

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();
    let (h0_c, h0_l, _) = memory_stream_channel(16_384);
    let (b_c, b_l, _) = memory_stream_channel(16_384);

    let b_node = Node::builder(rt.clone()).build();
    let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let b_pk = b_scope.public_key();
    b_node.add_scope(Arc::clone(&b_scope)).unwrap();
    let _bg = b_scope
        .publish_stream_endpoint(
            "echo",
            Arc::new(MemEchoStream {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    let _hl_b = spawn_mem_stream_listener(Arc::clone(&b_node), b_l, &rt);

    let h0_node = Node::builder(rt.clone()).build();
    let h0_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let h0_pk = h0_scope.public_key();
    h0_node.add_scope(Arc::clone(&h0_scope)).unwrap();
    let _hg = h0_scope
        .publish_stream_transit(
            "to-b",
            Arc::new(confluence_core::StaticTransit::new(
                Arc::new(b_c),
                b"b".to_vec(),
            )),
        )
        .unwrap();
    let _hl_h0 = spawn_mem_stream_listener(Arc::clone(&h0_node), h0_l, &rt);

    let router = Arc::new(SingleHopRouter {
        hop_pk: h0_pk,
        hop_locator: b"h0".to_vec(),
        transit: "to-b".into(),
        outcomes: Mutex::new(Vec::new()),
    });
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt)
        .with_path_source(Arc::clone(&router) as Arc<dyn PathSource>)
        .build();
    origin.register_stream_carrier("mem", h0_c).unwrap();

    let out = tr
        .spawner
        .try_block_on(async {
            let mut st = origin.dial_stream(b_pk, "echo").await.unwrap();
            st.write_all(b"swap05-router").await.unwrap();
            st.shutdown().await.unwrap();
            let mut out = [0u8; 13];
            st.read_exact(&mut out).await.unwrap();
            out
        })
        .unwrap();
    assert_eq!(&out, b"swap05-router");
    assert!(!router.outcomes.lock().unwrap().is_empty());

    origin.begin_shutdown();
    h0_node.begin_shutdown_all();
    b_node.begin_shutdown_all();
}

// ===========================================================================
// SWAP-06: Replace `confluence-std-relay` with Custom Third-Party Prefix Transit
// ===========================================================================

#[test]
fn swap_06_replace_std_relay_with_custom_prefix_transit_and_revoker() {
    use confluence_std_host::{HostPlan, PublicationPlan};

    struct CustomPrefixTransit {
        targets: Arc<Mutex<Vec<String>>>,
    }

    impl StreamTransitHandler for CustomPrefixTransit {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        fn open<'a>(
            &'a self,
            target: &'a str,
            _auth: SessionAuth,
        ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(16_384);
                self.targets.lock().unwrap().push(target.to_owned());
                Ok(BoxedStream::from_stream(pair.b))
            })
        }
    }

    struct CustomDgramPrefixTransit {
        dgram_carrier: confluence_core::testing::MemoryDatagramCarrier,
    }
    impl DatagramTransitHandler for CustomDgramPrefixTransit {
        fn caps(&self) -> ChannelCaps {
            self.dgram_carrier.caps()
        }
        fn open<'a>(
            &'a self,
            target: &'a str,
            _auth: SessionAuth,
        ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async move {
                let l = self.dgram_carrier.open_link(target.as_bytes()).await?;
                Ok(Arc::new(l) as Arc<dyn DatagramLink>)
            })
        }
    }

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();

    let (r_st_c, r_st_l, _) = memory_stream_channel(16_384);
    let (r_dg_c, r_dg_l, _) = memory_datagram_channel(1500);
    let (b_dg_c, b_dg_l, _) = memory_datagram_channel(1500);

    // Destination B
    let b_node = Node::builder(rt.clone()).build();
    let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let b_pk = b_scope.public_key();
    b_node.add_scope(Arc::clone(&b_scope)).unwrap();
    let _bg = b_scope
        .publish_datagram_endpoint(
            "echo-dg",
            DATAGRAM_MIN_MTU,
            Arc::new(MemEchoDgram {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    let _bl = confluence_std_host::spawn_tracked_datagram_listener(
        &b_node,
        b_dg_l,
        &rt,
        Duration::from_secs(10),
    );

    // Custom Relay Node hosted in std-host with ZERO confluence-std-relay dependency!
    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("allow", |_| Ok(Arc::new(AllowAll) as Arc<dyn Authorizer>))
        .unwrap();
    let targets_log = Arc::new(Mutex::new(Vec::new()));
    let tl = Arc::clone(&targets_log);
    plan.edges()
        .register_stream_transit("custom-st", move |_| {
            Ok(Arc::new(CustomPrefixTransit {
                targets: Arc::clone(&tl),
            }) as Arc<dyn StreamTransitHandler>)
        })
        .unwrap();
    plan.edges()
        .register_datagram_transit("custom-dg", move |_| {
            Ok(Arc::new(CustomDgramPrefixTransit {
                dgram_carrier: b_dg_c.clone(),
            }) as Arc<dyn DatagramTransitHandler>)
        })
        .unwrap();
    let r_st_l = Arc::new(r_st_l);
    plan.carriers()
        .register_stream_listener("st-in", move |node, _d, r| {
            let l = Arc::clone(&r_st_l);
            async move { Ok(spawn_mem_stream_listener(node, l, &r)) }
        })
        .unwrap();
    let r_dg_l = Arc::new(r_dg_l);
    plan.carriers()
        .register_datagram_listener("dg-in", move |node, _d, r| {
            let l = Arc::clone(&r_dg_l);
            async move {
                Ok(confluence_std_host::spawn_tracked_datagram_listener(
                    &node,
                    l,
                    &r,
                    Duration::from_secs(10),
                ))
            }
        })
        .unwrap();

    let relay_kp = ScopeKeypair::generate();
    let relay_pk = relay_kp.public_key();
    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("custom-relay", relay_kp)
                    .with_authorizer("allow")
                    .with_publication(PublicationPlan::StreamTransitPrefix {
                        prefix: "custom-relay/".into(),
                        factory: "custom-st".into(),
                    })
                    .with_publication(PublicationPlan::DatagramTransitPrefix {
                        prefix: "custom-relay/".into(),
                        factory: "custom-dg".into(),
                    }),
            )
            .add_stream_listener("st-in")
            .add_datagram_listener("dg-in")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
    origin.register_stream_carrier("mem-st", r_st_c).unwrap();
    origin.register_datagram_carrier("mem-dg", r_dg_c).unwrap();

    let dg = tr
        .spawner
        .try_block_on(async {
            let dg = origin
                .dial_datagram_via(
                    b_pk,
                    "echo-dg",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(1, "mem-dg", b"r".to_vec())
                        .with_hops(vec![HopSpec::new(relay_pk, "custom-relay/bob")]),
                )
                .await
                .unwrap();
            dg.send_wait(PacketBuf::from_payload(b"swap06-custom-relay"))
                .await
                .unwrap();
            assert_eq!(dg.recv().await.unwrap().payload(), b"swap06-custom-relay");
            dg
        })
        .unwrap();

    // Verify TransitRevoker::revoke_target through HostRuntime's PublicationInventory!
    let relay_kid = host.scope_kid("custom-relay").unwrap();
    let revoked = host
        .publication_inventory()
        .revoke_transit_target(relay_kid, "custom-relay/bob")
        .unwrap();
    assert!(revoked >= 1);
    let err = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap_err();
    assert!(
        matches!(err, CoreError::HopRejected { index: 0, ref reason } if **reason == CoreError::Revoked),
        "expected HopRejected(Revoked), got {err:?}"
    );

    origin.begin_shutdown();
    b_node.begin_shutdown_all();
    let _ = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(1)))
        .unwrap();
}

// ===========================================================================
// SWAP-07: Replace `confluence-std-edge` with Custom RPC Endpoint Handlers
// ===========================================================================

#[test]
fn swap_07_replace_std_edge_with_custom_rpc_handlers() {
    use confluence_std_host::{HostPlan, PublicationPlan};

    struct RpcStreamHandler {
        runtime: Runtime,
        seen_targets: Arc<Mutex<Vec<String>>>,
    }
    impl StreamEndpointHandler for RpcStreamHandler {
        fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let targets = Arc::clone(&self.seen_targets);
            let spawner = Arc::clone(&self.runtime.spawner);
            Box::pin(async move {
                let sid = auth.session_id().ok_or(CoreError::InvalidParameter)?;
                let target_name = match auth.target() {
                    Some(TargetRef::Endpoint { name, .. }) => name.to_owned(),
                    _ => return Err(CoreError::InvalidParameter),
                };
                targets
                    .lock()
                    .unwrap()
                    .push(format!("{target_name}:{}", sid.raw()));

                let pair = MemoryStreamPair::pair(16_384);
                let (mut r, mut w) = pair.b.into_halves();
                spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = r.read(&mut buf).await
                        && n > 0
                    {
                        let mut reply = b"RPC:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = w.write_all(&reply).await;
                    }
                    let _ = w.shutdown().await;
                }));
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }

    struct RpcDatagramHandler {
        runtime: Runtime,
        observed_mtu: Arc<AtomicUsize>,
    }
    impl DatagramEndpointHandler for RpcDatagramHandler {
        fn open(
            &self,
            auth: SessionAuth,
            payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let mtu_out = Arc::clone(&self.observed_mtu);
            let spawner = Arc::clone(&self.runtime.spawner);
            Box::pin(async move {
                let _sid = auth.session_id().ok_or(CoreError::InvalidParameter)?;
                mtu_out.store(usize::from(payload_mtu.current()), Ordering::Release);
                let pair = MemoryDatagramPair::pair(1500);
                let b = Arc::new(pair.b);
                let bt = Arc::clone(&b);
                spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = bt.recv().await {
                        let mut out = b"DG-RPC:".to_vec();
                        out.extend_from_slice(pkt.payload());
                        let _ = bt.send(PacketBuf::from_payload(&out)).await;
                    }
                }));
                Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
            })
        }
    }

    let tr = TestRuntime::new();
    let rt = tr.runtime.clone();
    let (st_c, st_l, _) = memory_stream_channel(16_384);
    let (dg_c, dg_l, _) = memory_datagram_channel(1500);

    let seen_targets = Arc::new(Mutex::new(Vec::new()));
    let observed_mtu = Arc::new(AtomicUsize::new(0));
    let seen_ref = Arc::clone(&seen_targets);
    let mtu_ref = Arc::clone(&observed_mtu);

    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("allow", |_| Ok(Arc::new(AllowAll) as Arc<dyn Authorizer>))
        .unwrap();
    plan.edges()
        .register_stream_endpoint("rpc-st", move |ctx| {
            Ok(Arc::new(RpcStreamHandler {
                runtime: ctx.runtime.clone(),
                seen_targets: Arc::clone(&seen_ref),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();
    plan.edges()
        .register_datagram_endpoint("rpc-dg", move |ctx| {
            Ok((
                DATAGRAM_MIN_MTU,
                Arc::new(RpcDatagramHandler {
                    runtime: ctx.runtime.clone(),
                    observed_mtu: Arc::clone(&mtu_ref),
                }) as Arc<dyn DatagramEndpointHandler>,
            ))
        })
        .unwrap();
    let st_l = Arc::new(st_l);
    plan.carriers()
        .register_stream_listener("st-in", move |node, _d, r| {
            let l = Arc::clone(&st_l);
            async move { Ok(spawn_mem_stream_listener(node, l, &r)) }
        })
        .unwrap();
    let dg_l = Arc::new(dg_l);
    plan.carriers()
        .register_datagram_listener("dg-in", move |node, _d, r| {
            let l = Arc::clone(&dg_l);
            async move {
                Ok(confluence_std_host::spawn_tracked_datagram_listener(
                    &node,
                    l,
                    &r,
                    Duration::from_secs(10),
                ))
            }
        })
        .unwrap();

    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("rpc-scope", dest_kp)
                    .with_authorizer("allow")
                    .with_publication(PublicationPlan::StreamEndpoint {
                        name: "rpc.greet".into(),
                        factory: "rpc-st".into(),
                    })
                    .with_publication(PublicationPlan::DatagramEndpoint {
                        name: "rpc.ping".into(),
                        factory: "rpc-dg".into(),
                    }),
            )
            .add_stream_listener("st-in")
            .add_datagram_listener("dg-in")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
    origin.register_stream_carrier("mem-st", st_c).unwrap();
    origin.register_datagram_carrier("mem-dg", dg_c).unwrap();

    tr.spawner
        .try_block_on(async {
            let mut st = origin
                .dial_stream_via(
                    dest_pk,
                    "rpc.greet",
                    ExplicitPath::direct(1, "mem-st", b"b".to_vec()),
                )
                .await
                .unwrap();
            st.write_all(b"hi").await.unwrap();
            st.shutdown().await.unwrap();
            let mut sbuf = [0u8; 6];
            st.read_exact(&mut sbuf).await.unwrap();
            assert_eq!(&sbuf, b"RPC:hi");
            assert_eq!(seen_targets.lock().unwrap().len(), 1);
            assert!(seen_targets.lock().unwrap()[0].starts_with("rpc.greet:"));

            let dg = origin
                .dial_datagram_via(
                    dest_pk,
                    "rpc.ping",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(2, "mem-dg", b"b".to_vec()),
                )
                .await
                .unwrap();
            dg.send_wait(PacketBuf::from_payload(b"ping"))
                .await
                .unwrap();
            assert_eq!(dg.recv().await.unwrap().payload(), b"DG-RPC:ping");
            assert!(observed_mtu.load(Ordering::Acquire) >= usize::from(DATAGRAM_MIN_MTU - 30));
            dg.close();
        })
        .unwrap();

    origin.begin_shutdown();
    let _ = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(1)))
        .unwrap();
}

// ===========================================================================
// SWAP-08: Bypass `confluence-std-host` Completely (`01-direct-no-host`)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swap_08_bypass_std_host_completely() {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    let (tcp, udp) = confluence_examples::direct_no_host::run_direct_no_host(rt)
        .await
        .unwrap();
    assert_eq!(&tcp, b"direct-no-host-tcp");
    assert_eq!(&udp, b"direct-no-host-udp");
}

// ===========================================================================
// SWAP-09: Pure Core Only — Zero `confluence-std-*` Crates (`00-pure-core-minimal`)
// ===========================================================================

#[test]
fn swap_09_pure_core_zero_std_crates() {
    let (st, dg) = confluence_examples::pure_core_minimal::run_pure_core_minimal().unwrap();
    assert_eq!(&st, b"pure-core-stream");
    assert_eq!(&dg, b"pure-core-dgram");
}

// ===========================================================================
// Reference Examples End-to-End Smoke Verification (02 .. 05)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reference_examples_02_03_04_05_e2e() {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());

    let (st2, dg2, mtu2) =
        confluence_examples::multihop_stacked_transport::run_multihop_stacked_transport(rt.clone())
            .await
            .unwrap();
    assert_eq!(&st2, b"stacked-mux-tls-tcp");
    assert_eq!(&dg2, b"stacked-pmtu-noise-udp");
    assert!(mtu2 >= DATAGRAM_MIN_MTU);

    let (st3, dg3) = confluence_examples::passive_relay_nat::run_passive_relay_nat(rt.clone())
        .await
        .unwrap();
    assert_eq!(&st3, b"passive-relay-stream");
    assert_eq!(&dg3, b"passive-relay-dgram");

    let out4 = confluence_examples::policy_qos_routing::run_policy_qos_routing(rt.clone())
        .await
        .unwrap();
    assert_eq!(&out4, b"policy-qos-routing-ok");

    let (st5, dg5) = confluence_examples::nested_overlay::run_nested_overlay(rt)
        .await
        .unwrap();
    assert_eq!(&st5, b"nested-stream-ok");
    assert_eq!(&dg5, b"nested-dgram-ok");
}

fn test_scope_plan(name: impl Into<String>, kp: ScopeKeypair) -> confluence_std_host::ScopePlan {
    let pk = kp.public_key();
    confluence_std_host::ScopePlan::new(name, kp)
        .with_psk_provider(Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(pk)))
}

fn test_noise_dg_carrier<C: confluence_core::channel::DatagramCarrier>(
    inner: C,
    local_key: confluence_std_transport::LinkKeypair,
    responder_pk: confluence_core::PublicKey,
    config: confluence_std_transport::NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_transport::NoiseLinkDatagramCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    confluence_std_transport::NoiseLinkDatagramCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

fn test_noise_dg_listener<L: confluence_core::channel::DatagramListener>(
    inner: L,
    local_key: confluence_std_transport::LinkKeypair,
    policy: confluence_std_transport::PeerKeyPolicy,
    config: confluence_std_transport::NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_transport::NoiseLinkDatagramListener<L> {
    let psks = Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    confluence_std_transport::NoiseLinkDatagramListener::new(inner, local_key, policy, psks, config, runtime)
}
