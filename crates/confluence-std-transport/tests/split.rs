//! Integration tests for `confluence_std_transport::split` (`feature = "split-stream"`):
//!
//! 1. Strict asymmetric byte isolation (client→server exclusively on uplink, server→client
//!    exclusively on downlink) with and without `EXT_PAD (0xFE)` bind padding.
//! 2. Full Confluence Core `Node` + `ScopeInstance` E2E stream over `SplitStreamCarrier` /
//!    `SplitStreamListener` plus `PadPolicy` forwarding/override.
//! 3. `DualSplitStreamListener` across two distinct listeners with separate locators and
//!    strict role enforcement.
//! 4. Malformed bind headers, oversized `EXT_PAD`, duplicate-role collision protection,
//!    `max_pending_pairs` cap, and deterministic virtual-clock half-pair expiry on `TestRuntime`.
//! 5. Fail-fast dial cancellation when one leg fails.

#![cfg(feature = "split-stream")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, IntoStreamHalves, PadPolicy, StreamCarrier, StreamListener,
    StreamRead, StreamReadExt, StreamWrite, StreamWriteExt,
};
use confluence_core::handler::StreamEndpointHandler;
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::{TestRuntime, memory_stream_channel};
use confluence_core::{CoreError, Node, ScopeKeypair};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener};
use confluence_std_tokio::tokio_runtime;
use confluence_std_transport::split::{
    DualSplitStreamListener, SPLIT_BIND, SPLIT_BIND_HEADER_LEN, SPLIT_FLAG_HAS_EXT_PAD,
    SPLIT_ROLE_DOWNLINK, SPLIT_ROLE_UPLINK, SplitStreamCarrier, SplitStreamConfig,
    SplitStreamListener,
};
use confluence_std_util::opcodes::{EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
use confluence_std_util::pad::FixedPadPolicy;
use confluence_std_util::queue::ByteRingPipe;

// ---------------------------------------------------------------------------
// Counting Stream Carrier Wrapper (Verifies Strict Directional Isolation)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DirBytes {
    tx: AtomicU64,
    rx: AtomicU64,
}

struct CountingRead<R> {
    inner: R,
    stats: Arc<DirBytes>,
}

impl<R: StreamRead> StreamRead for CountingRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            this.stats.rx.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }
}

struct CountingWrite<W> {
    inner: W,
    stats: Arc<DirBytes>,
}

impl<W: StreamWrite> StreamWrite for CountingWrite<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            this.stats.tx.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct CountingStream<S: IntoStreamHalves> {
    inner: S,
    stats: Arc<DirBytes>,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl<S: IntoStreamHalves> IntoStreamHalves for CountingStream<S> {
    type Read = CountingRead<S::Read>;
    type Write = CountingWrite<S::Write>;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad.clone().or_else(|| self.inner.pad_policy())
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        let (r, w) = self.inner.into_halves();
        (
            CountingRead {
                inner: r,
                stats: Arc::clone(&self.stats),
            },
            CountingWrite {
                inner: w,
                stats: self.stats,
            },
        )
    }
}

struct CountingCarrier<C> {
    inner: C,
    stats: Arc<DirBytes>,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl<C: StreamCarrier> StreamCarrier for CountingCarrier<C> {
    type Stream = CountingStream<C::Stream>;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let s = self.inner.dial_stream(locator).await?;
        Ok(CountingStream {
            inner: s,
            stats: Arc::clone(&self.stats),
            pad: self.pad.clone(),
        })
    }
}

struct FailingCarrier(CoreError);

impl StreamCarrier for FailingCarrier {
    type Stream = BoxedStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(16384, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        Err(self.0.clone())
    }
}

// ---------------------------------------------------------------------------
// 1. Strict Asymmetric Byte Isolation + EXT_PAD + Half-Close
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_stream_asymmetric_byte_isolation_and_ext_pad() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());

    for ext_pad_bytes in [0usize, 48usize] {
        let raw_listener = TcpListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            TcpConfig::default(),
            Arc::clone(&rt.clock),
        )
        .await
        .unwrap();
        let addr = raw_listener.local_addr();
        let split_listener =
            SplitStreamListener::new(raw_listener, SplitStreamConfig::default(), rt.clone());
        let srv_stats = split_listener.stats_handle();

        let up_bytes = Arc::new(DirBytes::default());
        let dn_bytes = Arc::new(DirBytes::default());
        let up_carrier = CountingCarrier {
            inner: TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
            stats: Arc::clone(&up_bytes),
            pad: None,
        };
        let dn_carrier = CountingCarrier {
            inner: TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
            stats: Arc::clone(&dn_bytes),
            pad: None,
        };

        let mut carrier = SplitStreamCarrier::new(
            up_carrier,
            dn_carrier,
            SplitStreamConfig::default(),
            rt.clone(),
        );
        if ext_pad_bytes > 0 {
            carrier =
                carrier.with_ext_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(ext_pad_bytes))));
        }

        let up_payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
        let dn_payload: Vec<u8> = (0..262_144u32).map(|i| ((i * 7) % 251) as u8).collect();
        let expected_up = up_payload.clone();
        let expected_dn = dn_payload.clone();

        let server_task = tokio::spawn(async move {
            let stream = split_listener.accept().await.unwrap();
            let (mut r, mut w) = stream.into_halves();
            let mut got = Vec::with_capacity(expected_up.len());
            let mut buf = [0u8; 16384];
            loop {
                let n = r.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, expected_up);

            w.write_all(&expected_dn).await.unwrap();
            w.flush().await.unwrap();
            w.shutdown().await.unwrap();
        });

        let client_stream = carrier
            .dial_stream(addr.to_string().as_bytes())
            .await
            .unwrap();
        let (mut cr, mut cw) = client_stream.into_halves();
        cw.write_all(&up_payload).await.unwrap();
        cw.flush().await.unwrap();
        cw.shutdown().await.unwrap();

        let mut got_dn = Vec::with_capacity(dn_payload.len());
        let mut buf = [0u8; 16384];
        loop {
            let n = cr.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got_dn.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got_dn, dn_payload);

        server_task.await.unwrap();

        let expected_preamble = (SPLIT_BIND_HEADER_LEN + ext_pad_bytes) as u64;
        // All client->server payload bytes flowed strictly over uplink.
        assert_eq!(
            up_bytes.tx.load(Ordering::Relaxed),
            expected_preamble + up_payload.len() as u64
        );
        assert_eq!(up_bytes.rx.load(Ordering::Relaxed), 0);

        // Downlink transmitted ONLY the bind preamble (+ optional EXT_PAD) and received ALL server bytes.
        assert_eq!(dn_bytes.tx.load(Ordering::Relaxed), expected_preamble);
        assert_eq!(dn_bytes.rx.load(Ordering::Relaxed), dn_payload.len() as u64);

        assert_eq!(carrier.stats().snapshot().pairs_established, 1);
        assert_eq!(srv_stats.snapshot().pairs_established, 1);
    }
}

// ---------------------------------------------------------------------------
// 2. Full Confluence Core E2E Stream + PadPolicy Forwarding & Override
// ---------------------------------------------------------------------------

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct EchoEndpoint(confluence_core::runtime::Runtime);
impl StreamEndpointHandler for EchoEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let rt = self.0.clone();
        Box::pin(async move {
            let (core_side, handler_side) = ByteRingPipe::pair(65_536);
            rt.spawner.spawn(Box::pin(async move {
                let (mut r, mut w) = handler_side.into_halves();
                let mut buf = [0u8; 8192];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        let _ = w.shutdown().await;
                        break;
                    }
                    if w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = w.flush().await;
                }
            }));
            Ok(BoxedStream::from_stream(core_side))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_stream_full_core_e2e_stream_and_pad_policy_forwarding() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());

    let raw_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let addr = raw_listener.local_addr();
    let split_listener =
        SplitStreamListener::new(raw_listener, SplitStreamConfig::default(), rt.clone())
            .with_pad_policy(Some(Arc::new(FixedPadPolicy::new(24, 16, 0, 0))));

    let srv_kp = ScopeKeypair::generate();
    let srv_pk = srv_kp.public_key();
    let srv_scope = confluence_core::testing::test_scope_builder(srv_kp, rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let _guard = srv_scope
        .publish_stream_endpoint("echo", Arc::new(EchoEndpoint(rt.clone())))
        .unwrap();
    let srv_node = Node::builder(rt.clone()).build();
    srv_node.add_scope(Arc::clone(&srv_scope)).unwrap();
    let srv_node_bg = Arc::clone(&srv_node);
    tokio::spawn(async move {
        let _ = srv_node_bg.serve_stream_listener(split_listener).await;
    });

    // Verify PadPolicy forwarding from inner downlink carrier when override is unset,
    // and explicit override via `.with_pad_policy(Some(...))`.
    let inner_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::new(32, 16, 0, 0));
    let up_c = CountingCarrier {
        inner: TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
        stats: Arc::new(DirBytes::default()),
        pad: None,
    };
    let dn_c = CountingCarrier {
        inner: TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
        stats: Arc::new(DirBytes::default()),
        pad: Some(inner_pad),
    };
    let split_carrier =
        SplitStreamCarrier::new(up_c, dn_c, SplitStreamConfig::default(), rt.clone())
            .with_ext_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(32))));

    // Verify forwarded pad_policy directly on a dialed stream before registering on Core.
    {
        let probe = split_carrier
            .dial_stream(addr.to_string().as_bytes())
            .await
            .unwrap();
        let policy = probe
            .pad_policy()
            .expect("SplitStreamCarrier must forward inner downlink PadPolicy");
        assert_eq!(
            policy.pad_len(confluence_core::channel::PadFrameKind::Setup, 0, 100),
            32
        );
        drop(probe);
    }

    let cli_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    cli_scope
        .register_stream_carrier("split", split_carrier)
        .unwrap();

    let mut e2e = cli_scope
        .dial_stream_via(
            srv_pk,
            "echo",
            ExplicitPath::direct(1, "split", addr.to_string().into_bytes()),
        )
        .await
        .unwrap();

    let msg: Vec<u8> = (0..32_768u32).map(|i| (i % 239) as u8).collect();
    e2e.write_all(&msg).await.unwrap();
    e2e.flush().await.unwrap();
    e2e.shutdown().await.unwrap();

    let mut got = Vec::with_capacity(msg.len());
    let mut buf = [0u8; 4096];
    loop {
        let n = e2e.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, msg);

    cli_scope.begin_shutdown();
    srv_node.begin_shutdown_all();
}

// ---------------------------------------------------------------------------
// 3. DualSplitStreamListener (Two Separate Listeners + Role Enforcement)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_split_stream_listener_two_separate_listeners_and_wrong_role_rejection() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());

    let up_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let up_addr = up_listener.local_addr();

    let dn_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let dn_addr = dn_listener.local_addr();

    let dual = DualSplitStreamListener::new(
        up_listener,
        dn_listener,
        SplitStreamConfig::default(),
        rt.clone(),
    );
    let stats = dual.stats_handle();

    // Send a DOWNLINK role header to the UPLINK listener -> must be rejected!
    let raw_tcp = TcpCarrier::with_defaults(Arc::clone(&rt.clock));
    {
        let bad = raw_tcp
            .dial_stream(up_addr.to_string().as_bytes())
            .await
            .unwrap();
        let (_r, mut w) = bad.into_halves();
        let mut bad_hdr = [0u8; SPLIT_BIND_HEADER_LEN];
        bad_hdr[0] = SPLIT_BIND;
        bad_hdr[1] = SPLIT_ROLE_DOWNLINK;
        bad_hdr[2] = 0;
        bad_hdr[3..].fill(0xAA);
        w.write_all(&bad_hdr).await.unwrap();
        w.flush().await.unwrap();
    }
    for _ in 0..30 {
        if stats.snapshot().malformed_binds >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(stats.snapshot().malformed_binds, 1);

    // Dial legitimately with separate uplink & downlink locators!
    let carrier = SplitStreamCarrier::new(
        TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
        TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
        SplitStreamConfig::default(),
        rt.clone(),
    )
    .with_uplink_locator(up_addr.to_string().into_bytes())
    .with_downlink_locator(dn_addr.to_string().into_bytes());

    let srv_task = tokio::spawn(async move {
        let s = dual.accept().await.unwrap();
        let (mut r, mut w) = s.into_halves();
        let mut buf = [0u8; 11];
        r.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-split");
        w.write_all(b"world-split").await.unwrap();
        w.flush().await.unwrap();
        w.shutdown().await.unwrap();
    });

    let cli = carrier.dial_stream(b"ignored").await.unwrap();
    let (mut cr, mut cw) = cli.into_halves();
    cw.write_all(b"hello-split").await.unwrap();
    cw.flush().await.unwrap();
    cw.shutdown().await.unwrap();

    let mut reply = [0u8; 11];
    cr.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world-split");

    srv_task.await.unwrap();
    assert_eq!(stats.snapshot().pairs_established, 1);
}

// ---------------------------------------------------------------------------
// 4. Malformed Binds, Duplicate Role Collision, Cap, and Virtual-Clock Expiry
// ---------------------------------------------------------------------------

#[test]
fn split_listener_malformed_duplicate_role_and_virtual_clock_expiry() {
    let tr = TestRuntime::new();
    let (mem_carrier, mem_listener, _mtu_tx) = memory_stream_channel(16384);

    let cfg = SplitStreamConfig::default()
        .with_bind_timeout(Duration::from_secs(2))
        .with_pair_timeout(Duration::from_secs(3))
        .with_max_pending_pairs(2);
    let listener = SplitStreamListener::new(mem_listener, cfg, tr.runtime.clone());
    let stats = listener.stats_handle();

    // Helper: send arbitrary bytes over a raw mem stream.
    let send_raw = |bytes: Vec<u8>| {
        let c = mem_carrier.clone();
        tr.spawner
            .try_block_on(async move {
                let s = c.dial_stream(b"m").await.unwrap();
                let (r, mut w) = s.into_halves();
                w.write_all(&bytes).await.unwrap();
                w.flush().await.unwrap();
                (r, w)
            })
            .unwrap()
    };

    // 4a. Malformed opcode, bad role, unknown flag bit, oversized EXT_PAD (MAX_EXT_PAD_LEN + 1).
    let mut bad_op = vec![0x02, SPLIT_ROLE_UPLINK, 0x00];
    bad_op.extend_from_slice(&[1u8; 16]);
    let _ = send_raw(bad_op);

    let mut bad_role = vec![SPLIT_BIND, 0x09, 0x00];
    bad_role.extend_from_slice(&[2u8; 16]);
    let _ = send_raw(bad_role);

    let mut bad_flags = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, 0x02];
    bad_flags.extend_from_slice(&[3u8; 16]);
    let _ = send_raw(bad_flags);

    let mut bad_ext = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, SPLIT_FLAG_HAS_EXT_PAD];
    bad_ext.extend_from_slice(&[4u8; 16]);
    bad_ext.push(EXT_PAD_OPCODE);
    bad_ext.extend_from_slice(&((MAX_EXT_PAD_LEN as u16) + 1).to_be_bytes());
    let _ = send_raw(bad_ext);

    tr.drive_until_idle();
    assert_eq!(stats.snapshot().malformed_binds, 4);
    assert_eq!(stats.snapshot().pending_current, 0);

    // 4b. Legitimate pending uplink + duplicate uplink spoof must NOT clobber the legitimate entry!
    let pair_a = [0x11u8; 16];
    let mut up_a = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, 0x00];
    up_a.extend_from_slice(&pair_a);
    let (_up_a_r, mut up_a_w) = send_raw(up_a.clone());
    tr.drive_until_idle();
    assert_eq!(stats.snapshot().pending_current, 1);

    // Duplicate uplink for pair_a -> rejected as malformed; pending remains 1.
    let _dup = send_raw(up_a);
    tr.drive_until_idle();
    assert_eq!(stats.snapshot().malformed_binds, 5);
    assert_eq!(stats.snapshot().pending_current, 1);

    // Complementary downlink completes pair_a cleanly!
    let mut dn_a = vec![SPLIT_BIND, SPLIT_ROLE_DOWNLINK, 0x00];
    dn_a.extend_from_slice(&pair_a);
    let (mut dn_a_r, _dn_a_w) = send_raw(dn_a);
    tr.drive_until_idle();
    assert_eq!(stats.snapshot().pairs_established, 1);
    assert_eq!(stats.snapshot().pending_current, 0);

    tr.spawner.try_block_on(async {
        up_a_w.write_all(b"ok").await.unwrap();
        up_a_w.flush().await.unwrap();
        let paired = listener.accept().await.unwrap();
        let (mut sr, mut sw) = paired.into_halves();
        let mut b = [0u8; 2];
        sr.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ok");
        sw.write_all(b"yo").await.unwrap();
        sw.flush().await.unwrap();
        let mut r2 = [0u8; 2];
        dn_a_r.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"yo");
    });

    // 4c. max_pending_pairs cap = 2 -> 3rd unpaired half is dropped; advancing virtual clock expires both!
    let mut p1 = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, 0x00];
    p1.extend_from_slice(&[0x21u8; 16]);
    let mut p2 = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, 0x00];
    p2.extend_from_slice(&[0x22u8; 16]);
    let mut p3 = vec![SPLIT_BIND, SPLIT_ROLE_UPLINK, 0x00];
    p3.extend_from_slice(&[0x23u8; 16]);
    let _g1 = send_raw(p1);
    let _g2 = send_raw(p2);
    let _g3 = send_raw(p3);
    tr.drive_until_idle();
    assert_eq!(stats.snapshot().pending_current, 2);
    assert_eq!(stats.snapshot().pending_drops, 1);

    // Advance virtual clock beyond pair_timeout (3 s) + sweep interval (1 s).
    tr.clock.advance(Duration::from_secs(4));
    tr.drive_until_idle();
    assert_eq!(stats.snapshot().pending_current, 0);
    assert_eq!(stats.snapshot().pairs_expired, 2);

    listener.shutdown();
    tr.drive_until_idle();
}

// ---------------------------------------------------------------------------
// 5. Fail-Fast Dial Cancellation When One Leg Fails
// ---------------------------------------------------------------------------

#[test]
fn split_carrier_fail_fast_when_one_leg_fails() {
    let tr = TestRuntime::new();
    let (mem_carrier, _mem_listener, _mtu_tx) = memory_stream_channel(16384);

    let carrier = SplitStreamCarrier::new(
        mem_carrier,
        FailingCarrier(CoreError::TargetRefused),
        SplitStreamConfig::default(),
        tr.runtime.clone(),
    );

    let err = tr
        .spawner
        .try_block_on(async { carrier.dial_stream(b"x").await.unwrap_err() })
        .unwrap();
    assert_eq!(err, CoreError::TargetRefused);
    assert_eq!(carrier.stats().snapshot().pairs_failed, 1);
    assert_eq!(carrier.stats().snapshot().pairs_established, 0);
}
