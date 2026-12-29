//! Live loopback integration & adversarial tests for `confluence-std-net`.
//!
//! Strictly uses `confluence-core` public API + `confluence-std-tokio` in `[dev-dependencies]`
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(all(feature = "tcp", feature = "udp"))]

use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, MtuWatch, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt,
    TrySendError,
};
use confluence_core::constants::{DATAGRAM_MIN_MTU, DATAGRAM_MTU, HEADROOM_BYTES, TAILROOM_BYTES};
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::testing::{MemoryDatagramPair, MemoryStreamPair};
use confluence_core::wire::outer::{is_core, is_reserved, is_stream};
use confluence_core::{CoreError, Node, PacketBuf, ScopeKeypair};
use confluence_std_net::{
    DEFAULT_IPV4_UDP_BASE_MTU, ExtensionStreamCarrier, NonCoreDatagramHandler,
    SharedStreamDemuxListener, SourceTagMode, StreamDemuxConfig, TcpCarrier, TcpConfig,
    TcpListener, UdpConfig, UdpIngressLimits, UdpMtuMode, UdpReplySocket, UdpSocketMux,
    format_socket_addr_locator, nat_keepalive_frame, parse_socket_addr_locator,
};
use confluence_std_tokio::TokioRuntime;
use confluence_std_util::opcodes::{
    EXTENSION_ESCAPE, EXTENSION_HEADER_LEN, ExtensionId, STUN_RANGE_END, STUN_RANGE_START,
    TLS_HANDSHAKE,
};
use confluence_std_util::tag::{canonicalize_addr, ip_to_source_tag};

struct AllowAll;

impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct StreamEchoEndpoint {
    runtime: Runtime,
}

impl StreamEndpointHandler for StreamEchoEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let spawner = Arc::clone(&self.runtime.spawner);
        Box::pin(async move {
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 1024];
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

struct DatagramEchoEndpoint {
    runtime: Runtime,
}

impl DatagramEndpointHandler for DatagramEchoEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        let spawner = Arc::clone(&self.runtime.spawner);
        Box::pin(async move {
            let mtu = payload_mtu.current().max(DATAGRAM_MIN_MTU);
            let pair = MemoryDatagramPair::pair(mtu);
            let server_side = pair.b;
            spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = server_side.recv().await {
                    if server_side.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
        })
    }
}

async fn wait_until<F>(mut cond: F, timeout: Duration) -> bool
where
    F: FnMut() -> bool,
{
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

// ---------------------------------------------------------------------------
// ADV-01: Live TCP MAC2 Flood-Cookie Retry Across Fresh Ephemeral Ports + SSRF
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adv_01_tcp_mac2_flood_cookie_retry_and_literal_only_ssrf_protection() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    // Force flood-cookie challenge (`SETUP_COOKIE` -> close -> fresh TCP socket with `mac2`).
    dest.set_under_load(Some(true));

    let _ep_guard = dest
        .publish_stream_endpoint(
            "echo",
            Arc::new(StreamEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();

    let listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let listen_addr = listener.local_addr();

    let dest_srv = Arc::clone(&dest);
    rt.spawner.spawn(Box::pin(async move {
        let _ = dest_srv.serve_stream_listener(listener).await;
    }));

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    let carrier = TcpCarrier::new(TcpConfig::default(), Arc::clone(&rt.clock));

    // SSRF protection: base TCP carrier MUST reject hostnames immediately with InvalidParameter.
    assert_eq!(
        carrier.dial_stream(b"localhost:8080").await.unwrap_err(),
        CoreError::InvalidParameter
    );
    assert_eq!(
        parse_socket_addr_locator(b"localhost:8080"),
        Err(CoreError::InvalidParameter)
    );

    origin.register_stream_carrier("tcp", carrier).unwrap();

    // Execute multiple fresh TCP dials under forced load: each receives `SETUP_COOKIE`, opens a
    // brand-new TCP connection from a distinct ephemeral source port, and MUST pass `MAC2`!
    for i in 0u64..5 {
        let path = ExplicitPath::direct(i + 1, "tcp", format_socket_addr_locator(listen_addr));
        let mut stream = origin
            .dial_stream_via(dest.public_key(), "echo", path)
            .await
            .expect("MAC2 cookie retry across fresh ephemeral TCP port must succeed");

        let msg = format!("cookie-retry-payload-{i}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut echoed = vec![0u8; msg.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
        assert_eq!(stream.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    let stats = dest.stats();
    assert!(
        stats.mac2_challenges_total >= 5,
        "expected >= 5 SETUP_COOKIE challenges issued under load, got {}",
        stats.mac2_challenges_total
    );

    // Base UDP mux MUST also reject hostname locators with InvalidParameter.
    let udp_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        udp_mux.open_link(b"localhost:8080").await.unwrap_err(),
        CoreError::InvalidParameter
    );
    udp_mux.shutdown();
    udp_mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// SharedStreamDemuxListener + PeekedStream Over Live TCP
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_stream_demux_live_tcp_routes_core_tls_noise_and_custom_losslessly() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let tcp_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let listen_addr = tcp_listener.local_addr();

    let demux = SharedStreamDemuxListener::new(
        tcp_listener,
        rt.clone(),
        StreamDemuxConfig::default().with_peek_timeout(Duration::from_secs(2)),
    );

    // Reject every Core Stream / reserved byte-0 value and 0xFF at raw registration time.
    for b in 0u8..=255u8 {
        if is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE {
            assert_eq!(
                demux.register_byte_route(b).unwrap_err(),
                CoreError::InvalidParameter
            );
        }
    }

    // Register raw TLS (0x16), raw custom (0x80), and a 0xFF extension ("confluence-std-noise-v1").
    let tls_sub = demux.register_byte_route(TLS_HANDSHAKE).unwrap();
    let custom_sub = demux.register_byte_route(0x80).unwrap();
    let noise_ext_name = "confluence-std-noise-v1";
    let noise_sub = demux.register_extension_route(noise_ext_name).unwrap();

    // Wire Core SETUP_FWD (0x11) route into a multi-scope Node.
    let node = Node::builder(rt.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let _ep_guard = dest
        .publish_stream_endpoint(
            "echo",
            Arc::new(StreamEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    node.add_scope(Arc::clone(&dest)).unwrap();

    let node_srv = Arc::clone(&node);
    let demux_core = demux.clone();
    rt.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_stream_listener(demux_core).await;
    }));

    // 1. Live Core E2eStream through SETUP_FWD (0x11) with byte 0 preserved unread.
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    origin
        .register_stream_carrier(
            "tcp",
            TcpCarrier::new(TcpConfig::default(), Arc::clone(&rt.clock)),
        )
        .unwrap();

    let path = ExplicitPath::direct(1, "tcp", format_socket_addr_locator(listen_addr));
    let mut e2e = origin
        .dial_stream_via(dest.public_key(), "echo", path)
        .await
        .unwrap();
    e2e.write_all(b"through-shared-demux").await.unwrap();
    e2e.shutdown().await.unwrap();
    let mut reply = [0u8; 20];
    e2e.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"through-shared-demux");
    assert_eq!(e2e.read(&mut [0u8; 4]).await.unwrap(), 0);

    // 2. TLS (0x16) and custom (0x80) raw routes preserve byte 0 losslessly.
    let raw_carrier = TcpCarrier::new(TcpConfig::default(), Arc::clone(&rt.clock));
    let locator = format_socket_addr_locator(listen_addr);

    for (first_byte, payload, sub) in [
        (TLS_HANDSHAKE, &b"\x16\x03\x01client-hello"[..], &tls_sub),
        (0x80u8, &b"\x80custom-proto"[..], &custom_sub),
    ] {
        let mut client = raw_carrier.dial_stream(&locator).await.unwrap();
        client.write_all(payload).await.unwrap();
        client.flush().await.unwrap();

        let mut accepted = sub.accept().await.unwrap();
        assert_eq!(accepted.peeked_byte(), first_byte);
        assert_eq!(
            accepted.source_tag(),
            ip_to_source_tag("127.0.0.1".parse().unwrap())
        );

        let mut got = vec![0u8; payload.len()];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        // Bidirectional write back over the exact PeekedStream write half.
        accepted.write_all(b"ack").await.unwrap();
        accepted.shutdown().await.unwrap();
        let mut ack = [0u8; 3];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ack");
    }

    // 3. 0xFF extension route strips [0xFF | ext_id] and replays the extension's byte 0.
    let ext_carrier = ExtensionStreamCarrier::new(raw_carrier, noise_ext_name).unwrap();
    let mut ext_client = ext_carrier.dial_stream(&locator).await.unwrap();
    ext_client.write_all(b"\x01noise-ik-init").await.unwrap();
    ext_client.flush().await.unwrap();

    let mut accepted_ext = noise_sub.accept().await.unwrap();
    assert_eq!(accepted_ext.peeked_byte(), 0x01);
    let mut got_ext = vec![0u8; 14];
    accepted_ext.read_exact(&mut got_ext).await.unwrap();
    assert_eq!(&got_ext, b"\x01noise-ik-init");
    accepted_ext.write_all(b"ext-ack").await.unwrap();
    accepted_ext.shutdown().await.unwrap();
    let mut ack_ext = [0u8; 7];
    ext_client.read_exact(&mut ack_ext).await.unwrap();
    assert_eq!(&ack_ext, b"ext-ack");

    demux.shutdown();
    demux.wait_stopped().await;
    assert_eq!(demux.stats().core_routed_total, 1);
    assert_eq!(demux.stats().custom_routed_total, 3);
}

// ---------------------------------------------------------------------------
// UDP Pattern B: Core + STUN Handler + Virtual Byte-0 Sub-Muxes + Live Scope E2E
// ---------------------------------------------------------------------------

struct StunEchoHandler {
    hits: Arc<AtomicUsize>,
}

impl NonCoreDatagramHandler for StunEchoHandler {
    fn handle(&self, peer_addr: SocketAddr, payload: &[u8], reply: &UdpReplySocket) {
        self.hits.fetch_add(1, Ordering::AcqRel);
        let mut resp = Vec::with_capacity(payload.len());
        resp.push(0x01); // STUN Binding Success Response byte 0
        resp.extend_from_slice(&payload[1..]);
        let _ = reply.try_send_to(peer_addr, &resp);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_pattern_b_core_stun_and_sub_muxes_coexist_on_one_socket() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let server_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    let server_addr = server_mux.local_addr();

    // Every Core opcode and 0xFF MUST be rejected for raw non-Core handlers and byte-0 sub-muxes.
    let stun_hits = Arc::new(AtomicUsize::new(0));
    let dummy_handler: Arc<dyn NonCoreDatagramHandler> = Arc::new(StunEchoHandler {
        hits: Arc::clone(&stun_hits),
    });
    for b in 0u8..=255u8 {
        if is_core(b) || b == EXTENSION_ESCAPE {
            assert_eq!(
                server_mux
                    .register_non_core_handler(|x| x == b, Arc::clone(&dummy_handler))
                    .unwrap_err(),
                CoreError::InvalidParameter
            );
            assert_eq!(
                server_mux
                    .register_sub_mux(|x| x == b, |_| true)
                    .unwrap_err(),
                CoreError::InvalidParameter
            );
        }
    }

    // Register STUN (0x00..=0x03) + 0xFF extension sub-muxes for NoiseLink, StreamOverDgram,
    // and Pmtu (with InterfaceCeiling!), all able to reuse local opcode 0x01 without collision!
    server_mux
        .register_non_core_range(STUN_RANGE_START..=STUN_RANGE_END, dummy_handler)
        .unwrap();
    let noise_ext = "confluence-std-noise-v1";
    let noise_hdr = ExtensionId::from_name(noise_ext).wire_header();
    let noise_sub = server_mux
        .register_extension_sub_mux(noise_ext, |wire| {
            wire.first() == Some(&0x01) && wire.len() >= 4
        })
        .unwrap();
    let _sod_sub = server_mux
        .register_extension_sub_mux("confluence-std-stream-over-dgram-v1", |wire| {
            wire.first() == Some(&0x01)
        })
        .unwrap();
    let pmtu_sub = server_mux
        .register_extension_sub_mux_with_mtu_mode(
            "confluence-std-pmtu-v1",
            |wire| wire.first() == Some(&0x01),
            UdpMtuMode::InterfaceCeiling,
        )
        .unwrap();
    assert_eq!(
        pmtu_sub.caps().mtu(),
        DEFAULT_IPV4_UDP_BASE_MTU - EXTENSION_HEADER_LEN as u16
    );
    assert_eq!(server_mux.caps().mtu(), DATAGRAM_MTU);

    // Attach Core Datagram echo endpoint via `serve_on_node`.
    let node = Node::builder(rt.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let _ep_guard = dest
        .publish_datagram_endpoint(
            "dg-echo",
            DATAGRAM_MIN_MTU,
            Arc::new(DatagramEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    node.add_scope(Arc::clone(&dest)).unwrap();
    let serve_handle = server_mux.serve_on_node(Arc::clone(&node));

    // 1. Live Core ScopeInstance Datagram E2E roundtrip over `server_addr`.
    let client_mux = Arc::new(
        UdpSocketMux::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpConfig::default(),
            rt.clone(),
        )
        .await
        .unwrap(),
    );
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    origin
        .register_datagram_carrier("udp", Arc::clone(&client_mux))
        .unwrap();

    let path = ExplicitPath::direct(1, "udp", format_socket_addr_locator(server_addr));
    let e2e = origin
        .dial_datagram_via(dest.public_key(), "dg-echo", DATAGRAM_MIN_MTU, path)
        .await
        .unwrap();
    e2e.send_wait(PacketBuf::from_payload(b"core-udp-hello"))
        .await
        .unwrap();
    let echoed = e2e.recv().await.unwrap();
    assert_eq!(echoed.payload(), b"core-udp-hello");
    e2e.close();

    // 2. STUN stateless handler on the exact same port.
    let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stun_sock
        .send_to(b"\x00\x01stun-binding-req", server_addr)
        .await
        .unwrap();
    let mut stun_buf = [0u8; 64];
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(2), stun_sock.recv_from(&mut stun_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(canonicalize_addr(from), server_addr);
    assert_eq!(&stun_buf[..n], b"\x01\x01stun-binding-req");
    assert_eq!(stun_hits.load(Ordering::Acquire), 1);

    // 3. NoiseLink 0xFF extension sub-mux on the exact same port.
    let noise_client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Unsolicited non-opening frame (0x03) from unknown peer MUST be dropped by opening predicate.
    let mut unsolicited = noise_hdr.to_vec();
    unsolicited.extend_from_slice(&[0x03, 1, 2, 3, 4]);
    noise_client
        .send_to(&unsolicited, server_addr)
        .await
        .unwrap();
    assert!(
        wait_until(
            || noise_sub.stats().precheck_drops_total >= 1,
            Duration::from_secs(1)
        )
        .await
    );

    // Valid opening frame (0x01) creates a peer link on `noise_sub` with [0xFF | ext_id] stripped.
    let mut open_wire = noise_hdr.to_vec();
    open_wire.extend_from_slice(&[0x01, 0xAA, 0xBB, 0xCC]);
    noise_client.send_to(&open_wire, server_addr).await.unwrap();
    let noise_link = tokio::time::timeout(Duration::from_secs(2), noise_sub.accept_link())
        .await
        .unwrap()
        .unwrap();
    let pkt1 = noise_link.recv().await.unwrap();
    assert_eq!(pkt1.payload(), &[0x01, 0xAA, 0xBB, 0xCC]);

    let mut data_wire = noise_hdr.to_vec();
    data_wire.extend_from_slice(&[0x03, 0xDE, 0xAD]);
    noise_client.send_to(&data_wire, server_addr).await.unwrap();
    let pkt2 = noise_link.recv().await.unwrap();
    assert_eq!(pkt2.payload(), &[0x03, 0xDE, 0xAD]);

    noise_link
        .send(PacketBuf::from_payload(&[0x03, 0xBE, 0xEF]))
        .await
        .unwrap();
    let (rn, _) = tokio::time::timeout(
        Duration::from_secs(2),
        noise_client.recv_from(&mut stun_buf),
    )
    .await
    .unwrap()
    .unwrap();
    let mut expected_wire = noise_hdr.to_vec();
    expected_wire.extend_from_slice(&[0x03, 0xBE, 0xEF]);
    assert_eq!(&stun_buf[..rn], expected_wire.as_slice());

    // 4. 9-byte 0xFF NAT keepalive envelope consumed with zero allocation.
    stun_sock
        .send_to(&nat_keepalive_frame(), server_addr)
        .await
        .unwrap();
    assert!(
        wait_until(
            || server_mux.stats().nat_keepalives_total >= 1,
            Duration::from_secs(1)
        )
        .await
    );

    serve_handle.stop();
    serve_handle.wait_stopped().await;
    server_mux.shutdown();
    server_mux.wait_stopped().await;
    client_mux.shutdown();
    client_mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// UDP Pattern A: Opaque Wrapped Listener Mode
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_pattern_a_opaque_wrapped_listener_predicate_and_forwarding() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let mux = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        rt.clone(),
        |wire| wire.first() == Some(&0x01) && wire.len() >= 8,
    )
    .await
    .unwrap();
    let addr = mux.local_addr();

    // Pattern B registration APIs MUST fail closed on Pattern A opaque muxes.
    assert_eq!(
        mux.register_sub_mux_range(0x80..=0x81, |_| true)
            .unwrap_err(),
        CoreError::InvalidParameter
    );

    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Rejected by stack-only opening predicate (wrong byte 0 / too short).
    peer.send_to(&[0x03, 1, 2, 3, 4, 5, 6, 7], addr)
        .await
        .unwrap();
    peer.send_to(&[0x01, 1, 2], addr).await.unwrap();
    assert!(
        wait_until(
            || mux.stats().precheck_drops_total >= 2,
            Duration::from_secs(1)
        )
        .await
    );
    assert_eq!(mux.stats().active_peers, 0);

    // Valid opening frame accepted cleanly; subsequent non-0x01 frames flow to same peer link.
    let init_frame = [0x01, 1, 2, 3, 4, 5, 6, 7];
    peer.send_to(&init_frame, addr).await.unwrap();

    let link = tokio::time::timeout(Duration::from_secs(2), mux.accept_link())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(link.caps().mtu(), DEFAULT_IPV4_UDP_BASE_MTU);
    let rx1 = link.recv().await.unwrap();
    assert_eq!(rx1.payload(), &init_frame);

    let data_frame = [0x03, 9, 8, 7];
    peer.send_to(&data_frame, addr).await.unwrap();
    let rx2 = link.recv().await.unwrap();
    assert_eq!(rx2.payload(), &data_frame);

    link.send(PacketBuf::from_payload(b"\x41resp"))
        .await
        .unwrap();
    let mut buf = [0u8; 32];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"\x41resp");

    mux.shutdown();
    mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// UDP MTU Modes & TrySendError Packet Recovery
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_mtu_modes_and_try_send_error_preserve_packet_and_mtu_sender() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink_loc = format_socket_addr_locator(sink.local_addr().unwrap());

    // 1. ConservativeBase initializes at DATAGRAM_MTU (1232) and returns packet untouched on oversize.
    let conservative_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    let c_link = conservative_mux.open_link(&sink_loc).await.unwrap();
    assert_eq!(c_link.caps().mtu(), DATAGRAM_MTU);

    // Opening the same locator deduplicates onto the exact same LinkId.
    let c_link_dup = conservative_mux.open_link(&sink_loc).await.unwrap();
    assert_eq!(c_link.link_id(), c_link_dup.link_id());

    let mut oversize = PacketBuf::from_payload(&vec![0x5Au8; 1300]);
    oversize.prepend_header(&[0x11, 0x22]).unwrap();
    let orig_headroom = oversize.headroom();
    let orig_tailroom = oversize.tailroom();
    let orig_payload = oversize.payload().to_vec();

    let err = c_link.try_send(oversize).unwrap_err();
    assert_eq!(err.error, CoreError::MtuTooSmall(DATAGRAM_MTU));
    assert_eq!(err.packet.payload(), orig_payload.as_slice());
    assert_eq!(err.packet.headroom(), orig_headroom);
    assert_eq!(err.packet.tailroom(), orig_tailroom);

    // Extension sub-mux reduces effective MTU by EXTENSION_HEADER_LEN (9 B) and preserves packet.
    let ext_sub = conservative_mux
        .register_extension_sub_mux("org.example.mtu-ext", |_| true)
        .unwrap();
    let ext_link = ext_sub.open_link(&sink_loc).await.unwrap();
    let expected_ext_mtu = DATAGRAM_MTU - EXTENSION_HEADER_LEN as u16;
    assert_eq!(ext_link.caps().mtu(), expected_ext_mtu);
    let ext_oversize = PacketBuf::from_payload(&vec![0x33u8; usize::from(expected_ext_mtu) + 1]);
    let ext_orig_headroom = ext_oversize.headroom();
    let ext_orig_tailroom = ext_oversize.tailroom();
    let ext_err = ext_link.try_send(ext_oversize).unwrap_err();
    assert_eq!(ext_err.error, CoreError::MtuTooSmall(expected_ext_mtu));
    assert_eq!(ext_err.packet.headroom(), ext_orig_headroom);
    assert_eq!(ext_err.packet.tailroom(), ext_orig_tailroom);

    // 2. InterfaceCeiling initializes at 1472 B (IPv4) so stacked NoiseLink (-29 B = 1443 B)
    //    exposes probeable ceiling > 1232 B cleanly, and oversize never collapses MtuSender to 1232!
    let ceiling_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        rt.clone(),
    )
    .await
    .unwrap();
    let ceil_link = ceiling_mux.open_link(&sink_loc).await.unwrap();
    assert_eq!(ceil_link.caps().mtu(), DEFAULT_IPV4_UDP_BASE_MTU);
    assert_eq!(ceil_link.caps().with_overhead(29).mtu(), 1443);

    // Sending 1400 B succeeds on loopback under InterfaceCeiling.
    ceil_link
        .try_send(PacketBuf::from_payload(&vec![0xABu8; 1400]))
        .unwrap();
    let mut rx_buf = [0u8; 1600];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1400);

    // Sending 1473 B returns MtuTooSmall(1472) with packet untouched AND MtuWatch still at 1472.
    let too_big = PacketBuf::from_payload(&vec![0xCDu8; 1473]);
    let TrySendError { error, packet } = ceil_link.try_send(too_big).unwrap_err();
    assert_eq!(error, CoreError::MtuTooSmall(DEFAULT_IPV4_UDP_BASE_MTU));
    assert_eq!(packet.len(), 1473);
    assert_eq!(packet.headroom(), HEADROOM_BYTES);
    assert_eq!(packet.tailroom(), TAILROOM_BYTES);
    assert_eq!(ceil_link.caps().mtu(), DEFAULT_IPV4_UDP_BASE_MTU);

    // Closing link returns TrySendError(Closed, packet) untouched.
    ceil_link.close();
    let closed_err = ceil_link.try_send(packet).unwrap_err();
    assert_eq!(closed_err.error, CoreError::Closed);
    assert_eq!(closed_err.packet.len(), 1473);
    assert_eq!(closed_err.packet.headroom(), HEADROOM_BYTES);
    assert_eq!(closed_err.packet.tailroom(), TAILROOM_BYTES);

    conservative_mux.shutdown();
    ceiling_mux.shutdown();
    conservative_mux.wait_stopped().await;
    ceiling_mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// Janitor `serve_on_scope`: Detach Rejected & Idle Peers + Await `closed()`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_serve_on_scope_janitor_detaches_rejected_and_idle_peers_cleanly() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let fast_limits = UdpIngressLimits {
        max_peers: 64,
        max_provisional_peers: 32,
        per_peer_queue_cap: 32,
        provisional_ttl: Duration::from_millis(80),
        idle_ttl: Duration::from_millis(120),
    };

    // Part A: Rejected peer (DenyAllAuthorizer) detached after `provisional_ttl`.
    {
        let deny_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        let _ep = deny_scope
            .publish_datagram_endpoint(
                "dg",
                DATAGRAM_MIN_MTU,
                Arc::new(DatagramEchoEndpoint {
                    runtime: rt.clone(),
                }),
            )
            .unwrap();

        let srv_mux = UdpSocketMux::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpConfig::default().with_limits(fast_limits),
            rt.clone(),
        )
        .await
        .unwrap();
        let srv_addr = srv_mux.local_addr();
        let handle = srv_mux.serve_on_scope(Arc::clone(&deny_scope));

        let cli_mux = Arc::new(
            UdpSocketMux::bind(
                "127.0.0.1:0".parse().unwrap(),
                UdpConfig::default(),
                rt.clone(),
            )
            .await
            .unwrap(),
        );
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        origin
            .register_datagram_carrier("udp", Arc::clone(&cli_mux))
            .unwrap();

        let path = ExplicitPath::direct(1, "udp", format_socket_addr_locator(srv_addr));
        let Err(dial_err) = origin
            .dial_datagram_via(deny_scope.public_key(), "dg", DATAGRAM_MIN_MTU, path)
            .await
        else {
            panic!("DenyAllAuthorizer must deny dial");
        };
        assert_eq!(dial_err, CoreError::Denied);

        assert!(
            wait_until(
                || srv_mux.stats().evictions_total >= 1 && srv_mux.stats().active_peers == 0,
                Duration::from_secs(2)
            )
            .await,
            "janitor must detach Rejected peer after provisional_ttl and reclaim slot; stats={:?}",
            srv_mux.stats()
        );

        handle.stop();
        handle.wait_stopped().await;
        srv_mux.shutdown();
        cli_mux.shutdown();
        srv_mux.wait_stopped().await;
        cli_mux.wait_stopped().await;
    }

    // Part B: Admitted peer going idle past `idle_ttl` detached cleanly, and re-dialing from
    // the exact same client SocketAddr succeeds immediately with zero `CoreError::Busy`.
    {
        let allow_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let _ep = allow_scope
            .publish_datagram_endpoint(
                "dg",
                DATAGRAM_MIN_MTU,
                Arc::new(DatagramEchoEndpoint {
                    runtime: rt.clone(),
                }),
            )
            .unwrap();

        let srv_mux = UdpSocketMux::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpConfig::default().with_limits(fast_limits),
            rt.clone(),
        )
        .await
        .unwrap();
        let srv_addr = srv_mux.local_addr();
        let handle = srv_mux.serve_on_scope(Arc::clone(&allow_scope));

        let cli_mux = Arc::new(
            UdpSocketMux::bind(
                "127.0.0.1:0".parse().unwrap(),
                UdpConfig::default(),
                rt.clone(),
            )
            .await
            .unwrap(),
        );
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        origin
            .register_datagram_carrier("udp", Arc::clone(&cli_mux))
            .unwrap();

        let path1 = ExplicitPath::direct(1, "udp", format_socket_addr_locator(srv_addr));
        let sess1 = origin
            .dial_datagram_via(allow_scope.public_key(), "dg", DATAGRAM_MIN_MTU, path1)
            .await
            .unwrap();
        sess1
            .send_wait(PacketBuf::from_payload(b"first-round"))
            .await
            .unwrap();
        assert_eq!(sess1.recv().await.unwrap().payload(), b"first-round");

        assert!(
            wait_until(
                || srv_mux.stats().admitted_peers == 1,
                Duration::from_secs(1)
            )
            .await,
            "peer must promote to admitted; stats={:?}",
            srv_mux.stats()
        );

        // Close session so zero circuits remain active; janitor must detach after `idle_ttl`.
        sess1.close();
        drop(sess1);

        assert!(
            wait_until(
                || srv_mux.stats().evictions_total >= 1 && srv_mux.stats().active_peers == 0,
                Duration::from_secs(2)
            )
            .await,
            "janitor must detach idle admitted peer and await closed(); stats={:?}",
            srv_mux.stats()
        );

        // Immediate re-dial from exact same client socket succeeds with zero CoreError::Busy!
        let path2 = ExplicitPath::direct(2, "udp", format_socket_addr_locator(srv_addr));
        let sess2 = origin
            .dial_datagram_via(allow_scope.public_key(), "dg", DATAGRAM_MIN_MTU, path2)
            .await
            .expect("re-dial after janitor detach + closed().await must succeed");
        sess2
            .send_wait(PacketBuf::from_payload(b"second-round"))
            .await
            .unwrap();
        assert_eq!(sess2.recv().await.unwrap().payload(), b"second-round");
        sess2.close();

        // Part C: Explicit same-LinkId detach() + closed().await -> re-attach without Busy.
        let manual_link = cli_mux
            .open_link(&format_socket_addr_locator(srv_addr))
            .await
            .unwrap();
        let standalone = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        let ing1 = standalone.attach_datagram(manual_link.clone()).unwrap();
        ing1.detach();
        assert_eq!(ing1.closed().await, CoreError::Closed);
        let ing2 = standalone
            .attach_datagram(manual_link)
            .expect("re-attaching exact same LinkId after closed().await must not return Busy");
        ing2.detach();
        let _ = ing2.closed().await;

        handle.stop();
        handle.wait_stopped().await;
        srv_mux.shutdown();
        cli_mux.shutdown();
        srv_mux.wait_stopped().await;
        cli_mux.wait_stopped().await;
    }
}

// ---------------------------------------------------------------------------
// Dual-Stack `::ffff:127.0.0.1` Canonicalization & Unconnected ICMP Survival
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_dual_stack_ipv4_mapped_canonicalization_and_econnrefused_survival() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    // 1. Dual-stack IPv6 socket canonicalizes `::ffff:127.0.0.1:p` identically to `127.0.0.1:p`.
    if let Ok(dual_mux) = UdpSocketMux::bind_opaque(
        "[::]:0".parse().unwrap(),
        UdpConfig::default()
            .with_only_v6(false)
            .with_source_tag_mode(SourceTagMode::IpAndPort),
        rt.clone(),
        |wire| !wire.is_empty(),
    )
    .await
    {
        let dual_port = dual_mux.local_addr().port();
        let peer_v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_v4_addr = peer_v4.local_addr().unwrap();

        let loc_v4 = format_socket_addr_locator(peer_v4_addr);
        let loc_mapped =
            format!("[::ffff:{}]:{}", peer_v4_addr.ip(), peer_v4_addr.port()).into_bytes();

        let link_v4 = dual_mux.open_link(&loc_v4).await.unwrap();
        let link_mapped = dual_mux.open_link(&loc_mapped).await.unwrap();

        assert_eq!(link_v4.link_id(), link_mapped.link_id());
        assert_eq!(link_v4.peer_addr(), peer_v4_addr);
        assert_eq!(link_v4.source_tag(), link_mapped.source_tag());

        // Real IPv4 packet arriving on dual-stack IPv6 socket routes to canonical `link_v4`!
        let dual_v4_target: SocketAddr = format!("127.0.0.1:{dual_port}").parse().unwrap();
        peer_v4
            .send_to(b"hello-dual-stack", dual_v4_target)
            .await
            .unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), link_v4.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.payload(), b"hello-dual-stack");

        // Reply back over dual-stack socket reaches IPv4 peer cleanly.
        link_v4
            .send(PacketBuf::from_payload(b"reply-dual-stack"))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_v4.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"reply-dual-stack");

        dual_mux.shutdown();
        dual_mux.wait_stopped().await;
    }

    // 2. Transient unconnected-UDP `ECONNREFUSED` ICMP errors are swallowed without killing mux.
    let closed_port_addr = {
        let ephemeral = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ephemeral.local_addr().unwrap()
        // Dropped immediately -> port closed -> loopback triggers ICMP Port Unreachable.
    };

    let resilient_mux = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
        |wire| !wire.is_empty(),
    )
    .await
    .unwrap();

    let dead_link = resilient_mux
        .open_link(&format_socket_addr_locator(closed_port_addr))
        .await
        .unwrap();
    for _ in 0..3 {
        let _ = dead_link.try_send(PacketBuf::from_payload(b"probe-closed-port"));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Mux MUST still be 100% alive and deliver traffic to/from a healthy peer.
    let live_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    live_peer
        .send_to(b"still-alive", resilient_mux.local_addr())
        .await
        .unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), resilient_mux.accept_link())
        .await
        .unwrap()
        .unwrap();
    let rx = accepted.recv().await.unwrap();
    assert_eq!(rx.payload(), b"still-alive");

    resilient_mux.shutdown();
    resilient_mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// PR-0012: `DG_PADDED (0x21)` Unknown-Peer UDP Admission + `PadPolicy` Wiring
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dg_padded_unknown_peer_udp_admission_and_nested_rejection() {
    use confluence_core::wire::outer::DG_PADDED;
    use confluence_std_util::pad::FixedPadPolicy;

    let rt = TokioRuntime::from_current().into_core_runtime();

    let server_kp = ScopeKeypair::generate();
    let server_pk = server_kp.public_key();
    let server_scope = confluence_core::testing::test_scope_builder(server_kp, rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let _ep = server_scope
        .publish_datagram_endpoint(
            "echo-dg",
            DATAGRAM_MIN_MTU,
            Arc::new(DatagramEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    let server_node = Node::builder(rt.clone()).build();
    server_node.add_scope(Arc::clone(&server_scope)).unwrap();

    // Server binds Pattern B `CoreUdpDemux` with `serve_on_node`, using a PadPolicy on replies too.
    let server_pad: Arc<dyn confluence_core::channel::PadPolicy> =
        Arc::new(FixedPadPolicy::uniform(48));
    let server_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap()
    .with_pad_policy(Some(Arc::clone(&server_pad)));
    let server_addr = server_mux.local_addr();
    let _serve = server_mux.serve_on_node(Arc::clone(&server_node));

    // Client configures `FixedPadPolicy::uniform(64)` on its `UdpSocketMux` so Core wraps the
    // very first unknown-peer `SETUP_FWD` inside `DG_PADDED (0x21)` on the wire!
    let client_pad: Arc<dyn confluence_core::channel::PadPolicy> =
        Arc::new(FixedPadPolicy::uniform(64));
    let client_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap()
    .with_pad_policy(Some(Arc::clone(&client_pad)));

    let client_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    client_scope
        .register_datagram_carrier("udp", client_mux.clone())
        .unwrap();

    let path = ExplicitPath::direct(1, "udp", format_socket_addr_locator(server_addr));
    let dg = client_scope
        .dial_datagram_via(server_pk, "echo-dg", DATAGRAM_MIN_MTU, path)
        .await
        .expect("unknown-peer DG_PADDED-wrapped SETUP_FWD must be admitted through UdpSocketMux");

    dg.send_wait(PacketBuf::from_payload(b"dg-padded-loopback-ok"))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), dg.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload(), b"dg-padded-loopback-ok");
    assert!(
        wait_until(
            || server_mux.stats().admitted_peers == 1,
            Duration::from_secs(2)
        )
        .await,
        "DG_PADDED peer must be promoted to admitted"
    );

    // Inject nested `DG_PADDED(DG_PADDED(...))` and truncated `DG_PADDED` from an unknown raw UDP
    // peer: both MUST fail stack-only precheck without admitting any provisional peer!
    let rogue = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let drops_before = server_mux.stats().precheck_drops_total;
    // Nested DG_PADDED: [0x21 | pad_len=4 | 0x21 | pad_len=4 | 0x11 ... | zeros]
    let mut nested = vec![DG_PADDED, 0x00, 0x04, DG_PADDED, 0x00, 0x04, 0x11, 0xAA, 0xBB];
    nested.extend_from_slice(&[0u8; 8]);
    rogue.send_to(&nested, server_addr).await.unwrap();
    // Truncated DG_PADDED: [0x21, 0x00]
    rogue.send_to(&[DG_PADDED, 0x00], server_addr).await.unwrap();

    assert!(
        wait_until(
            || server_mux.stats().precheck_drops_total >= drops_before + 2,
            Duration::from_secs(2)
        )
        .await,
        "malformed/nested DG_PADDED from unknown peer must increment precheck_drops_total"
    );
    assert_eq!(server_mux.stats().provisional_peers, 0);
    assert_eq!(server_mux.stats().admitted_peers, 1);

    dg.close();
    client_mux.shutdown();
    server_mux.shutdown();
    client_mux.wait_stopped().await;
    server_mux.wait_stopped().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pad_policy_propagation_through_tcp_udp_peeked_and_extension_carriers() {
    use confluence_core::channel::{PadFrameKind, PadPolicy};
    use confluence_std_util::pad::FixedPadPolicy;

    let rt = TokioRuntime::from_current().into_core_runtime();
    let policy_c: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(37));
    let policy_s: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(53));

    // 1. TCP carrier, TCP listener, SharedStreamDemuxListener (`PeekedStream`), and
    //    `ExtensionStreamCarrier` (`ExtensionClientStream`) all preserve `pad_policy()`.
    let raw_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap()
    .with_pad_policy(Some(Arc::clone(&policy_s)));
    let tcp_addr = raw_listener.local_addr();
    let demux =
        SharedStreamDemuxListener::new(raw_listener, rt.clone(), StreamDemuxConfig::default());
    let ext_sub = demux
        .register_extension_route("pad-policy-ext-test")
        .unwrap();
    demux.start();

    let base_carrier =
        TcpCarrier::new(TcpConfig::default(), Arc::clone(&rt.clock))
            .with_pad_policy(Some(Arc::clone(&policy_c)));
    let ext_carrier =
        ExtensionStreamCarrier::new(base_carrier.clone(), "pad-policy-ext-test").unwrap();

    let tcp_loc = format_socket_addr_locator(tcp_addr);
    let client_ext_stream = ext_carrier.dial_stream(&tcp_loc).await.unwrap();
    assert_eq!(
        client_ext_stream
            .pad_policy()
            .expect("ExtensionClientStream must forward inner pad_policy")
            .pad_len(PadFrameKind::Setup, 0, 100),
        37
    );
    // `SharedStreamDemuxListener` peeks the 10-byte `[0xFF | ext_id:8B | inner_op:1B]` prefix
    // before surfacing the `PeekedStream` to `ext_sub.accept()`.
    let (_, mut cw) = client_ext_stream.into_halves();
    cw.write_all(&[0x01]).await.unwrap();
    cw.flush().await.unwrap();

    let server_ext_stream = tokio::time::timeout(Duration::from_secs(2), ext_sub.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        server_ext_stream
            .pad_policy()
            .expect("PeekedStream must forward TcpStream pad_policy")
            .pad_len(PadFrameKind::Setup, 0, 100),
        53
    );

    // 2. UDP mux and `UdpSubMux` propagate their per-domain `pad_policy()`.
    let udp_mux = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap()
    .with_pad_policy(Some(Arc::clone(&policy_c)));
    let sub_mux = udp_mux
        .register_extension_sub_mux("pad-policy-udp-sub", |_| true)
        .unwrap()
        .with_pad_policy(Some(Arc::clone(&policy_s)));

    let peer_loc = format_socket_addr_locator("127.0.0.1:4433".parse().unwrap());
    let primary_link = udp_mux.open_link(&peer_loc).await.unwrap();
    let sub_link = sub_mux.open_link(&peer_loc).await.unwrap();

    assert_eq!(
        primary_link
            .pad_policy()
            .expect("UdpPeerLink must report UdpSocketMux pad_policy")
            .pad_len(PadFrameKind::Data, 0, 100),
        37
    );
    assert_eq!(
        sub_link
            .pad_policy()
            .expect("UdpPeerLink in UdpSubMux must report sub-mux pad_policy")
            .pad_len(PadFrameKind::Data, 0, 100),
        53
    );

    demux.shutdown();
    udp_mux.shutdown();
    udp_mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// SU-02: Linux Loopback Oversize EMSGSIZE Isolation Between Distinct Peers
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn su_02_linux_loopback_peer_a_oversize_emsgsize_does_not_kill_peer_b() {
    let tokio_rt = TokioRuntime::from_current();
    let rt = tokio_rt.runtime();

    let mux = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default()
            .with_base_mtu(u16::MAX)
            .with_mtu_mode(UdpMtuMode::InterfaceCeiling)
            .with_enable_df(true)
            .with_enable_recverr(true),
        rt,
        |wire| !wire.is_empty(),
    )
    .await
    .unwrap();

    let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let link_a = mux
        .open_link(&format_socket_addr_locator(peer_a.local_addr().unwrap()))
        .await
        .unwrap();
    let link_b = mux
        .open_link(&format_socket_addr_locator(peer_b.local_addr().unwrap()))
        .await
        .unwrap();

    // Send a genuinely oversize IPv4 UDP datagram (> 65507 B max IPv4 UDP payload) to Peer A,
    // triggering a real OS `EMSGSIZE` error on the shared socket.
    let oversize_err = link_a
        .send(PacketBuf::from_payload(&vec![0xABu8; 65_510]))
        .await
        .unwrap_err();
    assert!(
        matches!(oversize_err, CoreError::MtuTooSmall(_)),
        "expected genuine oversize send to Peer A to report MtuTooSmall, got {:?}",
        oversize_err
    );

    // Immediately send a small 64 B datagram to Peer B over the exact same shared UDP socket:
    // MUST succeed without emitting `MtuTooSmall`!
    link_b
        .send(PacketBuf::from_payload(&[0xCDu8; 64]))
        .await
        .expect("Peer A's EMSGSIZE must never poison Peer B's small packet send");

    let mut rx_buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rx_buf[..n], &[0xCDu8; 64]);

    mux.shutdown();
    mux.wait_stopped().await;
}

// ---------------------------------------------------------------------------
// SU-03: Shared Outbound/Inbound `UdpPeerLink` Survival, Re-Accept & Prompt Stop
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn su_03_shared_outbound_inbound_udp_link_no_deadlock_no_wedge_prompt_stop() {
    use std::sync::atomic::AtomicBool;

    use confluence_core::testing::VirtualClock;

    struct ToggleAuthorizer {
        allow: Arc<AtomicBool>,
    }

    impl Authorizer for ToggleAuthorizer {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let allowed = self.allow.load(Ordering::Acquire);
            Box::pin(async move {
                if allowed {
                    Ok(Lease::new(Duration::from_secs(60)))
                } else {
                    Err(AuthDenied::Denied)
                }
            })
        }
    }

    // Drive real Tokio loopback UDP sockets with a deterministic `VirtualClock` so we can
    // advance past `provisional_ttl` deterministically without wall-clock flakiness.
    let tokio_rt = TokioRuntime::from_current();
    let vclock = VirtualClock::new();
    let rt = Runtime::new(
        Arc::clone(&vclock) as Arc<dyn confluence_core::runtime::Clock>,
        Arc::clone(&tokio_rt.runtime().spawner),
    );

    let limits = UdpIngressLimits {
        max_peers: 64,
        max_provisional_peers: 32,
        per_peer_queue_cap: 32,
        provisional_ttl: Duration::from_secs(10),
        idle_ttl: Duration::from_secs(120),
    };

    // Node A: shared outbound + inbound `UdpSocketMux` with `serve_on_node`, initially denying
    // inbound dials so Peer B's first reverse `SETUP_FWD` is rejected.
    let allow_inbound_a = Arc::new(AtomicBool::new(false));
    let node_a = Node::builder(rt.clone()).build();
    let scope_a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(ToggleAuthorizer {
            allow: Arc::clone(&allow_inbound_a),
        }))
        .build();
    let _ep_a = scope_a
        .publish_datagram_endpoint(
            "dg-echo",
            DATAGRAM_MIN_MTU,
            Arc::new(DatagramEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    node_a.add_scope(Arc::clone(&scope_a)).unwrap();

    let mux_a = Arc::new(
        UdpSocketMux::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpConfig::default().with_limits(limits),
            rt.clone(),
        )
        .await
        .unwrap(),
    );
    let addr_a = mux_a.local_addr();
    scope_a
        .register_datagram_carrier("udp", Arc::clone(&mux_a))
        .unwrap();
    let serve_handle_a = mux_a.serve_on_node(Arc::clone(&node_a));

    // Node B: allows inbound dials from A and can also dial A back over its shared `mux_b`.
    let node_b = Node::builder(rt.clone()).build();
    let scope_b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let _ep_b = scope_b
        .publish_datagram_endpoint(
            "dg-echo",
            DATAGRAM_MIN_MTU,
            Arc::new(DatagramEchoEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    node_b.add_scope(Arc::clone(&scope_b)).unwrap();

    let mux_b = Arc::new(
        UdpSocketMux::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpConfig::default().with_limits(limits),
            rt.clone(),
        )
        .await
        .unwrap(),
    );
    let addr_b = mux_b.local_addr();
    scope_b
        .register_datagram_carrier("udp", Arc::clone(&mux_b))
        .unwrap();
    let serve_handle_b = mux_b.serve_on_node(Arc::clone(&node_b));

    // 1. Open active outbound `E2eDatagram` A -> B over shared `mux_a`.
    let path_ab_1 = ExplicitPath::direct(1, "udp", format_socket_addr_locator(addr_b));
    let sess_ab_1 = tokio::time::timeout(
        Duration::from_secs(2),
        scope_a.dial_datagram_via(scope_b.public_key(), "dg-echo", DATAGRAM_MIN_MTU, path_ab_1),
    )
    .await
    .unwrap()
    .expect("initial outbound dial A->B must succeed");
    sess_ab_1
        .send_wait(PacketBuf::from_payload(b"outbound-initial"))
        .await
        .unwrap();
    let echo1 = tokio::time::timeout(Duration::from_secs(2), sess_ab_1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo1.payload(), b"outbound-initial");

    // 2. While `sess_ab_1` is active (`outbound_refs >= 1` on Node A's shared link to B),
    //    trigger a rejected inbound `SETUP_FWD` from B -> A.
    let path_ba_rej = ExplicitPath::direct(2, "udp", format_socket_addr_locator(addr_a));
    let rejected_res = tokio::time::timeout(
        Duration::from_secs(2),
        scope_b.dial_datagram_via(
            scope_a.public_key(),
            "dg-echo",
            DATAGRAM_MIN_MTU,
            path_ba_rej,
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        rejected_res.err(),
        Some(CoreError::Denied),
        "B->A dial while allow_inbound_a=false must be denied"
    );

    // 3. Advance virtual clock past `provisional_ttl` (`10 s`) so Node A's janitor sweeps the
    //    rejected `TrackedIngress` and detaches inbound ownership on the shared link.
    for _ in 0..15 {
        vclock.advance(Duration::from_secs(1));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 4(a). Active outbound session A -> B MUST stay alive after provisional_ttl sweep!
    sess_ab_1
        .send_wait(PacketBuf::from_payload(b"still-alive-after-sweep"))
        .await
        .unwrap();
    let echo2 = tokio::time::timeout(Duration::from_secs(2), sess_ab_1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo2.payload(), b"still-alive-after-sweep");

    // 4(b). A second outbound dial A -> B MUST succeed immediately WITHOUT deadlocking on
    //       `st.retiring` or hitting `Timeout` (even with zero virtual clock advancement)!
    let path_ab_2 = ExplicitPath::direct(3, "udp", format_socket_addr_locator(addr_b));
    let sess_ab_2 = tokio::time::timeout(
        Duration::from_secs(2),
        scope_a.dial_datagram_via(scope_b.public_key(), "dg-echo", DATAGRAM_MIN_MTU, path_ab_2),
    )
    .await
    .expect("second outbound dial A->B must not deadlock in open_link")
    .expect("second outbound dial A->B must succeed without Timeout");
    sess_ab_2
        .send_wait(PacketBuf::from_payload(b"second-outbound"))
        .await
        .unwrap();
    let echo3 = tokio::time::timeout(Duration::from_secs(2), sess_ab_2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo3.payload(), b"second-outbound");

    // 4(c). Enable inbound authorization on A: a legitimate inbound dial B -> A MUST succeed
    //       (proving `entry.inbound_accepted` was reset to `false` when inbound was detached)!
    allow_inbound_a.store(true, Ordering::Release);
    let path_ba_ok = ExplicitPath::direct(4, "udp", format_socket_addr_locator(addr_a));
    let sess_ba = tokio::time::timeout(
        Duration::from_secs(2),
        scope_b.dial_datagram_via(
            scope_a.public_key(),
            "dg-echo",
            DATAGRAM_MIN_MTU,
            path_ba_ok,
        ),
    )
    .await
    .expect("legitimate inbound dial B->A must complete promptly")
    .expect("legitimate inbound dial B->A must not stay wedged after prior rejection sweep");
    sess_ba
        .send_wait(PacketBuf::from_payload(b"legitimate-inbound"))
        .await
        .unwrap();
    let echo4 = tokio::time::timeout(Duration::from_secs(2), sess_ba.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo4.payload(), b"legitimate-inbound");

    // 4(d). `serve_handle_a.stop()` + `wait_stopped()` MUST complete promptly even while both
    //       outbound sessions (`sess_ab_1`, `sess_ab_2`) remain active, AND outbound traffic must
    //       continue working!
    serve_handle_a.stop();
    tokio::time::timeout(Duration::from_secs(2), serve_handle_a.wait_stopped())
        .await
        .expect("serve_handle_a.stop() must complete promptly while outbound traffic is active");

    sess_ab_1
        .send_wait(PacketBuf::from_payload(b"alive-after-serve-stop"))
        .await
        .unwrap();
    let echo5 = tokio::time::timeout(Duration::from_secs(2), sess_ab_1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo5.payload(), b"alive-after-serve-stop");

    sess_ab_1.close();
    sess_ab_2.close();
    sess_ba.close();
    serve_handle_b.stop();
    tokio::time::timeout(Duration::from_secs(2), serve_handle_b.wait_stopped())
        .await
        .unwrap();
    mux_a.shutdown();
    mux_b.shutdown();
    mux_a.wait_stopped().await;
    mux_b.wait_stopped().await;
}
