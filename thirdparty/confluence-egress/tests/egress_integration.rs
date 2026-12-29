//! End-to-end integration tests for `confluence-egress`:
//! 1. Full 2-hop chain (`Client -> Transit -> Exit`) for TCP SOCKS5 (TLS-padded & plain HTTP),
//!    UDP SOCKS5 (`UDP ASSOCIATE` over `StripedStreamDatagram` + `NoiseLink`), and `EgressAcl` denial.
//! 2. Automatic `FailoverPathSource` failover when the primary transit goes down.
//! 3. Dual-relay passive endpoint failover and 2-hop chained relay routing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::time::Duration;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use confluence_core::auth::Credential;
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::{Node, Plane, ScopeKeypair, StaticTransit};
use confluence_egress::{
    EgressAcl, EgressConfig, EgressDatagramEndpoint, EgressEndpointStats, EgressStreamEndpoint,
    Ipv4Cidr, Socks5EgressConfig, Socks5EgressProxy, StreamPoolConfig,
};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener, UdpConfig, UdpSocketMux};
use confluence_std_policy::static_auth::{
    PeerMatch, StaticAuthorizer, StaticCredentials, StaticRule, TargetMatch,
};
use confluence_std_routing::{FailoverPathSource, RouteCandidate, StaticPathTable};
use confluence_std_tokio::tokio_runtime;
use confluence_std_transport::{
    LinkKeypair, MuxConfig, MuxStreamCarrier, MuxStreamListener, NoiseLinkConfig,
    NoiseLinkDatagramCarrier, NoiseLinkDatagramListener, NoiseLinkStreamCarrier,
    NoiseLinkStreamListener, PeerKeyPolicy, StripedConfig, StripedStreamDatagramCarrier,
    StripedStreamDatagramListener,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream, UdpSocket};

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        let _ = s.shutdown().await;
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_tcp_banner_server() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"SSH-2.0-ConfluenceTest\r\n").await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], src).await;
        }
    });
    addr
}

async fn socks5_connect_v4(socks_addr: SocketAddr, target: SocketAddr) -> (u8, TokioTcpStream) {
    let mut s = TokioTcpStream::connect(socks_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    s.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [0x05, 0x00]);

    let SocketAddr::V4(v4) = target else {
        panic!("expected IPv4 target");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 0x05);
    (rep[1], s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hop_egress_tcp_udp_tls_pad_acl_and_failover() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let tcp_echo_addr = spawn_tcp_echo().await;
    let tcp_banner_addr = spawn_tcp_banner_server().await;
    let udp_echo_addr = spawn_udp_echo().await;

    let client_kp = ScopeKeypair::generate();
    let client_pk = client_kp.public_key();
    let transit_kp = ScopeKeypair::generate();
    let transit_pk = transit_kp.public_key();
    let exit_kp = ScopeKeypair::generate();
    let exit_pk = exit_kp.public_key();

    let transit_link_kp = LinkKeypair::generate();
    let transit_link_pk = transit_link_kp.public_key();
    let exit_link_kp = LinkKeypair::generate();
    let _exit_link_pk = exit_link_kp.public_key();

    let transit_cred = Credential::from_slice(b"transit-hop-secret").unwrap();
    let exit_cred = Credential::from_slice(b"exit-node-secret").unwrap();

    // --- Exit Node ---
    // Allow only 127.0.0.1/32 for local echo targets while still blocking 10.0.0.0/8 & 100.64.0.0/10.
    let exit_acl =
        EgressAcl::public_internet_only().with_allow_v4(Ipv4Cidr::new(Ipv4Addr::LOCALHOST, 32));
    let exit_stats = EgressEndpointStats::new();
    let exit_auth = Arc::new(StaticAuthorizer::new());
    for ep in ["egress/tcp", "egress/udp"] {
        exit_auth
            .add_rule(
                StaticRule::new(PeerMatch::Exact(client_pk), TargetMatch::endpoint(ep, None))
                    .with_credential(exit_cred.clone()),
            )
            .unwrap();
    }
    let exit_node = Node::builder(rt.clone()).build();
    let exit_scope = confluence_core::testing::test_scope_builder(exit_kp, rt.clone())
        .with_authorizer(exit_auth)
        .build();
    exit_node.add_scope(Arc::clone(&exit_scope)).unwrap();
    let exit_egress_cfg = EgressConfig::default().with_acl(exit_acl);
    let _g1 = exit_scope
        .publish_stream_endpoint(
            "egress/tcp",
            Arc::new(EgressStreamEndpoint::new(
                rt.clone(),
                exit_egress_cfg.clone(),
                Arc::clone(&exit_stats),
            )),
        )
        .unwrap();
    let _g2 = exit_scope
        .publish_datagram_endpoint(
            "egress/udp",
            DATAGRAM_MIN_MTU,
            Arc::new(EgressDatagramEndpoint::new(
                rt.clone(),
                exit_egress_cfg,
                Arc::clone(&exit_stats),
            )),
        )
        .unwrap();

    let link_policy = PeerKeyPolicy::AllowedKeys(vec![transit_link_pk]);

    // Exit NoiseLink+Mux TCP listener (from Transit)
    let exit_raw_tcp = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_noise_tcp_addr = exit_raw_tcp.local_addr();
    let exit_link_pk = exit_link_kp.public_key();
    let exit_link_psks: Arc<dyn confluence_core::PskProvider> =
        Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(exit_link_pk));
    let exit_noise_st = NoiseLinkStreamListener::new(
        exit_raw_tcp,
        exit_link_kp.clone(),
        link_policy.clone(),
        Arc::clone(&exit_link_psks),
        NoiseLinkConfig::default(),
        rt.clone(),
    );
    let exit_mux_in = MuxStreamListener::new(exit_noise_st, MuxConfig::default(), rt.clone());
    let exit_n1 = Arc::clone(&exit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = exit_n1.serve_stream_listener(exit_mux_in).await;
    }));

    // Exit NoiseLink UDP listener (from Transit)
    let exit_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
        exit_link_kp.opening_predicate().into_fn(),
    )
    .await
    .unwrap();
    let exit_noise_udp_addr = exit_udp.local_addr();
    let exit_noise_dg = NoiseLinkDatagramListener::new(
        exit_udp.clone(),
        exit_link_kp,
        link_policy,
        exit_link_psks,
        NoiseLinkConfig::default(),
        rt.clone(),
    );
    let exit_n2 = Arc::clone(&exit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = exit_n2.serve_datagram_listener(exit_noise_dg).await;
    }));

    // Exit direct failover TCP listener (simulating direct reverse-proxy loopback)
    let exit_direct_tcp = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_direct_addr = exit_direct_tcp.local_addr();
    let exit_n3 = Arc::clone(&exit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = exit_n3.serve_stream_listener(exit_direct_tcp).await;
    }));

    // --- Transit Node ---
    let transit_auth = Arc::new(StaticAuthorizer::new());
    transit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::transit_exact("transit/exit", None),
            )
            .with_credential(transit_cred.clone()),
        )
        .unwrap();
    let transit_node = Node::builder(rt.clone()).build();
    let transit_scope = confluence_core::testing::test_scope_builder(transit_kp, rt.clone())
        .with_authorizer(transit_auth)
        .build();
    transit_node.add_scope(Arc::clone(&transit_scope)).unwrap();

    let transit_exit_link_psk =
        confluence_core::testing::TestPairwisePsks::pair_psk(transit_link_kp.public_key(), exit_link_pk);
    let transit_out_st = MuxStreamCarrier::new(
        NoiseLinkStreamCarrier::new(
            TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
            transit_link_kp.clone(),
            exit_link_pk,
            transit_exit_link_psk.clone(),
            NoiseLinkConfig::default(),
            rt.clone(),
        ),
        MuxConfig::default(),
        rt.clone(),
    );
    let _transit_g1 = transit_scope
        .publish_stream_transit(
            "transit/exit",
            Arc::new(StaticTransit::new(
                Arc::new(transit_out_st),
                exit_noise_tcp_addr.to_string().into_bytes(),
            )),
        )
        .unwrap();

    let transit_out_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
        |_| false,
    )
    .await
    .unwrap();
    let transit_out_dg = NoiseLinkDatagramCarrier::new(
        transit_out_udp.clone(),
        transit_link_kp,
        exit_link_pk,
        transit_exit_link_psk,
        NoiseLinkConfig::default(),
        rt.clone(),
    );
    let _transit_g2 = transit_scope
        .publish_datagram_transit(
            "transit/exit",
            Arc::new(StaticTransit::new(
                Arc::new(transit_out_dg),
                exit_noise_udp_addr.to_string().into_bytes(),
            )),
        )
        .unwrap();

    let transit_in_st = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let transit_st_addr = transit_in_st.local_addr();
    let transit_n1 = Arc::clone(&transit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = transit_n1.serve_stream_listener(transit_in_st).await;
    }));

    let transit_in_dg_raw = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let transit_dg_addr = transit_in_dg_raw.local_addr();
    let transit_in_striped = StripedStreamDatagramListener::new(
        transit_in_dg_raw,
        StripedConfig {
            lanes: 2,
            ..StripedConfig::default()
        },
        rt.clone(),
    );
    let transit_n2 = Arc::clone(&transit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = transit_n2.serve_datagram_listener(transit_in_striped).await;
    }));

    // --- Client Scope + FailoverPathSource + SOCKS5 ---
    let creds = Arc::new(StaticCredentials::new());
    creds
        .set_transit(transit_pk, "transit/exit", None, transit_cred)
        .unwrap();
    creds.set_default(exit_pk, exit_cred).unwrap();

    let table = Arc::new(StaticPathTable::new());
    let st_candidates = vec![
        RouteCandidate::new(
            ExplicitPath::direct(1, "tcp", transit_st_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(transit_pk, "transit/exit")]),
        ),
        RouteCandidate::new(ExplicitPath::direct(
            2,
            "tcp",
            exit_direct_addr.to_string().into_bytes(),
        )),
    ];
    table
        .set_candidates(exit_pk, None, Plane::Stream, st_candidates)
        .unwrap();

    let dg_candidates = vec![RouteCandidate::new(
        ExplicitPath::direct(3, "striped", transit_dg_addr.to_string().into_bytes())
            .with_hops(vec![HopSpec::new(transit_pk, "transit/exit")]),
    )];
    table
        .set_candidates(exit_pk, None, Plane::Datagram, dg_candidates)
        .unwrap();

    let failover = Arc::new(FailoverPathSource::new(
        Arc::clone(&table),
        Arc::clone(&rt.clock),
    ));
    failover.sync_from_static_table(&table).unwrap();

    let client_scope = confluence_core::testing::test_scope_builder(client_kp, rt.clone())
        .with_credentials(creds)
        .with_path_source(failover)
        .build();
    client_scope
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&rt.clock)))
        .unwrap();
    client_scope
        .register_datagram_carrier(
            "striped",
            StripedStreamDatagramCarrier::new(
                TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
                StripedConfig {
                    lanes: 2,
                    ..StripedConfig::default()
                },
                rt.clone(),
            ),
        )
        .unwrap();

    let client_acl =
        EgressAcl::public_internet_only().with_allow_v4(Ipv4Cidr::new(Ipv4Addr::LOCALHOST, 32));
    let socks = Socks5EgressProxy::bind(
        Socks5EgressConfig::new("127.0.0.1:0".parse().unwrap(), exit_pk)
            .with_early_data(true)
            .with_stream_pool(StreamPoolConfig::default().with_target_idle(3))
            .with_client_acl(Some(client_acl)),
        Arc::clone(&client_scope),
        rt.clone(),
    )
    .await
    .unwrap();
    let socks_addr = socks.local_addr();

    // Wait briefly for the pre-warmed E2eStreamPool to warm up its idle streams over Transit->Exit.
    for _ in 0..50 {
        if socks.pool_stats().idle_current >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        socks.pool_stats().idle_current >= 3,
        "pool should pre-warm >= 3 idle streams, got {:?}",
        socks.pool_stats()
    );

    // 1. Plain HTTP over 2-hop SOCKS5 -> 0-RTT pool hit + non-TLS passthrough.
    {
        let (rep, mut s) = socks5_connect_v4(socks_addr, tcp_echo_addr).await;
        assert_eq!(rep, 0x00);
        let msg = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        s.write_all(msg).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = vec![0u8; msg.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, msg);
    }

    // 2. Synthetic TLS ClientHello over 2-hop SOCKS5 -> 0-RTT pool hit + TLS padder e2e::ST_PAD!
    {
        let (rep, mut s) = socks5_connect_v4(socks_addr, tcp_echo_addr).await;
        assert_eq!(rep, 0x00);
        let mut tls_ch = vec![0x16, 0x03, 0x01, 0x00, 0x40];
        tls_ch.extend_from_slice(&[0xAB; 64]);
        s.write_all(&tls_ch).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = vec![0u8; tls_ch.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(out, tls_ch);
    }

    // 2b. Server-speaks-first protocol (SSH banner) in 0-RTT mode -> never stalls!
    {
        let (rep, mut s) = socks5_connect_v4(socks_addr, tcp_banner_addr).await;
        assert_eq!(rep, 0x00);
        let mut banner = vec![0u8; 24];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0-ConfluenceTest\r\n");
    }

    // 3. ACL denial on private IP (10.0.0.1:80) and CGNAT (100.64.0.1:22) -> REP 0x02!
    {
        let (rep1, _) = socks5_connect_v4(socks_addr, "10.0.0.1:80".parse().unwrap()).await;
        assert_eq!(rep1, 0x02);
        let (rep2, _) = socks5_connect_v4(socks_addr, "100.64.0.1:22".parse().unwrap()).await;
        assert_eq!(rep2, 0x02);
    }

    // 4. UDP ASSOCIATE over 2-hop Datagram plane -> real UDP echo!
    {
        let mut ctrl = TokioTcpStream::connect(socks_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let udp_relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            u16::from_be_bytes([rep[8], rep[9]]),
        );

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(target_v4) = udp_echo_addr else {
            unreachable!()
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&target_v4.ip().octets());
        pkt.extend_from_slice(&target_v4.port().to_be_bytes());
        pkt.extend_from_slice(b"udp-2hop-confluence");
        client_udp.send_to(&pkt, udp_relay).await.unwrap();

        let mut rx = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx[10..n], b"udp-2hop-confluence");
    }

    // Verify transit saw traffic AND pre-warmed pool served hits!
    let transit_st_before_failover = transit_scope.stats().stream.transit.setup_established;
    assert!(
        transit_st_before_failover >= 3,
        "expected transit setups >= 3, got {transit_st_before_failover}"
    );
    assert!(
        socks.pool_stats().hits >= 3,
        "expected >= 3 pre-warmed pool hits, got {:?}",
        socks.pool_stats()
    );

    // 5. Shut down Transit while idle streams are parked in pool -> dead streams detected & failover succeeds!
    transit_node.begin_shutdown_all();
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        const FAILOVER_MSG: &[u8] = b"after-transit-failover";
        let (rep, mut s) = socks5_connect_v4(socks_addr, tcp_echo_addr).await;
        assert_eq!(rep, 0x00, "failover to direct exit must succeed seamlessly");
        s.write_all(FAILOVER_MSG).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = [0u8; FAILOVER_MSG.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, FAILOVER_MSG);
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    let pstats = socks.stats().snapshot();
    assert_eq!(pstats.tls_padded_streams, 1);
    assert!(pstats.tls_pad_bytes > 0);
    assert!(pstats.non_tls_passthrough_streams >= 2);
    assert_eq!(pstats.tcp_acl_denied, 2);
    assert!(pstats.tcp_early_data_flows >= 4);
    assert_eq!(pstats.udp_packets_tx, 1);
    assert_eq!(pstats.udp_packets_rx, 1);
    assert!(exit_stats.snapshot().tcp_early_data_total >= 4);

    socks.shutdown();
    client_scope.begin_shutdown();
    exit_node.begin_shutdown_all();
    transit_out_udp.shutdown();
    exit_udp.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_relay_passive_endpoint_failover_and_chained_path() {
    tokio::task::spawn(Box::pin(
        dual_relay_passive_endpoint_failover_and_chained_path_inner(),
    ))
    .await
    .unwrap();
}

async fn dual_relay_passive_endpoint_failover_and_chained_path_inner() {
    use confluence_core::FailureClass;
    use confluence_egress::{DirectServiceRoute, EgressTarget};
    use confluence_std_edge::{TcpForwardConfig, TcpForwardEndpoint, TcpForwardOrigin};
    use confluence_std_relay::{
        PassiveStreamPool, PassiveStreamPoolConfig, RelayKeypair, RelayServer, RelayServerConfig,
        RelayStartup,
    };
    use confluence_std_util::pad::FixedPadPolicy;

    const PASSIVE_BANNER: &[u8] = b"SSH-2.0-PassiveConfluence\r\n";

    let rt = tokio_runtime(tokio::runtime::Handle::current());

    // Synthetic SSH banner server on the passive host (only bound on loopback).
    let ssh_backend = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_backend_addr = ssh_backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ssh_backend.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(PASSIVE_BANNER).await;
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let client_kp = ScopeKeypair::generate();
    let client_pk = client_kp.public_key();
    let transit_kp = ScopeKeypair::generate();
    let transit_pk = transit_kp.public_key();
    let transit_relay_kp = RelayKeypair::generate();
    let exit_kp = ScopeKeypair::generate();
    let exit_pk = exit_kp.public_key();
    let exit_relay_kp = RelayKeypair::generate();
    let passive_scope_kp = ScopeKeypair::generate();
    let passive_scope_pk = passive_scope_kp.public_key();
    let passive_relay_kp = RelayKeypair::generate();
    let passive_relay_pk = passive_relay_kp.public_key();
    let passive_kid = passive_relay_kp.scope_kid().to_string();
    let relay_transit_name = format!("relay/{passive_kid}");

    // --- Exit + RelayServer ---
    let exit_auth = Arc::new(StaticAuthorizer::new());
    exit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::transit_exact(&relay_transit_name, None),
            )
            .with_credential(Credential::from_slice(b"exit-caller-cred").unwrap()),
        )
        .unwrap();
    let exit_scope = confluence_core::testing::test_scope_builder(exit_kp, rt.clone())
        .with_authorizer(exit_auth)
        .build();
    let exit_node = Node::builder(rt.clone()).build();
    exit_node.add_scope(Arc::clone(&exit_scope)).unwrap();

    let exit_reg_auth = Arc::new(StaticAuthorizer::new());
    exit_reg_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(passive_relay_pk),
                TargetMatch::transit_exact(&relay_transit_name, None),
            )
            .with_credential(Credential::from_slice(b"exit-reg-cred").unwrap()),
        )
        .unwrap();
    let exit_relay_pk = exit_relay_kp.public_key();
    let exit_relay = RelayServer::builder(exit_relay_kp, rt.clone())
        .with_psk_provider(Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(exit_relay_pk)))
        .with_authorizer(exit_reg_auth)
        .with_config(RelayServerConfig::default().with_require_scope_kid_target(true))
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(24))))
        .build()
        .unwrap();
    let _exit_relay_guards = exit_relay.publish_on_scope(&exit_scope).unwrap();

    let exit_core_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_core_addr = exit_core_listener.local_addr();
    {
        let n = Arc::clone(&exit_node);
        tokio::spawn(async move {
            let _ = n.serve_stream_listener(exit_core_listener).await;
        });
    }
    let exit_relay_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_relay_addr = exit_relay_listener.local_addr();
    {
        let r = Arc::clone(&exit_relay);
        tokio::spawn(async move {
            let _ = r.serve_stream_listener(exit_relay_listener).await;
        });
    }

    // --- Transit + RelayServer (also publishes transit/exit -> Exit) ---
    let transit_auth = Arc::new(StaticAuthorizer::new());
    transit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::transit_exact(&relay_transit_name, None),
            )
            .with_credential(Credential::from_slice(b"transit-caller-cred").unwrap()),
        )
        .unwrap();
    transit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::transit_exact("transit/exit", None),
            )
            .with_credential(Credential::from_slice(b"transit-exit-cred").unwrap()),
        )
        .unwrap();
    let transit_scope = confluence_core::testing::test_scope_builder(transit_kp, rt.clone())
        .with_authorizer(transit_auth)
        .build();
    let transit_node = Node::builder(rt.clone()).build();
    transit_node.add_scope(Arc::clone(&transit_scope)).unwrap();
    let _transit_exit_guard = transit_scope
        .publish_stream_transit(
            "transit/exit",
            Arc::new(StaticTransit::new(
                Arc::new(TcpCarrier::with_defaults(Arc::clone(&rt.clock))),
                exit_core_addr.to_string().into_bytes(),
            )),
        )
        .unwrap();

    let transit_reg_auth = Arc::new(StaticAuthorizer::new());
    transit_reg_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(passive_relay_pk),
                TargetMatch::transit_exact(&relay_transit_name, None),
            )
            .with_credential(Credential::from_slice(b"transit-reg-cred").unwrap()),
        )
        .unwrap();
    let transit_relay_pk = transit_relay_kp.public_key();
    let transit_relay = RelayServer::builder(transit_relay_kp, rt.clone())
        .with_psk_provider(Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(transit_relay_pk)))
        .with_authorizer(transit_reg_auth)
        .with_config(RelayServerConfig::default().with_require_scope_kid_target(true))
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(24))))
        .build()
        .unwrap();
    let _transit_relay_guards = transit_relay.publish_on_scope(&transit_scope).unwrap();

    let transit_core_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let transit_core_addr = transit_core_listener.local_addr();
    {
        let n = Arc::clone(&transit_node);
        tokio::spawn(async move {
            let _ = n.serve_stream_listener(transit_core_listener).await;
        });
    }
    let transit_relay_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let transit_relay_addr = transit_relay_listener.local_addr();
    {
        let r = Arc::clone(&transit_relay);
        tokio::spawn(async move {
            let _ = r.serve_stream_listener(transit_relay_listener).await;
        });
    }

    // --- Passive Endpoint (zero inbound listening ports!) ---
    let passive_auth = Arc::new(StaticAuthorizer::new());
    passive_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::endpoint("ssh", None),
            )
            .with_credential(Credential::from_slice(b"passive-ssh-cred").unwrap()),
        )
        .unwrap();
    let passive_scope = confluence_core::testing::test_scope_builder(passive_scope_kp, rt.clone())
        .with_authorizer(passive_auth)
        .build();
    let passive_node = Node::builder(rt.clone()).build();
    passive_node.add_scope(Arc::clone(&passive_scope)).unwrap();
    let _passive_ssh_guard = passive_scope
        .publish_stream_endpoint(
            "ssh",
            Arc::new(TcpForwardEndpoint::new(
                ssh_backend_addr,
                Arc::clone(&rt.clock),
                Arc::clone(&rt.spawner),
            )),
        )
        .unwrap();

    let passive_carrier = Arc::new(TcpCarrier::with_defaults(Arc::clone(&rt.clock)));
    let transit_reg_creds = Arc::new(StaticCredentials::new());
    transit_reg_creds
        .set_transit(
            transit_relay.public_key(),
            &relay_transit_name,
            None,
            Credential::from_slice(b"transit-reg-cred").unwrap(),
        )
        .unwrap();
    let transit_pool = PassiveStreamPool::start(
        Arc::clone(&passive_carrier),
        PassiveStreamPoolConfig::new(
            transit_relay_addr.to_string().into_bytes(),
            transit_relay.public_key(),
            passive_relay_kp.clone_keypair(),
            confluence_core::testing::TestPairwisePsks::pair_psk(
                passive_relay_kp.public_key(),
                transit_relay.public_key(),
            ),
            transit_reg_creds,
            rt.clone(),
        )
        .with_target_standby(2)
        .with_startup(RelayStartup::Strict)
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(24)))),
    )
    .await
    .unwrap();
    {
        let p = transit_pool.clone();
        let n = Arc::clone(&passive_node);
        tokio::spawn(async move {
            let _ = p.serve_on_node(n).await;
        });
    }

    let exit_reg_creds = Arc::new(StaticCredentials::new());
    exit_reg_creds
        .set_transit(
            exit_relay.public_key(),
            &relay_transit_name,
            None,
            Credential::from_slice(b"exit-reg-cred").unwrap(),
        )
        .unwrap();
    let exit_pool = PassiveStreamPool::start(
        Arc::clone(&passive_carrier),
        PassiveStreamPoolConfig::new(
            exit_relay_addr.to_string().into_bytes(),
            exit_relay.public_key(),
            passive_relay_kp.clone_keypair(),
            confluence_core::testing::TestPairwisePsks::pair_psk(
                passive_relay_kp.public_key(),
                exit_relay.public_key(),
            ),
            exit_reg_creds,
            rt.clone(),
        )
        .with_target_standby(2)
        .with_startup(RelayStartup::Strict)
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(24)))),
    )
    .await
    .unwrap();
    {
        let p = exit_pool.clone();
        let n = Arc::clone(&passive_node);
        tokio::spawn(async move {
            let _ = p.serve_on_node(n).await;
        });
    }

    assert_eq!(transit_relay.stats().active_stream_targets, 1);
    assert_eq!(exit_relay.stats().active_stream_targets, 1);

    // --- Client with 3 failover routes: 1) Transit relay, 2) 2-hop Transit->Exit->Passive, 3) Exit direct relay ---
    let client_creds = Arc::new(StaticCredentials::new());
    client_creds
        .set_transit(
            transit_pk,
            &relay_transit_name,
            None,
            Credential::from_slice(b"transit-caller-cred").unwrap(),
        )
        .unwrap();
    client_creds
        .set_transit(
            transit_pk,
            "transit/exit",
            None,
            Credential::from_slice(b"transit-exit-cred").unwrap(),
        )
        .unwrap();
    client_creds
        .set_transit(
            exit_pk,
            &relay_transit_name,
            None,
            Credential::from_slice(b"exit-caller-cred").unwrap(),
        )
        .unwrap();
    client_creds
        .set_endpoint(
            passive_scope_pk,
            "ssh",
            None,
            Credential::from_slice(b"passive-ssh-cred").unwrap(),
        )
        .unwrap();

    let table = Arc::new(StaticPathTable::new());
    table
        .set_candidates(
            passive_scope_pk,
            None,
            Plane::Stream,
            vec![
                // Route 1: Transit relay (primary)
                RouteCandidate::new(
                    ExplicitPath::direct(1, "tcp", transit_core_addr.to_string().into_bytes())
                        .with_hops(vec![HopSpec::new(transit_pk, &relay_transit_name)]),
                ),
                // Route 2: 2-server chain Transit -> Exit -> Passive
                RouteCandidate::new(
                    ExplicitPath::direct(2, "tcp", transit_core_addr.to_string().into_bytes())
                        .with_hops(vec![
                            HopSpec::new(transit_pk, "transit/exit"),
                            HopSpec::new(exit_pk, &relay_transit_name),
                        ]),
                ),
                // Route 3: Direct Exit relay failover
                RouteCandidate::new(
                    ExplicitPath::direct(3, "tcp", exit_core_addr.to_string().into_bytes())
                        .with_hops(vec![HopSpec::new(exit_pk, &relay_transit_name)]),
                ),
            ],
        )
        .unwrap();
    let failover = Arc::new(FailoverPathSource::new(
        Arc::clone(&table),
        Arc::clone(&rt.clock),
    ));
    failover.sync_from_static_table(&table).unwrap();

    let client_scope = confluence_core::testing::test_scope_builder(client_kp, rt.clone())
        .with_credentials(client_creds)
        .with_path_source(failover)
        .build();
    client_scope
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&rt.clock)))
        .unwrap();

    // Bind both local TCP forwarder AND SOCKS5 direct route to the passive endpoint.
    let dial_scope = Arc::clone(&client_scope);
    let tcp_fwd = TcpForwardOrigin::bind_with_dialer(
        TcpForwardConfig::new("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&rt.clock),
        Arc::clone(&rt.spawner),
        move || {
            let s = Arc::clone(&dial_scope);
            async move {
                let mut last_err = confluence_core::CoreError::NoPath;
                for attempt in 0..3 {
                    match s.dial_stream(passive_scope_pk, "ssh").await {
                        Ok(st) => return Ok(st),
                        Err(e) => {
                            let is_path = e.failure_class() == FailureClass::PathFailure;
                            last_err = e;
                            if is_path && attempt < 2 {
                                continue;
                            }
                            return Err(last_err);
                        }
                    }
                }
                Err(last_err)
            }
        },
    )
    .await
    .unwrap();

    let socks = Socks5EgressProxy::bind(
        Socks5EgressConfig::new("127.0.0.1:0".parse().unwrap(), exit_pk)
            .with_max_dial_attempts(3)
            .with_stream_pool(StreamPoolConfig::default().with_target_idle(0)),
        Arc::clone(&client_scope),
        rt.clone(),
    )
    .await
    .unwrap();
    socks.add_direct_route(
        EgressTarget::Domain("internal.confluence".to_owned(), 22),
        DirectServiceRoute {
            peer: passive_scope_pk,
            endpoint: "ssh".to_owned(),
            enable_tls_padder: false,
        },
    );

    // 1. Direct TCP forward via transit relay (Route 1)
    {
        const PING: &[u8] = b"ping-transit";
        let mut s = TokioTcpStream::connect(tcp_fwd.local_addr()).await.unwrap();
        let mut banner = [0u8; PASSIVE_BANNER.len()];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, PASSIVE_BANNER);
        s.write_all(PING).await.unwrap();
        let mut echo = [0u8; PING.len()];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, PING);
    }
    assert_eq!(transit_relay.stats().stream_wakes_total, 1);
    assert_eq!(exit_relay.stats().stream_wakes_total, 0);

    // 2. Shut down Transit's RelayServer (leaving transit/exit alive) -> automatic failover to
    //    Route 2 (2-server chain Transit -> Exit -> Passive).
    transit_relay.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        const PING: &[u8] = b"ping-chained";
        let mut s = TokioTcpStream::connect(tcp_fwd.local_addr()).await.unwrap();
        let mut banner = [0u8; PASSIVE_BANNER.len()];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, PASSIVE_BANNER);
        s.write_all(PING).await.unwrap();
        let mut echo = [0u8; PING.len()];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, PING);
    }
    assert_eq!(exit_relay.stats().stream_wakes_total, 1);
    assert!(transit_scope.stats().stream.transit.setup_established >= 2);

    // 3. Shut down Transit completely -> SOCKS5 `internal.confluence:22` fails over seamlessly to Route 3 (Exit direct relay).
    transit_node.begin_shutdown_all();
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let mut s = TokioTcpStream::connect(socks.local_addr()).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let host = b"internal.confluence";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&22u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(
            rep[1], 0x00,
            "SOCKS5 direct route failover to exit relay must succeed"
        );
        let mut banner = [0u8; PASSIVE_BANNER.len()];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, PASSIVE_BANNER);
    }
    assert_eq!(exit_relay.stats().stream_wakes_total, 2);

    tcp_fwd.shutdown();
    socks.shutdown();
    let _ = transit_pool.deregister().await;
    let _ = exit_pool.deregister().await;
    client_scope.begin_shutdown();
    passive_node.begin_shutdown_all();
    exit_node.begin_shutdown_all();
}

/// PR-0013 (2a): With pre-warm pool disabled (`target_idle = 0`) and `early_data = true`,
/// cold SOCKS5 connects use `StagedStream::confirm_with_data_padded` + `StagedTlsPadder`:
/// - TLS ClientHello gets native `e2e::ST_PAD` on `seq = 1` AND preserves detector state into
///   steady state (`tls_padded_streams >= 1`, `tls_pad_bytes > 0`);
/// - Server-speaks-first banner protocols flush cleanly after `early_data_wait`;
/// - Non-TLS client-speaks-first streams record `non_tls_passthrough_streams >= 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_miss_confirm_with_data_padded_tls_and_banner() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let echo_addr = spawn_tcp_echo().await;
    let banner_addr = spawn_tcp_banner_server().await;

    let exit_kp = ScopeKeypair::generate();
    let exit_pk = exit_kp.public_key();
    let client_kp = ScopeKeypair::generate();
    let client_pk = client_kp.public_key();

    let exit_cred = Credential::from_slice(b"cold-cred").unwrap();
    let local_acl =
        EgressAcl::public_internet_only().with_allow_v4(Ipv4Cidr::new(Ipv4Addr::LOCALHOST, 32));
    let exit_auth = Arc::new(StaticAuthorizer::new());
    exit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::endpoint("egress/tcp", None),
            )
            .with_credential(exit_cred.clone()),
        )
        .unwrap();
    let exit_node = Node::builder(rt.clone()).build();
    let exit_scope = confluence_core::testing::test_scope_builder(exit_kp, rt.clone())
        .with_authorizer(exit_auth)
        .build();
    exit_node.add_scope(Arc::clone(&exit_scope)).unwrap();
    let egress_cfg = EgressConfig::default().with_acl(local_acl.clone());
    let egress_stats = EgressEndpointStats::new();
    let _eg_guard = exit_scope
        .publish_stream_endpoint(
            "egress/tcp",
            Arc::new(EgressStreamEndpoint::new(
                rt.clone(),
                egress_cfg,
                Arc::clone(&egress_stats),
            )),
        )
        .unwrap();

    let tcp_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_addr = tcp_listener.local_addr();
    let exit_srv = Arc::clone(&exit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = exit_srv.serve_stream_listener(tcp_listener).await;
    }));

    let client_creds = Arc::new(StaticCredentials::new());
    client_creds.set_default(exit_pk, exit_cred).unwrap();
    let paths = Arc::new(StaticPathTable::new());
    paths
        .set_candidates(
            exit_pk,
            None,
            Plane::Stream,
            vec![RouteCandidate::new(ExplicitPath::direct(
                1,
                "tcp",
                exit_addr.to_string().into_bytes(),
            ))],
        )
        .unwrap();
    let client_scope = confluence_core::testing::test_scope_builder(client_kp, rt.clone())
        .with_credentials(client_creds)
        .with_path_source(paths)
        .build();
    client_scope
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&rt.clock)))
        .unwrap();

    let socks_cfg = Socks5EgressConfig::new("127.0.0.1:0".parse().unwrap(), exit_pk)
        .with_tls_padder(true)
        .with_early_data(true)
        .with_client_acl(Some(local_acl))
        .with_stream_pool(
            StreamPoolConfig::default()
                .with_target_idle(0)
                .with_max_concurrent_dials(4),
        );
    let socks = Socks5EgressProxy::bind(socks_cfg, Arc::clone(&client_scope), rt.clone())
        .await
        .unwrap();

    // 1. Cold-miss post-quantum TLS 1.3 ClientHello (~1,750 B > 1400 B split threshold)
    // + follow-up TLS record.
    {
        let (rep, mut s) = socks5_connect_v4(socks.local_addr(), echo_addr).await;
        assert_eq!(rep, 0x00);
        // Synthetic post-quantum TLS 1.3 ClientHello record (content_type=0x16, version=0x0301, len=1750).
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x06, 0xd6];
        client_hello.extend(vec![0x42u8; 1750]);
        s.write_all(&client_hello).await.unwrap();
        let mut echo1 = vec![0u8; client_hello.len()];
        s.read_exact(&mut echo1).await.unwrap();
        assert_eq!(echo1, client_hello);

        // Second record after confirmation completes (ChangeCipherSpec + AppData).
        let follow = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        s.write_all(&follow).await.unwrap();
        let mut echo2 = [0u8; 6];
        s.read_exact(&mut echo2).await.unwrap();
        assert_eq!(echo2, follow);
        s.shutdown().await.unwrap();
    }

    // 2. Cold-miss server-speaks-first banner (no client bytes before server sends banner).
    {
        let (rep, mut s) = socks5_connect_v4(socks.local_addr(), banner_addr).await;
        assert_eq!(rep, 0x00);
        let mut banner = [0u8; 24];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-ConfluenceTest\r\n");
        s.shutdown().await.unwrap();
    }

    // 3. Cold-miss plain non-TLS client-speaks-first.
    {
        let (rep, mut s) = socks5_connect_v4(socks.local_addr(), echo_addr).await;
        assert_eq!(rep, 0x00);
        let msg = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        s.write_all(msg).await.unwrap();
        let mut echo = vec![0u8; msg.len()];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, msg);
        s.shutdown().await.unwrap();
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    let pstats = socks.stats().snapshot();
    assert_eq!(pstats.tcp_succeeded, 3);
    assert_eq!(pstats.tcp_early_data_flows, 3);
    assert_eq!(
        pstats.tls_padded_streams, 1,
        "cold-miss TLS flow must trigger StagedTlsPadder and emit e2e::ST_PAD"
    );
    assert!(
        pstats.tls_pad_bytes > 0,
        "cold-miss TLS flow must record non-zero e2e::ST_PAD bytes"
    );
    assert_eq!(pstats.non_tls_passthrough_streams, 1);

    socks.shutdown();
    client_scope.begin_shutdown();
    exit_node.begin_shutdown_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_pool_adaptive_idle_scale_down_and_burst_recovery() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let exit_kp = ScopeKeypair::generate();
    let exit_pk = exit_kp.public_key();
    let client_kp = ScopeKeypair::generate();
    let client_pk = client_kp.public_key();

    let exit_cred = Credential::from_slice(b"pool-cred").unwrap();
    let local_acl =
        EgressAcl::public_internet_only().with_allow_v4(Ipv4Cidr::new(Ipv4Addr::LOCALHOST, 32));
    let exit_auth = Arc::new(StaticAuthorizer::new());
    exit_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(client_pk),
                TargetMatch::endpoint("egress/tcp", None),
            )
            .with_credential(exit_cred.clone()),
        )
        .unwrap();
    let exit_node = Node::builder(rt.clone()).build();
    let exit_scope = confluence_core::testing::test_scope_builder(exit_kp, rt.clone())
        .with_authorizer(exit_auth)
        .build();
    exit_node.add_scope(Arc::clone(&exit_scope)).unwrap();
    let egress_cfg = EgressConfig::default().with_acl(local_acl.clone());
    let egress_stats = EgressEndpointStats::new();
    let _eg_guard = exit_scope
        .publish_stream_endpoint(
            "egress/tcp",
            Arc::new(EgressStreamEndpoint::new(
                rt.clone(),
                egress_cfg,
                Arc::clone(&egress_stats),
            )),
        )
        .unwrap();

    let tcp_listener = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let exit_addr = tcp_listener.local_addr();
    let exit_srv = Arc::clone(&exit_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = exit_srv.serve_stream_listener(tcp_listener).await;
    }));

    let client_creds = Arc::new(StaticCredentials::new());
    client_creds.set_default(exit_pk, exit_cred).unwrap();
    let paths = Arc::new(StaticPathTable::new());
    paths
        .set_candidates(
            exit_pk,
            None,
            Plane::Stream,
            vec![RouteCandidate::new(ExplicitPath::direct(
                1,
                "tcp",
                exit_addr.to_string().into_bytes(),
            ))],
        )
        .unwrap();
    let client_scope = confluence_core::testing::test_scope_builder(client_kp, rt.clone())
        .with_credentials(client_creds)
        .with_path_source(paths)
        .build();
    client_scope
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&rt.clock)))
        .unwrap();

    let mut pool_cfg = StreamPoolConfig::default()
        .with_target_idle(6)
        .with_max_concurrent_dials(4)
        .with_max_idle_age(Duration::from_millis(120))
        .with_idle_scale_down(2, Duration::from_millis(100));
    pool_cfg.sweep_interval = Duration::from_millis(30);

    let pool = confluence_egress::E2eStreamPool::start(
        Arc::clone(&client_scope),
        rt.clone(),
        exit_pk,
        "egress/tcp",
        pool_cfg,
    );

    // 1. Starts active: warms to target_idle = 6.
    for _ in 0..40 {
        if pool.stats().snapshot().idle_current >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pool.stats().snapshot().idle_current, 6);

    // 2. After idle_scale_down_after + max_idle_age, expires down and holds at min_idle = 2.
    tokio::time::sleep(Duration::from_millis(260)).await;
    let idle_snap = pool.stats().snapshot();
    assert_eq!(idle_snap.target_idle, 2);
    assert_eq!(idle_snap.idle_current, 2);

    // 3. A single checkout immediately reactivates and refills back to target_idle = 6.
    let s = pool.try_checkout().expect("must serve from min_idle floor");
    drop(s);
    for _ in 0..40 {
        if pool.stats().snapshot().idle_current >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let active_snap = pool.stats().snapshot();
    assert_eq!(active_snap.target_idle, 6);
    assert_eq!(active_snap.idle_current, 6);

    pool.shutdown();
    client_scope.begin_shutdown();
    exit_node.begin_shutdown_all();
}
