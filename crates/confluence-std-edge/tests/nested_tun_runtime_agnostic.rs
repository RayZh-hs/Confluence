//! Runtime-agnostic integration tests for `NestedOverlayOrigin`, `NestedOverlayEndpoint`,
//! `TunL3Adapter`, and `ADV-09` (live PMTU drop -> ICMPv4 Frag Needed & ICMPv6 PTB over
//! Core-over-Core nested overlay).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "nested-overlay")]
mod nested_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease};
    use confluence_core::channel::{
        BoxedStream, ChannelCaps, DatagramLink, DatagramLinkExt, IntoStreamHalves, LinkId,
        MtuSender, MtuWatch, StreamReadExt, StreamWriteExt,
    };
    use confluence_core::constants::{DATAGRAM_MIN_MTU, HEADROOM_BYTES, TAILROOM_BYTES};
    use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
    use confluence_core::path::ExplicitPath;
    use confluence_core::runtime::BoxFuture;
    use confluence_core::testing::{TestRuntime, memory_datagram_channel, memory_stream_channel};
    use confluence_core::{CoreError, Node, PacketBuf, ScopeInstance, ScopeKeypair};
    use confluence_std_edge::EdgeError;
    use confluence_std_edge::nested::{
        BARE_OUTER_DATAGRAM_MTU_FLOOR, NESTED_STREAM_SOURCE_TAG_DOMAIN, NestedDatagramCarrier,
        NestedDatagramLink, NestedE2eStream, NestedIngressTarget, NestedOverlayConfig,
        NestedOverlayEndpoint, NestedStreamCarrier, format_nested_locator,
        validate_outer_datagram_mtu,
    };
    use confluence_std_edge::policy::ScopeDialer;
    use confluence_std_util::tag::derive_source_tag;

    struct AllowAll;
    impl Authorizer for AllowAll {
        fn authorize<'a>(
            &'a self,
            _req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(120))) })
        }
    }

    struct EchoStreamEp {
        tr: TestRuntime,
    }
    impl StreamEndpointHandler for EchoStreamEp {
        fn open(
            &self,
            _auth: confluence_core::auth::SessionAuth,
        ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            Box::pin(async {
                let pair = confluence_core::testing::MemoryStreamPair::pair(16_384);
                let (mut r, mut w) = pair.b.into_halves();
                self.tr.runtime.spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 4096];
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

    struct EchoDatagramEp {
        tr: TestRuntime,
    }
    impl DatagramEndpointHandler for EchoDatagramEp {
        fn open(
            &self,
            _auth: confluence_core::auth::SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async {
                let pair = confluence_core::testing::MemoryDatagramPair::pair(1500);
                let peer_end = pair.b;
                self.tr.runtime.spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = peer_end.recv().await {
                        if peer_end.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    fn setup_outer_pair(
        tr: &TestRuntime,
        stream_mtu: u16,
        dgram_mtu: u16,
    ) -> (Arc<ScopeInstance>, Arc<ScopeInstance>, Arc<Node>, MtuSender) {
        let outer_origin =
            ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let outer_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let outer_node = Node::builder(tr.runtime.clone()).build();
        outer_node.add_scope(Arc::clone(&outer_dest)).unwrap();

        let (st_c, st_l, _) = memory_stream_channel(stream_mtu);
        outer_origin
            .register_stream_carrier("mem-st", st_c)
            .unwrap();
        let n_st = Arc::clone(&outer_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = n_st.serve_stream_listener(st_l).await;
        }));

        let (dg_c, dg_l, dg_mtu_tx) = memory_datagram_channel(dgram_mtu);
        outer_origin
            .register_datagram_carrier("mem-dg", dg_c)
            .unwrap();
        let n_dg = Arc::clone(&outer_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = n_dg.serve_datagram_listener(dg_l).await;
        }));

        (outer_origin, outer_dest, outer_node, dg_mtu_tx)
    }

    #[test]
    fn nested_overlay_stream_and_datagram_e2e_over_outer_scope() {
        let tr = TestRuntime::new();
        let (outer_origin, outer_dest, _outer_node, _mtu_tx) = setup_outer_pair(&tr, 16_384, 1400);

        // Inner destination node & scope.
        let inner_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let inner_node = Node::builder(tr.runtime.clone()).build();
        inner_node.add_scope(Arc::clone(&inner_dest)).unwrap();

        let _ep_st = inner_dest
            .publish_stream_endpoint("inner-echo-st", Arc::new(EchoStreamEp { tr: tr.clone() }))
            .unwrap();
        let _ep_dg = inner_dest
            .publish_datagram_endpoint(
                "inner-echo-dg",
                DATAGRAM_MIN_MTU,
                Arc::new(EchoDatagramEp { tr: tr.clone() }),
            )
            .unwrap();

        // Publish NestedOverlayEndpoint on outer_dest feeding inner_node!
        let nested_ep = Arc::new(NestedOverlayEndpoint::new(
            NestedIngressTarget::node(&inner_node),
            Arc::clone(&tr.runtime.spawner),
            NestedOverlayConfig::default(),
        ));
        let _g1 = outer_dest
            .publish_stream_endpoint(
                "nested-st",
                Arc::clone(&nested_ep) as Arc<dyn StreamEndpointHandler>,
            )
            .unwrap();
        let _g2 = outer_dest
            .publish_datagram_endpoint(
                "nested-dg",
                BARE_OUTER_DATAGRAM_MTU_FLOOR,
                Arc::clone(&nested_ep) as Arc<dyn DatagramEndpointHandler>,
            )
            .unwrap();

        // Inner origin scope registering NestedStreamCarrier + NestedDatagramCarrier.
        let inner_origin =
            ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dialer = Arc::new(ScopeDialer::new(Arc::clone(&outer_origin)));

        let outer_dest_pk = outer_dest.public_key();
        let st_carrier = NestedStreamCarrier::fixed(
            Arc::new(DialerViaPath {
                scope: Arc::clone(&outer_origin),
                carrier_name: "mem-st",
            }),
            outer_dest_pk,
            "nested-st",
        );
        let dg_carrier = NestedDatagramCarrier::fixed(
            Arc::new(DialerViaPath {
                scope: Arc::clone(&outer_origin),
                carrier_name: "mem-dg",
            }),
            outer_dest_pk,
            "nested-dg",
        );
        let _ = dialer;

        inner_origin
            .register_stream_carrier("nested-st", st_carrier)
            .unwrap();
        inner_origin
            .register_datagram_carrier("nested-dg", dg_carrier)
            .unwrap();

        let res = tr.spawner.try_block_on(async {
            // 1. Verify NestedE2eStream domain-separated source_tag directly.
            let raw_outer_st = outer_origin
                .dial_stream_via(
                    outer_dest_pk,
                    "nested-st",
                    ExplicitPath::direct(1, "mem-st", b"outer".to_vec()),
                )
                .await?;
            let wrapped_st = NestedE2eStream::new(raw_outer_st);
            assert_eq!(
                wrapped_st.source_tag(),
                derive_source_tag(NESTED_STREAM_SOURCE_TAG_DOMAIN, outer_dest_pk.as_bytes())
            );
            drop(wrapped_st);

            // 2. Inner Stream E2E over outer Stream session.
            let mut inner_st = inner_origin
                .dial_stream_via(
                    inner_dest.public_key(),
                    "inner-echo-st",
                    ExplicitPath::direct(2, "nested-st", b"unused".to_vec()),
                )
                .await?;
            inner_st.write_all(b"nested-stream-hello").await?;
            inner_st.shutdown().await?;
            let mut buf = [0u8; 32];
            let n = inner_st.read(&mut buf).await?;
            assert_eq!(&buf[..n], b"nested-stream-hello");
            assert_eq!(inner_st.read(&mut buf).await?, 0);

            // 3. Inner Datagram E2E over outer Datagram session.
            let inner_dg = inner_origin
                .dial_datagram_via(
                    inner_dest.public_key(),
                    "inner-echo-dg",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(3, "nested-dg", b"unused".to_vec()),
                )
                .await?;
            inner_dg
                .send_wait(PacketBuf::from_payload(b"nested-dgram-ping"))
                .await?;
            let pong = inner_dg.recv().await?;
            assert_eq!(pong.payload(), b"nested-dgram-ping");
            inner_dg.close();
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
        // 2-level nesting stays strictly zero-copy!
        assert_eq!(nested_ep.rebuffered_packets_count(), 0);
    }

    #[test]
    fn nested_overlay_3level_headroom_tailroom_rebuffering_and_mtu_floor() {
        // Explicit outer MTU floor diagnostics (`>= 1182 B` bare, `>= 1217 B` wrapped).
        assert!(matches!(
            validate_outer_datagram_mtu(1181, 0),
            Err(EdgeError::MtuFloor {
                required: 1182,
                actual: 1181
            })
        ));
        assert!(validate_outer_datagram_mtu(1182, 0).is_ok());
        assert!(matches!(
            validate_outer_datagram_mtu(1216, 35),
            Err(EdgeError::MtuFloor {
                required: 1217,
                actual: 1216
            })
        ));
        assert!(validate_outer_datagram_mtu(1217, 35).is_ok());

        let tr = TestRuntime::new();
        // Level 1 (outermost) -> Level 2 (middle) -> Level 3 (innermost) E2eDatagram!
        let (l1_orig, l1_dest, _l1_node, _) = setup_outer_pair(&tr, 16_384, 1500);
        let l2_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let l2_node = Node::builder(tr.runtime.clone()).build();
        l2_node.add_scope(Arc::clone(&l2_dest)).unwrap();

        let l3_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let l3_node = Node::builder(tr.runtime.clone()).build();
        l3_node.add_scope(Arc::clone(&l3_dest)).unwrap();

        let _l3_echo = l3_dest
            .publish_datagram_endpoint(
                "l3-echo",
                DATAGRAM_MIN_MTU,
                Arc::new(EchoDatagramEp { tr: tr.clone() }),
            )
            .unwrap();

        // L2 endpoint feeds L3 node, forcing strict margin guard (`min_headroom = 64, min_tailroom = 64`)
        // to prove re-buffering prevents outer `tx.seal` InvalidParameter on multi-level stacks!
        let l2_ep = Arc::new(NestedOverlayEndpoint::new(
            NestedIngressTarget::node(&l3_node),
            Arc::clone(&tr.runtime.spawner),
            NestedOverlayConfig::default().with_min_margins(HEADROOM_BYTES, TAILROOM_BYTES),
        ));
        let _g_l2 = l2_dest
            .publish_datagram_endpoint(
                "nest-l3",
                BARE_OUTER_DATAGRAM_MTU_FLOOR,
                Arc::clone(&l2_ep) as Arc<dyn DatagramEndpointHandler>,
            )
            .unwrap();

        let l1_ep = Arc::new(NestedOverlayEndpoint::new(
            NestedIngressTarget::node(&l2_node),
            Arc::clone(&tr.runtime.spawner),
            NestedOverlayConfig::default().with_min_margins(HEADROOM_BYTES, TAILROOM_BYTES),
        ));
        let _g_l1 = l1_dest
            .publish_datagram_endpoint(
                "nest-l2",
                BARE_OUTER_DATAGRAM_MTU_FLOOR + 30,
                Arc::clone(&l1_ep) as Arc<dyn DatagramEndpointHandler>,
            )
            .unwrap();

        let l2_orig = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        l2_orig
            .register_datagram_carrier(
                "over-l1",
                NestedDatagramCarrier::fixed(
                    Arc::new(DialerViaPath {
                        scope: Arc::clone(&l1_orig),
                        carrier_name: "mem-dg",
                    }),
                    l1_dest.public_key(),
                    "nest-l2",
                )
                .with_min_outer_wire_mtu(BARE_OUTER_DATAGRAM_MTU_FLOOR + 30)
                .with_min_margins(HEADROOM_BYTES, TAILROOM_BYTES),
            )
            .unwrap();

        let l3_orig = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        l3_orig
            .register_datagram_carrier(
                "over-l2",
                NestedDatagramCarrier::fixed(
                    Arc::new(DialerViaPath {
                        scope: Arc::clone(&l2_orig),
                        carrier_name: "over-l1",
                    }),
                    l2_dest.public_key(),
                    "nest-l3",
                )
                .with_min_margins(HEADROOM_BYTES, TAILROOM_BYTES),
            )
            .unwrap();

        let res = tr.spawner.try_block_on(async {
            let l3_sess = l3_orig
                .dial_datagram_via(
                    l3_dest.public_key(),
                    "l3-echo",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(10, "over-l2", b"x".to_vec()),
                )
                .await?;
            l3_sess
                .send_wait(PacketBuf::from_payload(b"three-levels-deep!"))
                .await?;
            let reply = l3_sess.recv().await?;
            assert_eq!(reply.payload(), b"three-levels-deep!");
            l3_sess.close();
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
        assert!(
            l1_ep.rebuffered_packets_count() > 0 && l2_ep.rebuffered_packets_count() > 0,
            "tight margins on 3-level nesting must trigger safe PacketBuf::from_payload rebuffering"
        );

        // Also exercise direct NestedDatagramLink tight-margin unit behavior.
        let mut tight_pkt = PacketBuf::from_payload(b"abc");
        // Strip/prepend simulation: consume headroom & tailroom until < 34 H / < 32 T.
        tight_pkt.prepend_header(&[0u8; 40]).unwrap();
        tight_pkt.extend_tail(&[0u8; 40]).unwrap();
        assert_eq!(tight_pkt.headroom(), 24);
        assert_eq!(tight_pkt.tailroom(), 24);
        let (a, _b) = confluence_core::testing::MemoryDatagramPair::pair(1500).into_parts();
        let _ = a;
        let _ = LinkId::allocate();
        let _ = format_nested_locator(l1_dest.public_key(), "nest-l2");
        let _ = ChannelCaps::fixed(1200, false);
        let _ = NestedDatagramLink::rebuffered_packets_count;
    }

    trait PairParts {
        fn into_parts(
            self,
        ) -> (
            Arc<confluence_core::testing::MemoryDatagramLink>,
            Arc<confluence_core::testing::MemoryDatagramLink>,
        );
    }
    impl PairParts for confluence_core::testing::MemoryDatagramPair {
        fn into_parts(
            self,
        ) -> (
            Arc<confluence_core::testing::MemoryDatagramLink>,
            Arc<confluence_core::testing::MemoryDatagramLink>,
        ) {
            (self.a, self.b)
        }
    }

    struct DialerViaPath {
        scope: Arc<ScopeInstance>,
        carrier_name: &'static str,
    }

    impl confluence_std_edge::policy::StreamDialer for DialerViaPath {
        fn dial_stream<'a>(
            &'a self,
            peer: confluence_core::PublicKey,
            endpoint: &'a str,
        ) -> BoxFuture<'a, Result<confluence_core::E2eStream, CoreError>> {
            Box::pin(async move {
                self.scope
                    .dial_stream_via(
                        peer,
                        endpoint,
                        ExplicitPath::direct(101, self.carrier_name, b"nested".to_vec()),
                    )
                    .await
            })
        }
    }

    impl confluence_std_edge::policy::DatagramDialer for DialerViaPath {
        fn dial_datagram<'a>(
            &'a self,
            peer: confluence_core::PublicKey,
            endpoint: &'a str,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<confluence_core::E2eDatagram, CoreError>> {
            Box::pin(async move {
                self.scope
                    .dial_datagram_via(
                        peer,
                        endpoint,
                        min_mtu,
                        ExplicitPath::direct(102, self.carrier_name, b"nested".to_vec()),
                    )
                    .await
            })
        }
    }

    // -----------------------------------------------------------------------
    // ADV-09: Live PMTU Drop + ICMPv4 Frag Needed & ICMPv6 PTB + TunL3Adapter over NestedOverlay
    // -----------------------------------------------------------------------

    #[cfg(feature = "tun-l3")]
    #[test]
    fn adv09_live_pmtu_drop_triggers_icmpv4_frag_needed_and_icmpv6_ptb_over_nested_overlay() {
        use confluence_std_edge::tun::{
            InMemoryTunDevice, TunL3Adapter, TunL3Config, icmpv6_checksum, internet_checksum,
        };
        use std::net::{Ipv4Addr, Ipv6Addr};

        fn build_ipv4_df(src: [u8; 4], dst: [u8; 4], total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40; // DF bit
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src);
            pkt[16..20].copy_from_slice(&dst);
            let cksum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
            pkt
        }

        fn build_ipv6(src: [u8; 16], dst: [u8; 16], total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src);
            pkt[24..40].copy_from_slice(&dst);
            pkt
        }

        let tr = TestRuntime::new();
        let outer_pair = confluence_core::testing::MemoryDatagramPair::pair(1400);
        let outer_faults = outer_pair.a_faults.clone();

        struct SinglePairCarrier {
            link: std::sync::Mutex<Option<Arc<confluence_core::testing::MemoryDatagramLink>>>,
            caps: ChannelCaps,
        }
        impl confluence_core::channel::DatagramCarrier for SinglePairCarrier {
            type Link = Arc<confluence_core::testing::MemoryDatagramLink>;
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
                self.link
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or(CoreError::TargetUnreachable)
            }
        }

        let outer_origin =
            ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let outer_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let outer_node = Node::builder(tr.runtime.clone()).build();
        outer_node.add_scope(Arc::clone(&outer_dest)).unwrap();

        outer_origin
            .register_datagram_carrier(
                "mem-dg",
                SinglePairCarrier {
                    caps: outer_pair.a.caps(),
                    link: std::sync::Mutex::new(Some(outer_pair.a)),
                },
            )
            .unwrap();
        outer_node.attach_datagram(outer_pair.b).unwrap();

        let inner_dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll))
            .build();
        let inner_node = Node::builder(tr.runtime.clone()).build();
        inner_node.add_scope(Arc::clone(&inner_dest)).unwrap();

        // Destination TUN device + TunL3Endpoint
        let (dest_tun, dest_tun_peer) = InMemoryTunDevice::pair(1500, 32);
        let tun_ep = Arc::new(TunL3Adapter::endpoint(
            dest_tun,
            Arc::clone(&tr.runtime.spawner),
            TunL3Config::default(),
        ));
        let _g_tun = inner_dest
            .publish_datagram_endpoint("tun-l3", DATAGRAM_MIN_MTU, tun_ep)
            .unwrap();

        // Outer NestedOverlayEndpoint feeding inner_node
        let nested_ep = Arc::new(NestedOverlayEndpoint::new(
            NestedIngressTarget::node(&inner_node),
            Arc::clone(&tr.runtime.spawner),
            NestedOverlayConfig::default(),
        ));
        let _g_nested = outer_dest
            .publish_datagram_endpoint("nested-tun", BARE_OUTER_DATAGRAM_MTU_FLOOR, nested_ep)
            .unwrap();

        let inner_origin =
            ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        inner_origin
            .register_datagram_carrier(
                "nested-dg",
                NestedDatagramCarrier::fixed(
                    Arc::new(DialerViaPath {
                        scope: Arc::clone(&outer_origin),
                        carrier_name: "mem-dg",
                    }),
                    outer_dest.public_key(),
                    "nested-tun",
                ),
            )
            .unwrap();

        let inner_sess = tr
            .spawner
            .try_block_on(async {
                inner_origin
                    .dial_datagram_via(
                        inner_dest.public_key(),
                        "tun-l3",
                        DATAGRAM_MIN_MTU,
                        ExplicitPath::direct(1, "nested-dg", b"tun".to_vec()),
                    )
                    .await
            })
            .unwrap()
            .unwrap();

        let (origin_tun, origin_tun_peer) = InMemoryTunDevice::pair(1500, 32);
        let router_v4 = Ipv4Addr::new(10, 99, 0, 1);
        let router_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let tun_handle = TunL3Adapter::start_origin(
            origin_tun,
            inner_sess,
            tr.runtime.spawner.as_ref(),
            TunL3Config::default()
                .with_router_ipv4(router_v4)
                .with_router_ipv6(router_v6),
        );

        tr.spawner.drive_until_idle();
        // Initial outer MTU = 1400 -> outer payload = 1370 -> inner payload = 1340!
        assert_eq!(tun_handle.live_payload_mtu(), 1340);
        assert_eq!(origin_tun_peer.mtu(), 1340);

        // Phase 1: 1250-byte DF IPv4 packet traverses end-to-end across NestedOverlay -> Dest TUN!
        let ok_v4 = build_ipv4_df([10, 0, 1, 2], [10, 0, 2, 2], 1250);
        origin_tun_peer
            .try_inject_outbound(PacketBuf::from_payload(&ok_v4))
            .unwrap();
        tr.spawner.drive_until_idle();
        let arrived = dest_tun_peer.try_recv_inbound().unwrap();
        assert_eq!(arrived.payload(), ok_v4.as_slice());

        // Phase 2: Drop outer physical MTU live from 1400 B -> 1200 B!
        // Outer payload MTU becomes 1170 B -> inner payload MTU becomes 1140 B!
        outer_faults.set_mtu(1200);
        for _ in 0..10 {
            tr.spawner.drive_until_idle();
            if tun_handle.live_payload_mtu() == 1140 {
                break;
            }
            tr.clock.advance(Duration::from_millis(200));
        }
        assert_eq!(tun_handle.live_payload_mtu(), 1140);
        assert_eq!(origin_tun_peer.mtu(), 1140);

        // Phase 3: Send 1250-byte DF IPv4 packet & 1250-byte IPv6 packet after PMTU drop:
        // Both MUST be rejected locally by TunL3Adapter and generate real ICMPv4 Frag Needed &
        // ICMPv6 Packet Too Big back to origin_tun_peer with exact MTU = 1140 and valid checksums!
        let big_v4 = build_ipv4_df([10, 0, 1, 2], [10, 0, 2, 2], 1250);
        origin_tun_peer
            .try_inject_outbound(PacketBuf::from_payload(&big_v4))
            .unwrap();
        tr.spawner.drive_until_idle();

        let icmp4 = origin_tun_peer
            .try_recv_inbound()
            .expect("must synthesize ICMPv4 Frag Needed back to TUN");
        let b4 = icmp4.payload();
        assert_eq!(b4[0] >> 4, 4);
        assert_eq!(b4[9], 1); // ICMP
        assert_eq!(&b4[12..16], &router_v4.octets());
        assert_eq!(&b4[16..20], &[10, 0, 1, 2]);
        assert_eq!(internet_checksum(&b4[..20]), 0);
        assert_eq!(b4[20], 3); // Type 3
        assert_eq!(b4[21], 4); // Code 4 (Frag Needed)
        assert_eq!(u16::from_be_bytes([b4[26], b4[27]]), 1140);
        assert_eq!(internet_checksum(&b4[20..]), 0);

        let src_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets();
        let dst_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3).octets();
        let big_v6 = build_ipv6(src_v6, dst_v6, 1250);
        origin_tun_peer
            .try_inject_outbound(PacketBuf::from_payload(&big_v6))
            .unwrap();
        tr.spawner.drive_until_idle();

        let icmp6 = origin_tun_peer
            .try_recv_inbound()
            .expect("must synthesize ICMPv6 Packet Too Big back to TUN");
        let b6 = icmp6.payload();
        assert_eq!(b6[0] >> 4, 6);
        assert_eq!(b6[6], 58); // ICMPv6
        assert_eq!(&b6[8..24], &router_v6.octets());
        assert_eq!(&b6[24..40], &src_v6);
        assert_eq!(b6[40], 2); // Type 2 (Packet Too Big)
        assert_eq!(b6[41], 0); // Code 0
        assert_eq!(u32::from_be_bytes([b6[44], b6[45], b6[46], b6[47]]), 1140);
        assert_eq!(icmpv6_checksum(&router_v6.octets(), &src_v6, &b6[40..]), 0);

        // Smaller 1000 B packet still traverses end-to-end cleanly after PMTU drop!
        let small_v4 = build_ipv4_df([10, 0, 1, 2], [10, 0, 2, 2], 1000);
        origin_tun_peer
            .try_inject_outbound(PacketBuf::from_payload(&small_v4))
            .unwrap();
        tr.spawner.drive_until_idle();
        let arrived_small = dest_tun_peer.try_recv_inbound().unwrap();
        assert_eq!(arrived_small.payload(), small_v4.as_slice());

        let stats = tun_handle.stats();
        assert_eq!(stats.packets_out, 2);
        assert_eq!(stats.mtu_drops_total, 2);
        assert_eq!(stats.icmp_too_big_sent, 2);
        tun_handle.shutdown();
    }
}
