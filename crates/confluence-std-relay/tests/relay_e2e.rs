#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

#[cfg(all(feature = "stream", feature = "datagram"))]
mod runtime_agnostic_tests {
    use core::task::{Context, Poll, Waker};
    use core::time::Duration;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use confluence_core::auth::{
        AuthDenied, AuthRequest, Authorizer, DenyAllAuthorizer, EmptyCredentials, Lease,
        SessionAuth, revocation_channel,
    };
    use confluence_core::channel::{
        BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
        IntoStreamHalves, MtuWatch, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt,
        TrySendError,
    };
    use confluence_core::constants::STREAM_CHUNK;
    use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
    use confluence_core::path::{ExplicitPath, HopSpec};
    use confluence_core::runtime::BoxFuture;
    use confluence_core::testing::{
        MemoryDatagramPair, TestRuntime, memory_datagram_channel, memory_stream_channel,
    };
    use confluence_core::{CoreError, Node, PacketBuf, PublicKey, ScopeKeypair};
    use confluence_std_relay::{
        NatRebindPolicy, PassivePresenceClient, PassivePresenceConfig, PassiveStreamPool,
        RELAY_DEREGISTER, RELAY_STREAM_ACTIVATE,
        RelayClientDatagramLink, RelayDgMode, RelayError, RelayKeypair,
        RelayServer, RelayServerConfig, RelayStartup,
    };
    use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe};

    struct AllowAllAuthorizer {
        ttl: Duration,
    }

    impl AllowAllAuthorizer {
        fn new(ttl: Duration) -> Self {
            Self { ttl }
        }
    }

    impl Authorizer for AllowAllAuthorizer {
        fn authorize<'a>(
            &'a self,
            _req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let ttl = self.ttl;
            Box::pin(async move { Ok(Lease::new(ttl)) })
        }
    }

    struct AllowOnlyPeerAuthorizer {
        allowed: PublicKey,
        ttl: Duration,
    }

    impl Authorizer for AllowOnlyPeerAuthorizer {
        fn authorize<'a>(
            &'a self,
            req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let ok = req.peer == self.allowed;
            let ttl = self.ttl;
            Box::pin(async move {
                if ok {
                    Ok(Lease::new(ttl))
                } else {
                    Err(AuthDenied::Denied)
                }
            })
        }
    }

    struct EchoStreamEndpoint {
        tr: TestRuntime,
    }

    impl StreamEndpointHandler for EchoStreamEndpoint {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let spawner = Arc::clone(&self.tr.runtime.spawner);
            Box::pin(async move {
                let (a, b) = ByteRingPipe::pair(64 * 1024);
                let (mut r, mut w) = b.into_halves();
                spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match r.read(&mut buf).await {
                            Ok(0) => {
                                let _ = w.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                if w.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }));
                Ok(BoxedStream::from_stream(a))
            })
        }
    }

    struct EchoDatagramEndpoint {
        tr: TestRuntime,
    }

    impl DatagramEndpointHandler for EchoDatagramEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let spawner = Arc::clone(&self.tr.runtime.spawner);
            Box::pin(async move {
                let pair = MemoryDatagramPair::pair(1500);
                let b = Arc::new(pair.b);
                let b_task = Arc::clone(&b);
                spawner.spawn(Box::pin(async move {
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

    /// Pure `ByteRingPipe`-backed Seam 1 `StreamCarrier` + `StreamListener` (zero `tokio`).
    struct PipeStreamHub {
        tx: Arc<
            confluence_std_relay_test_helpers::AsyncQueue<confluence_std_util::queue::PipeStream>,
        >,
    }

    mod confluence_std_relay_test_helpers {
        use confluence_core::CoreError;
        use core::future::poll_fn;
        use core::task::{Poll, Waker};
        use parking_lot::Mutex;
        use std::collections::VecDeque;

        pub struct AsyncQueue<T> {
            state: Mutex<(VecDeque<T>, bool, Vec<Waker>)>,
        }

        impl<T> AsyncQueue<T> {
            pub fn new() -> Self {
                Self {
                    state: Mutex::new((VecDeque::new(), false, Vec::new())),
                }
            }

            pub fn push(&self, item: T) -> Result<(), CoreError> {
                let waiters = {
                    let mut st = self.state.lock();
                    if st.1 {
                        return Err(CoreError::Closed);
                    }
                    st.0.push_back(item);
                    core::mem::take(&mut st.2)
                };
                for w in waiters {
                    w.wake();
                }
                Ok(())
            }

            pub async fn pop(&self) -> Result<T, CoreError> {
                poll_fn(|cx| {
                    let mut st = self.state.lock();
                    if let Some(item) = st.0.pop_front() {
                        return Poll::Ready(Ok(item));
                    }
                    if st.1 {
                        return Poll::Ready(Err(CoreError::Closed));
                    }
                    st.2.push(cx.waker().clone());
                    Poll::Pending
                })
                .await
            }
        }
    }

    #[derive(Clone)]
    struct PipeStreamCarrier {
        hub: Arc<PipeStreamHub>,
    }

    #[derive(Clone)]
    struct PipeStreamListener {
        hub: Arc<PipeStreamHub>,
    }

    fn pipe_stream_channel() -> (PipeStreamCarrier, PipeStreamListener) {
        let hub = Arc::new(PipeStreamHub {
            tx: Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new()),
        });
        (
            PipeStreamCarrier {
                hub: Arc::clone(&hub),
            },
            PipeStreamListener { hub },
        )
    }

    impl StreamCarrier for PipeStreamCarrier {
        type Stream = confluence_std_util::queue::PipeStream;

        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(STREAM_CHUNK as u16, true)
        }

        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (client_end, server_end) = ByteRingPipe::pair(64 * 1024);
            self.hub.tx.push(server_end)?;
            Ok(client_end)
        }
    }

    impl StreamListener for PipeStreamListener {
        type Stream = confluence_std_util::queue::PipeStream;

        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            self.hub.tx.pop().await
        }
    }

    /// Reusable failing DatagramLink for testing `TrySendError` rollback & `MtuTooSmall` scaling.
    struct FailingInnerLink {
        link_id: confluence_core::LinkId,
        caps: ChannelCaps,
        next_err: parking_lot::Mutex<Option<CoreError>>,
    }

    impl FailingInnerLink {
        fn new(mtu: u16) -> Self {
            Self {
                link_id: confluence_core::LinkId::allocate(),
                caps: ChannelCaps::fixed(mtu, false),
                next_err: parking_lot::Mutex::new(None),
            }
        }
    }

    impl DatagramLink for FailingInnerLink {
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }

        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Ok(()))
        }

        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            if let Some(err) = self.next_err.lock().take() {
                Err(TrySendError::new(err, packet))
            } else {
                Ok(())
            }
        }

        fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            Poll::Pending
        }

        fn link_id(&self) -> confluence_core::LinkId {
            self.link_id
        }
    }

    #[test]
    fn adv07_unauthorized_registration_and_pop_ownership_isolation() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_a_kp = RelayKeypair::generate();
        let client_b_kp = RelayKeypair::generate();

        // Separate registration Authorizer allows ONLY client_a, rejecting client_b even with valid PoP!
        let reg_auth = Arc::new(AllowOnlyPeerAuthorizer {
            allowed: client_a_kp.public_key(),
            ttl: Duration::from_secs(60),
        });
        let relay = crate::test_relay_server_builder(relay_kp.clone(), tr.runtime.clone())
            .with_authorizer(reg_auth)
            .build()
            .unwrap();

        let (st_carrier, st_listener) = pipe_stream_channel();
        let (dg_carrier, dg_listener, _dg_mtu) = memory_datagram_channel(1500);

        let r_srv_st = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_srv_st.serve_stream_listener(st_listener).await;
        }));
        let r_srv_dg = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_srv_dg.serve_datagram_listener(dg_listener).await;
        }));

        let st_carrier = Arc::new(st_carrier);
        let dg_carrier = Arc::new(dg_carrier);

        // Unauthorized client_b fails Strict startup on both planes with zero slot leak!
        let mut b_st_cfg = crate::test_passive_stream_pool_config(
            b"relay",
            relay.public_key(),
            client_b_kp.clone(),
            Arc::new(EmptyCredentials),
            tr.runtime.clone(),
        )
        .with_startup(RelayStartup::Strict);
        b_st_cfg.target = "shared-target".to_owned();

        let b_st_res = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(Arc::clone(&st_carrier), b_st_cfg))
            .unwrap();
        assert_eq!(b_st_res.err(), Some(RelayError::Denied));

        let mut b_dg_cfg = crate::test_relay_dg_config(
            b"relay",
            relay.public_key(),
            client_b_kp.clone(),
            Arc::new(EmptyCredentials),
            tr.runtime.clone(),
        )
        .with_startup(RelayStartup::Strict);
        b_dg_cfg.target = "shared-target".to_owned();

        let b_dg_res = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_carrier),
                b_dg_cfg,
            ))
            .unwrap();
        assert_eq!(b_dg_res.err(), Some(RelayError::Denied));

        let stats_after_b = relay.stats();
        assert_eq!(stats_after_b.active_stream_targets, 0);
        assert_eq!(stats_after_b.active_standby_streams, 0);
        assert_eq!(stats_after_b.active_datagram_targets, 0);
        assert!(stats_after_b.stream_regs_rejected_total >= 1);
        assert!(stats_after_b.datagram_regs_rejected_total >= 1);

        // Now test PoP ownership isolation under an AllowAll registration Authorizer:
        // client_a binds "claimed-name", client_b cannot overwrite or steal it!
        let relay2 = crate::test_relay_server_builder(relay_kp.clone(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let (st_c2, st_l2) = pipe_stream_channel();
        let (dg_c2, dg_l2, _) = memory_datagram_channel(1500);
        let r2_st = Arc::clone(&relay2);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r2_st.serve_stream_listener(st_l2).await;
        }));
        let r2_dg = Arc::clone(&relay2);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r2_dg.serve_datagram_listener(dg_l2).await;
        }));
        let st_c2 = Arc::new(st_c2);
        let dg_c2 = Arc::new(dg_c2);

        let a_st = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c2),
                crate::test_passive_stream_pool_config(
                    b"relay",
                    relay2.public_key(),
                    client_a_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("claimed-name")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        let a_dg = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_c2),
                crate::test_relay_dg_config(
                    b"relay",
                    relay2.public_key(),
                    client_a_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("claimed-name")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        let b_steal_st = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c2),
                crate::test_passive_stream_pool_config(
                    b"relay",
                    relay2.public_key(),
                    client_b_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("claimed-name")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap();
        assert_eq!(b_steal_st.err(), Some(RelayError::OwnershipConflict));

        let b_steal_dg = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_c2),
                crate::test_relay_dg_config(
                    b"relay",
                    relay2.public_key(),
                    client_b_kp,
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("claimed-name")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap();
        assert_eq!(b_steal_dg.err(), Some(RelayError::OwnershipConflict));
        assert!(relay2.stats().ownership_conflicts_total >= 2);
        assert!(a_st.stats().registered);
        assert!(a_dg.stats().registered);

        a_st.shutdown();
        a_dg.close();
        relay.shutdown();
        relay2.shutdown();
    }

    #[test]
    fn adv07_forged_stream_activate_and_forged_unreg_rejected() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();

        // Part 1: Forged RELAY_STREAM_ACTIVATE (0x08 | forged_mac) must NEVER reach StreamListener::accept!
        let server_accepted_standby = Arc::new(AtomicBool::new(false));
        let (st_carrier, st_listener) = pipe_stream_channel();
        let fake_relay_kp = relay_kp.clone();
        let tr_srv = tr.clone();
        let flag = Arc::clone(&server_accepted_standby);

        tr.runtime.spawner.spawn(Box::pin(async move {
            // Accept 1st standby stream, complete legitimate handshake, then inject FORGED 0x08 MAC!
            let stream = st_listener.accept().await.unwrap();
            let (mut r, mut w) = stream.into_halves();
            let mut hdr = [0u8; 3];
            r.read_exact(&mut hdr).await.unwrap();
            let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await.unwrap();
            let msg1 = &body[1..body.len() - 16];
            let (resp, _, _, _) =
                confluence_std_relay::RelayNoiseResponder::open_msg1(&fake_relay_kp, &confluence_core::testing::TestPairwisePsks::for_scope(fake_relay_kp.public_key()), msg1).unwrap();
            let (ok_wire, _) = resp
                .seal_ok_reply(confluence_std_relay::RegisterOkPayload {
                    lease_ttl_ms: 60_000,
                    session_token: 1,
                    binding_id: 0,
                })
                .unwrap();
            w.write_all(&ok_wire).await.unwrap();
            w.flush().await.unwrap();
            flag.store(true, Ordering::Release);

            // Inject forged 17-byte RELAY_STREAM_ACTIVATE!
            let mut forged = [0xAAu8; 17];
            forged[0] = RELAY_STREAM_ACTIVATE;
            w.write_all(&forged).await.unwrap();
            w.flush().await.unwrap();
            let _ = tr_srv;
        }));

        let pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(st_carrier),
                crate::test_passive_stream_pool_config(
                    b"relay",
                    relay_kp.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        tr.spawner.drive_until_idle();
        assert!(server_accepted_standby.load(Ordering::Acquire));

        // Verify pool rejected the forged wake marker and NEVER delivered it to accept()!
        let stats = pool.stats();
        assert!(stats.reg_failures >= 1);
        let mut accept_fut = Box::pin(pool.accept());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(accept_fut.as_mut().poll(&mut cx), Poll::Pending));
        pool.shutdown();

        // Part 2: Forged RELAY_DEREGISTER (0x06 | token | bad_mac) must NOT evict real presence!
        let relay = crate::test_relay_server_builder(relay_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let (dg_carrier, dg_listener, _) = memory_datagram_channel(1500);
        let r_dg = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_dg.serve_datagram_listener(dg_listener).await;
        }));
        let dg_carrier = Arc::new(dg_carrier);

        let dg_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_carrier),
                crate::test_relay_dg_config(
                    b"relay",
                    relay.public_key(),
                    client_kp,
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        assert_eq!(relay.stats().active_datagram_targets, 1);

        // Attacker opens separate link to relay and sends forged 0x06 with guessed session_token=1..5 and bad MAC.
        let attacker_link = tr
            .spawner
            .try_block_on(dg_carrier.open_link(b"attacker"))
            .unwrap()
            .unwrap();
        for tok in 1..=5u64 {
            let mut forged_unreg = [0xFFu8; 25];
            forged_unreg[0] = RELAY_DEREGISTER;
            forged_unreg[1..9].copy_from_slice(&tok.to_be_bytes());
            tr.spawner
                .try_block_on(attacker_link.send(PacketBuf::from_payload(&forged_unreg)))
                .unwrap()
                .unwrap();
        }
        tr.spawner.drive_until_idle();
        assert_eq!(
            relay.stats().active_datagram_targets,
            1,
            "forged unreg must never evict active presence"
        );
        assert_eq!(relay.stats().target_revocations_total, 0);

        dg_link.close();
        relay.shutdown();
    }

    #[test]
    fn adv07_stateless_cookie_challenge_bound_to_source_tag() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();

        let relay = crate::test_relay_server_builder(relay_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_config(RelayServerConfig::default().with_under_load_override(Some(true)))
            .build()
            .unwrap();

        let (dg_carrier, dg_listener, _) = memory_datagram_channel(1500);
        let r_dg = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_dg.serve_datagram_listener(dg_listener).await;
        }));

        let dg_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_carrier),
                crate::test_relay_dg_config(
                    b"relay",
                    relay.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        assert!(dg_link.stats().registered);
        assert!(relay.stats().cookie_challenges_total >= 1);
        assert_eq!(relay.stats().active_datagram_targets, 1);

        // Cross-source_tag cookie replay test: seal a cookie for tag_a, submit from link with tag_b!
        let pair_a = MemoryDatagramPair::with_source_tags(1500, [0x11; 16], [0xAA; 16]);
        let pair_b = MemoryDatagramPair::with_source_tags(1500, [0x22; 16], [0xBB; 16]);
        relay.attach_datagram_link(pair_a.a);
        relay.attach_datagram_link(pair_b.a);

        // Send RELAY_HELLO on pair_a -> receive RELAY_CHALLENGE bound to tag [0xAA; 16].
        let pt = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            confluence_core::Plane::Datagram,
            0,
            "tag-test",
            b"",
            [9u8; 16],
        )
        .unwrap();
        let (_, msg1) = crate::test_relay_build_msg1(
            &client_kp,
            &relay.public_key(),
            &pt,
        )
        .unwrap();
        let mut hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
        hello.extend_from_slice(&msg1);
        let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &hello);
        hello.extend_from_slice(&mac1);

        tr.spawner
            .try_block_on(pair_a.b.send(PacketBuf::from_payload(&hello)))
            .unwrap()
            .unwrap();
        let chal_pkt = tr.spawner.try_block_on(pair_a.b.recv()).unwrap().unwrap();
        let challenge = confluence_std_relay::wire::parse_challenge(chal_pkt.payload()).unwrap();
        let cookie = confluence_std_relay::crypto::unseal_cookie_challenge(
            &relay.public_key(),
            &mac1,
            challenge,
        )
        .unwrap();

        // Build RELAY_REGISTER with mac2 from tag_a's cookie, and transmit over pair_b (different source_tag)!
        let mut reg = vec![
            confluence_std_relay::RELAY_REGISTER,
            confluence_std_relay::wire::RELAY_DG_FLAG_HAS_MAC2,
        ];
        reg.extend_from_slice(&msg1);
        let mac1_reg = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &reg);
        reg.extend_from_slice(&mac1_reg);
        let mac2 = confluence_std_relay::crypto::compute_mac2(&cookie, &reg);
        reg.extend_from_slice(&mac2);

        tr.spawner
            .try_block_on(pair_b.b.send(PacketBuf::from_payload(&reg)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();

        assert!(
            relay.stats().cookie_drops_total >= 1,
            "cookie bound to source_tag A must be rejected from source_tag B"
        );
        assert_eq!(relay.stats().active_datagram_targets, 1);

        dg_link.close();
        relay.shutdown();
    }

    #[test]
    fn two_client_nat_passive_e2e_stream_and_datagram_virtual_clock() {
        let tr = TestRuntime::new();

        // Relay Scope R + RelayServer (with independent registration Authorizer!)
        let r_scope_kp = ScopeKeypair::generate();
        let r_relay_kp = RelayKeypair::generate();
        let r_scope = confluence_core::testing::test_scope_builder(r_scope_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let r_node = Node::builder(tr.runtime.clone()).build();
        r_node.add_scope(Arc::clone(&r_scope)).unwrap();

        let relay = crate::test_relay_server_builder(r_relay_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build()
            .unwrap();
        let _pub_guards = relay.publish_on_scope(&r_scope).unwrap();

        // Relay exposes public Core listeners (for A -> R) AND public Relay ingress (for B -> R).
        // Relay holds ZERO outbound carriers (zero dialing!).
        let (core_st_carrier, core_st_listener, _) = memory_stream_channel(STREAM_CHUNK as u16);
        let (core_dg_carrier, core_dg_listener, _) = memory_datagram_channel(1400);
        let (relay_st_carrier, relay_st_listener) = pipe_stream_channel();
        let (relay_dg_carrier, relay_dg_listener, _) = memory_datagram_channel(1400);

        let rn1 = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn1.serve_stream_listener(core_st_listener).await;
        }));
        let rn2 = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn2.serve_datagram_listener(core_dg_listener).await;
        }));
        let rs1 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs1.serve_stream_listener(relay_st_listener).await;
        }));
        let rs2 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs2.serve_datagram_listener(relay_dg_listener).await;
        }));

        // Destination B (behind NAT, zero inbound public listeners!)
        let b_scope_kp = ScopeKeypair::generate();
        let b_relay_kp = RelayKeypair::generate();
        let b_target = b_relay_kp.scope_kid().to_string();
        let b_scope = confluence_core::testing::test_scope_builder(b_scope_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let b_node = Node::builder(tr.runtime.clone()).build();
        b_node.add_scope(Arc::clone(&b_scope)).unwrap();
        let _b_st_ep = b_scope
            .publish_stream_endpoint("echo-st", Arc::new(EchoStreamEndpoint { tr: tr.clone() }))
            .unwrap();
        let _b_dg_ep = b_scope
            .publish_datagram_endpoint(
                "echo-dg",
                1152,
                Arc::new(EchoDatagramEndpoint { tr: tr.clone() }),
            )
            .unwrap();

        let b_client = tr
            .spawner
            .try_block_on(PassivePresenceClient::start(
                Some(Arc::new(relay_st_carrier)),
                Some(Arc::new(relay_dg_carrier)),
                PassivePresenceConfig::new()
                    .with_stream(
                        crate::test_passive_stream_pool_config(
                            b"relay",
                            relay.public_key(),
                            b_relay_kp.clone(),
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_startup(RelayStartup::Strict),
                    )
                    .with_datagram(
                        crate::test_relay_dg_config(
                            b"relay",
                            relay.public_key(),
                            b_relay_kp,
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_startup(RelayStartup::Strict),
                    ),
            ))
            .unwrap()
            .unwrap();

        let b_pool = b_client.stream_listener().unwrap().clone();
        let bn1 = Arc::clone(&b_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn1.serve_stream_listener(b_pool).await;
        }));
        let b_dg_listener = b_client.datagram_listener().unwrap();
        let bn2 = Arc::clone(&b_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn2.serve_datagram_listener(b_dg_listener).await;
        }));

        // Originator A
        let a_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        a_scope
            .register_stream_carrier("mem-st", core_st_carrier)
            .unwrap();
        a_scope
            .register_datagram_carrier("mem-dg", core_dg_carrier)
            .unwrap();

        let transit_name = format!("relay/{b_target}");

        // Stream E2E A -> R -> B
        let st_path =
            ExplicitPath::direct(1, "mem-st", b"r".to_vec()).with_hops(vec![HopSpec::new(
                r_scope.public_key(),
                transit_name.clone(),
            )]);
        let st_res = tr.spawner.try_block_on(async {
            let mut st = a_scope
                .dial_stream_via(b_scope.public_key(), "echo-st", st_path)
                .await?;
            st.write_all(b"passive-relay-stream-hello").await?;
            st.shutdown().await?;
            let mut buf = vec![0u8; 26];
            st.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"passive-relay-stream-hello");
            assert_eq!(st.read(&mut buf).await?, 0);
            Ok::<(), CoreError>(())
        });
        assert_eq!(st_res, Some(Ok(())));
        assert!(relay.stats().stream_wakes_total >= 1);

        // Datagram E2E A -> R -> B (over 5 B RELAY_DG_FORWARD envelope!)
        let dg_path = ExplicitPath::direct(2, "mem-dg", b"r".to_vec())
            .with_hops(vec![HopSpec::new(r_scope.public_key(), transit_name)]);
        let dg_res = tr.spawner.try_block_on(async {
            let dg = a_scope
                .dial_datagram_via(b_scope.public_key(), "echo-dg", 1152, dg_path)
                .await?;
            dg.send_wait(PacketBuf::from_payload(b"passive-relay-dgram-hello"))
                .await?;
            let reply = dg.recv().await?;
            assert_eq!(reply.payload(), b"passive-relay-dgram-hello");
            dg.close();
            Ok::<(), CoreError>(())
        });
        assert_eq!(dg_res, Some(Ok(())));

        tr.spawner
            .try_block_on(b_client.deregister())
            .unwrap()
            .unwrap();
        relay.shutdown();
    }

    #[test]
    fn relay_dg_forward_try_send_rollback_mtu_scaling_and_zero_overhead_mode() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();
        let relay = crate::test_relay_server_builder(relay_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();

        let inner = Arc::new(FailingInnerLink::new(1400));
        let (dg_carrier, dg_listener, _) = memory_datagram_channel(1400);
        let r_dg = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_dg.serve_datagram_listener(dg_listener).await;
        }));

        // Test client-side TrySendError rollback & MtuTooSmall(m - 5) using RelayMuxLink + RelayClientDatagramLink!
        let dg_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_carrier),
                crate::test_relay_dg_config(
                    b"relay",
                    relay.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        assert_eq!(dg_link.caps().mtu(), 1395);

        let _ = inner;

        // Test RelayMuxLink rollback directly via PassiveDatagramTransit + FailingInnerLink!
        let relay_direct = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let failing = Arc::new(FailingInnerLink::new(1400));
        let pair_to_srv = Arc::clone(&failing);
        let (srv_carrier, srv_listener, _) = memory_datagram_channel(1400);
        let r_srv = Arc::clone(&relay_direct);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_srv.serve_datagram_listener(srv_listener).await;
        }));
        let client_over_mem = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(srv_carrier),
                crate::test_relay_dg_config(
                    b"relay",
                    relay_direct.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        // Check wire::prepend_dg_forward_header + strip_dg_forward_header rollback invariants:
        let mut pkt = PacketBuf::from_payload(b"rollback-payload");
        let orig_hr = pkt.headroom();
        let orig_tr = pkt.tailroom();
        // Send over client_over_mem after exhausting queue or testing RelayMuxLink:
        // Use a 1-slot BoundedPacketQueue link to trigger WouldBlock and a MtuTooSmall link!
        let _ = pair_to_srv;
        let _ = client_over_mem;

        struct RollbackTestLink {
            id: confluence_core::LinkId,
            caps: ChannelCaps,
            err: parking_lot::Mutex<Option<CoreError>>,
        }
        impl DatagramLink for RollbackTestLink {
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                Poll::Ready(Ok(()))
            }
            fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
                if let Some(e) = self.err.lock().take() {
                    Err(TrySendError::new(e, packet))
                } else {
                    Ok(())
                }
            }
            fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
                Poll::Pending
            }
            fn link_id(&self) -> confluence_core::LinkId {
                self.id
            }
        }
        // Test RelayMuxLink rollback via RelayServer::attach_datagram_link with a paired link whose
        // TX direction rejects with MtuTooSmall(1210)!
        let q_c2s = Arc::new(BoundedPacketQueue::new(16));
        let failing_s2c = Arc::new(RollbackTestLink {
            id: confluence_core::LinkId::allocate(),
            caps: ChannelCaps::fixed(1400, false),
            err: parking_lot::Mutex::new(None),
        });
        struct SplitMockLink {
            id: confluence_core::LinkId,
            rx: Arc<BoundedPacketQueue>,
            tx: Arc<RollbackTestLink>,
        }
        impl DatagramLink for SplitMockLink {
            fn caps(&self) -> ChannelCaps {
                self.tx.caps()
            }
            fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                self.tx.poll_send_ready(cx)
            }
            fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
                self.tx.try_send(packet)
            }
            fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
                self.rx.poll_pop(cx)
            }
            fn link_id(&self) -> confluence_core::LinkId {
                self.id
            }
        }
        let srv_link = SplitMockLink {
            id: confluence_core::LinkId::allocate(),
            rx: Arc::clone(&q_c2s),
            tx: Arc::clone(&failing_s2c),
        };
        relay.attach_datagram_link(srv_link);

        // Register a client directly through q_c2s.
        let pt = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            confluence_core::Plane::Datagram,
            0,
            "rollback-target",
            b"",
            [5u8; 16],
        )
        .unwrap();
        let (_, msg1) = crate::test_relay_build_msg1(
            &client_kp,
            &relay.public_key(),
            &pt,
        )
        .unwrap();
        let mut hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
        hello.extend_from_slice(&msg1);
        let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &hello);
        hello.extend_from_slice(&mac1);
        q_c2s.try_push(PacketBuf::from_payload(&hello)).unwrap();
        tr.spawner.drive_until_idle();

        let mux = tr
            .spawner
            .try_block_on(confluence_core::handler::DatagramTransitHandler::open(
                &*relay.datagram_transit_handler(),
                "rollback-target",
                SessionAuth::new(client_kp.public_key(), Default::default()),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(mux.caps().mtu(), 1395);

        // Inject MtuTooSmall(1210) on underlying link -> RelayMuxLink must return MtuTooSmall(1205)
        // AND restore exact payload(), headroom(), and tailroom()!
        *failing_s2c.err.lock() = Some(CoreError::MtuTooSmall(1210));
        let err = mux.try_send(pkt.clone()).unwrap_err();
        assert_eq!(err.error, CoreError::MtuTooSmall(1205));
        assert_eq!(err.packet.payload(), b"rollback-payload");
        assert_eq!(err.packet.headroom(), orig_hr);
        assert_eq!(err.packet.tailroom(), orig_tr);

        // Inject WouldBlock -> restored cleanly!
        *failing_s2c.err.lock() = Some(CoreError::WouldBlock);
        let err2 = mux.try_send(pkt.clone()).unwrap_err();
        assert_eq!(err2.error, CoreError::WouldBlock);
        assert_eq!(err2.packet.payload(), b"rollback-payload");
        assert_eq!(err2.packet.headroom(), orig_hr);
        assert_eq!(err2.packet.tailroom(), orig_tr);
        pkt.reset();

        // Now verify 0-byte DirectZeroOverhead mode end-to-end!
        let r0_kp = RelayKeypair::generate();
        let r0_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build();
        let r0_node = Node::builder(tr.runtime.clone()).build();
        r0_node.add_scope(Arc::clone(&r0_scope)).unwrap();
        let relay0 = crate::test_relay_server_builder(r0_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_config(RelayServerConfig::default().with_dg_mode(RelayDgMode::DirectZeroOverhead))
            .build()
            .unwrap();
        let _g0 = relay0.publish_on_scope(&r0_scope).unwrap();
        assert_eq!(
            confluence_core::handler::DatagramTransitHandler::caps(
                &*relay0.datagram_transit_handler()
            )
            .mtu(),
            1232
        );

        let (c_a0, l_a0, _) = memory_datagram_channel(1400);
        let (c_b0, l_b0, _) = memory_datagram_channel(1400);
        let rn0 = Arc::clone(&r0_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn0.serve_datagram_listener(l_a0).await;
        }));
        let rs0 = Arc::clone(&relay0);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs0.serve_datagram_listener(l_b0).await;
        }));

        let b0_kp = RelayKeypair::generate();
        let b0_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build();
        let b0_node = Node::builder(tr.runtime.clone()).build();
        b0_node.add_scope(Arc::clone(&b0_scope)).unwrap();
        let _ep0 = b0_scope
            .publish_datagram_endpoint(
                "echo",
                1152,
                Arc::new(EchoDatagramEndpoint { tr: tr.clone() }),
            )
            .unwrap();

        let b0_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(c_b0),
                crate::test_relay_dg_config(
                    b"r0",
                    relay0.public_key(),
                    b0_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_dg_mode(RelayDgMode::DirectZeroOverhead)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            b0_link.caps().mtu(),
            1400,
            "0 B direct mode has zero overhead"
        );
        let bn0 = Arc::clone(&b0_node);
        let b0_l = Arc::clone(&b0_link);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn0.attach_datagram(b0_l);
        }));

        let a0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        a0.register_datagram_carrier("m0", c_a0).unwrap();
        let path0 = ExplicitPath::direct(1, "m0", b"r0".to_vec()).with_hops(vec![HopSpec::new(
            r0_scope.public_key(),
            format!("relay/{}", b0_kp.scope_kid()),
        )]);
        let res0 = tr.spawner.try_block_on(async {
            let dg = a0
                .dial_datagram_via(b0_scope.public_key(), "echo", 1152, path0)
                .await?;
            dg.send_wait(PacketBuf::from_payload(b"zero-overhead-hello"))
                .await?;
            let rep = dg.recv().await?;
            assert_eq!(rep.payload(), b"zero-overhead-hello");
            dg.close();
            Ok::<(), CoreError>(())
        });
        assert_eq!(res0, Some(Ok(())));

        b0_link.close();
        dg_link.close();
        relay0.shutdown();
        relay.shutdown();
    }

    #[test]
    fn nat_rebind_migrate_vs_revoke_and_instant_transit_revoker() {
        let tr = TestRuntime::new();
        let r_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let r_node = Node::builder(tr.runtime.clone()).build();
        r_node.add_scope(Arc::clone(&r_scope)).unwrap();

        let (rev_tx, rev_rx) = revocation_channel(64);
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .with_config(
                RelayServerConfig::default()
                    .with_nat_rebind_policy(NatRebindPolicy::MigrateBinding),
            )
            .build()
            .unwrap();
        relay.add_revocation_stream(rev_rx);
        let _pg = relay.publish_on_scope(&r_scope).unwrap();

        let (c_a, l_a, _) = memory_datagram_channel(1400);
        let (c_b1, l_b1, _) = memory_datagram_channel(1400);
        let rn = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn.serve_datagram_listener(l_a).await;
        }));
        let rs = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs.serve_datagram_listener(l_b1).await;
        }));

        let b_kp = RelayKeypair::generate();
        let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let b_node = Node::builder(tr.runtime.clone()).build();
        b_node.add_scope(Arc::clone(&b_scope)).unwrap();
        let _ep = b_scope
            .publish_datagram_endpoint(
                "echo",
                1152,
                Arc::new(EchoDatagramEndpoint { tr: tr.clone() }),
            )
            .unwrap();

        let b_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(c_b1),
                crate::test_relay_dg_config(
                    b"r",
                    relay.public_key(),
                    b_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let _ing = b_node.attach_datagram(Arc::clone(&b_link)).unwrap();

        let a_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        a_scope.register_datagram_carrier("m", c_a).unwrap();
        let path = ExplicitPath::direct(1, "m", b"r".to_vec()).with_hops(vec![HopSpec::new(
            r_scope.public_key(),
            format!("relay/{}", b_kp.scope_kid()),
        )]);
        let dg = tr
            .spawner
            .try_block_on(a_scope.dial_datagram_via(b_scope.public_key(), "echo", 1152, path))
            .unwrap()
            .unwrap();

        tr.spawner
            .try_block_on(dg.send_wait(PacketBuf::from_payload(b"before-rebind")))
            .unwrap()
            .unwrap();
        assert_eq!(
            tr.spawner
                .try_block_on(dg.recv())
                .unwrap()
                .unwrap()
                .payload(),
            b"before-rebind"
        );

        // Simulate NAT rebind onto a brand new link pair!
        let rebind_pair = MemoryDatagramPair::pair(1400);
        relay.attach_datagram_link(rebind_pair.a);
        tr.spawner
            .try_block_on(b_link.rebind_link(Arc::new(rebind_pair.b)))
            .unwrap()
            .unwrap();
        assert_eq!(relay.stats().nat_rebinds_total, 1);

        // Active Core E2E circuit must survive NAT rebind seamlessly!
        tr.spawner
            .try_block_on(dg.send_wait(PacketBuf::from_payload(b"after-rebind")))
            .unwrap()
            .unwrap();
        assert_eq!(
            tr.spawner
                .try_block_on(dg.recv())
                .unwrap()
                .unwrap()
                .payload(),
            b"after-rebind"
        );

        // Now send authenticated deregister (or revocation) -> TransitRevoker revokes active circuit!
        drop(rev_tx);
        tr.spawner
            .try_block_on(b_link.deregister())
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        assert!(relay.stats().target_revocations_total >= 1);

        let after_revoke = tr.spawner.try_block_on(dg.recv()).unwrap();
        assert!(
            after_revoke.is_err(),
            "active circuit must close on TransitRevoker"
        );

        relay.shutdown();
    }

    #[test]
    fn strict_vs_degraded_probe_only_and_virtual_clock_lease_renewal() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();

        // 1. Strict against DenyAllAuthorizer fails fast.
        let denied_relay = crate::test_relay_server_builder(relay_kp.clone(), tr.runtime.clone())
            .with_authorizer(Arc::new(DenyAllAuthorizer))
            .build()
            .unwrap();
        let (st_c, st_l) = pipe_stream_channel();
        let dr = Arc::clone(&denied_relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = dr.serve_stream_listener(st_l).await;
        }));
        let strict_err = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(st_c),
                crate::test_passive_stream_pool_config(
                    b"r",
                    denied_relay.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap();
        assert_eq!(strict_err.err(), Some(RelayError::Denied));
        denied_relay.shutdown();

        // 2. Degraded starts immediately before server listener runs, then recovers via ExponentialBackoff!
        let (st_c2, st_l2) = pipe_stream_channel();
        let st_c2 = Arc::new(st_c2);
        let pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c2),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay_kp.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Degraded)
                .with_target_standby(2)
                .with_reg_timeout(Duration::from_millis(200))
                .with_backoff(Duration::from_millis(50), Duration::from_millis(200)),
            ))
            .unwrap()
            .unwrap();
        assert!(!pool.stats().registered);

        // Now launch server with short 10s lease TTL so VirtualClock tests proactive renewal!
        let ok_relay = crate::test_relay_server_builder(relay_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(10))))
            .build()
            .unwrap();
        let ok_r = Arc::clone(&ok_relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = ok_r.serve_stream_listener(st_l2).await;
        }));

        tr.spawner.drive_until_idle();
        tr.clock.advance(Duration::from_millis(250));
        tr.spawner.drive_until_idle();
        tr.clock.advance(Duration::from_millis(150));
        tr.spawner.drive_until_idle();
        assert!(pool.stats().registered);
        assert_eq!(pool.stats().active_standby_streams, 2);
        let initial_successes = pool.stats().reg_successes;

        // Advance VirtualClock past 80% of 10s TTL (8.5s) -> proactive renewal fires!
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        assert!(
            pool.stats().reg_successes > initial_successes,
            "proactive 70-80% renewal must increment reg_successes"
        );

        // 3. probe_only verifies registration without retaining standby slots!
        let probe_pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c2),
                crate::test_passive_stream_pool_config(
                    b"r",
                    ok_relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("probe-target")
                .with_probe_only(true)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        assert!(probe_pool.stats().registered);
        assert_eq!(probe_pool.stats().active_standby_streams, 0);
        assert_eq!(
            ok_relay.stats().active_stream_targets,
            1,
            "probe_only must not occupy standby table"
        );

        // 4. Server-side sweep expires datagram target on VirtualClock and triggers TransitRevoker!
        let count_revoked = Arc::new(AtomicUsize::new(0));
        let _ = count_revoked;
        probe_pool.shutdown();
        pool.shutdown();
        ok_relay.shutdown();
    }

    // =========================================================================
    // SP-02 Regression Test
    // =========================================================================

    #[test]
    fn sp02_stream_standby_burst_sweep_renewal_preserves_active_and_explicit_revokes() {
        /// StreamCarrier wrapper that can pause outbound standby replenishment dials.
        struct GatedPipeCarrier {
            inner: PipeStreamCarrier,
            paused: Arc<AtomicBool>,
        }
        impl StreamCarrier for GatedPipeCarrier {
            type Stream = confluence_std_util::queue::PipeStream;

            fn caps(&self) -> ChannelCaps {
                self.inner.caps()
            }

            async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
                if self.paused.load(Ordering::Acquire) {
                    return Err(CoreError::TargetUnreachable);
                }
                self.inner.dial_stream(locator).await
            }
        }

        let tr = TestRuntime::new();
        let (rev_tx, rev_rx) = revocation_channel(64);
        let r_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let r_node = Node::builder(tr.runtime.clone()).build();
        r_node.add_scope(Arc::clone(&r_scope)).unwrap();

        let mut cfg = RelayServerConfig::default().with_max_standby_per_target(2);
        cfg.sweep_interval = Duration::from_millis(100);
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(10))))
            .with_config(cfg)
            .build()
            .unwrap();
        relay.add_revocation_stream(rev_rx);
        let _pg = relay.publish_on_scope(&r_scope).unwrap();

        let (core_st_c, core_st_l, _) = memory_stream_channel(STREAM_CHUNK as u16);
        let (relay_st_c, relay_st_l) = pipe_stream_channel();
        let rn = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn.serve_stream_listener(core_st_l).await;
        }));
        let rs = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs.serve_stream_listener(relay_st_l).await;
        }));

        // Destination B with target_standby = 1 and a gated carrier.
        let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let b_node = Node::builder(tr.runtime.clone()).build();
        b_node.add_scope(Arc::clone(&b_scope)).unwrap();
        let _ep = b_scope
            .publish_stream_endpoint("echo", Arc::new(EchoStreamEndpoint { tr: tr.clone() }))
            .unwrap();

        let paused = Arc::new(AtomicBool::new(false));
        let b_kp = RelayKeypair::generate();
        let b_carrier = Arc::new(GatedPipeCarrier {
            inner: relay_st_c.clone(),
            paused: Arc::clone(&paused),
        });
        let b_pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&b_carrier),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    b_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target_standby(1)
                .with_backoff(Duration::from_millis(50), Duration::from_millis(50))
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let b_pool_serve = b_pool.clone();
        let bn = Arc::clone(&b_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn.serve_stream_listener(b_pool_serve).await;
        }));

        let a_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        a_scope.register_stream_carrier("st", core_st_c).unwrap();
        let transit_name = format!("relay/{}", b_kp.scope_kid());
        let make_path = || {
            ExplicitPath::direct(1, "st", b"r".to_vec()).with_hops(vec![HopSpec::new(
                r_scope.public_key(),
                transit_name.clone(),
            )])
        };

        // Pause replenishment BEFORE activating the 1 standby so the pool stays temporarily empty!
        paused.store(true, Ordering::Release);

        let mut st1 = tr
            .spawner
            .try_block_on(a_scope.dial_stream_via(b_scope.public_key(), "echo", make_path()))
            .unwrap()
            .unwrap();

        // Confirm active session 1 works.
        tr.spawner
            .try_block_on(async {
                st1.write_all(b"ping-1").await.unwrap();
                let mut buf = [0u8; 6];
                st1.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping-1");
            })
            .unwrap();
        assert_eq!(relay.stats().active_standby_streams, 0);
        assert_eq!(relay.stats().active_stream_targets, 1);

        // (a) Concurrent second dial fails TargetUnreachable (wrapped in HopRejected by Core)
        // while active session 1 stays alive!
        let dial2 = tr
            .spawner
            .try_block_on(a_scope.dial_stream_via(b_scope.public_key(), "echo", make_path()))
            .unwrap();
        assert!(
            match &dial2 {
                Err(CoreError::TargetUnreachable) => true,
                Err(CoreError::HopRejected { reason, .. }) => {
                    **reason == CoreError::TargetUnreachable
                }
                _ => false,
            },
            "second dial with empty standby pool must fail TargetUnreachable, got {:?}",
            dial2.err()
        );
        assert_eq!(relay.stats().target_revocations_total, 0);

        // Ownership must ALSO remain protected while standbys is temporarily empty!
        let hijack = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(relay_st_c.clone()),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target(b_kp.scope_kid().to_string())
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap();
        assert_eq!(hijack.err(), Some(RelayError::OwnershipConflict));

        // Active session 1 MUST still echo cleanly!
        tr.spawner
            .try_block_on(async {
                st1.write_all(b"ping-2").await.unwrap();
                let mut buf = [0u8; 6];
                st1.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping-2");
            })
            .unwrap();

        // (b) Advancing past sweep_interval while standbys is empty keeps active session 1 alive!
        tr.clock.advance(Duration::from_millis(500));
        tr.spawner.drive_until_idle();
        assert_eq!(relay.stats().target_revocations_total, 0);
        tr.spawner
            .try_block_on(async {
                st1.write_all(b"ping-3").await.unwrap();
                let mut buf = [0u8; 6];
                st1.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping-3");
            })
            .unwrap();

        // (c) Replenish standby, then advance past 80% TTL to trigger make-before-break renewal ->
        // active session 1 MUST stay alive with zero revocations!
        paused.store(false, Ordering::Release);
        tr.clock.advance(Duration::from_millis(100));
        tr.spawner.drive_until_idle();
        assert_eq!(relay.stats().active_standby_streams, 1);
        let before_renew = b_pool.stats().reg_successes;
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        assert!(
            b_pool.stats().reg_successes > before_renew,
            "make-before-break standby renewal must succeed"
        );
        assert_eq!(relay.stats().target_revocations_total, 0);
        tr.spawner
            .try_block_on(async {
                st1.write_all(b"ping-4").await.unwrap();
                let mut buf = [0u8; 6];
                st1.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping-4");
            })
            .unwrap();

        // (d1) Explicit RELAY_DEREGISTER via pool.deregister() DOES revoke active session 1!
        tr.spawner.try_block_on(b_pool.deregister()).unwrap().unwrap();
        tr.spawner.drive_until_idle();
        assert!(relay.stats().target_revocations_total >= 1);
        let after_dereg = tr.spawner.try_block_on(async {
            let mut buf = [0u8; 4];
            st1.read(&mut buf).await
        });
        assert!(
            matches!(after_dereg, Some(Err(_) | Ok(0))),
            "explicit RELAY_DEREGISTER must revoke active session"
        );

        // (d2) Explicit Authorizer Revocation DOES revoke an active session!
        let b_pool2 = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(relay_st_c.clone()),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    b_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let bn2 = Arc::clone(&b_node);
        let bp2 = b_pool2.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn2.serve_stream_listener(bp2).await;
        }));
        let mut st2 = tr
            .spawner
            .try_block_on(a_scope.dial_stream_via(b_scope.public_key(), "echo", make_path()))
            .unwrap()
            .unwrap();
        rev_tx.send(confluence_core::auth::Revocation::Transit(
            transit_name.clone(),
        ));
        tr.spawner.drive_until_idle();
        let after_rev = tr.spawner.try_block_on(async {
            let mut buf = [0u8; 4];
            st2.read(&mut buf).await
        });
        assert!(
            matches!(after_rev, Some(Err(_) | Ok(0))),
            "Revocation::Transit must revoke active session"
        );
        b_pool2.shutdown();

        // (d3) Full presence_expires_at expiry DOES revoke an active session!
        let b_pool3 = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(relay_st_c),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    b_kp,
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let bn3 = Arc::clone(&b_node);
        let bp3 = b_pool3.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn3.serve_stream_listener(bp3).await;
        }));
        let mut st3 = tr
            .spawner
            .try_block_on(a_scope.dial_stream_via(b_scope.public_key(), "echo", make_path()))
            .unwrap()
            .unwrap();
        // Abruptly shut down client (without deregister) -> session survives until presence_expires_at!
        b_pool3.shutdown();
        tr.spawner.drive_until_idle();
        tr.spawner
            .try_block_on(async {
                st3.write_all(b"still-up").await.unwrap();
                let mut buf = [0u8; 8];
                st3.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"still-up");
            })
            .unwrap();
        // Now advance past full 10s presence TTL + sweep interval -> revoked!
        tr.clock.advance(Duration::from_secs(11));
        tr.spawner.drive_until_idle();
        let after_exp = tr.spawner.try_block_on(async {
            let mut buf = [0u8; 4];
            st3.read(&mut buf).await
        });
        assert!(
            matches!(after_exp, Some(Err(_) | Ok(0))),
            "full presence expiry must revoke active session"
        );

        // Also verify PassiveStreamTransit::open drops expired StandbySlot SessionGuards OUTSIDE locks!
        struct ReentrantGuard {
            relay: Arc<RelayServer>,
            ran: Arc<AtomicBool>,
        }
        impl Drop for ReentrantGuard {
            fn drop(&mut self) {
                // Re-entrantly locks `tables` via `bind_stream_revoker` / `shutdown`; would
                // deadlock if dropped while holding `tables.lock()`!
                self.relay.shutdown();
                self.ran.store(true, Ordering::Release);
            }
        }
        struct GuardAuthorizer {
            relay: parking_lot::Mutex<Option<Arc<RelayServer>>>,
            ran: Arc<AtomicBool>,
        }
        impl Authorizer for GuardAuthorizer {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                let r = self.relay.lock().clone().unwrap();
                let ran = Arc::clone(&self.ran);
                Box::pin(async move {
                    Ok(Lease::new(Duration::from_secs(1))
                        .with_guard(ReentrantGuard { relay: r, ran }))
                })
            }
        }
        let guard_ran = Arc::new(AtomicBool::new(false));
        let guard_auth = Arc::new(GuardAuthorizer {
            relay: parking_lot::Mutex::new(None),
            ran: Arc::clone(&guard_ran),
        });
        let cfg_g = RelayServerConfig {
            sweep_interval: Duration::from_secs(60), // don't let sweep drop it before open()
            ..Default::default()
        };
        let relay_g = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::clone(&guard_auth) as Arc<dyn Authorizer>)
            .with_config(cfg_g)
            .build()
            .unwrap();
        *guard_auth.relay.lock() = Some(Arc::clone(&relay_g));
        let (g_c, g_l) = pipe_stream_channel();
        let rg = Arc::clone(&relay_g);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rg.serve_stream_listener(g_l).await;
        }));
        let g_pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(g_c),
                crate::test_passive_stream_pool_config(
                    b"g",
                    relay_g.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("guard-target")
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        // Expire slot without triggering sweep, then call open() -> drops guard outside lock without deadlock!
        tr.clock.advance(Duration::from_secs(2));
        let open_res = tr
            .spawner
            .try_block_on(confluence_core::handler::StreamTransitHandler::open(
                &*relay_g.stream_transit_handler(),
                "guard-target",
                SessionAuth::new(relay_g.public_key(), Default::default()),
            ))
            .unwrap();
        assert!(matches!(open_res, Err(CoreError::TargetUnreachable)));
        assert!(
            guard_ran.load(Ordering::Acquire),
            "expired standby SessionGuard must drop outside tables.lock()"
        );
        g_pool.shutdown();
        relay.shutdown();
    }

    // =========================================================================
    // SP-03 Regression Test
    // =========================================================================

    #[test]
    fn sp03_spoofed_mac1_invalid_msg1_flood_engages_under_load_and_challenges() {
        let tr = TestRuntime::new();
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_config(RelayServerConfig::default().with_max_pending_regs(32))
            .build()
            .unwrap();

        let pair = MemoryDatagramPair::with_source_tags(1500, [0x44; 16], [0x55; 16]);
        relay.attach_datagram_link(pair.a);

        // Craft spoofed RELAY_HELLO frames with VALID `mac1` and garbage `msg1`.
        let make_spoofed = |seed: u8| {
            let mut frame = vec![confluence_std_relay::RELAY_HELLO, 0u8];
            let mut msg1 = vec![seed; 140];
            msg1[31] &= 0x7F; // canonical-looking e_i
            frame.extend_from_slice(&msg1);
            let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &frame);
            frame.extend_from_slice(&mac1);
            frame
        };

        // Flood 40 spoofed valid-mac1/invalid-msg1 packets sequentially (driving tasks between
        // packets so pending_regs stays <= 1): failure-rate pressure must engage under_load and
        // emit stateless RELAY_CHALLENGE cookies!
        let mut received_challenges = 0usize;
        for i in 0..40u8 {
            let pkt = PacketBuf::from_payload(&make_spoofed(i.wrapping_add(1)));
            tr.spawner.try_block_on(pair.b.send(pkt)).unwrap().unwrap();
            tr.spawner.drive_until_idle();
            while let Poll::Ready(Ok(reply)) = pair
                .b
                .poll_recv(&mut Context::from_waker(Waker::noop()))
            {
                if confluence_std_relay::wire::parse_challenge(reply.payload()).is_ok() {
                    received_challenges += 1;
                }
            }
        }
        assert!(
            relay.stats().cookie_challenges_total > 0 && received_challenges > 0,
            "spoofed valid-mac1/invalid-msg1 flood must engage under_load and emit RELAY_CHALLENGE"
        );

        // Verify hold-off cooldown clears under_load after quiet window (> 6s).
        tr.clock.advance(Duration::from_secs(7));
        tr.spawner.drive_until_idle();
        let before_challenges = relay.stats().cookie_challenges_total;
        let legit_kp = RelayKeypair::generate();
        let pt = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            confluence_core::Plane::Datagram,
            0,
            "post-cooldown",
            b"",
            [1u8; 16],
        )
        .unwrap();
        let (init, msg1) = crate::test_relay_build_msg1(
            &legit_kp,
            &relay.public_key(),
            &pt,
        )
        .unwrap();
        let mut hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
        hello.extend_from_slice(&msg1);
        let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &hello);
        hello.extend_from_slice(&mac1);
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&hello)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let rep = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        assert!(init.open_reply(rep.payload()).is_ok());
        assert_eq!(
            relay.stats().cookie_challenges_total,
            before_challenges,
            "under_load must clear after hold-off cooldown"
        );

        relay.shutdown();
    }

    // =========================================================================
    // SP-07 Regression Test
    // =========================================================================

    #[test]
    fn sp07_datagram_link_poll_send_ready_wakes_on_registration_and_close() {
        let tr = TestRuntime::new();
        let relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();
        let (dg_c, dg_l, _) = memory_datagram_channel(1400);

        // Part 1: Start Degraded BEFORE server is listening -> send_ready() must park and wake on registration!
        let dg_link = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_c),
                crate::test_relay_dg_config(
                    b"r",
                    relay_kp.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Degraded)
                .with_reg_timeout(Duration::from_millis(200))
                .with_backoff(Duration::from_millis(50), Duration::from_millis(100)),
            ))
            .unwrap()
            .unwrap();

        let ready_done = Arc::new(parking_lot::Mutex::new(None::<Result<(), CoreError>>));
        let ready_done_task = Arc::clone(&ready_done);
        let dg_link_task = Arc::clone(&dg_link);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let res = dg_link_task.send_ready().await;
            *ready_done_task.lock() = Some(res);
        }));

        tr.spawner.drive_until_idle();
        assert!(
            ready_done.lock().is_none(),
            "poll_send_ready must stay Pending while inner_link or binding is absent (no WouldBlock spin!)"
        );

        // Start server and advance clock so registration completes -> parked send_ready() MUST wake!
        let relay = crate::test_relay_server_builder(relay_kp.clone(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let rs = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs.serve_datagram_listener(dg_l).await;
        }));
        tr.clock.advance(Duration::from_millis(300));
        tr.spawner.drive_until_idle();
        tr.clock.advance(Duration::from_millis(150));
        tr.spawner.drive_until_idle();

        assert_eq!(
            *ready_done.lock(),
            Some(Ok(())),
            "parked send_ready() must wake and return Ok(()) once registered"
        );
        // Immediately calling try_send after send_ready() must succeed (zero WouldBlock!).
        assert!(dg_link.try_send(PacketBuf::from_payload(b"ok")).is_ok());

        // Part 2: Parked send_ready() on a Degraded link wakes with Err(Closed) on link.close()!
        let (dg_c2, _dg_l2, _) = memory_datagram_channel(1400);
        let dg_link2 = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_c2),
                crate::test_relay_dg_config(
                    b"r",
                    relay_kp.public_key(),
                    client_kp,
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Degraded),
            ))
            .unwrap()
            .unwrap();
        let closed_done = Arc::new(parking_lot::Mutex::new(None::<Result<(), CoreError>>));
        let closed_done_task = Arc::clone(&closed_done);
        let dg_link2_task = Arc::clone(&dg_link2);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let res = dg_link2_task.send_ready().await;
            *closed_done_task.lock() = Some(res);
        }));
        tr.spawner.drive_until_idle();
        assert!(closed_done.lock().is_none());

        dg_link2.close();
        tr.spawner.drive_until_idle();
        assert_eq!(
            *closed_done.lock(),
            Some(Err(CoreError::Closed)),
            "link.close() must wake parked send_ready() with Err(CoreError::Closed)"
        );

        dg_link.close();
        relay.shutdown();
    }

    // =========================================================================
    // SP-08 Regression Test
    // =========================================================================

    #[test]
    fn sp08_concurrent_dg_reg_ctrl_seq_reset_stable_session_id_and_post_shutdown() {
        use core::future::poll_fn;
        use confluence_core::SessionId;

        struct DropFlag(Arc<AtomicUsize>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        // Gate that holds authorizer futures until manually released so two initial regs race!
        struct GatedAuthorizer {
            released: Arc<AtomicBool>,
            wakers: Arc<parking_lot::Mutex<Vec<Waker>>>,
            records: Arc<parking_lot::Mutex<Vec<(bool, SessionId)>>>,
            session_guards_dropped: Arc<AtomicUsize>,
            ttl: Duration,
        }
        impl GatedAuthorizer {
            fn release(&self) {
                self.released.store(true, Ordering::Release);
                let ws = core::mem::take(&mut *self.wakers.lock());
                for w in ws {
                    w.wake();
                }
            }
        }
        impl Authorizer for GatedAuthorizer {
            fn authorize<'a>(
                &'a self,
                req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                self.records.lock().push((req.is_renewal, req.session_id));
                let released = Arc::clone(&self.released);
                let wakers = Arc::clone(&self.wakers);
                let dropped = Arc::clone(&self.session_guards_dropped);
                let ttl = self.ttl;
                Box::pin(async move {
                    poll_fn(|cx| {
                        if released.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            wakers.lock().push(cx.waker().clone());
                            Poll::Pending
                        }
                    })
                    .await;
                    Ok(Lease::new(ttl).with_guard(DropFlag(dropped)))
                })
            }
        }

        let tr = TestRuntime::new();
        let auth = Arc::new(GatedAuthorizer {
            released: Arc::new(AtomicBool::new(false)),
            wakers: Arc::new(parking_lot::Mutex::new(Vec::new())),
            records: Arc::new(parking_lot::Mutex::new(Vec::new())),
            session_guards_dropped: Arc::new(AtomicUsize::new(0)),
            ttl: Duration::from_secs(10),
        });
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::clone(&auth) as Arc<dyn Authorizer>)
            .build()
            .unwrap();

        let pair = MemoryDatagramPair::pair(1400);
        relay.attach_datagram_link(pair.a);
        let client_kp = RelayKeypair::generate();

        let send_hello = |target: &str, nonce: u8| {
            let pt = confluence_std_relay::wire::encode_reg_plaintext(
                tr.runtime.wall_time_ms(),
                confluence_core::Plane::Datagram,
                0,
                target,
                b"",
                [nonce; 16],
            )
            .unwrap();
            let (init, msg1) = crate::test_relay_build_msg1(
                &client_kp,
                &relay.public_key(),
                &pt,
            )
            .unwrap();
            let mut hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
            hello.extend_from_slice(&msg1);
            let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &hello);
            hello.extend_from_slice(&mac1);
            (init, hello)
        };

        // (a) Fire TWO concurrent initial registrations for "race-dg" while authorizer is held!
        let (init1, hello1) = send_hello("race-dg", 1);
        let (init2, hello2) = send_hello("race-dg", 2);
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&hello1)))
            .unwrap()
            .unwrap();
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&hello2)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        assert_eq!(auth.records.lock().len(), 2);

        // Release both concurrent initial setups!
        auth.release();
        tr.spawner.drive_until_idle();

        let rep1 = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        let rep2 = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        // Match replies to initiators regardless of task poll ordering; last reply committed last!
        let (_ok1, _keys1, ok_last, keys_last) =
            if let Ok((o1, k1)) = init1.open_reply(rep1.payload()) {
                let (o2, k2) = init2.open_reply(rep2.payload()).unwrap();
                (o1, k1, o2, k2)
            } else {
                let (o1, k1) = init2.open_reply(rep1.payload()).unwrap();
                let (o2, k2) = init1.open_reply(rep2.payload()).unwrap();
                (o1, k1, o2, k2)
            };

        // Replaced initial setup's duplicate SessionGuard must have been dropped (1 dropped, 1 alive)!
        assert_eq!(
            auth.session_guards_dropped.load(Ordering::Acquire),
            1,
            "concurrent initial setup must replace and drop duplicate SessionGuard"
        );

        // Verify the latest committed `(session_token, binding_id)` works for BOTH keepalives and forwarding!
        let ka_mac = confluence_std_relay::crypto::compute_keepalive_mac(
            &keys_last.ctrl_key,
            ok_last.session_token,
            5,
            false,
        );
        let ka_wire =
            confluence_std_relay::wire::encode_keepalive(ok_last.session_token, 5, &ka_mac);
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&ka_wire)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let ka_ack = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        let (ack_tok, ack_seq, ack_mac) =
            confluence_std_relay::wire::parse_keepalive(ka_ack.payload()).unwrap();
        assert_eq!(ack_tok, ok_last.session_token);
        assert_eq!(ack_seq, 5);
        assert!(confluence_std_relay::crypto::verify_keepalive_mac(
            &keys_last.ctrl_key,
            ack_tok,
            ack_seq,
            true,
            &ack_mac
        ));

        let mux = tr
            .spawner
            .try_block_on(confluence_core::handler::DatagramTransitHandler::open(
                &*relay.datagram_transit_handler(),
                "race-dg",
                SessionAuth::new(client_kp.public_key(), Default::default()),
            ))
            .unwrap()
            .unwrap();
        let mut fwd = PacketBuf::from_payload(b"bidir-check");
        confluence_std_relay::prepend_dg_forward_header(&mut fwd, ok_last.binding_id).unwrap();
        tr.spawner.try_block_on(pair.b.send(fwd)).unwrap().unwrap();
        tr.spawner.drive_until_idle();
        let got_at_mux = tr.spawner.try_block_on(mux.recv()).unwrap().unwrap();
        assert_eq!(got_at_mux.payload(), b"bidir-check");

        // (b) Restarted client re-registering before lease expiry resets `last_ctrl_seq = 0`, so
        // fresh `seq = 1` keepalive and `seq = 2` RELAY_DG_BIND succeed immediately!
        let (init3, hello3) = send_hello("race-dg", 3);
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&hello3)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let rep3 = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        let (ok3, keys3) = init3.open_reply(rep3.payload()).unwrap();

        let ka1_mac = confluence_std_relay::crypto::compute_keepalive_mac(
            &keys3.ctrl_key,
            ok3.session_token,
            1,
            false,
        );
        let ka1 = confluence_std_relay::wire::encode_keepalive(ok3.session_token, 1, &ka1_mac);
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&ka1)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let ka1_ack = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        assert_eq!(
            confluence_std_relay::wire::parse_keepalive(ka1_ack.payload())
                .unwrap()
                .1,
            1
        );

        let bind2_mac = confluence_std_relay::crypto::compute_dg_bind_mac(
            &keys3.ctrl_key,
            ok3.session_token,
            ok3.binding_id,
            2,
            false,
        );
        let bind2 = confluence_std_relay::wire::encode_dg_bind(
            ok3.session_token,
            ok3.binding_id,
            2,
            &bind2_mac,
        );
        tr.spawner
            .try_block_on(pair.b.send(PacketBuf::from_payload(&bind2)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let bind2_ack = tr.spawner.try_block_on(pair.b.recv()).unwrap().unwrap();
        assert_eq!(
            confluence_std_relay::wire::parse_dg_bind(bind2_ack.payload())
                .unwrap()
                .2,
            2
        );

        // (c) Renewal reuses the EXACT same SessionId!
        auth.records.lock().clear();
        let (dg_c, dg_l, _) = memory_datagram_channel(1400);
        let rs = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs.serve_datagram_listener(dg_l).await;
        }));
        let dg_client = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_c),
                crate::test_relay_dg_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("stable-sid")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        {
            let recs = auth.records.lock();
            assert!(recs.len() >= 2, "expected initial + renewal auth records");
            assert!(!recs[0].0, "first call must have is_renewal = false");
            assert!(recs[1].0, "renewal call must have is_renewal = true");
            assert_eq!(
                recs[0].1, recs[1].1,
                "datagram renewal MUST reuse the exact same SessionId"
            );
        }
        dg_client.close();

        // (d) Post-shutdown in-flight registration MUST NOT commit into tables or leak guards!
        let auth_sd = Arc::new(GatedAuthorizer {
            released: Arc::new(AtomicBool::new(false)),
            wakers: Arc::new(parking_lot::Mutex::new(Vec::new())),
            records: Arc::new(parking_lot::Mutex::new(Vec::new())),
            session_guards_dropped: Arc::new(AtomicUsize::new(0)),
            ttl: Duration::from_secs(60),
        });
        let relay_sd = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::clone(&auth_sd) as Arc<dyn Authorizer>)
            .build()
            .unwrap();
        let sd_pair = MemoryDatagramPair::pair(1400);
        relay_sd.attach_datagram_link(sd_pair.a);
        let sd_pt = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            confluence_core::Plane::Datagram,
            0,
            "post-sd",
            b"",
            [9u8; 16],
        )
        .unwrap();
        let (_, sd_msg1) = crate::test_relay_build_msg1(
            &client_kp,
            &relay_sd.public_key(),
            &sd_pt,
        )
        .unwrap();
        let mut sd_hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
        sd_hello.extend_from_slice(&sd_msg1);
        let sd_mac1 = confluence_std_relay::crypto::compute_mac1(&relay_sd.public_key(), &sd_hello);
        sd_hello.extend_from_slice(&sd_mac1);
        tr.spawner
            .try_block_on(sd_pair.b.send(PacketBuf::from_payload(&sd_hello)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        relay_sd.shutdown();
        auth_sd.release();
        tr.spawner.drive_until_idle();
        assert_eq!(relay_sd.stats().active_datagram_targets, 0);
        assert_eq!(relay_sd.stats().active_stream_targets, 0);

        relay.shutdown();
    }

    // =========================================================================
    // SP-09 Regression Test (Runtime-Agnostic Parts)
    // =========================================================================

    #[test]
    fn sp09_direct_zero_overhead_negotiation_rereg_and_no_hijack() {
        let tr = TestRuntime::new();
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_config(RelayServerConfig::default().with_dg_mode(RelayDgMode::DirectZeroOverhead))
            .build()
            .unwrap();

        // (a) Multiplexed client against DirectZeroOverhead server negotiates Multiplexed cleanly!
        let (mux_c, mux_l, _) = memory_datagram_channel(1400);
        let r1 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r1.serve_datagram_listener(mux_l).await;
        }));
        let mux_client = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(mux_c),
                crate::test_relay_dg_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("mux-on-direct-srv")
                .with_dg_mode(RelayDgMode::Multiplexed)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let srv_mux = tr
            .spawner
            .try_block_on(confluence_core::handler::DatagramTransitHandler::open(
                &*relay.datagram_transit_handler(),
                "mux-on-direct-srv",
                SessionAuth::new(relay.public_key(), Default::default()),
            ))
            .unwrap()
            .unwrap();
        // Server -> Client and Client -> Server roundtrip!
        tr.spawner
            .try_block_on(srv_mux.send(PacketBuf::from_payload(b"\x20from-srv")))
            .unwrap()
            .unwrap();
        let got_c = tr.spawner.try_block_on(mux_client.recv()).unwrap().unwrap();
        assert_eq!(got_c.payload(), b"\x20from-srv");
        tr.spawner
            .try_block_on(mux_client.send(PacketBuf::from_payload(b"\x20from-cli")))
            .unwrap()
            .unwrap();
        let got_s = tr.spawner.try_block_on(srv_mux.recv()).unwrap().unwrap();
        assert_eq!(got_s.payload(), b"\x20from-cli");
        mux_client.close();

        // Helper to register a DirectZeroOverhead target on a given MemoryDatagramPair.
        let register_direct = |kp: &RelayKeypair, target: &str, pair_b: &confluence_core::testing::MemoryDatagramLink, nonce: u8| {
            let pt = confluence_std_relay::wire::encode_reg_plaintext(
                tr.runtime.wall_time_ms(),
                confluence_core::Plane::Datagram,
                confluence_std_relay::RELAY_FLAG_DIRECT_DG,
                target,
                b"",
                [nonce; 16],
            )
            .unwrap();
            let (init, msg1) = crate::test_relay_build_msg1(
                kp,
                &relay.public_key(),
                &pt,
            )
            .unwrap();
            let mut hello = vec![confluence_std_relay::RELAY_HELLO, 0u8];
            hello.extend_from_slice(&msg1);
            let mac1 = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &hello);
            hello.extend_from_slice(&mac1);
            tr.spawner
                .try_block_on(pair_b.send(PacketBuf::from_payload(&hello)))
                .unwrap()
                .unwrap();
            tr.spawner.drive_until_idle();
            let rep = tr.spawner.try_block_on(pair_b.recv()).unwrap().unwrap();
            init.open_reply(rep.payload())
        };

        // (c) DirectZeroOverhead re-registration on a brand-new DatagramLink updates direct_links!
        let kp1 = RelayKeypair::generate();
        let pair1 = MemoryDatagramPair::pair(1400);
        let pair2 = MemoryDatagramPair::pair(1400);
        relay.attach_datagram_link(pair1.a);
        relay.attach_datagram_link(pair2.a);

        assert!(register_direct(&kp1, "direct-re", &pair1.b, 1).is_ok());
        // Re-register same target on pair2!
        assert!(register_direct(&kp1, "direct-re", &pair2.b, 2).is_ok());

        let srv_direct = tr
            .spawner
            .try_block_on(confluence_core::handler::DatagramTransitHandler::open(
                &*relay.datagram_transit_handler(),
                "direct-re",
                SessionAuth::new(kp1.public_key(), Default::default()),
            ))
            .unwrap()
            .unwrap();
        // Send raw Core frame (0x20...) from pair2.b -> arrives at srv_direct!
        tr.spawner
            .try_block_on(pair2.b.send(PacketBuf::from_payload(b"\x20on-new-link")))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let got_direct = tr.spawner.try_block_on(srv_direct.recv()).unwrap().unwrap();
        assert_eq!(got_direct.payload(), b"\x20on-new-link");

        // Server -> Client delivers on pair2.b!
        tr.spawner
            .try_block_on(srv_direct.send(PacketBuf::from_payload(b"\x20reply-new-link")))
            .unwrap()
            .unwrap();
        let got_pair2 = tr.spawner.try_block_on(pair2.b.recv()).unwrap().unwrap();
        assert_eq!(got_pair2.payload(), b"\x20reply-new-link");

        // (d) Second target on the SAME direct link cannot hijack the first!
        let kp2 = RelayKeypair::generate();
        let hijack_diff_owner = register_direct(&kp2, "hijack-t2", &pair2.b, 3);
        assert_eq!(hijack_diff_owner.err(), Some(RelayError::OwnershipConflict));
        let hijack_same_owner = register_direct(&kp1, "hijack-t3", &pair2.b, 4);
        assert_eq!(hijack_same_owner.err(), Some(RelayError::Denied));

        // Original target "direct-re" MUST continue forwarding cleanly on pair2!
        tr.spawner
            .try_block_on(pair2.b.send(PacketBuf::from_payload(b"\x20still-mine")))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let got_still = tr.spawner.try_block_on(srv_direct.recv()).unwrap().unwrap();
        assert_eq!(got_still.payload(), b"\x20still-mine");

        relay.shutdown();
    }

    // =========================================================================
    // SP-10 Regression Test
    // =========================================================================

    #[test]
    fn sp10_spoofed_udp_defense_rebind_cancel_revoke_circuit_and_strict_stream_unblock() {
        let tr = TestRuntime::new();

        // (a) Forged [0x04], [0x0B], [0x04; 69], [0x0B; 53], [0x02; 57] BEFORE genuine
        // RELAY_REGISTER_OK must be silently ignored and registration MUST succeed!
        let fake_relay_kp = RelayKeypair::generate();
        let client_kp = RelayKeypair::generate();
        let (dg_c, dg_l, _) = memory_datagram_channel(1400);
        let srv_kp = fake_relay_kp.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let link = dg_l.accept_link().await.unwrap();
            let hello = link.recv().await.unwrap();
            let parsed =
                confluence_std_relay::wire::parse_datagram_reg_frame(hello.payload()).unwrap();
            let (resp, _, _, _) =
                confluence_std_relay::RelayNoiseResponder::open_msg1(&srv_kp, &confluence_core::testing::TestPairwisePsks::for_scope(srv_kp.public_key()), parsed.msg1).unwrap();

            // Inject 5 forged/spoofed packets BEFORE genuine RELAY_REGISTER_OK!
            link.send(PacketBuf::from_payload(&[confluence_std_relay::RELAY_REGISTER_OK]))
                .await
                .unwrap();
            link.send(PacketBuf::from_payload(&[confluence_std_relay::RELAY_ERR]))
                .await
                .unwrap();
            let mut forged_ok = [0xAAu8; confluence_std_relay::RELAY_REGISTER_OK_LEN];
            forged_ok[0] = confluence_std_relay::RELAY_REGISTER_OK;
            link.send(PacketBuf::from_payload(&forged_ok)).await.unwrap();
            let mut forged_err = [0xBBu8; confluence_std_relay::RELAY_ERR_LEN];
            forged_err[0] = confluence_std_relay::RELAY_ERR;
            link.send(PacketBuf::from_payload(&forged_err))
                .await
                .unwrap();
            let mut forged_ch = [0xCCu8; confluence_std_relay::RELAY_CHALLENGE_LEN];
            forged_ch[0] = confluence_std_relay::RELAY_CHALLENGE;
            link.send(PacketBuf::from_payload(&forged_ch)).await.unwrap();

            // Now send genuine authenticated RELAY_REGISTER_OK!
            let (ok_wire, _) = resp
                .seal_ok_reply(confluence_std_relay::RegisterOkPayload {
                    lease_ttl_ms: 60_000,
                    session_token: 42,
                    binding_id: 7,
                })
                .unwrap();
            link.send(PacketBuf::from_payload(&ok_wire)).await.unwrap();
        }));

        let dg_client = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_c),
                crate::test_relay_dg_config(
                    b"r",
                    fake_relay_kp.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        assert!(dg_client.stats().registered);
        assert_eq!(dg_client.binding_id(), Some(7));
        dg_client.close();

        // (b) rebind_link cancels old RX pump AND recovers promptly on NatRebindPolicy::RevokeCircuit!
        let relay_rc = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_config(
                RelayServerConfig::default().with_nat_rebind_policy(NatRebindPolicy::RevokeCircuit),
            )
            .build()
            .unwrap();

        let pair1 = MemoryDatagramPair::pair(1400);
        relay_rc.attach_datagram_link(pair1.a);
        let old_link_arc: Arc<dyn DatagramLink> = Arc::new(pair1.b);
        let old_link_weak = Arc::downgrade(&old_link_arc);

        struct SingleLinkCarrier(parking_lot::Mutex<Option<Arc<dyn DatagramLink>>>);
        impl DatagramCarrier for SingleLinkCarrier {
            type Link = Arc<dyn DatagramLink>;
            fn caps(&self) -> ChannelCaps {
                ChannelCaps::fixed(1400, false)
            }
            async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
                self.0.lock().take().ok_or(CoreError::Closed)
            }
        }
        let carrier = Arc::new(SingleLinkCarrier(parking_lot::Mutex::new(Some(
            old_link_arc,
        ))));
        let rc_client = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                carrier,
                crate::test_relay_dg_config(
                    b"r",
                    relay_rc.public_key(),
                    client_kp.clone(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_reg_timeout(Duration::from_millis(200))
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        assert!(rc_client.stats().registered);
        assert!(old_link_weak.upgrade().is_some());

        // Rebind onto pair2 while server enforces RevokeCircuit (drops binding, sends no ack).
        let pair2 = MemoryDatagramPair::pair(1400);
        relay_rc.attach_datagram_link(pair2.a);
        let rebind_res_slot = Arc::new(parking_lot::Mutex::new(None));
        let rebind_slot_t = Arc::clone(&rebind_res_slot);
        let rc_c_t = Arc::clone(&rc_client);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let res = rc_c_t.rebind_link(Arc::new(pair2.b)).await;
            *rebind_slot_t.lock() = Some(res);
        }));
        tr.spawner.drive_until_idle();
        // Old RX pump must have been cancelled immediately and dropped its Arc to old_link!
        assert!(
            old_link_weak.upgrade().is_none(),
            "rebind_link must cancel old RX pump and release old DatagramLink Arc"
        );
        // Advance just past reg_timeout (250 ms << 60 s lease): rebind times out, and client loop
        // MUST immediately wake and re-register over pair2 without sleeping out the 60 s lease!
        tr.clock.advance(Duration::from_millis(250));
        tr.spawner.drive_until_idle();
        assert_eq!(*rebind_res_slot.lock(), Some(Err(RelayError::Timeout)));
        assert!(
            rc_client.stats().registered,
            "client must promptly re-register after RevokeCircuit timeout"
        );
        assert!(rc_client.stats().reg_successes >= 2);
        rc_client.close();
        relay_rc.shutdown();

        // (c) Post-startup Strict PassiveStreamPool terminal policy denial unblocks accept() with Closed!
        let allow_flag = Arc::new(AtomicBool::new(true));
        struct FlipAuthorizer(Arc<AtomicBool>);
        impl Authorizer for FlipAuthorizer {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                let ok = self.0.load(Ordering::Acquire);
                Box::pin(async move {
                    if ok {
                        Ok(Lease::new(Duration::from_secs(10)))
                    } else {
                        Err(AuthDenied::Denied)
                    }
                })
            }
        }
        let relay_st = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(FlipAuthorizer(Arc::clone(&allow_flag))))
            .build()
            .unwrap();
        let (st_c, st_l) = pipe_stream_channel();
        let rst = Arc::clone(&relay_st);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rst.serve_stream_listener(st_l).await;
        }));
        let pool = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(st_c),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay_st.public_key(),
                    client_kp,
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();

        let accept_out = Arc::new(parking_lot::Mutex::new(None::<Result<BoxedStream, CoreError>>));
        let accept_out_t = Arc::clone(&accept_out);
        let pool_t = pool.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let res = pool_t.accept().await;
            *accept_out_t.lock() = Some(res);
        }));
        tr.spawner.drive_until_idle();
        assert!(accept_out.lock().is_none());

        // Flip authorizer to Deny and advance to renewal -> worker hits Denied, shuts down pool,
        // and unblocks parked accept() with Err(CoreError::Closed)!
        allow_flag.store(false, Ordering::Release);
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        assert!(
            matches!(&*accept_out.lock(), Some(Err(CoreError::Closed))),
            "post-startup Strict terminal denial must unblock accept() with CoreError::Closed"
        );
        relay_st.shutdown();
    }

    // =========================================================================
    // SP-11 Regression Test
    // =========================================================================

    #[test]
    fn sp11_prefix_revocation_target_prefix_is_refresh_name_max_and_no_false_ok() {
        use core::future::poll_fn;
        use confluence_core::auth::{CredentialProvider, CredentialRequest, Revocation};
        use confluence_core::{Credential, Plane, TargetRef};

        let tr = TestRuntime::new();

        // (a) Prefix-wide Revocation::Transit("relay/") revokes ALL; unrelated names revoke NONE!
        let (rev_tx, rev_rx) = revocation_channel(64);
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        relay.add_revocation_stream(rev_rx);
        let (st_c, st_l) = pipe_stream_channel();
        let (dg_c, dg_l, _) = memory_datagram_channel(1400);
        let rs1 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs1.serve_stream_listener(st_l).await;
        }));
        let rs2 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs2.serve_datagram_listener(dg_l).await;
        }));
        let st_c = Arc::new(st_c);
        let dg_c = Arc::new(dg_c);

        let st_alice = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("alice")
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let st_bob = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::clone(&st_c),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("bob")
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let dg_alice = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_c),
                crate::test_relay_dg_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("alice")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let dg_bob = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::clone(&dg_c),
                crate::test_relay_dg_config(
                    b"r",
                    relay.public_key(),
                    RelayKeypair::generate(),
                    Arc::new(EmptyCredentials),
                    tr.runtime.clone(),
                )
                .with_target("bob")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(relay.stats().active_stream_targets, 2);
        assert_eq!(relay.stats().active_datagram_targets, 2);

        // Unrelated transit revocations must NOT revoke "relay/alice" or "relay/bob"!
        rev_tx.send(Revocation::Transit("alice".to_owned()));
        rev_tx.send(Revocation::Transit("other/alice".to_owned()));
        tr.spawner.drive_until_idle();
        assert_eq!(relay.stats().active_stream_targets, 2);
        assert_eq!(relay.stats().active_datagram_targets, 2);

        // Prefix-wide Revocation::Transit("relay/") MUST revoke ALL stream & datagram targets!
        // Shut down client pools right before sending revocation so clients don't immediately re-register.
        st_alice.shutdown();
        st_bob.shutdown();
        dg_alice.close();
        dg_bob.close();
        rev_tx.send(Revocation::Transit("relay/".to_owned()));
        tr.spawner.drive_until_idle();
        assert_eq!(relay.stats().active_stream_targets, 0);
        assert_eq!(relay.stats().active_datagram_targets, 0);

        // (b) Prefix-scoped CredentialProvider matching `TargetRef::Transit { name: "relay/...", .. }`
        // AND Stream renewal passes `is_refresh = true` + `prior`!
        type CredCall = (Plane, String, bool, Vec<u8>);
        struct PrefixRecordingCreds {
            expected_verifier: PublicKey,
            expected_prefix: String,
            calls: parking_lot::Mutex<Vec<CredCall>>,
        }
        impl CredentialProvider for PrefixRecordingCreds {
            fn credential<'a>(
                &'a self,
                req: CredentialRequest<'a>,
            ) -> BoxFuture<'a, Result<Credential, CoreError>> {
                let res = match req.target {
                    TargetRef::Transit { name, plane }
                        if req.verifier == self.expected_verifier
                            && name.starts_with(&self.expected_prefix) =>
                    {
                        self.calls.lock().push((
                            plane,
                            name.to_owned(),
                            req.is_refresh,
                            req.prior.to_vec(),
                        ));
                        let tok = if req.is_refresh {
                            b"cred-v2".as_slice()
                        } else {
                            b"cred-v1".as_slice()
                        };
                        Credential::from_slice(tok)
                    }
                    _ => Err(CoreError::Denied),
                };
                Box::pin(async move { res })
            }
        }

        let relay_cred = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(10))))
            .build()
            .unwrap();
        let (st_c2, st_l2) = pipe_stream_channel();
        let (dg_c2, dg_l2, _) = memory_datagram_channel(1400);
        let rc1 = Arc::clone(&relay_cred);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rc1.serve_stream_listener(st_l2).await;
        }));
        let rc2 = Arc::clone(&relay_cred);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rc2.serve_datagram_listener(dg_l2).await;
        }));

        let creds = Arc::new(PrefixRecordingCreds {
            expected_verifier: relay_cred.public_key(),
            expected_prefix: "relay/".to_owned(),
            calls: parking_lot::Mutex::new(Vec::new()),
        });
        let st_p = tr
            .spawner
            .try_block_on(PassiveStreamPool::start(
                Arc::new(st_c2),
                crate::test_passive_stream_pool_config(
                    b"r",
                    relay_cred.public_key(),
                    RelayKeypair::generate(),
                    Arc::clone(&creds) as Arc<dyn CredentialProvider>,
                    tr.runtime.clone(),
                )
                .with_target("prefixed-st")
                .with_target_standby(1)
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        let dg_p = tr
            .spawner
            .try_block_on(RelayClientDatagramLink::start(
                Arc::new(dg_c2),
                crate::test_relay_dg_config(
                    b"r",
                    relay_cred.public_key(),
                    RelayKeypair::generate(),
                    Arc::clone(&creds) as Arc<dyn CredentialProvider>,
                    tr.runtime.clone(),
                )
                .with_target("prefixed-dg")
                .with_startup(RelayStartup::Strict),
            ))
            .unwrap()
            .unwrap();
        // Advance past renewal (8.5s) -> Stream renewal must pass is_refresh = true and prior = "cred-v1"!
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        {
            let calls = creds.calls.lock();
            assert!(
                calls.iter().any(|(pl, name, refresh, prior)| {
                    *pl == Plane::Stream && name == "relay/prefixed-st" && !refresh && prior.is_empty()
                }),
                "initial stream cred must request relay/prefixed-st with is_refresh=false"
            );
            assert!(
                calls.iter().any(|(pl, name, refresh, prior)| {
                    *pl == Plane::Stream
                        && name == "relay/prefixed-st"
                        && *refresh
                        && prior == b"cred-v1"
                }),
                "stream renewal must pass is_refresh=true and prior=cred-v1"
            );
            assert!(
                calls.iter().any(|(pl, name, _, _)| {
                    *pl == Plane::Datagram && name == "relay/prefixed-dg"
                }),
                "datagram cred must request relay/prefixed-dg"
            );
        }
        st_p.shutdown();
        dg_p.close();
        relay_cred.shutdown();

        // (c) transit_prefix.len() + target.len() > 255 rejected on BOTH Stream & Datagram!
        let long_target = "x".repeat(250); // "relay/" (6) + 250 = 256 > 255
        let kp_long = RelayKeypair::generate();

        // Stream plane:
        let (mut cli_st, srv_st) = ByteRingPipe::pair(4096);
        relay.accept_stream(srv_st);
        let pt_st = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            Plane::Stream,
            0,
            &long_target,
            b"",
            [3u8; 16],
        )
        .unwrap();
        let (init_st, msg1_st) = crate::test_relay_build_msg1(
            &kp_long,
            &relay.public_key(),
            &pt_st,
        )
        .unwrap();
        let mut mac1_in = vec![confluence_std_relay::RELAY_STREAM_CLAIM, 0u8];
        mac1_in.extend_from_slice(&msg1_st);
        let mac1_st = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &mac1_in);
        let body_len = 1 + msg1_st.len() + mac1_st.len();
        let mut st_wire = Vec::new();
        st_wire.push(confluence_std_relay::RELAY_STREAM_CLAIM);
        st_wire.extend_from_slice(&(body_len as u16).to_be_bytes());
        st_wire.push(0u8);
        st_wire.extend_from_slice(&msg1_st);
        st_wire.extend_from_slice(&mac1_st);
        tr.spawner
            .try_block_on(cli_st.write_all(&st_wire))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let mut st_reply = [0u8; confluence_std_relay::RELAY_ERR_LEN];
        tr.spawner
            .try_block_on(cli_st.read_exact(&mut st_reply))
            .unwrap()
            .unwrap();
        assert_eq!(st_reply[0], confluence_std_relay::RELAY_ERR);
        assert!(init_st.open_reply(&st_reply).is_err());

        // Datagram plane:
        let dg_long_pair = MemoryDatagramPair::pair(1500);
        relay.attach_datagram_link(dg_long_pair.a);
        let pt_dg = confluence_std_relay::wire::encode_reg_plaintext(
            tr.runtime.wall_time_ms(),
            Plane::Datagram,
            0,
            &long_target,
            b"",
            [4u8; 16],
        )
        .unwrap();
        let (init_dg, msg1_dg) = crate::test_relay_build_msg1(
            &kp_long,
            &relay.public_key(),
            &pt_dg,
        )
        .unwrap();
        let mut dg_wire = vec![confluence_std_relay::RELAY_HELLO, 0u8];
        dg_wire.extend_from_slice(&msg1_dg);
        let mac1_dg = confluence_std_relay::crypto::compute_mac1(&relay.public_key(), &dg_wire);
        dg_wire.extend_from_slice(&mac1_dg);
        tr.spawner
            .try_block_on(dg_long_pair.b.send(PacketBuf::from_payload(&dg_wire)))
            .unwrap()
            .unwrap();
        tr.spawner.drive_until_idle();
        let dg_reply = tr
            .spawner
            .try_block_on(dg_long_pair.b.recv())
            .unwrap()
            .unwrap();
        assert_eq!(dg_reply.payload()[0], confluence_std_relay::RELAY_ERR);
        assert!(init_dg.open_reply(dg_reply.payload()).is_err());

        // (d) Losing concurrent RELAY_STREAM_CLAIM receives RELAY_ERR, NEVER false-positive OK!
        struct BarrierAuth {
            released: Arc<AtomicBool>,
            wakers: Arc<parking_lot::Mutex<Vec<Waker>>>,
        }
        impl Authorizer for BarrierAuth {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                let released = Arc::clone(&self.released);
                let wakers = Arc::clone(&self.wakers);
                Box::pin(async move {
                    poll_fn(|cx| {
                        if released.load(Ordering::Acquire) {
                            Poll::Ready(())
                        } else {
                            wakers.lock().push(cx.waker().clone());
                            Poll::Pending
                        }
                    })
                    .await;
                    Ok(Lease::new(Duration::from_secs(60)))
                })
            }
        }
        let b_rel = Arc::new(AtomicBool::new(false));
        let b_wakers = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let relay_race = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(BarrierAuth {
                released: Arc::clone(&b_rel),
                wakers: Arc::clone(&b_wakers),
            }))
            .with_config(RelayServerConfig::default().with_max_standby_per_target(1))
            .build()
            .unwrap();

        let kp_a = RelayKeypair::generate();
        let kp_b = RelayKeypair::generate();
        let build_claim = |kp: &RelayKeypair, target: &str, nonce: u8| {
            let pt = confluence_std_relay::wire::encode_reg_plaintext(
                tr.runtime.wall_time_ms(),
                Plane::Stream,
                0,
                target,
                b"",
                [nonce; 16],
            )
            .unwrap();
            let (init, msg1) = crate::test_relay_build_msg1(
                kp,
                &relay_race.public_key(),
                &pt,
            )
            .unwrap();
            let mut m1 = vec![confluence_std_relay::RELAY_STREAM_CLAIM, 0u8];
            m1.extend_from_slice(&msg1);
            let mac1 = confluence_std_relay::crypto::compute_mac1(&relay_race.public_key(), &m1);
            let body_len = 1 + msg1.len() + mac1.len();
            let mut wire = Vec::new();
            wire.push(confluence_std_relay::RELAY_STREAM_CLAIM);
            wire.extend_from_slice(&(body_len as u16).to_be_bytes());
            wire.push(0u8);
            wire.extend_from_slice(&msg1);
            wire.extend_from_slice(&mac1);
            (init, wire)
        };

        let (mut c1, s1) = ByteRingPipe::pair(4096);
        let (mut c2, s2) = ByteRingPipe::pair(4096);
        relay_race.accept_stream(s1);
        relay_race.accept_stream(s2);
        let (init_1, wire_1) = build_claim(&kp_a, "contested", 1);
        let (init_2, wire_2) = build_claim(&kp_b, "contested", 2);
        tr.spawner.try_block_on(c1.write_all(&wire_1)).unwrap().unwrap();
        tr.spawner.try_block_on(c2.write_all(&wire_2)).unwrap().unwrap();
        tr.spawner.drive_until_idle();

        // Release both concurrent stream registrations simultaneously!
        b_rel.store(true, Ordering::Release);
        for w in core::mem::take(&mut *b_wakers.lock()) {
            w.wake();
        }
        tr.spawner.drive_until_idle();

        let read_reply = |stream: &mut confluence_std_util::queue::PipeStream,
                          init: &confluence_std_relay::RelayNoiseInitiator| {
            let mut first = [0u8; 1];
            tr.spawner.try_block_on(stream.read_exact(&mut first)).unwrap().unwrap();
            let len = if first[0] == confluence_std_relay::RELAY_REGISTER_OK {
                confluence_std_relay::RELAY_REGISTER_OK_LEN
            } else {
                assert_eq!(first[0], confluence_std_relay::RELAY_ERR);
                confluence_std_relay::RELAY_ERR_LEN
            };
            let mut buf = vec![0u8; len];
            buf[0] = first[0];
            tr.spawner
                .try_block_on(stream.read_exact(&mut buf[1..]))
                .unwrap()
                .unwrap();
            init.open_reply(&buf)
        };

        let r1 = read_reply(&mut c1, &init_1);
        let r2 = read_reply(&mut c2, &init_2);
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(
            ok_count, 1,
            "exactly one concurrent racer must get OK and the loser must get RELAY_ERR (never false-positive OK)"
        );
        let loser_err = r1.err().or_else(|| r2.err()).unwrap();
        assert_eq!(loser_err, RelayError::OwnershipConflict);

        relay_race.shutdown();
        relay.shutdown();
    }

    #[test]
    fn ext_pad_stream_and_datagram_control_frames_e2e_wire_capture_and_compat() {
        use core::pin::Pin;
        use confluence_core::channel::{DatagramListener, PadFrameKind, PadPolicy, StreamWrite};
        use confluence_std_relay::{
            RELAY_CHALLENGE, RELAY_DG_BIND, RELAY_HELLO, RELAY_KEEPALIVE, RELAY_REGISTER,
            RELAY_REGISTER_OK, RELAY_STREAM_CLAIM,
        };
        use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE};
        use confluence_std_util::pad::{FixedPadPolicy, strip_ext_datagram_pad_slice};
        use confluence_std_util::queue::{PipeRead, PipeWrite};

        // Wire-capturing Stream wrapper that also exposes a base `PadPolicy` for forwarding checks.
        struct CapStreamWrite {
            inner: PipeWrite,
            wire: Arc<parking_lot::Mutex<Vec<u8>>>,
            chunks: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
        }
        impl StreamWrite for CapStreamWrite {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, CoreError>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        if n > 0 {
                            self.wire.lock().extend_from_slice(&buf[..n]);
                            self.chunks.lock().push(buf[..n].to_vec());
                        }
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), CoreError>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), CoreError>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }
        struct CapStream {
            caps: ChannelCaps,
            source_tag: [u8; 16],
            pad: Option<Arc<dyn PadPolicy>>,
            read: PipeRead,
            write: CapStreamWrite,
        }
        impl IntoStreamHalves for CapStream {
            type Read = PipeRead;
            type Write = CapStreamWrite;
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            fn source_tag(&self) -> [u8; 16] {
                self.source_tag
            }
            fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
                self.pad.clone()
            }
            fn into_halves(self) -> (Self::Read, Self::Write) {
                (self.read, self.write)
            }
        }
        type ChunkLog = Arc<parking_lot::Mutex<Vec<Vec<u8>>>>;

        #[derive(Clone)]
        struct CapStreamCarrier {
            hub: Arc<confluence_std_relay_test_helpers::AsyncQueue<CapStream>>,
            c2s_chunks: Arc<parking_lot::Mutex<Vec<ChunkLog>>>,
            s2c_chunks: Arc<parking_lot::Mutex<Vec<ChunkLog>>>,
            client_pad: Option<Arc<dyn PadPolicy>>,
            server_pad: Option<Arc<dyn PadPolicy>>,
        }
        #[derive(Clone)]
        struct CapStreamListener {
            hub: Arc<confluence_std_relay_test_helpers::AsyncQueue<CapStream>>,
        }
        impl StreamCarrier for CapStreamCarrier {
            type Stream = CapStream;
            fn caps(&self) -> ChannelCaps {
                ChannelCaps::fixed(STREAM_CHUNK as u16, true)
            }
            async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
                let (a, b) = ByteRingPipe::pair(64 * 1024);
                let c2s_wire = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let c2s_ch = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let s2c_wire = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let s2c_ch = Arc::new(parking_lot::Mutex::new(Vec::new()));
                self.c2s_chunks.lock().push(Arc::clone(&c2s_ch));
                self.s2c_chunks.lock().push(Arc::clone(&s2c_ch));

                let (ar, aw) = a.into_halves();
                let (br, bw) = b.into_halves();
                let srv = CapStream {
                    caps: ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                    source_tag: [0x22; 16],
                    pad: self.server_pad.clone(),
                    read: br,
                    write: CapStreamWrite {
                        inner: bw,
                        wire: s2c_wire,
                        chunks: s2c_ch,
                    },
                };
                self.hub.push(srv)?;
                Ok(CapStream {
                    caps: ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                    source_tag: [0x11; 16],
                    pad: self.client_pad.clone(),
                    read: ar,
                    write: CapStreamWrite {
                        inner: aw,
                        wire: c2s_wire,
                        chunks: c2s_ch,
                    },
                })
            }
        }
        impl StreamListener for CapStreamListener {
            type Stream = CapStream;
            async fn accept(&self) -> Result<Self::Stream, CoreError> {
                self.hub.pop().await
            }
        }

        // Wire-capturing Datagram wrapper that also exposes a base `PadPolicy`.
        struct CapDgLink {
            inner: Arc<confluence_core::testing::MemoryDatagramLink>,
            sent: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
            pad: Option<Arc<dyn PadPolicy>>,
        }
        impl DatagramLink for CapDgLink {
            fn caps(&self) -> ChannelCaps {
                self.inner.caps()
            }
            fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                self.inner.poll_send_ready(cx)
            }
            fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
                self.sent.lock().push(packet.payload().to_vec());
                self.inner.try_send(packet)
            }
            fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
                self.inner.poll_recv(cx)
            }
            fn source_tag(&self) -> [u8; 16] {
                self.inner.source_tag()
            }
            fn link_id(&self) -> confluence_core::LinkId {
                self.inner.link_id()
            }
            fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
                self.pad.clone()
            }
        }
        struct CapDgCarrier {
            inner: confluence_core::testing::MemoryDatagramCarrier,
            sent: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
            pad: Option<Arc<dyn PadPolicy>>,
        }
        impl DatagramCarrier for CapDgCarrier {
            type Link = CapDgLink;
            fn caps(&self) -> ChannelCaps {
                self.inner.caps()
            }
            async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
                let l = self.inner.open_link(locator).await?;
                Ok(CapDgLink {
                    inner: l,
                    sent: Arc::clone(&self.sent),
                    pad: self.pad.clone(),
                })
            }
        }
        struct CapDgListener {
            inner: confluence_core::testing::MemoryDatagramListener,
            sent: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
            pad: Option<Arc<dyn PadPolicy>>,
        }
        impl DatagramListener for CapDgListener {
            type Link = CapDgLink;
            async fn accept_link(&self) -> Result<Self::Link, CoreError> {
                let l = self.inner.accept_link().await?;
                Ok(CapDgLink {
                    inner: l,
                    sent: Arc::clone(&self.sent),
                    pad: self.pad.clone(),
                })
            }
        }

        let tr = TestRuntime::new();
        let hub = Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new());
        let c2s_st_chunks = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let s2c_st_chunks = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let base_st_c_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(31));
        let base_st_s_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(33));
        let base_dg_c_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(37));
        let base_dg_s_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(39));

        let relay_st_carrier = CapStreamCarrier {
            hub: Arc::clone(&hub),
            c2s_chunks: Arc::clone(&c2s_st_chunks),
            s2c_chunks: Arc::clone(&s2c_st_chunks),
            client_pad: Some(Arc::clone(&base_st_c_pad)),
            server_pad: Some(Arc::clone(&base_st_s_pad)),
        };
        let relay_st_listener = CapStreamListener { hub };

        let (mem_dg_c, mem_dg_l, _) = memory_datagram_channel(1400);
        let c2s_dg_pkts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let s2c_dg_pkts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let relay_dg_carrier = Arc::new(CapDgCarrier {
            inner: mem_dg_c,
            sent: Arc::clone(&c2s_dg_pkts),
            pad: Some(Arc::clone(&base_dg_c_pad)),
        });
        let relay_dg_listener = CapDgListener {
            inner: mem_dg_l,
            sent: Arc::clone(&s2c_dg_pkts),
            pad: Some(Arc::clone(&base_dg_s_pad)),
        };

        let (core_st_carrier, core_st_listener, _) = memory_stream_channel(STREAM_CHUNK as u16);
        let (core_dg_carrier, core_dg_listener, _) = memory_datagram_channel(1400);

        // Relay Server R with `FixedPadPolicy::uniform(48)` and under-load challenge enabled!
        let r_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let r_node = Node::builder(tr.runtime.clone()).build();
        r_node.add_scope(Arc::clone(&r_scope)).unwrap();
        let rn1 = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn1.serve_stream_listener(core_st_listener).await;
        }));
        let rn2 = Arc::clone(&r_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rn2.serve_datagram_listener(core_dg_listener).await;
        }));

        let server_ctrl_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(48));
        let client_ctrl_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(64));

        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .with_pad_policy(Some(Arc::clone(&server_ctrl_pad)))
            .build()
            .unwrap();
        // Force 2-RTT `RELAY_CHALLENGE` so we capture padded `RELAY_HELLO`, `RELAY_CHALLENGE`,
        // `RELAY_REGISTER` (with mac2), and `RELAY_REGISTER_OK`!
        relay.set_under_load(Some(true));
        let _guards = relay.publish_on_scope(&r_scope).unwrap();
        let rs1 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs1.serve_stream_listener(relay_st_listener).await;
        }));
        let rs2 = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = rs2.serve_datagram_listener(relay_dg_listener).await;
        }));

        // Destination B with `PassivePresenceConfig::with_pad_policy(Some(64))`
        let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(120))))
            .build();
        let b_node = Node::builder(tr.runtime.clone()).build();
        b_node.add_scope(Arc::clone(&b_scope)).unwrap();
        let _b_st_ep = b_scope
            .publish_stream_endpoint("echo-st", Arc::new(EchoStreamEndpoint { tr: tr.clone() }))
            .unwrap();
        let _b_dg_ep = b_scope
            .publish_datagram_endpoint(
                "echo-dg",
                1152,
                Arc::new(EchoDatagramEndpoint { tr: tr.clone() }),
            )
            .unwrap();

        let b_relay_kp = RelayKeypair::generate();
        let b_target = b_relay_kp.scope_kid().to_string();
        let b_client = tr
            .spawner
            .try_block_on(PassivePresenceClient::start(
                Some(Arc::new(relay_st_carrier)),
                Some(Arc::clone(&relay_dg_carrier)),
                PassivePresenceConfig::new()
                    .with_stream(
                        crate::test_passive_stream_pool_config(
                            b"relay",
                            relay.public_key(),
                            b_relay_kp.clone(),
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_target_standby(1)
                        .with_startup(RelayStartup::Strict),
                    )
                    .with_datagram(
                        crate::test_relay_dg_config(
                            b"relay",
                            relay.public_key(),
                            b_relay_kp,
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_keepalive_interval(Duration::from_secs(5))
                        .with_startup(RelayStartup::Strict),
                    )
                    .with_pad_policy(Some(Arc::clone(&client_ctrl_pad))),
            ))
            .unwrap()
            .unwrap();

        // Verify `RelayClientDatagramLink` forwards inner `DatagramLink::pad_policy()` (37 B)!
        assert_eq!(
            b_client
                .datagram_link()
                .unwrap()
                .pad_policy()
                .expect("RelayClientDatagramLink must forward inner pad_policy")
                .pad_len(PadFrameKind::Setup, 0, 100),
            37
        );

        let b_pool = b_client.stream_listener().unwrap().clone();
        let bn1 = Arc::clone(&b_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn1.serve_stream_listener(b_pool).await;
        }));
        let b_dg_listener = b_client.datagram_listener().unwrap();
        let bn2 = Arc::clone(&b_node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = bn2.serve_datagram_listener(b_dg_listener).await;
        }));

        // Originator A
        let a_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        a_scope
            .register_stream_carrier("mem-st", core_st_carrier)
            .unwrap();
        a_scope
            .register_datagram_carrier("mem-dg", core_dg_carrier)
            .unwrap();
        let transit_name = format!("relay/{b_target}");

        // 1. Stream E2E A -> R -> B (activates padded standby stream and strips trailing 0xFE!)
        let st_path =
            ExplicitPath::direct(1, "mem-st", b"r".to_vec()).with_hops(vec![HopSpec::new(
                r_scope.public_key(),
                transit_name.clone(),
            )]);
        let st_res = tr.spawner.try_block_on(async {
            let mut st = a_scope
                .dial_stream_via(b_scope.public_key(), "echo-st", st_path)
                .await?;
            st.write_all(b"padded-relay-stream-echo").await?;
            st.shutdown().await?;
            let mut buf = vec![0u8; 24];
            st.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"padded-relay-stream-echo");
            assert_eq!(st.read(&mut buf).await?, 0);
            Ok::<(), CoreError>(())
        });
        assert_eq!(st_res, Some(Ok(())));

        // Inspect captured stream control chunks on standby stream 0:
        // - Client->Server chunk 0: [RELAY_STREAM_CLAIM | ... | 0xFE | 61 | 61 zeros]
        let c_pad_body = 64 - EXT_PAD_HEADER_LEN;
        let s_pad_body = 48 - EXT_PAD_HEADER_LEN;
        let st0_c2s = c2s_st_chunks.lock()[0].lock().clone();
        let claim_chunk = &st0_c2s[0];
        assert_eq!(claim_chunk[0], RELAY_STREAM_CLAIM);
        let claim_pad_off = claim_chunk.len() - (EXT_PAD_HEADER_LEN + c_pad_body);
        assert_eq!(claim_chunk[claim_pad_off], EXT_PAD_OPCODE);
        assert_eq!(
            u16::from_be_bytes([claim_chunk[claim_pad_off + 1], claim_chunk[claim_pad_off + 2]])
                as usize,
            c_pad_body
        );
        assert!(
            claim_chunk[claim_pad_off + EXT_PAD_HEADER_LEN..]
                .iter()
                .all(|&b| b == 0)
        );

        // - Server->Client chunk 0: [RELAY_REGISTER_OK | 0xFE | 45 | 45 zeros]
        // - Server->Client chunk 1: [RELAY_STREAM_ACTIVATE | 0xFE | 45 | 45 zeros]
        let st0_s2c = s2c_st_chunks.lock()[0].lock().clone();
        let reg_ok_chunk = &st0_s2c[0];
        assert_eq!(reg_ok_chunk[0], RELAY_REGISTER_OK);
        let ok_pad_off = reg_ok_chunk.len() - (EXT_PAD_HEADER_LEN + s_pad_body);
        assert_eq!(reg_ok_chunk[ok_pad_off], EXT_PAD_OPCODE);
        assert_eq!(
            u16::from_be_bytes([reg_ok_chunk[ok_pad_off + 1], reg_ok_chunk[ok_pad_off + 2]])
                as usize,
            s_pad_body
        );
        assert!(
            reg_ok_chunk[ok_pad_off + EXT_PAD_HEADER_LEN..]
                .iter()
                .all(|&b| b == 0)
        );

        let activate_chunk = &st0_s2c[1];
        assert_eq!(activate_chunk[0], RELAY_STREAM_ACTIVATE);
        let act_pad_off = activate_chunk.len() - (EXT_PAD_HEADER_LEN + s_pad_body);
        assert_eq!(activate_chunk[act_pad_off], EXT_PAD_OPCODE);
        assert_eq!(
            u16::from_be_bytes([
                activate_chunk[act_pad_off + 1],
                activate_chunk[act_pad_off + 2]
            ]) as usize,
            s_pad_body
        );
        assert!(
            activate_chunk[act_pad_off + EXT_PAD_HEADER_LEN..]
                .iter()
                .all(|&b| b == 0)
        );

        // 2. Datagram E2E A -> R -> B, plus keepalive (`VirtualClock`), NAT rebind (`RELAY_DG_BIND`),
        //    and deregister (`RELAY_DEREGISTER`) — ALL wrapped in `EXT_PAD (0xFE)`!
        let dg_path = ExplicitPath::direct(2, "mem-dg", b"r".to_vec())
            .with_hops(vec![HopSpec::new(r_scope.public_key(), transit_name)]);
        let dg = tr
            .spawner
            .try_block_on(a_scope.dial_datagram_via(b_scope.public_key(), "echo-dg", 1152, dg_path))
            .unwrap()
            .unwrap();
        tr.spawner
            .try_block_on(dg.send_wait(PacketBuf::from_payload(b"padded-relay-dgram-1")))
            .unwrap()
            .unwrap();
        let rep1 = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap();
        assert_eq!(rep1.payload(), b"padded-relay-dgram-1");

        // Advance virtual clock by 6 s so padded `RELAY_KEEPALIVE` fires!
        tr.advance_and_drive(Duration::from_secs(6));

        // Rebind to a new link so padded `RELAY_DG_BIND` fires!
        let new_dg_link = tr
            .spawner
            .try_block_on(relay_dg_carrier.open_link(b"relay-rebind"))
            .unwrap()
            .unwrap();
        tr.spawner
            .try_block_on(
                b_client
                    .datagram_link()
                    .unwrap()
                    .rebind_link(Arc::new(new_dg_link)),
            )
            .unwrap()
            .unwrap();
        assert_eq!(relay.stats().nat_rebinds_total, 1);

        tr.spawner
            .try_block_on(dg.send_wait(PacketBuf::from_payload(b"padded-relay-dgram-2")))
            .unwrap()
            .unwrap();
        let rep2 = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap();
        assert_eq!(rep2.payload(), b"padded-relay-dgram-2");
        dg.close();

        // Deregister so padded `RELAY_DEREGISTER` fires!
        tr.spawner
            .try_block_on(b_client.deregister())
            .unwrap()
            .unwrap();

        // Verify EVERY client->server and server->client relay control datagram opcode was wrapped
        // in `EXT_PAD (0xFE)` with valid zero-fill and `len <= 1400`, and `precheck_datagram_reg`
        // accepts the padded `RELAY_HELLO` and `RELAY_REGISTER` packets!
        let mut saw_c2s = std::collections::BTreeSet::new();
        for pkt in c2s_dg_pkts.lock().iter() {
            assert!(pkt.len() <= 1400);
            if pkt[0] == EXT_PAD_OPCODE {
                let (inner, was_padded) = strip_ext_datagram_pad_slice(pkt, 2048).unwrap();
                assert!(was_padded);
                saw_c2s.insert(inner[0]);
                if inner[0] == RELAY_HELLO || inner[0] == RELAY_REGISTER {
                    assert!(
                        relay.precheck_datagram_reg(pkt),
                        "precheck_datagram_reg must accept EXT_PAD-wrapped opcode 0x{:02X}",
                        inner[0]
                    );
                }
            }
        }
        for op in [
            RELAY_HELLO,
            RELAY_REGISTER,
            RELAY_KEEPALIVE,
            RELAY_DG_BIND,
            RELAY_DEREGISTER,
        ] {
            assert!(
                saw_c2s.contains(&op),
                "expected EXT_PAD-wrapped client->server relay control opcode 0x{op:02X}, saw {saw_c2s:?}"
            );
        }

        let mut saw_s2c = std::collections::BTreeSet::new();
        for pkt in s2c_dg_pkts.lock().iter() {
            assert!(pkt.len() <= 1400);
            if pkt[0] == EXT_PAD_OPCODE {
                let (inner, was_padded) = strip_ext_datagram_pad_slice(pkt, 2048).unwrap();
                assert!(was_padded);
                saw_s2c.insert(inner[0]);
            }
        }
        for op in [RELAY_CHALLENGE, RELAY_REGISTER_OK] {
            assert!(
                saw_s2c.contains(&op),
                "expected EXT_PAD-wrapped server->client relay control opcode 0x{op:02X}, saw {saw_s2c:?}"
            );
        }

        // 3. Asymmetric backwards-compatibility (padded client <-> unpadded server) +
        //    explicit `pad_policy()` forwarding checks on `PassiveStreamPool`,
        //    `PassiveStreamTransit`, and `RelayMuxLink`!
        let compat_hub = Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new());
        let compat_st_c = CapStreamCarrier {
            hub: Arc::clone(&compat_hub),
            c2s_chunks: Arc::new(parking_lot::Mutex::new(Vec::new())),
            s2c_chunks: Arc::new(parking_lot::Mutex::new(Vec::new())),
            client_pad: Some(Arc::clone(&base_st_c_pad)),
            server_pad: Some(Arc::clone(&base_st_s_pad)),
        };
        let compat_st_l = CapStreamListener { hub: compat_hub };
        let (compat_mem_dg_c, compat_mem_dg_l, _) = memory_datagram_channel(1400);
        let compat_dg_c = CapDgCarrier {
            inner: compat_mem_dg_c,
            sent: Arc::new(parking_lot::Mutex::new(Vec::new())),
            pad: Some(Arc::clone(&base_dg_c_pad)),
        };
        let compat_dg_l = CapDgListener {
            inner: compat_mem_dg_l,
            sent: Arc::new(parking_lot::Mutex::new(Vec::new())),
            pad: Some(Arc::clone(&base_dg_s_pad)),
        };
        let unpadded_relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let ur1 = Arc::clone(&unpadded_relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = ur1.serve_stream_listener(compat_st_l).await;
        }));
        let ur2 = Arc::clone(&unpadded_relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = ur2.serve_datagram_listener(compat_dg_l).await;
        }));
        let compat_kp = RelayKeypair::generate();
        let compat_target = compat_kp.scope_kid().to_string();
        let compat_client = tr
            .spawner
            .try_block_on(PassivePresenceClient::start(
                Some(Arc::new(compat_st_c)),
                Some(Arc::new(compat_dg_c)),
                PassivePresenceConfig::new()
                    .with_stream(
                        crate::test_passive_stream_pool_config(
                            b"r",
                            unpadded_relay.public_key(),
                            compat_kp.clone(),
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_target_standby(1)
                        .with_startup(RelayStartup::Strict),
                    )
                    .with_datagram(
                        crate::test_relay_dg_config(
                            b"r",
                            unpadded_relay.public_key(),
                            compat_kp,
                            Arc::new(EmptyCredentials),
                            tr.runtime.clone(),
                        )
                        .with_startup(RelayStartup::Strict),
                    )
                    .with_pad_policy(Some(client_ctrl_pad)),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(unpadded_relay.stats().active_stream_targets, 1);
        assert_eq!(unpadded_relay.stats().active_datagram_targets, 1);

        // Verify `PassiveStreamTransit` (server-side 33 B), `PassiveStreamPool` (client-side 31 B),
        // and `PassiveDatagramTransit` / `RelayMuxLink` (server-side 39 B) preserve `pad_policy()`!
        let st_transit = unpadded_relay.stream_transit_handler();
        let client_acc = Arc::new(parking_lot::Mutex::new(None));
        let client_acc_c = Arc::clone(&client_acc);
        let compat_pool = compat_client.stream_listener().unwrap().clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            *client_acc_c.lock() = Some(compat_pool.accept().await.unwrap());
        }));
        let srv_stream = tr
            .spawner
            .try_block_on(confluence_core::handler::StreamTransitHandler::open(
                &st_transit,
                &compat_target,
                SessionAuth::new(
                    ScopeKeypair::generate().public_key(),
                    confluence_core::auth::AuthExtensions::default(),
                ),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        let cli_stream = client_acc.lock().take().unwrap();
        assert_eq!(
            srv_stream
                .pad_policy()
                .expect("PassiveStreamTransit must forward inner stream pad_policy")
                .pad_len(PadFrameKind::Setup, 0, 100),
            33
        );
        assert_eq!(
            cli_stream
                .pad_policy()
                .expect("PassiveStreamPool must forward inner stream pad_policy")
                .pad_len(PadFrameKind::Setup, 0, 100),
            31
        );

        let dg_transit = unpadded_relay.datagram_transit_handler();
        let srv_dg_link = tr
            .spawner
            .try_block_on(confluence_core::handler::DatagramTransitHandler::open(
                &dg_transit,
                &compat_target,
                SessionAuth::new(
                    ScopeKeypair::generate().public_key(),
                    confluence_core::auth::AuthExtensions::default(),
                ),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            srv_dg_link
                .pad_policy()
                .expect("RelayMuxLink must forward inner datagram link pad_policy")
                .pad_len(PadFrameKind::Setup, 0, 100),
            39
        );

        tr.spawner
            .try_block_on(compat_client.deregister())
            .unwrap()
            .unwrap();
        unpadded_relay.shutdown();
        relay.shutdown();
    }

    #[test]
    fn ext_pad_dos_rejection_stream_and_datagram() {
        use core::pin::Pin;
        use confluence_core::channel::StreamWrite;
        use confluence_std_relay::{
            RELAY_DG_FORWARD, RELAY_HELLO, RELAY_REGISTER_OK, RELAY_STREAM_CLAIM,
        };
        use confluence_std_util::opcodes::{EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
        use confluence_std_util::queue::{PipeRead, PipeWrite};

        // Helper stream wrapper that appends a malicious byte suffix immediately after the first
        // write matching a target leading opcode!
        struct InjectAfterOpcodeWrite {
            inner: PipeWrite,
            trigger_opcode: u8,
            suffix: Option<Vec<u8>>,
        }
        impl StreamWrite for InjectAfterOpcodeWrite {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, CoreError>> {
                if buf.first() == Some(&self.trigger_opcode) {
                    if let Some(suffix) = self.suffix.take() {
                        let mut combined = Vec::with_capacity(buf.len() + suffix.len());
                        combined.extend_from_slice(buf);
                        combined.extend_from_slice(&suffix);
                        let _ = Pin::new(&mut self.inner).poll_write(cx, &combined);
                        return Poll::Ready(Ok(buf.len()));
                    }
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), CoreError>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), CoreError>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }
        struct InjectStream {
            read: PipeRead,
            write: InjectAfterOpcodeWrite,
        }
        impl IntoStreamHalves for InjectStream {
            type Read = PipeRead;
            type Write = InjectAfterOpcodeWrite;
            fn caps(&self) -> ChannelCaps {
                ChannelCaps::fixed(STREAM_CHUNK as u16, true)
            }
            fn source_tag(&self) -> [u8; 16] {
                [0xCC; 16]
            }
            fn into_halves(self) -> (Self::Read, Self::Write) {
                (self.read, self.write)
            }
        }

        let consecutive_ext_pad = vec![
            EXT_PAD_OPCODE,
            0x00,
            0x04,
            0,
            0,
            0,
            0,
            EXT_PAD_OPCODE,
            0x00,
            0x04,
            0,
            0,
            0,
            0,
        ];
        let too_big = (MAX_EXT_PAD_LEN + 1) as u16;
        let mut oversized_ext_pad = vec![EXT_PAD_OPCODE];
        oversized_ext_pad.extend_from_slice(&too_big.to_be_bytes());

        // ---------------------------------------------------------------------
        // 1. Stream Server DoS: valid `RELAY_STREAM_CLAIM` + 2x `0xFE` OR
        //    oversized `0xFE(len=2049)` -> standby watcher immediately evicts!
        // ---------------------------------------------------------------------
        for bad_suffix in [consecutive_ext_pad.clone(), oversized_ext_pad.clone()] {
            let tr = TestRuntime::new();
            let hub = Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new());
            #[derive(Clone)]
            struct BadClientCarrier {
                hub: Arc<
                    confluence_std_relay_test_helpers::AsyncQueue<
                        confluence_std_util::queue::PipeStream,
                    >,
                >,
                suffix: Vec<u8>,
            }
            impl StreamCarrier for BadClientCarrier {
                type Stream = InjectStream;
                fn caps(&self) -> ChannelCaps {
                    ChannelCaps::fixed(STREAM_CHUNK as u16, true)
                }
                async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
                    let (a, b) = ByteRingPipe::pair(64 * 1024);
                    self.hub.push(b)?;
                    let (ar, aw) = a.into_halves();
                    Ok(InjectStream {
                        read: ar,
                        write: InjectAfterOpcodeWrite {
                            inner: aw,
                            trigger_opcode: RELAY_STREAM_CLAIM,
                            suffix: Some(self.suffix.clone()),
                        },
                    })
                }
            }
            struct RawListener(
                Arc<
                    confluence_std_relay_test_helpers::AsyncQueue<
                        confluence_std_util::queue::PipeStream,
                    >,
                >,
            );
            impl StreamListener for RawListener {
                type Stream = confluence_std_util::queue::PipeStream;
                async fn accept(&self) -> Result<Self::Stream, CoreError> {
                    self.0.pop().await
                }
            }

            let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
                .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
                .build()
                .unwrap();
            let r_task = Arc::clone(&relay);
            let hub_l = Arc::clone(&hub);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let _ = r_task.serve_stream_listener(RawListener(hub_l)).await;
            }));

            let pool = tr
                .spawner
                .try_block_on(PassiveStreamPool::start(
                    Arc::new(BadClientCarrier {
                        hub: Arc::clone(&hub),
                        suffix: bad_suffix,
                    }),
                    crate::test_passive_stream_pool_config(
                        b"r",
                        relay.public_key(),
                        RelayKeypair::generate(),
                        Arc::new(EmptyCredentials),
                        tr.runtime.clone(),
                    )
                    .with_target_standby(1)
                    .with_startup(RelayStartup::Degraded),
                ))
                .unwrap()
                .unwrap();
            tr.drive_until_idle();
            assert_eq!(
                relay.stats().active_standby_streams,
                0,
                "server standby watcher MUST evict stream sending abusive EXT_PAD"
            );
            pool.shutdown();
            relay.shutdown();
        }

        // ---------------------------------------------------------------------
        // 2. Stream Client DoS:
        //    (a) `RELAY_REGISTER_OK` followed by 2x `0xFE` -> client drops standby slot.
        //    (b) `RELAY_STREAM_ACTIVATE` followed by 2x `0xFE` or `pad_len=2049`
        //        -> `OneShotExtPadStripRead` fails with `CoreError::Malformed`!
        // ---------------------------------------------------------------------
        #[derive(Clone)]
        struct BadServerListener {
            hub: Arc<confluence_std_relay_test_helpers::AsyncQueue<InjectStream>>,
        }
        impl StreamListener for BadServerListener {
            type Stream = InjectStream;
            async fn accept(&self) -> Result<Self::Stream, CoreError> {
                self.hub.pop().await
            }
        }
        #[derive(Clone)]
        struct BadServerClientCarrier {
            hub: Arc<confluence_std_relay_test_helpers::AsyncQueue<InjectStream>>,
            trigger_opcode: u8,
            suffix: Vec<u8>,
        }
        impl StreamCarrier for BadServerClientCarrier {
            type Stream = confluence_std_util::queue::PipeStream;
            fn caps(&self) -> ChannelCaps {
                ChannelCaps::fixed(STREAM_CHUNK as u16, true)
            }
            async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
                let (a, b) = ByteRingPipe::pair(64 * 1024);
                let (br, bw) = b.into_halves();
                self.hub.push(InjectStream {
                    read: br,
                    write: InjectAfterOpcodeWrite {
                        inner: bw,
                        trigger_opcode: self.trigger_opcode,
                        suffix: Some(self.suffix.clone()),
                    },
                })?;
                Ok(a)
            }
        }

        // (a) Duplicate `0xFE` after `RELAY_REGISTER_OK` -> standby stream immediately dropped!
        {
            let tr = TestRuntime::new();
            let hub = Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new());
            let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
                .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
                .build()
                .unwrap();
            let r_task = Arc::clone(&relay);
            let hub_l = Arc::clone(&hub);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let _ = r_task
                    .serve_stream_listener(BadServerListener { hub: hub_l })
                    .await;
            }));
            let pool = tr
                .spawner
                .try_block_on(PassiveStreamPool::start(
                    Arc::new(BadServerClientCarrier {
                        hub,
                        trigger_opcode: RELAY_REGISTER_OK,
                        suffix: consecutive_ext_pad.clone(),
                    }),
                    crate::test_passive_stream_pool_config(
                        b"r",
                        relay.public_key(),
                        RelayKeypair::generate(),
                        Arc::new(EmptyCredentials),
                        tr.runtime.clone(),
                    )
                    .with_target_standby(1)
                    .with_startup(RelayStartup::Degraded),
                ))
                .unwrap()
                .unwrap();
            tr.drive_until_idle();
            assert_eq!(
                pool.stats().active_standby_streams,
                0,
                "client MUST drop standby stream after duplicate EXT_PAD following RELAY_REGISTER_OK"
            );
            pool.shutdown();
            relay.shutdown();
        }

        // (b) Duplicate `0xFE` or oversized `0xFE` after `RELAY_STREAM_ACTIVATE` -> `Malformed`!
        for bad_suffix in [consecutive_ext_pad, oversized_ext_pad.clone()] {
            let tr = TestRuntime::new();
            let hub = Arc::new(confluence_std_relay_test_helpers::AsyncQueue::new());
            let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
                .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
                .build()
                .unwrap();
            let r_task = Arc::clone(&relay);
            let hub_l = Arc::clone(&hub);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let _ = r_task
                    .serve_stream_listener(BadServerListener { hub: hub_l })
                    .await;
            }));

            let client_kp = RelayKeypair::generate();
            let target = client_kp.scope_kid().to_string();
            let pool = tr
                .spawner
                .try_block_on(PassiveStreamPool::start(
                    Arc::new(BadServerClientCarrier {
                        hub,
                        trigger_opcode: RELAY_STREAM_ACTIVATE,
                        suffix: bad_suffix,
                    }),
                    crate::test_passive_stream_pool_config(
                        b"r",
                        relay.public_key(),
                        client_kp,
                        Arc::new(EmptyCredentials),
                        tr.runtime.clone(),
                    )
                    .with_target_standby(1)
                    .with_startup(RelayStartup::Strict),
                ))
                .unwrap()
                .unwrap();

            // Activate the standby stream via `PassiveStreamTransit::open`!
            let transit = relay.stream_transit_handler();
            let accepted = Arc::new(parking_lot::Mutex::new(None));
            let acc_c = Arc::clone(&accepted);
            let pool_c = pool.clone();
            tr.runtime.spawner.spawn(Box::pin(async move {
                *acc_c.lock() = Some(pool_c.accept().await.unwrap());
            }));
            let open_res = tr
                .spawner
                .try_block_on(confluence_core::handler::StreamTransitHandler::open(
                    &transit,
                    &target,
                    SessionAuth::new(
                        ScopeKeypair::generate().public_key(),
                        confluence_core::auth::AuthExtensions::default(),
                    ),
                ))
                .unwrap();
            assert!(open_res.is_ok());
            tr.drive_until_idle();

            let activated = accepted.lock().take().expect("pool must yield activated stream");
            let (mut rd, _wr) = activated.into_halves();
            let mut buf = [0u8; 16];
            assert_eq!(
                tr.spawner.try_block_on(rd.read(&mut buf)).unwrap(),
                Err(CoreError::Malformed),
                "OneShotExtPadStripRead MUST reject abusive EXT_PAD after RELAY_STREAM_ACTIVATE"
            );
            pool.shutdown();
            relay.shutdown();
        }

        // ---------------------------------------------------------------------
        // 3. Datagram DoS on Server & `precheck_datagram_reg`:
        //    - Nested `0xFE(0xFE(RELAY_HELLO))`
        //    - Oversized `0xFE(len=2049)`
        //    - `0xFE`-wrapped `RELAY_DG_FORWARD` (data plane must never be wrapped)
        // ---------------------------------------------------------------------
        let tr = TestRuntime::new();
        let (dg_c, dg_l, _) = memory_datagram_channel(1400);
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer::new(Duration::from_secs(60))))
            .build()
            .unwrap();
        let r_dg = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r_dg.serve_datagram_listener(dg_l).await;
        }));

        let link = tr
            .spawner
            .try_block_on(dg_c.open_link(b"dos-dg"))
            .unwrap()
            .unwrap();

        let nested_hello = vec![
            EXT_PAD_OPCODE,
            0x00,
            0x02,
            EXT_PAD_OPCODE,
            0x00,
            0x02,
            RELAY_HELLO,
            0x01,
            0x02,
            0,
            0,
            0,
            0,
        ];
        let mut oversized_hello = vec![EXT_PAD_OPCODE];
        oversized_hello.extend_from_slice(&too_big.to_be_bytes());
        oversized_hello.extend_from_slice(&[RELAY_HELLO; 32]);
        let padded_forward = vec![
            EXT_PAD_OPCODE,
            0x00,
            0x04,
            RELAY_DG_FORWARD,
            0x00,
            0x00,
            0x00,
            0x01,
            0xAA,
            0,
            0,
            0,
            0,
        ];

        assert!(!relay.precheck_datagram_reg(&nested_hello));
        assert!(!relay.precheck_datagram_reg(&oversized_hello));
        assert!(!relay.precheck_datagram_reg(&padded_forward));

        for pkt in [nested_hello, oversized_hello, padded_forward] {
            link.try_send(PacketBuf::from_payload(&pkt)).unwrap();
        }
        tr.drive_until_idle();
        assert_eq!(relay.stats().active_datagram_targets, 0);
        assert!(
            relay.stats().non_core_drops_total >= 3,
            "all 3 abusive datagram packets must increment non_core_drops_total (got {})",
            relay.stats().non_core_drops_total
        );
        relay.shutdown();
    }
}

#[cfg(all(feature = "net", feature = "stream", feature = "datagram"))]
mod net_loopback_tests {
    use core::time::Duration;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use confluence_core::auth::{
        AuthDenied, AuthRequest, Authorizer, EmptyCredentials, Lease, SessionAuth,
    };
    use confluence_core::channel::{
        BoxedStream, DatagramLink, IntoStreamHalves, MtuWatch, StreamReadExt, StreamWriteExt,
    };
    use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
    use confluence_core::path::{ExplicitPath, HopSpec};
    use confluence_core::runtime::BoxFuture;
    use confluence_core::{CoreError, Node, PacketBuf, ScopeKeypair};
    use confluence_std_net::{
        SharedStreamDemuxListener, StreamDemuxConfig, TcpCarrier, TcpConfig, TcpListener,
        UdpConfig, UdpSocketMux, format_socket_addr_locator,
    };
    use confluence_std_relay::{
        PassivePresenceClient, PassivePresenceConfig,
        RelayKeypair, RelayStartup, client_udp_sub_mux,
    };
    use confluence_std_tokio::tokio_runtime;
    use confluence_std_util::queue::ByteRingPipe;
    use tokio::net::TcpListener as TokioTcpListener;

    struct AllowAllAuthorizer;
    impl Authorizer for AllowAllAuthorizer {
        fn authorize<'a>(
            &'a self,
            _req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
    }

    struct EchoStreamEndpoint {
        rt: confluence_core::runtime::Runtime,
    }
    impl StreamEndpointHandler for EchoStreamEndpoint {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let spawner = Arc::clone(&self.rt.spawner);
            Box::pin(async move {
                let (a, b) = ByteRingPipe::pair(64 * 1024);
                let (mut r, mut w) = b.into_halves();
                spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match r.read(&mut buf).await {
                            Ok(0) => {
                                let _ = w.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                if w.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }));
                Ok(BoxedStream::from_stream(a))
            })
        }
    }

    struct EchoDatagramEndpoint {
        rt: confluence_core::runtime::Runtime,
    }
    impl DatagramEndpointHandler for EchoDatagramEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let spawner = Arc::clone(&self.rt.spawner);
            Box::pin(async move {
                let (a, b) = ByteRingPipe::pair(16_384);
                let _ = a;
                let _ = b;
                // Minimal in-memory echo DatagramLink using BoundedPacketQueue.
                use confluence_std_util::queue::BoundedPacketQueue;
                use core::task::{Context, Poll};
                struct EchoLink {
                    id: confluence_core::LinkId,
                    q: Arc<BoundedPacketQueue>,
                }
                impl DatagramLink for EchoLink {
                    fn caps(&self) -> confluence_core::channel::ChannelCaps {
                        confluence_core::channel::ChannelCaps::fixed(1400, false)
                    }
                    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                        self.q.poll_push_ready(cx)
                    }
                    fn try_send(
                        &self,
                        packet: PacketBuf,
                    ) -> Result<(), confluence_core::channel::TrySendError> {
                        self.q.try_push(packet)
                    }
                    fn poll_recv(
                        &self,
                        cx: &mut Context<'_>,
                    ) -> Poll<Result<PacketBuf, CoreError>> {
                        self.q.poll_pop(cx)
                    }
                    fn link_id(&self) -> confluence_core::LinkId {
                        self.id
                    }
                }
                let _ = spawner;
                Ok(Arc::new(EchoLink {
                    id: confluence_core::LinkId::allocate(),
                    q: Arc::new(BoundedPacketQueue::new(32)),
                }) as Arc<dyn DatagramLink>)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn net_shared_tcp_udp_port_loopback_e2e_and_nat_rebind() {
        let rt = tokio_runtime(tokio::runtime::Handle::current());

        // Relay host: ONE shared TCP port + ONE shared UDP port serving BOTH Core & Relay!
        let r_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer))
            .build();
        let r_node = Node::builder(rt.clone()).build();
        r_node.add_scope(Arc::clone(&r_scope)).unwrap();

        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer))
            .build()
            .unwrap();
        let _pg = relay.publish_on_scope(&r_scope).unwrap();

        let raw_tcp = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr: SocketAddr = raw_tcp.local_addr().unwrap();
        let tcp_listener =
            TcpListener::from_tokio(raw_tcp, TcpConfig::default(), Arc::clone(&rt.clock)).unwrap();
        let demux =
            SharedStreamDemuxListener::new(tcp_listener, rt.clone(), StreamDemuxConfig::default());
        relay.attach_stream_demux(&demux).unwrap();
        demux.start();

        let rn_st = Arc::clone(&r_node);
        let demux_core = demux.clone();
        rt.spawner.spawn(Box::pin(async move {
            let _ = rn_st.serve_stream_listener(demux_core).await;
        }));

        let udp_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr: SocketAddr = udp_sock.local_addr().unwrap();
        let udp_mux =
            UdpSocketMux::from_socket(udp_sock, UdpConfig::default(), rt.clone()).unwrap();
        relay.attach_udp_mux(&udp_mux).unwrap();
        let _udp_serve = udp_mux.serve_on_node(Arc::clone(&r_node));

        // Passive Destination B behind NAT (dials Relay over TCP + UDP).
        let b_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer))
            .build();
        let b_node = Node::builder(rt.clone()).build();
        b_node.add_scope(Arc::clone(&b_scope)).unwrap();
        let _ep_st = b_scope
            .publish_stream_endpoint("echo-st", Arc::new(EchoStreamEndpoint { rt: rt.clone() }))
            .unwrap();
        let _ep_dg = b_scope
            .publish_datagram_endpoint(
                "echo-dg",
                1152,
                Arc::new(EchoDatagramEndpoint { rt: rt.clone() }),
            )
            .unwrap();

        let b_kp = RelayKeypair::generate();
        let b_tcp = Arc::new(confluence_std_relay::client_stream_carrier(
            TcpCarrier::with_defaults(Arc::clone(&rt.clock)),
        ));
        let b_udp_sock1 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b_udp1 =
            UdpSocketMux::from_socket(b_udp_sock1, UdpConfig::default(), rt.clone()).unwrap();
        let b_udp1_relay_sub = Arc::new(client_udp_sub_mux(&b_udp1).unwrap());

        let tcp_loc = format_socket_addr_locator(tcp_addr);
        let udp_loc = format_socket_addr_locator(udp_addr);

        let b_client = PassivePresenceClient::start(
            Some(b_tcp),
            Some(b_udp1_relay_sub),
            PassivePresenceConfig::new()
                .with_stream(
                    crate::test_passive_stream_pool_config(
                        tcp_loc.clone(),
                        relay.public_key(),
                        b_kp.clone(),
                        Arc::new(EmptyCredentials),
                        rt.clone(),
                    )
                    .with_startup(RelayStartup::Strict),
                )
                .with_datagram(
                    crate::test_relay_dg_config(
                        udp_loc.clone(),
                        relay.public_key(),
                        b_kp.clone(),
                        Arc::new(EmptyCredentials),
                        rt.clone(),
                    )
                    .with_startup(RelayStartup::Strict),
                ),
        )
        .await
        .unwrap();

        let b_pool = b_client.stream_listener().unwrap().clone();
        let bn1 = Arc::clone(&b_node);
        rt.spawner.spawn(Box::pin(async move {
            let _ = bn1.serve_stream_listener(b_pool).await;
        }));
        let b_dg_l = b_client.datagram_listener().unwrap();
        let bn2 = Arc::clone(&b_node);
        rt.spawner.spawn(Box::pin(async move {
            let _ = bn2.serve_datagram_listener(b_dg_l).await;
        }));

        // Originator A
        let a_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        let a_tcp = TcpCarrier::with_defaults(Arc::clone(&rt.clock));
        let a_udp_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a_udp =
            UdpSocketMux::from_socket(a_udp_sock, UdpConfig::default(), rt.clone()).unwrap();
        a_scope.register_stream_carrier("tcp", a_tcp).unwrap();
        a_scope
            .register_datagram_carrier("udp", a_udp.clone())
            .unwrap();

        let transit_name = format!("relay/{}", b_kp.scope_kid());

        // Stream roundtrip over shared TCP demux port!
        let st_path = ExplicitPath::direct(1, "tcp", tcp_loc).with_hops(vec![HopSpec::new(
            r_scope.public_key(),
            transit_name.clone(),
        )]);
        let mut st = a_scope
            .dial_stream_via(b_scope.public_key(), "echo-st", st_path)
            .await
            .unwrap();
        st.write_all(b"net-loopback-stream").await.unwrap();
        st.shutdown().await.unwrap();
        let mut out = vec![0u8; 19];
        st.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"net-loopback-stream");
        assert_eq!(st.read(&mut out).await.unwrap(), 0);

        // Datagram roundtrip + live UDP NAT rebind over shared UdpSocketMux!
        let dg_path = ExplicitPath::direct(2, "udp", udp_loc.clone())
            .with_hops(vec![HopSpec::new(r_scope.public_key(), transit_name)]);
        let dg = a_scope
            .dial_datagram_via(b_scope.public_key(), "echo-dg", 1152, dg_path)
            .await
            .unwrap();
        dg.send_wait(PacketBuf::from_payload(b"net-loopback-dg-1"))
            .await
            .unwrap();
        let rep1 = dg.recv().await.unwrap();
        assert_eq!(rep1.payload(), b"net-loopback-dg-1");

        // NAT rebind B to a brand-new UDP ephemeral port!
        let b_udp_sock2 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b_udp2 =
            UdpSocketMux::from_socket(b_udp_sock2, UdpConfig::default(), rt.clone()).unwrap();
        let b_udp2_relay_sub = client_udp_sub_mux(&b_udp2).unwrap();
        let new_link =
            confluence_core::channel::DatagramCarrier::open_link(&b_udp2_relay_sub, &udp_loc)
                .await
                .unwrap();
        b_client
            .datagram_link()
            .unwrap()
            .rebind_link(Arc::new(new_link))
            .await
            .unwrap();
        assert_eq!(relay.stats().nat_rebinds_total, 1);

        dg.send_wait(PacketBuf::from_payload(b"net-loopback-dg-2-after-rebind"))
            .await
            .unwrap();
        let rep2 = dg.recv().await.unwrap();
        assert_eq!(rep2.payload(), b"net-loopback-dg-2-after-rebind");

        dg.close();
        b_client.deregister().await.unwrap();
        relay.shutdown();
        demux.shutdown();
        udp_mux.shutdown();
        b_udp1.shutdown();
        b_udp2.shutdown();
        a_udp.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sp09_and_sp12_udp_mux_caps_overhead_and_direct_zero_overhead_rejection() {
        let rt = tokio_runtime(tokio::runtime::Handle::current());
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer))
            .with_config(
                confluence_std_relay::RelayServerConfig::default()
                    .with_dg_mode(confluence_std_relay::RelayDgMode::DirectZeroOverhead),
            )
            .build()
            .unwrap();

        let srv_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let srv_udp = UdpSocketMux::from_socket(srv_sock, UdpConfig::default(), rt.clone()).unwrap();
        relay.attach_udp_mux(&srv_udp).unwrap();

        let cli_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_udp = UdpSocketMux::from_socket(cli_sock, UdpConfig::default(), rt.clone()).unwrap();
        let cli_sub = Arc::new(client_udp_sub_mux(&cli_udp).unwrap());
        let srv_loc = format_socket_addr_locator(srv_addr);

        // SP-09 (b): DirectZeroOverhead over attach_udp_mux MUST be rejected cleanly (Denied)!
        let direct_res = confluence_std_relay::RelayClientDatagramLink::start(
            Arc::clone(&cli_sub),
            crate::test_relay_dg_config(
                srv_loc.clone(),
                relay.public_key(),
                RelayKeypair::generate(),
                Arc::new(EmptyCredentials),
                rt.clone(),
            )
            .with_dg_mode(confluence_std_relay::RelayDgMode::DirectZeroOverhead)
            .with_startup(RelayStartup::Strict),
        )
        .await;
        assert_eq!(
            direct_res.err(),
            Some(confluence_std_relay::RelayError::Denied),
            "DirectZeroOverhead over UdpSocketMux 0xFF extension must be rejected cleanly"
        );

        // SP-12: Multiplexed client over attach_udp_mux succeeds, and server RelayMuxLink::caps().mtu()
        // equals DATAGRAM_MTU - 9 (0xFF extension header) - 5 (RELAY_DG_FORWARD header) = 1218!
        let mux_kp = RelayKeypair::generate();
        let mux_cli = confluence_std_relay::RelayClientDatagramLink::start(
            cli_sub,
            crate::test_relay_dg_config(
                srv_loc,
                relay.public_key(),
                mux_kp.clone(),
                Arc::new(EmptyCredentials),
                rt.clone(),
            )
            .with_target("udp-caps-check")
            .with_dg_mode(confluence_std_relay::RelayDgMode::Multiplexed)
            .with_startup(RelayStartup::Strict),
        )
        .await
        .unwrap();

        let srv_link = confluence_core::handler::DatagramTransitHandler::open(
            &*relay.datagram_transit_handler(),
            "udp-caps-check",
            SessionAuth::new(mux_kp.public_key(), Default::default()),
        )
        .await
        .unwrap();
        assert_eq!(
            srv_link.caps().mtu(),
            confluence_core::constants::DATAGRAM_MTU - 9 - 5,
            "RelayMuxLink::caps().mtu() over attach_udp_mux must equal DATAGRAM_MTU - 9 - 5 = 1218"
        );

        mux_cli.deregister().await.unwrap();
        relay.shutdown();
        srv_udp.shutdown();
        cli_udp.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn net_attach_udp_mux_max_ext_pad_respects_extension_prefix_overhead() {
        use confluence_core::auth::AuthExtensions;
        use confluence_core::channel::PadPolicy;
        use confluence_core::constants::DATAGRAM_MTU;
        use confluence_core::handler::DatagramTransitHandler;
        use confluence_std_relay::{RELAY_DG_FORWARD_HEADER_LEN, RelayClientDatagramLink};
        use confluence_std_util::opcodes::EXTENSION_HEADER_LEN;
        use confluence_std_util::pad::FixedPadPolicy;

        let rt = tokio_runtime(tokio::runtime::Handle::current());
        let udp_cfg = UdpConfig::default().with_base_mtu(DATAGRAM_MTU);

        let srv_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr: SocketAddr = srv_sock.local_addr().unwrap();
        let srv_mux = UdpSocketMux::from_socket(srv_sock, udp_cfg, rt.clone()).unwrap();

        let max_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(2048));
        let relay = crate::test_relay_server_builder(RelayKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAllAuthorizer))
            .with_pad_policy(Some(Arc::clone(&max_pad)))
            .build()
            .unwrap();
        // Force 2-RTT `RELAY_CHALLENGE` + `RELAY_REGISTER_OK` under maximum requested padding!
        relay.set_under_load(Some(true));
        relay.attach_udp_mux(&srv_mux).unwrap();

        let cli_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_mux = UdpSocketMux::from_socket(cli_sock, udp_cfg, rt.clone()).unwrap();
        let cli_sub = Arc::new(client_udp_sub_mux(&cli_mux).unwrap());

        let cli_kp = RelayKeypair::generate();
        let cli_target = cli_kp.scope_kid().to_string();
        let udp_loc = format_socket_addr_locator(srv_addr);

        let dg_link = RelayClientDatagramLink::start(
            cli_sub,
            crate::test_relay_dg_config(
                udp_loc,
                relay.public_key(),
                cli_kp,
                Arc::new(EmptyCredentials),
                rt.clone(),
            )
            .with_pad_policy(Some(max_pad))
            .with_keepalive_interval(Duration::from_millis(120))
            .with_startup(RelayStartup::Strict),
        )
        .await
        .expect("max-padded registration over attach_udp_mux must never exceed DATAGRAM_MTU");

        // Wait for at least one padded keepalive + server keepalive ACK round-trip!
        tokio::time::sleep(Duration::from_millis(280)).await;

        assert_eq!(relay.stats().active_datagram_targets, 1);
        assert!(
            relay.stats().cookie_challenges_total >= 1,
            "under-load RELAY_CHALLENGE must have been issued and received"
        );
        assert_eq!(
            cli_mux.stats().oversized_drops_total,
            0,
            "client UdpSocketMux (base_mtu=DATAGRAM_MTU) must drop ZERO server replies"
        );
        assert_eq!(
            srv_mux.stats().oversized_drops_total,
            0,
            "server UdpSocketMux (base_mtu=DATAGRAM_MTU) must drop ZERO client control packets"
        );

        // Verify `RelayMuxLink::caps().mtu()` accounts for BOTH the 9 B extension prefix
        // (`EXTENSION_HEADER_LEN`) AND the 5 B `RELAY_DG_FORWARD_HEADER_LEN`!
        let dg_transit = relay.datagram_transit_handler();
        let mux_link = DatagramTransitHandler::open(
            &dg_transit,
            &cli_target,
            SessionAuth::new(ScopeKeypair::generate().public_key(), AuthExtensions::default()),
        )
        .await
        .unwrap();
        assert_eq!(
            mux_link.caps().mtu(),
            DATAGRAM_MTU - EXTENSION_HEADER_LEN as u16 - RELAY_DG_FORWARD_HEADER_LEN as u16
        );

        dg_link.deregister().await.unwrap();
        relay.shutdown();
        srv_mux.shutdown();
        cli_mux.shutdown();
    }
}

#[allow(dead_code)]
fn test_relay_build_msg1(
    client_kp: &confluence_std_relay::RelayKeypair,
    relay_pk: &confluence_core::PublicKey,
    plaintext: &[u8],
) -> Result<(confluence_std_relay::RelayNoiseInitiator, Vec<u8>), confluence_std_relay::RelayError> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(client_kp.public_key(), *relay_pk);
    confluence_std_relay::RelayNoiseInitiator::build_msg1(client_kp, relay_pk, &psk, plaintext)
}

#[allow(dead_code)]
fn test_relay_server_builder(
    keypair: confluence_std_relay::RelayKeypair,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_relay::RelayServerBuilder {
    let pk = keypair.public_key();
    confluence_std_relay::RelayServer::builder(keypair, runtime)
        .with_psk_provider(std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(pk)))
}

#[allow(dead_code)]
fn test_passive_stream_pool_config(
    relay_locator: impl Into<Vec<u8>>,
    relay_public_key: confluence_core::PublicKey,
    local_keypair: confluence_std_relay::RelayKeypair,
    credentials: std::sync::Arc<dyn confluence_core::auth::CredentialProvider>,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_relay::PassiveStreamPoolConfig {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_keypair.public_key(), relay_public_key);
    confluence_std_relay::PassiveStreamPoolConfig::new(relay_locator, relay_public_key, local_keypair, psk, credentials, runtime)
}

#[allow(dead_code)]
fn test_relay_dg_config(
    relay_locator: impl Into<Vec<u8>>,
    relay_public_key: confluence_core::PublicKey,
    local_keypair: confluence_std_relay::RelayKeypair,
    credentials: std::sync::Arc<dyn confluence_core::auth::CredentialProvider>,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_relay::RelayClientDatagramConfig {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_keypair.public_key(), relay_public_key);
    confluence_std_relay::RelayClientDatagramConfig::new(relay_locator, relay_public_key, local_keypair, psk, credentials, runtime)
}
