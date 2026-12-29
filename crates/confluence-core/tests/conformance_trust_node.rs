//! End-to-end deterministic Trust, Authorization, Revocation, Multi-Scope `Node`, and
//! pure outer-crate public API conformance suite (Spec §§7, 8, 10.4).
//!
//! Zero OS sockets, zero wall-clock sleeps, zero internal/private imports.

#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, DatagramAction, IntersectAuthorizer, Lease, Revocation,
    RevocationReceiver, RevocationSender, SessionAuth, StreamAction, TrafficGate,
    revocation_channel,
};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, MtuWatch, StreamReadExt, StreamWriteExt, TrySendError,
};
use confluence_core::constants::DG_OVERHEAD;
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, StaticTransit, StreamEndpointHandler,
    StreamTransitHandler,
};
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::{
    MemoryDatagramLink, MemoryDatagramPair, MemoryStreamPair, TestRuntime, memory_stream_channel,
};
use confluence_core::{
    CoreError, LinkId, Node, NodeLimits, PacketBuf, PublicKey, ScopeInstance, ScopeKeypair,
};

// ---------------------------------------------------------------------------
// Shared Helpers
// ---------------------------------------------------------------------------

struct AllowAll(Duration);

impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let ttl = self.0;
        Box::pin(async move { Ok(Lease::new(ttl)) })
    }
}

#[derive(Clone)]
struct SharedDgCarrier(Arc<MemoryDatagramLink>);

impl DatagramCarrier for SharedDgCarrier {
    type Link = Arc<MemoryDatagramLink>;

    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(Arc::clone(&self.0))
    }
}

struct SingleDgListener(async_channel::Receiver<Arc<MemoryDatagramLink>>);

impl DatagramListener for SingleDgListener {
    type Link = Arc<MemoryDatagramLink>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.0.recv().await.map_err(|_| CoreError::Closed)
    }
}

fn dg_pair_channel(
    mtu: u16,
) -> (
    SharedDgCarrier,
    SingleDgListener,
    Arc<MemoryDatagramLink>,
    Arc<MemoryDatagramLink>,
    confluence_core::testing::DatagramFaults,
    confluence_core::testing::DatagramFaults,
) {
    let pair = MemoryDatagramPair::with_source_tags(mtu, [0x33; 16], [0x44; 16]);
    let (tx, rx) = async_channel::bounded(1);
    let _ = tx.try_send(Arc::clone(&pair.b));
    (
        SharedDgCarrier(Arc::clone(&pair.a)),
        SingleDgListener(rx),
        pair.a,
        pair.b,
        pair.a_faults,
        pair.b_faults,
    )
}

struct StreamEcho {
    rt: TestRuntime,
}

impl StreamEndpointHandler for StreamEcho {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let spawner = Arc::clone(&self.rt.runtime.spawner);
        Box::pin(async move {
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            spawner.spawn(Box::pin(async move {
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

struct DatagramEcho {
    rt: TestRuntime,
}

impl DatagramEndpointHandler for DatagramEcho {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        let spawner = Arc::clone(&self.rt.runtime.spawner);
        Box::pin(async move {
            let pair = MemoryDatagramPair::pair(65_535);
            let b = pair.b;
            spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b.recv().await {
                    if b.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(pair.a as Arc<dyn DatagramLink>)
        })
    }
}

fn static_st_transit<C: confluence_core::channel::StreamCarrier>(
    c: C,
    loc: Vec<u8>,
) -> Arc<dyn StreamTransitHandler> {
    Arc::new(StaticTransit::new(Arc::new(c), loc))
}

fn static_dg_transit<C: DatagramCarrier>(
    c: C,
    loc: Vec<u8>,
) -> Arc<dyn DatagramTransitHandler> {
    Arc::new(StaticTransit::new(Arc::new(c), loc))
}

// ---------------------------------------------------------------------------
// 1. IntersectAuthorizer End-to-End: Local Veto First, TTL Intersection, TrafficGate
//    Strictly on DATA (Immune to Control), SessionGuard Preservation & Live AuthExtensions
// ---------------------------------------------------------------------------

#[test]
fn intersect_authorizer_end_to_end_veto_ttl_gate_guards_and_live_claims() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RoleClaim(&'static str);
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ExtOnlyClaim(&'static str);

    struct DropTrack(Arc<AtomicUsize>);
    impl Drop for DropTrack {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// TrafficGate that drops Datagram DATA when `drop_dg` is set and delays Stream DATA by 50 ms.
    struct SelectiveGate {
        drop_dg: Arc<AtomicBool>,
        delay_stream: Arc<AtomicBool>,
    }
    impl TrafficGate for SelectiveGate {
        fn check_datagram(&self, _dir: confluence_core::Direction, _bytes: usize) -> DatagramAction {
            if self.drop_dg.load(Ordering::Acquire) {
                DatagramAction::Drop
            } else {
                DatagramAction::Allow
            }
        }
        fn charge_stream(&self, _dir: confluence_core::Direction, _bytes: usize) -> StreamAction {
            if self.delay_stream.load(Ordering::Acquire) {
                StreamAction::Delay(Duration::from_millis(50))
            } else {
                StreamAction::Allow
            }
        }
    }

    struct LocalAuth {
        deny: AtomicBool,
        guards_dropped: Arc<AtomicUsize>,
        drop_dg: Arc<AtomicBool>,
        delay_stream: Arc<AtomicBool>,
    }
    impl Authorizer for LocalAuth {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            if self.deny.load(Ordering::Acquire) {
                return Box::pin(async { Err(AuthDenied::Denied) });
            }
            let claim = if req.is_renewal {
                RoleClaim("local-renewed")
            } else {
                RoleClaim("local-initial")
            };
            let guard = DropTrack(Arc::clone(&self.guards_dropped));
            let gate = Arc::new(SelectiveGate {
                drop_dg: Arc::clone(&self.drop_dg),
                delay_stream: Arc::clone(&self.delay_stream),
            });
            Box::pin(async move {
                Ok(Lease::new(Duration::from_secs(10))
                    .with_gate(gate)
                    .with_guard(guard)
                    .with_context(claim))
            })
        }
    }

    struct ExternalAuth {
        calls: AtomicUsize,
        guards_dropped: Arc<AtomicUsize>,
    }
    impl Authorizer for ExternalAuth {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let ext_claim = if req.is_renewal {
                ExtOnlyClaim("ext-renewed")
            } else {
                ExtOnlyClaim("ext-initial")
            };
            let guard = DropTrack(Arc::clone(&self.guards_dropped));
            Box::pin(async move {
                Ok(Lease::new(Duration::from_secs(30))
                    .with_guard(guard)
                    // Colliding RoleClaim MUST yield to LocalAuth's precedence!
                    .with_context(RoleClaim("external-should-lose"))
                    .with_context(ext_claim))
            })
        }
    }

    let tr = TestRuntime::new();
    let local_drops = Arc::new(AtomicUsize::new(0));
    let ext_drops = Arc::new(AtomicUsize::new(0));
    let drop_dg = Arc::new(AtomicBool::new(false));
    let delay_stream = Arc::new(AtomicBool::new(false));

    let local = Arc::new(LocalAuth {
        deny: AtomicBool::new(true),
        guards_dropped: Arc::clone(&local_drops),
        drop_dg: Arc::clone(&drop_dg),
        delay_stream: Arc::clone(&delay_stream),
    });
    let external = Arc::new(ExternalAuth {
        calls: AtomicUsize::new(0),
        guards_dropped: Arc::clone(&ext_drops),
    });
    let intersected = Arc::new(IntersectAuthorizer::new(local.clone(), external.clone()));

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(intersected)
        .build();

    let (dg_c, dg_l, _a, _b, _af, _bf) = dg_pair_channel(1_500);
    let (st_c, st_l, _) = memory_stream_channel(4_096);
    origin.register_datagram_carrier("dg", dg_c).unwrap();
    origin.register_stream_carrier("st", st_c).unwrap();

    // Endpoint observing initial AND live-updated SessionAuth claims across renewal!
    let observed_claims = Arc::new(Mutex::new(Vec::<(RoleClaim, ExtOnlyClaim)>::new()));
    struct ClaimObserverDg {
        rt: TestRuntime,
        observed: Arc<Mutex<Vec<(RoleClaim, ExtOnlyClaim)>>>,
    }
    impl DatagramEndpointHandler for ClaimObserverDg {
        fn open(
            &self,
            mut auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let obs = Arc::clone(&self.observed);
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let c1 = auth.context::<RoleClaim>().unwrap().as_ref().clone();
                let c2 = auth.context::<ExtOnlyClaim>().unwrap().as_ref().clone();
                obs.lock().unwrap().push((c1, c2));

                spawner.spawn(Box::pin(async move {
                    while auth.changed().await {
                        let r = auth.context::<RoleClaim>().unwrap().as_ref().clone();
                        let e = auth.context::<ExtOnlyClaim>().unwrap().as_ref().clone();
                        obs.lock().unwrap().push((r, e));
                    }
                }));

                let pair = MemoryDatagramPair::pair(65_535);
                let b = pair.b;
                spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = b.recv().await {
                        if b.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    let _ep_dg = dest
        .publish_datagram_endpoint(
            "claims",
            1_200,
            Arc::new(ClaimObserverDg {
                rt: tr.clone(),
                observed: Arc::clone(&observed_claims),
            }),
        )
        .unwrap();
    let _ep_st = dest
        .publish_stream_endpoint("echo", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();

    let d1 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d1.serve_datagram_listener(dg_l).await;
    }));
    let d2 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d2.serve_stream_listener(st_l).await;
    }));
    tr.drive_until_idle();

    // 1. Local hard veto first: external MUST NOT be called!
    let veto_err = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "claims",
            1_200,
            ExplicitPath::direct(1, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(veto_err, CoreError::Denied);
    assert_eq!(external.calls.load(Ordering::SeqCst), 0);

    // 2. Allow both -> establish Datagram circuit!
    local.deny.store(false, Ordering::Release);
    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "claims",
            1_200,
            ExplicitPath::direct(2, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(external.calls.load(Ordering::SeqCst), 1);
    assert_eq!(local_drops.load(Ordering::SeqCst), 0);
    assert_eq!(ext_drops.load(Ordering::SeqCst), 0);

    // Verify initial local-precedence claims!
    {
        let obs = observed_claims.lock().unwrap();
        assert_eq!(
            obs.as_slice(),
            &[(RoleClaim("local-initial"), ExtOnlyClaim("ext-initial"))]
        );
    }

    // 3. Turn ON Datagram TrafficGate::Drop -> DATA packets drop, yet control frames (DG_RENEW)
    //    bypass TrafficGate completely and renew the 10 s intersected lease!
    drop_dg.store(true, Ordering::Release);
    dg.send(PacketBuf::from_payload(b"dropped-by-gate")).unwrap();
    tr.drive_until_idle();
    assert_eq!(dest.stats().traffic_gate_drops_total, 1);

    // Advance 9.5 s (past 70–80% of intersected 10 s TTL, well before external's 30 s!).
    for _ in 0..95 {
        tr.advance_and_drive(Duration::from_millis(100));
    }
    assert!(
        dest.stats().auth_endpoint.renewed >= 1,
        "DG_RENEW control frames MUST bypass TrafficGate::Drop and renew at min(10s, 30s)!"
    );

    // SessionGuards from BOTH initial and renewed leases MUST still be alive!
    assert_eq!(local_drops.load(Ordering::SeqCst), 0);
    assert_eq!(ext_drops.load(Ordering::SeqCst), 0);

    // Live SessionAuth::changed() observed updated local-precedence claims!
    {
        let obs = observed_claims.lock().unwrap();
        assert!(obs.len() >= 2);
        assert_eq!(
            obs[1],
            (RoleClaim("local-renewed"), ExtOnlyClaim("ext-renewed"))
        );
    }

    // Turn off TrafficGate::Drop and prove session is still alive past original 10 s TTL!
    drop_dg.store(false, Ordering::Release);
    tr.advance_and_drive(Duration::from_secs(2));
    let echo_res = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"post-renew"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"post-renew");
        Ok::<(), CoreError>(())
    });
    assert_eq!(echo_res, Some(Ok(())));

    // Dropping the session releases ALL accumulated SessionGuards (initial + renewed)!
    drop(dg);
    tr.drive_until_idle();
    assert!(local_drops.load(Ordering::SeqCst) >= 2);
    assert!(ext_drops.load(Ordering::SeqCst) >= 2);

    // 4. Stream TrafficGate::Delay paces ST_DATA cleanly while allowing renewal!
    delay_stream.store(true, Ordering::Release);
    let mut st = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo",
            ExplicitPath::direct(3, "st", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let res = tr.spawner.try_block_on(st.write_all(b"paced"));
    assert_eq!(res, Some(Ok(())));
    // Data is delayed by 50 ms on ingress, then echoed and delayed by 50 ms on egress:
    // advance two 60 ms steps so ingress fires first and schedules egress cleanly!
    tr.advance_and_drive(Duration::from_millis(60));
    tr.advance_and_drive(Duration::from_millis(60));
    let mut out = [0u8; 5];
    assert_eq!(tr.spawner.try_block_on(st.read_exact(&mut out)), Some(Ok(())));
    assert_eq!(&out, b"paced");
}

// ---------------------------------------------------------------------------
// 2. TOCTOU Revocation Epochs, PublishGuard Drop, Scoped TransitRevoker Isolation,
//    Authorizer Revocation::Peer vs Host revoke_peer/unrevoke_peer, Revocation::Endpoint
// ---------------------------------------------------------------------------

#[test]
fn toctou_revocation_epochs_publish_guard_transit_revoker_and_peer_revocation_semantics() {
    /// Authorizer that can pause on a manual gate to deterministically trigger TOCTOU races,
    /// AND emits live revocations over a `RevocationSender`.
    struct ControllableAuth {
        pause: AtomicBool,
        gate_tx: Mutex<Option<async_channel::Sender<()>>>,
        gate_rx: Mutex<Option<async_channel::Receiver<()>>>,
        entered: AtomicUsize,
        rev_tx: RevocationSender,
    }

    impl ControllableAuth {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pause: AtomicBool::new(false),
                gate_tx: Mutex::new(None),
                gate_rx: Mutex::new(None),
                entered: AtomicUsize::new(0),
                rev_tx: revocation_channel(64).0,
            })
        }

        fn arm_pause(&self) {
            let (tx, rx) = async_channel::bounded(1);
            *self.gate_tx.lock().unwrap() = Some(tx);
            *self.gate_rx.lock().unwrap() = Some(rx);
            self.pause.store(true, Ordering::Release);
        }

        fn release_pause(&self) {
            self.pause.store(false, Ordering::Release);
            if let Some(tx) = self.gate_tx.lock().unwrap().take() {
                let _ = tx.try_send(());
            }
        }
    }

    impl Authorizer for ControllableAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let rx = if self.pause.load(Ordering::Acquire) {
                self.gate_rx.lock().unwrap().take()
            } else {
                None
            };
            Box::pin(async move {
                if let Some(rx) = rx {
                    let _ = rx.recv().await;
                }
                Ok(Lease::new(Duration::from_secs(60)))
            })
        }

        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            vec![self.rev_tx.subscribe()]
        }
    }

    let tr = TestRuntime::new();
    let dest_auth = ControllableAuth::new();
    let hop_auth = ControllableAuth::new();

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(hop_auth.clone())
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(dest_auth.clone())
        .build();

    let (st_a_b, st_l_b, _) = memory_stream_channel(4_096);
    let (st_a_h0, st_l_h0, _) = memory_stream_channel(4_096);
    let (st_h0_b, st_l_b_hop, _) = memory_stream_channel(4_096);
    let (dg_a_h0, dg_l_h0, _, _, _, _) = dg_pair_channel(1_500);
    let (dg_h0_b, dg_l_b_hop, _, _, _, _) = dg_pair_channel(1_500);

    origin.register_stream_carrier("st_b", st_a_b).unwrap();
    origin.register_stream_carrier("st_h0", st_a_h0).unwrap();
    origin.register_datagram_carrier("dg_h0", dg_a_h0).unwrap();

    let ep_st_guard = dest
        .publish_stream_endpoint("ep", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _ep_dg_guard = dest
        .publish_datagram_endpoint("ep_dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    // Overlapping transits on hop0: Stream prefix "net/", Datagram prefix "net/", and Stream exact "net/exact"!
    let tr_st_prefix = hop0
        .publish_stream_transit_prefix("net/", static_st_transit(st_h0_b.clone(), b"b".to_vec()))
        .unwrap();
    let _tr_dg_prefix = hop0
        .publish_datagram_transit_prefix("net/", static_dg_transit(dg_h0_b.clone(), b"b".to_vec()))
        .unwrap();
    let _tr_st_exact = hop0
        .publish_stream_transit("net/exact", static_st_transit(st_h0_b.clone(), b"b".to_vec()))
        .unwrap();

    let d1 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d1.serve_stream_listener(st_l_b).await;
    }));
    let d2 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d2.serve_stream_listener(st_l_b_hop).await;
    }));
    let d3 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d3.serve_datagram_listener(dg_l_b_hop).await;
    }));
    let h1 = Arc::clone(&hop0);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = h1.serve_stream_listener(st_l_h0).await;
    }));
    let h2 = Arc::clone(&hop0);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = h2.serve_datagram_listener(dg_l_h0).await;
    }));
    tr.drive_until_idle();

    // 1. TOCTOU revocation race: pause dest's Authorizer, emit Revocation::Peer while suspended,
    //    release Authorizer -> MUST fail with Revoked (not admit racing setup)!
    dest_auth.arm_pause();
    let (res_tx, res_rx) = async_channel::bounded(1);
    let o_c = Arc::clone(&origin);
    let dest_pk = dest.public_key();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let r = o_c
            .dial_stream_via(dest_pk, "ep", ExplicitPath::direct(1, "st_b", b"b".to_vec()))
            .await;
        let _ = res_tx.send(r).await;
    }));
    tr.drive_until_idle();
    assert_eq!(dest_auth.entered.load(Ordering::SeqCst), 1);

    // Emit Authorizer Revocation::Peer(origin.public_key()) while authorize() is suspended!
    dest_auth.rev_tx.send(Revocation::Peer(origin.public_key()));
    tr.drive_until_idle();
    dest_auth.release_pause();
    tr.drive_until_idle();

    let toctou_err = res_rx.try_recv().unwrap().unwrap_err();
    assert_eq!(toctou_err, CoreError::Revoked);

    // 2. Authorizer Revocation::Peer MUST NOT permanently veto origin (subsequent dial SUCCEEDS!).
    let mut st = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest_pk,
            "ep",
            ExplicitPath::direct(2, "st_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // Live Authorizer Revocation::Peer revokes the active session with Revoked, STILL without vetoing!
    dest_auth.rev_tx.send(Revocation::Peer(origin.public_key()));
    tr.drive_until_idle();
    let mut buf = [0u8; 8];
    assert_eq!(
        tr.spawner.try_block_on(st.read(&mut buf)),
        Some(Err(CoreError::Revoked))
    );
    assert!(dest.stats().revocations_peer_total >= 2);

    // Next dial STILL succeeds (no permanent local veto from Authorizer::Revocation::Peer)!
    let mut st2 = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest_pk,
            "ep",
            ExplicitPath::direct(3, "st_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // 3. Host `ScopeInstance::revoke_peer` revokes active session AND permanently vetoes until `unrevoke_peer`!
    dest.revoke_peer(origin.public_key());
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(st2.read(&mut buf)),
        Some(Err(CoreError::Revoked))
    );
    let entered_before = dest_auth.entered.load(Ordering::SeqCst);
    let vetoed = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest_pk,
            "ep",
            ExplicitPath::direct(4, "st_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(vetoed, CoreError::Revoked);
    assert_eq!(
        dest_auth.entered.load(Ordering::SeqCst),
        entered_before,
        "local veto MUST block before invoking Authorizer"
    );

    // Unrevoke restores access immediately!
    dest.unrevoke_peer(origin.public_key());
    let mut st3 = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest_pk,
            "ep",
            ExplicitPath::direct(5, "st_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // 4. Authorizer `Revocation::Endpoint` revokes with `Unpublished`!
    dest_auth.rev_tx.send(Revocation::Endpoint("ep".into()));
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(st3.read(&mut buf)),
        Some(Err(CoreError::Unpublished))
    );
    assert!(dest.stats().revocations_endpoint_total >= 1);

    // 5. Scoped `TransitRevoker` isolation across Plane + PublicationId + subtarget!
    let mut p_st_sub_a = ExplicitPath::direct(10, "st_h0", b"h0".to_vec());
    p_st_sub_a.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "net/a".into(),
    }];
    let mut p_st_sub_b = ExplicitPath::direct(11, "st_h0", b"h0".to_vec());
    p_st_sub_b.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "net/b".into(),
    }];
    let mut p_st_exact = ExplicitPath::direct(12, "st_h0", b"h0".to_vec());
    p_st_exact.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "net/exact".into(),
    }];
    let mut p_dg_sub_a = ExplicitPath::direct(13, "dg_h0", b"h0".to_vec());
    p_dg_sub_a.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "net/a".into(),
    }];

    let mut s_a = tr
        .spawner
        .try_block_on(origin.dial_stream_via(dest_pk, "ep", p_st_sub_a))
        .unwrap()
        .unwrap();
    let mut s_b = tr
        .spawner
        .try_block_on(origin.dial_stream_via(dest_pk, "ep", p_st_sub_b))
        .unwrap()
        .unwrap();
    let mut s_exact = tr
        .spawner
        .try_block_on(origin.dial_stream_via(dest_pk, "ep", p_st_exact))
        .unwrap()
        .unwrap();
    let d_a = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest_pk, "ep_dg", 1_200, p_dg_sub_a))
        .unwrap()
        .unwrap();

    // Revoke ONLY subtarget "a" on Stream prefix publication `tr_st_prefix`:
    let revoker = tr_st_prefix.revoker().unwrap();
    revoker.revoke_target("a").unwrap();
    tr.drive_until_idle();

    // `s_a` MUST terminate with HopRejected(0, Revoked)!
    assert_eq!(
        tr.spawner.try_block_on(s_a.read(&mut buf)),
        Some(Err(CoreError::hop_rejected(0, CoreError::Revoked)))
    );

    // `s_b`, `s_exact`, and Datagram `d_a` MUST ALL remain completely alive!
    let survive = tr.spawner.try_block_on(async {
        s_b.write_all(b"sb").await?;
        let mut o = [0u8; 2];
        s_b.read_exact(&mut o).await?;
        assert_eq!(&o, b"sb");

        s_exact.write_all(b"ex").await?;
        s_exact.read_exact(&mut o).await?;
        assert_eq!(&o, b"ex");

        d_a.send(PacketBuf::from_payload(b"dg-a"))?;
        assert_eq!(d_a.recv().await?.payload(), b"dg-a");
        Ok::<(), CoreError>(())
    });
    assert_eq!(survive, Some(Ok(())));

    // 6. Dropping `PublishGuard` (`ep_st_guard`) terminates active endpoint sessions with `Unpublished`!
    drop(ep_st_guard);
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(s_b.read(&mut buf)),
        Some(Err(CoreError::Unpublished))
    );
    assert_eq!(
        tr.spawner.try_block_on(s_exact.read(&mut buf)),
        Some(Err(CoreError::Unpublished))
    );
}

// ---------------------------------------------------------------------------
// 3. Revocation Broadcast Lag Fail-Closed Invalidates All Active Leases
// ---------------------------------------------------------------------------

#[test]
fn revocation_broadcast_lag_fail_closed_invalidates_all_active_leases() {
    struct LagAuth {
        rev_tx: RevocationSender,
    }
    impl Authorizer for LagAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            vec![self.rev_tx.subscribe()]
        }
    }

    let tr = TestRuntime::new();
    let (rev_tx, _rx) = revocation_channel(8); // small capacity = 8 to force deterministic lag!
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(LagAuth {
            rev_tx: rev_tx.clone(),
        }))
        .build();

    let (st_c, st_l, _) = memory_stream_channel(4_096);
    let (dg_c, dg_l, _, _, _, _) = dg_pair_channel(1_500);
    origin.register_stream_carrier("st", st_c).unwrap();
    origin.register_datagram_carrier("dg", dg_c).unwrap();

    let _g1 = dest
        .publish_stream_endpoint("st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g2 = dest
        .publish_datagram_endpoint("dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    let d1 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d1.serve_stream_listener(st_l).await;
    }));
    let d2 = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d2.serve_datagram_listener(dg_l).await;
    }));
    tr.drive_until_idle();

    let mut st = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "st",
            ExplicitPath::direct(1, "st", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "dg",
            1_200,
            ExplicitPath::direct(2, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // Overflow broadcast buffer (capacity 8) with 25 revocations for an unrelated peer BEFORE driving!
    let unrelated = PublicKey::from_bytes([0xEE; 32]);
    for _ in 0..25 {
        rev_tx.send(Revocation::Peer(unrelated));
    }
    tr.drive_until_idle();

    // Fail-closed: BOTH active sessions invalidated with Revoked + lag metric incremented!
    let mut buf = [0u8; 8];
    assert_eq!(
        tr.spawner.try_block_on(st.read(&mut buf)),
        Some(Err(CoreError::Revoked))
    );
    assert_eq!(
        tr.spawner.try_block_on(dg.recv()),
        Some(Err(CoreError::Revoked))
    );
    assert!(dest.stats().revocation_lag_invalidations_total >= 1);
}

// ---------------------------------------------------------------------------
// 4. Multi-Scope Node: Clock Check, O(1) ScopeKid Demux, Link Deduplication,
//    Atomic Port Adoption & Rollback, Unmount, and close_admission
// ---------------------------------------------------------------------------

#[test]
fn node_multiscope_clock_check_o1_demux_datagram_dedup_port_adoption_and_unmount() {
    let tr = TestRuntime::new();
    let other_tr = TestRuntime::new();

    let kp_a = ScopeKeypair::generate();
    let kp_a_dup = ScopeKeypair::from_secret_hex(kp_a.to_secret_hex().as_str()).unwrap();
    let scope_a = confluence_core::testing::test_scope_builder(kp_a, tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_a_dup = confluence_core::testing::test_scope_builder(kp_a_dup, tr.runtime.clone()).build();
    let scope_b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_bad_clock = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), other_tr.runtime.clone())
        .build();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();

    let node = Node::builder(tr.runtime.clone())
        .with_limits(NodeLimits {
            max_pending: 32,
            max_datagram_ports: 2,
        })
        .build();

    // 1. Mismatched Clock rejected with InvalidParameter!
    assert_eq!(
        node.add_scope(scope_bad_clock).unwrap_err(),
        CoreError::InvalidParameter
    );

    // 2. Mount scope_a & scope_b; reject duplicate PK or already-mounted scope with AlreadyPublished!
    node.add_scope(Arc::clone(&scope_a)).unwrap();
    assert_eq!(
        node.add_scope(Arc::clone(&scope_a)).unwrap_err(),
        CoreError::AlreadyPublished
    );
    assert_eq!(
        node.add_scope(scope_a_dup).unwrap_err(),
        CoreError::AlreadyPublished
    );
    node.add_scope(Arc::clone(&scope_b)).unwrap();
    assert_eq!(node.stats().mounted_scopes, 2);

    // 3. O(1) ScopeKid demux over shared Stream listener AND deduplicated shared DatagramLink!
    let (st_c, st_l, _) = memory_stream_channel(4_096);
    let (dg_c, _dg_l, _dg_a, dg_b, _, _) = dg_pair_channel(1_500);
    origin.register_stream_carrier("st", st_c).unwrap();
    origin.register_datagram_carrier("dg", dg_c).unwrap();

    let _ga_st = scope_a
        .publish_stream_endpoint("echo", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _gb_st = scope_b
        .publish_stream_endpoint("echo", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _ga_dg = scope_a
        .publish_datagram_endpoint("dg_echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    let _gb_dg = scope_b
        .publish_datagram_endpoint("dg_echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    let n_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = n_srv.serve_stream_listener(st_l).await;
    }));
    // Attach the SAME `Arc<MemoryDatagramLink>` across BOTH mounted scopes + Node ->
    // deduplicated into ONE DatagramPort / SlabTable!
    let _ing1 = scope_a.attach_datagram(Arc::clone(&dg_b)).unwrap();
    let _ing2 = scope_b.attach_datagram(Arc::clone(&dg_b)).unwrap();
    let _ing3 = node.attach_datagram(Arc::clone(&dg_b)).unwrap();
    assert_eq!(node.stats().active_datagram_ports, 1);
    tr.drive_until_idle();

    let demux_ok = tr.spawner.try_block_on(async {
        // Stream to scope_a AND scope_b over ONE shared listener!
        let mut sa = origin
            .dial_stream_via(
                scope_a.public_key(),
                "echo",
                ExplicitPath::direct(1, "st", b"n".to_vec()),
            )
            .await?;
        let mut sb = origin
            .dial_stream_via(
                scope_b.public_key(),
                "echo",
                ExplicitPath::direct(2, "st", b"n".to_vec()),
            )
            .await?;
        sa.write_all(b"A").await?;
        sb.write_all(b"B").await?;
        let mut out = [0u8; 1];
        sa.read_exact(&mut out).await?;
        assert_eq!(&out, b"A");
        sb.read_exact(&mut out).await?;
        assert_eq!(&out, b"B");

        // Datagram to scope_a AND scope_b multiplexed over ONE deduplicated DatagramPort!
        let dga = origin
            .dial_datagram_via(
                scope_a.public_key(),
                "dg_echo",
                1_200,
                ExplicitPath::direct(3, "dg", b"n".to_vec()),
            )
            .await?;
        let dgb = origin
            .dial_datagram_via(
                scope_b.public_key(),
                "dg_echo",
                1_200,
                ExplicitPath::direct(4, "dg", b"n".to_vec()),
            )
            .await?;
        dga.send(PacketBuf::from_payload(b"dg-A"))?;
        dgb.send(PacketBuf::from_payload(b"dg-B"))?;
        assert_eq!(dga.recv().await?.payload(), b"dg-A");
        assert_eq!(dgb.recv().await?.payload(), b"dg-B");
        Ok::<(), CoreError>(())
    });
    assert_eq!(demux_ok, Some(Ok(())));
    assert_eq!(node.stats().active_datagram_ports, 1);

    // 4. Atomic live port adoption on `add_scope` + failure rollback (AlreadyPublished & Busy)!
    let scope_conflict = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    // Attach the SAME `dg_b` (same LinkId already owned by `node`) to standalone `scope_conflict`.
    let _c_ing = scope_conflict.attach_datagram(Arc::clone(&dg_b)).unwrap();
    assert_eq!(
        node.add_scope(Arc::clone(&scope_conflict)).unwrap_err(),
        CoreError::AlreadyPublished
    );
    assert_eq!(node.stats().mounted_scopes, 2);

    // Capacity rollback: node has max_datagram_ports = 2 (1 used, 1 free).
    // Attach 2 standalone ports to `scope_too_many` -> adoption MUST fail atomically with Busy!
    let scope_too_many = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let p_x1 = MemoryDatagramPair::pair(1_400);
    let p_x2 = MemoryDatagramPair::pair(1_400);
    let _ix1 = scope_too_many.attach_datagram(p_x1.b).unwrap();
    let _ix2 = scope_too_many.attach_datagram(p_x2.b).unwrap();
    assert_eq!(
        node.add_scope(Arc::clone(&scope_too_many)).unwrap_err(),
        CoreError::Busy
    );
    assert_eq!(node.stats().active_datagram_ports, 1);
    assert_eq!(scope_too_many.stats().active_datagram_ports, 2);

    // Successful adoption of 1 live standalone port into the 1 remaining node slot!
    let scope_c = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let (dg_c_car, _dg_c_l, _dg_c_a, dg_c_b, _, _) = dg_pair_channel(1_500);
    origin.register_datagram_carrier("dg_c", dg_c_car).unwrap();
    let _gc_dg = scope_c
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    let _ic = scope_c.attach_datagram(dg_c_b).unwrap();
    assert_eq!(scope_c.stats().active_datagram_ports, 1);

    node.add_scope(Arc::clone(&scope_c)).unwrap();
    assert_eq!(node.stats().mounted_scopes, 3);
    assert_eq!(node.stats().active_datagram_ports, 2);

    // Adopted port continues accepting setups for `scope_c`!
    let adopted_ok = tr.spawner.try_block_on(async {
        let dgc = origin
            .dial_datagram_via(
                scope_c.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(5, "dg_c", b"c".to_vec()),
            )
            .await?;
        dgc.send(PacketBuf::from_payload(b"adopted"))?;
        assert_eq!(dgc.recv().await?.payload(), b"adopted");
        Ok::<(), CoreError>(())
    });
    assert_eq!(adopted_ok, Some(Ok(())));

    // 5. `remove_scope` removes `scope_c` from node demux AND adopted ports!
    let removed = node.remove_scope(scope_c.scope_kid());
    assert!(removed.is_some());
    assert_eq!(node.stats().mounted_scopes, 2);

    // 6. `Node::close_admission()` rejects new Stream/Datagram attachments with `Closed`!
    node.close_admission();
    let p_closed_st = MemoryStreamPair::pair(4_096);
    assert_eq!(node.accept_stream(p_closed_st.b).unwrap_err(), CoreError::Closed);
    let p_closed_dg = MemoryDatagramPair::pair(1_400);
    assert_eq!(
        node.attach_datagram(p_closed_dg.b).unwrap_err(),
        CoreError::Closed
    );
}

// ---------------------------------------------------------------------------
// 5. Pure Outer-Crate Public API Integration Test: 12 B Framed DatagramCarrier Wrapper
//    (`with_overhead(12)` + `Arc<L>`), Custom Claims `Authorizer` + `IntersectAuthorizer` & `Node`
// ---------------------------------------------------------------------------

#[test]
fn outer_crate_pure_public_api_framed_carrier_custom_authorizer_and_multiscope_node() {
    const FRAME_HDR_LEN: usize = 12;
    const MAGIC: [u8; 12] = *b"OUTERFRAME12";

    /// Outer-crate vertical framing wrapper adding a 12-byte wire header and subtracting
    /// 12 bytes from live `ChannelCaps` / `MtuWatch` via `with_overhead(12)`!
    struct FramedDatagramLink<L: DatagramLink> {
        inner: L,
        id: LinkId,
    }

    impl<L: DatagramLink> DatagramLink for FramedDatagramLink<L> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps().with_overhead(FRAME_HDR_LEN as u16)
        }

        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }

        fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
            if let Err(err) = packet.prepend_header(&MAGIC) {
                return Err(TrySendError::new(err, packet));
            }
            self.inner.try_send(packet).map_err(|mut err| {
                let _ = err.packet.strip_header(FRAME_HDR_LEN);
                if let CoreError::MtuTooSmall(m) = err.error {
                    err.error = CoreError::MtuTooSmall(m.saturating_sub(FRAME_HDR_LEN as u16));
                }
                err
            })
        }

        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            match self.inner.poll_recv(cx) {
                Poll::Ready(Ok(mut pkt)) => {
                    if pkt.len() < FRAME_HDR_LEN || pkt.strip_header(FRAME_HDR_LEN)? != MAGIC {
                        return Poll::Ready(Err(CoreError::Malformed));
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
            self.id
        }
    }

    struct FramedCarrier<L: DatagramLink>(Arc<FramedDatagramLink<L>>);
    impl<L: DatagramLink> DatagramCarrier for FramedCarrier<L> {
        type Link = Arc<FramedDatagramLink<L>>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TenantId(&'static str);

    struct TenantAuth(&'static str);
    impl Authorizer for TenantAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let tenant = TenantId(self.0);
            Box::pin(async move { Ok(Lease::new(Duration::from_secs(60)).with_context(tenant)) })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(IntersectAuthorizer::new(
            Arc::new(TenantAuth("tenant-alpha")),
            Arc::new(AllowAll(Duration::from_secs(120))),
        )))
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    // Base link MTU = 1500 -> FramedDatagramLink effective MTU = 1488!
    let pair = MemoryDatagramPair::pair(1_500);
    let framed_a = Arc::new(FramedDatagramLink {
        inner: pair.a,
        id: LinkId::allocate(),
    });
    let framed_b = Arc::new(FramedDatagramLink {
        inner: pair.b,
        id: LinkId::allocate(),
    });

    origin
        .register_datagram_carrier("framed", FramedCarrier(framed_a))
        .unwrap();
    let _ing = node.attach_datagram(framed_b).unwrap();

    let seen_tenant = Arc::new(Mutex::new(None::<TenantId>));
    struct TenantEcho {
        rt: TestRuntime,
        seen: Arc<Mutex<Option<TenantId>>>,
    }
    impl DatagramEndpointHandler for TenantEcho {
        fn open(
            &self,
            auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let t = auth.context::<TenantId>().map(|v| (*v).clone());
            *self.seen.lock().unwrap() = t;
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let p = MemoryDatagramPair::pair(65_535);
                let b = p.b;
                spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = b.recv().await {
                        if b.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(p.a as Arc<dyn DatagramLink>)
            })
        }
    }

    let _ep = dest
        .publish_datagram_endpoint(
            "svc",
            1_200,
            Arc::new(TenantEcho {
                rt: tr.clone(),
                seen: Arc::clone(&seen_tenant),
            }),
        )
        .unwrap();
    tr.drive_until_idle();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "svc",
            1_200,
            ExplicitPath::direct(1, "framed", b"n".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // Vertical 12 B framing overhead accurately reflected in negotiated MTU & max_payload!
    assert_eq!(dg.mtu(), 1_488);
    assert_eq!(dg.max_payload(), 1_488 - DG_OVERHEAD);
    assert_eq!(*seen_tenant.lock().unwrap(), Some(TenantId("tenant-alpha")));

    // Live underlay MTU drop (1500 -> 1400) propagates automatically through with_overhead(12) -> 1388!
    pair.a_faults.set_mtu(1_400);
    tr.drive_until_idle();
    assert_eq!(dg.mtu(), 1_388);
    assert_eq!(dg.max_payload(), 1_388 - DG_OVERHEAD);

    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"framed-outer-api"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"framed-outer-api");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));
}


// ---------------------------------------------------------------------------
// Regression Tests for Codex Round 1 (DG-02, DG-03, DG-04, DG-05, DG-06)
// ---------------------------------------------------------------------------

#[test]
fn regression_dg02_dg03_concurrent_node_mount_rollback_and_attach_race() {
    use std::sync::Barrier;
    use std::thread;

    // Part A (DG-02): Two Nodes concurrently calling `add_scope` on the SAME `ScopeInstance`
    // across OS threads MUST allow AT MOST ONE winner and reject the other with `AlreadyPublished`!
    for _ in 0..32 {
        let tr = TestRuntime::new();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let node1 = Node::builder(tr.runtime.clone()).build();
        let node2 = Node::builder(tr.runtime.clone()).build();
        let barrier = Arc::new(Barrier::new(2));

        let b1 = Arc::clone(&barrier);
        let n1 = Arc::clone(&node1);
        let s1 = Arc::clone(&scope);
        let t1 = thread::spawn(move || {
            b1.wait();
            n1.add_scope(s1)
        });

        let b2 = Arc::clone(&barrier);
        let n2 = Arc::clone(&node2);
        let s2 = Arc::clone(&scope);
        let t2 = thread::spawn(move || {
            b2.wait();
            n2.add_scope(s2)
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        match (r1, r2) {
            (Ok(()), Err(CoreError::AlreadyPublished)) => {
                assert_eq!(node1.stats().mounted_scopes, 1);
                assert_eq!(node2.stats().mounted_scopes, 0);
            }
            (Err(CoreError::AlreadyPublished), Ok(())) => {
                assert_eq!(node1.stats().mounted_scopes, 0);
                assert_eq!(node2.stats().mounted_scopes, 1);
            }
            other => panic!("DG-02: expected exactly one winner and one AlreadyPublished, got {:?}", other),
        }
    }

    // Part B (DG-02 rollback): Failed port adoption (`Busy`) MUST release the atomic Node claim
    // so the scope can immediately be mounted onto another Node!
    {
        let tr = TestRuntime::new();
        let node_full = Node::builder(tr.runtime.clone())
            .with_limits(NodeLimits {
                max_pending: 16,
                max_datagram_ports: 1,
            })
            .build();
        let node_ok = Node::builder(tr.runtime.clone()).build();

        let p_fill = MemoryDatagramPair::pair(1_400);
        let _i_fill = node_full.attach_datagram(p_fill.b).unwrap();

        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let p_s = MemoryDatagramPair::pair(1_400);
        let _i_s = scope.attach_datagram(p_s.b).unwrap();

        assert_eq!(
            node_full.add_scope(Arc::clone(&scope)).unwrap_err(),
            CoreError::Busy
        );
        // Claim was rolled back cleanly -> mounting on `node_ok` MUST succeed!
        node_ok.add_scope(Arc::clone(&scope)).unwrap();
        assert_eq!(node_ok.stats().mounted_scopes, 1);
        assert_eq!(node_ok.stats().active_datagram_ports, 1);
        assert_eq!(scope.stats().active_datagram_ports, 0);
    }

    // Part C (DG-03): Concurrent `scope.attach_datagram(link)` racing `node.add_scope(scope)`
    // and `node.remove_scope(kid)` MUST NEVER leave an orphan standalone port while mounted,
    // NEVER spawn duplicate pumps for the same LinkId, and NEVER reinsert an unmounted ScopeKid!
    for _ in 0..24 {
        let tr = TestRuntime::new();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let node = Node::builder(tr.runtime.clone()).build();
        let pair = MemoryDatagramPair::pair(1_500);
        let link = Arc::clone(&pair.b);
        let barrier = Arc::new(Barrier::new(2));

        let b1 = Arc::clone(&barrier);
        let s1 = Arc::clone(&scope);
        let l1 = Arc::clone(&link);
        let t_attach = thread::spawn(move || {
            b1.wait();
            s1.attach_datagram(l1)
        });

        let b2 = Arc::clone(&barrier);
        let n2 = Arc::clone(&node);
        let s2 = Arc::clone(&scope);
        let t_mount = thread::spawn(move || {
            b2.wait();
            n2.add_scope(s2)
        });

        let attach_res = t_attach.join().unwrap();
        let mount_res = t_mount.join().unwrap();
        assert!(attach_res.is_ok());
        assert!(mount_res.is_ok());

        // Regardless of ordering, the scope is now mounted, so ALL ports MUST live in `node`
        // (ZERO orphan standalone ports!), and attaching the same link on `node` deduplicates to 1!
        assert_eq!(
            scope.stats().active_datagram_ports,
            0,
            "DG-03: attach_datagram racing add_scope MUST NOT leave orphan standalone port"
        );
        let _ing_node = node.attach_datagram(Arc::clone(&link)).unwrap();
        assert_eq!(node.stats().active_datagram_ports, 1);

        // Now race `scope.attach_datagram(link2)` against `node.remove_scope(scope.scope_kid())`!
        let pair2 = MemoryDatagramPair::pair(1_500);
        let link2 = Arc::clone(&pair2.b);
        let barrier2 = Arc::new(Barrier::new(2));

        let b3 = Arc::clone(&barrier2);
        let s3 = Arc::clone(&scope);
        let l3 = Arc::clone(&link2);
        let t_attach2 = thread::spawn(move || {
            b3.wait();
            s3.attach_datagram(l3)
        });

        let b4 = Arc::clone(&barrier2);
        let n4 = Arc::clone(&node);
        let kid = scope.scope_kid();
        let t_unmount = thread::spawn(move || {
            b4.wait();
            n4.remove_scope(kid)
        });

        let _ = t_attach2.join().unwrap().unwrap();
        assert!(t_unmount.join().unwrap().is_some());
        tr.drive_until_idle();

        // After unmount:
        // - If attach2 landed BEFORE unmount, detach_scope removed scope.kid and retired unowned link2!
        //   So node has ONLY `link` (node_wide = true, active_datagram_ports == 1) and scope has 0.
        // - If attach2 landed AFTER unmount, it landed cleanly in `scope`'s standalone registry!
        //   So node STILL has ONLY `link` (active_datagram_ports == 1) and scope has 1.
        // In NEITHER case can `node` ever retain `link2` or `scope.kid`!
        assert_eq!(
            node.stats().active_datagram_ports,
            1,
            "DG-03: attach_datagram racing remove_scope MUST NEVER strand unmounted scope link in Node"
        );
    }
}

#[test]
fn regression_dg04_dying_port_during_adoption_never_blocks_link_id() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let node = Node::builder(tr.runtime.clone())
        .with_limits(NodeLimits {
            max_pending: 16,
            max_datagram_ports: 1,
        })
        .build();

    let shared_id = LinkId::allocate();

    struct FixedIdLink {
        inner: Arc<MemoryDatagramLink>,
        id: LinkId,
    }
    impl DatagramLink for FixedIdLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            self.inner.try_send(packet)
        }
        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            self.inner.poll_recv(cx)
        }
        fn source_tag(&self) -> [u8; 16] {
            self.inner.source_tag()
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    // Attach link #1 with `shared_id` to standalone `scope`, fail its carrier pipe, then adopt into `node`!
    let dead_pair = MemoryDatagramPair::pair(1_500);
    let ing_dead = scope
        .attach_datagram(FixedIdLink {
            inner: Arc::clone(&dead_pair.b),
            id: shared_id,
        })
        .unwrap();
    tr.drive_until_idle();

    // Inject fatal failure BEFORE mounting (pump wakes and exits cleanly during/before adoption).
    dead_pair
        .a_faults
        .inject_fatal_error(CoreError::Carrier("dead link".into()));
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(ing_dead.closed()),
        Some(CoreError::Carrier("dead link".into()))
    );

    node.add_scope(Arc::clone(&scope)).unwrap();
    assert_eq!(node.stats().active_datagram_ports, 0);

    // Now attach a live link #2 with the EXACT SAME `shared_id` on `node` and verify traffic works!
    let live_pair = MemoryDatagramPair::pair(1_500);
    let _ep = scope
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    origin
        .register_datagram_carrier("mem", SharedDgCarrier(Arc::clone(&live_pair.a)))
        .unwrap();
    let _ing_live = node
        .attach_datagram(FixedIdLink {
            inner: Arc::clone(&live_pair.b),
            id: shared_id,
        })
        .unwrap();
    assert_eq!(node.stats().active_datagram_ports, 1);
    tr.drive_until_idle();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            scope.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"dg04-alive"))?;
        assert_eq!(dg.recv().await?.payload(), b"dg04-alive");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));

    // Part B: Race pump termination directly against `node.add_scope()` across OS threads so
    // `adopt_from` and `run_pump` teardown interleave under contention — `shared_id` MUST NEVER
    // be stranded in `node`!
    for _ in 0..24 {
        let tr_r = TestRuntime::new();
        let sc = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr_r.runtime.clone()).build();
        let nd = Node::builder(tr_r.runtime.clone())
            .with_limits(NodeLimits {
                max_pending: 8,
                max_datagram_ports: 1,
            })
            .build();
        let link_id = LinkId::allocate();
        let p_dead = MemoryDatagramPair::pair(1_500);
        let ing = sc
            .attach_datagram(FixedIdLink {
                inner: Arc::clone(&p_dead.b),
                id: link_id,
            })
            .unwrap();
        tr_r.drive_until_idle();
        p_dead
            .a_faults
            .inject_fatal_error(CoreError::Carrier("mid-adopt fail".into()));

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let sp = Arc::clone(&tr_r.spawner);
        let t_pump = std::thread::spawn(move || {
            b1.wait();
            sp.drive_until_idle();
        });
        let b2 = Arc::clone(&barrier);
        let nd_c = Arc::clone(&nd);
        let sc_c = Arc::clone(&sc);
        let t_adopt = std::thread::spawn(move || {
            b2.wait();
            nd_c.add_scope(sc_c).unwrap();
        });
        t_pump.join().unwrap();
        t_adopt.join().unwrap();
        tr_r.drive_until_idle();

        assert_eq!(
            tr_r.spawner.try_block_on(ing.closed()),
            Some(CoreError::Carrier("mid-adopt fail".into()))
        );
        assert_eq!(
            nd.stats().active_datagram_ports,
            0,
            "DG-04: port dying mid-adoption MUST NOT leave stale entry or leak permit"
        );
        // Reattaching the exact same `LinkId` on the 1-port Node MUST succeed!
        let p_live = MemoryDatagramPair::pair(1_500);
        let _ing2 = nd
            .attach_datagram(FixedIdLink {
                inner: Arc::clone(&p_live.b),
                id: link_id,
            })
            .expect("DG-04: LinkId MUST NOT be permanently blocked after mid-adoption death");
        assert_eq!(nd.stats().active_datagram_ports, 1);
    }
}

#[test]
fn regression_dg05_drop_standalone_scope_and_node_stops_pumps_and_releases_scopes() {
    /// DatagramLink wrapper that stays pending in `poll_recv` forever and increments `drops`
    /// when dropped — proving the background inbound pump exited rather than leaking!
    struct DropCountingLink {
        id: LinkId,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for DropCountingLink {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl DatagramLink for DropCountingLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1_500, false)
        }
        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Ok(()))
        }
        fn try_send(&self, _packet: PacketBuf) -> Result<(), TrySendError> {
            Ok(())
        }
        fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            Poll::Pending
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    // Part A: Dropping final standalone `Arc<ScopeInstance>` stops its inbound pump cleanly!
    {
        let tr = TestRuntime::new();
        let link_drops = Arc::new(AtomicUsize::new(0));
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let ingress = scope
            .attach_datagram(DropCountingLink {
                id: LinkId::allocate(),
                drops: Arc::clone(&link_drops),
            })
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(link_drops.load(Ordering::SeqCst), 0);

        drop(scope);
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(ingress.closed()),
            Some(CoreError::Closed),
            "DG-05: dropping standalone ScopeInstance MUST close inbound ports"
        );
        assert_eq!(
            link_drops.load(Ordering::SeqCst),
            1,
            "DG-05: standalone inbound pump MUST exit and drop its DatagramLink"
        );
    }

    // Part B: Dropping `Node` stops all node-wide & adopted pumps AND restores retained scopes
    // to unmounted standalone state so they can mount onto a replacement `Node`!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let _ep = scope
            .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
            .unwrap();

        let node1 = Node::builder(tr.runtime.clone()).build();
        let link_drops = Arc::new(AtomicUsize::new(0));

        // Attach one standalone link (adopted on add_scope) and one node-wide link!
        let ing_adopted = scope
            .attach_datagram(DropCountingLink {
                id: LinkId::allocate(),
                drops: Arc::clone(&link_drops),
            })
            .unwrap();
        node1.add_scope(Arc::clone(&scope)).unwrap();
        let ing_node_wide = node1
            .attach_datagram(DropCountingLink {
                id: LinkId::allocate(),
                drops: Arc::clone(&link_drops),
            })
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(link_drops.load(Ordering::SeqCst), 0);

        // Drop `node1` while retaining `scope`!
        drop(node1);
        tr.drive_until_idle();

        assert_eq!(
            tr.spawner.try_block_on(ing_adopted.closed()),
            Some(CoreError::Closed)
        );
        assert_eq!(
            tr.spawner.try_block_on(ing_node_wide.closed()),
            Some(CoreError::Closed)
        );
        assert_eq!(
            link_drops.load(Ordering::SeqCst),
            2,
            "DG-05: dropping Node MUST stop ALL inbound pumps (adopted + node-wide)"
        );

        // Retained `scope` MUST now be cleanly unmounted and mountable on a replacement `Node2`!
        let node2 = Node::builder(tr.runtime.clone()).build();
        node2
            .add_scope(Arc::clone(&scope))
            .expect("DG-05: retained scope MUST join replacement Node after previous Node drops");
        assert_eq!(node2.stats().mounted_scopes, 1);

        let (dg_c, _dg_l, _a, dg_b, _, _) = dg_pair_channel(1_500);
        origin.register_datagram_carrier("dg", dg_c).unwrap();
        let _ing2 = node2.attach_datagram(dg_b).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                scope.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(1, "dg", b"n2".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let ok = tr.spawner.try_block_on(async {
            dg.send(PacketBuf::from_payload(b"dg05-node2"))?;
            assert_eq!(dg.recv().await?.payload(), b"dg05-node2");
            Ok::<(), CoreError>(())
        });
        assert_eq!(ok, Some(Ok(())));
    }
}

#[test]
fn regression_dg06_unmounting_last_attached_scope_frees_node_port_capacity() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let _ep = scope
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    // Node with strict 1-port capacity!
    let node = Node::builder(tr.runtime.clone())
        .with_limits(NodeLimits {
            max_pending: 16,
            max_datagram_ports: 1,
        })
        .build();

    // Part A: Idle adopted port (even while caller retains `DatagramIngress` handle!) MUST retire
    // immediately on `remove_scope` and free the single port slot without returning `Busy`!
    let p1 = MemoryDatagramPair::pair(1_500);
    let ing1 = scope.attach_datagram(Arc::clone(&p1.b)).unwrap();
    node.add_scope(Arc::clone(&scope)).unwrap();
    assert_eq!(node.stats().active_datagram_ports, 1);

    let removed = node.remove_scope(scope.scope_kid());
    assert!(removed.is_some());
    assert_eq!(
        node.stats().active_datagram_ports,
        0,
        "DG-06: unmounting last attached scope MUST immediately retire unowned idle port"
    );

    // Even BEFORE driving executor (and while `ing1` is still alive), a new link MUST succeed!
    let p2 = MemoryDatagramPair::pair(1_500);
    let _ing2 = node
        .attach_datagram(Arc::clone(&p2.b))
        .expect("DG-06: 1-port Node MUST NOT return Busy after unmounting last attached scope");
    assert_eq!(node.stats().active_datagram_ports, 1);

    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(ing1.closed()),
        Some(CoreError::Closed)
    );

    // Part B: Adopted port with an ACTIVE circuit stays alive through `remove_scope`, then retires
    // automatically once the last circuit drops, freeing capacity for a replacement link!
    drop(node);
    tr.drive_until_idle();

    let node_b = Node::builder(tr.runtime.clone())
        .with_limits(NodeLimits {
            max_pending: 16,
            max_datagram_ports: 1,
        })
        .build();
    let (dg_c, _l, _a, dg_b, _, _) = dg_pair_channel(1_500);
    origin.register_datagram_carrier("dg", dg_c).unwrap();
    let ing_active = scope.attach_datagram(dg_b).unwrap();
    node_b.add_scope(Arc::clone(&scope)).unwrap();
    tr.drive_until_idle();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            scope.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(1, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(node_b.stats().active_datagram_ports, 1);

    // Unmount while circuit is still active: port remains open for the active circuit!
    assert!(node_b.remove_scope(scope.scope_kid()).is_some());
    assert_eq!(node_b.stats().active_datagram_ports, 1);

    // Active circuit continues working cleanly until dropped, then port retires and frees capacity!
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"dg06-in-flight"))?;
        assert_eq!(dg.recv().await?.payload(), b"dg06-in-flight");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));

    drop(dg);
    tr.drive_until_idle();
    assert_eq!(
        node_b.stats().active_datagram_ports,
        0,
        "DG-06: unowned port MUST retire once its last circuit releases"
    );
    assert_eq!(
        tr.spawner.try_block_on(ing_active.closed()),
        Some(CoreError::Closed)
    );

    let p3 = MemoryDatagramPair::pair(1_500);
    let _ing3 = node_b
        .attach_datagram(p3.b)
        .expect("DG-06: freed port slot MUST accept new link");
    assert_eq!(node_b.stats().active_datagram_ports, 1);
}

// ===========================================================================
// Codex Round 2 Regression Test (`R2-DG-02`)
// ===========================================================================

/// R2-DG-02: Unmounting a scope via `Node::remove_scope` (or dropping `Node`) while a live
/// `DatagramPort` for `LinkId` remains alive (due to `node_wide`, another mounted scope, or
/// an active circuit's `Binding`) MUST NEVER allow a second receive pump or second `SlabTable`
/// to be spawned for that `LinkId`. Once the live port retires, reattaching MUST succeed cleanly.
#[test]
fn regression_r2_dg02_unmount_prevents_duplicate_receive_pumps_for_same_link_id() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope_a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let _ea = scope_a
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    let _eb = scope_b
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    // Part A: Node-wide port kept alive across `remove_scope`!
    let (dg_c1, _l1, _a1, dg_b1, _, _) = dg_pair_channel(1_500);
    origin.register_datagram_carrier("dg1", dg_c1).unwrap();

    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&scope_a)).unwrap();
    node.add_scope(Arc::clone(&scope_b)).unwrap();
    let _node_ing = node.attach_datagram(Arc::clone(&dg_b1)).unwrap();
    tr.drive_until_idle();

    // Unmount `scope_a` while `node` still owns `dg_b1` node-wide!
    assert!(node.remove_scope(scope_a.scope_kid()).is_some());

    // Immediately attempting to reattach the SAME `LinkId` on standalone `scope_a` MUST fail with
    // `CoreError::Busy` instead of spawning a competing second receive pump!
    assert_eq!(
        scope_a.attach_datagram(Arc::clone(&dg_b1)).err(),
        Some(CoreError::Busy),
        "R2-DG-02: removed scope MUST NOT spawn a second receive pump while Node still holds live LinkId"
    );
    assert_eq!(scope_a.stats().active_datagram_ports, 0);

    // Verify `node`'s single receive pump continues serving `scope_b` with zero stolen packets!
    let ok_b = tr.spawner.try_block_on(async {
        let dg = origin
            .dial_datagram_via(
                scope_b.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(201, "dg1", b"b".to_vec()),
            )
            .await?;
        for i in 0..8u8 {
            dg.send(PacketBuf::from_payload(&[0xB0 + i; 16]))?;
            assert_eq!(dg.recv().await?.payload(), &[0xB0 + i; 16]);
        }
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok_b, Some(Ok(())));

    // Dropping `node` retires `dg_b1`; NOW standalone `scope_a` MUST reattach `dg_b1` cleanly!
    drop(node);
    tr.drive_until_idle();
    let _standalone_ing = scope_a
        .attach_datagram(Arc::clone(&dg_b1))
        .expect("R2-DG-02: reattach MUST succeed once prior Node port retires");
    assert_eq!(scope_a.stats().active_datagram_ports, 1);

    let ok_a = tr.spawner.try_block_on(async {
        let dg = origin
            .dial_datagram_via(
                scope_a.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(202, "dg1", b"b".to_vec()),
            )
            .await?;
        dg.send(PacketBuf::from_payload(b"post-retire-ok"))?;
        assert_eq!(dg.recv().await?.payload(), b"post-retire-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok_a, Some(Ok(())));
    drop(scope_a);
    tr.drive_until_idle();

    // Part B: Adopted port kept alive strictly by an active circuit (`outbound_refs > 0`) across
    // BOTH `Node::remove_scope` AND `Node::drop`!
    let scope_c = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let _ec = scope_c
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    let (dg_c2, _l2, _a2, dg_b2, _, _) = dg_pair_channel(1_500);
    origin.register_datagram_carrier("dg2", dg_c2).unwrap();

    let node_b = Node::builder(tr.runtime.clone()).build();
    let _ic = scope_c.attach_datagram(Arc::clone(&dg_b2)).unwrap();
    node_b.add_scope(Arc::clone(&scope_c)).unwrap();
    tr.drive_until_idle();

    let active_dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            scope_c.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(203, "dg2", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // Unmount `scope_c` while `active_dg` keeps the port alive on `node_b`!
    assert!(node_b.remove_scope(scope_c.scope_kid()).is_some());
    assert_eq!(
        scope_c.attach_datagram(Arc::clone(&dg_b2)).err(),
        Some(CoreError::Busy),
        "R2-DG-02: MUST reject reattach while active circuit keeps port alive in Node"
    );

    // Even after dropping `node_b` while `active_dg` is STILL live (`outbound_refs > 0`),
    // reattaching `dg_b2` MUST STILL be rejected until `active_dg` closes and the pump retires!
    drop(node_b);
    tr.drive_until_idle();
    assert_eq!(
        scope_c.attach_datagram(Arc::clone(&dg_b2)).err(),
        Some(CoreError::Busy),
        "R2-DG-02: MUST reject reattach after Node drop while active circuit still owns live port"
    );

    // Active circuit MUST continue delivering 10/10 packets with zero competing pump interference!
    let ok_active = tr.spawner.try_block_on(async {
        for i in 0..10u8 {
            active_dg.send(PacketBuf::from_payload(&[0xC0 + i; 24]))?;
            assert_eq!(active_dg.recv().await?.payload(), &[0xC0 + i; 24]);
        }
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok_active, Some(Ok(())));

    // Close `active_dg` -> port retires cleanly -> reattach on standalone `scope_c` now SUCCEEDS!
    drop(active_dg);
    tr.drive_until_idle();
    let _reattached = scope_c
        .attach_datagram(Arc::clone(&dg_b2))
        .expect("R2-DG-02: reattach MUST succeed after last active circuit retires port");
    assert_eq!(scope_c.stats().active_datagram_ports, 1);
}

#[test]
fn node_remove_scope_using_public_key_scope_kid() {
    let tr = TestRuntime::new();
    let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope_pk = scope.public_key();
    let node = Node::builder(tr.runtime.clone()).build();

    node.add_scope(Arc::clone(&scope)).unwrap();
    assert_eq!(node.stats().mounted_scopes, 1);

    // Derive ScopeKid strictly from PublicKey (no ScopeKeypair required) and unmount.
    let removed = node.remove_scope(scope_pk.scope_kid());
    assert!(removed.is_some());
    assert_eq!(removed.unwrap().public_key(), scope_pk);
    assert_eq!(node.stats().mounted_scopes, 0);
    assert!(node.remove_scope(scope_pk.scope_kid()).is_none());
}

// ---------------------------------------------------------------------------
// PR-0001 — Blanket Arc<T> Sharing Across Scopes, Non-Clone Carriers/Listeners & Live Revocation
// ---------------------------------------------------------------------------

#[test]
fn blanket_arc_multiscope_non_clone_carriers_listeners_and_authorizer_revocation() {
    use confluence_core::channel::{StreamCarrier, StreamListener};
    use confluence_core::handler::DynamicTransit;
    use confluence_core::testing::{
        MemoryDatagramCarrier, MemoryDatagramListener, MemoryStreamCarrier, MemoryStreamListener,
        memory_datagram_channel,
    };

    // Strictly non-Clone wrappers around MemoryStream*/MemoryDatagram* carriers and listeners.
    struct NonCloneStreamCarrier(MemoryStreamCarrier);
    impl StreamCarrier for NonCloneStreamCarrier {
        type Stream = <MemoryStreamCarrier as StreamCarrier>::Stream;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
            self.0.dial_stream(locator).await
        }
    }

    struct NonCloneStreamListener(MemoryStreamListener);
    impl StreamListener for NonCloneStreamListener {
        type Stream = <MemoryStreamListener as StreamListener>::Stream;
        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            self.0.accept().await
        }
    }

    struct NonCloneDatagramCarrier(MemoryDatagramCarrier);
    impl DatagramCarrier for NonCloneDatagramCarrier {
        type Link = <MemoryDatagramCarrier as DatagramCarrier>::Link;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            self.0.open_link(locator).await
        }
    }

    struct NonCloneDatagramListener(MemoryDatagramListener);
    impl DatagramListener for NonCloneDatagramListener {
        type Link = <MemoryDatagramListener as DatagramListener>::Link;
        async fn accept_link(&self) -> Result<Self::Link, CoreError> {
            self.0.accept_link().await
        }
    }

    // Generic outer Authorizer decorator wrapping Arc<dyn Authorizer> and preserving revocations.
    struct AuditAuthorizer<A: Authorizer> {
        inner: A,
        calls: Arc<AtomicUsize>,
    }
    impl<A: Authorizer> Authorizer for AuditAuthorizer<A> {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.authorize(req)
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            self.inner.revocation_streams()
        }
    }

    struct RevocableAuth(RevocationSender);
    impl Authorizer for RevocableAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            vec![self.0.subscribe()]
        }
    }

    let tr = TestRuntime::new();

    // Wire Arc<dyn Authorizer> -> AuditAuthorizer<Arc<dyn Authorizer>> into dest scope.
    let (rev_tx, _rev_rx) = revocation_channel(8);
    let base_auth: Arc<dyn Authorizer> = Arc::new(RevocableAuth(rev_tx.clone()));
    let audit_calls = Arc::new(AtomicUsize::new(0));
    let wrapped_auth = Arc::new(AuditAuthorizer {
        inner: Arc::clone(&base_auth),
        calls: Arc::clone(&audit_calls),
    });

    let origin_1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let origin_2 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(wrapped_auth)
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    // Share ONE non-Clone StreamCarrier across TWO scopes AND StaticTransit/DynamicTransit,
    // and pass Arc<NonCloneStreamListener> to Node::serve_stream_listener while retaining an Arc!
    let (st_c_raw, st_l_raw, _st_mtu) = memory_stream_channel(16_384);
    let st_carrier = Arc::new(NonCloneStreamCarrier(st_c_raw));
    let st_listener = Arc::new(NonCloneStreamListener(st_l_raw));
    origin_1
        .register_stream_carrier("st", Arc::clone(&st_carrier))
        .unwrap();
    origin_2
        .register_stream_carrier("st", Arc::clone(&st_carrier))
        .unwrap();
    let _st_static = StaticTransit::new(Arc::clone(&st_carrier), b"loc".to_vec());
    let _st_dyn = DynamicTransit::new(Arc::clone(&st_carrier));

    let node_st = Arc::clone(&node);
    let st_l_srv = Arc::clone(&st_listener);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_st.serve_stream_listener(st_l_srv).await;
    }));

    // Share ONE non-Clone DatagramCarrier across TWO scopes AND StaticTransit/DynamicTransit,
    // and pass Arc<NonCloneDatagramListener> to Node::serve_datagram_listener while retaining an Arc!
    let (dg_c_raw, dg_l_raw, _dg_mtu) = memory_datagram_channel(1_500);
    let dg_carrier = Arc::new(NonCloneDatagramCarrier(dg_c_raw));
    let dg_listener = Arc::new(NonCloneDatagramListener(dg_l_raw));
    origin_1
        .register_datagram_carrier("dg", Arc::clone(&dg_carrier))
        .unwrap();
    origin_2
        .register_datagram_carrier("dg", Arc::clone(&dg_carrier))
        .unwrap();
    let _dg_static = StaticTransit::new(Arc::clone(&dg_carrier), b"loc".to_vec());
    let _dg_dyn = DynamicTransit::new(Arc::clone(&dg_carrier));

    let node_dg = Arc::clone(&node);
    let dg_l_srv = Arc::clone(&dg_listener);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_dg.serve_datagram_listener(dg_l_srv).await;
    }));

    // Publish Stream and Datagram echo endpoints on dest.
    let _ep_st = dest
        .publish_stream_endpoint("echo-st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _ep_dg = dest
        .publish_datagram_endpoint("echo-dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    tr.drive_until_idle();

    // Both isolated origin scopes dial successfully through the shared non-Clone Arc carriers!
    let mut st1 = tr
        .spawner
        .try_block_on(origin_1.dial_stream_via(
            dest.public_key(),
            "echo-st",
            ExplicitPath::direct(1, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let mut st2 = tr
        .spawner
        .try_block_on(origin_2.dial_stream_via(
            dest.public_key(),
            "echo-st",
            ExplicitPath::direct(2, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let dg1 = tr
        .spawner
        .try_block_on(origin_1.dial_datagram_via(
            dest.public_key(),
            "echo-dg",
            1_200,
            ExplicitPath::direct(3, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let dg2 = tr
        .spawner
        .try_block_on(origin_2.dial_datagram_via(
            dest.public_key(),
            "echo-dg",
            1_200,
            ExplicitPath::direct(4, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(audit_calls.load(Ordering::SeqCst), 4);

    // Smoke echo on both scopes before revocation.
    assert_eq!(
        tr.spawner.try_block_on(async {
            st1.write_all(b"hi1").await?;
            let mut b = [0u8; 3];
            st1.read_exact(&mut b).await?;
            assert_eq!(&b, b"hi1");
            dg2.send(PacketBuf::from_payload(b"dg2"))?;
            assert_eq!(dg2.recv().await?.payload(), b"dg2");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // Emit Revocation::Peer(origin_1) -> MUST forward through AuditAuthorizer<Arc<dyn Authorizer>>
    // and instantly revoke origin_1's sessions while leaving origin_2 alive!
    rev_tx.send(Revocation::Peer(origin_1.public_key()));
    tr.drive_until_idle();

    let mut buf = [0u8; 4];
    assert_eq!(
        tr.spawner.try_block_on(st1.read(&mut buf)),
        Some(Err(CoreError::Revoked)),
        "PR-0001: Revocation::Peer MUST forward through Arc<dyn Authorizer> into ScopeInstance"
    );
    assert_eq!(
        tr.spawner.try_block_on(dg1.recv()),
        Some(Err(CoreError::Revoked)),
        "PR-0001: Revocation::Peer MUST instantly close origin_1 datagram session"
    );

    // origin_2 is still alive until Revocation::All fires!
    assert_eq!(
        tr.spawner.try_block_on(async {
            st2.write_all(b"ok2").await?;
            let mut b = [0u8; 3];
            st2.read_exact(&mut b).await?;
            assert_eq!(&b, b"ok2");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    rev_tx.send(Revocation::All);
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(st2.read(&mut buf)),
        Some(Err(CoreError::Revoked)),
        "PR-0001: Revocation::All MUST forward through Arc<dyn Authorizer>"
    );
    assert_eq!(
        tr.spawner.try_block_on(dg2.recv()),
        Some(Err(CoreError::Revoked)),
        "PR-0001: Revocation::All MUST close origin_2 datagram session"
    );

    // Retained Arc listener handles remain accessible cleanly.
    assert!(Arc::strong_count(&st_listener) >= 1);
    assert!(Arc::strong_count(&dg_listener) >= 1);
}

// ---------------------------------------------------------------------------
// PR-0004 — Multi-Scope / Node-Wide Detach Isolation, Adoption & Draining-Pump Handoff
// ---------------------------------------------------------------------------

#[test]
fn pr0004_multiscope_and_node_wide_detach_isolation_and_adoption_continuity() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope_a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&scope_a)).unwrap();
    node.add_scope(Arc::clone(&scope_b)).unwrap();

    let (dg_c, _dg_l, _a, link_b, _af, _bf) = dg_pair_channel(1_500);
    origin.register_datagram_carrier("dg", dg_c).unwrap();
    let _ep_a = scope_a
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    let _ep_b = scope_b
        .publish_datagram_endpoint("echo", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    // Attach the exact same LinkId via scope_a, scope_b, AND node (all deduplicated into 1 port).
    let link_id = link_b.link_id();
    let _ing_a = scope_a.attach_datagram(Arc::clone(&link_b)).unwrap();
    let ing_b = scope_b.attach_datagram(Arc::clone(&link_b)).unwrap();
    let _ing_node = node.attach_datagram(Arc::clone(&link_b)).unwrap();
    tr.drive_until_idle();
    assert_eq!(node.stats().active_datagram_ports, 1);

    // 1. Detach scope_a via `scope_a.detach_datagram(link_id)`: removes ONLY scope_a.
    assert!(scope_a.detach_datagram(link_id));
    assert!(!scope_a.detach_datagram(link_id));
    assert_eq!(node.stats().active_datagram_ports, 1);

    // 2. Detach node-wide via `node.detach_datagram(link_id)`: clears ONLY `node_wide`, leaving
    //    `scope_b` intact while `scope_a` can no longer receive inbound setups on `link_id`!
    assert!(node.detach_datagram(link_id));
    assert!(!node.detach_datagram(link_id));
    assert_eq!(node.stats().active_datagram_ports, 1);

    // `scope_b` still accepts inbound setups cleanly!
    let dg_b = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            scope_b.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(1, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            dg_b.send(PacketBuf::from_payload(b"b-still-ok"))?;
            assert_eq!(dg_b.recv().await?.payload(), b"b-still-ok");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    drop(dg_b);
    tr.drive_until_idle();

    // `scope_a` is no longer reachable on `link_id` -> unknown-scope drop -> Timeout!
    let mut dial_a = Box::pin(origin.dial_datagram_via(
        scope_a.public_key(),
        "echo",
        1_200,
        ExplicitPath::direct(2, "dg", b"a".to_vec()),
    ));
    let mut res_a = None;
    for _ in 0..8 {
        tr.drive_until_idle();
        let w = core::task::Waker::noop();
        let mut cx = Context::from_waker(w);
        if let Poll::Ready(r) = core::future::Future::poll(dial_a.as_mut(), &mut cx) {
            res_a = Some(r);
            break;
        }
        tr.advance_and_drive(Duration::from_millis(500));
    }
    assert_eq!(res_a.unwrap().unwrap_err(), CoreError::Timeout);

    // 3. Detaching `scope_b` via `ing_b.detach()` finally retires the idle port!
    ing_b.detach();
    assert_eq!(node.stats().active_datagram_ports, 0);
    assert_eq!(
        tr.spawner.try_block_on(ing_b.closed()),
        Some(CoreError::Closed)
    );

    // 4. Standalone-to-Node adoption continuity: attach links standalone, retain `DatagramIngress`,
    //    mount onto `Node`, then detach via BOTH `ingress.detach()` and `scope.detach_datagram()`!
    let scope_s = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let link_s1 = MemoryDatagramPair::pair(1_500).a;
    let link_s2 = MemoryDatagramPair::pair(1_500).a;
    let ing_s1 = scope_s.attach_datagram(Arc::clone(&link_s1)).unwrap();
    let ing_s2 = scope_s.attach_datagram(Arc::clone(&link_s2)).unwrap();
    tr.drive_until_idle();
    assert_eq!(scope_s.stats().active_datagram_ports, 2);

    node.add_scope(Arc::clone(&scope_s)).unwrap();
    assert_eq!(node.stats().active_datagram_ports, 2);

    // Adopted port 1 detaches cleanly via pre-adoption `DatagramIngress::detach()`!
    ing_s1.detach();
    assert_eq!(node.stats().active_datagram_ports, 1);
    assert_eq!(
        tr.spawner.try_block_on(ing_s1.closed()),
        Some(CoreError::Closed)
    );

    // Adopted port 2 detaches cleanly via `ScopeInstance::detach_datagram()`!
    assert!(scope_s.detach_datagram(link_s2.link_id()));
    assert!(!scope_s.detach_datagram(link_s2.link_id()));
    assert_eq!(node.stats().active_datagram_ports, 0);
    assert_eq!(
        tr.spawner.try_block_on(ing_s2.closed()),
        Some(CoreError::Closed)
    );
}

#[test]
fn pr0004_same_tick_unmount_node_drop_and_add_scope_draining_pump_busy() {
    struct SingleLinkCarrier(Arc<MemoryDatagramLink>);
    impl DatagramCarrier for SingleLinkCarrier {
        type Link = Arc<MemoryDatagramLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    // Part A: `Node::remove_scope` (followed immediately by `drop(node)`!) retires scope's port ->
    // same-tick inbound `attach_datagram` AND outbound dial over the same `LinkId` on the restored
    // standalone scope BOTH fail with `CoreError::Busy`, then succeed once pump exits!
    {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&scope)).unwrap();

        let pair = MemoryDatagramPair::pair(1_500);
        let link_0 = pair.a;
        scope
            .register_datagram_carrier("same", SingleLinkCarrier(Arc::clone(&link_0)))
            .unwrap();
        let ing = scope.attach_datagram(Arc::clone(&link_0)).unwrap();
        tr.drive_until_idle();

        // Remove scope AND drop node on the exact same tick before driving woken pump!
        let _removed = node.remove_scope(scope.scope_kid()).unwrap();
        drop(node);

        // Same-tick inbound re-attach MUST return Busy!
        assert_eq!(
            scope.attach_datagram(Arc::clone(&link_0)).err(),
            Some(CoreError::Busy),
            "same-tick inbound re-attach after remove_scope + Node::drop must return Busy"
        );
        // Same-tick outbound dial over the exact same `link_0` MUST return Busy (never spawn 2nd pump)!
        // Use a single poll before driving the executor so the woken pump hasn't exited yet!
        let dummy_peer = ScopeKeypair::generate().public_key();
        let mut dial_fut = Box::pin(scope.dial_datagram_staged_via(
            dummy_peer,
            "ep",
            1_200,
            ExplicitPath::direct(1, "same", b"x".to_vec()),
        ));
        let dial_poll = {
            let w = core::task::Waker::noop();
            let mut cx = Context::from_waker(w);
            core::future::Future::poll(dial_fut.as_mut(), &mut cx)
        };
        assert!(
            matches!(dial_poll, Poll::Ready(Err(CoreError::Busy))),
            "same-tick outbound attach after remove_scope must return Busy, got {dial_poll:?}"
        );

        // Once woken pump finishes exiting, re-attach succeeds immediately!
        assert_eq!(
            tr.spawner.try_block_on(ing.closed()),
            Some(CoreError::Closed)
        );
        let ing2 = scope
            .attach_datagram(Arc::clone(&link_0))
            .expect("re-attach after pump exit must succeed");
        ing2.detach();
        assert_eq!(
            tr.spawner.try_block_on(ing2.closed()),
            Some(CoreError::Closed)
        );
    }

    // Part B: `Node::drop` directly while scope is mounted -> same-tick inbound & outbound
    // re-attach on restored standalone scope BOTH return Busy, then succeed after pump exits!
    {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&scope)).unwrap();

        let link_0 = MemoryDatagramPair::pair(1_500).a;
        scope
            .register_datagram_carrier("same", SingleLinkCarrier(Arc::clone(&link_0)))
            .unwrap();
        let ing = scope.attach_datagram(Arc::clone(&link_0)).unwrap();
        tr.drive_until_idle();

        drop(node); // triggers shutdown_ingress + unmount_from_dropped_node!

        assert_eq!(
            scope.attach_datagram(Arc::clone(&link_0)).err(),
            Some(CoreError::Busy),
            "same-tick inbound re-attach after Node::drop must return Busy"
        );
        let dummy_peer = ScopeKeypair::generate().public_key();
        let mut dial_fut = Box::pin(scope.dial_datagram_staged_via(
            dummy_peer,
            "ep",
            1_200,
            ExplicitPath::direct(2, "same", b"x".to_vec()),
        ));
        let dial_poll = {
            let w = core::task::Waker::noop();
            let mut cx = Context::from_waker(w);
            core::future::Future::poll(dial_fut.as_mut(), &mut cx)
        };
        assert!(
            matches!(dial_poll, Poll::Ready(Err(CoreError::Busy))),
            "same-tick outbound attach after Node::drop must return Busy, got {dial_poll:?}"
        );

        assert_eq!(
            tr.spawner.try_block_on(ing.closed()),
            Some(CoreError::Closed)
        );
        let ing2 = scope
            .attach_datagram(Arc::clone(&link_0))
            .expect("re-attach after Node::drop pump exit must succeed");
        ing2.detach();
        assert_eq!(
            tr.spawner.try_block_on(ing2.closed()),
            Some(CoreError::Closed)
        );
    }

    // Part C: `Node::add_scope` (`adopt_from` Step 1) fails with `CoreError::Busy` when `Node`
    // has a live draining pump for a `LinkId` currently active on the standalone scope!
    {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();

        let link_0 = MemoryDatagramPair::pair(1_500).a;
        let node_ing = node.attach_datagram(Arc::clone(&link_0)).unwrap();
        tr.drive_until_idle();
        node_ing.detach(); // `node` has live draining pump for `link_0` (not yet driven)!

        let scope_ing = scope.attach_datagram(Arc::clone(&link_0)).unwrap();
        assert_eq!(
            node.add_scope(Arc::clone(&scope)),
            Err(CoreError::Busy),
            "Node::add_scope must return Busy when Node has a live draining pump for scope's LinkId"
        );

        // Drive `node`'s woken pump to exit -> `Node::add_scope` now succeeds cleanly!
        assert_eq!(
            tr.spawner.try_block_on(node_ing.closed()),
            Some(CoreError::Closed)
        );
        node.add_scope(Arc::clone(&scope))
            .expect("Node::add_scope must succeed once draining pump exits");
        scope_ing.detach();
        assert_eq!(
            tr.spawner.try_block_on(scope_ing.closed()),
            Some(CoreError::Closed)
        );
    }
}

// ---------------------------------------------------------------------------
// PR-0003 — Scope & Node Lifecycle Management (3A, 3B, 3C)
// ---------------------------------------------------------------------------

#[test]
fn pr0003_3a_carrier_unregistration_re_registration_active_drain_and_transit_isolation() {
    use confluence_core::auth::{CredentialProvider, CredentialRequest};
    use confluence_core::channel::StreamCarrier;
    use confluence_core::handler::DynamicTransit;
    use confluence_core::testing::{MemoryStreamCarrier, memory_datagram_channel};
    use confluence_core::Credential;

    struct CountingCreds(Arc<AtomicUsize>);
    impl CredentialProvider for CountingCreds {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Credential::empty()) })
        }
    }

    struct DropTrackStreamCarrier {
        inner: MemoryStreamCarrier,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for DropTrackStreamCarrier {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl StreamCarrier for DropTrackStreamCarrier {
        type Stream = <MemoryStreamCarrier as StreamCarrier>::Stream;
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
            self.inner.dial_stream(locator).await
        }
    }

    // Distinct concrete Stream carrier type for hot-swap verification.
    struct AltStreamCarrier(MemoryStreamCarrier, Arc<AtomicUsize>);
    impl StreamCarrier for AltStreamCarrier {
        type Stream = <MemoryStreamCarrier as StreamCarrier>::Stream;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.dial_stream(locator).await
        }
    }

    struct DropTrackDgCarrier {
        inner: SharedDgCarrier,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for DropTrackDgCarrier {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl DatagramCarrier for DropTrackDgCarrier {
        type Link = <SharedDgCarrier as DatagramCarrier>::Link;
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            self.inner.open_link(locator).await
        }
    }

    // Distinct concrete Datagram carrier type for hot-swap verification.
    struct AltDgCarrier(SharedDgCarrier, Arc<AtomicUsize>);
    impl DatagramCarrier for AltDgCarrier {
        type Link = <SharedDgCarrier as DatagramCarrier>::Link;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.open_link(locator).await
        }
    }

    let tr = TestRuntime::new();
    let cred_calls = Arc::new(AtomicUsize::new(0));
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_credentials(Arc::new(CountingCreds(Arc::clone(&cred_calls))))
        .build();
    let relay = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    // Absent / invalid names return false with zero side effects.
    assert!(!origin.unregister_stream_carrier("nonexistent"));
    assert!(!origin.unregister_stream_carrier(""));
    assert!(!origin.unregister_stream_carrier(&"a".repeat(256)));
    assert!(!origin.unregister_datagram_carrier("nonexistent"));
    assert!(!origin.unregister_datagram_carrier(""));
    assert!(!origin.unregister_datagram_carrier(&"b".repeat(256)));

    // Set up origin -> dest Stream & Datagram channels + relay -> dest shared Arc channels.
    let (st_c1, st_l1, _) = memory_stream_channel(16_384);
    let (st_c2, st_l2, _) = memory_stream_channel(16_384);
    let (dg_c1, _dg_l1, _, dg_b1, _, _) = dg_pair_channel(1_500);
    let (dg_c2, _dg_l2, _, dg_b2, _, _) = dg_pair_channel(1_500);

    let st_drops = Arc::new(AtomicUsize::new(0));
    let dg_drops = Arc::new(AtomicUsize::new(0));
    origin
        .register_stream_carrier(
            "st",
            DropTrackStreamCarrier {
                inner: st_c1,
                drops: Arc::clone(&st_drops),
            },
        )
        .unwrap();
    origin
        .register_datagram_carrier(
            "dg",
            DropTrackDgCarrier {
                inner: dg_c1,
                drops: Arc::clone(&dg_drops),
            },
        )
        .unwrap();

    // Also register a shared Arc<MemoryStreamCarrier> & Arc<MemoryDatagramCarrier> on `relay`
    // AND publish StaticTransit + DynamicTransit sharing those exact Arcs!
    let (r_st_c, r_st_l, _) = memory_stream_channel(16_384);
    let (r_dg_c, r_dg_l, _) = memory_datagram_channel(1_500);
    let shared_st_arc = Arc::new(r_st_c);
    let shared_dg_arc = Arc::new(r_dg_c);
    relay
        .register_stream_carrier("out-st", Arc::clone(&shared_st_arc))
        .unwrap();
    relay
        .register_datagram_carrier("out-dg", Arc::clone(&shared_dg_arc))
        .unwrap();
    let _g_st_static = relay
        .publish_stream_transit("hop-st", Arc::new(StaticTransit::new(Arc::clone(&shared_st_arc), b"d".to_vec())))
        .unwrap();
    let _g_st_dyn = relay
        .publish_stream_transit_prefix("dyn-st/", Arc::new(DynamicTransit::new(Arc::clone(&shared_st_arc))))
        .unwrap();
    let _g_dg_static = relay
        .publish_datagram_transit("hop-dg", Arc::new(StaticTransit::new(Arc::clone(&shared_dg_arc), b"d".to_vec())))
        .unwrap();
    let _g_dg_dyn = relay
        .publish_datagram_transit_prefix("dyn-dg/", Arc::new(DynamicTransit::new(Arc::clone(&shared_dg_arc))))
        .unwrap();

    let (o_to_r_st_c, o_to_r_st_l, _) = memory_stream_channel(16_384);
    let (o_to_r_dg_c, _o_to_r_dg_l, _, o_to_r_dg_b, _, _) = dg_pair_channel(1_500);
    origin.register_stream_carrier("to-r-st", o_to_r_st_c).unwrap();
    origin.register_datagram_carrier("to-r-dg", o_to_r_dg_c).unwrap();

    let _ep_st = dest
        .publish_stream_endpoint("echo-st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _ep_dg = dest
        .publish_datagram_endpoint("echo-dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    for l in [st_l1, st_l2, r_st_l] {
        let d = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = d.serve_stream_listener(l).await;
        }));
    }
    {
        let r = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r.serve_stream_listener(o_to_r_st_l).await;
        }));
    }
    let _ing_b1 = dest.attach_datagram(dg_b1).unwrap();
    let _ing_b2 = dest.attach_datagram(dg_b2).unwrap();
    {
        let d = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = d.serve_datagram_listener(r_dg_l).await;
        }));
    }
    let _ing_r = relay.attach_datagram(o_to_r_dg_b).unwrap();
    tr.drive_until_idle();

    // Establish active Stream & Datagram sessions on origin before unregistering.
    let mut active_st = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo-st",
            ExplicitPath::direct(1, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let active_dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo-dg",
            1_200,
            ExplicitPath::direct(2, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(st_drops.load(Ordering::SeqCst), 0);
    assert_eq!(dg_drops.load(Ordering::SeqCst), 0);

    // Unregister both carriers -> returns true once, then false idempotently, and drops old carrier Arcs!
    assert!(origin.unregister_stream_carrier("st"));
    assert!(!origin.unregister_stream_carrier("st"));
    assert!(origin.unregister_datagram_carrier("dg"));
    assert!(!origin.unregister_datagram_carrier("dg"));
    assert_eq!(
        st_drops.load(Ordering::SeqCst),
        1,
        "Stream carrier Arc must drop immediately once unregistered and no in-flight dial holds it"
    );
    assert_eq!(
        dg_drops.load(Ordering::SeqCst),
        1,
        "Datagram carrier Arc must drop immediately once unregistered and no in-flight dial holds it"
    );

    // Already-established Stream and Datagram sessions continue exchanging payloads cleanly!
    let active_ok = tr.spawner.try_block_on(async {
        active_st.write_all(b"still-live").await?;
        let mut buf = [0u8; 10];
        active_st.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"still-live");

        active_dg.send(PacketBuf::from_payload(b"dg-live"))?;
        assert_eq!(active_dg.recv().await?.payload(), b"dg-live");
        Ok::<(), CoreError>(())
    });
    assert_eq!(active_ok, Some(Ok(())));

    // Subsequent dials fail with Unpublished BEFORE invoking CredentialProvider (0 credential calls)!
    let creds_before = cred_calls.load(Ordering::SeqCst);
    assert_eq!(
        tr.spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "echo-st",
                ExplicitPath::direct(3, "st", b"d".to_vec()),
            ))
            .unwrap()
            .err(),
        Some(CoreError::Unpublished)
    );
    assert_eq!(
        tr.spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "echo-dg",
                1_200,
                ExplicitPath::direct(4, "dg", b"d".to_vec()),
            ))
            .unwrap()
            .err(),
        Some(CoreError::Unpublished)
    );
    assert_eq!(
        cred_calls.load(Ordering::SeqCst),
        creds_before,
        "Unregistered carrier must fail with Unpublished BEFORE invoking CredentialProvider"
    );

    // Re-register the EXACT same logical names with DIFFERENT concrete carrier types -> routes to new!
    let alt_st_dials = Arc::new(AtomicUsize::new(0));
    let alt_dg_dials = Arc::new(AtomicUsize::new(0));
    origin
        .register_stream_carrier("st", AltStreamCarrier(st_c2, Arc::clone(&alt_st_dials)))
        .unwrap();
    origin
        .register_datagram_carrier("dg", AltDgCarrier(dg_c2, Arc::clone(&alt_dg_dials)))
        .unwrap();

    let mut st2 = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo-st",
            ExplicitPath::direct(5, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let dg2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo-dg",
            1_200,
            ExplicitPath::direct(6, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(alt_st_dials.load(Ordering::SeqCst), 1);
    assert_eq!(alt_dg_dials.load(Ordering::SeqCst), 1);
    assert_eq!(
        tr.spawner.try_block_on(async {
            st2.write_all(b"new-st").await?;
            let mut b = [0u8; 6];
            st2.read_exact(&mut b).await?;
            assert_eq!(&b, b"new-st");
            dg2.send(PacketBuf::from_payload(b"new-dg"))?;
            assert_eq!(dg2.recv().await?.payload(), b"new-dg");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // Unregistering outbound carriers on `relay` MUST NOT affect published StaticTransit or DynamicTransit!
    assert!(relay.unregister_stream_carrier("out-st"));
    assert!(relay.unregister_datagram_carrier("out-dg"));
    let relay_path_st_static = ExplicitPath::direct(7, "to-r-st", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "hop-st")]);
    let relay_path_st_dyn = ExplicitPath::direct(8, "to-r-st", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "dyn-st/d")]);
    let relay_path_dg_static = ExplicitPath::direct(9, "to-r-dg", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "hop-dg")]);
    let relay_path_dg_dyn = ExplicitPath::direct(10, "to-r-dg", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "dyn-dg/d")]);

    for p in [relay_path_st_static, relay_path_st_dyn] {
        let mut s = tr
            .spawner
            .try_block_on(origin.dial_stream_via(dest.public_key(), "echo-st", p))
            .unwrap()
            .unwrap();
        let res = tr.spawner.try_block_on(async {
            s.write_all(b"tr-ok").await?;
            let mut b = [0u8; 5];
            s.read_exact(&mut b).await?;
            assert_eq!(&b, b"tr-ok");
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
    }
    for p in [relay_path_dg_static, relay_path_dg_dyn] {
        let d = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo-dg", 1_200, p))
            .unwrap()
            .unwrap();
        let res = tr.spawner.try_block_on(async {
            d.send(PacketBuf::from_payload(b"dg-tr"))?;
            assert_eq!(d.recv().await?.payload(), b"dg-tr");
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
    }

    drop(active_st);
    drop(active_dg);
    drop(st2);
    drop(dg2);
    tr.drive_until_idle();
}

#[test]
fn pr0003_3a_reentrant_carrier_drop_does_not_deadlock() {
    use confluence_core::channel::StreamCarrier;
    use confluence_core::testing::{MemoryStreamCarrier, memory_datagram_channel};
    use confluence_core::PublishGuard;

    struct ReentrantStreamCarrier {
        inner: MemoryStreamCarrier,
        scope: confluence_core::WeakScope,
        sibling: &'static str,
        guard: Mutex<Option<PublishGuard>>,
        ran: Arc<AtomicBool>,
    }
    impl Drop for ReentrantStreamCarrier {
        fn drop(&mut self) {
            if let Some(scope) = self.scope.upgrade() {
                assert!(scope.unregister_stream_carrier(self.sibling));
            }
            let _ = self.guard.lock().unwrap().take();
            self.ran.store(true, Ordering::SeqCst);
        }
    }
    impl StreamCarrier for ReentrantStreamCarrier {
        type Stream = <MemoryStreamCarrier as StreamCarrier>::Stream;
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
            self.inner.dial_stream(locator).await
        }
    }

    struct ReentrantDgCarrier {
        inner: confluence_core::testing::MemoryDatagramCarrier,
        scope: confluence_core::WeakScope,
        sibling: &'static str,
        guard: Mutex<Option<PublishGuard>>,
        ran: Arc<AtomicBool>,
    }
    impl Drop for ReentrantDgCarrier {
        fn drop(&mut self) {
            if let Some(scope) = self.scope.upgrade() {
                assert!(scope.unregister_datagram_carrier(self.sibling));
            }
            let _ = self.guard.lock().unwrap().take();
            self.ran.store(true, Ordering::SeqCst);
        }
    }
    impl DatagramCarrier for ReentrantDgCarrier {
        type Link = <confluence_core::testing::MemoryDatagramCarrier as DatagramCarrier>::Link;
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            self.inner.open_link(locator).await
        }
    }

    let tr = TestRuntime::new();
    let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();

    let (st_c1, _, _) = memory_stream_channel(16_384);
    let (st_c2, _, _) = memory_stream_channel(16_384);
    let (dg_c1, _, _) = memory_datagram_channel(1_500);
    let (dg_c2, _, _) = memory_datagram_channel(1_500);

    let g_st = scope
        .publish_stream_endpoint("ep-st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let g_dg = scope
        .publish_datagram_endpoint("ep-dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    let st_ran = Arc::new(AtomicBool::new(false));
    let dg_ran = Arc::new(AtomicBool::new(false));

    scope.register_stream_carrier("sib-st", st_c2).unwrap();
    scope
        .register_stream_carrier(
            "outer-st",
            ReentrantStreamCarrier {
                inner: st_c1,
                scope: scope.downgrade(),
                sibling: "sib-st",
                guard: Mutex::new(Some(g_st)),
                ran: Arc::clone(&st_ran),
            },
        )
        .unwrap();

    scope.register_datagram_carrier("sib-dg", dg_c2).unwrap();
    scope
        .register_datagram_carrier(
            "outer-dg",
            ReentrantDgCarrier {
                inner: dg_c1,
                scope: scope.downgrade(),
                sibling: "sib-dg",
                guard: Mutex::new(Some(g_dg)),
                ran: Arc::clone(&dg_ran),
            },
        )
        .unwrap();

    // Must drop retired Arc strictly outside TrustState write lock -> zero deadlock!
    assert!(scope.unregister_stream_carrier("outer-st"));
    assert!(st_ran.load(Ordering::SeqCst));
    assert!(!scope.unregister_stream_carrier("sib-st"));

    assert!(scope.unregister_datagram_carrier("outer-dg"));
    assert!(dg_ran.load(Ordering::SeqCst));
    assert!(!scope.unregister_datagram_carrier("sib-dg"));

    // Both PublishGuards were dropped inside the carrier destructors -> names can be re-published!
    let _g_st2 = scope
        .publish_stream_endpoint("ep-st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g_dg2 = scope
        .publish_datagram_endpoint("ep-dg", 1_200, Arc::new(DatagramEcho { rt: tr }))
        .unwrap();
}

#[test]
fn pr0003_3b_revoke_endpoint_synchronous_toctou_and_is_vetoed() {
    struct RevocableAllow {
        tx: RevocationSender,
    }
    impl Authorizer for RevocableAllow {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            vec![self.tx.subscribe()]
        }
    }

    struct GatedAuthorizer {
        entered: Arc<AtomicBool>,
        gate: Mutex<Option<async_channel::Receiver<()>>>,
    }
    impl Authorizer for GatedAuthorizer {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            self.entered.store(true, Ordering::SeqCst);
            let rx = self.gate.lock().unwrap().take();
            Box::pin(async move {
                if let Some(rx) = rx {
                    let _ = rx.recv().await;
                }
                Ok(Lease::new(Duration::from_secs(60)))
            })
        }
    }

    let tr = TestRuntime::new();
    let (rev_tx, _rev_rx) = revocation_channel(8);
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(RevocableAllow { tx: rev_tx.clone() }))
        .build();

    let (st_c, st_l, _) = memory_stream_channel(16_384);
    let (dg_c, _dg_l, _, dg_b, _, _) = dg_pair_channel(1_500);
    origin.register_stream_carrier("st", st_c).unwrap();
    origin.register_datagram_carrier("dg", dg_c).unwrap();
    let d_srv = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d_srv.serve_stream_listener(st_l).await;
    }));
    let _ing = dest.attach_datagram(dg_b).unwrap();

    let _g_ep = dest
        .publish_stream_endpoint("ep", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g_other = dest
        .publish_stream_endpoint("other", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g_dg = dest
        .publish_datagram_endpoint("ep-dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();
    tr.drive_until_idle();

    // Open active sessions on "ep", "other", and "ep-dg".
    let mut s_ep = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep",
            ExplicitPath::direct(1, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let mut s_other = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "other",
            ExplicitPath::direct(2, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let d_ep = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg",
            1_200,
            ExplicitPath::direct(3, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // Synchronous `revoke_endpoint("ep")` revokes "ep" with Unpublished, leaves "other" & "ep-dg"
    // alive, increments `revocations_endpoint_total`, and keeps "ep" published!
    let before_rev = dest.stats().revocations_endpoint_total;
    dest.revoke_endpoint("ep");
    assert_eq!(dest.stats().revocations_endpoint_total, before_rev + 1);
    tr.drive_until_idle();

    let mut buf = [0u8; 4];
    assert_eq!(
        tr.spawner.try_block_on(s_ep.read(&mut buf)),
        Some(Err(CoreError::Unpublished))
    );
    // "other" unaffected!
    assert_eq!(
        tr.spawner.try_block_on(async {
            s_other.write_all(b"ping").await?;
            let mut b = [0u8; 4];
            s_other.read_exact(&mut b).await?;
            assert_eq!(&b, b"ping");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    // "ep" remains published so fresh dial succeeds immediately!
    let mut s_ep_fresh = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep",
            ExplicitPath::direct(4, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            s_ep_fresh.write_all(b"ok").await?;
            let mut b = [0u8; 2];
            s_ep_fresh.read_exact(&mut b).await?;
            assert_eq!(&b, b"ok");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // Synchronous `revoke_endpoint("ep-dg")` terminates active Datagram session with Unpublished
    // and allows immediate re-dial!
    dest.revoke_endpoint("ep-dg");
    assert_eq!(dest.stats().revocations_endpoint_total, before_rev + 2);
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(d_ep.recv()),
        Some(Err(CoreError::Unpublished))
    );
    let d_ep_fresh = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg",
            1_200,
            ExplicitPath::direct(5, "dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            d_ep_fresh.send(PacketBuf::from_payload(b"dg-ok"))?;
            assert_eq!(d_ep_fresh.recv().await?.payload(), b"dg-ok");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // TOCTOU race check: calling `revoke_endpoint("ep")` while `Authorizer::authorize` is in flight
    // aborts the racing admission with `CoreError::Revoked`!
    let (gate_tx, gate_rx) = async_channel::bounded::<()>(1);
    let entered = Arc::new(AtomicBool::new(false));
    let dest_toctou = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(GatedAuthorizer {
            entered: Arc::clone(&entered),
            gate: Mutex::new(Some(gate_rx)),
        }))
        .build();
    let (st_tc, st_tl, _) = memory_stream_channel(16_384);
    origin.register_stream_carrier("toctou", st_tc).unwrap();
    let dt_srv = Arc::clone(&dest_toctou);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = dt_srv.serve_stream_listener(st_tl).await;
    }));
    let _g_toctou = dest_toctou
        .publish_stream_endpoint("ep", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    tr.drive_until_idle();

    let (dial_res_tx, dial_res_rx) = async_channel::bounded(1);
    let orig_c = Arc::clone(&origin);
    let dt_pk = dest_toctou.public_key();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let res = orig_c
            .dial_stream_via(dt_pk, "ep", ExplicitPath::direct(6, "toctou", b"d".to_vec()))
            .await
            .map(|_| ());
        let _ = dial_res_tx.try_send(res);
    }));
    tr.drive_until_idle();
    assert!(entered.load(Ordering::SeqCst), "Authorizer must be paused in flight");

    // Fire synchronous `revoke_endpoint("ep")` during authorize(), then release the gate!
    dest_toctou.revoke_endpoint("ep");
    let _ = gate_tx.try_send(());
    tr.drive_until_idle();
    assert_eq!(
        dial_res_rx.try_recv().unwrap(),
        Err(CoreError::Revoked),
        "racing admission must fail TOCTOU epoch check with CoreError::Revoked"
    );
    // Subsequent dial succeeds cleanly because "ep" remained published!
    let _s_after = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dt_pk,
            "ep",
            ExplicitPath::direct(7, "toctou", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // `is_vetoed(pk)` semantics: false -> revoke_peer -> true -> unrevoke_peer -> false,
    // and authorizer `Revocation::Peer(pk)` revokes active sessions WITHOUT setting veto!
    let peer = origin.public_key();
    assert!(!dest.is_vetoed(peer));
    dest.revoke_peer(peer);
    assert!(dest.is_vetoed(peer));
    dest.unrevoke_peer(peer);
    assert!(!dest.is_vetoed(peer));

    let mut s_pre_auth_rev = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep",
            ExplicitPath::direct(8, "st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    rev_tx.send(Revocation::Peer(peer));
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(s_pre_auth_rev.read(&mut buf)),
        Some(Err(CoreError::Revoked))
    );
    assert!(
        !dest.is_vetoed(peer),
        "Authorizer Revocation::Peer must NOT add peer to local hard veto set"
    );
}

#[test]
fn pr0003_3c_node_scope_lookup_coordinated_shutdown_close_admission_compat_and_drain() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope_a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let scope_extra = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();

    // Backward compatibility: `close_admission()` alone closes ingress WITHOUT blocking `add_scope`!
    let compat_node = Node::builder(tr.runtime.clone()).build();
    compat_node.close_admission();
    assert!(!compat_node.stats().accepting);
    assert_eq!(
        compat_node.accept_stream(MemoryStreamPair::pair(4_096).a),
        Err(CoreError::Closed)
    );
    assert_eq!(
        compat_node
            .attach_datagram(MemoryDatagramPair::pair(1_500).a)
            .err(),
        Some(CoreError::Closed)
    );
    compat_node
        .add_scope(Arc::clone(&scope_extra))
        .expect("close_admission() alone must NOT block Node::add_scope()");
    assert!(compat_node.remove_scope(scope_extra.scope_kid()).is_some());
    drop(compat_node);

    // `scope(kid)` and `scopes()` lookup and enumeration.
    let node = Node::builder(tr.runtime.clone()).build();
    assert!(node.scope(scope_a.scope_kid()).is_none());
    assert!(node.scopes().is_empty());
    assert!(node.is_drained());

    node.add_scope(Arc::clone(&scope_a)).unwrap();
    assert!(Arc::ptr_eq(
        &node.scope(scope_a.scope_kid()).unwrap(),
        &scope_a
    ));
    assert_eq!(node.scopes().len(), 1);

    node.add_scope(Arc::clone(&scope_b)).unwrap();
    assert!(Arc::ptr_eq(
        &node.scope(scope_b.scope_kid()).unwrap(),
        &scope_b
    ));
    assert_eq!(node.scopes().len(), 2);

    assert!(node.remove_scope(scope_b.scope_kid()).is_some());
    assert!(node.scope(scope_b.scope_kid()).is_none());
    assert_eq!(node.scopes().len(), 1);
    node.add_scope(Arc::clone(&scope_b)).unwrap();
    assert_eq!(node.scopes().len(), 2);

    // Pre-demux pending stream holds NodePendingPermit while ALL mounted scopes report is_drained == true!
    let stalled_pair = MemoryStreamPair::pair(4_096);
    node.accept_stream(stalled_pair.b).unwrap();
    tr.drive_until_idle();
    assert!(scope_a.is_drained());
    assert!(scope_b.is_drained());
    assert!(
        !node.is_drained(),
        "Node::is_drained() must be false while a pre-demux inbound stream holds NodePendingPermit"
    );
    drop(stalled_pair.a);
    tr.drive_until_idle();
    assert!(node.is_drained());

    // Set up active Stream session on scope_a, active Datagram session on scope_b, AND active
    // Stream Transit on scope_a -> scope_b!
    let (st_c, st_l, _) = memory_stream_channel(16_384);
    let (dg_c, _dg_l, _, dg_b, _, _) = dg_pair_channel(1_500);
    let (hop_c, hop_l, _) = memory_stream_channel(16_384);
    origin.register_stream_carrier("st", st_c).unwrap();
    origin.register_datagram_carrier("dg", dg_c).unwrap();
    let _g_ep_a = scope_a
        .publish_stream_endpoint("echo-st", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g_tr_a = scope_a
        .publish_stream_transit("to-b", Arc::new(StaticTransit::new(Arc::new(hop_c), b"b".to_vec())))
        .unwrap();
    let _g_ep_b_st = scope_b
        .publish_stream_endpoint("echo-b", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();
    let _g_ep_b_dg = scope_b
        .publish_datagram_endpoint("echo-dg", 1_200, Arc::new(DatagramEcho { rt: tr.clone() }))
        .unwrap();

    for l in [st_l, hop_l] {
        let n = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = n.serve_stream_listener(l).await;
        }));
    }
    let _ing_node = node.attach_datagram(dg_b).unwrap();
    tr.drive_until_idle();

    let mut st_direct = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            scope_a.public_key(),
            "echo-st",
            ExplicitPath::direct(1, "st", b"a".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let dg_direct = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            scope_b.public_key(),
            "echo-dg",
            1_200,
            ExplicitPath::direct(2, "dg", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let mut st_via_transit = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            scope_b.public_key(),
            "echo-b",
            ExplicitPath::direct(3, "st", b"a".to_vec()).with_hops(vec![HopSpec::new(scope_a.public_key(), "to-b")]),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert!(!node.is_drained());

    // Initiate coordinated shutdown (call twice to prove idempotency).
    node.begin_shutdown_all();
    node.begin_shutdown_all();
    assert!(!node.stats().accepting);
    assert!(!scope_a.stats().accepting);
    assert!(!scope_b.stats().accepting);
    assert_eq!(
        node.accept_stream(MemoryStreamPair::pair(4_096).a),
        Err(CoreError::Closed)
    );
    assert_eq!(
        node.attach_datagram(MemoryDatagramPair::pair(1_500).a).err(),
        Some(CoreError::Closed)
    );

    // `add_scope` after `begin_shutdown_all` atomically fails with Closed WITHOUT claiming scope!
    assert_eq!(node.add_scope(Arc::clone(&scope_extra)), Err(CoreError::Closed));
    assert!(node.scope(scope_extra.scope_kid()).is_none());
    let fresh_node = Node::builder(tr.runtime.clone()).build();
    fresh_node
        .add_scope(Arc::clone(&scope_extra))
        .expect("rejected scope must not remain claimed by shut-down Node");
    drop(fresh_node);

    tr.drive_until_idle();

    // Active Datagram session closed cleanly; active Stream transit closed; active Stream direct
    // receives ST_FIN (EOF == 0) and drains cleanly once peer shuts down its write half!
    assert_eq!(
        tr.spawner.try_block_on(dg_direct.recv()),
        Some(Err(CoreError::Closed))
    );
    let mut buf = [0u8; 8];
    assert_eq!(tr.spawner.try_block_on(st_direct.read(&mut buf)), Some(Ok(0)));
    assert!(
        !node.is_drained(),
        "Node::is_drained() must remain false while Stream session awaits peer ST_FIN"
    );
    assert_eq!(tr.spawner.try_block_on(st_direct.shutdown()), Some(Ok(())));
    // Transit shutdown closes the multi-hop stream cleanly (Hop 0 rejects with Closed or EOF).
    let via_res = tr.spawner.try_block_on(st_via_transit.read(&mut buf));
    assert!(
        matches!(
            via_res,
            Some(Err(CoreError::Closed))
                | Some(Err(CoreError::HopRejected { index: 0, .. }))
                | Some(Ok(0))
        ),
        "expected closed/HopRejected/EOF on multi-hop stream during shutdown, got {via_res:?}"
    );
    drop(st_direct);
    drop(dg_direct);
    drop(st_via_transit);
    tr.drive_until_idle();

    assert!(
        node.is_drained(),
        "Node::is_drained() must become true once all pending permits, sessions, and bridges drain"
    );
}

#[test]
fn pr0003_3c_multithreaded_begin_shutdown_all_vs_add_scope_dekker_and_membership_stress() {
    use std::sync::Barrier;
    use std::thread;

    // Part A: Multi-threaded Option A linearization race: `begin_shutdown_all` vs `add_scope`.
    for _ in 0..40 {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let barrier = Arc::new(Barrier::new(5));

        let mut adders = Vec::new();
        for _ in 0..4 {
            let n = Arc::clone(&node);
            let rt = tr.runtime.clone();
            let bar = Arc::clone(&barrier);
            adders.push(thread::spawn(move || {
                let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt).build();
                bar.wait();
                let res = n.add_scope(Arc::clone(&scope));
                (scope, res)
            }));
        }

        let n_shut = Arc::clone(&node);
        let bar_shut = Arc::clone(&barrier);
        let shutter = thread::spawn(move || {
            bar_shut.wait();
            n_shut.begin_shutdown_all();
        });

        shutter.join().unwrap();
        for h in adders {
            let (scope, res) = h.join().unwrap();
            match res {
                Ok(()) => {
                    assert!(
                        !scope.stats().accepting,
                        "every scope linearized BEFORE begin_shutdown_all MUST have shutdown initiated"
                    );
                }
                Err(CoreError::Closed) => {
                    assert!(
                        node.scope(scope.scope_kid()).is_none(),
                        "rejected scope MUST NOT appear in Node membership"
                    );
                }
                other => panic!("unexpected add_scope result: {other:?}"),
            }
        }
    }

    // Part B: Multi-threaded `Node::begin_shutdown_all` + `Node::is_drained` vs `Node::accept_stream`
    // Dekker ordering stress test.
    for _ in 0..60 {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let barrier = Arc::new(Barrier::new(3));
        let saw_drained = Arc::new(AtomicBool::new(false));
        let accepted_while_drained = Arc::new(AtomicBool::new(false));

        let n_shut = Arc::clone(&node);
        let bar_shut = Arc::clone(&barrier);
        let sd = Arc::clone(&saw_drained);
        let shutter = thread::spawn(move || {
            bar_shut.wait();
            n_shut.begin_shutdown_all();
            if n_shut.is_drained() {
                sd.store(true, Ordering::SeqCst);
            }
        });

        let mut accepters = Vec::new();
        for _ in 0..2 {
            let n_acc = Arc::clone(&node);
            let bar_acc = Arc::clone(&barrier);
            let sd_a = Arc::clone(&saw_drained);
            let bad = Arc::clone(&accepted_while_drained);
            accepters.push(thread::spawn(move || {
                let pair = MemoryStreamPair::pair(4_096);
                bar_acc.wait();
                if n_acc.accept_stream(pair.b).is_ok() {
                    // Notice `tr.drive_until_idle()` has NOT run and `pair.a` is still alive,
                    // so the accepted stream STILL holds its `NodePendingPermit`!
                    if sd_a.load(Ordering::SeqCst) {
                        bad.store(true, Ordering::SeqCst);
                    }
                }
                pair.a
            }));
        }

        shutter.join().unwrap();
        let kept_streams: Vec<_> = accepters.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            !accepted_while_drained.load(Ordering::SeqCst),
            "Dekker violation: Node::is_drained() returned true while accept_stream held NodePendingPermit"
        );
        drop(kept_streams);
        tr.drive_until_idle();
        assert!(node.is_drained());
    }

    // Part C: Concurrent membership + shutdown stress across 6 OS threads (zero deadlocks).
    for _ in 0..25 {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();
        let barrier = Arc::new(Barrier::new(6));

        let mut threads = Vec::new();
        for _ in 0..2 {
            let n = Arc::clone(&node);
            let rt = tr.runtime.clone();
            let bar = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                bar.wait();
                for _ in 0..8 {
                    let s = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
                    let kid = s.scope_kid();
                    if n.add_scope(s).is_ok() {
                        let _ = n.scope(kid);
                        let _ = n.remove_scope(kid);
                    }
                }
            }));
        }
        for _ in 0..2 {
            let n = Arc::clone(&node);
            let bar = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                bar.wait();
                for _ in 0..16 {
                    let list = n.scopes();
                    for s in &list {
                        let _ = n.scope(s.scope_kid());
                    }
                    let _ = n.is_drained();
                }
            }));
        }
        for _ in 0..2 {
            let n = Arc::clone(&node);
            let bar = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                bar.wait();
                n.begin_shutdown_all();
                let _ = n.is_drained();
            }));
        }

        for h in threads {
            h.join().unwrap();
        }
        assert!(node.is_drained());
    }
}

// ---------------------------------------------------------------------------
// PR-0009 — AuthRequest Session/Publication Context (#12a), Dynamic Revocation (#12b),
//           and SessionAuth::target() (#15a)
// ---------------------------------------------------------------------------

#[test]
fn pr0009_12a_15a_session_id_publication_id_target_across_endpoints_transits_and_renewals() {
    use confluence_core::auth::{CredentialProvider, CredentialRequest};
    use confluence_core::{Credential, Plane, PublicationId, SessionId, TargetRef};

    #[derive(Debug, Clone)]
    struct RecordedAuth {
        peer: PublicKey,
        target_name: String,
        target_plane: Plane,
        is_transit: bool,
        credential: Vec<u8>,
        is_renewal: bool,
        session_id: SessionId,
        publication_id: PublicationId,
    }

    struct RecordingAuth {
        ttl: Duration,
        records: Arc<Mutex<Vec<RecordedAuth>>>,
        gen_counter: AtomicUsize,
    }
    impl Authorizer for RecordingAuth {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let g = self.gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
            self.records.lock().unwrap().push(RecordedAuth {
                peer: req.peer,
                target_name: req.target.name().to_owned(),
                target_plane: req.target.plane(),
                is_transit: req.target.is_transit(),
                credential: req.credential.to_vec(),
                is_renewal: req.is_renewal,
                session_id: req.session_id,
                publication_id: req.publication_id,
            });
            let ttl = self.ttl;
            Box::pin(async move { Ok(Lease::new(ttl).with_context(g)) })
        }
    }

    // Copy-and-mutate wrapper Authorizer verifying automatic preservation of `session_id`,
    // `publication_id`, and future `#[non_exhaustive]` fields!
    struct CopyMutateWrapper<A: Authorizer>(A);
    impl<A: Authorizer> Authorizer for CopyMutateWrapper<A> {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let mut fwd: AuthRequest<'_> = req;
            fwd.credential = b"normalized";
            self.0.authorize(fwd)
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            self.0.revocation_streams()
        }
    }

    struct StaticCreds;
    impl CredentialProvider for StaticCreds {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            Box::pin(async { Credential::from_slice(b"raw-client-token") })
        }
    }

    struct MultiStreamEp {
        rt: TestRuntime,
        opened: Arc<Mutex<Vec<SessionAuth>>>,
    }
    impl StreamEndpointHandler for MultiStreamEp {
        fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            self.opened.lock().unwrap().push(auth);
            let rt = self.rt.clone();
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(16_384);
                let (mut r, mut w) = pair.b.into_halves();
                rt.runtime.spawner.spawn(Box::pin(async move {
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

    struct MultiDgEp {
        rt: TestRuntime,
        opened: Arc<Mutex<Vec<SessionAuth>>>,
    }
    impl DatagramEndpointHandler for MultiDgEp {
        fn open(
            &self,
            auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            self.opened.lock().unwrap().push(auth);
            let rt = self.rt.clone();
            Box::pin(async move {
                let pair = MemoryDatagramPair::pair(1_500);
                let b = pair.b;
                rt.runtime.spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = b.recv().await {
                        if b.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    struct InspectStreamTransit<H> {
        inner: H,
        opened: Arc<Mutex<Vec<(String, SessionAuth)>>>,
    }
    impl<H: StreamTransitHandler> StreamTransitHandler for InspectStreamTransit<H> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn open<'a>(
            &'a self,
            target: &'a str,
            auth: SessionAuth,
        ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
            self.opened
                .lock()
                .unwrap()
                .push((target.to_owned(), auth.clone()));
            self.inner.open(target, auth)
        }
    }

    struct InspectDgTransit<H> {
        inner: H,
        opened: Arc<Mutex<Vec<(String, SessionAuth)>>>,
    }
    impl<H: DatagramTransitHandler> DatagramTransitHandler for InspectDgTransit<H> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn open<'a>(
            &'a self,
            target: &'a str,
            auth: SessionAuth,
        ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
            self.opened
                .lock()
                .unwrap()
                .push((target.to_owned(), auth.clone()));
            self.inner.open(target, auth)
        }
    }

    let tr = TestRuntime::new();
    let dest_local_recs = Arc::new(Mutex::new(Vec::new()));
    let dest_ext_recs = Arc::new(Mutex::new(Vec::new()));
    let relay_recs = Arc::new(Mutex::new(Vec::new()));

    // Dest uses CopyMutateWrapper(IntersectAuthorizer(local_rec, ext_rec)) to test BOTH
    // copy-and-mutate wrapper AND IntersectAuthorizer!
    let dest_auth = Arc::new(CopyMutateWrapper(IntersectAuthorizer::new(
        Arc::new(RecordingAuth {
            ttl: Duration::from_secs(10),
            records: Arc::clone(&dest_local_recs),
            gen_counter: AtomicUsize::new(0),
        }),
        Arc::new(RecordingAuth {
            ttl: Duration::from_secs(10),
            records: Arc::clone(&dest_ext_recs),
            gen_counter: AtomicUsize::new(100),
        }),
    )));
    let relay_auth = Arc::new(CopyMutateWrapper(RecordingAuth {
        ttl: Duration::from_secs(10),
        records: Arc::clone(&relay_recs),
        gen_counter: AtomicUsize::new(0),
    }));

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_credentials(Arc::new(StaticCreds))
        .build();
    let relay = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(relay_auth)
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(dest_auth)
        .build();

    let (o_d_st_c, o_d_st_l, _) = memory_stream_channel(16_384);
    let (o_d_dg_c, _o_d_dg_l, _, o_d_dg_b, _, _) = dg_pair_channel(1_500);
    let (o_r_st_c, o_r_st_l, _) = memory_stream_channel(16_384);
    let (o_r_dg_c, _o_r_dg_l, _, o_r_dg_b, _, _) = dg_pair_channel(1_500);
    let (r_d_st_c, r_d_st_l, _) = memory_stream_channel(16_384);
    let (r_d_dg_c, _r_d_dg_l, _, r_d_dg_b, _, _) = dg_pair_channel(1_500);

    origin.register_stream_carrier("direct-st", o_d_st_c).unwrap();
    origin.register_datagram_carrier("direct-dg", o_d_dg_c).unwrap();
    origin.register_stream_carrier("relay-st", o_r_st_c).unwrap();
    origin.register_datagram_carrier("relay-dg", o_r_dg_c).unwrap();

    for l in [o_d_st_l, r_d_st_l] {
        let d = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = d.serve_stream_listener(l).await;
        }));
    }
    {
        let r = Arc::clone(&relay);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = r.serve_stream_listener(o_r_st_l).await;
        }));
    }
    let _ing_d1 = dest.attach_datagram(o_d_dg_b).unwrap();
    let _ing_d2 = dest.attach_datagram(r_d_dg_b).unwrap();
    let _ing_r = relay.attach_datagram(o_r_dg_b).unwrap();

    // Publish ONE shared MultiStreamEp under "ep-a" and "ep-b", and ONE shared MultiDgEp under
    // "ep-dg-a" and "ep-dg-b".
    let st_opened = Arc::new(Mutex::new(Vec::new()));
    let shared_st_ep = Arc::new(MultiStreamEp {
        rt: tr.clone(),
        opened: Arc::clone(&st_opened),
    });
    let g_ep_a = dest
        .publish_stream_endpoint("ep-a", Arc::clone(&shared_st_ep) as Arc<dyn StreamEndpointHandler>)
        .unwrap();
    let g_ep_b = dest
        .publish_stream_endpoint("ep-b", shared_st_ep)
        .unwrap();

    let dg_opened = Arc::new(Mutex::new(Vec::new()));
    let shared_dg_ep = Arc::new(MultiDgEp {
        rt: tr.clone(),
        opened: Arc::clone(&dg_opened),
    });
    let g_dg_a = dest
        .publish_datagram_endpoint(
            "ep-dg-a",
            1_200,
            Arc::clone(&shared_dg_ep) as Arc<dyn DatagramEndpointHandler>,
        )
        .unwrap();
    let g_dg_b = dest
        .publish_datagram_endpoint("ep-dg-b", 1_200, shared_dg_ep)
        .unwrap();

    // Publish coexisting prefix ("relay/eu/", "relay/us/") + exact ("relay/eu/vip") Transits on
    // BOTH Stream and Datagram planes using ONE shared handler per plane!
    let st_tr_opened = Arc::new(Mutex::new(Vec::new()));
    let shared_st_tr = Arc::new(InspectStreamTransit {
        inner: StaticTransit::new(Arc::new(r_d_st_c), b"d".to_vec()),
        opened: Arc::clone(&st_tr_opened),
    });
    let g_st_eu = relay
        .publish_stream_transit_prefix(
            "relay/eu/",
            Arc::clone(&shared_st_tr) as Arc<dyn StreamTransitHandler>,
        )
        .unwrap();
    let g_st_us = relay
        .publish_stream_transit_prefix(
            "relay/us/",
            Arc::clone(&shared_st_tr) as Arc<dyn StreamTransitHandler>,
        )
        .unwrap();
    let g_st_vip = relay
        .publish_stream_transit("relay/eu/vip", shared_st_tr)
        .unwrap();

    let dg_tr_opened = Arc::new(Mutex::new(Vec::new()));
    let shared_dg_tr = Arc::new(InspectDgTransit {
        inner: StaticTransit::new(Arc::new(r_d_dg_c), b"d".to_vec()),
        opened: Arc::clone(&dg_tr_opened),
    });
    let g_dg_eu = relay
        .publish_datagram_transit_prefix(
            "relay/eu/",
            Arc::clone(&shared_dg_tr) as Arc<dyn DatagramTransitHandler>,
        )
        .unwrap();
    let g_dg_vip = relay
        .publish_datagram_transit("relay/eu/vip", shared_dg_tr)
        .unwrap();
    tr.drive_until_idle();

    // 1. Open 2 concurrent Stream sessions to "ep-a" + 1 to "ep-b", and 2 concurrent Datagram
    //    sessions to "ep-dg-a" + 1 to "ep-dg-b".
    let s_a1 = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-a",
            ExplicitPath::direct(1, "direct-st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let s_a2 = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-a",
            ExplicitPath::direct(2, "direct-st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let s_b = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-b",
            ExplicitPath::direct(3, "direct-st", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let d_a1 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg-a",
            1_200,
            ExplicitPath::direct(4, "direct-dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let d_a2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg-a",
            1_200,
            ExplicitPath::direct(5, "direct-dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let d_b = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg-b",
            1_200,
            ExplicitPath::direct(6, "direct-dg", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();

    // 2. Open Stream & Datagram Transit circuits across prefix + exact coexisting publications.
    let s_tr_eu = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-a",
            ExplicitPath::direct(7, "relay-st", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "relay/eu/bob")]),
        ))
        .unwrap()
        .unwrap();
    let s_tr_us = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-a",
            ExplicitPath::direct(8, "relay-st", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "relay/us/carol")]),
        ))
        .unwrap()
        .unwrap();
    let s_tr_vip = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "ep-a",
            ExplicitPath::direct(9, "relay-st", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "relay/eu/vip")]),
        ))
        .unwrap()
        .unwrap();
    let d_tr_eu = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg-a",
            1_200,
            ExplicitPath::direct(10, "relay-dg", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "relay/eu/bob")]),
        ))
        .unwrap()
        .unwrap();
    let d_tr_vip = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "ep-dg-a",
            1_200,
            ExplicitPath::direct(11, "relay-dg", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "relay/eu/vip")]),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // Verify Seam 4 Stream Endpoint SessionAuth: distinct non-zero SessionIds & exact targets!
    let st_auths = st_opened.lock().unwrap().clone();
    assert_eq!(st_auths.len(), 6); // s_a1, s_a2, s_b, s_tr_eu, s_tr_us, s_tr_vip
    let sa1_id = st_auths[0].session_id().unwrap();
    let sa2_id = st_auths[1].session_id().unwrap();
    let sb_id = st_auths[2].session_id().unwrap();
    assert_ne!(sa1_id.raw(), 0);
    assert_ne!(sa1_id, sa2_id);
    assert_ne!(sa1_id, sb_id);
    assert_eq!(
        st_auths[0].target(),
        Some(TargetRef::Endpoint {
            name: "ep-a",
            plane: Plane::Stream
        })
    );
    assert_eq!(
        st_auths[1].target(),
        Some(TargetRef::Endpoint {
            name: "ep-a",
            plane: Plane::Stream
        })
    );
    assert_eq!(
        st_auths[2].target(),
        Some(TargetRef::Endpoint {
            name: "ep-b",
            plane: Plane::Stream
        })
    );
    let sa1_claim_v1 = *st_auths[0].context::<usize>().unwrap();

    // Verify Seam 4 Datagram Endpoint SessionAuth: distinct non-zero SessionIds & exact targets!
    let dg_auths = dg_opened.lock().unwrap().clone();
    assert_eq!(dg_auths.len(), 5); // d_a1, d_a2, d_b, d_tr_eu, d_tr_vip
    let da1_id = dg_auths[0].session_id().unwrap();
    let da2_id = dg_auths[1].session_id().unwrap();
    let db_id = dg_auths[2].session_id().unwrap();
    assert_ne!(da1_id.raw(), 0);
    assert_ne!(da1_id, da2_id);
    assert_ne!(da1_id, db_id);
    assert_eq!(
        dg_auths[0].target(),
        Some(TargetRef::Endpoint {
            name: "ep-dg-a",
            plane: Plane::Datagram
        })
    );
    assert_eq!(
        dg_auths[2].target(),
        Some(TargetRef::Endpoint {
            name: "ep-dg-b",
            plane: Plane::Datagram
        })
    );
    let da1_claim_v1 = *dg_auths[0].context::<usize>().unwrap();

    // Verify Seam 4 Transit SessionAuth: stripped `subtarget` vs FULL unstripped `auth.target()`!
    let st_tr_list = st_tr_opened.lock().unwrap().clone();
    assert_eq!(st_tr_list.len(), 3);
    assert_eq!(st_tr_list[0].0, "bob");
    assert_eq!(
        st_tr_list[0].1.target(),
        Some(TargetRef::Transit {
            name: "relay/eu/bob",
            plane: Plane::Stream
        })
    );
    assert_eq!(st_tr_list[1].0, "carol");
    assert_eq!(
        st_tr_list[1].1.target(),
        Some(TargetRef::Transit {
            name: "relay/us/carol",
            plane: Plane::Stream
        })
    );
    assert_eq!(st_tr_list[2].0, "relay/eu/vip");
    assert_eq!(
        st_tr_list[2].1.target(),
        Some(TargetRef::Transit {
            name: "relay/eu/vip",
            plane: Plane::Stream
        })
    );

    let dg_tr_list = dg_tr_opened.lock().unwrap().clone();
    assert_eq!(dg_tr_list.len(), 2);
    assert_eq!(dg_tr_list[0].0, "bob");
    assert_eq!(
        dg_tr_list[0].1.target(),
        Some(TargetRef::Transit {
            name: "relay/eu/bob",
            plane: Plane::Datagram
        })
    );
    assert_eq!(dg_tr_list[1].0, "relay/eu/vip");
    assert_eq!(
        dg_tr_list[1].1.target(),
        Some(TargetRef::Transit {
            name: "relay/eu/vip",
            plane: Plane::Datagram
        })
    );

    // Advance virtual clock in 500ms steps across 2+ full renewal cycles (TTL = 10s -> refresh at 7.0..8.0s)!
    for _ in 0..40 {
        tr.advance_and_drive(Duration::from_millis(500));
    }

    // Verify Seam 4 AuthExtensions updated on renewal while `session_id()` and `target()` stayed
    // 100% immutable!
    assert_ne!(*st_auths[0].context::<usize>().unwrap(), sa1_claim_v1);
    assert_eq!(st_auths[0].session_id(), Some(sa1_id));
    assert_eq!(
        st_auths[0].target(),
        Some(TargetRef::Endpoint {
            name: "ep-a",
            plane: Plane::Stream
        })
    );
    assert_ne!(*dg_auths[0].context::<usize>().unwrap(), da1_claim_v1);
    assert_eq!(dg_auths[0].session_id(), Some(da1_id));
    assert_eq!(
        dg_auths[0].target(),
        Some(TargetRef::Endpoint {
            name: "ep-dg-a",
            plane: Plane::Datagram
        })
    );

    // Inspect recorded Dest AuthRequests: BOTH `local` and `external` inside `IntersectAuthorizer`
    // wrapped by `CopyMutateWrapper` MUST see identical `(session_id, publication_id)` and
    // `"normalized"` credential across setup AND >= 2 renewals for every concurrent session!
    let dl = dest_local_recs.lock().unwrap().clone();
    let de = dest_ext_recs.lock().unwrap().clone();
    assert_eq!(dl.len(), de.len());
    for (l, e) in dl.iter().zip(de.iter()) {
        assert_eq!(l.session_id, e.session_id);
        assert_eq!(l.publication_id, e.publication_id);
        assert_eq!(l.is_renewal, e.is_renewal);
        assert_eq!(l.credential, b"normalized");
        assert_eq!(e.credential, b"normalized");
        assert_eq!(l.peer, origin.public_key());
        assert!(!l.is_transit);
    }

    let check_session_history =
        |recs: &[RecordedAuth], sid: SessionId, expected_pub: PublicationId, expected_name: &str, expected_plane: Plane| {
            let matching: Vec<&RecordedAuth> = recs.iter().filter(|r| r.session_id == sid).collect();
            let setups = matching.iter().filter(|r| !r.is_renewal).count();
            let renewals = matching.iter().filter(|r| r.is_renewal).count();
            assert_eq!(setups, 1, "expected 1 setup for {sid:?}");
            assert!(
                renewals >= 2,
                "expected >= 2 renewals for {sid:?} ({expected_name}), got {renewals}"
            );
            for r in matching {
                assert_eq!(r.publication_id, expected_pub);
                assert_eq!(r.target_name, expected_name);
                assert_eq!(r.target_plane, expected_plane);
            }
        };

    check_session_history(&dl, sa1_id, g_ep_a.publication_id(), "ep-a", Plane::Stream);
    check_session_history(&dl, sa2_id, g_ep_a.publication_id(), "ep-a", Plane::Stream);
    check_session_history(&dl, sb_id, g_ep_b.publication_id(), "ep-b", Plane::Stream);
    check_session_history(&dl, da1_id, g_dg_a.publication_id(), "ep-dg-a", Plane::Datagram);
    check_session_history(&dl, da2_id, g_dg_a.publication_id(), "ep-dg-a", Plane::Datagram);
    check_session_history(&dl, db_id, g_dg_b.publication_id(), "ep-dg-b", Plane::Datagram);

    // Inspect recorded Relay Transit AuthRequests across prefix + exact coexisting publications
    // on BOTH Stream and Datagram planes across setup + >= 2 renewals!
    let rr = relay_recs.lock().unwrap().clone();
    for r in &rr {
        assert!(r.is_transit);
        assert_eq!(r.credential, b"normalized");
    }
    check_session_history(
        &rr,
        st_tr_list[0].1.session_id().unwrap(),
        g_st_eu.publication_id(),
        "relay/eu/bob",
        Plane::Stream,
    );
    check_session_history(
        &rr,
        st_tr_list[1].1.session_id().unwrap(),
        g_st_us.publication_id(),
        "relay/us/carol",
        Plane::Stream,
    );
    check_session_history(
        &rr,
        st_tr_list[2].1.session_id().unwrap(),
        g_st_vip.publication_id(),
        "relay/eu/vip",
        Plane::Stream,
    );
    check_session_history(
        &rr,
        dg_tr_list[0].1.session_id().unwrap(),
        g_dg_eu.publication_id(),
        "relay/eu/bob",
        Plane::Datagram,
    );
    check_session_history(
        &rr,
        dg_tr_list[1].1.session_id().unwrap(),
        g_dg_vip.publication_id(),
        "relay/eu/vip",
        Plane::Datagram,
    );
    assert_ne!(g_st_eu.publication_id(), g_st_vip.publication_id());
    assert_ne!(g_dg_eu.publication_id(), g_dg_vip.publication_id());

    drop((s_a1, s_a2, s_b, d_a1, d_a2, d_b, s_tr_eu, s_tr_us, s_tr_vip, d_tr_eu, d_tr_vip));
    tr.drive_until_idle();
}

#[test]
fn pr0009_12b_dynamic_revocation_streams_lag_respawn_coexistence_and_shutdown() {
    struct BuildTimeRevAuth {
        rx: Mutex<Option<RevocationReceiver>>,
    }
    impl Authorizer for BuildTimeRevAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
        fn revocation_streams(&self) -> Vec<RevocationReceiver> {
            self.rx.lock().unwrap().take().into_iter().collect()
        }
    }

    // -----------------------------------------------------------------------
    // Part 1: Post-build `add_revocation_stream` on scope with NO build-time streams
    //         + Peer/Endpoint/Transit/All + Lagged fail-closed metric fidelity
    //         + Dynamic-initial all-streams-closed RESPAWN!
    // -----------------------------------------------------------------------
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let relay = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        // Zero build-time revocation listener tasks spawned!
        assert_eq!(tr.spawner.spawn_count(), 0);

        let (st_c, st_l, _) = memory_stream_channel(16_384);
        let (r_in_c, r_in_l, _) = memory_stream_channel(16_384);
        let (r_out_c, r_out_l, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("st", st_c).unwrap();
        origin.register_stream_carrier("to-r", r_in_c).unwrap();
        let _ep = dest
            .publish_stream_endpoint("ep", Arc::new(StreamEcho { rt: tr.clone() }))
            .unwrap();
        let _tr_g = relay
            .publish_stream_transit("hop", Arc::new(StaticTransit::new(Arc::new(r_out_c), b"d".to_vec())))
            .unwrap();

        for l in [st_l, r_out_l] {
            let d = Arc::clone(&dest);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let _ = d.serve_stream_listener(l).await;
            }));
        }
        {
            let r = Arc::clone(&relay);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let _ = r.serve_stream_listener(r_in_l).await;
            }));
        }
        tr.drive_until_idle();

        // Register dynamic revocation streams post-build!
        let (tx1, rx1) = revocation_channel(2);
        dest.add_revocation_stream(rx1);
        let (r_tx, r_rx) = revocation_channel(4);
        relay.add_revocation_stream(r_rx);
        tr.drive_until_idle();

        let mut buf = [0u8; 4];

        // 1a. Revocation::Peer
        let mut s_peer = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(1, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tx1.send(Revocation::Peer(origin.public_key()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_peer.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocations_peer_total, 1);

        // 1b. Revocation::Endpoint
        let mut s_ep = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(2, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tx1.send(Revocation::Endpoint("ep".to_owned()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_ep.read(&mut buf)),
            Some(Err(CoreError::Unpublished))
        );
        assert_eq!(dest.stats().revocations_endpoint_total, 1);

        // 1c. Revocation::Transit
        let mut s_tr = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(3, "to-r", b"r".to_vec()).with_hops(vec![HopSpec::new(relay.public_key(), "hop")]),
            ))
            .unwrap()
            .unwrap();
        r_tx.send(Revocation::Transit("hop".to_owned()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_tr.read(&mut buf)),
            Some(Err(CoreError::HopRejected {
                index: 0,
                reason: Box::new(CoreError::Revoked),
            }))
        );
        assert_eq!(relay.stats().revocations_transit_total, 1);

        // 1d. Revocation::All
        let mut s_all = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(4, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tx1.send(Revocation::All);
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_all.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocations_scope_total, 1);
        assert_eq!(dest.stats().revocation_lag_invalidations_total, 0);

        // 1e. Overflow dynamic stream -> fail-closed `Lagged` increments `revocation_lag_invalidations_total`
        //     and NOT `revocations_scope_total`!
        let mut s_lag = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(5, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let unrelated = ScopeKeypair::generate().public_key();
        for _ in 0..8 {
            tx1.send(Revocation::Peer(unrelated));
        }
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_lag.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocation_lag_invalidations_total, 1);
        assert_eq!(dest.stats().revocations_scope_total, 1);

        // 1f. Mandatory dynamic-initial ALL-STREAMS-CLOSED RESPAWN test!
        drop(tx1);
        tr.drive_until_idle(); // listener observes Closed, sets running = false, and exits!
        let spawns_before = tr.spawner.spawn_count();
        let (tx2, rx2) = revocation_channel(2);
        dest.add_revocation_stream(rx2);
        assert_eq!(
            tr.spawner.spawn_count(),
            spawns_before + 1,
            "add_revocation_stream MUST respawn listener after all prior streams closed"
        );
        tr.drive_until_idle();

        // Verify normal revocation fires immediately on respawned listener!
        let mut s_respawn_1 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(6, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tx2.send(Revocation::Peer(origin.public_key()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_respawn_1.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );

        // Verify Lagged fail-closed invalidation ALSO fires on respawned listener!
        let mut s_respawn_2 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(7, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        for _ in 0..8 {
            tx2.send(Revocation::Peer(unrelated));
        }
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_respawn_2.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocation_lag_invalidations_total, 2);

        // Multiple dynamic streams: close one sender, verify remaining stream still works!
        let (tx3, rx3) = revocation_channel(4);
        dest.add_revocation_stream(rx3);
        drop(tx2);
        tr.drive_until_idle();
        let mut s_keep = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(8, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tx3.send(Revocation::Endpoint("ep".to_owned()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s_keep.read(&mut buf)),
            Some(Err(CoreError::Unpublished))
        );

        // Dynamic stream still revokes draining Stream session after `begin_shutdown()`, does NOT
        // block `is_drained()`, and exits cleanly when `Arc<ScopeInstance>` drops!
        let mut s_drain = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(9, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(!dest.is_drained());
        tx3.send(Revocation::All);
        tr.drive_until_idle();
        // Revocation tore down the draining Destination session immediately without waiting for
        // Origin's ST_FIN, so `dest.is_drained()` becomes true immediately while `s_drain` is still
        // open, and writing to `s_drain` observes `CoreError::Revoked`!
        assert!(
            dest.is_drained(),
            "dynamic revocation must abort draining session and never block ScopeInstance::is_drained()"
        );
        assert_eq!(
            tr.spawner.try_block_on(s_drain.write_all(b"x")),
            Some(Err(CoreError::Revoked))
        );
        drop(s_drain);
        tr.drive_until_idle();

        let weak_dest = dest.downgrade();
        assert!(origin.unregister_stream_carrier("st"));
        drop(_tr_g);
        drop(_ep);
        drop(dest);
        tr.drive_until_idle();
        assert!(weak_dest.upgrade().is_none());
        // Keep `tx3` alive past drop to prove listener exited via `alive_rx`!
        tx3.send(Revocation::All);
        assert_eq!(tr.drive_until_idle(), 0);
        drop(tx3);
    }

    // -----------------------------------------------------------------------
    // Part 2: Mandatory BUILD-TIME + DYNAMIC single-listener coexistence test
    //         AND build-time all-streams-closed respawn test!
    // -----------------------------------------------------------------------
    {
        let tr = TestRuntime::new();
        let (bt_tx, bt_rx) = revocation_channel(4);
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(BuildTimeRevAuth {
                rx: Mutex::new(Some(bt_rx)),
            }))
            .build();
        tr.drive_until_idle();

        let (st_c, st_l, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("st", st_c).unwrap();
        let _ep = dest
            .publish_stream_endpoint("ep", Arc::new(StreamEcho { rt: tr.clone() }))
            .unwrap();
        let d_srv = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = d_srv.serve_stream_listener(st_l).await;
        }));
        tr.drive_until_idle();

        // Single-listener coexistence: `bt_tx` stays completely QUIET, `add_revocation_stream`
        // MUST NOT spawn a duplicate listener, and `dyn_rx` MUST fire immediately!
        let spawns_before_dyn = tr.spawner.spawn_count();
        let (dyn_tx, dyn_rx) = revocation_channel(2);
        dest.add_revocation_stream(dyn_rx);
        assert_eq!(
            tr.spawner.spawn_count(),
            spawns_before_dyn,
            "add_revocation_stream MUST share the existing build-time revocation listener"
        );
        tr.drive_until_idle();

        let mut buf = [0u8; 4];

        // Dynamic normal event fires immediately while build-time stream stays quiet!
        let mut s1 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(1, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        dyn_tx.send(Revocation::Endpoint("ep".to_owned()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s1.read(&mut buf)),
            Some(Err(CoreError::Unpublished))
        );

        // Dynamic Lagged overflow fires immediately while build-time stream stays quiet!
        let mut s2 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(2, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let unrelated = ScopeKeypair::generate().public_key();
        for _ in 0..8 {
            dyn_tx.send(Revocation::Peer(unrelated));
        }
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s2.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocation_lag_invalidations_total, 1);

        // Quiet build-time stream is STILL active and revokes when later triggered!
        let mut s3 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(3, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        bt_tx.send(Revocation::Peer(origin.public_key()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s3.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );

        // Build-time all-streams-closed respawn: drop BOTH `bt_tx` and `dyn_tx`, drive until idle
        // so listener exits cleanly (`running = false`), then register a fresh stream and verify
        // BOTH normal revocation AND `Lagged` invalidation fire immediately!
        drop(bt_tx);
        drop(dyn_tx);
        tr.drive_until_idle();

        let spawns_before_respawn = tr.spawner.spawn_count();
        let (new_tx, new_rx) = revocation_channel(2);
        dest.add_revocation_stream(new_rx);
        assert_eq!(tr.spawner.spawn_count(), spawns_before_respawn + 1);
        tr.drive_until_idle();

        let mut s4 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(4, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        new_tx.send(Revocation::Endpoint("ep".to_owned()));
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s4.read(&mut buf)),
            Some(Err(CoreError::Unpublished))
        );

        let mut s5 = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(5, "st", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap();
        for _ in 0..8 {
            new_tx.send(Revocation::Peer(unrelated));
        }
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(s5.read(&mut buf)),
            Some(Err(CoreError::Revoked))
        );
        assert_eq!(dest.stats().revocation_lag_invalidations_total, 2);
    }
}

#[test]
fn pr0009_12b_concurrent_add_revocation_stream_respawn_and_drop_stress() {
    use std::sync::Barrier;
    use std::thread;

    // Stress concurrent `add_revocation_stream` calls from multiple OS threads racing
    // all-streams-closed listener exit and `ScopeInstance` drop -> zero panics, zero deadlocks,
    // zero lost wakeups, and zero leaked tasks under `TestSpawner`!
    for _ in 0..25 {
        let tr = TestRuntime::new();
        let scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let barrier = Arc::new(Barrier::new(5));

        let mut workers = Vec::new();
        for _ in 0..4 {
            let sc = Arc::clone(&scope);
            let bar = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                bar.wait();
                for _ in 0..6 {
                    let (tx, rx) = revocation_channel(4);
                    sc.add_revocation_stream(rx);
                    tx.send(Revocation::All);
                    // Drop `tx` immediately to force rapid all-streams-closed transitions!
                    drop(tx);
                }
            }));
        }

        let tr_drv = tr.clone();
        let bar_drv = Arc::clone(&barrier);
        let driver = thread::spawn(move || {
            bar_drv.wait();
            for _ in 0..24 {
                tr_drv.drive_until_idle();
                thread::yield_now();
            }
        });

        for h in workers {
            h.join().unwrap();
        }
        driver.join().unwrap();
        tr.drive_until_idle();

        // Every one of the 4 * 6 = 24 sent `Revocation::All` events MUST have been processed
        // (zero lost wakeups across concurrent add + exit/respawn transitions)!
        assert_eq!(
            scope.stats().revocations_scope_total,
            24,
            "zero lost wakeups across concurrent add_revocation_stream and exit/respawn cycles"
        );

        // Attach one more live stream, drop `scope` while keeping sender alive, drive until idle,
        // and verify zero leaked tasks!
        let (tx_final, rx_final) = revocation_channel(4);
        scope.add_revocation_stream(rx_final);
        tr.drive_until_idle();
        let weak = scope.downgrade();
        drop(scope);
        tr.drive_until_idle();
        assert!(weak.upgrade().is_none());
        tx_final.send(Revocation::All);
        assert_eq!(
            tr.drive_until_idle(),
            0,
            "listener task must have exited cleanly on ScopeInstance drop"
        );
        drop(tx_final);
    }
}

#[test]
fn v2_noise_ikpsk1_fail_closed_mismatch_and_live_rotation() {
    let tr = TestRuntime::new();
    let origin_kp = ScopeKeypair::generate();
    let dest_kp = ScopeKeypair::generate();

    let origin_psks = Arc::new(confluence_core::PskStore::new());
    let dest_psks = Arc::new(confluence_core::PskStore::new());

    let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
        .with_psk_provider(Arc::clone(&origin_psks) as Arc<dyn confluence_core::PskProvider>)
        .build();
    let dest = ScopeInstance::builder(dest_kp.clone(), tr.runtime.clone())
        .with_psk_provider(Arc::clone(&dest_psks) as Arc<dyn confluence_core::PskProvider>)
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let _ep = dest
        .publish_stream_endpoint("echo", Arc::new(StreamEcho { rt: tr.clone() }))
        .unwrap();

    let (carrier, listener, _mtu) = memory_stream_channel(16_384);
    origin.register_stream_carrier("mem", carrier).unwrap();
    let d_srv = Arc::clone(&dest);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = d_srv.serve_stream_listener(listener).await;
    }));
    tr.drive_until_idle();

    // 1. Missing PSK on originator fails closed immediately with Authentication.
    let err = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo",
            ExplicitPath::direct(1, "mem", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err, CoreError::Authentication);

    // 2. Mismatched PSKs fail closed silently (destination drops stream -> UnexpectedEof/Timeout).
    let psk_a = confluence_core::PresharedKey::generate();
    let psk_b = confluence_core::PresharedKey::generate();
    origin_psks.insert(dest.public_key(), psk_a);
    dest_psks.insert(origin.public_key(), psk_b);
    let err_mismatch = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo",
            ExplicitPath::direct(2, "mem", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        err_mismatch,
        CoreError::UnexpectedEof | CoreError::Authentication | CoreError::Timeout
    ));

    // 3. Live PSK rotation into matching pairwise key succeeds immediately without rebuild!
    let psk_v2 = confluence_core::PresharedKey::generate();
    origin_psks.insert(dest.public_key(), psk_v2.clone());
    dest_psks.insert(origin.public_key(), psk_v2);
    let mut st = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "echo",
            ExplicitPath::direct(3, "mem", b"d".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let res = tr.spawner.try_block_on(async {
        st.write_all(b"ikpsk1-ok").await?;
        let mut buf = [0u8; 9];
        st.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ikpsk1-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
}
