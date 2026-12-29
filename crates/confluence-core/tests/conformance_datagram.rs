//! End-to-end deterministic Datagram Plane conformance suite (Spec §§10.2–10.4).
//!
//! Covers direct & multi-hop flows, spoofed `reverse_mtu`, `MessageTooLarge`, staged 1.0 RTT
//! confirm/drop-abort, steady-state suppression of reordered empty `seq == 0`, `DatagramIngress`
//! lifecycle with no auto-close on `Rejected`, oversized `SETUP_FRAG` fragmentation/retries/
//! mid-reassembly cookie re-challenge/duplicate frag 0 re-ACK/`precheck_datagram_setup`,
//! multi-hop `SETUP_COOKIE` + 3 s `hold_for_cookie_retry`, live `MtuWatch` propagation + 5 s
//! transit drain window, in-band renewal with verifier idempotency, control-plane filters, and
//! graceful `begin_shutdown()` / `is_drained()`.

#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, CredentialProvider, CredentialRequest, Lease, SessionAuth,
};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramAdmission, DatagramCarrier, DatagramLink, DatagramLinkExt,
    DatagramListener, MtuWatch, TrySendError,
};
use confluence_core::constants::{DATAGRAM_MIN_MTU, DG_OVERHEAD};
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, StaticTransit, StreamEndpointHandler,
    StreamTransitHandler,
};
use confluence_core::path::{ExplicitPath, HopSpec, PathOutcome, PathSource};
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::{
    DatagramFaults, MemoryDatagramLink, MemoryDatagramPair, MemoryStreamPair, TestRuntime,
};
use confluence_core::{
    CoreError, Credential, E2eDatagram, E2eDatagramLink, LinkId, Node, PacketBuf, Plane, PublicKey,
    ScopeInstance, ScopeKeypair, ScopeLimits,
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

struct RecordingPathSource {
    outcomes: Mutex<Vec<(u64, PathOutcome)>>,
}

impl RecordingPathSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<(u64, PathOutcome)> {
        self.outcomes.lock().unwrap().clone()
    }
}

impl PathSource for RecordingPathSource {
    fn resolve_path(
        &self,
        _peer: PublicKey,
        _endpoint: &str,
        _plane: Plane,
    ) -> BoxFuture<'_, Result<ExplicitPath, CoreError>> {
        Box::pin(async { Err(CoreError::NoPath) })
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        self.outcomes.lock().unwrap().push((path_id, outcome));
    }
}

/// Datagram echo endpoint that records every received datagram payload and echoes it back.
struct DatagramEchoEndpoint {
    rt: TestRuntime,
    opens: Arc<AtomicUsize>,
    seen_payloads: Arc<Mutex<Vec<Vec<u8>>>>,
}

type PayloadLog = Arc<Mutex<Vec<Vec<u8>>>>;

impl DatagramEchoEndpoint {
    fn new(rt: &TestRuntime) -> (Arc<Self>, Arc<AtomicUsize>, PayloadLog) {
        let opens = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(Self {
                rt: rt.clone(),
                opens: Arc::clone(&opens),
                seen_payloads: Arc::clone(&seen),
            }),
            opens,
            seen,
        )
    }
}

impl DatagramEndpointHandler for DatagramEchoEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let seen = Arc::clone(&self.seen_payloads);
        let spawner = Arc::clone(&self.rt.runtime.spawner);
        Box::pin(async move {
            let pair = MemoryDatagramPair::pair(65_535);
            let b = pair.b;
            spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b.recv().await {
                    seen.lock().unwrap().push(pkt.payload().to_vec());
                    if b.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(pair.a as Arc<dyn DatagramLink>)
        })
    }
}

/// Controllable shared-link Datagram channel returning the SAME persistent `Arc<MemoryDatagramLink>`
/// (so `LinkId` deduplication and `DatagramFaults` / live MTU / packet capture work deterministically!).
#[derive(Clone)]
struct SharedDatagramCarrier {
    link: Arc<MemoryDatagramLink>,
}

struct SingleDatagramListener {
    rx: async_channel::Receiver<Arc<MemoryDatagramLink>>,
}

struct SharedLinkBundle {
    carrier: SharedDatagramCarrier,
    listener: SingleDatagramListener,
    a_faults: DatagramFaults,
    b_faults: DatagramFaults,
    a_link: Arc<MemoryDatagramLink>,
    b_link: Arc<MemoryDatagramLink>,
}

fn shared_datagram_channel(mtu: u16) -> SharedLinkBundle {
    let pair = MemoryDatagramPair::with_source_tags(mtu, [0x77; 16], [0x88; 16]);
    let a_link = pair.a;
    let b_link = pair.b;
    let (tx, rx) = async_channel::bounded(1);
    let _ = tx.try_send(Arc::clone(&b_link));
    SharedLinkBundle {
        carrier: SharedDatagramCarrier {
            link: Arc::clone(&a_link),
        },
        listener: SingleDatagramListener { rx },
        a_faults: pair.a_faults,
        b_faults: pair.b_faults,
        a_link,
        b_link,
    }
}

impl DatagramCarrier for SharedDatagramCarrier {
    type Link = Arc<MemoryDatagramLink>;

    fn caps(&self) -> ChannelCaps {
        self.link.caps()
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(Arc::clone(&self.link))
    }
}

impl DatagramListener for SingleDatagramListener {
    type Link = Arc<MemoryDatagramLink>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.rx.recv().await.map_err(|_| CoreError::Closed)
    }
}

fn static_dg_transit<C: DatagramCarrier>(
    carrier: C,
    locator: Vec<u8>,
) -> Arc<dyn DatagramTransitHandler> {
    Arc::new(StaticTransit::new(Arc::new(carrier), locator))
}

fn spawn_scope_dg_listener<L: DatagramListener>(
    rt: &TestRuntime,
    scope: &Arc<ScopeInstance>,
    listener: L,
) {
    let s = Arc::clone(scope);
    rt.runtime.spawner.spawn(Box::pin(async move {
        let _ = s.serve_datagram_listener(listener).await;
    }));
}

fn run_with_clock<F: core::future::Future>(
    rt: &TestRuntime,
    fut: F,
    step: Duration,
    max_steps: usize,
) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let flag = Arc::new(AtomicBool::new(true));
    struct FlagWake(Arc<AtomicBool>);
    impl std::task::Wake for FlagWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }
    let waker = core::task::Waker::from(Arc::new(FlagWake(Arc::clone(&flag))));
    let mut cx = Context::from_waker(&waker);

    for _ in 0..=max_steps {
        loop {
            if flag.swap(false, Ordering::AcqRel) {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    rt.drive_until_idle();
                    return out;
                }
            }
            let polls = rt.drive_until_idle();
            if polls == 0 && !flag.load(Ordering::Acquire) {
                break;
            }
        }
        rt.clock.advance(step);
    }
    panic!("future did not complete within {} virtual clock steps", max_steps);
}

// ---------------------------------------------------------------------------
// 1. Direct & 2-Hop Flows, Spoofed reverse_mtu Ignored, and MessageTooLarge Without Closing
// ---------------------------------------------------------------------------

#[test]
fn datagram_direct_and_multihop_spoofed_reverse_mtu_and_message_too_large() {
    /// Wrapper link that spoofs cleartext `SETUP_OK.reverse_mtu` (bytes 2..4) to 60000 on recv.
    struct SpoofingLink {
        inner: Arc<MemoryDatagramLink>,
        id: LinkId,
    }
    impl DatagramLink for SpoofingLink {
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
            match self.inner.poll_recv(cx) {
                Poll::Ready(Ok(mut pkt)) => {
                    if pkt.len() >= 4 && pkt.payload()[0] == 0x12 {
                        pkt.payload_mut()[2..4].copy_from_slice(&60_000u16.to_be_bytes());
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

    struct SpoofingCarrier(Arc<SpoofingLink>);
    impl DatagramCarrier for SpoofingCarrier {
        type Link = Arc<SpoofingLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let hop1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let direct = shared_datagram_channel(1_500);
    let a_h0 = shared_datagram_channel(2_000);
    let h0_h1 = shared_datagram_channel(1_400);
    let h1_b = shared_datagram_channel(1_600);

    let spoofing_link = Arc::new(SpoofingLink {
        inner: Arc::clone(&a_h0.a_link),
        id: LinkId::allocate(),
    });

    origin
        .register_datagram_carrier("direct", direct.carrier.clone())
        .unwrap();
    origin
        .register_datagram_carrier("spoof_h0", SpoofingCarrier(spoofing_link))
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-h1", static_dg_transit(h0_h1.carrier.clone(), b"h1".to_vec()))
        .unwrap();
    let _t1 = hop1
        .publish_datagram_transit("to-b", static_dg_transit(h1_b.carrier.clone(), b"b".to_vec()))
        .unwrap();

    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    spawn_scope_dg_listener(&tr, &dest, direct.listener);
    spawn_scope_dg_listener(&tr, &hop0, a_h0.listener);
    spawn_scope_dg_listener(&tr, &hop1, h0_h1.listener);
    spawn_scope_dg_listener(&tr, &dest, h1_b.listener);
    tr.drive_until_idle();

    let res = tr.spawner.try_block_on(async {
        // Direct A -> B with MessageTooLarge check (no wire TX, session stays open!).
        let dg = origin
            .dial_datagram_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(1, "direct", b"b".to_vec()),
            )
            .await?;
        let max_p = dg.max_payload();
        assert_eq!(max_p, 1_500 - DG_OVERHEAD);

        direct.a_faults.set_capture(true);
        let oversized = vec![0xEE; max_p + 1];
        assert_eq!(
            dg.send(PacketBuf::from_payload(&oversized)),
            Err(CoreError::MessageTooLarge(max_p))
        );
        assert_eq!(
            dg.send_wait(PacketBuf::from_payload(&oversized)).await,
            Err(CoreError::MessageTooLarge(max_p))
        );
        // Zero packets transmitted on wire for oversized sends!
        assert!(direct.a_faults.drain_captured().is_empty());

        // Session is still healthy and echoes exact max_payload bytes!
        let max_valid = vec![0x5A; max_p];
        dg.send(PacketBuf::from_payload(&max_valid))?;
        let echoed = dg.recv().await?;
        assert_eq!(echoed.payload(), max_valid.as_slice());

        // 2-hop A -> H0 -> H1 -> B with spoofed cleartext reverse_mtu=60000 -> MUST derive 1400!
        let mut p2 = ExplicitPath::direct(2, "spoof_h0", b"h0".to_vec());
        p2.hops = vec![
            HopSpec {
                peer: hop0.public_key(),
                target: "to-h1".into(),
            },
            HopSpec {
                peer: hop1.public_key(),
                target: "to-b".into(),
            },
        ];
        let dg2 = origin
            .dial_datagram_via(dest.public_key(), "echo", 1_200, p2)
            .await?;
        assert_eq!(dg2.mtu(), 1_400);
        assert_eq!(dg2.max_payload(), 1_400 - DG_OVERHEAD);
        dg2.send(PacketBuf::from_payload(b"hello-2hop-dg"))?;
        let r2 = dg2.recv().await?;
        assert_eq!(r2.payload(), b"hello-2hop-dg");
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    assert!(
        outcomes
            .snapshot()
            .contains(&(2, PathOutcome::Established { mtu: 1_400 }))
    );
}

// ---------------------------------------------------------------------------
// 2. Staged 1.0 RTT Deferred Open, Drop-Abort & Steady-State Reordered seq == 0 Suppression
// ---------------------------------------------------------------------------

#[test]
fn datagram_staged_deferred_open_confirm_drop_abort_and_reordered_seq0_suppression() {
    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("mem", chan.carrier.clone())
        .unwrap();
    let (echo, opens, seen_payloads) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    spawn_scope_dg_listener(&tr, &dest, chan.listener);
    tr.drive_until_idle();

    // Stage #1: 0 handler opens; drop-abort cleanly with PathOutcome::Closed.
    let res1 = tr.spawner.try_block_on(async {
        let staged = origin
            .dial_datagram_staged_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(11, "mem", b"b".to_vec()),
            )
            .await?;
        assert_eq!(opens.load(Ordering::SeqCst), 0);
        drop(staged);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res1, Some(Ok(())));
    tr.drive_until_idle();
    assert_eq!(opens.load(Ordering::SeqCst), 0);
    assert_eq!(dest.stats().pending_setups, 0);
    assert!(outcomes.snapshot().contains(&(11, PathOutcome::Closed)));

    // Stage #2: Reorder empty `seq == 0` confirmation BEHIND `seq == 1 ("first-real")`!
    // Destination confirms on `seq == 1`, delivers `"first-real"`, then receives delayed empty
    // `seq == 0` in steady state and MUST suppress it (never delivering `b""` to app!).
    let res2 = tr.spawner.try_block_on(async {
        let staged = origin
            .dial_datagram_staged_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(12, "mem", b"b".to_vec()),
            )
            .await?;
        assert_eq!(opens.load(Ordering::SeqCst), 0);

        // Arm single-pair reorder so `seq == 0` (from confirm) is swapped behind `seq == 1`!
        chan.a_faults.reorder_next_pair();
        let dg = staged.confirm().await?;
        // Send seq == 1 immediately so the wire delivers [seq=1, seq=0]!
        dg.send(PacketBuf::from_payload(b"first-real"))?;

        let r1 = dg.recv().await?;
        assert_eq!(r1.payload(), b"first-real");

        // Send seq == 2 and verify it arrives cleanly with NO spurious empty datagram!
        dg.send(PacketBuf::from_payload(b"second-real"))?;
        let r2 = dg.recv().await?;
        assert_eq!(r2.payload(), b"second-real");
        Ok::<(), CoreError>(())
    });
    assert_eq!(res2, Some(Ok(())));
    tr.drive_until_idle();

    assert_eq!(opens.load(Ordering::SeqCst), 1);
    let app_seen = seen_payloads.lock().unwrap().clone();
    assert_eq!(
        app_seen,
        vec![b"first-real".to_vec(), b"second-real".to_vec()],
        "empty seq==0 confirm packet MUST be suppressed even when reordered into steady state"
    );
}

// ---------------------------------------------------------------------------
// 3. DatagramIngress Admission Lifecycle (Idle -> Pending -> Rejected -> Pending -> Admitted)
//    with NO Auto-Close / NO Idle Timeout on Rejected
// ---------------------------------------------------------------------------

#[test]
fn datagram_ingress_admission_lifecycle_and_no_auto_close_on_rejected() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("mem", chan.carrier.clone())
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("good", 1_200, echo).unwrap();

    // Attach link explicitly to observe DatagramIngress state transitions directly!
    let ingress = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    assert_eq!(ingress.admission(), DatagramAdmission::Idle);
    assert_eq!(tr.spawner.try_block_on(ingress.closed()), None);

    // Step 1: Dial unpublished endpoint -> admission transitions Idle -> Pending -> Rejected!
    let err = tr.spawner.try_block_on(origin.dial_datagram_via(
        dest.public_key(),
        "nope",
        1_200,
        ExplicitPath::direct(1, "mem", b"b".to_vec()),
    ));
    assert_eq!(err.unwrap().unwrap_err(), CoreError::Unpublished);
    assert_eq!(ingress.admission(), DatagramAdmission::Rejected);
    assert_eq!(tr.spawner.try_block_on(ingress.closed()), None);

    // Step 2: Advance VirtualClock by 120 seconds — MUST NOT auto-close or idle-timeout!
    tr.advance_and_drive(Duration::from_secs(120));
    assert_eq!(tr.spawner.try_block_on(ingress.closed()), None);
    assert_eq!(ingress.admission(), DatagramAdmission::Rejected);

    // Step 3: Dial valid published endpoint on the SAME link -> Rejected -> Pending -> Admitted!
    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "good",
            1_200,
            ExplicitPath::direct(2, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(ingress.admission(), DatagramAdmission::Admitted);
    assert_eq!(tr.spawner.try_block_on(ingress.closed()), None);

    // Step 4: Sticky Admitted: a subsequent rejected dial on the same link stays Admitted!
    let err2 = tr.spawner.try_block_on(origin.dial_datagram_via(
        dest.public_key(),
        "still-nope",
        1_200,
        ExplicitPath::direct(3, "mem", b"b".to_vec()),
    ));
    assert_eq!(err2.unwrap().unwrap_err(), CoreError::Unpublished);
    assert_eq!(ingress.admission(), DatagramAdmission::Admitted);
    drop(dg);
}

// ---------------------------------------------------------------------------
// 4. Oversized SETUP_FRAG Fragmentation (2..=8), [150, 300, 600] ms Retries,
//    Mid-Reassembly under_load Cookie Re-Challenge, Duplicate Frag 0 Re-ACK & Precheck
// ---------------------------------------------------------------------------

#[test]
fn datagram_oversized_setup_fragmentation_retries_mid_reassembly_cookie_and_precheck() {
    /// Returns a max-size 128 B credential for every verifier so a 2-hop SETUP_FWD exceeds 1200 B!
    struct LargeCreds;
    impl CredentialProvider for LargeCreds {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            Box::pin(async { Ok(Credential::from_slice(&[0xCC; 128]).unwrap()) })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_credentials(Arc::new(LargeCreds))
        .build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let hop1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    // Use 4-hop chain (or 3 hops + 128 B creds each -> ~1350 B SETUP_FWD > 1200 B MTU -> 2 SETUP_FRAG packets!).
    let hop2 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h0 = shared_datagram_channel(1_200);
    let h0_h1 = shared_datagram_channel(1_200);
    let h1_h2 = shared_datagram_channel(1_200);
    let h2_b = shared_datagram_channel(1_200);

    let hop0_t = "transit-target-hop-zero-long-name-padding-to-exceed-1200-bytes-aa";
    let hop1_t = "transit-target-hop-one-long-name-padding-to-exceed-1200-bytes-bbb";
    let hop2_t = "transit-target-hop-two-long-name-padding-to-exceed-1200-bytes-ccc";
    let ep_name = "endpoint-long-name-padding-to-guarantee-setup-fragmentation-ddd";

    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit(hop0_t, static_dg_transit(h0_h1.carrier.clone(), b"1".to_vec()))
        .unwrap();
    let _t1 = hop1
        .publish_datagram_transit(hop1_t, static_dg_transit(h1_h2.carrier.clone(), b"2".to_vec()))
        .unwrap();
    let _t2 = hop2
        .publish_datagram_transit(hop2_t, static_dg_transit(h2_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest
        .publish_datagram_endpoint(ep_name, 1_152, echo)
        .unwrap();

    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&hop0)).unwrap();

    let node_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_datagram_listener(a_h0.listener).await;
    }));
    spawn_scope_dg_listener(&tr, &hop1, h0_h1.listener);
    spawn_scope_dg_listener(&tr, &hop2, h1_h2.listener);
    spawn_scope_dg_listener(&tr, &dest, h2_b.listener);
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec());
    path.hops = vec![
        HopSpec {
            peer: hop0.public_key(),
            target: hop0_t.into(),
        },
        HopSpec {
            peer: hop1.public_key(),
            target: hop1_t.into(),
        },
        HopSpec {
            peer: hop2.public_key(),
            target: hop2_t.into(),
        },
    ];

    // Part A: Drop first 2 packets (the entire initial SETUP_FRAG burst!) -> Origin retransmits at
    // 150 ms, receives SETUP_FRAG_ACK strictly post-authenticate, and establishes cleanly!
    a_h0.a_faults.set_capture(true);
    a_h0.b_faults.set_capture(true);
    a_h0.a_faults.drop_next(2);

    let dg = run_with_clock(
        &tr,
        origin.dial_datagram_via(dest.public_key(), ep_name, 1_152, path.clone()),
        Duration::from_millis(50),
        40,
    )
    .unwrap();

    let sent_wire = a_h0.a_faults.drain_captured();
    let recv_wire = a_h0.b_faults.drain_captured();
    let frag_pkts: Vec<&PacketBuf> = sent_wire
        .iter()
        .filter(|p| !p.is_empty() && p.payload()[0] == 0x15)
        .collect();
    assert!(
        frag_pkts.len() >= 2,
        "expected oversized SETUP_FWD to fragment into >= 2 SETUP_FRAG packets, got {}",
        frag_pkts.len()
    );
    assert!(
        recv_wire
            .iter()
            .any(|p| !p.is_empty() && p.payload()[0] == 0x16),
        "expected SETUP_FRAG_ACK (0x16) from hop0"
    );

    // Test precheck_datagram_setup on BOTH ScopeInstance and Node using captured frag 0 & frag 1!
    let frag0 = frag_pkts
        .iter()
        .find(|p| p.payload().get(1) == Some(&0))
        .unwrap();
    let frag1 = frag_pkts
        .iter()
        .find(|p| p.payload().get(1) == Some(&1))
        .unwrap();
    assert!(hop0.precheck_datagram_setup(frag0.payload()));
    assert!(node.precheck_datagram_setup(frag0.payload()));
    assert!(!hop0.precheck_datagram_setup(frag1.payload()));
    // Tampering inside hop0's leading encrypted segment invalidates mac1 -> precheck returns false!
    let mut bad_frag0 = frag0.payload().to_vec();
    bad_frag0[48] ^= 0x01;
    assert!(!hop0.precheck_datagram_setup(&bad_frag0));
    assert!(!node.precheck_datagram_setup(&bad_frag0));

    // Part B: Duplicate frag 0 replay after completion MUST re-emit SETUP_FRAG_ACK without
    // re-running setup (`hop0.stats().datagram.transit.setup_attempts` MUST NOT increment!).
    let attempts_before = hop0.stats().datagram.transit.setup_attempts;
    let _ = a_h0.b_faults.drain_captured();
    a_h0.a_link.try_send((*frag0).clone()).unwrap();
    tr.drive_until_idle();
    let reack_wire = a_h0.b_faults.drain_captured();
    assert!(
        reack_wire
            .iter()
            .any(|p| !p.is_empty() && p.payload()[0] == 0x16),
        "duplicate frag 0 MUST re-emit SETUP_FRAG_ACK"
    );
    assert_eq!(hop0.stats().datagram.transit.setup_attempts, attempts_before);

    // Verify established fragmented circuit carries datagrams cleanly!
    let echo_ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"frag-circuit-ok"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"frag-circuit-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(echo_ok, Some(Ok(())));
    drop(dg);
    tr.drive_until_idle();

    // Part C: Mid-reassembly `under_load` flip!
    // Intercept frag 0 manually: send frag 0 while `!under_load`, then flip `hop0.set_under_load(Some(true))`,
    // then send frag 1 -> hop0 re-evaluates load, emits SETUP_COOKIE (0x14), and MUST drop FragmentReceipt
    // WITHOUT sending SETUP_FRAG_ACK (0x16)!
    let a_h0_mid = shared_datagram_channel(1_200);
    // Attach directly to hop0 (node-mounted, so attach on node!).
    let _ing = node.attach_datagram(Arc::clone(&a_h0_mid.b_link)).unwrap();
    // Build a fresh fragmented burst by capturing from a throwaway dial against a closed/capturing channel.
    let cap_chan = shared_datagram_channel(1_200);
    cap_chan.a_faults.set_capture(true);
    origin
        .register_datagram_carrier("cap", cap_chan.carrier.clone())
        .unwrap();
    let mut cap_path = path.clone();
    cap_path.id = 99;
    cap_path.first_channel = "cap".into();
    // Start dial in background so it transmits frag 0 + frag 1 into cap_chan.
    let o_bg = Arc::clone(&origin);
    let dest_pk = dest.public_key();
    let ep_owned = ep_name.to_owned();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = o_bg
            .dial_datagram_via(dest_pk, &ep_owned, 1_152, cap_path)
            .await;
    }));
    tr.drive_until_idle();
    let captured_frags: Vec<PacketBuf> = cap_chan
        .a_faults
        .drain_captured()
        .into_iter()
        .filter(|p| !p.is_empty() && p.payload()[0] == 0x15)
        .collect();
    assert!(captured_frags.len() >= 2);
    let f0 = captured_frags[0].clone();
    let f_rest = captured_frags[1..].to_vec();

    a_h0_mid.b_faults.set_capture(true);
    // Deliver frag 0 while !under_load -> enters reassembler.
    assert!(!hop0.stats().under_load);
    a_h0_mid.a_link.try_send(f0).unwrap();
    tr.drive_until_idle();
    assert!(a_h0_mid.b_faults.drain_captured().is_empty());

    // Flip under_load ON mid-reassembly BEFORE delivering remaining fragments!
    hop0.set_under_load(Some(true));
    for f in f_rest {
        a_h0_mid.a_link.try_send(f).unwrap();
    }
    tr.drive_until_idle();

    let mid_replies = a_h0_mid.b_faults.drain_captured();
    assert!(
        mid_replies
            .iter()
            .any(|p| !p.is_empty() && p.payload()[0] == 0x14),
        "expected SETUP_COOKIE (0x14) after mid-reassembly under_load flip"
    );
    assert!(
        !mid_replies
            .iter()
            .any(|p| !p.is_empty() && p.payload()[0] == 0x16),
        "MUST NOT emit SETUP_FRAG_ACK (0x16) when mid-reassembly cookie challenge fires!"
    );

    // Part D: precheck_datagram_setup returns false once admission closes!
    hop0.begin_shutdown();
    assert!(!hop0.precheck_datagram_setup(frag0.payload()));
    assert!(!node.precheck_datagram_setup(frag0.payload()));
}

// ---------------------------------------------------------------------------
// 5. Multi-Hop SETUP_COOKIE, 3 s hold_for_cookie_retry & Duplicate Challenge CookieRequired
// ---------------------------------------------------------------------------

#[test]
fn datagram_multihop_cookie_retry_3s_port_hold_and_duplicate_challenge() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    spawn_scope_dg_listener(&tr, &hop0, a_h0.listener);
    spawn_scope_dg_listener(&tr, &dest, h0_b.listener);
    tr.drive_until_idle();

    // Force BOTH hop0 and dest under load!
    // When dest challenges hop0 with SETUP_COOKIE, hop0 retains its outbound DatagramPort to dest
    // for 3 s (`hold_for_cookie_retry`) preserving source_tag/port, and retries succeed cleanly!
    hop0.set_under_load(Some(true));
    dest.set_under_load(Some(true));

    let mut path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();
    assert_eq!(hop0.stats().mac2_challenges_total, 1);
    assert_eq!(dest.stats().mac2_challenges_total, 1);

    // Confirm data flows over the cookie-retried circuit!
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"dg-cookie-ok"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"dg-cookie-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));
    drop(dg);
    tr.drive_until_idle();

    // Verify 3 s `hold_for_cookie_retry` retains hop0's outbound DatagramPort until 3 s elapse!
    // At t = 0 (circuit dropped), hop0 still has 2 ports (inbound a_h0 + held outbound h0_b)!
    assert_eq!(hop0.stats().active_datagram_ports, 2);
    tr.advance_and_drive(Duration::from_millis(2_900));
    assert_eq!(hop0.stats().active_datagram_ports, 2);
    // At t = 3.0 s+, hold_for_cookie_retry expires and outbound-only port h0_b retires cleanly!
    tr.advance_and_drive(Duration::from_millis(200));
    assert_eq!(hop0.stats().active_datagram_ports, 1);

    // Verify duplicate challenge from same responder fails cleanly with CoreError::CookieRequired!
    // Simulate NAT rebinding on the server-side link (`source_tag()` increments per lookup) so
    // the second setup attempt receives a fresh challenge from the same hop -> CookieRequired!
    struct RebindingTagLink {
        inner: Arc<MemoryDatagramLink>,
        counter: AtomicUsize,
        id: LinkId,
    }
    impl DatagramLink for RebindingTagLink {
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
            let n = self.counter.fetch_add(1, Ordering::AcqRel) as u64;
            let mut tag = [0u8; 16];
            tag[..8].copy_from_slice(&n.to_be_bytes());
            tag
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }
    let rebind = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("rebind", rebind.carrier.clone())
        .unwrap();
    let _ing = dest
        .attach_datagram(RebindingTagLink {
            inner: Arc::clone(&rebind.b_link),
            counter: AtomicUsize::new(1),
            id: LinkId::allocate(),
        })
        .unwrap();
    tr.drive_until_idle();

    let dup_err = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(2, "rebind", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(dup_err, CoreError::CookieRequired);
}

// ---------------------------------------------------------------------------
// 6. Live MtuWatch Propagation (Origin/Transit/Dest), Stale Epoch Ignored & 5 s Transit Drain
// ---------------------------------------------------------------------------

#[test]
fn datagram_live_mtu_propagation_stale_epoch_and_5s_transit_drain_window() {
    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);

    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    spawn_scope_dg_listener(&tr, &hop0, a_h0.listener);
    spawn_scope_dg_listener(&tr, &dest, h0_b.listener);
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(77, "to_h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(dg.mtu(), 1_500);
    assert_eq!(dg.max_payload(), 1_500 - DG_OVERHEAD);

    // 1. Origin local MtuWatch drops 1500 -> 1400.
    a_h0.a_faults.set_mtu(1_400);
    tr.drive_until_idle();
    assert_eq!(dg.mtu(), 1_400);
    assert_eq!(dg.max_payload(), 1_400 - DG_OVERHEAD);
    assert!(
        outcomes
            .snapshot()
            .contains(&(77, PathOutcome::MtuChanged { mtu: 1_400 }))
    );

    // 2. Transit H0->B MtuWatch drops 1500 -> 1300 -> DG_MTU -> Origin -> DG_MTU_ACK!
    a_h0.b_faults.set_capture(true);
    h0_b.a_faults.set_mtu(1_300);
    tr.drive_until_idle();
    assert_eq!(dg.mtu(), 1_300);
    assert_eq!(dg.max_payload(), 1_300 - DG_OVERHEAD);
    assert!(
        outcomes
            .snapshot()
            .contains(&(77, PathOutcome::MtuChanged { mtu: 1_300 }))
    );
    let captured_from_h0 = a_h0.b_faults.drain_captured();
    let old_dg_mtu = captured_from_h0
        .iter()
        .find(|p| !p.is_empty() && p.payload()[0] == 0x24)
        .cloned()
        .expect("expected DG_MTU (0x24) from transit");

    // 3. Destination B MtuWatch drops 1500 -> 1250 -> DG_MTU -> H0 -> Origin -> DG_MTU_ACK!
    h0_b.b_faults.set_mtu(1_250);
    tr.drive_until_idle();
    assert_eq!(dg.mtu(), 1_250);
    assert_eq!(dg.max_payload(), 1_250 - DG_OVERHEAD);
    assert!(
        outcomes
            .snapshot()
            .contains(&(77, PathOutcome::MtuChanged { mtu: 1_250 }))
    );

    // 4. Replaying stale DG_MTU (epoch 1, mtu=1300) is ignored — MTU stays 1250 and session works!
    a_h0.b_link.try_send(old_dg_mtu).unwrap();
    tr.drive_until_idle();
    assert_eq!(dg.mtu(), 1_250);
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"after-stale-mtu"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"after-stale-mtu");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));

    // 5. Floor violation at Transit H0->B (1100 < 1200):
    // H0 reports DG_MTU(1100) upstream and enters 5 s drain window -> Origin receives 1100 < 1200,
    // sends authenticated e2e::DG_CLOSE(MtuTooSmall(1100)) through H0's drain window to B, and
    // BOTH Origin and Destination tear down cleanly!
    h0_b.a_faults.set_mtu(1_100);
    tr.drive_until_idle();

    let err = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap_err();
    assert_eq!(err, CoreError::MtuTooSmall(1_100));
    assert_eq!(dest.stats().datagram.destination.active_sessions, 0);

    // Advance 5 s so H0's transit drain window completes cleanly!
    tr.advance_and_drive(Duration::from_secs(6));
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 0);

    // 6. Verify silent-Origin transit floor drain timeout (5 s REPORT_TIMEOUT):
    h0_b.a_faults.set_mtu(1_500);
    h0_b.b_faults.set_mtu(1_500);
    a_h0.a_faults.set_mtu(1_500);
    let dg2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 1);

    // Drop ALL packets from H0 -> A so Origin never hears DG_MTU and never sends DG_CLOSE!
    a_h0.b_faults.drop_next(100);
    h0_b.a_faults.set_mtu(1_100);
    tr.drive_until_idle();
    // At t + 4 s, H0 is STILL inside the 5 s drain window!
    tr.advance_and_drive(Duration::from_secs(4));
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 1);
    // At t + 5 s+, H0 exits the drain window cleanly!
    tr.advance_and_drive(Duration::from_secs(2));
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 0);
    drop(dg2);
}

// ---------------------------------------------------------------------------
// 7. Multi-Hop In-Band Datagram Renewal: Verifier Idempotency, Retryable Creds, Denial & Expiry
// ---------------------------------------------------------------------------

#[test]
fn datagram_multihop_in_band_renewal_idempotency_retry_denial_and_expiry() {
    struct CountingDestAuth {
        ttl: Duration,
        renewal_calls: AtomicUsize,
        deny_renewals: AtomicBool,
        hang_renewals: AtomicBool,
    }
    impl Authorizer for CountingDestAuth {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let ttl = self.ttl;
            let is_ren = req.is_renewal;
            if is_ren {
                self.renewal_calls.fetch_add(1, Ordering::SeqCst);
            }
            let deny = is_ren && self.deny_renewals.load(Ordering::Acquire);
            let hang = is_ren && self.hang_renewals.load(Ordering::Acquire);
            Box::pin(async move {
                if hang {
                    core::future::pending::<()>().await;
                }
                if deny {
                    Err(AuthDenied::Denied)
                } else {
                    Ok(Lease::new(ttl))
                }
            })
        }
    }

    struct FlakyHopCreds {
        hop_pk: PublicKey,
        failed_once: AtomicBool,
    }
    impl CredentialProvider for FlakyHopCreds {
        fn credential<'a>(
            &'a self,
            req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            Box::pin(async move {
                if req.is_refresh
                    && req.verifier == self.hop_pk
                    && !self.failed_once.swap(true, Ordering::AcqRel)
                {
                    return Err(CoreError::TargetUnreachable);
                }
                Ok(Credential::from_slice(b"dg-tok").unwrap())
            })
        }
    }

    let tr = TestRuntime::new();
    let hop0_kp = ScopeKeypair::generate();
    let dest_auth = Arc::new(CountingDestAuth {
        ttl: Duration::from_secs(12),
        renewal_calls: AtomicUsize::new(0),
        deny_renewals: AtomicBool::new(false),
        hang_renewals: AtomicBool::new(false),
    });

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_credentials(Arc::new(FlakyHopCreds {
            hop_pk: hop0_kp.public_key(),
            failed_once: AtomicBool::new(false),
        }))
        .build();
    let hop0 = confluence_core::testing::test_scope_builder(hop0_kp, tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(10))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(dest_auth.clone())
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    spawn_scope_dg_listener(&tr, &hop0, a_h0.listener);
    spawn_scope_dg_listener(&tr, &dest, h0_b.listener);
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path.clone()))
        .unwrap()
        .unwrap();

    // Advance to t = 7 s (right before Endpoint's 70–80% renewal window [8.4s, 9.6s]), then
    // arm a single drop on B -> H0 so the FIRST `DG_RENEW_OK` is lost on the wire!
    for _ in 0..70 {
        tr.advance_and_drive(Duration::from_millis(100));
    }
    h0_b.b_faults.drop_next(1);

    // Advance until Endpoint completes its first renewal (now up to t = 11.5 s).
    let mut observed_retry = false;
    for _ in 0..45 {
        tr.advance_and_drive(Duration::from_millis(100));
        if origin.stats().auth_endpoint.renewed >= 1 {
            observed_retry = origin.stats().auth_endpoint.renewal_retries >= 1;
            break;
        }
    }
    assert_eq!(origin.stats().auth_endpoint.renewed, 1);
    assert!(observed_retry, "Origin MUST have retried DG_RENEW after dropped DG_RENEW_OK");
    // Verifier idempotency: Destination's Authorizer was invoked ONLY ONCE despite duplicate delivery!
    assert_eq!(
        dest_auth.renewal_calls.load(Ordering::SeqCst),
        1,
        "Duplicate renewal_id MUST reply idempotently without re-invoking Authorizer!"
    );

    // Advance to t = 20 s to verify continuous multi-hop renewal across both Hop0 and Dest!
    for _ in 0..90 {
        tr.advance_and_drive(Duration::from_millis(100));
    }
    assert!(hop0.stats().auth_transit.renewed >= 2);
    assert!(origin.stats().auth_transit.renewal_retries >= 1);

    let alive = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"renewed-20s"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"renewed-20s");
        Ok::<(), CoreError>(())
    });
    assert_eq!(alive, Some(Ok(())));

    // Non-retryable AuthDenied::Denied tears down with CoreError::Denied!
    dest_auth.deny_renewals.store(true, Ordering::Release);
    let denied_err = run_with_clock(&tr, dg.recv(), Duration::from_millis(100), 150).unwrap_err();
    assert_eq!(denied_err, CoreError::Denied);

    // Hanging renewal past TTL tears down with CoreError::Expired!
    dest_auth.deny_renewals.store(false, Ordering::Release);
    dest_auth.hang_renewals.store(true, Ordering::Release);
    let dg2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();
    let exp_err = run_with_clock(&tr, dg2.recv(), Duration::from_millis(100), 150).unwrap_err();
    assert_eq!(exp_err, CoreError::Expired);
}

// ---------------------------------------------------------------------------
// 8. Plane Isolation, Control Filters (0x23..=0x27) & Graceful begin_shutdown / is_drained
// ---------------------------------------------------------------------------

#[test]
fn datagram_plane_isolation_control_filters_and_begin_shutdown() {
    struct DummyStEp;
    impl StreamEndpointHandler for DummyStEp {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            Box::pin(async { Ok(BoxedStream::from_stream(MemoryStreamPair::pair(4096).a)) })
        }
    }
    struct DummyStTransit;
    impl StreamTransitHandler for DummyStTransit {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(4096, true)
        }
        fn open(
            &self,
            _subtarget: &str,
            _auth: SessionAuth,
        ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            Box::pin(async { Ok(BoxedStream::from_stream(MemoryStreamPair::pair(4096).a)) })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_b = shared_datagram_channel(1_500);
    let a_h0 = shared_datagram_channel(1_500);
    let unused = shared_datagram_channel(1_500);

    origin
        .register_datagram_carrier("to_b", a_b.carrier.clone())
        .unwrap();
    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    hop0.register_datagram_carrier("outbound-only", unused.carrier.clone())
        .unwrap();

    let _st_ep = dest
        .publish_stream_endpoint("stream-only", Arc::new(DummyStEp))
        .unwrap();
    let _st_tr = hop0
        .publish_stream_transit("stream-hop", Arc::new(DummyStTransit))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _dg_ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    // Reject publishing a Datagram endpoint with min_mtu < DATAGRAM_MIN_MTU (1152 -> MtuTooSmall).
    assert_eq!(
        dest.publish_datagram_endpoint(
            "too-small",
            DATAGRAM_MIN_MTU - 1,
            Arc::new(DatagramEchoEndpoint {
                rt: tr.clone(),
                opens: Arc::new(AtomicUsize::new(0)),
                seen_payloads: Arc::new(Mutex::new(Vec::new())),
            }),
        )
        .unwrap_err(),
        CoreError::MtuTooSmall(DATAGRAM_MIN_MTU - 1)
    );

    spawn_scope_dg_listener(&tr, &dest, a_b.listener);
    spawn_scope_dg_listener(&tr, &hop0, a_h0.listener);
    tr.drive_until_idle();

    let res = tr.spawner.try_block_on(async {
        // Cross-plane Datagram -> Stream endpoint -> WrongPlane.
        assert_eq!(
            origin
                .dial_datagram_via(
                    dest.public_key(),
                    "stream-only",
                    1_200,
                    ExplicitPath::direct(1, "to_b", b"b".to_vec()),
                )
                .await
                .unwrap_err(),
            CoreError::WrongPlane
        );

        // Unpublished endpoint -> Unpublished.
        assert_eq!(
            origin
                .dial_datagram_via(
                    dest.public_key(),
                    "missing",
                    1_200,
                    ExplicitPath::direct(2, "to_b", b"b".to_vec()),
                )
                .await
                .unwrap_err(),
            CoreError::Unpublished
        );

        // Cross-plane Datagram -> Stream transit -> HopRejected(0, WrongPlane).
        let mut p3 = ExplicitPath::direct(3, "to_h0", b"h0".to_vec());
        p3.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "stream-hop".into(),
        }];
        assert_eq!(
            origin
                .dial_datagram_via(dest.public_key(), "echo", 1_200, p3)
                .await
                .unwrap_err(),
            CoreError::hop_rejected(0, CoreError::WrongPlane)
        );

        // Default-deny outbound carrier isolation -> HopRejected(0, Unpublished).
        let mut p4 = ExplicitPath::direct(4, "to_h0", b"h0".to_vec());
        p4.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "outbound-only".into(),
        }];
        assert_eq!(
            origin
                .dial_datagram_via(dest.public_key(), "echo", 1_200, p4)
                .await
                .unwrap_err(),
            CoreError::hop_rejected(0, CoreError::Unpublished)
        );

        // Establish valid direct circuit and test forged 0x23..=0x27 control packets are ignored!
        a_b.a_faults.set_capture(true);
        a_b.b_faults.set_capture(true);
        let dg = origin
            .dial_datagram_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(5, "to_b", b"b".to_vec()),
            )
            .await?;
        dg.send(PacketBuf::from_payload(b"cid-probe"))?;
        assert_eq!(dg.recv().await?.payload(), b"cid-probe");

        // Extract real CIDs from captured DG_DATA (0x20) frames.
        let a_sent = a_b.a_faults.drain_captured();
        let b_sent = a_b.b_faults.drain_captured();
        let dest_cid_bytes = a_sent
            .iter()
            .find(|p| p.len() >= 5 && p.payload()[0] == 0x20)
            .unwrap()
            .payload()[1..5]
            .to_vec();
        let orig_cid_bytes = b_sent
            .iter()
            .find(|p| p.len() >= 5 && p.payload()[0] == 0x20)
            .unwrap()
            .payload()[1..5]
            .to_vec();

        // Inject forged 0x23..=0x27 toward Destination AND toward Origin (distance >= N = 0 & bad AEAD).
        for op in 0x23u8..=0x27 {
            let mut to_dest = vec![op, 0u8];
            to_dest.extend_from_slice(&dest_cid_bytes);
            to_dest.extend_from_slice(&[0xAA; 32]);
            let _ = a_b.a_link.try_send(PacketBuf::from_payload(&to_dest));

            let mut to_orig = vec![op, 0u8]; // distance = 0 >= N (0) on direct path!
            to_orig.extend_from_slice(&orig_cid_bytes);
            to_orig.extend_from_slice(&[0xBB; 32]);
            let _ = a_b.b_link.try_send(PacketBuf::from_payload(&to_orig));
        }

        // Session MUST survive all forged control frames unscathed!
        dg.send(PacketBuf::from_payload(b"still-healthy"))?;
        assert_eq!(dg.recv().await?.payload(), b"still-healthy");

        // Graceful begin_shutdown() on Destination emits e2e::DG_CLOSE(Closed) and drains!
        assert!(!dest.is_drained());
        dest.begin_shutdown();
        assert_eq!(dg.recv().await.unwrap_err(), CoreError::Closed);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    tr.drive_until_idle();
    assert!(dest.is_drained());
}


// ---------------------------------------------------------------------------
// Regression Tests for Codex Round 1 (DG-01, DG-07..DG-16)
// ---------------------------------------------------------------------------

#[test]
fn regression_dg01_revoked_and_shutting_down_destination_skips_handler_open() {
    /// Endpoint handler that can optionally suspend `open()` on a manual gate.
    struct GatedEndpoint {
        opens: Arc<AtomicUsize>,
        gate_rx: Mutex<Option<async_channel::Receiver<()>>>,
        rt: TestRuntime,
    }
    impl DatagramEndpointHandler for GatedEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            let rx = self.gate_rx.lock().unwrap().take();
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                if let Some(rx) = rx {
                    let _ = rx.recv().await;
                }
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

    // Part A: Queued empty seq==0 confirmation marker + peer revoked BEFORE AwaitingConfirm polls
    // MUST NOT invoke `DatagramEndpointHandler::open()`!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin
            .register_datagram_carrier("mem", chan.carrier.clone())
            .unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let ep = Arc::new(GatedEndpoint {
            opens: Arc::clone(&opens),
            gate_rx: Mutex::new(None),
            rt: tr.clone(),
        });
        let _g = dest.publish_datagram_endpoint("svc", 1_200, ep).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "svc",
                1_200,
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 0);

        // Queue empty seq == 0 confirmation marker onto the wire, then revoke origin BEFORE
        // driving the executor so `binding.recv()` and `lease.cancelled()` are BOTH ready when
        // `AwaitingConfirm` polls!
        let dg = tr
            .spawner
            .try_block_on(async {
                let dg = staged.confirm().await?;
                dest.revoke_peer(origin.public_key());
                Ok::<_, CoreError>(dg)
            })
            .unwrap()
            .unwrap();

        assert_eq!(
            opens.load(Ordering::SeqCst),
            0,
            "DG-01: revoked destination MUST NOT invoke handler.open() even with queued empty confirm"
        );
        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(CoreError::Revoked))
        );
        assert!(dest.is_drained());
    }

    // Part B: Queued empty seq==0 confirmation marker + scope begin_shutdown() BEFORE AwaitingConfirm polls
    // MUST NOT invoke `DatagramEndpointHandler::open()`!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin
            .register_datagram_carrier("mem", chan.carrier.clone())
            .unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let ep = Arc::new(GatedEndpoint {
            opens: Arc::clone(&opens),
            gate_rx: Mutex::new(None),
            rt: tr.clone(),
        });
        let _g = dest.publish_datagram_endpoint("svc", 1_200, ep).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "svc",
                1_200,
                ExplicitPath::direct(2, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let dg = tr
            .spawner
            .try_block_on(async {
                let dg = staged.confirm().await?;
                dest.begin_shutdown();
                Ok::<_, CoreError>(dg)
            })
            .unwrap()
            .unwrap();

        assert_eq!(
            opens.load(Ordering::SeqCst),
            0,
            "DG-01: shutting-down destination MUST NOT invoke handler.open() with queued empty confirm"
        );
        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(CoreError::Closed))
        );
        assert!(dest.is_drained());
    }

    // Part C: Pending async `handler.open()` raced against `begin_shutdown()` aborts immediately,
    // emits best-effort e2e::DG_CLOSE(Closed), and drains cleanly!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin
            .register_datagram_carrier("mem", chan.carrier.clone())
            .unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let (_gate_tx, gate_rx) = async_channel::bounded::<()>(1);
        let ep = Arc::new(GatedEndpoint {
            opens: Arc::clone(&opens),
            gate_rx: Mutex::new(Some(gate_rx)),
            rt: tr.clone(),
        });
        let _g = dest.publish_datagram_endpoint("svc", 1_200, ep).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "svc",
                1_200,
                ExplicitPath::direct(3, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert!(!dest.is_drained());

        dest.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(CoreError::Closed))
        );
        assert!(dest.is_drained());
    }
}

#[test]
fn regression_dg07_idle_detach_reattach_preserves_cid_generations() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("to_h0", a_h0.carrier.clone())
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    let _ing_h0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
    let _ing_b = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    // Attempt #1: Capture Dest's SETUP_OK (0x12) on h0_b (carrying Hop0's gen=1 CID!), drop it so
    // attempt #1 fails/times out, and let Hop0's outbound-only h0_b port retire to idle!
    h0_b.b_faults.set_capture(true);
    h0_b.b_faults.drop_next(1);
    let err1 = run_with_clock(
        &tr,
        origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path.clone()),
        Duration::from_millis(500),
        10,
    )
    .unwrap_err();
    assert_eq!(err1, CoreError::Timeout);
    tr.drive_until_idle();

    let captured_ok = h0_b
        .b_faults
        .drain_captured()
        .into_iter()
        .find(|p| p.payload().first() == Some(&0x12))
        .expect("expected captured SETUP_OK from attempt #1");
    // Outbound-only h0_b port retired after attempt #1 binding dropped (only inbound a_h0 remains).
    assert_eq!(hop0.stats().active_datagram_ports, 1);

    // Attempt #2: Inject the stale SETUP_OK from attempt #1 right as Hop0 reattaches h0_b!
    // Without DG-07, Hop0 would recreate SlabTable at gen=1 and match the stale SETUP_OK.
    // With DG-07, Hop0 restores SlabHistory (gen=2), discards the stale gen=1 SETUP_OK,
    // and completes attempt #2 cleanly on the real SETUP_OK!
    h0_b.b_faults.reorder_next_pair();
    h0_b.b_link.try_send(captured_ok).unwrap();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"dg07-no-alias"))?;
        let r = dg.recv().await?;
        assert_eq!(r.payload(), b"dg07-no-alias");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));
}

#[test]
fn regression_dg08_destination_datagram_bridge_stops_and_gates_is_drained() {
    /// Local app DatagramLink whose `poll_recv` stays pending forever (idle app) and optionally
    /// stalls `poll_send_ready`, tracking exact drop count to prove the bridge task exited.
    struct IdleAppLink {
        id: LinkId,
        stall_send: AtomicBool,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for IdleAppLink {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl DatagramLink for IdleAppLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(65_535, false)
        }
        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            if self.stall_send.load(Ordering::Acquire) {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            if self.stall_send.load(Ordering::Acquire) {
                Err(TrySendError::new(CoreError::WouldBlock, packet))
            } else {
                Ok(())
            }
        }
        fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            Poll::Pending
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    struct IdleEndpoint {
        stall_send: bool,
        drops: Arc<AtomicUsize>,
    }
    impl DatagramEndpointHandler for IdleEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let link = Arc::new(IdleAppLink {
                id: LinkId::allocate(),
                stall_send: AtomicBool::new(self.stall_send),
                drops: Arc::clone(&self.drops),
            });
            Box::pin(async move { Ok(link as Arc<dyn DatagramLink>) })
        }
    }

    // Subtest 1: Peer closes cleanly while app link is completely idle -> bridge drops app link and drains!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin
            .register_datagram_carrier("mem", chan.carrier.clone())
            .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let _ep = dest
            .publish_datagram_endpoint(
                "idle",
                1_200,
                Arc::new(IdleEndpoint {
                    stall_send: false,
                    drops: Arc::clone(&drops),
                }),
            )
            .unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "idle",
                1_200,
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert!(!dest.is_drained());
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        drop(dg);
        tr.drive_until_idle();
        assert_eq!(drops.load(Ordering::SeqCst), 1, "bridge MUST drop idle app link on peer close");
        assert!(dest.is_drained());
    }

    // Subtest 2: Revocation & shutdown while app link is BOTH stalled in send AND idle in recv!
    for use_shutdown in [false, true] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin
            .register_datagram_carrier("mem", chan.carrier.clone())
            .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let _ep = dest
            .publish_datagram_endpoint(
                "stalled",
                1_200,
                Arc::new(IdleEndpoint {
                    stall_send: true,
                    drops: Arc::clone(&drops),
                }),
            )
            .unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "stalled",
                1_200,
                ExplicitPath::direct(2, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        // Send a packet so dir1 blocks inside `app_out.send()` (`poll_send_ready == Pending`)!
        dg.send(PacketBuf::from_payload(b"block-send")).unwrap();
        tr.drive_until_idle();
        assert!(!dest.is_drained());
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        if use_shutdown {
            dest.begin_shutdown();
        } else {
            dest.revoke_peer(origin.public_key());
        }
        tr.drive_until_idle();
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "DG-08: bridge MUST abort stalled send & idle recv and drop app link"
        );
        assert!(dest.is_drained());
    }
}

#[test]
fn regression_dg09_unfragmented_setup_retries_would_block_backpressure() {
    use core::task::Waker;

    /// Link wrapper enforcing initial send backpressure (`poll_send_ready == Pending` + `WouldBlock`)
    /// until released, plus optional transient `WouldBlock`s even when ready.
    struct BackpressuredLink {
        inner: Arc<MemoryDatagramLink>,
        id: LinkId,
        blocked: AtomicBool,
        transient_wb: AtomicUsize,
        waker: Mutex<Option<Waker>>,
        wb_ptrs: Mutex<Vec<usize>>,
        first_ok_ptr: Mutex<Option<usize>>,
    }
    impl BackpressuredLink {
        fn release(&self) {
            self.blocked.store(false, Ordering::Release);
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }
    impl DatagramLink for BackpressuredLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            if self.blocked.load(Ordering::Acquire) {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            let ptr = packet.payload().as_ptr() as usize;
            if self.blocked.load(Ordering::Acquire) {
                self.wb_ptrs.lock().unwrap().push(ptr);
                return Err(TrySendError::new(CoreError::WouldBlock, packet));
            }
            let prev = self.transient_wb.load(Ordering::Acquire);
            if prev > 0 && self
                .transient_wb
                .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.wb_ptrs.lock().unwrap().push(ptr);
                return Err(TrySendError::new(CoreError::WouldBlock, packet));
            }
            let res = self.inner.try_send(packet);
            if res.is_ok() {
                let mut first = self.first_ok_ptr.lock().unwrap();
                if first.is_none() {
                    *first = Some(ptr);
                }
            }
            res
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

    struct BpCarrier(Arc<BackpressuredLink>);
    impl DatagramCarrier for BpCarrier {
        type Link = Arc<BackpressuredLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    let bp_link = Arc::new(BackpressuredLink {
        inner: Arc::clone(&chan.a_link),
        id: LinkId::allocate(),
        blocked: AtomicBool::new(true),
        transient_wb: AtomicUsize::new(2),
        waker: Mutex::new(None),
        wb_ptrs: Mutex::new(Vec::new()),
        first_ok_ptr: Mutex::new(None),
    });
    origin
        .register_datagram_carrier("bp", BpCarrier(Arc::clone(&bp_link)))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    let (res_tx, res_rx) = async_channel::bounded(1);
    let o_c = Arc::clone(&origin);
    let dest_pk = dest.public_key();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let r = o_c
            .dial_datagram_via(
                dest_pk,
                "echo",
                1_200,
                ExplicitPath::direct(1, "bp", b"b".to_vec()),
            )
            .await;
        let _ = res_tx.send(r).await;
    }));
    tr.drive_until_idle();
    // Dial is waiting on send readiness (not timed out / dropped!).
    assert!(res_rx.try_recv().is_err());

    // Release backpressure (followed by 2 transient WouldBlocks) -> unfragmented SETUP_FWD succeeds!
    bp_link.release();
    tr.drive_until_idle();

    let dg = res_rx
        .try_recv()
        .expect("dial should complete after backpressure clears")
        .expect("DG-09: unfragmented SETUP_FWD MUST succeed across WouldBlock");

    // PR-0005: prove Binding::send_reliable_until retried WouldBlock with 0 PacketBuf clones!
    let wb_ptrs = bp_link.wb_ptrs.lock().unwrap().clone();
    let first_ok_ptr = bp_link
        .first_ok_ptr
        .lock()
        .unwrap()
        .expect("first SETUP_FWD try_send must have succeeded");
    assert_eq!(wb_ptrs.len(), 2, "expected 2 transient WouldBlock retries");
    assert!(
        wb_ptrs.iter().all(|&p| p == first_ok_ptr),
        "PR-0005: Binding::send_reliable_until MUST reuse the exact same PacketBuf across WouldBlock retries (0 clones)"
    );

    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"dg09-ok"))?;
        assert_eq!(dg.recv().await?.payload(), b"dg09-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));
}

#[test]
fn regression_dg10_transit_cookie_retry_reuses_held_link_with_fresh_source_tags() {
    /// Transit handler that mints a BRAND NEW MemoryDatagramPair with a unique LinkId AND
    /// unique source_tag on every `open()` call, delivering the server end to `dest`.
    struct FreshSourceTagTransit {
        open_calls: Arc<AtomicUsize>,
        dest: Arc<ScopeInstance>,
    }
    impl DatagramTransitHandler for FreshSourceTagTransit {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1_500, false)
        }
        fn open(
            &self,
            _subtarget: &str,
            _auth: SessionAuth,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let n = self.open_calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            let dest = Arc::clone(&self.dest);
            Box::pin(async move {
                let mut tag = [0u8; 16];
                tag[..8].copy_from_slice(&n.to_be_bytes());
                let pair = MemoryDatagramPair::with_source_tags(1_500, tag, tag);
                let _ = dest.attach_datagram(Arc::clone(&pair.b))?;
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    let tr = TestRuntime::new();
    let origin1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let origin2 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let open_calls = Arc::new(AtomicUsize::new(0));
    let _t0 = hop0
        .publish_datagram_transit(
            "to-b",
            Arc::new(FreshSourceTagTransit {
                open_calls: Arc::clone(&open_calls),
                dest: Arc::clone(&dest),
            }),
        )
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    let c1 = shared_datagram_channel(1_500);
    let c2 = shared_datagram_channel(1_500);
    origin1.register_datagram_carrier("h0", c1.carrier).unwrap();
    origin2.register_datagram_carrier("h0", c2.carrier).unwrap();
    let _i1 = hop0.attach_datagram(Arc::clone(&c1.b_link)).unwrap();
    let _i2 = hop0.attach_datagram(Arc::clone(&c2.b_link)).unwrap();
    tr.drive_until_idle();

    // Put Destination under load so it issues SETUP_COOKIE bound to the outbound link's source_tag!
    dest.set_under_load(Some(true));

    let mut path = ExplicitPath::direct(1, "h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    // Origin 1 dials through hop0: Dest challenges with cookie bound to link #1's source_tag;
    // hop0 MUST reuse link #1 on retry (open_calls == 1!) so mac2 verifies and dial succeeds!
    let dg1 = tr
        .spawner
        .try_block_on(origin1.dial_datagram_via(dest.public_key(), "echo", 1_200, path.clone()))
        .unwrap()
        .expect("DG-10: transit MUST reuse held challenged link on retry");
    assert_eq!(
        open_calls.load(Ordering::SeqCst),
        1,
        "DG-10: handler.open() MUST NOT be called a second time during cookie retry"
    );
    assert_eq!(dest.stats().mac2_challenges_total, 1);

    let ok = tr.spawner.try_block_on(async {
        dg1.send(PacketBuf::from_payload(b"dg10-reused"))?;
        assert_eq!(dg1.recv().await?.payload(), b"dg10-reused");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));

    // Origin 2 (different peer!) dials the same transit -> MUST NOT reuse Origin 1's cached link
    // (opens its own link #2, and reuses link #2 for its own retry -> total open_calls == 2!).
    let dg2 = tr
        .spawner
        .try_block_on(origin2.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .expect("second peer should also succeed with its own scoped cookie retry");
    assert_eq!(open_calls.load(Ordering::SeqCst), 2);
    drop(dg1);
    drop(dg2);
}

#[test]
fn regression_dg11_dg12_dg13_startup_mtu_propagation_and_atomic_watch_sample() {
    use core::task::Waker;

    // Part A (DG-11): Transit MTU drops 1500 -> 1200 (still above floor 1152) right while
    // `SETUP_OK` (carrying 1500 in its hop trailer) is waiting to send -> transit startup MUST
    // compare live 1200 vs trailer 1500 and immediately publish hop::DG_MTU(1200) to Origin!
    {
        struct HoldFirstSendLink {
            inner: Arc<MemoryDatagramLink>,
            id: LinkId,
            hold: AtomicBool,
            waker: Mutex<Option<Waker>>,
        }
        impl HoldFirstSendLink {
            fn release(&self) {
                self.hold.store(false, Ordering::Release);
                if let Some(w) = self.waker.lock().unwrap().take() {
                    w.wake();
                }
            }
        }
        impl DatagramLink for HoldFirstSendLink {
            fn caps(&self) -> ChannelCaps {
                self.inner.caps()
            }
            fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                if self.hold.load(Ordering::Acquire) {
                    *self.waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.inner.poll_send_ready(cx)
            }
            fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
                if self.hold.load(Ordering::Acquire) {
                    return Err(TrySendError::new(CoreError::WouldBlock, packet));
                }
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

        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let a_h0 = shared_datagram_channel(1_500);
        let h0_b = shared_datagram_channel(1_500);
        let held_h0_left = Arc::new(HoldFirstSendLink {
            inner: Arc::clone(&a_h0.b_link),
            id: LinkId::allocate(),
            hold: AtomicBool::new(true),
            waker: Mutex::new(None),
        });

        origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
            .unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_152, echo).unwrap();

        let _i0 = hop0.attach_datagram(Arc::clone(&held_h0_left)).unwrap();
        let _ib = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
        tr.drive_until_idle();

        let (tx, rx) = async_channel::bounded(1);
        let o_c = Arc::clone(&origin);
        let dest_pk = dest.public_key();
        let mut path = ExplicitPath::direct(1, "h0", b"h0".to_vec());
        path.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "to-b".into(),
        }];
        tr.runtime.spawner.spawn(Box::pin(async move {
            let r = o_c.dial_datagram_via(dest_pk, "echo", 1_152, path).await;
            let _ = tx.send(r).await;
        }));
        tr.drive_until_idle();

        // Hop0 has sealed 1500 into SETUP_OK and is waiting to transmit it on `held_h0_left`.
        // Drop Hop0's right MTU 1500 -> 1200 (above floor 1152!) BEFORE releasing SETUP_OK!
        h0_b.a_faults.set_mtu(1_200);
        held_h0_left.release();
        tr.drive_until_idle();

        let dg = rx.try_recv().unwrap().unwrap();
        // Drive 200 ms just in case hop::DG_MTU arrived before Origin spawned worker and retried.
        tr.advance_and_drive(Duration::from_millis(200));
        assert_eq!(
            dg.mtu(),
            1_200,
            "DG-11: transit startup MUST publish above-floor 1500->1200 shift to Origin"
        );
    }

    // Part B (DG-12): Forward flight reaches Dest at max_mtu = 1500, then Hop0 drops to 1200
    // right before rewriting SETUP_OK (so Hop0's trailer reports 1200 while Origin's own local MTU
    // remains unchanged at 1500). Origin MUST reliably advertise 1200 on worker startup so Dest
    // updates from 1500 -> 1200 instead of staying stuck at forward-flight 1500!
    {
        struct DropMtuOnSetupOkLink {
            inner: Arc<MemoryDatagramLink>,
            id: LinkId,
            hop_right_faults: DatagramFaults,
            triggered: AtomicBool,
        }
        impl DatagramLink for DropMtuOnSetupOkLink {
            fn caps(&self) -> ChannelCaps {
                self.inner.caps()
            }
            fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
                self.inner.poll_send_ready(cx)
            }
            fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
                if packet.payload().first() == Some(&0x12)
                    && !self.triggered.swap(true, Ordering::AcqRel)
                {
                    // Drop Hop0's right link MTU to 1200 AFTER Dest computed forwarded_mtu=1500
                    // and BEFORE Hop0 reads `live_physical` to build its SETUP_OK trailer!
                    self.hop_right_faults.set_mtu(1_200);
                }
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

        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let a_h0 = shared_datagram_channel(1_500);
        let h0_b = shared_datagram_channel(1_500);
        let dest_link_wrapper = Arc::new(DropMtuOnSetupOkLink {
            inner: Arc::clone(&h0_b.b_link),
            id: LinkId::allocate(),
            hop_right_faults: h0_b.a_faults.clone(),
            triggered: AtomicBool::new(false),
        });

        origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
            .unwrap();

        // Capture app link on Dest so we can send app datagrams directly from Dest -> Origin!
        let dest_app_peer: Arc<Mutex<Option<Arc<MemoryDatagramLink>>>> = Arc::new(Mutex::new(None));
        struct CaptureAppEp(Arc<Mutex<Option<Arc<MemoryDatagramLink>>>>);
        impl DatagramEndpointHandler for CaptureAppEp {
            fn open(
                &self,
                _auth: SessionAuth,
                _payload_mtu: MtuWatch,
            ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
                let slot = Arc::clone(&self.0);
                Box::pin(async move {
                    let pair = MemoryDatagramPair::pair(65_535);
                    *slot.lock().unwrap() = Some(pair.b);
                    Ok(pair.a as Arc<dyn DatagramLink>)
                })
            }
        }
        let _ep = dest
            .publish_datagram_endpoint("cap", 1_152, Arc::new(CaptureAppEp(Arc::clone(&dest_app_peer))))
            .unwrap();

        let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
        let _ib = dest.attach_datagram(dest_link_wrapper).unwrap();
        tr.drive_until_idle();

        let mut path = ExplicitPath::direct(1, "h0", b"h0".to_vec());
        path.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "to-b".into(),
        }];

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "cap", 1_152, path))
            .unwrap()
            .unwrap();
        assert_eq!(dg.mtu(), 1_200);
        // Drive + advance 200 ms so Origin's startup e2e::DG_MTU(1200) reaches Dest and is applied!
        tr.advance_and_drive(Duration::from_millis(200));

        assert!(
            dest.stats().mtu_updates_total >= 1,
            "DG-12: Destination MUST receive Origin's startup e2e::DG_MTU(1200) and update from 1500->1200"
        );

        // Sending a 1350-byte app datagram from Dest MUST be dropped at Dest's E2eDatagram
        // (MessageTooLarge for 1200 - 30 = 1170) with ZERO wire packets transmitted on h0_b!
        let app_b = dest_app_peer.lock().unwrap().clone().unwrap();
        h0_b.b_faults.set_capture(true);
        app_b.try_send(PacketBuf::with_payload_len(1_350)).unwrap();
        tr.drive_until_idle();
        assert!(
            h0_b.b_faults.drain_captured().is_empty(),
            "DG-12: Dest must NOT transmit 1350B datagram once updated to 1200 MTU"
        );

        // A 1170-byte datagram (exact 1200 - DG_OVERHEAD) flows cleanly Dest -> Origin!
        let valid = vec![0x42; 1_200 - DG_OVERHEAD];
        app_b.try_send(PacketBuf::from_payload(&valid)).unwrap();
        tr.drive_until_idle();
        let got = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap();
        assert_eq!(got.payload(), valid.as_slice());
    }

    // Part C (DG-13): Link's MtuWatch created at 1100, raised to 1500 for setup, sampled at 1500
    // on worker startup, then dropped back to 1100 before first changed() -> MUST terminate MtuTooSmall(1100)!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        // Watch initialized at 1100 (below floor 1200!), then raised to 1500 before dial!
        let chan = shared_datagram_channel(1_100);
        chan.a_faults.set_mtu(1_500);
        chan.b_faults.set_mtu(1_500);

        origin.register_datagram_carrier("mem", chan.carrier).unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(dg.mtu(), 1_500);

        // Drop back to initial 1100: without atomic `sample()`, `seen == 1100` would suppress this!
        chan.a_faults.set_mtu(1_100);
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(CoreError::MtuTooSmall(1_100)))
        );
    }
}

#[test]
fn regression_dg14_transit_floor_drain_latches_violating_bound_across_recovery() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
    let _ib = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    // Part A: First hop::DG_MTU(1100) is lost, link transiently recovers to 1500 at t = 50 ms
    // BEFORE the 150 ms retry -> retry MUST still carry latched 1100 so Origin exits MtuTooSmall(1100)!
    let dg1 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path.clone()))
        .unwrap()
        .unwrap();
    tr.advance_and_drive(Duration::from_millis(200));

    a_h0.b_faults.drop_next(1); // Drop initial hop::DG_MTU(1100)
    h0_b.a_faults.set_mtu(1_100); // Below floor 1200 -> enters 5 s drain, latches 1100!
    tr.drive_until_idle();

    tr.advance_and_drive(Duration::from_millis(50));
    h0_b.a_faults.set_mtu(1_500); // Transient recovery above floor!
    tr.drive_until_idle();

    // Advance past 150 ms retry -> latched 1100 retry reaches Origin!
    tr.advance_and_drive(Duration::from_millis(150));
    assert_eq!(
        tr.spawner.try_block_on(dg1.recv()),
        Some(Err(CoreError::MtuTooSmall(1_100))),
        "DG-14: transient recovery MUST NOT supersede latched below-floor retry"
    );
    tr.drive_until_idle();
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 0);

    // Part B: Drop ALL hop::DG_MTU retries while recovering to 1500 mid-drain, then let the final
    // t = 5 s deadline expiry `hop::DG_CLOSE` reach Origin -> MUST carry MtuTooSmall(1100), NOT 1500!
    let dg2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();
    tr.advance_and_drive(Duration::from_millis(200));

    // Drop the initial report + all 5 retries (6 packets total)!
    a_h0.b_faults.drop_next(6);
    h0_b.a_faults.set_mtu(1_100);
    tr.drive_until_idle();

    tr.advance_and_drive(Duration::from_millis(100));
    h0_b.a_faults.set_mtu(1_500); // Transient recovery to 1500!
    // Advance through all 5 retries up to 4.9 s (6 packets dropped, drain still active).
    for _ in 0..48 {
        tr.advance_and_drive(Duration::from_millis(100));
    }
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 1);

    // Advance past t = 5.0 s -> drain expires and emits hop::DG_CLOSE(MtuTooSmall(1100))!
    tr.advance_and_drive(Duration::from_millis(300));
    assert_eq!(hop0.stats().datagram.transit.active_sessions, 0);
    assert_eq!(
        tr.spawner.try_block_on(dg2.recv()),
        Some(Err(CoreError::hop_rejected(0, CoreError::MtuTooSmall(1_100)))),
        "DG-14: drain deadline expiry MUST emit latched MtuTooSmall(1100), not recovered 1500"
    );
}

#[test]
fn regression_dg15_fair_polling_prevents_transit_and_session_starvation() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(10))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(10))))
        .build();

    let a_h0 = shared_datagram_channel(1_500);
    let h0_b = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
    let _ib = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "h0", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
        .unwrap()
        .unwrap();

    // Continuously pump bidirectional flood bursts while advancing through the 10 s renewal window:
    // neither reverse DG_RENEW_OK / echoed replies nor outbound sends may starve!
    let mut echoed_count = 0usize;
    for step in 0..110usize {
        for _ in 0..8 {
            let _ = dg.send(PacketBuf::from_payload(b"flood-payload"));
        }
        tr.advance_and_drive(Duration::from_millis(100));
        while let Some(Ok(_)) = tr.spawner.try_block_on(dg.recv()) {
            echoed_count += 1;
            if echoed_count >= (step + 1) * 8 {
                break;
            }
        }
    }

    assert!(echoed_count >= 500, "sustained flood should achieve high bidirectional throughput");
    assert!(
        origin.stats().auth_transit.renewed >= 1 && origin.stats().auth_endpoint.renewed >= 1,
        "DG-15: sustained forward flood MUST NOT starve reverse DG_RENEW_OK"
    );
    // Session remains healthy past original 10 s TTL!
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"post-flood-alive"))?;
        loop {
            let pkt = dg.recv().await?;
            if pkt.payload() == b"post-flood-alive" {
                return Ok::<(), CoreError>(());
            }
        }
    });
    assert_eq!(ok, Some(Ok(())));
}

#[test]
fn regression_dg16_fatal_carrier_read_error_reports_path_failure() {
    // Part A: Direct Origin link fatal read failure -> dg.recv() returns real error AND
    // PathSource records PathOutcome::Failed(err), NOT PathOutcome::Closed!
    {
        let tr = TestRuntime::new();
        let outcomes = RecordingPathSource::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(outcomes.clone())
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        origin.register_datagram_carrier("mem", chan.carrier).unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(41, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();

        // `b_faults` controls pipe B -> A, which is Origin's `a_link.poll_recv`!
        let fatal = CoreError::Carrier("nic reset".into());
        chan.b_faults.inject_fatal_error(fatal.clone());
        tr.drive_until_idle();

        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(fatal.clone())),
            "DG-16: fatal carrier read error MUST propagate through Binding::recv()"
        );
        let snap = outcomes.snapshot();
        assert!(
            snap.contains(&(41, PathOutcome::Failed(fatal))),
            "DG-16: Origin MUST report PathOutcome::Failed(err), got {:?}",
            snap
        );
        assert!(!snap.contains(&(41, PathOutcome::Closed)));
    }

    // Part B: Transit downstream link fatal read failure -> Transit propagates non-Closed error
    // upstream via hop::DG_CLOSE -> Origin reports PathOutcome::Failed(HopRejected(0, ...))!
    {
        let tr = TestRuntime::new();
        let outcomes = RecordingPathSource::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(outcomes.clone())
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let a_h0 = shared_datagram_channel(1_500);
        let h0_b = shared_datagram_channel(1_500);
        origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
            .unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
        let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
        let _ib = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
        tr.drive_until_idle();

        let mut path = ExplicitPath::direct(42, "h0", b"h0".to_vec());
        path.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "to-b".into(),
        }];
        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();

        // Inject fatal read error on Hop0's downstream `right` link (`h0_b.b_faults` = B -> H0)!
        h0_b.b_faults
            .inject_fatal_error(CoreError::Carrier("downstream nic down".into()));
        tr.drive_until_idle();

        let err = tr.spawner.try_block_on(dg.recv()).unwrap().unwrap_err();
        assert!(
            matches!(err, CoreError::HopRejected { index: 0, ref reason } if matches!(**reason, CoreError::Carrier(_))),
            "DG-16: transit downstream read failure MUST surface as HopRejected(0, Carrier), got {:?}",
            err
        );
        let snap = outcomes.snapshot();
        assert!(
            snap.iter().any(|(id, o)| *id == 42 && matches!(o, PathOutcome::Failed(_))),
            "DG-16: Origin MUST report PathOutcome::Failed on transit read failure, got {:?}",
            snap
        );
        assert!(!snap.contains(&(42, PathOutcome::Closed)));
    }
}

// ===========================================================================
// Codex Round 2 Regression Tests (`R2-ST-03` Datagram, `R2-DG-04`..`R2-DG-07`)
// ===========================================================================

/// R2-ST-03 (Datagram): Revoking, expiring, or shutting down a staged Datagram session BEFORE
/// calling `StagedDatagram::confirm()` while the link is immediately writable MUST fail BEFORE
/// transmitting confirmation so Destination's `DatagramEndpointHandler::open` is NEVER invoked.
#[test]
fn regression_r2_st03_revoked_staged_datagram_confirm_never_triggers_destination() {
    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(5))))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("mem", chan.carrier).unwrap();
    let (echo, opens, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    // Part A: Local peer revocation BEFORE `confirm()` while link is immediately writable!
    let staged = tr
        .spawner
        .try_block_on(origin.dial_datagram_staged_via(
            dest.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(311, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(opens.load(Ordering::SeqCst), 0);

    origin.revoke_peer(dest.public_key());

    let err = tr
        .spawner
        .try_block_on(staged.confirm())
        .unwrap()
        .unwrap_err();
    assert_eq!(err, CoreError::Revoked);
    tr.advance_and_drive(Duration::from_millis(100));
    assert_eq!(
        opens.load(Ordering::SeqCst),
        0,
        "R2-ST-03: revoked StagedDatagram::confirm() MUST NOT transmit confirmation or open Destination"
    );
    assert!(outcomes
        .snapshot()
        .contains(&(311, PathOutcome::Failed(CoreError::Revoked))));
    assert!(origin.is_drained());
    assert!(dest.is_drained());

    // Part B: Lease expiry BEFORE `confirm()` while link is immediately writable!
    origin.unrevoke_peer(dest.public_key());
    let staged2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_staged_via(
            dest.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(312, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.advance_and_drive(Duration::from_secs(6));
    let err2 = tr
        .spawner
        .try_block_on(staged2.confirm())
        .unwrap()
        .unwrap_err();
    assert_eq!(err2, CoreError::Expired);
    tr.advance_and_drive(Duration::from_millis(100));
    assert_eq!(
        opens.load(Ordering::SeqCst),
        0,
        "R2-ST-03: expired StagedDatagram::confirm() MUST NOT open Destination"
    );
    assert!(outcomes
        .snapshot()
        .contains(&(312, PathOutcome::Failed(CoreError::Expired))));
}

/// R2-DG-04: Two concurrent dials from the SAME peer through the SAME 2-hop transit publications
/// (`Origin -> Hop0 -> Hop1 -> Dest`) where every `handler.open()` mints a distinct outbound link
/// and `source_tag`, with BOTH `Hop1` and `Dest` challenging simultaneously and replies reordered,
/// MUST correlate retry state by `(ingress_link_id, upstream_cid, peer, plane, pub_id, target)`
/// AND preserve each hop's outbound `Binding` (`right.cid()`) so BOTH dials succeed cleanly!
#[test]
fn regression_r2_dg04_concurrent_cookie_retries_preserve_per_dial_links_and_multihop_cids() {
    struct FreshSourceTagTransit {
        open_calls: Arc<AtomicUsize>,
        next_scope: Arc<ScopeInstance>,
        tag_prefix: u8,
    }
    impl DatagramTransitHandler for FreshSourceTagTransit {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1_500, false)
        }
        fn open(
            &self,
            _subtarget: &str,
            _auth: SessionAuth,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let n = self.open_calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            let next_scope = Arc::clone(&self.next_scope);
            let prefix = self.tag_prefix;
            Box::pin(async move {
                let mut tag = [0u8; 16];
                tag[0] = prefix;
                tag[8..16].copy_from_slice(&n.to_be_bytes());
                let pair = MemoryDatagramPair::with_source_tags(1_500, tag, tag);
                let _ = next_scope.attach_datagram(Arc::clone(&pair.b))?;
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let hop1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let h0_opens = Arc::new(AtomicUsize::new(0));
    let h1_opens = Arc::new(AtomicUsize::new(0));
    let _t0 = hop0
        .publish_datagram_transit(
            "to-h1",
            Arc::new(FreshSourceTagTransit {
                open_calls: Arc::clone(&h0_opens),
                next_scope: Arc::clone(&hop1),
                tag_prefix: 0xA0,
            }),
        )
        .unwrap();
    let _t1 = hop1
        .publish_datagram_transit(
            "to-dest",
            Arc::new(FreshSourceTagTransit {
                open_calls: Arc::clone(&h1_opens),
                next_scope: Arc::clone(&dest),
                tag_prefix: 0xB0,
            }),
        )
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    let a_h0 = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("h0", a_h0.carrier).unwrap();
    let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
    tr.drive_until_idle();

    // Put BOTH Hop1 AND Destination under load so BOTH dials traverse TWO rounds of cookie
    // challenges across BOTH hops!
    hop1.set_under_load(Some(true));
    dest.set_under_load(Some(true));

    // Reorder the first pair of SETUP_COOKIE replies returning from Hop0 -> Origin so BOTH
    // concurrent dials write their entries to Hop0's cache BEFORE either retry arrives!
    a_h0.b_faults.reorder_next_pair();

    let make_path = |id: u64| {
        let mut path = ExplicitPath::direct(id, "h0", b"h0".to_vec());
        path.hops = vec![
            HopSpec {
                peer: hop0.public_key(),
                target: "to-h1".into(),
            },
            HopSpec {
                peer: hop1.public_key(),
                target: "to-dest".into(),
            },
        ];
        path
    };

    let res1: Arc<Mutex<Option<Result<confluence_core::E2eDatagram, CoreError>>>> =
        Arc::new(Mutex::new(None));
    let res2: Arc<Mutex<Option<Result<confluence_core::E2eDatagram, CoreError>>>> =
        Arc::new(Mutex::new(None));

    {
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        let r = Arc::clone(&res1);
        let p = make_path(401);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let out = o.dial_datagram_via(dpk, "echo", 1_200, p).await;
            *r.lock().unwrap() = Some(out);
        }));
    }
    {
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        let r = Arc::clone(&res2);
        let p = make_path(402);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let out = o.dial_datagram_via(dpk, "echo", 1_200, p).await;
            *r.lock().unwrap() = Some(out);
        }));
    }

    tr.drive_until_idle();

    let dg1 = res1
        .lock()
        .unwrap()
        .take()
        .expect("dial 1 must complete")
        .expect("R2-DG-04: concurrent dial 1 MUST succeed across 2-hop cookie retries");
    let dg2 = res2
        .lock()
        .unwrap()
        .take()
        .expect("dial 2 must complete")
        .expect("R2-DG-04: concurrent dial 2 MUST succeed across 2-hop cookie retries");

    assert_eq!(
        h0_opens.load(Ordering::SeqCst),
        2,
        "R2-DG-04: Hop0 MUST open exactly 1 outbound link per concurrent dial and reuse across retries"
    );
    assert_eq!(
        h1_opens.load(Ordering::SeqCst),
        2,
        "R2-DG-04: Hop1 MUST correlate both concurrent dials via Hop0's preserved right.cid()"
    );
    assert_eq!(hop1.stats().mac2_challenges_total, 2);
    assert_eq!(dest.stats().mac2_challenges_total, 2);

    let exchanged = tr.spawner.try_block_on(async {
        dg1.send(PacketBuf::from_payload(b"dial-1-ok"))?;
        dg2.send(PacketBuf::from_payload(b"dial-2-ok"))?;
        assert_eq!(dg1.recv().await?.payload(), b"dial-1-ok");
        assert_eq!(dg2.recv().await?.payload(), b"dial-2-ok");
        Ok::<(), CoreError>(())
    });
    assert_eq!(exchanged, Some(Ok(())));
}

/// R2-DG-05: An always-ready Destination app link continuously yielding oversized packets
/// (`> max_payload`) MUST yield back to the bridge supervisor instead of spinning infinitely
/// inside one poll, preserving reverse delivery (`Origin -> app_link`) AND prompt shutdown!
#[test]
fn regression_r2_dg05_oversized_app_packet_flood_does_not_starve_bridge_or_shutdown() {
    struct AlwaysOversizedAppLink {
        id: LinkId,
        dest: Arc<ScopeInstance>,
        oversized_emitted: Arc<AtomicUsize>,
        received_from_origin: Arc<Mutex<Vec<Vec<u8>>>>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for AlwaysOversizedAppLink {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl DatagramLink for AlwaysOversizedAppLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(2_400, false)
        }
        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Ok(()))
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            self.received_from_origin
                .lock()
                .unwrap()
                .push(packet.payload().to_vec());
            // Once reverse traffic proved it wasn't starved, trigger graceful shutdown while
            // `poll_recv` is STILL unconditionally always-ready with oversized packets!
            self.dest.begin_shutdown();
            Ok(())
        }
        fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            // Unconditionally ALWAYS ready with an oversized 2000-byte payload (> 1470 max_payload)!
            self.oversized_emitted.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(PacketBuf::from_payload(&[0xEE; 2_000])))
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    struct FloodEndpoint {
        dest: Arc<ScopeInstance>,
        oversized_emitted: Arc<AtomicUsize>,
        received_from_origin: Arc<Mutex<Vec<Vec<u8>>>>,
        dropped: Arc<AtomicBool>,
    }
    impl DatagramEndpointHandler for FloodEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let link: Arc<dyn DatagramLink> = Arc::new(AlwaysOversizedAppLink {
                id: LinkId::allocate(),
                dest: Arc::clone(&self.dest),
                oversized_emitted: Arc::clone(&self.oversized_emitted),
                received_from_origin: Arc::clone(&self.received_from_origin),
                dropped: Arc::clone(&self.dropped),
            });
            Box::pin(async move { Ok(link) })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let oversized_emitted = Arc::new(AtomicUsize::new(0));
    let received_from_origin = Arc::new(Mutex::new(Vec::new()));
    let dropped = Arc::new(AtomicBool::new(false));
    let chan = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("mem", chan.carrier).unwrap();
    let _ep = dest
        .publish_datagram_endpoint(
            "flood",
            1_200,
            Arc::new(FloodEndpoint {
                dest: Arc::clone(&dest),
                oversized_emitted: Arc::clone(&oversized_emitted),
                received_from_origin: Arc::clone(&received_from_origin),
                dropped: Arc::clone(&dropped),
            }),
        )
        .unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    // Dial, immediately send a reverse-direction packet, and drive until idle:
    // - On the buggy bridge, `dir2` spun forever in ONE poll on the always-ready oversized link,
    //   preventing `dir1` from ever delivering `b"must-not-starve"` AND preventing shutdown!
    // - With bounded per-poll yields, `dir1` delivers `b"must-not-starve"` -> `try_send` calls
    //   `dest.begin_shutdown()` -> supervisor immediately observes shutdown, drops `app_link`,
    //   and drains cleanly!
    let res = tr.spawner.try_block_on(async {
        let dg = origin
            .dial_datagram_via(
                dest.public_key(),
                "flood",
                1_200,
                ExplicitPath::direct(501, "mem", b"b".to_vec()),
            )
            .await?;
        dg.send(PacketBuf::from_payload(b"must-not-starve"))?;
        Ok::<_, CoreError>(dg)
    });
    let _dg = res.expect("dial + send must complete without spinning").unwrap();
    tr.drive_until_idle();

    assert_eq!(
        received_from_origin.lock().unwrap().as_slice(),
        &[b"must-not-starve".to_vec()],
        "R2-DG-05: oversized app packet flood MUST NOT starve Origin->Dest bridge direction"
    );
    assert!(oversized_emitted.load(Ordering::Relaxed) >= 1);
    assert!(
        dest.is_drained(),
        "R2-DG-05: dest MUST drain promptly despite unconditionally always-ready oversized app link"
    );
    assert!(
        dropped.load(Ordering::Acquire),
        "R2-DG-05: destination app_link MUST be dropped on shutdown"
    );
}

/// R2-DG-06: During concurrent shutdown right as Destination's `DatagramEndpointHandler::open()`
/// returns `app_link`, `ScopeInstance::is_drained()` MUST NEVER transiently observe `true` while
/// `serve_datagram_destination` or the bridge task still owns `app_link`.
#[test]
fn regression_r2_dg06_concurrent_shutdown_never_reports_drained_while_app_link_held() {
    use core::future::Future;
    use std::sync::Barrier;
    use std::thread;

    use confluence_core::runtime::{Clock, Runtime, TaskSpawner};

    struct ThreadWaker(thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    fn thread_block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = core::pin::pin!(fut);
        let waker = std::task::Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::park(),
            }
        }
    }

    /// Real OS-thread spawner so the Datagram session worker and `serve_datagram_destination`
    /// genuinely execute in parallel across CPU cores!
    struct OsThreadSpawner;
    impl TaskSpawner for OsThreadSpawner {
        fn spawn(&self, fut: BoxFuture<'static, ()>) {
            thread::spawn(move || {
                thread_block_on(fut);
            });
        }
    }

    struct TrackedAppLink {
        inner: Arc<MemoryDatagramLink>,
        alive: Arc<AtomicBool>,
    }
    impl Drop for TrackedAppLink {
        fn drop(&mut self) {
            self.alive.store(false, Ordering::Release);
        }
    }
    impl DatagramLink for TrackedAppLink {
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
        fn link_id(&self) -> LinkId {
            self.inner.link_id()
        }
    }

    struct RacingOpenEndpoint {
        opened_barrier: Arc<Barrier>,
        alive: Arc<AtomicBool>,
    }
    impl DatagramEndpointHandler for RacingOpenEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let barrier = Arc::clone(&self.opened_barrier);
            let alive = Arc::clone(&self.alive);
            Box::pin(async move {
                let pair = MemoryDatagramPair::pair(1_500);
                alive.store(true, Ordering::Release);
                let link: Arc<dyn DatagramLink> = Arc::new(TrackedAppLink {
                    inner: pair.a,
                    alive,
                });
                // Release the shutdown observer thread at the exact moment `open()` returns `app_link`!
                barrier.wait();
                Ok(link)
            })
        }
    }

    for _ in 0..40 {
        let clock: Arc<dyn Clock> = confluence_core::testing::VirtualClock::new();
        let wall = confluence_core::testing::FixedWallClock::new(1_700_000_000_000);
        let rt = Runtime::new(Arc::clone(&clock), Arc::new(OsThreadSpawner)).with_wall_clock(wall);
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let barrier = Arc::new(Barrier::new(2));
        let alive = Arc::new(AtomicBool::new(false));
        let chan = shared_datagram_channel(1_500);
        origin.register_datagram_carrier("mem", chan.carrier).unwrap();
        let _ep = dest
            .publish_datagram_endpoint(
                "race",
                1_200,
                Arc::new(RacingOpenEndpoint {
                    opened_barrier: Arc::clone(&barrier),
                    alive: Arc::clone(&alive),
                }),
            )
            .unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();

        let b_shut = Arc::clone(&barrier);
        let d_shut = Arc::clone(&dest);
        let a_shut = Arc::clone(&alive);
        let t_shut = thread::spawn(move || {
            b_shut.wait();
            d_shut.begin_shutdown();
            loop {
                let drained = d_shut.is_drained();
                let still_alive = a_shut.load(Ordering::Acquire);
                assert!(
                    !(drained && still_alive),
                    "R2-DG-06: is_drained() reported true while Destination still owned app_link!"
                );
                if drained {
                    break;
                }
                thread::yield_now();
            }
        });

        let _ = thread_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "race",
            1_200,
            ExplicitPath::direct(601, "mem", b"b".to_vec()),
        ));

        t_shut.join().unwrap();
        assert!(dest.is_drained());
        assert!(!alive.load(Ordering::Acquire));
    }
}

/// R2-DG-07: Fatal Destination app-link errors (in BOTH `poll_recv` and `try_send`, e.g.
/// `TargetUnreachable` and `TargetRefused`) MUST propagate through the worker's close request
/// into authenticated `e2e::DG_CLOSE(err)` so Origin observes the real error and reports
/// `PathOutcome::Failed(err)` (NOT `PathOutcome::Closed`)!
#[test]
fn regression_r2_dg07_fatal_dest_app_link_errors_propagate_via_dg_close_to_origin() {
    struct ControllableAppLink {
        inner: Arc<MemoryDatagramLink>,
        send_err: Mutex<Option<CoreError>>,
    }
    impl DatagramLink for ControllableAppLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            if let Some(err) = self.send_err.lock().unwrap().clone() {
                return Err(TrySendError::new(err, packet));
            }
            self.inner.try_send(packet)
        }
        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            self.inner.poll_recv(cx)
        }
        fn link_id(&self) -> LinkId {
            self.inner.link_id()
        }
    }

    struct ControllableAppEndpoint {
        last_faults: Mutex<Option<DatagramFaults>>,
        last_link: Mutex<Option<Arc<ControllableAppLink>>>,
    }
    impl DatagramEndpointHandler for ControllableAppEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let pair = MemoryDatagramPair::pair(1_500);
            let link = Arc::new(ControllableAppLink {
                inner: pair.a,
                send_err: Mutex::new(None),
            });
            // `pair.b_faults` controls pipe B -> A, i.e. Destination bridge's `app_link.poll_recv`!
            *self.last_faults.lock().unwrap() = Some(pair.b_faults);
            *self.last_link.lock().unwrap() = Some(Arc::clone(&link));
            Box::pin(async move { Ok(link as Arc<dyn DatagramLink>) })
        }
    }

    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("mem", chan.carrier).unwrap();
    let ep = Arc::new(ControllableAppEndpoint {
        last_faults: Mutex::new(None),
        last_link: Mutex::new(None),
    });
    let _g = dest
        .publish_datagram_endpoint("app", 1_200, Arc::clone(&ep) as Arc<dyn DatagramEndpointHandler>)
        .unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    // Part A: Fatal `app_link.recv()` error (`TargetUnreachable`) -> Origin sees `TargetUnreachable`
    // and reports `PathOutcome::Failed(TargetUnreachable)`!
    let dg1 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "app",
            1_200,
            ExplicitPath::direct(701, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    let faults1 = ep.last_faults.lock().unwrap().take().unwrap();
    faults1.inject_fatal_error(CoreError::TargetUnreachable);
    tr.drive_until_idle();

    assert_eq!(
        tr.spawner.try_block_on(dg1.recv()),
        Some(Err(CoreError::TargetUnreachable)),
        "R2-DG-07 (recv): fatal app_link error MUST arrive at Origin via authenticated DG_CLOSE"
    );
    let snap = outcomes.snapshot();
    assert!(
        snap.contains(&(701, PathOutcome::Failed(CoreError::TargetUnreachable))),
        "R2-DG-07 (recv): Origin MUST report PathOutcome::Failed(TargetUnreachable), got {:?}",
        snap
    );
    assert!(!snap.contains(&(701, PathOutcome::Closed)));
    drop(dg1);
    tr.drive_until_idle();

    // Part B: Fatal `app_link.send()` error (`TargetRefused`) -> Origin sees `TargetRefused`
    // and reports `PathOutcome::Failed(TargetRefused)`!
    let dg2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "app",
            1_200,
            ExplicitPath::direct(702, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    let link2 = ep.last_link.lock().unwrap().take().unwrap();
    *link2.send_err.lock().unwrap() = Some(CoreError::TargetRefused);
    dg2.send(PacketBuf::from_payload(b"trigger-send-err")).unwrap();
    tr.drive_until_idle();

    assert_eq!(
        tr.spawner.try_block_on(dg2.recv()),
        Some(Err(CoreError::TargetRefused)),
        "R2-DG-07 (send): fatal app_link send error MUST arrive at Origin via authenticated DG_CLOSE"
    );
    let snap2 = outcomes.snapshot();
    assert!(
        snap2.contains(&(702, PathOutcome::Failed(CoreError::TargetRefused))),
        "R2-DG-07 (send): Origin MUST report PathOutcome::Failed(TargetRefused), got {:?}",
        snap2
    );
    assert!(!snap2.contains(&(702, PathOutcome::Closed)));
    drop(dg2);
    tr.drive_until_idle();
    assert!(dest.is_drained());
    assert!(origin.is_drained());
}

// ---------------------------------------------------------------------------
// PR-0006 — Archetype 2 (Sensitive Seam 4 Payloads) Over Archetype 3 (into_vec / from_vec Link)
// ---------------------------------------------------------------------------

#[test]
fn datagram_sensitive_e2e_payloads_compose_over_owned_vec_datagram_link_and_unsealed_fails_closed() {
    /// Archetype 3 Seam 1 carrier whose `try_send` extracts owned wire bytes via `into_vec()?`
    /// and whose `poll_recv` wraps owned wire bytes via `PacketBuf::from_vec`.
    struct OwnedVecLink {
        inner: Arc<MemoryDatagramLink>,
        id: LinkId,
        sent_count: Arc<AtomicUsize>,
    }

    impl DatagramLink for OwnedVecLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }

        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }

        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            // Fail closed with `CoreError::InvalidParameter` if handed unsealed sensitive plaintext!
            if packet.is_sensitive() {
                assert_eq!(packet.clone().into_vec(), Err(CoreError::InvalidParameter));
                return Err(TrySendError::new(CoreError::InvalidParameter, packet));
            }
            let wire_bytes: Vec<u8> = match packet.into_vec() {
                Ok(v) => v,
                Err(err) => return Err(TrySendError::new(err, PacketBuf::with_capacity(0))),
            };
            self.sent_count.fetch_add(1, Ordering::SeqCst);
            self.inner.try_send(PacketBuf::from_vec(wire_bytes))
        }

        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            match self.inner.poll_recv(cx) {
                Poll::Ready(Ok(pkt)) => {
                    let wire_bytes = pkt.into_vec()?;
                    Poll::Ready(Ok(PacketBuf::from_vec(wire_bytes)))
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

    struct OwnedVecCarrier(Arc<OwnedVecLink>);
    impl DatagramCarrier for OwnedVecCarrier {
        type Link = Arc<OwnedVecLink>;

        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }

        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    let tx_count_a = Arc::new(AtomicUsize::new(0));
    let tx_count_b = Arc::new(AtomicUsize::new(0));
    let link_a = Arc::new(OwnedVecLink {
        inner: Arc::clone(&chan.a_link),
        id: LinkId::allocate(),
        sent_count: Arc::clone(&tx_count_a),
    });
    let link_b = Arc::new(OwnedVecLink {
        inner: Arc::clone(&chan.b_link),
        id: LinkId::allocate(),
        sent_count: Arc::clone(&tx_count_b),
    });

    // Direct unsealed sensitive PacketBuf handed to OwnedVecLink::try_send MUST fail closed!
    chan.a_faults.set_capture(true);
    let mut unsealed_secret = PacketBuf::from_payload(b"unsealed-plaintext-secret-token");
    unsealed_secret.mark_payload_sensitive();
    assert!(unsealed_secret.is_sensitive());
    let unsealed_err = link_a
        .try_send(unsealed_secret)
        .expect_err("Archetype 3 carrier MUST fail closed via into_vec() on unsealed sensitive plaintext");
    assert_eq!(unsealed_err.error, CoreError::InvalidParameter);
    assert!(unsealed_err.packet.is_sensitive());
    assert_eq!(
        unsealed_err.packet.payload(),
        b"unsealed-plaintext-secret-token"
    );
    assert_eq!(tx_count_a.load(Ordering::SeqCst), 0);
    assert!(chan.a_faults.drain_captured().is_empty());
    chan.a_faults.set_capture(false);

    // Now wire up E2E Datagram session over the SAME OwnedVecLink on BOTH Origin and Destination.
    origin
        .register_datagram_carrier("vec", OwnedVecCarrier(Arc::clone(&link_a)))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&link_b)).unwrap();
    tr.drive_until_idle();

    let res = tr.spawner.try_block_on(async {
        let dg = origin
            .dial_datagram_via(
                dest.public_key(),
                "echo",
                1_200,
                ExplicitPath::direct(1, "vec", b"b".to_vec()),
            )
            .await?;

        // Archetype 2 Seam 4 caller marks payloads sensitive and sends via both `send` and `send_wait`.
        let mut tok1 = PacketBuf::from_payload(b"bearer-token-via-send");
        tok1.mark_payload_sensitive();
        assert!(tok1.is_sensitive());
        dg.send(tok1)?;

        let r1 = dg.recv().await?;
        assert!(!r1.is_sensitive());
        let mut recycled = r1.into_vec()?;
        assert_eq!(recycled, b"bearer-token-via-send");

        // Recycle the extracted Vec<u8> via PacketBuf::from_vec, mark sensitive, and send via `send_wait`.
        recycled.clear();
        recycled.extend_from_slice(b"bearer-token-via-send-wait");
        let mut tok2 = PacketBuf::from_vec(recycled);
        tok2.mark_payload_sensitive();
        assert!(tok2.is_sensitive());
        dg.send_wait(tok2).await?;

        let r2 = dg.recv().await?;
        assert_eq!(r2, PacketBuf::from_payload(b"bearer-token-via-send-wait"));
        assert_eq!(r2.into_vec()?, b"bearer-token-via-send-wait");
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    assert!(tx_count_a.load(Ordering::SeqCst) >= 3);
    assert!(tx_count_b.load(Ordering::SeqCst) >= 3);
    tr.drive_until_idle();
    assert!(dest.is_drained());
    assert!(origin.is_drained());
}

// ---------------------------------------------------------------------------
// PR-0007 — PathSource::resolve_path_with_min_mtu, Multi-Candidate Selection, Timeout & Shutdown
// ---------------------------------------------------------------------------

#[test]
fn path_source_min_mtu_propagation_selection_and_bounded_timeout_shutdown() {
    use confluence_core::channel::IntoStreamHalves;
    use confluence_core::constants::{SETUP_TIMEOUT, STREAM_MIN_MTU};
    use confluence_core::path::NoRoutes;
    use confluence_core::testing::memory_stream_channel;

    // Part A: Normalized min_mtu propagation + multi-candidate selection (1232 vs 1450)
    //         + zero spurious PathOutcome::Failed(MtuTooSmall) on the 1232 B candidate!
    struct MtuAwareRouter {
        seen_requests: Mutex<Vec<(Plane, u16)>>,
        outcomes: Mutex<Vec<(u64, PathOutcome)>>,
    }

    impl MtuAwareRouter {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                seen_requests: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
            })
        }
    }

    impl PathSource for MtuAwareRouter {
        fn resolve_path<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            panic!("PR-0007: Core MUST invoke resolve_path_with_min_mtu, not resolve_path");
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            plane: Plane,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.seen_requests.lock().unwrap().push((plane, min_mtu));
            Box::pin(async move {
                match plane {
                    Plane::Stream => Ok(ExplicitPath::direct(100, "st", b"b".to_vec())),
                    Plane::Datagram => {
                        if min_mtu <= 1_232 {
                            Ok(ExplicitPath::direct(201, "dg-1232", b"b".to_vec()))
                        } else if min_mtu <= 1_450 {
                            Ok(ExplicitPath::direct(202, "dg-1450", b"b".to_vec()))
                        } else {
                            Err(CoreError::MtuTooSmall(1_450))
                        }
                    }
                }
            })
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes.lock().unwrap().push((path_id, outcome));
        }
    }

    struct SimpleStreamEcho {
        rt: TestRuntime,
    }
    impl StreamEndpointHandler for SimpleStreamEcho {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(16_384);
                let (mut r, mut w) = pair.b.into_halves();
                spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = confluence_core::channel::StreamReadExt::read(&mut r, &mut buf).await {
                        if n == 0 {
                            let _ = confluence_core::channel::StreamWriteExt::shutdown(&mut w).await;
                            break;
                        }
                        if confluence_core::channel::StreamWriteExt::write_all(&mut w, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }

    {
        let tr = TestRuntime::new();
        let router = MtuAwareRouter::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::clone(&router) as Arc<dyn PathSource>)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let (st_c, st_l, _) = memory_stream_channel(16_384);
        let dg_1232 = shared_datagram_channel(1_232);
        let dg_1450 = shared_datagram_channel(1_450);

        origin.register_stream_carrier("st", st_c).unwrap();
        origin
            .register_datagram_carrier("dg-1232", dg_1232.carrier.clone())
            .unwrap();
        origin
            .register_datagram_carrier("dg-1450", dg_1450.carrier.clone())
            .unwrap();

        let _ep_st = dest
            .publish_stream_endpoint("st-ep", Arc::new(SimpleStreamEcho { rt: tr.clone() }))
            .unwrap();
        let (echo_dg, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep_dg = dest
            .publish_datagram_endpoint("dg-ep", 1_152, echo_dg)
            .unwrap();

        let dest_srv = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = dest_srv.serve_stream_listener(st_l).await;
        }));
        let _i1 = dest.attach_datagram(Arc::clone(&dg_1232.b_link)).unwrap();
        let _i2 = dest.attach_datagram(Arc::clone(&dg_1450.b_link)).unwrap();
        tr.drive_until_idle();

        // 1. dial_datagram(1400) -> passes min_mtu=1400, selects 1450 B path (202), succeeds!
        let dg_hi = tr
            .spawner
            .try_block_on(origin.dial_datagram(dest.public_key(), "dg-ep", 1_400))
            .unwrap()
            .unwrap();
        assert_eq!(dg_hi.mtu(), 1_450);
        drop(dg_hi);
        tr.drive_until_idle();

        // 2. dial_datagram(0) and dial_datagram(800) normalize to DATAGRAM_MIN_MTU (1152),
        //    selecting the 1232 B primary path (201)!
        let dg_zero = tr
            .spawner
            .try_block_on(origin.dial_datagram(dest.public_key(), "dg-ep", 0))
            .unwrap()
            .unwrap();
        assert_eq!(dg_zero.mtu(), 1_232);
        drop(dg_zero);
        let dg_low = tr
            .spawner
            .try_block_on(origin.dial_datagram(dest.public_key(), "dg-ep", 800))
            .unwrap()
            .unwrap();
        assert_eq!(dg_low.mtu(), 1_232);
        drop(dg_low);

        // 3. dial_datagram_staged(1350) -> passes min_mtu=1350.
        let staged_dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged(dest.public_key(), "dg-ep", 1_350))
            .unwrap()
            .unwrap();
        assert_eq!(staged_dg.path_id(), 202);
        drop(staged_dg);

        // 4. dial_stream and dial_stream_staged -> pass STREAM_MIN_MTU (20).
        let st = tr
            .spawner
            .try_block_on(origin.dial_stream(dest.public_key(), "st-ep"))
            .unwrap()
            .unwrap();
        drop(st);
        let staged_st = tr
            .spawner
            .try_block_on(origin.dial_stream_staged(dest.public_key(), "st-ep"))
            .unwrap()
            .unwrap();
        assert_eq!(staged_st.path_id(), 100);
        drop(staged_st);
        tr.drive_until_idle();

        assert_eq!(
            router.seen_requests.lock().unwrap().as_slice(),
            &[
                (Plane::Datagram, 1_400),
                (Plane::Datagram, DATAGRAM_MIN_MTU),
                (Plane::Datagram, DATAGRAM_MIN_MTU),
                (Plane::Datagram, 1_350),
                (Plane::Stream, STREAM_MIN_MTU),
                (Plane::Stream, STREAM_MIN_MTU),
            ]
        );
        // Zero spurious PathOutcome::Failed(MtuTooSmall) on path 201!
        let outcomes = router.outcomes.lock().unwrap().clone();
        assert!(
            !outcomes
                .iter()
                .any(|(id, o)| *id == 201 && matches!(o, PathOutcome::Failed(CoreError::MtuTooSmall(_)))),
            "1232 B candidate must never receive spurious MtuTooSmall failure: {outcomes:?}"
        );
    }

    // Part B: Backward compatibility (legacy resolve_path-only PathSource + NoRoutes) AND
    //         ExplicitPath::with_min_mtu(0) still enforces caller_min_mtu.max(DATAGRAM_MIN_MTU)!
    {
        struct LegacyRouter(AtomicUsize);
        impl PathSource for LegacyRouter {
            fn resolve_path<'a>(
                &'a self,
                _peer: PublicKey,
                _endpoint: &'a str,
                plane: Plane,
            ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                let ch = match plane {
                    Plane::Stream => "st",
                    Plane::Datagram => "dg-1300",
                };
                Box::pin(async move { Ok(ExplicitPath::direct(1, ch, b"b".to_vec()).with_min_mtu(0)) })
            }
            fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
        }

        let tr = TestRuntime::new();
        let legacy = Arc::new(LegacyRouter(AtomicUsize::new(0)));
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::clone(&legacy) as Arc<dyn PathSource>)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let (st_c, st_l, _) = memory_stream_channel(16_384);
        let dg_1300 = shared_datagram_channel(1_300);
        origin.register_stream_carrier("st", st_c).unwrap();
        origin
            .register_datagram_carrier("dg-1300", dg_1300.carrier.clone())
            .unwrap();
        let _ep_st = dest
            .publish_stream_endpoint("st-ep", Arc::new(SimpleStreamEcho { rt: tr.clone() }))
            .unwrap();
        let (echo_dg, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep_dg = dest
            .publish_datagram_endpoint("dg-ep", 1_152, echo_dg)
            .unwrap();
        let dest_srv = Arc::clone(&dest);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = dest_srv.serve_stream_listener(st_l).await;
        }));
        let _i = dest.attach_datagram(Arc::clone(&dg_1300.b_link)).unwrap();
        tr.drive_until_idle();

        // Legacy PathSource works seamlessly on Stream and Datagram (within MTU).
        let _st = tr
            .spawner
            .try_block_on(origin.dial_stream(dest.public_key(), "st-ep"))
            .unwrap()
            .unwrap();
        let _dg = tr
            .spawner
            .try_block_on(origin.dial_datagram(dest.public_key(), "dg-ep", 1_200))
            .unwrap()
            .unwrap();
        assert_eq!(legacy.0.load(Ordering::SeqCst), 2);

        // Even when PathSource returns ExplicitPath::with_min_mtu(0), stage_datagram_inner
        // STILL enforces caller_min_mtu (1400 > carrier MTU 1300 -> MtuTooSmall(1300))!
        let err = tr
            .spawner
            .try_block_on(origin.dial_datagram(dest.public_key(), "dg-ep", 1_400))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::MtuTooSmall(1_300));
        assert_eq!(legacy.0.load(Ordering::SeqCst), 3);

        // NoRoutes returns NoPath on both planes.
        let no_routes_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::new(NoRoutes))
            .build();
        assert_eq!(
            tr.spawner
                .try_block_on(no_routes_scope.dial_stream(dest.public_key(), "st-ep"))
                .unwrap()
                .unwrap_err(),
            CoreError::NoPath
        );
        assert_eq!(
            tr.spawner
                .try_block_on(no_routes_scope.dial_datagram(dest.public_key(), "dg-ep", 1_200))
                .unwrap()
                .unwrap_err(),
            CoreError::NoPath
        );
    }

    // Part C: VirtualClock SETUP_TIMEOUT (3 s) + mid-flight shutdown + pre-call shutdown
    //         with explicit drop-guard, zero report_outcome, zero setup metrics, and is_drained()!
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct HangingPathSource {
        invocations: AtomicUsize,
        outcomes: Mutex<Vec<(u64, PathOutcome)>>,
        last_dropped: Mutex<Option<Arc<AtomicBool>>>,
    }

    impl HangingPathSource {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                invocations: AtomicUsize::new(0),
                outcomes: Mutex::new(Vec::new()),
                last_dropped: Mutex::new(None),
            })
        }
    }

    impl PathSource for HangingPathSource {
        fn resolve_path<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            panic!("Core must call resolve_path_with_min_mtu");
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
            _min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            let dropped = Arc::new(AtomicBool::new(false));
            *self.last_dropped.lock().unwrap() = Some(Arc::clone(&dropped));
            Box::pin(async move {
                let _guard = DropFlag(dropped);
                core::future::pending::<Result<ExplicitPath, CoreError>>().await
            })
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes.lock().unwrap().push((path_id, outcome));
        }
    }

    // C1: Exact SETUP_TIMEOUT (3 s) on both Stream and Datagram.
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let hanging = HangingPathSource::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::clone(&hanging) as Arc<dyn PathSource>)
            .build();
        let peer = ScopeKeypair::generate().public_key();

        let (tx, rx) = async_channel::bounded::<CoreError>(1);
        let o_c = Arc::clone(&origin);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let err = match plane {
                Plane::Stream => o_c.dial_stream(peer, "ep").await.unwrap_err(),
                Plane::Datagram => o_c.dial_datagram(peer, "ep", 1_200).await.unwrap_err(),
            };
            let _ = tx.send(err).await;
        }));
        tr.drive_until_idle();

        let dropped = hanging.last_dropped.lock().unwrap().clone().unwrap();
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(rx.try_recv().is_err());

        // At SETUP_TIMEOUT - 1ms (2999 ms): still pending!
        tr.advance_and_drive(SETUP_TIMEOUT - Duration::from_millis(1));
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(rx.try_recv().is_err());

        // At exact SETUP_TIMEOUT (3000 ms): fails with Timeout & drops resolution future cleanly!
        tr.advance_and_drive(Duration::from_millis(1));
        assert_eq!(rx.try_recv().unwrap(), CoreError::Timeout);
        assert!(
            dropped.load(Ordering::SeqCst),
            "PR-0007: hanging PathSource future MUST be dropped on SETUP_TIMEOUT"
        );
        assert!(hanging.outcomes.lock().unwrap().is_empty());
        let st = origin.stats();
        assert_eq!(st.stream.origin.setup_attempts, 0);
        assert_eq!(st.stream.origin.setup_failures, 0);
        assert_eq!(st.datagram.origin.setup_attempts, 0);
        assert_eq!(st.datagram.origin.setup_failures, 0);
        assert!(origin.is_drained());
    }

    // C2: Mid-flight begin_shutdown() cancels hanging PathSource immediately on both planes.
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let hanging = HangingPathSource::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::clone(&hanging) as Arc<dyn PathSource>)
            .build();
        let peer = ScopeKeypair::generate().public_key();

        let (tx, rx) = async_channel::bounded::<CoreError>(1);
        let o_c = Arc::clone(&origin);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let err = match plane {
                Plane::Stream => o_c.dial_stream(peer, "ep").await.unwrap_err(),
                Plane::Datagram => o_c.dial_datagram(peer, "ep", 1_200).await.unwrap_err(),
            };
            let _ = tx.send(err).await;
        }));
        tr.drive_until_idle();

        let dropped = hanging.last_dropped.lock().unwrap().clone().unwrap();
        assert!(!dropped.load(Ordering::SeqCst));

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(
            dropped.load(Ordering::SeqCst),
            "PR-0007: hanging PathSource future MUST be dropped immediately on begin_shutdown()"
        );
        assert!(hanging.outcomes.lock().unwrap().is_empty());
        let st = origin.stats();
        assert_eq!(st.stream.origin.setup_attempts, 0);
        assert_eq!(st.stream.origin.setup_failures, 0);
        assert_eq!(st.datagram.origin.setup_attempts, 0);
        assert_eq!(st.datagram.origin.setup_failures, 0);
        assert!(origin.is_drained());
    }

    // C3: Pre-call shutdown check never invokes PathSource::resolve_path_with_min_mtu.
    {
        let tr = TestRuntime::new();
        let hanging = HangingPathSource::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::clone(&hanging) as Arc<dyn PathSource>)
            .build();
        let peer = ScopeKeypair::generate().public_key();
        origin.begin_shutdown();

        assert_eq!(
            tr.spawner
                .try_block_on(origin.dial_stream(peer, "ep"))
                .unwrap()
                .unwrap_err(),
            CoreError::Closed
        );
        assert_eq!(
            tr.spawner
                .try_block_on(origin.dial_datagram(peer, "ep", 1_200))
                .unwrap()
                .unwrap_err(),
            CoreError::Closed
        );
        assert_eq!(
            hanging.invocations.load(Ordering::SeqCst),
            0,
            "PR-0007: post-shutdown dial MUST NOT invoke PathSource::resolve_path_with_min_mtu"
        );
        assert!(origin.is_drained());
    }
}

// ---------------------------------------------------------------------------
// PR-0010 — End-to-End Datagram In-Band Renewal Swapping `lease_guards` on Idle Session
// ---------------------------------------------------------------------------

#[test]
fn datagram_in_band_renewal_swaps_lease_guards_on_idle_session() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct EpochGuardAuth {
        ttl: Duration,
        session_drops: Arc<AtomicUsize>,
        lease_drops: Arc<AtomicUsize>,
        renewals: Arc<AtomicUsize>,
    }

    impl Authorizer for EpochGuardAuth {
        fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let mut lease = Lease::new(self.ttl)
                .with_lease_guard(DropCounter(Arc::clone(&self.lease_drops)));
            if req.is_renewal {
                self.renewals.fetch_add(1, Ordering::SeqCst);
            } else {
                lease = lease.with_guard(DropCounter(Arc::clone(&self.session_drops)));
            }
            Box::pin(async move { Ok(lease) })
        }
    }

    let tr = TestRuntime::new();
    let session_drops = Arc::new(AtomicUsize::new(0));
    let lease_drops = Arc::new(AtomicUsize::new(0));
    let renewals = Arc::new(AtomicUsize::new(0));

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(EpochGuardAuth {
            ttl: Duration::from_secs(10),
            session_drops: Arc::clone(&session_drops),
            lease_drops: Arc::clone(&lease_drops),
            renewals: Arc::clone(&renewals),
        }))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("mem", chan.carrier).unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    assert_eq!(session_drops.load(Ordering::SeqCst), 0);
    assert_eq!(lease_drops.load(Ordering::SeqCst), 0);
    assert_eq!(renewals.load(Ordering::SeqCst), 0);

    // Keep Datagram session COMPLETELY IDLE (zero DATA frames sent!) across two renewals.
    for _ in 0..20 {
        if lease_drops.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tr.advance_and_drive(Duration::from_millis(500));
    }
    assert_eq!(renewals.load(Ordering::SeqCst), 1);
    assert_eq!(
        lease_drops.load(Ordering::SeqCst),
        1,
        "PR-0010: first idle Datagram renewal MUST drop epoch-0 lease_guard immediately on commit"
    );
    assert_eq!(
        session_drops.load(Ordering::SeqCst),
        0,
        "PR-0010: session-scoped guard MUST stay alive across Datagram renewals"
    );

    for _ in 0..20 {
        if lease_drops.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tr.advance_and_drive(Duration::from_millis(500));
    }
    assert_eq!(renewals.load(Ordering::SeqCst), 2);
    assert_eq!(lease_drops.load(Ordering::SeqCst), 2);
    assert_eq!(session_drops.load(Ordering::SeqCst), 0);

    // Verify session is still live after two idle renewals, then close cleanly.
    let ok = tr.spawner.try_block_on(async {
        dg.send(PacketBuf::from_payload(b"still-live-dg"))?;
        assert_eq!(dg.recv().await?.payload(), b"still-live-dg");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok, Some(Ok(())));
    drop(dg);
    tr.drive_until_idle();

    assert_eq!(session_drops.load(Ordering::SeqCst), 1);
    assert_eq!(lease_drops.load(Ordering::SeqCst), 3);
    assert!(dest.is_drained());
    assert!(origin.is_drained());
}

// ---------------------------------------------------------------------------
// PR-0004 — Explicit Inbound Datagram Port Detachment (`DatagramIngress::detach` & `detach_datagram`)
// ---------------------------------------------------------------------------

#[test]
fn pr0004_idle_and_rejected_detach_releases_permit_immediately_and_drops_link_before_closed() {
    let tr = TestRuntime::new();
    let limits = ScopeLimits {
        max_datagram_ports: 1,
        ..ScopeLimits::default()
    };
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_limits(limits)
        .build(); // DenyAllAuthorizer by default!

    // 1. Idle port: detach frees permit synchronously, blocks same-tick same-LinkId with Busy,
    //    allows same-tick unrelated LinkId immediately, and drops pump's Arc<dyn DatagramLink>
    //    strictly before `closed().await` resolves!
    let p1 = MemoryDatagramPair::pair(1_500);
    let link1 = p1.a;
    let ing1 = dest.attach_datagram(Arc::clone(&link1)).unwrap();
    tr.drive_until_idle();
    assert_eq!(ing1.admission(), DatagramAdmission::Idle);
    assert_eq!(dest.stats().active_datagram_ports, 1);

    ing1.detach();
    assert_eq!(
        dest.stats().active_datagram_ports,
        0,
        "PortPermit must be released synchronously before yielding"
    );
    // Idempotent repeat calls on detached handle & detach_datagram return false.
    ing1.detach();
    assert!(!dest.detach_datagram(link1.link_id()));
    assert!(!dest.detach_datagram(LinkId::allocate()));

    // Same-tick re-attach of exact same LinkId returns Busy while pump is draining.
    assert_eq!(
        dest.attach_datagram(Arc::clone(&link1)).err(),
        Some(CoreError::Busy)
    );

    // Same-tick unrelated LinkId immediately reuses the freed max_datagram_ports=1 permit!
    let p2 = MemoryDatagramPair::pair(1_500);
    let link2 = p2.a;
    let ing2 = dest
        .attach_datagram(Arc::clone(&link2))
        .expect("unrelated LinkId must reuse freed permit synchronously");
    assert_eq!(dest.stats().active_datagram_ports, 1);

    assert_eq!(
        tr.spawner.try_block_on(ing1.closed()),
        Some(CoreError::Closed)
    );
    assert_eq!(
        Arc::strong_count(&link1),
        1,
        "pump must drop Arc<dyn DatagramLink> strictly before closed().await resolves"
    );

    // Clean up link2 via detach_datagram.
    assert!(dest.detach_datagram(link2.link_id()));
    assert!(!dest.detach_datagram(link2.link_id()));
    assert_eq!(
        tr.spawner.try_block_on(ing2.closed()),
        Some(CoreError::Closed)
    );
    assert_eq!(Arc::strong_count(&link2), 1);

    // 2. Rejected port: denied setup transitions Idle -> Rejected (no auto-close),
    //    explicit detach_datagram retires it cleanly.
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let chan = shared_datagram_channel(1_500);
    origin.register_datagram_carrier("mem", chan.carrier).unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();
    drop(chan.listener);
    let link3 = chan.b_link;
    assert_eq!(Arc::strong_count(&link3), 1);
    let ing3 = dest.attach_datagram(Arc::clone(&link3)).unwrap();
    assert_eq!(Arc::strong_count(&link3), 2);
    tr.drive_until_idle();

    let dial_err = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_200,
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(dial_err, CoreError::Denied);
    tr.drive_until_idle();
    assert_eq!(ing3.admission(), DatagramAdmission::Rejected);
    assert_eq!(dest.stats().active_datagram_ports, 1);

    assert!(dest.detach_datagram(link3.link_id()));
    assert_eq!(dest.stats().active_datagram_ports, 0);
    assert_eq!(
        tr.spawner.try_block_on(ing3.closed()),
        Some(CoreError::Closed)
    );
    assert_eq!(Arc::strong_count(&link3), 1);
}

#[test]
fn pr0004_generation_scoped_idempotency_and_duplicate_attach_set_semantics() {
    let tr = TestRuntime::new();
    let a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    a.register_datagram_carrier("to_b", chan.carrier.clone())
        .unwrap();
    // Reverse carrier on B uses B's SAME LinkId (`chan.b_link`) so B shares one DatagramPort
    // across outbound circuits (`outbound_refs > 0`) AND inbound attachments!
    let b_carrier = SharedDatagramCarrier {
        link: Arc::clone(&chan.b_link),
    };
    b.register_datagram_carrier("to_a", b_carrier).unwrap();

    let (echo_a, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep_a = a.publish_datagram_endpoint("echo-a", 1_200, echo_a).unwrap();
    let (echo_b, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep_b = b.publish_datagram_endpoint("echo-b", 1_200, echo_b).unwrap();

    let _ing_a = a.attach_datagram(Arc::clone(&chan.a_link)).unwrap();
    let ing1 = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    // Establish an active outbound session FROM B to A over `chan.b_link` so B's port has
    // `outbound_refs > 0` and stays alive when B detaches inbound ownership!
    let b_to_a = tr
        .spawner
        .try_block_on(b.dial_datagram_via(
            a.public_key(),
            "echo-a",
            1_200,
            ExplicitPath::direct(1, "to_a", b"a".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // Sequence 1: ing1 (gen=1) -> ing1.detach() -> ing2 (gen=2) -> stale ing1.detach() (MUST be no-op!).
    ing1.detach();
    let ing2 = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    ing1.detach(); // stale gen=1 handle MUST NOT disturb gen=2!

    // Inbound dial A -> B MUST still succeed!
    let a_to_b_1 = tr
        .spawner
        .try_block_on(a.dial_datagram_via(
            b.public_key(),
            "echo-b",
            1_200,
            ExplicitPath::direct(2, "to_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            a_to_b_1.send(PacketBuf::from_payload(b"gen2-live"))?;
            assert_eq!(a_to_b_1.recv().await?.payload(), b"gen2-live");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    drop(a_to_b_1);
    tr.drive_until_idle();

    // Sequence 2: Duplicate active attach preserves set semantics (shares gen=2):
    // ing2 and ing2_dup share gen=2; detaching ing2 clears ownership once; re-attaching yields
    // ing3 (gen=3); calling stale ing2_dup.detach() MUST be a strict no-op!
    let ing2_dup = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    ing2.detach();
    let ing3 = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    ing2_dup.detach(); // stale gen=2 handle MUST NOT disturb gen=3!

    let a_to_b_2 = tr
        .spawner
        .try_block_on(a.dial_datagram_via(
            b.public_key(),
            "echo-b",
            1_200,
            ExplicitPath::direct(3, "to_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            a_to_b_2.send(PacketBuf::from_payload(b"gen3-live"))?;
            assert_eq!(a_to_b_2.recv().await?.payload(), b"gen3-live");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    drop(a_to_b_2);

    // Detaching ing3 cleanly clears B's inbound ownership; dropping b_to_a retires the port.
    ing3.detach();
    drop(b_to_a);
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(ing3.closed()),
        Some(CoreError::Closed)
    );
    assert_eq!(b.stats().active_datagram_ports, 0);
}

#[test]
fn pr0004_shared_port_active_circuit_preservation_reattach_and_auto_retire() {
    let tr = TestRuntime::new();
    let a = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let b = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    a.register_datagram_carrier("to_b", chan.carrier.clone())
        .unwrap();
    b.register_datagram_carrier(
        "to_a",
        SharedDatagramCarrier {
            link: Arc::clone(&chan.b_link),
        },
    )
    .unwrap();

    let (echo_a, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep_a = a.publish_datagram_endpoint("echo-a", 1_200, echo_a).unwrap();
    let (echo_b, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep_b = b.publish_datagram_endpoint("echo-b", 1_200, echo_b).unwrap();

    let _ing_a = a.attach_datagram(Arc::clone(&chan.a_link)).unwrap();
    let ing_b = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    // Active outbound session from B -> A sharing `chan.b_link`.
    let b_to_a = tr
        .spawner
        .try_block_on(b.dial_datagram_via(
            a.public_key(),
            "echo-a",
            1_200,
            ExplicitPath::direct(1, "to_a", b"a".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // Detach inbound on B while `b_to_a` is active!
    ing_b.detach();
    tr.drive_until_idle();

    // (a) Active outbound session continues uninterrupted!
    assert_eq!(
        tr.spawner.try_block_on(async {
            b_to_a.send(PacketBuf::from_payload(b"still-working"))?;
            assert_eq!(b_to_a.recv().await?.payload(), b"still-working");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // (c) `ing_b.closed()` MUST stay pending while active circuit holds `outbound_refs > 0`.
    let closed_seen = Arc::new(Mutex::new(None::<CoreError>));
    {
        let ing_c = ing_b.clone();
        let slot = Arc::clone(&closed_seen);
        tr.runtime.spawner.spawn(Box::pin(async move {
            *slot.lock().unwrap() = Some(ing_c.closed().await);
        }));
    }
    tr.drive_until_idle();
    assert_eq!(*closed_seen.lock().unwrap(), None);
    assert_eq!(b.stats().active_datagram_ports, 1);

    // (b) New inbound SETUP_FWD on B's detached port is ignored -> A's dial times out.
    let err_ignored = run_with_clock(
        &tr,
        a.dial_datagram_via(
            b.public_key(),
            "echo-b",
            1_200,
            ExplicitPath::direct(2, "to_b", b"b".to_vec()),
        ),
        Duration::from_millis(500),
        10,
    )
    .unwrap_err();
    assert_eq!(err_ignored, CoreError::Timeout);
    assert_eq!(*closed_seen.lock().unwrap(), None);

    // (d) Re-attaching inbound on the SAME still-running port re-enables inbound admission!
    let ing_b2 = b.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    let a_to_b = tr
        .spawner
        .try_block_on(a.dial_datagram_via(
            b.public_key(),
            "echo-b",
            1_200,
            ExplicitPath::direct(3, "to_b", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(async {
            a_to_b.send(PacketBuf::from_payload(b"reattached-ok"))?;
            assert_eq!(a_to_b.recv().await?.payload(), b"reattached-ok");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    drop(a_to_b);
    tr.drive_until_idle();

    // (e) Detach inbound again via `detach_datagram`, then close final active circuit ->
    //     port auto-retires with `CoreError::Closed` and `active_datagram_ports == 0`!
    assert!(b.detach_datagram(chan.b_link.link_id()));
    assert_eq!(*closed_seen.lock().unwrap(), None);
    drop(b_to_a);
    tr.drive_until_idle();

    assert_eq!(*closed_seen.lock().unwrap(), Some(CoreError::Closed));
    assert_eq!(
        tr.spawner.try_block_on(ing_b2.closed()),
        Some(CoreError::Closed)
    );
    assert_eq!(b.stats().active_datagram_ports, 0);
}

// ---------------------------------------------------------------------------
// PR-0008 — Live Payload MTU Feedback & `E2eDatagramLink` Seam 1 Symmetry
// ---------------------------------------------------------------------------

#[test]
fn pr0008_dest_payload_mtu_provisional_reconciliation_and_live_multihop_updates() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let a_h = shared_datagram_channel(1_500);
    let h_b = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("to_h", a_h.carrier.clone())
        .unwrap();
    let _tr_h = hop
        .publish_datagram_transit("to-b", static_dg_transit(h_b.carrier.clone(), b"b".to_vec()))
        .unwrap();

    // Destination endpoint capturing initial provisional payload_mtu AND every live update.
    let dest_mtu_log: Arc<Mutex<Vec<Option<u16>>>> = Arc::new(Mutex::new(Vec::new()));
    struct MtuLoggingEndpoint {
        rt: TestRuntime,
        log: Arc<Mutex<Vec<Option<u16>>>>,
    }
    impl DatagramEndpointHandler for MtuLoggingEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            mut payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let log = Arc::clone(&self.log);
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let initial = payload_mtu.sample();
                log.lock().unwrap().push(Some(initial));
                spawner.spawn(Box::pin(async move {
                    loop {
                        let next = payload_mtu.changed().await;
                        log.lock().unwrap().push(next);
                        if next.is_none() {
                            break;
                        }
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

    let _ep = dest
        .publish_datagram_endpoint(
            "mtu-ep",
            1_152,
            Arc::new(MtuLoggingEndpoint {
                rt: tr.clone(),
                log: Arc::clone(&dest_mtu_log),
            }),
        )
        .unwrap();
    let _ing_h = hop.attach_datagram(Arc::clone(&a_h.b_link)).unwrap();
    let _ing_b = dest.attach_datagram(Arc::clone(&h_b.b_link)).unwrap();
    tr.drive_until_idle();

    let mut path = ExplicitPath::direct(1, "to_h", b"h".to_vec());
    path.hops = vec![HopSpec {
        peer: hop.public_key(),
        target: "to-b".into(),
    }];

    // Stage handshake while both legs are 1500 (so Destination observes cleartext forwarded_mtu=1500
    // and inbound_mtu=1500 -> provisional payload_mtu = 1470).
    let staged = tr
        .spawner
        .try_block_on(origin.dial_datagram_staged_via(dest.public_key(), "mtu-ep", 1_152, path))
        .unwrap()
        .unwrap();

    // Shrink Origin's first leg to 1232 BEFORE confirm() so Origin's startup authenticated
    // e2e::DG_MTU reconciles Destination from provisional 1470 -> 1202!
    a_h.a_faults.set_mtu(1_232);
    let e2e = tr.spawner.try_block_on(staged.confirm()).unwrap().unwrap();
    tr.drive_until_idle();

    assert_eq!(e2e.mtu(), 1_232);
    assert_eq!(e2e.max_payload(), 1_202);
    assert_eq!(
        dest_mtu_log.lock().unwrap().as_slice(),
        &[Some(1_470), Some(1_202)],
        "Destination must start at provisional 1470 and reconcile to authenticated 1202 via startup e2e::DG_MTU"
    );

    // Observe Origin's `payload_mtu_watch()` alongside live upstream shifts: 1232 -> 1180 -> 1300!
    let mut origin_watch = e2e.payload_mtu_watch();
    assert_eq!(origin_watch.current(), 1_202);
    type OriginMtuLog = Arc<Mutex<Vec<(Option<u16>, usize)>>>;
    let origin_log: OriginMtuLog = Arc::new(Mutex::new(Vec::new()));
    {
        let e2e_c = e2e.clone();
        let olog = Arc::clone(&origin_log);
        tr.runtime.spawner.spawn(Box::pin(async move {
            loop {
                let next = origin_watch.changed().await;
                olog.lock().unwrap().push((next, e2e_c.max_payload()));
                if next.is_none() {
                    break;
                }
            }
        }));
    }
    tr.drive_until_idle();

    // Decrease upstream leg A -> H: 1232 -> 1180 (payload 1150).
    a_h.a_faults.set_mtu(1_180);
    tr.drive_until_idle();
    assert_eq!(e2e.max_payload(), 1_150);
    assert_eq!(
        dest_mtu_log.lock().unwrap().as_slice(),
        &[Some(1_470), Some(1_202), Some(1_150)]
    );
    assert_eq!(
        origin_log.lock().unwrap().as_slice(),
        &[(Some(1_150), 1_150)]
    );

    // Increase upstream leg A -> H: 1180 -> 1300 (payload 1270).
    a_h.a_faults.set_mtu(1_300);
    tr.drive_until_idle();
    assert_eq!(e2e.max_payload(), 1_270);
    assert_eq!(
        dest_mtu_log.lock().unwrap().as_slice(),
        &[Some(1_470), Some(1_202), Some(1_150), Some(1_270)]
    );
    assert_eq!(
        origin_log.lock().unwrap().as_slice(),
        &[(Some(1_150), 1_150), (Some(1_270), 1_270)]
    );

    // Transit hop H -> B shrinks to 1210 (payload 1180) and recovers to 1500 (back to 1270).
    h_b.a_faults.set_mtu(1_210);
    tr.drive_until_idle();
    assert_eq!(e2e.max_payload(), 1_180);
    assert_eq!(dest_mtu_log.lock().unwrap().last(), Some(&Some(1_180)));
    assert_eq!(origin_log.lock().unwrap().last(), Some(&(Some(1_180), 1_180)));

    h_b.a_faults.set_mtu(1_500);
    tr.drive_until_idle();
    assert_eq!(e2e.max_payload(), 1_270);
    assert_eq!(dest_mtu_log.lock().unwrap().last(), Some(&Some(1_270)));
    assert_eq!(origin_log.lock().unwrap().last(), Some(&(Some(1_270), 1_270)));

    // Destination local link shrinks to 1190 (payload 1160) -> Origin wakes too!
    h_b.b_faults.set_mtu(1_190);
    tr.drive_until_idle();
    assert_eq!(e2e.max_payload(), 1_160);
    assert_eq!(dest_mtu_log.lock().unwrap().last(), Some(&Some(1_160)));
    assert_eq!(origin_log.lock().unwrap().last(), Some(&(Some(1_160), 1_160)));

    // Clean close terminates both watches with `None`.
    e2e.close();
    tr.drive_until_idle();
    assert_eq!(dest_mtu_log.lock().unwrap().last(), Some(&None));
    assert_eq!(origin_log.lock().unwrap().last(), Some(&(None, 1_160)));
}

#[test]
fn pr0008_payload_mtu_watch_returns_none_immediately_before_blocking_dg_close_and_on_serve_aborts() {
    /// Wrapper link that blocks `poll_send_ready` when `block_sends` is set so best-effort 50 ms
    /// `DG_CLOSE` network sends remain stalled without advancing `VirtualClock`.
    struct BlockCloseLink {
        inner: Arc<MemoryDatagramLink>,
        block_sends: Arc<AtomicBool>,
    }
    impl DatagramLink for BlockCloseLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            if self.block_sends.load(Ordering::Acquire) {
                Poll::Pending
            } else {
                self.inner.poll_send_ready(cx)
            }
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            if self.block_sends.load(Ordering::Acquire) {
                Err(TrySendError::new(CoreError::WouldBlock, packet))
            } else {
                self.inner.try_send(packet)
            }
        }
        fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
            self.inner.poll_recv(cx)
        }
        fn link_id(&self) -> LinkId {
            self.inner.link_id()
        }
    }

    struct BlockCarrier(Arc<BlockCloseLink>);
    impl DatagramCarrier for BlockCarrier {
        type Link = Arc<BlockCloseLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    enum OpenMode {
        Ok,
        Fail(CoreError),
        PendForever,
    }

    struct WatchProbeEndpoint {
        mode: OpenMode,
        watch_closed: Arc<AtomicBool>,
        rt: TestRuntime,
    }
    impl DatagramEndpointHandler for WatchProbeEndpoint {
        fn open(
            &self,
            _auth: SessionAuth,
            mut payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let watch_closed = Arc::clone(&self.watch_closed);
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            spawner.spawn(Box::pin(async move {
                while payload_mtu.changed().await.is_some() {}
                watch_closed.store(true, Ordering::Release);
            }));
            match &self.mode {
                OpenMode::Ok => Box::pin(async {
                    let pair = MemoryDatagramPair::pair(65_535);
                    Ok(pair.a as Arc<dyn DatagramLink>)
                }),
                OpenMode::Fail(err) => {
                    let e = err.clone();
                    Box::pin(async move { Err(e) })
                }
                OpenMode::PendForever => Box::pin(async { core::future::pending().await }),
            }
        }
    }

    // Helper building an Origin + Dest pair with independently blockable send directions.
    let setup = |mode: OpenMode| {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let pair = MemoryDatagramPair::pair(1_500);
        let block_a = Arc::new(AtomicBool::new(false));
        let block_b = Arc::new(AtomicBool::new(false));
        let link_a = Arc::new(BlockCloseLink {
            inner: pair.a,
            block_sends: Arc::clone(&block_a),
        });
        let link_b = Arc::new(BlockCloseLink {
            inner: pair.b,
            block_sends: Arc::clone(&block_b),
        });
        origin
            .register_datagram_carrier("mem", BlockCarrier(link_a))
            .unwrap();
        let watch_closed = Arc::new(AtomicBool::new(false));
        let _ep = dest
            .publish_datagram_endpoint(
                "probe",
                1_200,
                Arc::new(WatchProbeEndpoint {
                    mode,
                    watch_closed: Arc::clone(&watch_closed),
                    rt: tr.clone(),
                }),
            )
            .unwrap();
        let _ing = dest.attach_datagram(link_b).unwrap();
        tr.drive_until_idle();
        (tr, origin, dest, pair.a_faults, pair.b_faults, block_a, block_b, watch_closed, _ep)
    };

    // (a) Clean close: Origin `payload_mtu_watch` AND Destination `payload_mtu` both resolve to
    //     `None` IMMEDIATELY while `DG_CLOSE` sends are blocked for the full 50 ms window!
    {
        let (tr, origin, dest, _af, _bf, block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::Ok);
        let e2e = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        let mut orig_watch = e2e.payload_mtu_watch();
        let orig_watch_closed = Arc::new(AtomicBool::new(false));
        {
            let flag = Arc::clone(&orig_watch_closed);
            tr.runtime.spawner.spawn(Box::pin(async move {
                while orig_watch.changed().await.is_some() {}
                flag.store(true, Ordering::Release);
            }));
        }
        tr.drive_until_idle();
        assert!(!orig_watch_closed.load(Ordering::Acquire));
        assert!(!dest_watch_closed.load(Ordering::Acquire));

        // Block Origin's outbound sends so Origin's 50 ms best-effort DG_CLOSE stalls!
        block_a.store(true, Ordering::Release);
        e2e.close();
        tr.drive_until_idle(); // clock NOT advanced (still t=0)!
        assert!(
            orig_watch_closed.load(Ordering::Acquire),
            "Origin payload_mtu_watch MUST return None strictly BEFORE 50 ms DG_CLOSE send!"
        );

        // Now block Dest's outbound sends and shut down Dest -> Dest watch resolves to None immediately!
        block_b.store(true, Ordering::Release);
        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "Dest payload_mtu MUST return None strictly BEFORE 50 ms DG_CLOSE send!"
        );
    }

    // (b) Revocation on Destination -> `payload_mtu` resolves to `None` immediately while DG_CLOSE blocked.
    {
        let (tr, origin, dest, _af, _bf, _block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::Ok);
        let _e2e = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(2, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        block_b.store(true, Ordering::Release);
        dest.revoke_peer(origin.public_key());
        tr.drive_until_idle();
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "revoked session must drop wire_mtu_tx immediately before DG_CLOSE"
        );
    }

    // (c) Path MTU drops below floor (`MtuTooSmall`) -> resolves to `None` immediately while DG_CLOSE blocked.
    {
        let (tr, origin, dest, _af, bf, _block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::Ok);
        let _e2e = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(3, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        block_b.store(true, Ordering::Release);
        bf.set_mtu(1_100); // < floor 1200 -> MtuTooSmall teardown!
        tr.drive_until_idle();
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "MtuTooSmall teardown must drop wire_mtu_tx immediately before DG_CLOSE"
        );
    }

    // (d) `handler.open()` returns `Err(TargetRefused)` -> drops `wire_mtu_tx` strictly before `send_dest_e2e_close`!
    {
        let (tr, origin, dest, _af, _bf, _block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::Fail(CoreError::TargetRefused));
        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(4, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        block_b.store(true, Ordering::Release);
        let _e2e = tr.spawner.try_block_on(staged.confirm()).unwrap().unwrap();
        tr.drive_until_idle();
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "serve.rs open() Err path must drop wire_mtu_tx strictly before send_dest_e2e_close"
        );
    }

    // (e) `handler.open()` times out (`3 s`) -> drops `wire_mtu_tx` strictly before `send_dest_e2e_close`!
    {
        let (tr, origin, dest, _af, _bf, _block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::PendForever);
        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(5, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        block_b.store(true, Ordering::Release);
        let _e2e = tr.spawner.try_block_on(staged.confirm()).unwrap().unwrap();
        tr.drive_until_idle();
        assert!(!dest_watch_closed.load(Ordering::Acquire));
        // Advance exactly SETUP_TIMEOUT (3 s) — NOT the extra 50 ms DG_CLOSE window!
        tr.advance_and_drive(Duration::from_secs(3));
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "serve.rs open() timeout path must drop wire_mtu_tx strictly before send_dest_e2e_close"
        );
    }

    // (f) `handler.open()` cancelled by `begin_shutdown()` -> drops `wire_mtu_tx` strictly before `send_dest_e2e_close`!
    {
        let (tr, origin, dest, _af, _bf, _block_a, block_b, dest_watch_closed, _ep) =
            setup(OpenMode::PendForever);
        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "probe",
                1_200,
                ExplicitPath::direct(6, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        block_b.store(true, Ordering::Release);
        let _e2e = tr.spawner.try_block_on(staged.confirm()).unwrap().unwrap();
        tr.drive_until_idle();
        assert!(!dest_watch_closed.load(Ordering::Acquire));
        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest_watch_closed.load(Ordering::Acquire),
            "serve.rs open() shutdown cancel must drop wire_mtu_tx strictly before send_dest_e2e_close"
        );
    }
}

#[test]
fn pr0008_e2e_datagram_link_contract_non_collision_saturated_send_wait_fifo_rx_and_nested_scope() {
    // Compile-time regression helper proving `Arc<E2eDatagram>::send` resolves unambiguously
    // to inherent `E2eDatagram::send` (`Result<(), CoreError>`) even with `DatagramLinkExt` in scope!
    fn assert_arc_e2e_send_has_no_collision(e2e: Arc<E2eDatagram>, pkt: PacketBuf) -> Result<(), CoreError> {
        #[allow(unused_imports)]
        use confluence_core::channel::DatagramLinkExt as _;
        e2e.send(pkt)
    }

    // Also verify `const fn E2eDatagramLink::peer(&self) -> PublicKey` works in const context.
    const fn const_peer_check(link: &E2eDatagramLink) -> PublicKey {
        link.peer()
    }

    let tr = TestRuntime::new();
    let outcomes = RecordingPathSource::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_path_source(outcomes.clone())
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let chan = shared_datagram_channel(1_500);
    origin
        .register_datagram_carrier("mem", chan.carrier.clone())
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_152, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    let e2e = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_152,
            ExplicitPath::direct(101, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // 1. Arc<E2eDatagram>::send non-collision with DatagramLinkExt in scope.
    let arc_e2e = Arc::new(e2e.clone());
    assert_arc_e2e_send_has_no_collision(Arc::clone(&arc_e2e), PacketBuf::from_payload(b"no-clash"))
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(e2e.recv()).unwrap().unwrap().payload(),
        b"no-clash"
    );
    drop(arc_e2e);

    // 2. E2eDatagramLink caps, peer, LinkId sharing, domain-separated BLAKE3 source_tag,
    //    MtuTooSmall vs MessageTooLarge, and saturated TX queue WouldBlock / pre- & post-wait checks.
    let link: E2eDatagramLink = e2e.clone().into_link();
    let link_clone = link.clone();
    assert_eq!(const_peer_check(&link), dest.public_key());
    assert_eq!(link.link_id(), link_clone.link_id());
    assert_eq!(link.caps().base_mtu(), 1_500);
    assert!(!link.caps().reliable_underlay());
    assert_eq!(link.caps().mtu(), 1_470);
    assert_eq!(link.current_mtu(), 1_470);
    assert_eq!(link.caps().mtu_watch().current(), 1_470);

    let expected_tag_full = blake3::derive_key(
        "confluence-v1-e2e-source-tag",
        dest.public_key().as_bytes(),
    );
    assert_eq!(link.source_tag(), expected_tag_full[..16]);
    assert_eq!(link.source_tag(), link_clone.source_tag());

    // Oversized packet error separation & untouched PacketBuf recovery.
    let oversized_e2e = PacketBuf::with_payload_len(1_471);
    assert_eq!(e2e.send(oversized_e2e), Err(CoreError::MessageTooLarge(1_470)));

    let oversized_link = PacketBuf::with_payload_len(1_471);
    let orig_head = oversized_link.headroom();
    let orig_tail = oversized_link.tailroom();
    let tse = link.try_send(oversized_link).unwrap_err();
    assert_eq!(tse.error, CoreError::MtuTooSmall(1_470));
    assert_eq!(tse.packet.len(), 1_471);
    assert_eq!(tse.packet.headroom(), orig_head);
    assert_eq!(tse.packet.tailroom(), orig_tail);

    // Saturate all 16 TX queue slots without driving the worker.
    for i in 0..16u8 {
        link.try_send(PacketBuf::from_payload(&[i])).unwrap();
    }
    let wb = link
        .try_send(PacketBuf::from_payload(b"overflow"))
        .unwrap_err();
    assert_eq!(wb.error, CoreError::WouldBlock);
    assert_eq!(wb.packet.payload(), b"overflow");

    // Pre-wait `send_wait` oversize check on a SATURATED TX queue MUST fail immediately!
    let pre_wait_res = {
        let mut fut = core::pin::pin!(e2e.send_wait(PacketBuf::with_payload_len(1_471)));
        let noop = core::task::Waker::noop();
        let mut cx = Context::from_waker(noop);
        core::future::Future::poll(fut.as_mut(), &mut cx)
    };
    assert_eq!(
        pre_wait_res,
        Poll::Ready(Err(CoreError::MessageTooLarge(1_470))),
        "send_wait on saturated TX queue must reject oversized packet immediately before waiting"
    );

    // Post-wait `send_wait` re-check: enqueue a 1,350-byte packet while TX is saturated, shrink
    // live path MTU to 1,300 (max_payload = 1,270), then drive worker -> `send_wait` MUST wake
    // and return `Err(CoreError::MessageTooLarge(1_270))` without transmitting!
    let post_wait_res = Arc::new(Mutex::new(None::<Result<(), CoreError>>));
    {
        let e2e_c = e2e.clone();
        let slot = Arc::clone(&post_wait_res);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let res = e2e_c.send_wait(PacketBuf::with_payload_len(1_350)).await;
            *slot.lock().unwrap() = Some(res);
        }));
    }
    // Poll the spawned `send_wait` task? Wait: if we shrink MTU FIRST before driving the worker
    // (or register `send_wait` while queue is full, shrink MTU, then drive):
    // Step 1: Register `send_wait` by driving with `chan.a_faults`? No, worker pops TX immediately
    // on `drive_until_idle()`, so let's test `post_wait` cleanly by first saturating TX, polling
    // `send_wait` ONCE manually into Pending, shrinking MTU so worker processes `MtuChanged` FIRST
    // (remember `mtu_fut` has higher priority than `tx_queue.poll_pop` in `run_datagram_session`!),
    // then driving!
    let mut manual_send_wait = Box::pin(e2e.send_wait(PacketBuf::with_payload_len(1_350)));
    {
        let noop = core::task::Waker::noop();
        let mut cx = Context::from_waker(noop);
        assert!(
            matches!(
                core::future::Future::poll(manual_send_wait.as_mut(), &mut cx),
                Poll::Pending
            ),
            "send_wait must be Pending while TX queue is saturated"
        );
    }
    chan.a_faults.set_mtu(1_300); // max_payload becomes 1_270!
    tr.drive_until_idle();
    // Drain the 16 echoed small packets from RX.
    for _ in 0..16 {
        let p = tr.spawner.try_block_on(link.recv()).unwrap().unwrap();
        assert_eq!(p.len(), 1);
    }
    assert_eq!(
        tr.spawner.try_block_on(manual_send_wait),
        Some(Err(CoreError::MessageTooLarge(1_270))),
        "post-wait send_wait must re-check shrunk max_payload and fail with MessageTooLarge(1270)"
    );
    assert_eq!(
        *post_wait_res.lock().unwrap(),
        Some(Err(CoreError::MessageTooLarge(1_270)))
    );

    // 3. RX FIFO draining on non-clean close (`Revoked`):
    //    Send 3 packets -> echoed into Origin's RX queue -> revoke peer BEFORE Origin calls recv() ->
    //    Origin MUST read all 3 packets in exact FIFO order BEFORE observing `Err(CoreError::Revoked)`!
    chan.a_faults.set_mtu(1_500);
    tr.drive_until_idle();
    e2e.send(PacketBuf::from_payload(b"fifo-1")).unwrap();
    e2e.send(PacketBuf::from_payload(b"fifo-2")).unwrap();
    e2e.send(PacketBuf::from_payload(b"fifo-3")).unwrap();
    tr.drive_until_idle();
    dest.revoke_peer(origin.public_key());
    tr.drive_until_idle();

    assert_eq!(
        tr.spawner.try_block_on(link.recv()).unwrap().unwrap().payload(),
        b"fifo-1"
    );
    assert_eq!(
        tr.spawner.try_block_on(e2e.recv()).unwrap().unwrap().payload(),
        b"fifo-2"
    );
    assert_eq!(
        tr.spawner.try_block_on(link.recv()).unwrap().unwrap().payload(),
        b"fifo-3"
    );
    assert_eq!(
        tr.spawner.try_block_on(link.recv()),
        Some(Err(CoreError::Revoked))
    );
    assert_eq!(
        tr.spawner.try_block_on(e2e.recv()),
        Some(Err(CoreError::Revoked))
    );
    drop(e2e);
    drop(link);
    drop(link_clone);
    tr.drive_until_idle();
    dest.unrevoke_peer(origin.public_key());

    // 4. Last-clone drop across BOTH `E2eDatagram` and `E2eDatagramLink` triggers clean teardown
    //    and reports `PathOutcome::Closed`; second session allocates distinct `LinkId`.
    let e2e2 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_152,
            ExplicitPath::direct(102, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let link2 = e2e2.clone().into_link();
    let e2e3 = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_152,
            ExplicitPath::direct(103, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    let link3 = e2e3.into_link();
    assert_ne!(link2.link_id(), link3.link_id());
    drop(e2e2); // link2 still alive -> session stays open!
    tr.drive_until_idle();
    assert_eq!(
        tr.spawner.try_block_on(async {
            link2.send(PacketBuf::from_payload(b"alive-via-link")).await?;
            assert_eq!(link2.recv().await?.payload(), b"alive-via-link");
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );
    drop(link2); // final handle dropped -> clean teardown -> PathOutcome::Closed!
    drop(link3);
    tr.drive_until_idle();
    assert!(outcomes.snapshot().contains(&(102, PathOutcome::Closed)));
    assert!(outcomes.snapshot().contains(&(103, PathOutcome::Closed)));
}

#[test]
fn pr0008_recursive_nested_scope_over_e2e_datagram_link_and_shutdown_drain() {
    let tr = TestRuntime::new();

    // Outer layer: Outer Origin <-> Outer Dest (`1500 B` wire -> `1470 B` payload).
    let outer_origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let outer_dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    // Inner layer: Inner Origin <-> Inner Dest nested directly over Outer `E2eDatagramLink`!
    let inner_origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let inner_dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let (inner_echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _inner_ep = inner_dest
        .publish_datagram_endpoint("inner-echo", 1_152, inner_echo)
        .unwrap();

    // Outer Destination endpoint handler bridges each outer session directly into `inner_dest`,
    // forwarding live `payload_mtu` updates onto the local pair feeding `inner_dest`!
    struct NestedInnerAdapter {
        rt: TestRuntime,
        inner_dest: Arc<ScopeInstance>,
    }
    impl DatagramEndpointHandler for NestedInnerAdapter {
        fn open(
            &self,
            _auth: SessionAuth,
            mut payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let inner_dest = Arc::clone(&self.inner_dest);
            let spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let initial = payload_mtu.sample();
                let pair = MemoryDatagramPair::pair(initial);
                let b_faults = pair.b_faults;
                let a_faults = pair.a_faults;
                let inner_ing = inner_dest.attach_datagram(pair.b)?;
                spawner.spawn(Box::pin(async move {
                    while let Some(next_mtu) = payload_mtu.changed().await {
                        a_faults.set_mtu(next_mtu);
                        b_faults.set_mtu(next_mtu);
                    }
                    inner_ing.detach();
                }));
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    let outer_chan = shared_datagram_channel(1_500);
    outer_origin
        .register_datagram_carrier("outer", outer_chan.carrier)
        .unwrap();
    let _outer_ep = outer_dest
        .publish_datagram_endpoint(
            "nested-tunnel",
            1_152,
            Arc::new(NestedInnerAdapter {
                rt: tr.clone(),
                inner_dest: Arc::clone(&inner_dest),
            }),
        )
        .unwrap();
    let _outer_ing = outer_dest
        .attach_datagram(Arc::clone(&outer_chan.b_link))
        .unwrap();
    tr.drive_until_idle();

    let outer_e2e = tr
        .spawner
        .try_block_on(outer_origin.dial_datagram_via(
            outer_dest.public_key(),
            "nested-tunnel",
            1_152,
            ExplicitPath::direct(1, "outer", b"od".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(outer_e2e.mtu(), 1_500);
    assert_eq!(outer_e2e.max_payload(), 1_470);

    // Register `E2eDatagramLink` directly as a Seam 1 `DatagramCarrier` on `inner_origin`!
    struct E2eCarrier(E2eDatagramLink);
    impl DatagramCarrier for E2eCarrier {
        type Link = E2eDatagramLink;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(self.0.clone())
        }
    }

    let outer_link = outer_e2e.into_link();
    inner_origin
        .register_datagram_carrier("tunnel", E2eCarrier(outer_link.clone()))
        .unwrap();

    let inner_e2e = tr
        .spawner
        .try_block_on(inner_origin.dial_datagram_via(
            inner_dest.public_key(),
            "inner-echo",
            1_152,
            ExplicitPath::direct(2, "tunnel", b"id".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // 1500 B outer wire -> 1470 B inner wire -> 1440 B inner payload!
    assert_eq!(inner_e2e.mtu(), 1_470);
    assert_eq!(inner_e2e.max_payload(), 1_440);
    assert_eq!(
        tr.spawner.try_block_on(async {
            inner_e2e.send(PacketBuf::from_payload(&vec![0x5Au8; 1_440]))?;
            let r = inner_e2e.recv().await?;
            assert_eq!(r.len(), 1_440);
            assert!(r.payload().iter().all(|&b| b == 0x5A));
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // Shrink outer wire MTU from 1500 -> 1300:
    // outer payload becomes 1270 -> inner wire becomes 1270 -> inner payload shrinks automatically
    // to 1240 via live MtuWatch + Spec §6.6 e2e::DG_MTU with zero dropped links!
    outer_chan.a_faults.set_mtu(1_300);
    tr.drive_until_idle();
    assert_eq!(outer_link.current_mtu(), 1_270);
    assert_eq!(inner_e2e.mtu(), 1_270);
    assert_eq!(inner_e2e.max_payload(), 1_240);
    assert_eq!(
        inner_e2e.send(PacketBuf::with_payload_len(1_241)),
        Err(CoreError::MessageTooLarge(1_240))
    );
    assert_eq!(
        tr.spawner.try_block_on(async {
            inner_e2e.send(PacketBuf::from_payload(&vec![0xA5u8; 1_240]))?;
            let r = inner_e2e.recv().await?;
            assert_eq!(r.len(), 1_240);
            assert!(r.payload().iter().all(|&b| b == 0xA5));
            Ok::<(), CoreError>(())
        }),
        Some(Ok(()))
    );

    // Shutdown drain with concurrent `send_wait` + `poll_send_ready` tasks!
    let inner_link = inner_e2e.clone().into_link();
    for _ in 0..16 {
        let _ = inner_link.try_send(PacketBuf::from_payload(b"fill"));
    }
    let e2e_waiter = inner_e2e.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = e2e_waiter.send_wait(PacketBuf::from_payload(b"w")).await;
    }));
    let link_waiter = inner_link.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = link_waiter.send_ready().await;
    }));
    inner_origin.begin_shutdown();
    inner_dest.begin_shutdown();
    outer_origin.begin_shutdown();
    outer_dest.begin_shutdown();
    drop(inner_e2e);
    drop(inner_link);
    drop(outer_link);
    tr.drive_until_idle();

    assert!(inner_origin.is_drained());
    assert!(inner_dest.is_drained());
    assert!(outer_origin.is_drained());
    assert!(outer_dest.is_drained());
}

// ---------------------------------------------------------------------------
// PR-0012: Algorithm-Agnostic Opcode-Level Padding (Datagram Plane: 0x21 & 0x02)
// ---------------------------------------------------------------------------

struct DgRecordingPadPolicy {
    setup_pad: usize,
    hop_ctrl_pad: usize,
    e2e_ctrl_pad: usize,
    data_pad: usize,
    calls: Mutex<Vec<(confluence_core::channel::PadFrameKind, u64, usize)>>,
}

impl DgRecordingPadPolicy {
    fn new(setup_pad: usize, hop_ctrl_pad: usize, e2e_ctrl_pad: usize, data_pad: usize) -> Arc<Self> {
        Arc::new(Self {
            setup_pad,
            hop_ctrl_pad,
            e2e_ctrl_pad,
            data_pad,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<(confluence_core::channel::PadFrameKind, u64, usize)> {
        self.calls.lock().unwrap().clone()
    }
}

impl confluence_core::channel::PadPolicy for DgRecordingPadPolicy {
    fn pad_len(
        &self,
        kind: confluence_core::channel::PadFrameKind,
        frame_index: u64,
        wire_len: usize,
    ) -> usize {
        self.calls.lock().unwrap().push((kind, frame_index, wire_len));
        match kind {
            confluence_core::channel::PadFrameKind::Setup => self.setup_pad,
            confluence_core::channel::PadFrameKind::HopControl => self.hop_ctrl_pad,
            confluence_core::channel::PadFrameKind::E2eControl => self.e2e_ctrl_pad,
            confluence_core::channel::PadFrameKind::Data => self.data_pad,
        }
    }
}

/// Wrapper attaching an explicit `Option<Arc<dyn PadPolicy>>` onto any `DatagramLink`,
/// preserving the underlying `LinkId` and `source_tag`.
struct PaddedDatagramLink {
    inner: Arc<MemoryDatagramLink>,
    pad: Option<Arc<dyn confluence_core::channel::PadPolicy>>,
}

impl DatagramLink for PaddedDatagramLink {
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
        self.inner.link_id()
    }
    fn pad_policy(&self) -> Option<Arc<dyn confluence_core::channel::PadPolicy>> {
        self.pad.clone()
    }
}

#[derive(Clone)]
struct PaddedDatagramCarrier {
    link: Arc<PaddedDatagramLink>,
}

impl DatagramCarrier for PaddedDatagramCarrier {
    type Link = Arc<PaddedDatagramLink>;
    fn caps(&self) -> ChannelCaps {
        self.link.caps()
    }
    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(Arc::clone(&self.link))
    }
}

struct SinglePaddedDgListener {
    rx: async_channel::Receiver<Arc<PaddedDatagramLink>>,
}

impl DatagramListener for SinglePaddedDgListener {
    type Link = Arc<PaddedDatagramLink>;
    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        self.rx.recv().await.map_err(|_| CoreError::Closed)
    }
}

#[test]
fn pr0012_datagram_hop_local_dg_padded_multihop_locality_and_cookie_retry_index() {
    use confluence_core::auth::{DatagramAction, StreamAction, TrafficGate};
    use confluence_core::channel::PadFrameKind;
    use confluence_core::wire::outer;
    use confluence_core::Direction;

    struct CountingDgGate {
        ingress: AtomicUsize,
        egress: AtomicUsize,
    }
    impl TrafficGate for CountingDgGate {
        fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
            match dir {
                Direction::Ingress => {
                    self.ingress.fetch_add(bytes, Ordering::SeqCst);
                }
                Direction::Egress => {
                    self.egress.fetch_add(bytes, Ordering::SeqCst);
                }
            }
            DatagramAction::Allow
        }
        fn charge_stream(&self, _dir: Direction, _bytes: usize) -> StreamAction {
            StreamAction::Allow
        }
    }
    struct GatedAuthorizer(Arc<CountingDgGate>);
    impl Authorizer for GatedAuthorizer {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let g = Arc::clone(&self.0);
            Box::pin(async move { Ok(Lease::new(Duration::from_secs(60)).with_gate(g)) })
        }
    }

    let tr = TestRuntime::new();
    let hop_gate = Arc::new(CountingDgGate {
        ingress: AtomicUsize::new(0),
        egress: AtomicUsize::new(0),
    });
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(GatedAuthorizer(Arc::clone(&hop_gate))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    // Leg 1 (A <-> H0): padded on BOTH ends via `Arc<PaddedDatagramLink>` (proving blanket Arc forwarding!).
    let a_h0 = shared_datagram_channel(1_500);
    a_h0.a_faults.set_capture(true);
    a_h0.b_faults.set_capture(true);
    let a_pad = DgRecordingPadPolicy::new(120, 80, 90, 140);
    let h0_pad = DgRecordingPadPolicy::new(100, 70, 80, 110);

    let a_padded = Arc::new(PaddedDatagramLink {
        inner: Arc::clone(&a_h0.a_link),
        pad: Some(Arc::clone(&a_pad) as _),
    });
    let h0_padded = Arc::new(PaddedDatagramLink {
        inner: Arc::clone(&a_h0.b_link),
        pad: Some(Arc::clone(&h0_pad) as _),
    });
    let (h0_tx, h0_rx) = async_channel::bounded(1);
    let _ = h0_tx.try_send(h0_padded);

    // Leg 2 (H0 <-> B): CLEAN unpadded leg!
    let h0_b = shared_datagram_channel(1_500);
    h0_b.a_faults.set_capture(true);
    h0_b.b_faults.set_capture(true);

    origin
        .register_datagram_carrier("edge", PaddedDatagramCarrier { link: a_padded })
        .unwrap();
    let _t0 = hop0
        .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_200, echo).unwrap();

    spawn_scope_dg_listener(&tr, &hop0, SinglePaddedDgListener { rx: h0_rx });
    spawn_scope_dg_listener(&tr, &dest, h0_b.listener);
    tr.drive_until_idle();

    // Force SETUP_COOKIE on H0 so Originator exercises cookie retry frame_index reset!
    hop0.set_under_load(Some(true));

    let mut path = ExplicitPath::direct(1, "edge", b"h0".to_vec());
    path.hops = vec![HopSpec {
        peer: hop0.public_key(),
        target: "to-b".into(),
    }];

    let dg = tr
        .spawner
        .try_block_on(async {
            let dg = origin
                .dial_datagram_via(dest.public_key(), "echo", 1_200, path)
                .await?;
            for msg in [b"hello-dg-pad-1".as_slice(), b"hello-dg-pad-2".as_slice()] {
                dg.send(PacketBuf::from_payload(msg))?;
                let r = dg.recv().await?;
                assert_eq!(r.payload(), msg);
            }
            Ok::<E2eDatagram, CoreError>(dg)
        })
        .unwrap()
        .unwrap();
    tr.drive_until_idle();

    // 1. Inspect Leg 1 (A -> H0): ALL setup & data packets wrapped in `DG_PADDED (0x21)`,
    //    clamped `<= 1500`, zero-filled tails, and cookie retry reset `frame_index == 0`!
    let a_sent = a_h0.a_faults.drain_captured();
    assert!(a_sent.len() >= 5, "expected initial SETUP_FWD, cookie retry, confirm, 2 data pkts");
    for pkt in &a_sent {
        assert!(pkt.len() <= 1_500);
        assert_eq!(pkt.payload()[0], outer::DG_PADDED);
        let inner =
            confluence_core::__conformance::unwrap_dg_padded_slice(pkt.payload()).unwrap();
        let pad_len = pkt.len() - 4 - inner.len();
        assert!(pad_len > 0);
        assert!(
            pkt.payload()[pkt.len() - pad_len..].iter().all(|&b| b == 0),
            "0x21 tail pad bytes must be 0x00"
        );
        assert_ne!(inner[0], outer::DG_PADDED, "0x21 must never nest");
    }

    // Verify Originator `PadPolicy` saw TWO `PadFrameKind::Setup` calls BOTH with `frame_index == 0`
    // (initial SETUP_FWD + cookie-retry SETUP_FWD after `reset_tx_frame_index()`!).
    let a_calls = a_pad.snapshot();
    let setup_calls: Vec<_> = a_calls
        .iter()
        .filter(|(k, _, _)| *k == PadFrameKind::Setup)
        .collect();
    assert_eq!(setup_calls.len(), 2, "expected initial + cookie-retry Setup calls");
    assert_eq!(setup_calls[0].1, 0);
    assert_eq!(
        setup_calls[1].1, 0,
        "Originator cookie retry MUST reset tx_frame_index to 0"
    );

    // 2. Inspect Leg 1 (H0 -> A): SETUP_COOKIE, SETUP_OK, and echoed DG_DATA all wrapped in `0x21`!
    let h0_sent_left = a_h0.b_faults.drain_captured();
    assert!(
        h0_sent_left.iter().any(|p| {
            confluence_core::__conformance::unwrap_dg_padded_slice(p.payload())
                .map(|inner| inner[0] == 0x14)
                .unwrap_or(false)
        }),
        "H0 SETUP_COOKIE must be 0x21-wrapped on padded leg"
    );
    assert!(
        h0_sent_left.iter().any(|p| {
            confluence_core::__conformance::unwrap_dg_padded_slice(p.payload())
                .map(|inner| inner[0] == 0x12)
                .unwrap_or(false)
        }),
        "H0 SETUP_OK must be 0x21-wrapped on padded leg"
    );
    assert!(
        h0_sent_left.iter().all(|p| p.payload()[0] == outer::DG_PADDED && p.len() <= 1_500),
        "all H0->A packets on padded leg must be 0x21-wrapped <= 1500"
    );

    // 3. Inspect Leg 2 (CLEAN H0 <-> B): ZERO `0x21` packets in EITHER direction!
    let h0_to_b = h0_b.a_faults.drain_captured();
    let b_to_h0 = h0_b.b_faults.drain_captured();
    assert!(!h0_to_b.is_empty());
    assert!(!b_to_h0.is_empty());
    assert!(
        h0_to_b.iter().all(|p| p.payload()[0] != outer::DG_PADDED),
        "clean leg H0->B must carry ZERO 0x21 packets"
    );
    assert!(
        b_to_h0.iter().all(|p| p.payload()[0] != outer::DG_PADDED),
        "clean leg B->H0 must carry ZERO 0x21 packets"
    );

    // 4. Transit `TrafficGate` and `ScopeStats` MUST match the exact UNWRAPPED `DG_DATA` bytes
    //    forwarded across clean leg 2 (ZERO `0x21` header or tail bytes counted)!
    let clean_fwd_bytes: usize = h0_to_b
        .iter()
        .filter(|p| p.payload()[0] == 0x20)
        .map(|p| p.len())
        .sum();
    let clean_rev_bytes: usize = b_to_h0
        .iter()
        .filter(|p| p.payload()[0] == 0x20)
        .map(|p| p.len())
        .sum();
    assert_eq!(hop_gate.ingress.load(Ordering::SeqCst), clean_fwd_bytes);
    assert_eq!(hop_gate.egress.load(Ordering::SeqCst), clean_rev_bytes);
    let h0_stats = hop0.stats();
    assert_eq!(h0_stats.datagram.bytes_received, clean_fwd_bytes as u64);
    assert_eq!(h0_stats.datagram.bytes_sent, clean_rev_bytes as u64);

    drop(dg);
    tr.drive_until_idle();
}

#[test]
fn pr0012_datagram_fragmented_setup_single_wrap_and_multiscope_frag_fallback() {
    use confluence_core::wire::outer;
    use confluence_core::NoPadding;

    struct LargeCreds;
    impl CredentialProvider for LargeCreds {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            Box::pin(async { Ok(Credential::from_slice(&[0xCC; 128]).unwrap()) })
        }
    }

    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_credentials(Arc::new(LargeCreds))
        .with_pad_policy(DgRecordingPadPolicy::new(64, 64, 64, 64))
        .build();
    // Multi-scope Node: `hop0_padded` has `ScopeBuilder::with_pad_policy`, `hop0_clean` has `None`!
    let hop0_padded = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .with_pad_policy(DgRecordingPadPolicy::new(80, 80, 80, 80))
        .build();
    let hop0_clean = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let hop1 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let hop2 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&hop0_padded)).unwrap();
    node.add_scope(Arc::clone(&hop0_clean)).unwrap();

    // Shared UN-PADDED link feeding the multi-scope Node (MTU 1200 -> forces 2+ SETUP_FRAG packets!).
    let a_node = shared_datagram_channel(1_200);
    let h0_h1 = shared_datagram_channel(1_200);
    let h1_h2 = shared_datagram_channel(1_200);
    let h2_b = shared_datagram_channel(1_200);

    let hop0_t = "transit-target-hop-zero-long-name-padding-to-exceed-1200-bytes-aa";
    let hop1_t = "transit-target-hop-one-long-name-padding-to-exceed-1200-bytes-bbb";
    let hop2_t = "transit-target-hop-two-long-name-padding-to-exceed-1200-bytes-ccc";
    let ep_name = "endpoint-long-name-padding-to-guarantee-setup-fragmentation-ddd";

    // Carrier 1 on origin: `pad = None` -> inherits Origin's scope fallback (`64` B)!
    origin
        .register_datagram_carrier("to_node", a_node.carrier.clone())
        .unwrap();
    // Carrier 2 on origin: explicit `NoPadding` opt-out overrides scope fallback!
    let optout_chan = shared_datagram_channel(1_200);
    optout_chan.a_faults.set_capture(true);
    let optout_link = Arc::new(PaddedDatagramLink {
        inner: Arc::clone(&optout_chan.a_link),
        pad: Some(Arc::new(NoPadding)),
    });
    origin
        .register_datagram_carrier("optout", PaddedDatagramCarrier { link: optout_link })
        .unwrap();

    let _t0a = hop0_padded
        .publish_datagram_transit(hop0_t, static_dg_transit(h0_h1.carrier.clone(), b"1".to_vec()))
        .unwrap();
    let _t0b = hop0_clean
        .publish_datagram_transit(hop0_t, static_dg_transit(h0_h1.carrier.clone(), b"1".to_vec()))
        .unwrap();
    let _t1 = hop1
        .publish_datagram_transit(hop1_t, static_dg_transit(h1_h2.carrier.clone(), b"2".to_vec()))
        .unwrap();
    let _t2 = hop2
        .publish_datagram_transit(hop2_t, static_dg_transit(h2_b.carrier.clone(), b"b".to_vec()))
        .unwrap();
    let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint(ep_name, 1_152, echo).unwrap();

    let node_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_datagram_listener(a_node.listener).await;
    }));
    let _ing_opt = node.attach_datagram(Arc::clone(&optout_chan.b_link)).unwrap();
    spawn_scope_dg_listener(&tr, &hop1, h0_h1.listener);
    spawn_scope_dg_listener(&tr, &hop2, h1_h2.listener);
    spawn_scope_dg_listener(&tr, &dest, h2_b.listener);
    tr.drive_until_idle();

    let make_path = |id: u64, chan: &str, hop0_pk: PublicKey| {
        let mut p = ExplicitPath::direct(id, chan, b"h0".to_vec());
        p.hops = vec![
            HopSpec {
                peer: hop0_pk,
                target: hop0_t.into(),
            },
            HopSpec {
                peer: hop1.public_key(),
                target: hop1_t.into(),
            },
            HopSpec {
                peer: hop2.public_key(),
                target: hop2_t.into(),
            },
        ];
        p
    };

    // Part A: Oversized fragmented dial to `hop0_padded` — drop initial 2-packet burst so
    // Originator retransmits at 150 ms; verify single-wrap on BOTH initial & retry bursts,
    // `precheck_datagram_setup` accepts 0x21-wrapped frag 0, and `hop0_padded` replies 0x21-padded!
    a_node.a_faults.set_capture(true);
    a_node.b_faults.set_capture(true);
    a_node.a_faults.drop_next(2);

    let dg_a = run_with_clock(
        &tr,
        origin.dial_datagram_via(
            dest.public_key(),
            ep_name,
            1_152,
            make_path(1, "to_node", hop0_padded.public_key()),
        ),
        Duration::from_millis(50),
        40,
    )
    .unwrap();

    let sent_a = a_node.a_faults.drain_captured();
    let recv_a = a_node.b_faults.drain_captured();
    let mut frag_seen = 0usize;
    let mut padded_frag0: Option<PacketBuf> = None;
    let mut padded_short_frag = false;
    for pkt in &sent_a {
        assert!(pkt.len() <= 1_200, "fragment burst must never exceed 1200 B MTU");
        if pkt.payload()[0] == outer::DG_PADDED {
            let inner =
                confluence_core::__conformance::unwrap_dg_padded_slice(pkt.payload()).unwrap();
            let pad_len = pkt.len() - 4 - inner.len();
            assert_ne!(inner[0], outer::DG_PADDED, "retry burst must NEVER double-wrap 0x21");
            if inner[0] == 0x15 {
                frag_seen += 1;
                if inner[1] == 0 {
                    padded_frag0 = Some(pkt.clone());
                } else if pad_len > 0 {
                    padded_short_frag = true;
                }
            }
        } else if pkt.payload()[0] == 0x15 {
            frag_seen += 1;
            if pkt.payload()[1] == 0 && padded_frag0.is_none() {
                padded_frag0 = Some(pkt.clone());
            }
        }
    }
    assert!(frag_seen >= 4, "expected >= 2 initial + >= 2 retry SETUP_FRAG packets");
    assert!(padded_short_frag, "short final SETUP_FRAG must be 0x21-wrapped");

    // `precheck_datagram_setup` accepts 0x21-wrapped frag 0 on BOTH ScopeInstance & Node,
    // and rejects nested 0x21!
    let f0_a = padded_frag0.expect("expected captured frag 0");
    let mut f0_a_wrapped = f0_a.clone();
    if f0_a_wrapped.payload()[0] != outer::DG_PADDED {
        confluence_core::__conformance::wrap_dg_padded(&mut f0_a_wrapped, 16).unwrap();
    }
    assert!(hop0_padded.precheck_datagram_setup(f0_a_wrapped.payload()));
    assert!(node.precheck_datagram_setup(f0_a_wrapped.payload()));
    let mut nested = f0_a_wrapped.clone();
    nested
        .prepend_mut(4)
        .unwrap()
        .copy_from_slice(&[outer::DG_PADDED, 0, 0, 0]);
    assert!(!hop0_padded.precheck_datagram_setup(nested.payload()));
    assert!(!node.precheck_datagram_setup(nested.payload()));

    // Verify `hop0_padded`'s `SETUP_FRAG_ACK` (0x16) and `SETUP_OK` (0x12) used Scope A fallback `0x21`!
    assert!(
        recv_a.iter().any(|p| {
            p.payload()[0] == outer::DG_PADDED
                && confluence_core::__conformance::unwrap_dg_padded_slice(p.payload())
                    .map(|i| i[0] == 0x16)
                    .unwrap_or(false)
        }),
        "hop0_padded SETUP_FRAG_ACK must use ScopeBuilder fallback 0x21"
    );

    // Part B: Duplicate frag 0 replay on `hop0_padded` -> `FragmentReassembler` `ReAck` uses
    // `completed_scope_kid` -> `0x21`-wrapped `SETUP_FRAG_ACK`!
    let _ = a_node.b_faults.drain_captured();
    a_node.a_link.try_send(f0_a.clone()).unwrap();
    tr.drive_until_idle();
    let reack_a = a_node.b_faults.drain_captured();
    assert!(
        reack_a.iter().any(|p| {
            p.payload()[0] == outer::DG_PADDED
                && confluence_core::__conformance::unwrap_dg_padded_slice(p.payload())
                    .map(|i| i[0] == 0x16)
                    .unwrap_or(false)
        }),
        "FragmentReassembler ReAck on padded Scope A MUST be 0x21-wrapped via completed_scope_kid"
    );

    // Part C: Same multi-scope link dialing `hop0_clean` via `optout` (`NoPadding`) channel ->
    // ZERO `0x21` from Originator (opt-out works!) AND ZERO `0x21` on `hop0_clean`'s `ReAck`!
    optout_chan.b_faults.set_capture(true);
    let dg_b = run_with_clock(
        &tr,
        origin.dial_datagram_via(
            dest.public_key(),
            ep_name,
            1_152,
            make_path(2, "optout", hop0_clean.public_key()),
        ),
        Duration::from_millis(50),
        40,
    )
    .unwrap();
    let sent_opt = optout_chan.a_faults.drain_captured();
    let recv_clean = optout_chan.b_faults.drain_captured();
    assert!(
        sent_opt.iter().all(|p| p.payload()[0] != outer::DG_PADDED),
        "NoPadding channel MUST override ScopeBuilder fallback to 0x21-free wire"
    );
    assert!(
        recv_clean.iter().all(|p| p.payload()[0] != outer::DG_PADDED),
        "hop0_clean on shared Node link MUST emit unpadded replies"
    );
    let f0_b = sent_opt
        .iter()
        .find(|p| p.payload()[0] == 0x15 && p.payload()[1] == 0)
        .unwrap()
        .clone();
    optout_chan.a_link.try_send(f0_b).unwrap();
    tr.drive_until_idle();
    let reack_b = optout_chan.b_faults.drain_captured();
    assert!(
        reack_b.iter().any(|p| p.payload()[0] == 0x16),
        "hop0_clean ReAck must be unpadded 0x16"
    );

    // Part D: Mid-reassembly `under_load` flip on `hop0_padded` -> `FragmentReassembler`
    // `Challenge` (`SETUP_COOKIE`) uses stack-captured Scope A fallback `0x21`!
    let cap_chan = shared_datagram_channel(1_200);
    cap_chan.a_faults.set_capture(true);
    let cap_link = Arc::new(PaddedDatagramLink {
        inner: Arc::clone(&cap_chan.a_link),
        pad: Some(Arc::new(NoPadding)),
    });
    origin
        .register_datagram_carrier("cap", PaddedDatagramCarrier { link: cap_link })
        .unwrap();
    let o_bg = Arc::clone(&origin);
    let d_pk = dest.public_key();
    let ep_owned = ep_name.to_owned();
    let cap_path = make_path(3, "cap", hop0_padded.public_key());
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = o_bg.dial_datagram_via(d_pk, &ep_owned, 1_152, cap_path).await;
    }));
    tr.drive_until_idle();
    let frags: Vec<PacketBuf> = cap_chan
        .a_faults
        .drain_captured()
        .into_iter()
        .filter(|p| !p.is_empty() && p.payload()[0] == 0x15)
        .collect();
    assert!(frags.len() >= 2);

    let mid_chan = shared_datagram_channel(1_200);
    mid_chan.b_faults.set_capture(true);
    let _ing_mid = node.attach_datagram(Arc::clone(&mid_chan.b_link)).unwrap();
    mid_chan.a_link.try_send(frags[0].clone()).unwrap();
    tr.drive_until_idle();
    hop0_padded.set_under_load(Some(true));
    for f in &frags[1..] {
        mid_chan.a_link.try_send(f.clone()).unwrap();
    }
    tr.drive_until_idle();
    let challenge_replies = mid_chan.b_faults.drain_captured();
    assert!(
        challenge_replies.iter().any(|p| {
            p.payload()[0] == outer::DG_PADDED
                && confluence_core::__conformance::unwrap_dg_padded_slice(p.payload())
                    .map(|i| i[0] == 0x14)
                    .unwrap_or(false)
        }),
        "mid-reassembly FragmentReassembler Challenge on padded Scope A MUST be 0x21-wrapped"
    );

    drop(dg_a);
    drop(dg_b);
    tr.drive_until_idle();
}

#[test]
fn pr0012_datagram_stale_mtu_blackhole_setup_mtu_recovery_and_low_headroom() {
    use confluence_core::wire::outer;

    /// Link wrapper whose `caps()` / `current_mtu()` stays stale at `reported_mtu` while
    /// `try_send()` rejects any packet exceeding `enforced_cap` with `MtuTooSmall(enforced_cap)`!
    struct StaleMtuLink {
        inner: Arc<MemoryDatagramLink>,
        id: LinkId,
        reported_mtu: u16,
        enforced_cap: AtomicUsize,
        pad: Option<Arc<dyn confluence_core::channel::PadPolicy>>,
    }
    impl DatagramLink for StaleMtuLink {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(self.reported_mtu, false)
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            let cap = self.enforced_cap.load(Ordering::Acquire);
            if packet.len() > cap {
                return Err(TrySendError::new(CoreError::MtuTooSmall(cap as u16), packet));
            }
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
        fn pad_policy(&self) -> Option<Arc<dyn confluence_core::channel::PadPolicy>> {
            self.pad.clone()
        }
    }
    #[derive(Clone)]
    struct StaleCarrier(Arc<StaleMtuLink>);
    impl DatagramCarrier for StaleCarrier {
        type Link = Arc<StaleMtuLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    // Part A: Setup/confirm `MtuTooSmall(bound)` in-place `0x21` peel recovery (`inner_len <= bound`)
    //         AND stale `link.current_mtu()` steady-state blackhole prevention across 2 hops!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let leg1 = shared_datagram_channel(1_500);
        let leg2 = shared_datagram_channel(1_500);
        let heavy_pad = DgRecordingPadPolicy::new(500, 500, 500, 500);

        // Leg 1 reports stale `1400` MTU but enforces `1280` cap on BOTH sides (so setup packets
        // + 500 B pad > 1280 trigger `MtuTooSmall(1280)` in-place `0x21` peel recovery!).
        let a_stale = Arc::new(StaleMtuLink {
            inner: Arc::clone(&leg1.a_link),
            id: LinkId::allocate(),
            reported_mtu: 1_400,
            enforced_cap: AtomicUsize::new(1_280),
            pad: Some(Arc::clone(&heavy_pad) as _),
        });
        let h0_in_stale = Arc::new(StaleMtuLink {
            inner: Arc::clone(&leg1.b_link),
            id: LinkId::allocate(),
            reported_mtu: 1_400,
            enforced_cap: AtomicUsize::new(1_280),
            pad: Some(Arc::clone(&heavy_pad) as _),
        });
        let h0_out_stale = Arc::new(StaleMtuLink {
            inner: Arc::clone(&leg2.a_link),
            id: LinkId::allocate(),
            reported_mtu: 1_400,
            enforced_cap: AtomicUsize::new(1_280),
            pad: Some(Arc::clone(&heavy_pad) as _),
        });
        let b_in_stale = Arc::new(StaleMtuLink {
            inner: Arc::clone(&leg2.b_link),
            id: LinkId::allocate(),
            reported_mtu: 1_400,
            enforced_cap: AtomicUsize::new(1_280),
            pad: Some(Arc::clone(&heavy_pad) as _),
        });

        origin
            .register_datagram_carrier("stale", StaleCarrier(Arc::clone(&a_stale)))
            .unwrap();
        let _t0 = hop0
            .publish_datagram_transit(
                "to-b",
                static_dg_transit(StaleCarrier(Arc::clone(&h0_out_stale)), b"b".to_vec()),
            )
            .unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_152, echo).unwrap();
        let _ing_h0 = hop0.attach_datagram(h0_in_stale).unwrap();
        let _ing_b = dest.attach_datagram(b_in_stale).unwrap();
        tr.drive_until_idle();

        let mut path = ExplicitPath::direct(1, "stale", b"h0".to_vec());
        path.hops = vec![HopSpec {
            peer: hop0.public_key(),
            target: "to-b".into(),
        }];

        // Even with 500 B Setup padding exceeding 1280 B, in-place 0x21 peel recovery succeeds!
        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_152, path))
            .unwrap()
            .expect("setup + confirm MUST succeed via in-place 0x21 peel on MtuTooSmall(1280)");

        // Trigger a 1260 B datagram (~1290 B wire + 500 B pad > 1280) so Originator, Transit, and
        // Destination ALL learn the 1280 B live cap despite stale `link.current_mtu() == 1400`!
        let max_before = dg.max_payload();
        assert!(max_before >= 1_260);
        dg.send(PacketBuf::from_payload(&vec![0x42u8; 1_255])).unwrap();
        tr.drive_until_idle();

        // Now send 1100 B payloads (+ 30 B overhead = 1130 B; + 500 B pad = 1630 B > 1280!):
        // MUST clamp `0x21` strictly to learned `1280` (NOT stale `1400`!) and echo cleanly!
        let echo_ok = tr.spawner.try_block_on(async {
            for seq in 0u8..4 {
                let payload = vec![0xA0 + seq; 1_100];
                dg.send(PacketBuf::from_payload(&payload))?;
                let r = dg.recv().await?;
                assert_eq!(r.payload(), payload.as_slice());
            }
            Ok::<(), CoreError>(())
        });
        assert_eq!(
            echo_ok,
            Some(Ok(())),
            "steady-state 0x21 MUST clamp to clamped_leg_mtu (1280) without blackholing on stale link MTU (1400)"
        );

        // Part C: Low-headroom `PacketBuf` (`headroom == 14 < 16`) on `send_padded`:
        // MUST fall back cleanly to unpadded `0x01` without `InvalidParameter`!
        leg1.a_faults.set_capture(true);
        let mut low_hr = PacketBuf::with_capacity(64);
        low_hr.prepend_mut(50).unwrap();
    let _ = low_hr.truncate(12);
        low_hr.payload_mut().copy_from_slice(b"low-headroom");
        assert_eq!(low_hr.headroom(), 14);
        let low_ok = tr.spawner.try_block_on(async {
            dg.send_padded(low_hr, 100)?;
            let r = dg.recv().await?;
            assert_eq!(r.payload(), b"low-headroom");
            Ok::<(), CoreError>(())
        });
        assert_eq!(low_ok, Some(Ok(())));
    }

    // Part B: Honest `MtuTooSmall(bound)` propagation when `inner_len > bound`!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let chan = shared_datagram_channel(1_500);
        let tiny_cap = Arc::new(StaleMtuLink {
            inner: Arc::clone(&chan.a_link),
            id: LinkId::allocate(),
            reported_mtu: 1_500,
            enforced_cap: AtomicUsize::new(100),
            pad: Some(DgRecordingPadPolicy::new(64, 64, 64, 64)),
        });
        origin
            .register_datagram_carrier("tiny", StaleCarrier(tiny_cap))
            .unwrap();
        let (echo, _, _) = DatagramEchoEndpoint::new(&tr);
        let _ep = dest.publish_datagram_endpoint("echo", 1_152, echo).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
        tr.drive_until_idle();

        let err = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "echo",
                1_152,
                ExplicitPath::direct(2, "tiny", b"d".to_vec()),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(
            err,
            CoreError::MtuTooSmall(100),
            "when inner_len > bound, MtuTooSmall(bound) must propagate honestly"
        );
        let _ = outer::DG_PADDED;
    }
}

#[test]
fn pr0012_datagram_e2e_send_padded_unmodified_dest_mtu_drop_and_malformed_drops() {
    use confluence_core::auth::{DatagramAction, StreamAction, TrafficGate};
    use confluence_core::constants::{DG_E2E_PAD_HEADER, DG_OVERHEAD};
    use confluence_core::wire::outer;
    use confluence_core::Direction;

    struct CountingGate {
        ingress: AtomicUsize,
        egress: AtomicUsize,
    }
    impl TrafficGate for CountingGate {
        fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
            match dir {
                Direction::Ingress => {
                    self.ingress.fetch_add(bytes, Ordering::SeqCst);
                }
                Direction::Egress => {
                    self.egress.fetch_add(bytes, Ordering::SeqCst);
                }
            }
            DatagramAction::Allow
        }
        fn charge_stream(&self, _dir: Direction, _bytes: usize) -> StreamAction {
            StreamAction::Allow
        }
    }
    struct GatedAuth(Arc<CountingGate>);
    impl Authorizer for GatedAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let g = Arc::clone(&self.0);
            Box::pin(async move { Ok(Lease::new(Duration::from_secs(60)).with_gate(g)) })
        }
    }

    let tr = TestRuntime::new();
    let dest_gate = Arc::new(CountingGate {
        ingress: AtomicUsize::new(0),
        egress: AtomicUsize::new(0),
    });
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(GatedAuth(Arc::clone(&dest_gate))))
        .build();

    let chan = shared_datagram_channel(1_500);
    chan.a_faults.set_capture(true);
    chan.b_faults.set_capture(true);
    origin
        .register_datagram_carrier("mem", chan.carrier.clone())
        .unwrap();

    // Unmodified standard `DatagramEchoEndpoint` (ZERO Destination padding wrapper!).
    let (echo, _, seen_payloads) = DatagramEchoEndpoint::new(&tr);
    let _ep = dest.publish_datagram_endpoint("echo", 1_152, echo).unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&chan.b_link)).unwrap();
    tr.drive_until_idle();

    let dg = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_152,
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(dg.max_payload(), 1_500 - DG_OVERHEAD);
    let _ = chan.a_faults.drain_captured();

    // 1. `send_padded` (pad_len = 120), `send_wait_padded` (pad_len = 200), and `send_padded(..., 0)`!
    let ok1 = tr.spawner.try_block_on(async {
        dg.send_padded(PacketBuf::from_payload(b"e2e-pad-1"), 120)?;
        assert_eq!(dg.recv().await?.payload(), b"e2e-pad-1");

        dg.send_wait_padded(PacketBuf::from_payload(b"e2e-pad-2"), 200)
            .await?;
        assert_eq!(dg.recv().await?.payload(), b"e2e-pad-2");

        dg.send_padded(PacketBuf::from_payload(b"e2e-plain"), 0)?;
        assert_eq!(dg.recv().await?.payload(), b"e2e-plain");

        // Oversized payload > max_payload returns MessageTooLarge without closing session!
        let max = dg.max_payload();
        assert_eq!(
            dg.send_padded(PacketBuf::with_payload_len(max + 1), 64),
            Err(CoreError::MessageTooLarge(max))
        );
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok1, Some(Ok(())));

    let wire_pkts: Vec<PacketBuf> = chan
        .a_faults
        .drain_captured()
        .into_iter()
        .filter(|p| p.payload()[0] == 0x20)
        .collect();
    assert_eq!(wire_pkts.len(), 3);
    // Packet 0: 9 B payload + 120 total extra bytes (2 B pad_len + 118 B tail) + 30 B DG_OVERHEAD = 159 B!
    assert_eq!(wire_pkts[0].len(), DG_OVERHEAD + 9 + 120);
    // Packet 1: 9 B payload + 200 total extra bytes (2 B pad_len + 198 B tail) + 30 B DG_OVERHEAD = 239 B!
    assert_eq!(wire_pkts[1].len(), DG_OVERHEAD + 9 + 200);
    // Packet 2 (`pad_len == 0`): standard `0x01`, NO +2 B header -> 9 + 30 = 39 B!
    assert_eq!(wire_pkts[2].len(), DG_OVERHEAD + 9);
    let _ = DG_E2E_PAD_HEADER;

    // Destination `TrafficGate` and `ScopeStats` MUST count ONLY the 27 plaintext bytes!
    let expected_bytes = 9 + 9 + 9;
    assert_eq!(dest_gate.ingress.load(Ordering::SeqCst), expected_bytes);
    assert_eq!(dest_gate.egress.load(Ordering::SeqCst), expected_bytes);
    assert_eq!(dest.stats().datagram.bytes_received, expected_bytes as u64);
    assert_eq!(dest.stats().datagram.bytes_sent, expected_bytes as u64);

    // 2. Mid-queue live MTU drop (1500 -> 1300) re-clamps queued `send_padded` without spurious MtuTooSmall!
    // Queue a 1269 B payload with 200 B pad BEFORE dropping MTU to 1300 (new max_payload = 1270,
    // so `1269 + 2 > 1270` forces automatic fallback to unpadded `0x01`, while a 1000 B + 400 B pad
    // packet re-clamps pad cleanly to `1270 - 1000 - 2 = 268` B!).
    let p_edge = vec![0x55u8; 1_269];
    let p_clamp = vec![0x66u8; 1_000];
    dg.send_padded(PacketBuf::from_payload(&p_edge), 200).unwrap();
    dg.send_padded(PacketBuf::from_payload(&p_clamp), 400).unwrap();
    chan.a_faults.set_mtu(1_300);
    let ok2 = tr.spawner.try_block_on(async {
        let r1 = dg.recv().await?;
        let r2 = dg.recv().await?;
        assert_eq!(r1.payload(), p_edge.as_slice());
        assert_eq!(r2.payload(), p_clamp.as_slice());
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok2, Some(Ok(())));

    // 3. Inject malformed / nested `0x21` frames on the wire -> silently dropped without closing!
    let valid_cid = &wire_pkts[0].payload()[1..5];
    let malformed_21: Vec<Vec<u8>> = vec![
        vec![outer::DG_PADDED, 0, 0],                              // truncated < 4 B
        vec![outer::DG_PADDED, 1, 0, 0, 0x20, 0, 0, 0, 0],         // non-zero flags
        vec![outer::DG_PADDED, 0, 0, 50, 0x20, 0, 0, 0, 0],        // pad_len overflow
        vec![outer::DG_PADDED, 0, 0, 4, 0, 0, 0, 0],               // empty inner
        vec![outer::DG_PADDED, 0, 0, 0, outer::DG_PADDED, 0, 0, 0, 0x20], // nested 0x21
        {
            // Valid CID, forged ciphertext on 0x20 -> AEAD failure drop
            let mut v = vec![0x20];
            v.extend_from_slice(valid_cid);
            v.extend_from_slice(&[0xEE; 32]);
            v
        },
    ];
    for raw in malformed_21 {
        let _ = chan.a_link.try_send(PacketBuf::from_payload(&raw));
        let _ = chan.b_link.try_send(PacketBuf::from_payload(&raw));
    }
    tr.drive_until_idle();

    // Session MUST still be completely healthy after all malformed drops!
    let ok3 = tr.spawner.try_block_on(async {
        dg.send_padded(PacketBuf::from_payload(b"survived-malformed"), 64)?;
        assert_eq!(dg.recv().await?.payload(), b"survived-malformed");
        Ok::<(), CoreError>(())
    });
    assert_eq!(ok3, Some(Ok(())));
    drop(dg);
    tr.drive_until_idle();

    // 4. Unit-level malformed `0x02` E2E body & `seq == 0 && empty` `0x02` suppression parity:
    //    Build a raw session against `dest`, inject:
    //    (a) `e2e::DG_DATA_PADDED` with `seq == 0 && empty payload` + 32 B pad -> confirms session
    //        WITHOUT delivering an empty datagram to `DatagramEchoEndpoint`!
    //    (b) `e2e::DG_DATA_PADDED` with truncated 1-byte body -> silently dropped!
    //    (c) `e2e::DG_DATA_PADDED` with `pad_len = 50 > body.len() - 2` -> silently dropped!
    //    (d) Valid `e2e::DG_DATA_PADDED("after-bad-02")` -> delivered cleanly!
    {
        use confluence_core::__conformance::{
            DatagramRx, DatagramTx, SetupFlightBuilder, SetupFlightParams, e2e_dg,
            prepend_dg_data_header, strip_dg_data_header,
        };
        use confluence_core::Cid;
        use std::collections::HashMap;

        seen_payloads.lock().unwrap().clear();
        let orig_kp = ScopeKeypair::generate();
        let orig_psks = confluence_core::testing::TestPairwisePsks::for_scope(orig_kp.public_key());
        let raw_chan = shared_datagram_channel(1_500);
        let _ing_raw = dest.attach_datagram(Arc::clone(&raw_chan.b_link)).unwrap();
        let cookies = HashMap::new();
        let orig_cid = Cid::from_raw(0x0102_0304);
        let (st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
            local: &orig_kp,
            psk_provider: &orig_psks,
            plane: Plane::Datagram,
            origin_local_mtu: 1_500,
            min_mtu: 1_152,
            upstream_cid: orig_cid,
            destination: dest.public_key(),
            endpoint: "echo",
            dest_credential: b"",
            hops: &[],
            cookies: &cookies,
            wall_time_ms: tr.runtime.wall_time_ms(),
        })
        .unwrap();
        raw_chan
            .a_link
            .try_send(PacketBuf::from_payload(&flight))
            .unwrap();
        let ok_pkt = tr.spawner.try_block_on(raw_chan.a_link.recv()).unwrap().unwrap();
        let est = st.finish_setup_ok(ok_pkt.payload()).unwrap();
        let dest_cid = est.responder_cid;

        let mut tx = DatagramTx::new(est.session_keys.tx_key());
        let mut rx = DatagramRx::new(est.session_keys.rx_key());

        let send_raw_e2e = |tx: &mut DatagramTx, e2e_op: u8, body: &[u8]| {
            let mut pkt = PacketBuf::from_payload(body);
            tx.seal(e2e_op, &mut pkt).unwrap();
            prepend_dg_data_header(&mut pkt, dest_cid).unwrap();
            raw_chan.a_link.try_send(pkt).unwrap();
        };

        // (a) seq == 0 empty `e2e::DG_DATA_PADDED` (`pad_len = 32`, 32 zero bytes, 0 payload bytes):
        let mut empty_padded = vec![0u8; 2 + 32];
        empty_padded[0..2].copy_from_slice(&32u16.to_be_bytes());
        send_raw_e2e(&mut tx, e2e_dg::DG_DATA_PADDED, &empty_padded);
        tr.drive_until_idle();
        assert!(
            seen_payloads.lock().unwrap().is_empty(),
            "seq == 0 empty e2e::DG_DATA_PADDED MUST confirm session without delivering empty payload"
        );

        // (b) Truncated 1-byte `e2e::DG_DATA_PADDED` -> silently dropped!
        send_raw_e2e(&mut tx, e2e_dg::DG_DATA_PADDED, &[0x00]);
        // (c) Overflowing `pad_len = 50` in 6-byte body -> silently dropped!
        send_raw_e2e(&mut tx, e2e_dg::DG_DATA_PADDED, &[0, 50, 1, 2, 3, 4]);
        // (d) Valid `e2e::DG_DATA_PADDED` -> delivered & echoed!
        let mut valid_padded = Vec::new();
        valid_padded.extend_from_slice(&16u16.to_be_bytes());
        valid_padded.extend_from_slice(b"after-bad-02");
        valid_padded.resize(valid_padded.len() + 16, 0);
        send_raw_e2e(&mut tx, e2e_dg::DG_DATA_PADDED, &valid_padded);

        let reply = tr.spawner.try_block_on(raw_chan.a_link.recv()).unwrap().unwrap();
        let mut r_pkt = reply;
        let got_cid = strip_dg_data_header(&mut r_pkt).unwrap();
        assert_eq!(got_cid, orig_cid);
        let (_r_seq, r_op) = rx.open(&mut r_pkt).unwrap();
        assert_eq!(r_op, e2e_dg::DG_DATA);
        assert_eq!(r_pkt.payload(), b"after-bad-02");
        assert_eq!(
            seen_payloads.lock().unwrap().as_slice(),
            &[b"after-bad-02".to_vec()]
        );
    }

    origin.begin_shutdown();
    dest.begin_shutdown();
    tr.drive_until_idle();
    assert!(origin.is_drained());
    assert!(dest.is_drained());
}
