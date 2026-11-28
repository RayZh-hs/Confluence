//! Comprehensive unit and `ScopeInstance` conformance tests for `confluence-std-routing`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease};
use confluence_core::channel::{BoxedStream, DatagramLink, MtuWatch};
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::{ExplicitPath, HopSpec, PathOutcome, PathSource};
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::{
    MemoryDatagramPair, MemoryStreamPair, TestRuntime, memory_datagram_channel,
    memory_stream_channel,
};
use confluence_core::{CoreError, Node, Plane, PublicKey, ScopeInstance, ScopeKeypair};
use confluence_std_routing::{
    DnsPolicy, DnsResolvingPathSource, FailoverConfig, FailoverPathSource, HostResolver, PathRacer,
    RouteCandidate, StaticPathTable,
};
use parking_lot::Mutex;

#[test]
fn static_path_table_filters_by_min_mtu_and_preserves_precedence() {
    let tr = TestRuntime::new();
    let table = StaticPathTable::new();
    let peer = PublicKey::from_bytes([0x11; 32]);

    let low_mtu_path = ExplicitPath::direct(0, "tun", b"10.0.0.1:9000".to_vec());
    let high_mtu_path = ExplicitPath::direct(0, "udp", b"10.0.0.2:9000".to_vec());

    table
        .set_candidates(
            peer,
            None,
            Plane::Datagram,
            vec![
                RouteCandidate::new(low_mtu_path).with_max_mtu(1200),
                RouteCandidate::new(high_mtu_path).with_max_mtu(1450),
            ],
        )
        .unwrap();

    // Low min_mtu selects index 0 (tun).
    let p1 = tr
        .spawner
        .try_block_on(table.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1152))
        .unwrap()
        .unwrap();
    assert_eq!(p1.first_channel, "tun");
    assert_ne!(p1.id, 0);

    // Higher min_mtu filters out index 0 (1200 < 1400) and picks index 1 (udp).
    let p2 = tr
        .spawner
        .try_block_on(table.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1400))
        .unwrap()
        .unwrap();
    assert_eq!(p2.first_channel, "udp");
    assert_ne!(p2.id, p1.id);

    // Impossible min_mtu returns CoreError::NoPath.
    let err = tr
        .spawner
        .try_block_on(table.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1500))
        .unwrap()
        .unwrap_err();
    assert_eq!(err, CoreError::NoPath);
}

#[test]
fn failover_forwards_min_mtu_penalizes_hops_updates_mtu_and_probes_earliest_expiry() {
    struct RecordingSource {
        min_mtu_calls: Mutex<Vec<u16>>,
        outcomes: Mutex<Vec<(u64, PathOutcome)>>,
        next_id: AtomicUsize,
        template: ExplicitPath,
    }
    impl RecordingSource {
        fn new(template: ExplicitPath) -> Self {
            Self {
                min_mtu_calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                next_id: AtomicUsize::new(1),
                template,
            }
        }
    }
    impl PathSource for RecordingSource {
        fn resolve_path<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
            let mut p = self.template.clone();
            p.id = id;
            Box::pin(async move { Ok(p) })
        }
        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.min_mtu_calls.lock().push(min_mtu);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
            let mut p = self.template.clone();
            p.id = id;
            Box::pin(async move { Ok(p) })
        }
        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes.lock().push((path_id, outcome));
        }
    }

    let tr = TestRuntime::new();
    let peer = PublicKey::from_bytes([0x22; 32]);
    let hop0 = HopSpec::new(PublicKey::from_bytes([0xA0; 32]), "transit-a");
    let hop1 = HopSpec::new(PublicKey::from_bytes([0xB0; 32]), "transit-b");

    let route_a =
        ExplicitPath::direct(0, "primary", b"1.1.1.1:9000".to_vec()).with_hops(vec![hop0.clone()]);
    let route_b = ExplicitPath::direct(0, "alt-via-h0", b"2.2.2.2:9000".to_vec())
        .with_hops(vec![hop0.clone(), hop1.clone()]);
    let route_c = ExplicitPath::direct(0, "backup-clean", b"3.3.3.3:9000".to_vec())
        .with_hops(vec![hop1.clone()]);

    let inner = Arc::new(RecordingSource::new(route_a.clone()));
    let dyn_inner: Arc<dyn PathSource> = Arc::clone(&inner) as Arc<dyn PathSource>;
    let failover = FailoverPathSource::with_config(
        dyn_inner,
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(2),
            max_cooldown: Duration::from_secs(16),
            ..FailoverConfig::default()
        },
    );

    failover
        .set_candidates(peer, None, Plane::Datagram, vec![route_a, route_b, route_c])
        .unwrap();

    // 1. min_mtu forwarded to inner Arc<dyn PathSource>.
    let p1 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1380))
        .unwrap()
        .unwrap();
    assert_eq!(p1.first_channel, "primary");
    assert_eq!(inner.min_mtu_calls.lock().as_slice(), &[1380]);

    // 2. DestinationPolicy / DestinationApp / Closed must NOT penalize route_a.
    failover.report_outcome(p1.id, PathOutcome::Failed(CoreError::Denied));
    assert!(
        failover
            .candidate_health(peer, None, Plane::Datagram)
            .unwrap()[0]
            .healthy
    );

    // 3. HopRejected { index: 0 } penalizes BOTH route_a AND hop0 (so route_b is skipped too!).
    let p2 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1380))
        .unwrap()
        .unwrap();
    failover.report_outcome(
        p2.id,
        PathOutcome::Failed(CoreError::hop_rejected(0, CoreError::Busy)),
    );
    assert!(failover.hop_health(&hop0).is_some());

    // Next resolution skips route_a AND route_b (shares hop0) and selects route_c!
    let p3 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1380))
        .unwrap()
        .unwrap();
    assert_eq!(p3.first_channel, "backup-clean");

    // 4. MtuChanged updates live MTU ceiling on route_c to 1232 -> min_mtu=1400 skips route_c!
    failover.report_outcome(p3.id, PathOutcome::MtuChanged { mtu: 1232 });
    // Advance past hop0/route_a 2s cooldown so route_a (unknown ceiling) is eligible for 1400.
    tr.clock.advance(Duration::from_secs(3));
    let p4 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1400))
        .unwrap()
        .unwrap();
    assert_eq!(p4.first_channel, "primary");

    // 5. All-in-cooldown earliest-expiry recovery probe:
    // Put route_a (1400+ eligible) in cooldown at t=3s (until t=5s), wait 1s (t=4s), then put
    // route_b in cooldown at t=4s (until t=6s). Route_a expires earliest (t=5s < t=6s)!
    let failover2 = FailoverPathSource::with_config(
        StaticPathTable::new(),
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(2),
            max_cooldown: Duration::from_secs(16),
            ..FailoverConfig::default()
        },
    );
    let c0 = ExplicitPath::direct(0, "c0", b"1.0.0.1:9000".to_vec());
    let c1 = ExplicitPath::direct(0, "c1", b"1.0.0.2:9000".to_vec());
    failover2
        .set_candidates(peer, None, Plane::Stream, vec![c0, c1])
        .unwrap();

    let r0 = tr
        .spawner
        .try_block_on(failover2.resolve_path_with_min_mtu(peer, "ep", Plane::Stream, 20))
        .unwrap()
        .unwrap();
    assert_eq!(r0.first_channel, "c0");
    failover2.report_outcome(r0.id, PathOutcome::Failed(CoreError::Timeout));

    tr.clock.advance(Duration::from_secs(1));
    let r1 = tr
        .spawner
        .try_block_on(failover2.resolve_path_with_min_mtu(peer, "ep", Plane::Stream, 20))
        .unwrap()
        .unwrap();
    assert_eq!(r1.first_channel, "c1");
    failover2.report_outcome(r1.id, PathOutcome::Failed(CoreError::Timeout));

    // Now BOTH c0 and c1 are in cooldown; c0 expires earlier -> selected as recovery probe!
    let probe = tr
        .spawner
        .try_block_on(failover2.resolve_path_with_min_mtu(peer, "ep", Plane::Stream, 20))
        .unwrap()
        .unwrap();
    assert_eq!(probe.first_channel, "c0");
}

#[test]
fn path_racer_happy_eyeballs_early_launch_fail_fast_and_zero_duplicate_open() {
    struct AllowAll;
    impl Authorizer for AllowAll {
        fn authorize<'a>(
            &'a self,
            _req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
    }

    struct CountingStreamEp {
        rt: TestRuntime,
        opens: Arc<AtomicUsize>,
    }
    impl StreamEndpointHandler for CountingStreamEp {
        fn open(
            &self,
            _auth: confluence_core::auth::SessionAuth,
        ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            let _spawner = Arc::clone(&self.rt.runtime.spawner);
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(16_384);
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }

    struct CountingDgramEp {
        opens: Arc<AtomicUsize>,
    }
    impl DatagramEndpointHandler for CountingDgramEp {
        fn open(
            &self,
            _auth: confluence_core::auth::SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let pair = MemoryDatagramPair::pair(1400);
                Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
            })
        }
    }

    let tr = TestRuntime::new();

    // 1. Unit test: early PathFailure launches next candidate immediately without waiting head_start,
    //    DestinationPolicy stops fail-fast without launching remaining candidates,
    //    and confirm_fallback re-dials on confirm PathFailure.
    let racer = PathRacer::new(Arc::clone(&tr.runtime.clock))
        .with_head_start(Duration::from_millis(150))
        .with_max_parallel(3)
        .with_confirm_fallback(true);

    let launched = Arc::new(Mutex::new(Vec::new()));
    let launched_c = Arc::clone(&launched);
    let paths = vec![
        ExplicitPath::direct(1, "p0", b"0".to_vec()),
        ExplicitPath::direct(2, "p1", b"1".to_vec()),
        ExplicitPath::direct(3, "p2", b"2".to_vec()),
    ];
    let res = tr
        .spawner
        .try_block_on(racer.race_with(
            paths.clone(),
            move |p| {
                let ch = p.first_channel.clone();
                launched_c.lock().push(ch.clone());
                Box::pin(async move {
                    if ch == "p0" {
                        Err(CoreError::Timeout) // immediate early PathFailure -> launches p1 immediately!
                    } else if ch == "p1" {
                        Ok("staged-p1") // confirm will fail with PathFailure
                    } else {
                        Ok("staged-p2")
                    }
                })
            },
            |staged| {
                Box::pin(async move {
                    if staged == "staged-p1" {
                        Err(CoreError::UnexpectedEof)
                    } else {
                        Ok(staged)
                    }
                })
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(res, "staged-p2");
    assert_eq!(launched.lock().as_slice(), &["p0", "p1", "p2"]);

    // Fail-fast on DestinationPolicy stops immediately without launching p1/p2.
    let ff_launched = Arc::new(Mutex::new(Vec::new()));
    let ff_c = Arc::clone(&ff_launched);
    let ff_err = tr
        .spawner
        .try_block_on(racer.race_with(
            paths,
            move |p| {
                ff_c.lock().push(p.first_channel);
                Box::pin(async move { Err::<&'static str, _>(CoreError::Denied) })
            },
            |s| Box::pin(async move { Ok::<_, CoreError>(s) }),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(ff_err, CoreError::Denied);
    assert_eq!(ff_launched.lock().as_slice(), &["p0"]);

    // 2. End-to-end ScopeInstance Stream & Datagram racing -> EndpointHandler::open called AT MOST ONCE!
    let origin = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let st_opens = Arc::new(AtomicUsize::new(0));
    let dg_opens = Arc::new(AtomicUsize::new(0));
    let _ep1 = dest
        .publish_stream_endpoint(
            "st",
            Arc::new(CountingStreamEp {
                rt: tr.clone(),
                opens: Arc::clone(&st_opens),
            }),
        )
        .unwrap();
    let _ep2 = dest
        .publish_datagram_endpoint(
            "dg",
            1200,
            Arc::new(CountingDgramEp {
                opens: Arc::clone(&dg_opens),
            }),
        )
        .unwrap();

    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    let (st_c1, st_l1, _mtu) = memory_stream_channel(16_384);
    let (st_c2, st_l2, _mtu) = memory_stream_channel(16_384);
    origin.register_stream_carrier("s1", st_c1).unwrap();
    origin.register_stream_carrier("s2", st_c2).unwrap();

    let (dg_c1, dg_l1, _mtu) = memory_datagram_channel(1400);
    let (dg_c2, dg_l2, _mtu) = memory_datagram_channel(1400);
    origin.register_datagram_carrier("d1", dg_c1).unwrap();
    origin.register_datagram_carrier("d2", dg_c2).unwrap();

    for l in [st_l1, st_l2] {
        let n = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = n.serve_stream_listener(l).await;
        }));
    }
    for l in [dg_l1, dg_l2] {
        let n = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = n.serve_datagram_listener(l).await;
        }));
    }

    let zero_racer = PathRacer::new(Arc::clone(&tr.runtime.clock))
        .with_head_start(Duration::ZERO)
        .with_max_parallel(3);
    let dest_pk = dest.public_key();

    let st_out = Arc::new(Mutex::new(None));
    let st_out_c = Arc::clone(&st_out);
    let origin_c = Arc::clone(&origin);
    let zr_c = &zero_racer;
    tr.spawner.try_block_on(async {
        let e2e = zr_c
            .race_stream(
                &origin_c,
                dest_pk,
                "st",
                vec![
                    ExplicitPath::direct(10, "s1", b"1".to_vec()),
                    ExplicitPath::direct(11, "s2", b"2".to_vec()),
                ],
            )
            .await
            .unwrap();
        *st_out_c.lock() = Some(e2e);

        let dg = zr_c
            .race_datagram(
                &origin_c,
                dest_pk,
                "dg",
                1200,
                vec![
                    ExplicitPath::direct(20, "d1", b"1".to_vec()),
                    ExplicitPath::direct(21, "d2", b"2".to_vec()),
                ],
            )
            .await
            .unwrap();
        assert!(dg.mtu() >= 1200);
    });

    assert_eq!(st_opens.load(Ordering::SeqCst), 1);
    assert_eq!(dg_opens.load(Ordering::SeqCst), 1);
}

#[test]
fn dns_resolving_path_source_resolves_caches_enforces_policy_and_forwards_min_mtu() {
    struct MockResolver {
        calls: AtomicUsize,
        addrs: Mutex<Vec<SocketAddr>>,
    }
    impl HostResolver for MockResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let addrs = self
                .addrs
                .lock()
                .iter()
                .map(|a| SocketAddr::new(a.ip(), port))
                .collect();
            Box::pin(async move { Ok(addrs) })
        }
    }

    let tr = TestRuntime::new();
    let table = StaticPathTable::new();
    let peer = PublicKey::from_bytes([0x55; 32]);

    table
        .set_candidates(
            peer,
            Some("sym".into()),
            Plane::Datagram,
            vec![
                RouteCandidate::new(ExplicitPath::direct(
                    0,
                    "udp",
                    b"relay.example.com:9000".to_vec(),
                ))
                .with_max_mtu(1450),
            ],
        )
        .unwrap();
    table
        .set_candidates(
            peer,
            Some("lit".into()),
            Plane::Datagram,
            vec![RouteCandidate::new(ExplicitPath::direct(
                0,
                "udp",
                b"203.0.113.10:9001".to_vec(),
            ))],
        )
        .unwrap();

    let resolver = Arc::new(MockResolver {
        calls: AtomicUsize::new(0),
        addrs: Mutex::new(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            0,
        )]),
    });

    let dns_src =
        DnsResolvingPathSource::new(table, Arc::clone(&resolver), Arc::clone(&tr.runtime.clock))
            .with_cache_ttl(Duration::from_secs(30))
            .with_policy(DnsPolicy::public_only());

    // 1. Symbolic host:port resolved and cached; min_mtu checked.
    let p1 = tr
        .spawner
        .try_block_on(dns_src.resolve_path_with_min_mtu(peer, "sym", Plane::Datagram, 1400))
        .unwrap()
        .unwrap();
    assert_eq!(p1.first_locator, b"198.51.100.42:9000");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    // Cache hit before TTL expiry -> 0 additional resolver calls.
    tr.clock.advance(Duration::from_secs(10));
    let p2 = tr
        .spawner
        .try_block_on(dns_src.resolve_path_with_min_mtu(peer, "sym", Plane::Datagram, 1400))
        .unwrap()
        .unwrap();
    assert_eq!(p2.first_locator, b"198.51.100.42:9000");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    // min_mtu too high still fails cleanly at inner StaticPathTable.
    let too_high = tr
        .spawner
        .try_block_on(dns_src.resolve_path_with_min_mtu(peer, "sym", Plane::Datagram, 1500))
        .unwrap()
        .unwrap_err();
    assert_eq!(too_high, CoreError::NoPath);

    // Literal IP passes through without calling resolver.
    let lit = tr
        .spawner
        .try_block_on(dns_src.resolve_path_with_min_mtu(peer, "lit", Plane::Datagram, 1200))
        .unwrap()
        .unwrap();
    assert_eq!(lit.first_locator, b"203.0.113.10:9001");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    // Expiry + SSRF public_only filter rejects 127.0.0.1!
    tr.clock.advance(Duration::from_secs(25));
    *resolver.addrs.lock() = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000)];
    let blocked = tr
        .spawner
        .try_block_on(dns_src.resolve_path_with_min_mtu(peer, "sym", Plane::Datagram, 1400))
        .unwrap()
        .unwrap_err();
    assert_eq!(blocked, CoreError::TargetUnreachable);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
}
