//! Comprehensive unit and `ScopeInstance` conformance tests for `confluence-std-routing`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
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
use confluence_core::{CoreError, Node, Plane, PublicKey, ScopeKeypair};
use confluence_std_routing::{
    DnsPolicy, DnsResolvingPathSource, FailoverConfig, FailoverPathSource, HostResolver,
    LatencyConfig, LatencyPathSource, PathRacer, RouteCandidate, RoutingError, StaticPathTable,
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
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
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

#[test]
fn su06_dns_failure_and_policy_rejection_report_failed_for_failover() {
    struct RoutingResolver;
    impl HostResolver for RoutingResolver {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
            let res = match host {
                "nxdomain.example.com" => Err(CoreError::TargetUnreachable),
                "loopback.example.com" => {
                    Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
                }
                "healthy-dg.example.com" => Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                    port,
                )]),
                "healthy-st.example.com" => Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
                    port,
                )]),
                _ => Err(CoreError::Timeout),
            };
            Box::pin(async move { res })
        }
    }

    let tr = TestRuntime::new();
    let peer = PublicKey::from_bytes([0x61; 32]);

    let table = StaticPathTable::new();
    let failover = Arc::new(FailoverPathSource::with_config(
        table,
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(5),
            max_cooldown: Duration::from_secs(30),
            ..FailoverConfig::default()
        },
    ));

    // Datagram route: Candidate 0 fails DNS (NXDOMAIN), Candidate 1 is healthy.
    failover
        .set_peer_candidates(
            peer,
            Plane::Datagram,
            vec![
                ExplicitPath::direct(0, "udp-bad", b"nxdomain.example.com:9000".to_vec()),
                ExplicitPath::direct(0, "udp-good", b"healthy-dg.example.com:9000".to_vec()),
            ],
        )
        .unwrap();

    // Stream route: Candidate 0 resolves to loopback (rejected by DnsPolicy::public_only()),
    // Candidate 1 resolves to a public IP.
    failover
        .set_peer_candidates(
            peer,
            Plane::Stream,
            vec![
                ExplicitPath::direct(0, "tcp-priv", b"loopback.example.com:9001".to_vec()),
                ExplicitPath::direct(0, "tcp-pub", b"healthy-st.example.com:9001".to_vec()),
            ],
        )
        .unwrap();

    let dns = DnsResolvingPathSource::new(
        Arc::clone(&failover),
        RoutingResolver,
        Arc::clone(&tr.runtime.clock),
    )
    .with_policy(DnsPolicy::public_only());

    // 1. resolve_path_with_min_mtu: dial 1 fails DNS on Candidate 0 -> Candidate 0 put on cooldown.
    let err1 = tr
        .spawner
        .try_block_on(dns.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1200))
        .unwrap()
        .unwrap_err();
    assert_eq!(err1, CoreError::TargetUnreachable);

    let dg_health = failover
        .candidate_health(peer, None, Plane::Datagram)
        .unwrap();
    assert!(!dg_health[0].healthy);
    assert_eq!(dg_health[0].consecutive_failures, 1);
    assert!(dg_health[0].cooldown_until.is_some());
    assert!(dg_health[1].healthy);

    // Dial 2 immediately fails over to Candidate 1!
    let p2 = tr
        .spawner
        .try_block_on(dns.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1200))
        .unwrap()
        .unwrap();
    assert_eq!(p2.first_channel, "udp-good");
    assert_eq!(p2.first_locator, b"198.51.100.20:9000");

    // 2. resolve_path: dial 1 rejected by DnsPolicy on Candidate 0 -> Candidate 0 put on cooldown.
    let err2 = tr
        .spawner
        .try_block_on(dns.resolve_path(peer, "svc", Plane::Stream))
        .unwrap()
        .unwrap_err();
    assert_eq!(err2, CoreError::TargetUnreachable);

    let st_health = failover
        .candidate_health(peer, None, Plane::Stream)
        .unwrap();
    assert!(!st_health[0].healthy);
    assert_eq!(st_health[0].consecutive_failures, 1);
    assert!(st_health[0].cooldown_until.is_some());

    // Dial 2 immediately fails over to Candidate 1!
    let p3 = tr
        .spawner
        .try_block_on(dns.resolve_path(peer, "svc", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p3.first_channel, "tcp-pub");
    assert_eq!(p3.first_locator, b"203.0.113.50:9001");
}

#[test]
fn su06_dns_cancellation_mid_resolution_reports_closed_without_penalty() {
    struct PendingResolver;
    impl HostResolver for PendingResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
            Box::pin(core::future::pending())
        }
    }

    struct RecordingInner {
        issued: Mutex<Vec<u64>>,
        outcomes: Mutex<Vec<(u64, PathOutcome)>>,
        next_id: AtomicUsize,
        template: ExplicitPath,
    }
    impl RecordingInner {
        fn new(template: ExplicitPath) -> Self {
            Self {
                issued: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                next_id: AtomicUsize::new(1),
                template,
            }
        }
    }
    impl PathSource for RecordingInner {
        fn resolve_path<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u64;
            self.issued.lock().push(id);
            let mut p = self.template.clone();
            p.id = id;
            Box::pin(async move { Ok(p) })
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
            _min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.resolve_path(peer, endpoint, plane)
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes.lock().push((path_id, outcome));
        }
    }

    let tr = TestRuntime::new();
    let peer = PublicKey::from_bytes([0x62; 32]);
    let sym_path = ExplicitPath::direct(0, "udp", b"slow.example.com:9000".to_vec());

    let rec = Arc::new(RecordingInner::new(sym_path.clone()));
    let failover = Arc::new(FailoverPathSource::new(
        Arc::clone(&rec),
        Arc::clone(&tr.runtime.clock),
    ));
    failover
        .set_peer_candidates(peer, Plane::Datagram, vec![sym_path])
        .unwrap();

    let dns = DnsResolvingPathSource::new(
        Arc::clone(&failover),
        PendingResolver,
        Arc::clone(&tr.runtime.clock),
    );

    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 1. Cancel `resolve_path` mid-DNS resolution.
    {
        let mut fut = dns.resolve_path(peer, "svc", Plane::Datagram);
        assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));
    }

    // 2. Cancel `resolve_path_with_min_mtu` mid-DNS resolution.
    {
        let mut fut = dns.resolve_path_with_min_mtu(peer, "svc", Plane::Datagram, 1200);
        assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));
    }

    // Both cancellations must have reported `PathOutcome::Closed` through `FailoverPathSource`
    // to the inner `PathSource`, clearing tracked state without penalizing the candidate.
    let issued = rec.issued.lock().clone();
    let outcomes = rec.outcomes.lock().clone();
    assert_eq!(issued.len(), 2);
    assert_eq!(
        outcomes,
        vec![
            (issued[0], PathOutcome::Closed),
            (issued[1], PathOutcome::Closed),
        ]
    );

    let health = failover
        .candidate_health(peer, None, Plane::Datagram)
        .unwrap();
    assert!(health[0].healthy);
    assert_eq!(health[0].consecutive_failures, 0);
    assert!(health[0].cooldown_until.is_none());
}

#[test]
fn su07_transient_mtu_too_small_recovers_after_cooldown_while_static_cap_stays_enforced() {
    let tr = TestRuntime::new();
    let peer_capped = PublicKey::from_bytes([0x71; 32]);
    let peer_uncapped = PublicKey::from_bytes([0x72; 32]);
    let peer_static_low = PublicKey::from_bytes([0x73; 32]);
    let peer_multi = PublicKey::from_bytes([0x74; 32]);

    let table = Arc::new(StaticPathTable::new());
    table
        .set_candidates(
            peer_capped,
            None,
            Plane::Datagram,
            vec![
                RouteCandidate::new(ExplicitPath::direct(0, "udp-1472", b"10.0.0.1:9000".to_vec()))
                    .with_max_mtu(1472),
            ],
        )
        .unwrap();
    table
        .set_candidates(
            peer_uncapped,
            None,
            Plane::Datagram,
            vec![RouteCandidate::new(ExplicitPath::direct(
                0,
                "udp-none",
                b"10.0.0.2:9000".to_vec(),
            ))],
        )
        .unwrap();
    table
        .set_candidates(
            peer_static_low,
            None,
            Plane::Datagram,
            vec![
                RouteCandidate::new(ExplicitPath::direct(0, "tun-1100", b"10.0.0.3:9000".to_vec()))
                    .with_max_mtu(1100),
            ],
        )
        .unwrap();
    table
        .set_candidates(
            peer_multi,
            None,
            Plane::Datagram,
            vec![
                RouteCandidate::new(ExplicitPath::direct(0, "c0", b"10.0.1.1:9000".to_vec()))
                    .with_max_mtu(1472),
                RouteCandidate::new(ExplicitPath::direct(0, "c1", b"10.0.1.2:9000".to_vec()))
                    .with_max_mtu(1472),
                RouteCandidate::new(ExplicitPath::direct(0, "c2-low", b"10.0.1.3:9000".to_vec()))
                    .with_max_mtu(1100),
            ],
        )
        .unwrap();

    let failover = FailoverPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(2),
            max_cooldown: Duration::from_secs(16),
            ..FailoverConfig::default()
        },
    );
    failover.sync_from_static_table(&table).unwrap();

    // 1. Single candidate (both configured_max_mtu=Some(1472) and None):
    //    transient MtuTooSmall(1100) puts it on cooldown, then recovers after cooldown!
    for (peer, expected_ch) in [(peer_capped, "udp-1472"), (peer_uncapped, "udp-none")] {
        let p1 = tr
            .spawner
            .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1152))
            .unwrap()
            .unwrap();
        assert_eq!(p1.first_channel, expected_ch);

        failover.report_outcome(p1.id, PathOutcome::Failed(CoreError::MtuTooSmall(1100)));
        let h_fail = failover
            .candidate_health(peer, None, Plane::Datagram)
            .unwrap()[0];
        assert!(!h_fail.healthy);
        assert_eq!(h_fail.consecutive_failures, 1);
        assert!(h_fail.cooldown_until.is_some());
        assert_eq!(h_fail.last_mtu, Some(1100));
    }

    tr.clock.advance(Duration::from_secs(3));

    for (peer, expected_ch) in [(peer_capped, "udp-1472"), (peer_uncapped, "udp-none")] {
        // Both resolve_path_with_min_mtu and resolve_candidates select it for recovery probing.
        let probe = tr
            .spawner
            .try_block_on(failover.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1152))
            .unwrap()
            .unwrap();
        assert_eq!(probe.first_channel, expected_ch);

        let cands = failover
            .resolve_candidates(peer, "ep", Plane::Datagram, 1152)
            .unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].first_channel, expected_ch);

        // Once the path heals, Established restores last_mtu and clears cooldown.
        failover.report_outcome(probe.id, PathOutcome::Established { mtu: 1400 });
        let h_ok = failover
            .candidate_health(peer, None, Plane::Datagram)
            .unwrap()[0];
        assert!(h_ok.healthy);
        assert_eq!(h_ok.consecutive_failures, 0);
        assert!(h_ok.cooldown_until.is_none());
        assert_eq!(h_ok.last_mtu, Some(1400));
    }

    // 2. Static configured_max_mtu=Some(1100) is NEVER selected for min_mtu=1152.
    let err_static = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(
            peer_static_low,
            "ep",
            Plane::Datagram,
            1152,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_static, CoreError::NoPath);
    assert_eq!(
        failover
            .resolve_candidates(peer_static_low, "ep", Plane::Datagram, 1152)
            .unwrap_err(),
        CoreError::NoPath
    );

    // 3. Multi-candidate preference & fallback ordering:
    //    c0 fails MtuTooSmall(1100) at t=3s (cooldown until t=5s).
    let m0 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer_multi, "ep", Plane::Datagram, 1152))
        .unwrap()
        .unwrap();
    assert_eq!(m0.first_channel, "c0");
    failover.report_outcome(m0.id, PathOutcome::Failed(CoreError::MtuTooSmall(1100)));

    // Higher-MTU c1 is strictly preferred over degraded c0 (even after c0 cooldown expires).
    tr.clock.advance(Duration::from_secs(3)); // t = 6s (c0 cooldown expired at t=5s)
    let m1 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer_multi, "ep", Plane::Datagram, 1152))
        .unwrap()
        .unwrap();
    assert_eq!(m1.first_channel, "c1");
    let cands_tier1 = failover
        .resolve_candidates(peer_multi, "ep", Plane::Datagram, 1152)
        .unwrap();
    assert_eq!(
        cands_tier1
            .iter()
            .map(|p| p.first_channel.as_str())
            .collect::<Vec<_>>(),
        vec!["c1"]
    );

    // Now c1 ALSO fails MtuTooSmall(1100) at t=6s (cooldown until t=8s).
    // No candidate satisfies effective_mtu_ceiling() >= 1152:
    // cooldown-expired c0 is preferred over cooling c1, and static-low c2-low is excluded!
    failover.report_outcome(m1.id, PathOutcome::Failed(CoreError::MtuTooSmall(1100)));
    let fb1 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer_multi, "ep", Plane::Datagram, 1152))
        .unwrap()
        .unwrap();
    assert_eq!(fb1.first_channel, "c0");
    let fb_cands = failover
        .resolve_candidates(peer_multi, "ep", Plane::Datagram, 1152)
        .unwrap();
    assert_eq!(
        fb_cands
            .iter()
            .map(|p| p.first_channel.as_str())
            .collect::<Vec<_>>(),
        vec!["c0", "c1"]
    );

    // Fail c0 again at t=6s (2nd failure -> 4s backoff -> cooldown until t=10s > c1's t=8s):
    // both c0 and c1 are in fallback cooling; earliest expiry (c1 at t=8s) is selected!
    failover.report_outcome(fb1.id, PathOutcome::Failed(CoreError::MtuTooSmall(1100)));
    let fb2 = tr
        .spawner
        .try_block_on(failover.resolve_path_with_min_mtu(peer_multi, "ep", Plane::Datagram, 1152))
        .unwrap()
        .unwrap();
    assert_eq!(fb2.first_channel, "c1");
    let fb_cands2 = failover
        .resolve_candidates(peer_multi, "ep", Plane::Datagram, 1152)
        .unwrap();
    assert_eq!(
        fb_cands2
            .iter()
            .map(|p| p.first_channel.as_str())
            .collect::<Vec<_>>(),
        vec!["c1", "c0"]
    );
}

#[test]
fn su08_inner_endpoint_path_never_pollutes_peer_default_route() {
    let tr = TestRuntime::new();
    let peer = PublicKey::from_bytes([0x81; 32]);

    let direct_path = ExplicitPath::direct(0, "direct", b"198.51.100.1:9000".to_vec());
    let admin_hop = HopSpec::new(PublicKey::from_bytes([0xAD; 32]), "admin-transit");
    let admin_transit_path = ExplicitPath::direct(0, "admin-gw", b"198.51.100.99:9000".to_vec())
        .with_hops(vec![admin_hop]);

    let inner = Arc::new(StaticPathTable::new());
    inner
        .add_peer_route(peer, Plane::Stream, direct_path.clone())
        .unwrap();
    inner
        .add_endpoint_route(peer, "admin", Plane::Stream, admin_transit_path)
        .unwrap();

    let failover = FailoverPathSource::with_config(
        Arc::clone(&inner),
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(10),
            max_cooldown: Duration::from_secs(60),
            ..FailoverConfig::default()
        },
    );
    // Peer-wide default route configured with DirectPath only (no "admin" route yet in failover).
    failover
        .set_peer_candidates(peer, Plane::Stream, vec![direct_path])
        .unwrap();

    // 1. Dial "admin": inner returns AdminTransitPath. Must NOT pollute (peer, None, Stream)!
    let p_admin = tr
        .spawner
        .try_block_on(failover.resolve_path(peer, "admin", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_admin.first_channel, "admin-gw");

    // Peer-wide default route must still contain ONLY DirectPath.
    assert_eq!(
        failover
            .candidate_health(peer, None, Plane::Stream)
            .unwrap()
            .len(),
        1
    );

    // 2. Dial "public" -> gets DirectPath, then fail DirectPath so it enters cooldown.
    let p_pub1 = tr
        .spawner
        .try_block_on(failover.resolve_path(peer, "public", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_pub1.first_channel, "direct");
    failover.report_outcome(p_pub1.id, PathOutcome::Failed(CoreError::Timeout));

    // 3. Dial "public" again while DirectPath is in cooldown -> MUST NEVER get AdminTransitPath!
    let p_pub2 = tr
        .spawner
        .try_block_on(failover.resolve_path(peer, "public", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_pub2.first_channel, "direct");

    let pub_cands = failover
        .resolve_candidates(peer, "public", Plane::Stream, 0)
        .unwrap();
    assert_eq!(pub_cands.len(), 1);
    assert_eq!(pub_cands[0].first_channel, "direct");
}

#[test]
fn su08_sync_from_static_table_is_atomic_prunes_removed_preserves_health_and_applies_inflight_hop_penalty()
{
    let tr = TestRuntime::new();
    let peer_a = PublicKey::from_bytes([0x82; 32]);
    let peer_b = PublicKey::from_bytes([0x83; 32]);
    let peer_c = PublicKey::from_bytes([0x84; 32]);
    let hop_shared = HopSpec::new(PublicKey::from_bytes([0xE0; 32]), "shared-transit");

    let cand_a0 = ExplicitPath::direct(0, "a0-via-hop", b"10.1.0.1:9000".to_vec())
        .with_hops(vec![hop_shared.clone()]);
    let cand_a1 = ExplicitPath::direct(0, "a1-clean", b"10.1.0.2:9000".to_vec());
    let cand_a2_new = ExplicitPath::direct(0, "a2-new", b"10.1.0.3:9000".to_vec());
    let cand_b0 = ExplicitPath::direct(0, "b0-via-hop", b"10.2.0.1:9000".to_vec())
        .with_hops(vec![hop_shared.clone()]);
    let cand_c0 = ExplicitPath::direct(0, "c0-via-hop", b"10.3.0.1:9000".to_vec())
        .with_hops(vec![hop_shared.clone()]);
    let cand_c1 = ExplicitPath::direct(0, "c1-clean", b"10.3.0.2:9000".to_vec());

    // 1. Atomic capacity check: exceeding max_routes fails cleanly with zero partial mutations.
    let small_table = StaticPathTable::new();
    small_table
        .add_peer_route(peer_a, Plane::Stream, cand_a1.clone())
        .unwrap();
    let small_failover = FailoverPathSource::with_config(
        StaticPathTable::new(),
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            max_routes: 2,
            ..FailoverConfig::default()
        },
    );
    small_failover.sync_from_static_table(&small_table).unwrap();

    small_table
        .add_peer_route(peer_b, Plane::Stream, cand_b0.clone())
        .unwrap();
    small_table
        .add_peer_route(peer_c, Plane::Stream, cand_c1.clone())
        .unwrap();
    let cap_err = small_failover
        .sync_from_static_table(&small_table)
        .unwrap_err();
    assert!(matches!(cap_err, RoutingError::InvalidConfig(_)));
    // State remains completely unmodified (only peer_a exists, neither peer_b nor peer_c added).
    assert!(small_failover.candidate_health(peer_a, None, Plane::Stream).is_some());
    assert!(small_failover.candidate_health(peer_b, None, Plane::Stream).is_none());
    assert!(small_failover.candidate_health(peer_c, None, Plane::Stream).is_none());

    // 2. Pruning removed routes, preserving cooldown & UID on retained candidates, and applying
    //    cross-route hop_penalties for in-flight HopRejected across a reload.
    let table = Arc::new(StaticPathTable::new());
    table
        .set_candidates(
            peer_a,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(cand_a0.clone()),
                RouteCandidate::new(cand_a1.clone()),
            ],
        )
        .unwrap();
    table
        .set_candidates(
            peer_b,
            None,
            Plane::Stream,
            vec![RouteCandidate::new(cand_b0)],
        )
        .unwrap();
    table
        .set_candidates(
            peer_c,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(cand_c0),
                RouteCandidate::new(cand_c1),
            ],
        )
        .unwrap();

    let failover = FailoverPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        FailoverConfig {
            initial_cooldown: Duration::from_secs(5),
            max_cooldown: Duration::from_secs(60),
            ..FailoverConfig::default()
        },
    );
    failover.sync_from_static_table(&table).unwrap();

    // Put cand_a0 on cooldown.
    let p_a0 = tr
        .spawner
        .try_block_on(failover.resolve_path(peer_a, "ep", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_a0.first_channel, "a0-via-hop");
    failover.report_outcome(p_a0.id, PathOutcome::Failed(CoreError::Timeout));
    let expected_cooldown = failover
        .candidate_health(peer_a, None, Plane::Stream)
        .unwrap()[0]
        .cooldown_until;
    assert!(expected_cooldown.is_some());

    // Start an in-flight dial on cand_a1 (retained across reload -> verifies UID preservation).
    let p_a1_inflight = tr
        .spawner
        .try_block_on(failover.resolve_path(peer_a, "ep", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_a1_inflight.first_channel, "a1-clean");

    // Start an in-flight dial on peer_b (traversing hop_shared) BEFORE removing peer_b.
    let p_b0_inflight = tr
        .spawner
        .try_block_on(failover.resolve_path(peer_b, "ep", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_b0_inflight.first_channel, "b0-via-hop");

    // Remove peer_b from StaticPathTable and add cand_a2_new to peer_a, then sync.
    table.remove_route(peer_b, None, Plane::Stream);
    table
        .set_candidates(
            peer_a,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(cand_a0),
                RouteCandidate::new(cand_a1),
                RouteCandidate::new(cand_a2_new),
            ],
        )
        .unwrap();
    failover.sync_from_static_table(&table).unwrap();

    // Removed route peer_b must now return CoreError::NoPath.
    let removed_err = tr
        .spawner
        .try_block_on(failover.resolve_path(peer_b, "ep", Plane::Stream))
        .unwrap()
        .unwrap_err();
    assert_eq!(removed_err, CoreError::NoPath);
    assert_eq!(
        failover
            .resolve_candidates(peer_b, "ep", Plane::Stream, 0)
            .unwrap_err(),
        CoreError::NoPath
    );

    // Retained candidate cand_a0 preserved its exact cooldown state; new cand_a2_new is fresh.
    let a_health = failover
        .candidate_health(peer_a, None, Plane::Stream)
        .unwrap();
    assert_eq!(a_health.len(), 3);
    assert!(!a_health[0].healthy);
    assert_eq!(a_health[0].consecutive_failures, 1);
    assert_eq!(a_health[0].cooldown_until, expected_cooldown);
    assert!(a_health[2].healthy);
    assert_eq!(a_health[2].consecutive_failures, 0);

    // Pre-reload in-flight path_id on cand_a1 still updates cand_a1's health (proving UID stayed).
    failover.report_outcome(p_a1_inflight.id, PathOutcome::MtuChanged { mtu: 1380 });
    assert_eq!(
        failover
            .candidate_health(peer_a, None, Plane::Stream)
            .unwrap()[1]
            .last_mtu,
        Some(1380)
    );

    // Pre-reload in-flight HopRejected on REMOVED route peer_b MUST still apply hop_penalties!
    failover.report_outcome(
        p_b0_inflight.id,
        PathOutcome::Failed(CoreError::hop_rejected(0, CoreError::Busy)),
    );
    let hh = failover.hop_health(&hop_shared).unwrap();
    assert_eq!(hh.consecutive_failures, 1);
    assert!(hh.cooldown_until.is_some());

    // Another active route (peer_c) traversing hop_shared immediately skips c0-via-hop for c1-clean!
    let p_c = tr
        .spawner
        .try_block_on(failover.resolve_path(peer_c, "ep", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(p_c.first_channel, "c1-clean");
}

#[test]
fn latency_passive_ewma_hysteresis_min_dwell_and_bias() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA1; 32]);

    let p_split = ExplicitPath::direct(0, "la-v6-split", b"a".to_vec());
    let p_stream = ExplicitPath::direct(0, "la-v6-stream", b"b".to_vec());
    let p_hk = ExplicitPath::direct(0, "hk-split", b"c".to_vec());

    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p_split.clone()),
                RouteCandidate::new(p_stream.clone()),
                RouteCandidate::new(p_hk.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            ewma_alpha_permille: 500,
            rttvar_weight_permille: 0,
            hysteresis_abs: Duration::from_millis(20),
            hysteresis_rel_permille: 150,
            min_dwell: Duration::from_secs(30),
            sample_max_age: Duration::from_secs(180),
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();
    assert!(latency.set_candidate_bias(peer, None, Plane::Stream, &p_split, -15));
    assert!(latency.set_candidate_bias(peer, None, Plane::Stream, &p_hk, -15));

    // 1. Initial unmeasured selection follows static order (la-v6-split).
    let d1 = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d1.first_channel, "la-v6-split");

    // Passive setup completes after 200ms -> EWMA=200ms, bias=-15ms => effective score=185ms.
    tr.clock.advance(Duration::from_millis(200));
    latency.report_outcome(d1.id, PathOutcome::Established { mtu: 1400 });

    // 2. Probing la-v6-stream at 190ms (bias 0 -> score 190ms) keeps la-v6-split (185ms) active.
    let u_stream = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_stream,
        Duration::from_millis(190),
    );
    assert!(!u_stream.switched);
    assert_eq!(u_stream.active_carrier.as_deref(), Some("la-v6-split"));

    // 3. Initial probe finds hk-split at 130ms (bias -15ms -> score 115ms, 37.8% faster than 185ms).
    // First deliberate switch succeeds immediately without waiting min_dwell.
    let u_hk = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_hk,
        Duration::from_millis(130),
    );
    assert!(u_hk.switched);
    assert!(!u_hk.severe_degradation);
    assert_eq!(u_hk.previous_carrier.as_deref(), Some("la-v6-split"));
    assert_eq!(u_hk.active_carrier.as_deref(), Some("hk-split"));

    // Next resolve_path MUST return hk-split (inner StaticPathTable index 0 must NOT override!).
    let d2 = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d2.first_channel, "hk-split");
    tr.clock.advance(Duration::from_millis(130));
    latency.report_outcome(d2.id, PathOutcome::Established { mtu: 1400 });

    // 4. Within min_dwell (10s < 30s), even a much faster challenger must NOT cause flapping.
    tr.clock.advance(Duration::from_secs(10));
    let u_blocked_dwell = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_split,
        Duration::from_millis(60), // EWMA blends 200/60 -> 130ms, score 115ms
    );
    assert!(!u_blocked_dwell.switched);
    let u_blocked_dwell2 = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_split,
        Duration::from_millis(50), // EWMA blends 130/50 -> 90ms, score 75ms (much faster!)
    );
    assert!(!u_blocked_dwell2.switched);
    assert_eq!(u_blocked_dwell2.active_carrier.as_deref(), Some("hk-split"));

    // 5. After min_dwell passes (total +31s since switch), hysteresis is enforced cleanly:
    // First nudge la-v6-split to ~120ms (score 105ms vs hk-split 115ms -> diff 10ms < 20ms abs).
    tr.clock.advance(Duration::from_secs(21));
    let u_small_diff = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_split,
        Duration::from_millis(150), // EWMA blends 90/150 -> 120ms, score 105ms
    );
    assert!(!u_small_diff.switched);

    // Now drop la-v6-split so score beats hk-split by >=20ms AND >=15% (e.g. score 90ms vs 115ms).
    let u_switch_back = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_split,
        Duration::from_millis(90), // EWMA blends 120/90 -> 105ms, score 90ms (diff 25ms, 21.7%)
    );
    assert!(u_switch_back.switched);
    assert_eq!(u_switch_back.active_carrier.as_deref(), Some("la-v6-split"));

    let snaps = latency.snapshot();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].switches_total, 2);
    assert_eq!(snaps[0].active_index, Some(0));
    assert_eq!(snaps[0].candidates[0].passive_samples, 1);
    assert_eq!(snaps[0].candidates[0].probe_samples, 4);
}

#[test]
fn latency_failover_bypasses_dwell_flags_severe_degradation_and_recovers() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA2; 32]);
    let peer_other = PublicKey::from_bytes([0xA3; 32]);
    let shared_hop = HopSpec::new(PublicKey::from_bytes([0x55; 32]), "transit/la");

    let p0 = ExplicitPath::direct(0, "la-v6-split", b"0".to_vec());
    let p1 = ExplicitPath::direct(0, "hk-split", b"1".to_vec()).with_hops(vec![shared_hop.clone()]);
    let p_other_hop =
        ExplicitPath::direct(0, "hk-other", b"2".to_vec()).with_hops(vec![shared_hop]);
    let p_other_direct = ExplicitPath::direct(0, "direct-other", b"3".to_vec());

    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p0.clone()),
                RouteCandidate::new(p1.clone()),
            ],
        )
        .unwrap();
    table
        .set_candidates(
            peer_other,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p_other_hop),
                RouteCandidate::new(p_other_direct),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            failover: FailoverConfig {
                initial_cooldown: Duration::from_secs(5),
                max_cooldown: Duration::from_secs(30),
                ..FailoverConfig::default()
            },
            ewma_alpha_permille: 1000, // immediate update for deterministic threshold check
            min_dwell: Duration::from_secs(60),
            severe_degradation_abs: Duration::from_millis(150),
            severe_degradation_ratio_permille: 2000,
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    // Establish initial winner p0 at 150ms and backup p1 at 160ms.
    let d0 = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d0.first_channel, "la-v6-split");
    tr.clock.advance(Duration::from_millis(150));
    latency.report_outcome(d0.id, PathOutcome::Established { mtu: 1400 });
    latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(160));

    // DestinationApp failure must NOT penalize p0 or put it in cooldown.
    let u_app = latency.record_probe_failure(
        peer,
        None,
        Plane::Stream,
        &p0,
        &CoreError::TargetRefused,
    );
    assert!(!u_app.switched);
    assert!(!u_app.severe_degradation);

    // PathFailure on active p0 immediately fails over to p1 (bypassing 60s min_dwell) and flags severe!
    let u_fail =
        latency.record_probe_failure(peer, None, Plane::Stream, &p0, &CoreError::Timeout);
    assert!(u_fail.switched);
    assert!(u_fail.severe_degradation);
    assert_eq!(u_fail.active_carrier.as_deref(), Some("hk-split"));
    assert_eq!(latency.severe_degradations_total(peer, None, Plane::Stream), 1);

    // HopRejected on p1 cools down shared_hop across peer_other too!
    let u_hop = latency.record_probe_failure(
        peer,
        None,
        Plane::Stream,
        &p1,
        &CoreError::hop_rejected(0, CoreError::Busy),
    );
    assert!(u_hop.severe_degradation || !u_hop.switched); // both p0 and p1 are now cooling!

    // peer_other immediately skips p_other_hop due to cross-route hop penalty.
    let d_other = tr
        .spawner
        .try_block_on(latency.resolve_path(peer_other, "svc", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d_other.first_channel, "direct-other");

    // All-in-cooldown on peer still returns earliest-expiry candidate (p0) rather than NoPath.
    let d_probe = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d_probe.first_channel, "la-v6-split");

    // Advance past cooldown & dwell: p0 recovers first at 150ms while p1 still carries its
    // failure penalty (660ms), so p0 immediately reclaims active status (severe_degradations -> 2).
    tr.clock.advance(Duration::from_secs(70));
    let u_p0_rec =
        latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(150));
    assert!(u_p0_rec.switched);
    assert_eq!(u_p0_rec.active_carrier.as_deref(), Some("la-v6-split"));
    latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(160));
    let d_recover = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
        .unwrap()
        .unwrap();
    assert_eq!(d_recover.first_channel, "la-v6-split");

    // Advance past min_dwell, keep p1 fresh at 160ms, and severely degrade active p0 to 400ms
    // (400 - 160 = 240ms >= 150ms, 400 / 160 = 2.5x >= 2.0x) -> switches to hk-split + severe!
    tr.clock.advance(Duration::from_secs(70));
    latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(160));
    let u_severe =
        latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(400));
    assert!(u_severe.switched);
    assert!(u_severe.severe_degradation);
    assert_eq!(u_severe.active_carrier.as_deref(), Some("hk-split"));
    assert_eq!(latency.severe_degradations_total(peer, None, Plane::Stream), 3);
}

#[test]
fn latency_staleness_mark_all_stale_and_probe_targets() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA4; 32]);

    let p0 = ExplicitPath::direct(0, "c0", b"0".to_vec());
    let p1 = ExplicitPath::direct(0, "c1", b"1".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p0.clone()),
                RouteCandidate::new(p1.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            ewma_alpha_permille: 300,
            min_dwell: Duration::from_secs(60),
            sample_max_age: Duration::from_secs(120),
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    // Elect c0 via passive dial at 100ms, probe c1 at 300ms.
    let d0 = tr
        .spawner
        .try_block_on(latency.resolve_path(peer, "ep", Plane::Stream))
        .unwrap()
        .unwrap();
    tr.clock.advance(Duration::from_millis(100));
    latency.report_outcome(d0.id, PathOutcome::Established { mtu: 1400 });
    latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(300));

    // Active c0 is fresh (<20s) -> probe_targets skips active c0, probes backup c1.
    tr.clock.advance(Duration::from_secs(10));
    let targets = latency.probe_targets(peer, None, Plane::Stream, Duration::from_secs(20));
    assert_eq!(targets.len(), 2);
    assert!(targets[0].is_active);
    assert!(!targets[0].needs_probe);
    assert_eq!(targets[0].path.id, 0);
    assert!(!targets[1].is_active);
    assert!(targets[1].needs_probe);

    // Simulate laptop wake-up: mark_all_stale clears dwell lock and forces EWMA reset on next sample.
    latency.mark_all_stale();
    let targets_wake = latency.probe_targets(peer, None, Plane::Stream, Duration::from_secs(20));
    assert!(targets_wake[0].needs_probe);
    assert!(targets_wake[1].needs_probe);

    // Post-wake probes: c0 is now 400ms (reset directly to 400ms, NOT blended with 100ms!),
    // c1 is now 120ms (reset directly to 120ms) -> switches immediately without waiting 60s dwell!
    latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(400));
    let u_wake =
        latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(120));
    assert!(u_wake.switched);
    assert_eq!(u_wake.active_carrier.as_deref(), Some("c1"));

    let snap = &latency.snapshot()[0];
    assert_eq!(snap.candidates[0].ewma_us, Some(400_000));
    assert_eq!(snap.candidates[1].ewma_us, Some(120_000));
}

#[test]
fn latency_min_mtu_and_resolve_candidates_ordering() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA5; 32]);

    let p_low = ExplicitPath::direct(0, "low-mtu", b"0".to_vec());
    let p_slow = ExplicitPath::direct(0, "high-slow", b"1".to_vec());
    let p_fast = ExplicitPath::direct(0, "high-fast", b"2".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Datagram,
            vec![
                RouteCandidate::new(p_low.clone()).with_max_mtu(1200),
                RouteCandidate::new(p_slow.clone()).with_max_mtu(1450),
                RouteCandidate::new(p_fast.clone()).with_max_mtu(1450),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::new(Arc::clone(&table), Arc::clone(&tr.runtime.clock));
    latency.sync_from_static_table(&table).unwrap();
    latency.record_probe_success(peer, None, Plane::Datagram, &p_low, Duration::from_millis(20));
    latency.record_probe_success(peer, None, Plane::Datagram, &p_slow, Duration::from_millis(250));
    latency.record_probe_success(peer, None, Plane::Datagram, &p_fast, Duration::from_millis(80));

    // Requesting min_mtu=1400 strictly excludes low-mtu (1200) and orders high-fast before high-slow.
    let cands = latency
        .resolve_candidates(peer, "egress/udp", Plane::Datagram, 1400)
        .unwrap();
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].first_channel, "high-fast");
    assert_eq!(cands[1].first_channel, "high-slow");
}

#[test]
fn latency_probation_requires_consecutive_clean_successes_before_preempting_healthy_winner() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA6; 32]);

    let p_fast = ExplicitPath::direct(0, "la-stream", b"0".to_vec());
    let p_steady = ExplicitPath::direct(0, "la-v6-stream", b"1".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p_fast.clone()),
                RouteCandidate::new(p_steady.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            failover: FailoverConfig {
                initial_cooldown: Duration::from_secs(5),
                max_cooldown: Duration::from_secs(30),
                ..FailoverConfig::default()
            },
            min_dwell: Duration::from_secs(10),
            recovery_successes: 3,
            loss_penalty: Duration::from_millis(500),
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    // Establish baseline: fast=200ms (2 samples so min_rtt & spike detection are active), steady=400ms.
    latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(200));
    latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(200));
    latency.record_probe_success(peer, None, Plane::Stream, &p_steady, Duration::from_millis(400));

    // Active fast path fails -> immediate failover to steady backup, fast enters probation.
    let u_fail =
        latency.record_probe_failure(peer, None, Plane::Stream, &p_fast, &CoreError::Timeout);
    assert!(u_fail.switched);
    assert!(u_fail.severe_degradation);
    assert_eq!(u_fail.active_carrier.as_deref(), Some("la-v6-stream"));

    // Advance past cooldown and min_dwell.
    tr.clock.advance(Duration::from_secs(20));

    // 1st clean probe on fast path must NOT immediately preempt healthy steady winner!
    let u1 =
        latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(200));
    assert!(!u1.switched);
    assert_eq!(u1.active_carrier.as_deref(), Some("la-v6-stream"));
    let snap1 = &latency.snapshot()[0].candidates[0];
    assert!(snap1.healthy);
    assert!(snap1.in_probation);
    assert_eq!(snap1.consecutive_successes, 1);

    // ProbeTarget exposes probation state so the prober can schedule confirmation probes.
    let targets = latency.probe_targets(peer, None, Plane::Stream, Duration::from_secs(60));
    assert!(targets[0].healthy);
    assert!(targets[0].in_probation);

    // 2nd clean probe still stays in probation (< 3).
    tr.clock.advance(Duration::from_secs(20));
    let u2 =
        latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(200));
    assert!(!u2.switched);
    assert!(latency.snapshot()[0].candidates[0].in_probation);
    assert_eq!(latency.snapshot()[0].candidates[0].consecutive_successes, 2);

    // A retransmission-spiky probe (500ms vs 200ms baseline) must NOT clear probation!
    tr.clock.advance(Duration::from_secs(20));
    let u_spike =
        latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(500));
    assert!(!u_spike.switched);
    let snap_spike = &latency.snapshot()[0].candidates[0];
    assert!(snap_spike.in_probation);
    assert_eq!(snap_spike.consecutive_successes, 2);
    assert_eq!(snap_spike.rtt_spikes, 1);

    // 3rd clean probe clears probation; because of the recent 500ms spike, jitter + soft-loss
    // still keep the score close to steady until a couple more clean probes settle it down.
    tr.clock.advance(Duration::from_secs(20));
    latency.record_probe_success(peer, None, Plane::Stream, &p_steady, Duration::from_millis(400));
    let u3 =
        latency.record_probe_success(peer, None, Plane::Stream, &p_fast, Duration::from_millis(200));
    assert!(!latency.snapshot()[0].candidates[0].in_probation);
    assert_eq!(latency.snapshot()[0].candidates[0].consecutive_successes, 3);
    let mut reclaimed = u3.switched;
    for _ in 0..3 {
        if reclaimed {
            break;
        }
        tr.clock.advance(Duration::from_secs(20));
        latency.record_probe_success(peer, None, Plane::Stream, &p_steady, Duration::from_millis(400));
        let u = latency.record_probe_success(
            peer,
            None,
            Plane::Stream,
            &p_fast,
            Duration::from_millis(200),
        );
        if u.switched {
            assert_eq!(u.active_carrier.as_deref(), Some("la-stream"));
            reclaimed = true;
        }
    }
    assert!(reclaimed, "fast path should reclaim active once probation exits and jitter settles");

    // Emergency bypass: if both paths fail (leaving unhealthy p_steady as active), a single clean
    // recovery on p_fast takes over immediately even while p_fast is still in probation.
    latency.record_probe_failure(peer, None, Plane::Stream, &p_fast, &CoreError::Timeout);
    latency.record_probe_failure(peer, None, Plane::Stream, &p_steady, &CoreError::Timeout);
    assert_eq!(latency.snapshot()[0].active_index, Some(1));
    tr.clock.advance(Duration::from_secs(20));
    let u_emerg = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_fast,
        Duration::from_millis(200),
    );
    assert!(u_emerg.switched);
    assert!(u_emerg.severe_degradation);
    assert_eq!(u_emerg.active_carrier.as_deref(), Some("la-stream"));
    assert!(latency.snapshot()[0].candidates[0].in_probation);
}

#[test]
fn latency_loss_ewma_penalizes_flaky_fast_path_with_coalescing_and_time_decay() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA7; 32]);

    let p_flaky = ExplicitPath::direct(0, "la-split", b"0".to_vec());
    let p_steady = ExplicitPath::direct(0, "la-v6-stream", b"1".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p_flaky.clone()),
                RouteCandidate::new(p_steady.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            failover: FailoverConfig {
                initial_cooldown: Duration::from_secs(2),
                max_cooldown: Duration::from_secs(10),
                ..FailoverConfig::default()
            },
            min_dwell: Duration::from_secs(10),
            loss_alpha_permille: 200,
            loss_penalty: Duration::from_secs(5),
            loss_decay_half_life: Duration::from_secs(100),
            loss_coalesce_window: Duration::from_secs(2),
            recovery_successes: 2,
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    latency.record_probe_success(peer, None, Plane::Stream, &p_flaky, Duration::from_millis(300));
    latency.record_probe_success(peer, None, Plane::Stream, &p_steady, Duration::from_millis(520));

    // Flaky path suffers 3 probe failures -> loss_rate_ppm rises sharply (~48.8%).
    for _ in 0..3 {
        latency.record_probe_failure(peer, None, Plane::Stream, &p_flaky, &CoreError::Timeout);
        tr.clock.advance(Duration::from_secs(12));
    }
    let loss_after_fails = latency.snapshot()[0].candidates[0].loss_rate_ppm;
    assert!(loss_after_fails > 350_000, "loss_after_fails={loss_after_fails}");

    // Even after 2 clean probes exit probation, residual loss penalty keeps steady backup active!
    latency.record_probe_success(peer, None, Plane::Stream, &p_flaky, Duration::from_millis(300));
    tr.clock.advance(Duration::from_secs(5));
    let u_exit_prob = latency.record_probe_success(
        peer,
        None,
        Plane::Stream,
        &p_flaky,
        Duration::from_millis(300),
    );
    let flaky_snap = &latency.snapshot()[0].candidates[0];
    assert!(!flaky_snap.in_probation);
    assert!(!u_exit_prob.switched, "high residual loss must prevent rushing back");
    assert!(flaky_snap.effective_score_us.unwrap() > 520_000);

    // Passive burst coalescing: 8 simultaneous failures on p_steady within 100ms only count once
    // toward loss_ewma_ppm (~20%), not 8 times (~83%).
    let mut ids = Vec::new();
    for _ in 0..8 {
        let d = tr
            .spawner
            .try_block_on(latency.resolve_path(peer, "egress/tcp", Plane::Stream))
            .unwrap()
            .unwrap();
        if d.first_channel == "la-v6-stream" {
            ids.push(d.id);
        }
    }
    assert_eq!(ids.len(), 8);
    tr.clock.advance(Duration::from_millis(50));
    for id in ids {
        latency.report_outcome(id, PathOutcome::Failed(CoreError::Timeout));
    }
    let steady_snap = &latency.snapshot()[0].candidates[1];
    assert_eq!(steady_snap.passive_failures, 8);
    assert!(
        steady_snap.loss_rate_ppm <= 210_000,
        "burst failures must coalesce, got {}",
        steady_snap.loss_rate_ppm
    );

    // Time-based half-life decay: advancing by 100s halves p_flaky's loss rate.
    let before_decay = latency.snapshot()[0].candidates[0].loss_rate_ppm;
    tr.clock.advance(Duration::from_secs(100));
    let after_decay = latency.snapshot()[0].candidates[0].loss_rate_ppm;
    let ratio = (u64::from(after_decay) * 100) / u64::from(before_decay.max(1));
    assert!(
        (48..=52).contains(&ratio),
        "expected ~50% decay over 1 half-life, got {ratio}% ({before_decay} -> {after_decay})"
    );
}

#[test]
fn latency_jitter_and_retransmission_spikes_detect_implicit_packet_loss() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA8; 32]);

    let p_spiky = ExplicitPath::direct(0, "la-stream", b"0".to_vec());
    let p_clean = ExplicitPath::direct(0, "la-v6-stream", b"1".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p_spiky.clone()),
                RouteCandidate::new(p_clean.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            ewma_alpha_permille: 120,
            ewma_worsen_alpha_permille: 350,
            rttvar_alpha_permille: 250,
            rttvar_weight_permille: 1_000,
            min_dwell: Duration::from_secs(10),
            sample_max_age: Duration::from_secs(600),
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    // Establish clean baselines: spiky=250ms (active), clean=480ms.
    for _ in 0..3 {
        latency.record_probe_success(peer, None, Plane::Stream, &p_spiky, Duration::from_millis(250));
        latency.record_probe_success(peer, None, Plane::Stream, &p_clean, Duration::from_millis(480));
        tr.clock.advance(Duration::from_secs(5));
    }
    assert_eq!(latency.snapshot()[0].active_index, Some(0));

    // Now p_spiky experiences TCP retransmission spikes (0 hard failures!), while p_clean stays steady.
    let mut switched_to_clean = false;
    for rtt_ms in [650u64, 270, 720, 260, 680] {
        tr.clock.advance(Duration::from_secs(15));
        latency.record_probe_success(peer, None, Plane::Stream, &p_clean, Duration::from_millis(480));
        let u = latency.record_probe_success(
            peer,
            None,
            Plane::Stream,
            &p_spiky,
            Duration::from_millis(rtt_ms),
        );
        if u.switched && u.active_carrier.as_deref() == Some("la-v6-stream") {
            switched_to_clean = true;
        }
    }

    let snap = &latency.snapshot()[0];
    let spiky = &snap.candidates[0];
    let clean = &snap.candidates[1];
    assert_eq!(spiky.probe_failures, 0);
    assert_eq!(spiky.rtt_spikes, 3);
    assert!(spiky.rttvar_us.unwrap() > 100_000);
    assert!(spiky.loss_rate_ppm > 50_000);
    assert_eq!(clean.rtt_spikes, 0);
    assert_eq!(clean.loss_rate_ppm, 0);
    assert!(switched_to_clean, "router should proactively leave spiky TCP path");
    assert_eq!(snap.active_index, Some(1));
}

#[test]
fn latency_dead_peer_penalty_capped_and_no_dead_to_dead_flapping() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xA9; 32]);

    let p0 = ExplicitPath::direct(0, "la-stream", b"0".to_vec());
    let p1 = ExplicitPath::direct(0, "hk-stream", b"1".to_vec());
    let p2 = ExplicitPath::direct(0, "la-split", b"2".to_vec());
    table
        .set_candidates(
            peer,
            None,
            Plane::Stream,
            vec![
                RouteCandidate::new(p0.clone()),
                RouteCandidate::new(p1.clone()),
                RouteCandidate::new(p2.clone()),
            ],
        )
        .unwrap();

    let latency = LatencyPathSource::with_config(
        Arc::clone(&table),
        Arc::clone(&tr.runtime.clock),
        LatencyConfig {
            failover: FailoverConfig {
                initial_cooldown: Duration::from_secs(5),
                max_cooldown: Duration::from_secs(30),
                ..FailoverConfig::default()
            },
            failure_penalty: Duration::from_millis(500),
            max_failure_penalty_count: 4,
            loss_penalty: Duration::from_secs(5),
            ..LatencyConfig::default()
        },
    );
    latency.sync_from_static_table(&table).unwrap();

    // All 3 paths start alive.
    latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(600));
    latency.record_probe_success(peer, None, Plane::Stream, &p1, Duration::from_millis(900));
    latency.record_probe_success(peer, None, Plane::Stream, &p2, Duration::from_millis(650));

    // Peer dies completely: 50 staggered probe sweeps spaced 240s apart (well past 30s max_cooldown).
    for _ in 0..50 {
        tr.clock.advance(Duration::from_secs(240));
        for p in [&p0, &p1, &p2] {
            latency.record_probe_failure(peer, None, Plane::Stream, p, &CoreError::Timeout);
            tr.clock.advance(Duration::from_secs(1));
        }
    }

    let snap = &latency.snapshot()[0];
    // At most 2 initial outage switches (p0 -> p2 -> p1) before all 3 are dead; NEVER 100+ flaps!
    assert!(
        snap.switches_total <= 2,
        "expected <= 2 switches during dead-peer outage, got {}",
        snap.switches_total
    );
    assert!(
        snap.severe_degradations_total <= 2,
        "expected <= 2 severe degradations during dead-peer outage, got {}",
        snap.severe_degradations_total
    );
    for c in &snap.candidates {
        assert_eq!(c.consecutive_failures, 50);
        // Score must remain strictly capped (< 10s), NOT 50 * 500ms = 25s+ or 350s!
        let score_ms = c.effective_score_us.unwrap() / 1_000;
        assert!(score_ms < 10_000, "score must stay capped, got {score_ms}ms");
    }

    // When peer comes back on p0, it immediately recovers active status (severe=true to flush pool).
    tr.clock.advance(Duration::from_secs(60));
    let u_rec =
        latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(600));
    if snap.active_index != Some(0) {
        assert!(u_rec.switched);
        assert!(u_rec.severe_degradation);
    }
    assert_eq!(latency.snapshot()[0].active_index, Some(0));
    assert!(latency.snapshot()[0].candidates[0].healthy);
}

#[test]
fn latency_mark_all_stale_resets_pre_roam_loss_jitter_and_probation() {
    let tr = TestRuntime::new();
    let table = Arc::new(StaticPathTable::new());
    let peer = PublicKey::from_bytes([0xAA; 32]);

    let p0 = ExplicitPath::direct(0, "c0", b"0".to_vec());
    table
        .set_candidates(peer, None, Plane::Stream, vec![RouteCandidate::new(p0.clone())])
        .unwrap();

    let latency = LatencyPathSource::new(Arc::clone(&table), Arc::clone(&tr.runtime.clock));
    latency.sync_from_static_table(&table).unwrap();

    latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(100));
    latency.record_probe_success(peer, None, Plane::Stream, &p0, Duration::from_millis(300));
    latency.record_probe_failure(peer, None, Plane::Stream, &p0, &CoreError::Timeout);
    let before = &latency.snapshot()[0].candidates[0];
    assert!(before.in_probation);
    assert!(before.loss_rate_ppm > 0);
    assert!(before.rttvar_us.unwrap() > 0);

    latency.mark_all_stale();
    let after = &latency.snapshot()[0].candidates[0];
    assert!(!after.in_probation);
    assert_eq!(after.loss_rate_ppm, 0);
    assert_eq!(after.rttvar_us, Some(0));
    assert_eq!(after.min_rtt_us, None);
    assert!(after.stale);
}
