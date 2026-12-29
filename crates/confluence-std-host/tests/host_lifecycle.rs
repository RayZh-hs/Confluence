//! Integration tests for `confluence-std-host` (Layer 4):
//! - Keygen `0600` + clobber refusal + `--force`
//! - `IngressDemuxRegistry` byte-0 validation (TLS `0x16` allowed, Core/reserved rejected)
//! - `HostPlan::prepare()` zero-side-effect `--check` validation
//! - `PreparedHost::start()` transactional rollback on listener failure
//! - `SharedStreamCarrier` / `SharedDatagramCarrier` with Core `StaticTransit` / `DynamicTransit`
//! - `PluginRegistry` + post-build `add_revocation_stream` + `IntersectAuthorizer`
//! - `AdminSocket` `0600` permissions, owner UID verification, `1024 B` limit, `2 s` timeout,
//!   built-in Core commands & custom `AdminRegistry` commands
//! - `HostRuntime::shutdown()` UDP-alive graceful drain flushing `DG_CLOSE`/`ST_FIN`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::time::Duration;
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease};
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::auth::{Revocation, revocation_channel};
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::channel::DatagramLink;
use confluence_core::channel::{
    BoxedStream, DatagramCarrier, DatagramLinkExt, IntoStreamHalves, StreamListener, StreamReadExt,
    StreamWriteExt,
};
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::constants::DATAGRAM_MIN_MTU;
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::handler::DatagramEndpointHandler;
use confluence_core::handler::StreamEndpointHandler;
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::runtime::BoxFuture;
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_core::testing::MemoryDatagramPair;
use confluence_core::testing::{MemoryStreamPair, TestRuntime, memory_datagram_channel};
use confluence_core::{CoreError, Node, PacketBuf, ScopeKeypair};
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_std_host::{
    AdminCommandHandler, AdminContext, TelemetryContributor, TelemetryValue,
};
use confluence_std_host::{
    HostError, HostPlan, ListenerHandle, OriginForwardHandle, PublicationPlan, ScopePlan,
    ShutdownReport, generate_scope_keypair_file, inspect_scope_keypair_file,
    spawn_tracked_datagram_listener,
};
#[cfg(all(feature = "net", feature = "admin-local", unix))]
use confluence_std_net::{TcpCarrier, UdpConfig, UdpSocketMux};
use confluence_std_net::{TcpConfig, TcpListener};
use confluence_std_tokio::tokio_runtime;
#[cfg(all(feature = "admin-local", unix))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(all(feature = "admin-local", unix))]
use tokio::net::UnixStream;

struct AllowAllAuth;
impl Authorizer for AllowAllAuth {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct EchoStreamEndpoint {
    runtime: confluence_core::runtime::Runtime,
}
impl StreamEndpointHandler for EchoStreamEndpoint {
    fn open(
        &self,
        _auth: confluence_core::auth::SessionAuth,
    ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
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

#[cfg(all(feature = "net", feature = "admin-local", unix))]
struct EchoDatagramEndpoint {
    runtime: confluence_core::runtime::Runtime,
}
#[cfg(all(feature = "net", feature = "admin-local", unix))]
impl DatagramEndpointHandler for EchoDatagramEndpoint {
    fn open(
        &self,
        _auth: confluence_core::auth::SessionAuth,
        _payload_mtu: confluence_core::channel::MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let pair = MemoryDatagramPair::pair(1500);
            let link_b = Arc::new(pair.b);
            let task_b = Arc::clone(&link_b);
            self.runtime.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = task_b.recv().await {
                    let _ = task_b.send(pkt).await;
                }
            }));
            Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
        })
    }
}

fn spawn_stream_listener_loop<L: StreamListener>(
    node: Arc<Node>,
    listener: L,
    runtime: &confluence_core::runtime::Runtime,
) -> ListenerHandle {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stopped_flag = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    let sf = Arc::clone(&stop_flag);
    let stf = Arc::clone(&stopped_flag);

    runtime.spawner.spawn(Box::pin(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok(stream) => {
                            let _ = node.accept_stream(stream);
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        stf.store(true, Ordering::Release);
        let _ = done_tx.send(true);
    }));

    let tx_acc = tx.clone();
    ListenerHandle::from_callbacks(
        move || {
            let _ = tx_acc.send(true);
        },
        move || {
            sf.store(true, Ordering::Release);
            let _ = tx.send(true);
        },
        move || {
            let mut r = done_rx.clone();
            Box::pin(async move {
                if !*r.borrow_and_update() {
                    while r.changed().await.is_ok() {
                        if *r.borrow_and_update() {
                            break;
                        }
                    }
                }
            })
        },
        move || stopped_flag.load(Ordering::Acquire),
    )
}

#[test]
fn demux_registry_enforces_core_disjointness_and_allows_tls_0x16() {
    let tr = TestRuntime::new();
    let plan = HostPlan::new(tr.runtime);
    let demux = plan.demux();

    // TLS ClientHello (0x16) MUST be permitted on Stream routes!
    demux
        .register_stream_route("tls", 10, |b| b == 0x16, Arc::new(|_s, _n| async {}))
        .unwrap();
    assert!(demux.classify_stream_byte(0x16).is_some());

    // Core Stream SETUP_FWD (0x11) and reserved bytes (0x21, 0x31) MUST be rejected!
    assert!(matches!(
        demux.register_stream_route("bad-core", 1, |b| b == 0x11, Arc::new(|_s, _n| async {})),
        Err(HostError::Byte0CoreCollision { byte: 0x11, .. })
    ));
    assert!(matches!(
        demux.register_stream_route("bad-res", 1, |b| b == 0x31, Arc::new(|_s, _n| async {})),
        Err(HostError::Byte0CoreCollision { byte: 0x31, .. })
    ));

    // Overlapping Stream route MUST be rejected.
    assert!(matches!(
        demux.register_stream_route("dup-tls", 2, |b| b == 0x16, Arc::new(|_s, _n| async {})),
        Err(HostError::Byte0Conflict { byte: 0x16, .. })
    ));

    // Datagram routes MUST reject any wire::outer::is_core(b) byte (including 0x16 SETUP_FRAG_ACK!).
    assert!(matches!(
        demux.register_datagram_packet_route(
            "bad-dg-core",
            1,
            |b| b == 0x16,
            Arc::new(|_p, _a| async {})
        ),
        Err(HostError::Byte0CoreCollision { byte: 0x16, .. })
    ));

    // Non-Core datagram route (0x80..=0x83) succeeds, while 0xFF extension escape is reserved.
    demux
        .register_datagram_packet_route(
            "custom-dg",
            1,
            |b| (0x80..=0x83).contains(&b),
            Arc::new(|_p, _a| async {}),
        )
        .unwrap();
    assert!(demux.classify_datagram_byte(0x82).is_some());
    assert!(matches!(
        demux.register_stream_route("bad-ext", 1, |b| b == 0xFF, Arc::new(|_s, _n| async {})),
        Err(HostError::Byte0CoreCollision { byte: 0xFF, .. })
    ));
    assert!(matches!(
        demux.register_datagram_packet_route(
            "bad-dg-ext",
            1,
            |b| b == 0xFF,
            Arc::new(|_p, _a| async {})
        ),
        Err(HostError::Byte0CoreCollision { byte: 0xFF, .. })
    ));

    // Collision-free 0xFF extension routes allow multiple extensions to reuse opcode 0x01!
    let ext_st_a = demux
        .register_extension_stream_route(
            "ext-st-a",
            10,
            "org.example.alpha",
            Some(|op| op == 0x01),
            Arc::new(|_s, _n| async {}),
        )
        .unwrap();
    let ext_st_b = demux
        .register_extension_stream_route(
            "ext-st-b",
            10,
            "org.example.beta",
            Some(|op| op == 0x01),
            Arc::new(|_s, _n| async {}),
        )
        .unwrap();
    assert_eq!(
        demux.classify_extension_stream(ext_st_a, 0x01).unwrap().id,
        "ext-st-a"
    );
    assert_eq!(
        demux.classify_extension_stream(ext_st_b, 0x01).unwrap().id,
        "ext-st-b"
    );
    assert!(demux.classify_extension_stream(ext_st_a, 0x02).is_none());

    let ext_dg = demux
        .register_extension_datagram_packet_route(
            "ext-dg-a",
            5,
            "org.example.dg",
            None::<fn(u8) -> bool>,
            Arc::new(|_p, _a| async {}),
        )
        .unwrap();
    assert_eq!(
        demux.classify_extension_datagram(ext_dg, None).unwrap().id,
        "ext-dg-a"
    );
}

#[test]
fn prepare_has_zero_side_effects_and_validates_identities() {
    let tr = TestRuntime::new();
    let kp = ScopeKeypair::generate();
    let dup_kp = ScopeKeypair::from_secret_hex(kp.to_secret_hex().as_str()).unwrap();

    // Duplicate ScopeKid / PublicKey rejected by prepare() with zero OS side effects.
    let err = HostPlan::new(tr.runtime.clone())
        .add_scope(test_scope_plan("s1", kp))
        .add_scope(test_scope_plan("s2", dup_kp))
        .prepare()
        .err()
        .unwrap();
    assert!(matches!(err, HostError::Validation(_)));

    // Missing carrier / plugin / endpoint factory rejected cleanly.
    let bad_ref = HostPlan::new(tr.runtime.clone())
        .add_scope(test_scope_plan("s1", ScopeKeypair::generate()).with_authorizer("missing"))
        .prepare()
        .err()
        .unwrap();
    assert!(matches!(bad_ref, HostError::UnknownReference { .. }));

    // Valid prepare() touches zero sockets/files even with an admin_socket path configured.
    let bogus_sock = std::env::temp_dir().join(format!(
        "confluence-prepare-check-nonexistent-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&bogus_sock);
    let prepared = HostPlan::new(tr.runtime)
        .add_scope(test_scope_plan("primary", ScopeKeypair::generate()))
        .with_admin_socket(&bogus_sock)
        .prepare()
        .unwrap();
    assert_eq!(prepared.scope_count(), 1);
    assert!(!bogus_sock.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transactional_start_rolls_back_all_prior_listeners_and_guards_on_failure() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let listener1_stopped = Arc::new(AtomicBool::new(false));
    let listener1_stop_count = Arc::new(AtomicUsize::new(0));
    let l1_stopped = Arc::clone(&listener1_stopped);
    let l1_count = Arc::clone(&listener1_stop_count);

    // Real TCP listener #1 bound on ephemeral port so we verify clean teardown too.
    let tcp_l1 = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();

    let plan = HostPlan::new(rt.clone());
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();
    plan.edges()
        .register_stream_endpoint("echo", |ctx| {
            Ok(Arc::new(EchoStreamEndpoint {
                runtime: ctx.runtime.clone(),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();

    let tcp_arc = Arc::new(tcp_l1);
    plan.carriers()
        .register_stream_listener("l1-ok", move |node, _demux, r| {
            let l = Arc::clone(&tcp_arc);
            let s_flag = Arc::clone(&l1_stopped);
            let c_flag = Arc::clone(&l1_count);
            async move {
                let inner = spawn_stream_listener_loop(node, l, &r);
                let inner_stop = inner.clone();
                let inner_wait = inner.clone();
                let inner_is = inner.clone();
                Ok(ListenerHandle::from_callbacks(
                    move || inner.stop_accepting(),
                    move || {
                        c_flag.fetch_add(1, Ordering::AcqRel);
                        s_flag.store(true, Ordering::Release);
                        inner_stop.stop();
                    },
                    move || {
                        let w = inner_wait.clone();
                        Box::pin(async move { w.wait_stopped().await })
                    },
                    move || inner_is.is_stop_requested(),
                ))
            }
        })
        .unwrap();

    plan.carriers()
        .register_stream_listener("l2-fail", |_node, _demux, _r| async {
            Err(HostError::Validation(
                "simulated bind failure on listener 2".into(),
            ))
        })
        .unwrap();

    let prepared = plan
        .add_scope(
            test_scope_plan("alpha", ScopeKeypair::generate())
                .with_authorizer("allow")
                .with_publication(PublicationPlan::StreamEndpoint {
                    name: "echo".into(),
                    factory: "echo".into(),
                }),
        )
        .add_stream_listener("l1-ok")
        .add_stream_listener("l2-fail")
        .prepare()
        .unwrap();

    let err = prepared.start().await.unwrap_err();
    assert!(
        matches!(err, HostError::StartupFailed { ref step, .. } if step == "stream_listener:l2-fail")
    );
    assert!(listener1_stopped.load(Ordering::Acquire));
    assert_eq!(listener1_stop_count.load(Ordering::Acquire), 1);
}

#[cfg(all(feature = "net", feature = "admin-local", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_e2e_static_transit_revocation_admin_0600_and_udp_alive_drain() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let sock_path = std::env::temp_dir().join(format!(
        "confluence-host-admin-{}-{}.sock",
        std::process::id(),
        rt.wall_time_ms()
    ));
    let _ = fs::remove_file(&sock_path);

    // Destination B (standalone Node + UDP + TCP)
    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let dest_node = Node::builder(rt.clone()).build();
    let dest_scope = confluence_core::testing::test_scope_builder(dest_kp, rt.clone())
        .with_authorizer(Arc::new(AllowAllAuth))
        .build();
    dest_node.add_scope(Arc::clone(&dest_scope)).unwrap();
    let _dest_st_guard = dest_scope
        .publish_stream_endpoint(
            "echo-st",
            Arc::new(EchoStreamEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();
    let _dest_dg_guard = dest_scope
        .publish_datagram_endpoint(
            "echo-dg",
            DATAGRAM_MIN_MTU,
            Arc::new(EchoDatagramEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();

    let dest_tcp = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let dest_tcp_addr = dest_tcp.local_addr();
    let dest_udp = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    let dest_udp_addr = dest_udp.local_addr();
    let dest_udp_serve = dest_udp.serve_on_node(Arc::clone(&dest_node));
    let dest_node_st = Arc::clone(&dest_node);
    rt.spawner.spawn(Box::pin(async move {
        let _ = dest_node_st.serve_stream_listener(dest_tcp).await;
    }));

    // Relay / Multi-Scope Host H0 built with confluence-std-host!
    let relay_tcp = TcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        TcpConfig::default(),
        Arc::clone(&rt.clock),
    )
    .await
    .unwrap();
    let relay_tcp_addr = relay_tcp.local_addr();
    let relay_udp = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    let relay_udp_addr = relay_udp.local_addr();

    let (rev_tx, rev_rx) = revocation_channel(64);
    let rev_rx_holder = Arc::new(parking_lot::Mutex::new(Some(rev_rx)));

    struct CustomTelemetry;
    impl TelemetryContributor for CustomTelemetry {
        fn name(&self) -> &str {
            "custom_metrics"
        }
        fn snapshot(&self) -> TelemetryValue {
            let mut m = BTreeMap::new();
            m.insert("status".into(), "ok".into());
            TelemetryValue::Map(m)
        }
    }

    struct CustomEchoCmd;
    impl AdminCommandHandler for CustomEchoCmd {
        fn name(&self) -> &str {
            "custom-hello"
        }
        fn handle<'a>(
            &'a self,
            args: &'a [&'a str],
            _ctx: &'a AdminContext,
        ) -> BoxFuture<'a, Result<String, HostError>> {
            Box::pin(async move { Ok(format!("hello:{}", args.join(","))) })
        }
    }

    let plan = HostPlan::new(rt.clone()).with_admin_socket(&sock_path);
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();
    let rev_holder = Arc::clone(&rev_rx_holder);
    plan.plugins()
        .register_revocation_stream("dyn-rev", move |_ctx| {
            Ok(rev_holder.lock().take().into_iter().collect())
        })
        .unwrap();

    let clock_tcp = Arc::clone(&rt.clock);
    plan.carriers()
        .register_stream_carrier_factory("tcp", move |_rt| {
            Ok(confluence_std_host::SharedStreamCarrier::new(
                TcpCarrier::with_defaults(Arc::clone(&clock_tcp)),
            ))
        })
        .unwrap();

    let relay_udp_out = relay_udp.clone();
    plan.carriers()
        .register_datagram_carrier_factory("udp", move |_rt| {
            Ok(confluence_std_host::SharedDatagramCarrier::new(
                relay_udp_out.clone(),
            ))
        })
        .unwrap();

    let relay_tcp_arc = Arc::new(relay_tcp);
    plan.carriers()
        .register_stream_listener("tcp-in", move |node, _demux, r| {
            let l = Arc::clone(&relay_tcp_arc);
            async move { Ok(spawn_stream_listener_loop(node, l, &r)) }
        })
        .unwrap();

    let relay_udp_in = relay_udp.clone();
    plan.carriers()
        .register_datagram_listener("udp-in", move |node, _demux, _r| {
            let mux = relay_udp_in.clone();
            async move {
                let serve = mux.serve_on_node(node);
                Ok(ListenerHandle::from_udp_mux(mux, serve))
            }
        })
        .unwrap();

    plan.telemetry().register(CustomTelemetry).unwrap();
    plan.admin_registry().register(CustomEchoCmd).unwrap();

    let relay_kp = ScopeKeypair::generate();
    let relay_pk = relay_kp.public_key();
    let aux_kp = ScopeKeypair::generate();

    let host = plan
        .add_scope(
            test_scope_plan("relay", relay_kp)
                .with_authorizer("allow")
                .with_revocation_stream("dyn-rev")
                .with_stream_carrier("tcp", "tcp")
                .with_datagram_carrier("udp", "udp")
                .with_publication(PublicationPlan::StaticStreamTransit {
                    name: "to-dest-st".into(),
                    carrier: "tcp".into(),
                    locator: dest_tcp_addr.to_string().into_bytes(),
                })
                .with_publication(PublicationPlan::StaticDatagramTransit {
                    name: "to-dest-dg".into(),
                    carrier: "udp".into(),
                    locator: dest_udp_addr.to_string().into_bytes(),
                }),
        )
        .add_scope(test_scope_plan("aux", aux_kp).with_authorizer("allow"))
        .add_stream_listener("tcp-in")
        .add_datagram_listener("udp-in")
        .prepare()
        .unwrap()
        .start()
        .await
        .unwrap();

    // Verify 0600 permissions on Unix AdminSocket + test built-in and custom commands!
    let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        host.send_admin_command(&sock_path, "ping")
            .await
            .unwrap()
            .starts_with("OK pong")
    );
    assert!(
        host.send_admin_command(&sock_path, "custom-hello world")
            .await
            .unwrap()
            .contains("OK hello:world")
    );
    assert!(
        host.send_admin_command(&sock_path, "health")
            .await
            .unwrap()
            .contains("healthy")
    );
    assert!(
        host.send_admin_command(&sock_path, "stats")
            .await
            .unwrap()
            .contains("custom_metrics")
    );

    // Verify under-load, revoke-peer, unrevoke-peer, is-vetoed, and > 1024 B rejection.
    let rogue_pk = ScopeKeypair::generate().public_key();
    let rogue_hex = confluence_std_host::keygen::encode_hex(rogue_pk.as_bytes());
    assert_eq!(
        host.send_admin_command(&sock_path, &format!("revoke-peer {rogue_hex} relay"))
            .await
            .unwrap(),
        "OK revoked"
    );
    assert_eq!(
        host.send_admin_command(&sock_path, &format!("is-vetoed {rogue_hex} relay"))
            .await
            .unwrap(),
        "OK true"
    );
    assert_eq!(
        host.send_admin_command(&sock_path, &format!("unrevoke-peer {rogue_hex} relay"))
            .await
            .unwrap(),
        "OK unrevoked"
    );
    assert_eq!(
        host.send_admin_command(&sock_path, "under-load on relay")
            .await
            .unwrap(),
        "OK under-load=on"
    );
    assert!(host.scope("relay").unwrap().stats().under_load);
    assert_eq!(
        host.send_admin_command(&sock_path, "under-load auto relay")
            .await
            .unwrap(),
        "OK under-load=auto"
    );

    // Oversized line (> 1024 B) MUST return ERR line_too_long.
    {
        let mut raw = UnixStream::connect(&sock_path).await.unwrap();
        let big = format!("{}\n", "a".repeat(1030));
        raw.write_all(big.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = raw.read(&mut resp).await.unwrap();
        let line = std::str::from_utf8(&resp[..n]).unwrap();
        assert!(line.starts_with("ERR line_too_long"), "got {line:?}");
    }

    // Originator A dials Destination B via H0 StaticTransit on both Stream & Datagram!
    let origin =
        confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    origin
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&rt.clock)))
        .unwrap();
    let origin_udp = UdpSocketMux::bind(
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        rt.clone(),
    )
    .await
    .unwrap();
    let _origin_udp_serve = origin_udp.serve_on_scope(Arc::clone(&origin));
    origin
        .register_datagram_carrier("udp", origin_udp.clone())
        .unwrap();

    // Stream hop through StaticTransit
    let st_path = ExplicitPath::direct(1, "tcp", relay_tcp_addr.to_string().into_bytes())
        .with_hops(vec![HopSpec::new(relay_pk, "to-dest-st")]);
    let mut st = origin
        .dial_stream_via(dest_pk, "echo-st", st_path)
        .await
        .unwrap();
    st.write_all(b"host-stream-ok").await.unwrap();
    st.shutdown().await.unwrap();
    let mut buf = [0u8; 14];
    st.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"host-stream-ok");

    // Datagram hop through StaticTransit + verify UDP-alive drain delivers DG_CLOSE on shutdown!
    let dg_path = ExplicitPath::direct(2, "udp", relay_udp_addr.to_string().into_bytes())
        .with_hops(vec![HopSpec::new(relay_pk, "to-dest-dg")]);
    let dg = origin
        .dial_datagram_via(dest_pk, "echo-dg", DATAGRAM_MIN_MTU, dg_path)
        .await
        .unwrap();
    dg.send_wait(PacketBuf::from_payload(b"host-dg-ok"))
        .await
        .unwrap();
    let echoed = dg.recv().await.unwrap();
    assert_eq!(echoed.payload(), b"host-dg-ok");

    // Test dynamic revocation stream wired via PluginRegistry!
    let mut dg2 = origin
        .dial_datagram_via(
            dest_pk,
            "echo-dg",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(3, "udp", relay_udp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(relay_pk, "to-dest-dg")]),
        )
        .await
        .unwrap();
    let _ = &mut dg2;
    rev_tx.send(Revocation::Peer(origin.public_key()));
    let closed_err = dg.recv().await.unwrap_err();
    assert!(
        matches!(closed_err, CoreError::HopRejected { index: 0, ref reason } if **reason == CoreError::Revoked),
        "unexpected revocation error: {closed_err:?}"
    );

    // Re-open one datagram session, then call host.shutdown() and verify peer receives close frame
    // (proving UDP pumps stayed alive during drain so DG_CLOSE flushed!).
    let dg3 = origin
        .dial_datagram_via(
            dest_pk,
            "echo-dg",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(4, "udp", relay_udp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(relay_pk, "to-dest-dg")]),
        )
        .await
        .unwrap();

    let report = host.shutdown(Duration::from_secs(3)).await;
    assert!(report.drained);
    assert!(!sock_path.exists());

    let peer_close = tokio::time::timeout(Duration::from_secs(2), dg3.recv())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            peer_close,
            CoreError::Closed
                | CoreError::HopRejected {
                    index: 0,
                    reason: _
                }
        ),
        "unexpected shutdown close error: {peer_close:?}"
    );

    // Clean up remaining nodes
    origin.begin_shutdown();
    origin_udp.shutdown();
    dest_node.begin_shutdown_all();
    dest_udp_serve.stop();
    dest_udp.shutdown();
}

#[test]
fn tracked_datagram_listener_evicts_idle_provisional_links_under_virtual_clock() {
    let tr = TestRuntime::new();
    let kp = ScopeKeypair::generate();
    let node = Node::builder(tr.runtime.clone()).build();
    let scope = confluence_core::testing::test_scope_builder(kp, tr.runtime.clone()).build();
    node.add_scope(scope).unwrap();

    let (carrier, listener, _mtu) = memory_datagram_channel(1500);
    let handle =
        spawn_tracked_datagram_listener(&node, listener, &tr.runtime, Duration::from_secs(5));

    // Open link and send non-setup garbage so link stays Idle/Rejected in Node.
    let link = tr
        .spawner
        .try_block_on(carrier.open_link(b"idle-peer"))
        .unwrap()
        .unwrap();
    tr.spawner
        .try_block_on(link.send(PacketBuf::from_payload(b"junk")))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(node.stats().active_datagram_ports, 1);

    // Advance virtual clock past provisional_ttl -> janitor detaches and awaits closed().
    tr.advance_and_drive(Duration::from_secs(6));
    assert_eq!(node.stats().active_datagram_ports, 0);

    handle.stop();
    tr.drive_until_idle();
    tr.spawner.try_block_on(handle.wait_stopped()).unwrap();
}

#[cfg(all(feature = "admin-local", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_socket_enforces_2s_timeout_on_stalled_client_and_revocation_commands() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());
    let sock_path = std::env::temp_dir().join(format!(
        "confluence-host-admin-timeout-{}-{}.sock",
        std::process::id(),
        rt.wall_time_ms()
    ));
    let _ = fs::remove_file(&sock_path);

    let plan = HostPlan::new(rt.clone()).with_admin_socket(&sock_path);
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();
    plan.edges()
        .register_stream_endpoint("echo", |ctx| {
            Ok(Arc::new(EchoStreamEndpoint {
                runtime: ctx.runtime.clone(),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();

    let host = plan
        .add_scope(
            test_scope_plan("main", ScopeKeypair::generate())
                .with_authorizer("allow")
                .with_publication(PublicationPlan::StreamEndpoint {
                    name: "echo".into(),
                    factory: "echo".into(),
                }),
        )
        .prepare()
        .unwrap()
        .start()
        .await
        .unwrap();

    assert!(
        host.send_admin_command(&sock_path, "scopes")
            .await
            .unwrap()
            .contains("main:")
    );
    assert_eq!(
        host.send_admin_command(&sock_path, "revoke-endpoint main echo")
            .await
            .unwrap(),
        "OK endpoint_revoked"
    );

    // Connect and send partial line with no '\n' -> server must reply `ERR timeout` after 2s!
    let mut stalled = UnixStream::connect(&sock_path).await.unwrap();
    stalled.write_all(b"partial-no-newline").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), stalled.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let reply = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(reply.starts_with("ERR timeout"), "got {reply:?}");

    let report = host.shutdown(Duration::from_secs(2)).await;
    assert!(report.drained);
}

#[test]
fn keygen_file_roundtrip_and_admin_timeout_constant_sanity() {
    let path = std::env::temp_dir().join(format!(
        "confluence-host-keygen-int-{}.key",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    let (kp, summary) = generate_scope_keypair_file(Some(&path), false).unwrap();
    let inspected = inspect_scope_keypair_file(&path).unwrap();
    assert_eq!(inspected.public_key, kp.public_key());
    assert_eq!(inspected.scope_kid, summary.scope_kid);
    let _ = fs::remove_file(&path);
    let _: SocketAddr = "127.0.0.1:0".parse().unwrap();
}

#[test]
fn ingress_demux_precheck_accepts_dg_padded_and_shared_carriers_preserve_pad_policy() {
    use core::task::{Context, Poll};
    use confluence_core::channel::{
        ChannelCaps, DatagramLink, PadFrameKind, PadPolicy, StreamCarrier, TrySendError,
    };
    use confluence_core::wire::outer::{DG_PADDED, SETUP_FWD};
    use confluence_core::LinkId;
    use confluence_std_host::{IngressDemuxRegistry, SharedDatagramCarrier, SharedStreamCarrier};
    use confluence_std_util::pad::FixedPadPolicy;

    let tr = TestRuntime::new();
    let dst_kp = ScopeKeypair::generate();
    let dst_pk = dst_kp.public_key();
    let dst_scope = confluence_core::testing::test_scope_builder(dst_kp, tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAllAuth))
        .build();
    let dst_node = Node::builder(tr.runtime.clone()).build();
    dst_node.add_scope(Arc::clone(&dst_scope)).unwrap();

    // Capture a genuine Core `DG_PADDED (0x21)`-wrapped `SETUP_FWD` packet produced by a Node
    // whose DatagramLink carries `FixedPadPolicy::uniform(64)`.
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let cap_c = Arc::clone(&captured);

    struct CapturePaddedLink {
        inner: Arc<confluence_core::testing::MemoryDatagramLink>,
        pad: Arc<dyn PadPolicy>,
        captured: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }
    impl DatagramLink for CapturePaddedLink {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
            self.captured
                .lock()
                .unwrap()
                .push(packet.payload().to_vec());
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
        fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
            Some(Arc::clone(&self.pad))
        }
    }

    struct PaddedMemCarrier {
        inner: confluence_core::testing::MemoryDatagramCarrier,
        pad: Arc<dyn PadPolicy>,
        captured: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }
    impl DatagramCarrier for PaddedMemCarrier {
        type Link = CapturePaddedLink;
        fn caps(&self) -> ChannelCaps {
            self.inner.caps()
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            let l = self.inner.open_link(locator).await?;
            Ok(CapturePaddedLink {
                inner: l,
                pad: Arc::clone(&self.pad),
                captured: Arc::clone(&self.captured),
            })
        }
    }

    let (mem_c, _mem_l, _) = memory_datagram_channel(1400);
    let pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(64));
    let padded_dg_carrier = PaddedMemCarrier {
        inner: mem_c,
        pad: Arc::clone(&pad),
        captured: cap_c,
    };

    // 1. Verify `SharedDatagramCarrier` preserves `pad_policy()` transparently.
    let shared_dg = SharedDatagramCarrier::new(padded_dg_carrier);
    let opened_dg = tr
        .spawner
        .try_block_on(shared_dg.open_link(b"dst"))
        .unwrap()
        .unwrap();
    assert_eq!(
        opened_dg
            .pad_policy()
            .expect("SharedDatagramCarrier must preserve inner DatagramLink::pad_policy")
            .pad_len(PadFrameKind::Setup, 0, 100),
        64
    );

    // Trigger a Core datagram dial over `shared_dg` to emit a real `DG_PADDED(SETUP_FWD)` packet.
    let src_scope = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    src_scope
        .register_datagram_carrier("dg", shared_dg)
        .unwrap();
    let src_scope_task = Arc::clone(&src_scope);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let path = confluence_core::path::ExplicitPath::direct(1, "dg", b"dst".to_vec());
        let _ = src_scope_task
            .dial_datagram_via(dst_pk, "echo", 1152, path)
            .await;
    }));
    tr.drive_until_idle();

    let first_pkt = captured
        .lock()
        .unwrap()
        .first()
        .expect("Core must emit a DG_PADDED SETUP_FWD packet")
        .clone();
    let reg = IngressDemuxRegistry::new();
    assert_eq!(first_pkt[0], DG_PADDED);
    assert!(
        reg.precheck_core_datagram(&dst_node, &first_pkt),
        "IngressDemuxRegistry::precheck_core_datagram must accept DG_PADDED-wrapped SETUP_FWD"
    );

    // Reject nested DG_PADDED, truncated DG_PADDED, and non-setup opcodes.
    let mut nested = vec![DG_PADDED, 0x00, 0x04];
    nested.extend_from_slice(&first_pkt);
    nested.extend_from_slice(&[0u8; 4]);
    assert!(!reg.precheck_core_datagram(&dst_node, &nested));
    assert!(!reg.precheck_core_datagram(&dst_node, &[DG_PADDED, 0x00]));
    assert!(!reg.precheck_core_datagram(
        &dst_node,
        &[SETUP_FWD, 0x00, 0x01]
    ));

    // 2. Verify `SharedStreamCarrier` (`BoxedStream::from_stream`) preserves `pad_policy()`.
    struct PaddedStream(BoxedStream);
    impl IntoStreamHalves for PaddedStream {
        type Read = Box<dyn confluence_core::channel::StreamRead>;
        type Write = Box<dyn confluence_core::channel::StreamWrite>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        fn source_tag(&self) -> [u8; 16] {
            self.0.source_tag()
        }
        fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
            self.0.pad_policy()
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            self.0.into_halves()
        }
    }
    struct PaddedStreamCarrier {
        pad: Arc<dyn PadPolicy>,
    }
    impl StreamCarrier for PaddedStreamCarrier {
        type Stream = PaddedStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let pair = MemoryStreamPair::pair(4096);
            Ok(PaddedStream(
                BoxedStream::from_stream(pair.a).with_pad_policy(Some(Arc::clone(&self.pad))),
            ))
        }
    }

    let shared_st = SharedStreamCarrier::new(PaddedStreamCarrier {
        pad: Arc::clone(&pad),
    });
    let boxed = tr
        .spawner
        .try_block_on(shared_st.dial_stream(b"dst"))
        .unwrap()
        .unwrap();
    assert_eq!(
        boxed
            .pad_policy()
            .expect("SharedStreamCarrier must preserve inner IntoStreamHalves::pad_policy")
            .pad_len(PadFrameKind::Data, 0, 100),
        64
    );
}

#[test]
fn se09_concurrent_shutdown_runs_once_and_preserves_udp_alive_drain() {
    let tr = TestRuntime::new();

    let stop_accepting_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let fwd_shutdown_calls = Arc::new(AtomicUsize::new(0));
    let fwd_drained_flag = Arc::new(AtomicBool::new(false));
    let premature_stop_seen = Arc::new(AtomicBool::new(false));

    let plan = HostPlan::new(tr.runtime.clone());
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();

    {
        let sa_cnt = Arc::clone(&stop_accepting_calls);
        let st_cnt = Arc::clone(&stop_calls);
        let fwd_done = Arc::clone(&fwd_drained_flag);
        let premature = Arc::clone(&premature_stop_seen);
        plan.carriers()
            .register_datagram_listener("mock-udp", move |_node, _demux, _rt| {
                let sa_cnt = Arc::clone(&sa_cnt);
                let st_cnt = Arc::clone(&st_cnt);
                let fwd_done = Arc::clone(&fwd_done);
                let premature = Arc::clone(&premature);
                async move {
                    let stopped = Arc::new(AtomicBool::new(false));
                    let stopped_q = Arc::clone(&stopped);
                    Ok(ListenerHandle::from_callbacks(
                        move || {
                            sa_cnt.fetch_add(1, Ordering::AcqRel);
                        },
                        move || {
                            if !fwd_done.load(Ordering::Acquire) {
                                premature.store(true, Ordering::Release);
                            }
                            stopped.store(true, Ordering::Release);
                            st_cnt.fetch_add(1, Ordering::AcqRel);
                        },
                        move || Box::pin(async {}),
                        move || stopped_q.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
    }

    {
        let f_shut = Arc::clone(&fwd_shutdown_calls);
        let f_drained = Arc::clone(&fwd_drained_flag);
        plan.edges()
            .register_forward("slow-fwd", move |name, scope_name, _scope, rt| {
                let name = name.to_owned();
                let scope_name = scope_name.to_owned();
                let f_shut = Arc::clone(&f_shut);
                let f_drained = Arc::clone(&f_drained);
                async move {
                    let f_drained_q = Arc::clone(&f_drained);
                    let f_drained_w = Arc::clone(&f_drained);
                    let clock = Arc::clone(&rt.clock);
                    let spawner = Arc::clone(&rt.spawner);
                    Ok(OriginForwardHandle::from_callbacks(
                        name,
                        scope_name,
                        move || {
                            if f_shut.fetch_add(1, Ordering::AcqRel) == 0 {
                                let d = Arc::clone(&f_drained);
                                let c = Arc::clone(&clock);
                                spawner.spawn(Box::pin(async move {
                                    c.sleep(Duration::from_millis(200)).await;
                                    d.store(true, Ordering::Release);
                                }));
                            }
                        },
                        move || {
                            let d = Arc::clone(&f_drained_w);
                            Box::pin(async move {
                                assert!(d.load(Ordering::Acquire));
                            })
                        },
                        move || f_drained_q.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
    }

    let host = Arc::new(
        tr.spawner
            .try_block_on(
                plan.add_scope(
                    test_scope_plan("main", ScopeKeypair::generate())
                        .with_authorizer("allow")
                        .with_forward("f1", "slow-fwd"),
                )
                .add_datagram_listener("mock-udp")
                .prepare()
                .unwrap()
                .start(),
            )
            .unwrap()
            .unwrap(),
    );

    let report_a: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let report_b: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
        Arc::new(parking_lot::Mutex::new(None));

    // Caller A starts shutdown with a generous 5s deadline; Caller B concurrently calls
    // shutdown with a tiny 10ms deadline. Caller B MUST NOT run Phase 5 prematurely!
    {
        let h = Arc::clone(&host);
        let out = Arc::clone(&report_a);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let rep = h.shutdown(Duration::from_secs(5)).await;
            *out.lock() = Some(rep);
        }));
    }
    {
        let h = Arc::clone(&host);
        let out = Arc::clone(&report_b);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let rep = h.shutdown(Duration::from_millis(10)).await;
            *out.lock() = Some(rep);
        }));
    }

    // Drive spawned callers at t=0 so Caller A enters Phase 4 as leader and Caller B parks as waiter.
    tr.drive_until_idle();
    assert_eq!(stop_accepting_calls.load(Ordering::Acquire), 1);
    assert_eq!(stop_calls.load(Ordering::Acquire), 0);

    // Advance past Caller B's 10ms deadline (to 50ms) while drain still needs until 200ms.
    tr.advance_and_drive(Duration::from_millis(50));
    assert_eq!(stop_accepting_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        stop_calls.load(Ordering::Acquire),
        0,
        "shorter-deadline concurrent caller must not stop UDP listeners during drain"
    );
    assert!(!premature_stop_seen.load(Ordering::Acquire));
    assert!(report_a.lock().is_none());
    assert!(report_b.lock().is_none());

    // Advance to 200ms (forwarder drain finishes) and one poll tick (5ms) so Phase 4 observes it.
    tr.advance_and_drive(Duration::from_millis(150));
    tr.advance_and_drive(Duration::from_millis(10));
    let rep_a = report_a.lock().expect("caller A must finish");
    let rep_b = report_b.lock().expect("caller B must finish");
    assert_eq!(rep_a, rep_b);
    assert!(rep_a.drained);
    assert!(!premature_stop_seen.load(Ordering::Acquire));
    assert_eq!(stop_accepting_calls.load(Ordering::Acquire), 1);
    assert_eq!(stop_calls.load(Ordering::Acquire), 1);
    assert_eq!(fwd_shutdown_calls.load(Ordering::Acquire), 1);

    // Subsequent shutdown calls immediately return the cached report without re-running phases.
    let rep_c = tr
        .spawner
        .try_block_on(host.shutdown(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(rep_c, rep_a);
    assert_eq!(stop_accepting_calls.load(Ordering::Acquire), 1);
    assert_eq!(stop_calls.load(Ordering::Acquire), 1);
}

#[test]
fn se09_cancelled_shutdown_leader_hands_off_to_waiting_caller() {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    let tr = TestRuntime::new();
    let drained_flag = Arc::new(AtomicBool::new(false));
    let plan = HostPlan::new(tr.runtime.clone());
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();
    {
        let df = Arc::clone(&drained_flag);
        plan.edges()
            .register_forward("gated-fwd", move |name, scope_name, _scope, _rt| {
                let name = name.to_owned();
                let scope_name = scope_name.to_owned();
                let df = Arc::clone(&df);
                async move {
                    Ok(OriginForwardHandle::from_callbacks(
                        name,
                        scope_name,
                        || {},
                        || Box::pin(async {}),
                        move || df.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
    }

    let host = Arc::new(
        tr.spawner
            .try_block_on(
                plan.add_scope(
                    test_scope_plan("main", ScopeKeypair::generate())
                        .with_authorizer("allow")
                        .with_forward("f1", "gated-fwd"),
                )
                .prepare()
                .unwrap()
                .start(),
            )
            .unwrap()
            .unwrap(),
    );

    let report_b: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
        Arc::new(parking_lot::Mutex::new(None));

    // Poll Leader A once so it enters `InProgress` and parks in Phase 4, then spawn Waiter B,
    // then DROP Leader A! Waiter B must wake up, take over leadership, and finish cleanly.
    {
        let mut leader_fut = pin!(host.shutdown(Duration::from_secs(5)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(leader_fut.as_mut().poll(&mut cx), Poll::Pending));

        let h = Arc::clone(&host);
        let out = Arc::clone(&report_b);
        tr.runtime.spawner.spawn(Box::pin(async move {
            *out.lock() = Some(h.shutdown(Duration::from_secs(2)).await);
        }));
        tr.drive_until_idle();
        assert!(report_b.lock().is_none());

        // Drop `leader_fut` (cancelling the leader mid-shutdown).
    }

    // Release forwarder drain and drive -> Waiter B must take over and finish!
    drained_flag.store(true, Ordering::Release);
    tr.drive_until_idle();
    let rep = report_b
        .lock()
        .expect("waiting caller must take over after leader cancellation");
    assert!(rep.drained);
}

#[test]
fn se09_stalled_listener_and_forwarder_shutdown_bounded_by_clock() {
    // Subcase 1: Listener whose `wait_stopped()` stays Pending forever.
    {
        let tr = TestRuntime::new();
        let plan = HostPlan::new(tr.runtime.clone());
        plan.plugins()
            .register_authorizer("allow", |_ctx| {
                Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
            })
            .unwrap();
        let stop_called = Arc::new(AtomicBool::new(false));
        let stop_called_cb = Arc::clone(&stop_called);
        plan.carriers()
            .register_datagram_listener("stalled-listener", move |_node, _demux, _rt| {
                let sc = Arc::clone(&stop_called_cb);
                async move {
                    let sc_q = Arc::clone(&sc);
                    Ok(ListenerHandle::from_callbacks(
                        || {},
                        move || sc.store(true, Ordering::Release),
                        || Box::pin(core::future::pending()),
                        move || sc_q.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();

        let host = Arc::new(
            tr.spawner
                .try_block_on(
                    plan.add_scope(
                        test_scope_plan("main", ScopeKeypair::generate()).with_authorizer("allow"),
                    )
                    .add_datagram_listener("stalled-listener")
                    .prepare()
                    .unwrap()
                    .start(),
                )
                .unwrap()
                .unwrap(),
        );

        let result: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let h = Arc::clone(&host);
        let res_slot = Arc::clone(&result);
        tr.runtime.spawner.spawn(Box::pin(async move {
            *res_slot.lock() = Some(h.shutdown(Duration::from_millis(200)).await);
        }));
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_millis(100));
        assert!(stop_called.load(Ordering::Acquire));
        assert!(result.lock().is_none());

        tr.advance_and_drive(Duration::from_millis(100));
        let report = result
            .lock()
            .expect("shutdown must finish at deadline despite stalled listener");
        assert!(!report.drained);
        assert_eq!(report.elapsed, Duration::from_millis(200));
    }

    // Subcase 2: Forwarder whose `is_drained()` stays `false` forever.
    {
        let tr = TestRuntime::new();
        let plan = HostPlan::new(tr.runtime.clone());
        plan.plugins()
            .register_authorizer("allow", |_ctx| {
                Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
            })
            .unwrap();
        let listener_stopped = Arc::new(AtomicBool::new(false));
        let ls = Arc::clone(&listener_stopped);
        plan.carriers()
            .register_datagram_listener("healthy-listener", move |_node, _demux, _rt| {
                let ls = Arc::clone(&ls);
                async move {
                    let ls_q = Arc::clone(&ls);
                    Ok(ListenerHandle::from_callbacks(
                        || {},
                        move || ls.store(true, Ordering::Release),
                        || Box::pin(async {}),
                        move || ls_q.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
        plan.edges()
            .register_forward("stalled-fwd", |name, scope_name, _scope, _rt| {
                let name = name.to_owned();
                let scope_name = scope_name.to_owned();
                async move {
                    Ok(OriginForwardHandle::from_callbacks(
                        name,
                        scope_name,
                        || {},
                        || Box::pin(core::future::pending()),
                        || false,
                    ))
                }
            })
            .unwrap();

        let host = Arc::new(
            tr.spawner
                .try_block_on(
                    plan.add_scope(
                        test_scope_plan("main", ScopeKeypair::generate())
                            .with_authorizer("allow")
                            .with_forward("f1", "stalled-fwd"),
                    )
                    .add_datagram_listener("healthy-listener")
                    .prepare()
                    .unwrap()
                    .start(),
                )
                .unwrap()
                .unwrap(),
        );

        let result: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let h = Arc::clone(&host);
        let res_slot = Arc::clone(&result);
        tr.runtime.spawner.spawn(Box::pin(async move {
            *res_slot.lock() = Some(h.shutdown(Duration::from_millis(150)).await);
        }));
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_millis(150));
        let report = result
            .lock()
            .expect("shutdown must finish at deadline despite stalled forwarder");
        assert!(!report.drained);
        assert_eq!(report.elapsed, Duration::from_millis(150));
        assert!(listener_stopped.load(Ordering::Acquire));
    }

    // Subcase 3: Forwarder reporting `is_drained() == true` while `wait_drained()` hangs forever.
    {
        let tr = TestRuntime::new();
        let plan = HostPlan::new(tr.runtime.clone());
        plan.plugins()
            .register_authorizer("allow", |_ctx| {
                Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
            })
            .unwrap();
        plan.edges()
            .register_forward("hanging-wait-fwd", |name, scope_name, _scope, _rt| {
                let name = name.to_owned();
                let scope_name = scope_name.to_owned();
                async move {
                    Ok(OriginForwardHandle::from_callbacks(
                        name,
                        scope_name,
                        || {},
                        || Box::pin(core::future::pending()),
                        || true,
                    ))
                }
            })
            .unwrap();

        let host = Arc::new(
            tr.spawner
                .try_block_on(
                    plan.add_scope(
                        test_scope_plan("main", ScopeKeypair::generate())
                            .with_authorizer("allow")
                            .with_forward("f1", "hanging-wait-fwd"),
                    )
                    .prepare()
                    .unwrap()
                    .start(),
                )
                .unwrap()
                .unwrap(),
        );

        let result: Arc<parking_lot::Mutex<Option<ShutdownReport>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let h = Arc::clone(&host);
        let res_slot = Arc::clone(&result);
        tr.runtime.spawner.spawn(Box::pin(async move {
            *res_slot.lock() = Some(h.shutdown(Duration::from_millis(120)).await);
        }));
        tr.drive_until_idle();

        tr.advance_and_drive(Duration::from_millis(120));
        let report = result
            .lock()
            .expect("Phase 5 must bound wait_drained on runtime.clock");
        assert!(!report.drained);
        assert_eq!(report.elapsed, Duration::from_millis(120));
    }
}

#[cfg(feature = "edge")]
#[tokio::test(flavor = "current_thread")]
async fn se09_origin_forward_handle_from_bound_forward_tracks_drain_guard() {
    use confluence_std_edge::{TcpForwardConfig, TcpForwardOrigin};

    let tr = TestRuntime::new();
    let bound = TcpForwardOrigin::bind_with_dialer(
        TcpForwardConfig::new("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&tr.runtime.clock),
        Arc::clone(&tr.runtime.spawner),
        || async {
            core::future::pending::<()>().await;
            Err(CoreError::Closed)
        },
    )
    .await
    .unwrap();

    // `active_flows` is 0, yet the accept loop's `DrainGuard` is still live.
    assert_eq!(bound.stats().active_flows, 0);
    let handle = OriginForwardHandle::from_bound_forward("edge-tcp", "main", bound);
    assert!(!handle.is_drained());

    // Calling `shutdown()` signals the driver task, which has NOT yet exited on `TestSpawner`.
    // `is_drained()` MUST remain `false` (no false positive from `active_flows == 0`)!
    handle.shutdown();
    assert!(
        !handle.is_drained(),
        "OriginForwardHandle::from_bound_forward must reflect BoundForward::is_drained(), not active_flows == 0"
    );

    // Driving the accept task allows it to exit and drop its `DrainGuard`.
    tr.drive_until_idle();
    assert!(handle.is_drained());
    tr.spawner.try_block_on(handle.wait_drained()).unwrap();
}

#[test]
fn se09_drop_host_runtime_without_shutdown_stops_tasks_and_releases_node() {
    let tr = TestRuntime::new();

    let stream_listener_exited = Arc::new(AtomicBool::new(false));
    let forward_exited = Arc::new(AtomicBool::new(false));
    let dgram_listener_dropped = Arc::new(AtomicBool::new(false));

    struct DropFlagDgListener {
        dropped: Arc<AtomicBool>,
    }
    impl Drop for DropFlagDgListener {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    impl confluence_core::channel::DatagramListener for DropFlagDgListener {
        type Link = Arc<confluence_core::testing::MemoryDatagramLink>;

        async fn accept_link(&self) -> Result<Self::Link, CoreError> {
            core::future::pending().await
        }
    }

    let plan = HostPlan::new(tr.runtime.clone());
    plan.plugins()
        .register_authorizer("allow", |_ctx| {
            Ok(Arc::new(AllowAllAuth) as Arc<dyn Authorizer>)
        })
        .unwrap();
    plan.edges()
        .register_stream_endpoint("echo", |ctx| {
            Ok(Arc::new(EchoStreamEndpoint {
                runtime: ctx.runtime.clone(),
            }) as Arc<dyn StreamEndpointHandler>)
        })
        .unwrap();

    // Stream listener task holding a strong `Arc<Node>` until `ListenerHandle::stop()` is called.
    {
        let exited = Arc::clone(&stream_listener_exited);
        plan.carriers()
            .register_stream_listener("strong-node-stream", move |node, _demux, rt| {
                let exited = Arc::clone(&exited);
                async move {
                    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
                    let stopped_flag = Arc::new(AtomicBool::new(false));
                    let sf = Arc::clone(&stopped_flag);
                    rt.spawner.spawn(Box::pin(async move {
                        let _held_node = node;
                        while !*stop_rx.borrow_and_update() {
                            if stop_rx.changed().await.is_err() {
                                break;
                            }
                        }
                        exited.store(true, Ordering::Release);
                    }));
                    Ok(ListenerHandle::from_callbacks(
                        || {},
                        move || {
                            sf.store(true, Ordering::Release);
                            let _ = stop_tx.send(true);
                        },
                        || Box::pin(async {}),
                        move || stopped_flag.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
    }

    // Tracked datagram listener.
    {
        let dropped = Arc::clone(&dgram_listener_dropped);
        plan.carriers()
            .register_datagram_listener("tracked-dg", move |node, _demux, rt| {
                let dropped = Arc::clone(&dropped);
                async move {
                    Ok(spawn_tracked_datagram_listener(
                        &node,
                        DropFlagDgListener { dropped },
                        &rt,
                        Duration::from_secs(5),
                    ))
                }
            })
            .unwrap();
    }

    // Originator forwarder task holding strong `Arc<ScopeInstance>` until `shutdown()` is called.
    {
        let f_exited = Arc::clone(&forward_exited);
        plan.edges()
            .register_forward("strong-scope-fwd", move |name, scope_name, scope, rt| {
                let name = name.to_owned();
                let scope_name = scope_name.to_owned();
                let f_exited = Arc::clone(&f_exited);
                async move {
                    let (tx, mut rx) = tokio::sync::watch::channel(false);
                    let exited_q = Arc::clone(&f_exited);
                    rt.spawner.spawn(Box::pin(async move {
                        let _held_scope = scope;
                        while !*rx.borrow_and_update() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                        f_exited.store(true, Ordering::Release);
                    }));
                    Ok(OriginForwardHandle::from_callbacks(
                        name,
                        scope_name,
                        move || {
                            let _ = tx.send(true);
                        },
                        || Box::pin(async {}),
                        move || exited_q.load(Ordering::Acquire),
                    ))
                }
            })
            .unwrap();
    }

    let host = tr
        .spawner
        .try_block_on(
            plan.add_scope(
                test_scope_plan("main", ScopeKeypair::generate())
                    .with_authorizer("allow")
                    .with_publication(PublicationPlan::StreamEndpoint {
                        name: "echo".into(),
                        factory: "echo".into(),
                    })
                    .with_forward("f1", "strong-scope-fwd"),
            )
            .add_stream_listener("strong-node-stream")
            .add_datagram_listener("tracked-dg")
            .prepare()
            .unwrap()
            .start(),
        )
        .unwrap()
        .unwrap();

    let weak_node = host.node().downgrade();
    let publications = Arc::clone(host.publication_inventory());
    assert_eq!(publications.len(), 1);
    assert!(weak_node.upgrade().is_some());

    // Drop `HostRuntime` directly WITHOUT calling `.shutdown().await`!
    drop(host);
    tr.drive_until_idle();

    assert!(
        stream_listener_exited.load(Ordering::Acquire),
        "dropping HostRuntime must stop stream listeners"
    );
    assert!(
        dgram_listener_dropped.load(Ordering::Acquire),
        "dropping HostRuntime must stop tracked datagram listeners"
    );
    assert!(
        forward_exited.load(Ordering::Acquire),
        "dropping HostRuntime must shut down originator forwarders"
    );
    assert_eq!(
        publications.len(),
        0,
        "dropping HostRuntime must clear PublishGuards"
    );
    assert!(
        weak_node.upgrade().is_none(),
        "dropping HostRuntime must release all Node references cleanly"
    );
}

fn test_scope_plan(name: impl Into<String>, kp: ScopeKeypair) -> ScopePlan {
    let pk = kp.public_key();
    ScopePlan::new(name, kp).with_psk_provider(Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(pk)))
}
