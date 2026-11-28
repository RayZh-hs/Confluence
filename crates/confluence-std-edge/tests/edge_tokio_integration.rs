//! Full Tokio + Policy + Routing integration tests for `confluence-std-edge`:
//! - `E2eStreamIo` (`tokio::io` + `futures_io` + `core_error_from_io`)
//! - `TcpForwardOrigin` / `TcpForwardEndpoint` (loopback echo, FIN, `SO_LINGER(0)` abort, `ADV-08` RBAC + live claim downgrade)
//! - `UdpForwardOrigin` / `UdpForwardEndpoint` (loopback echo, 3-packet dial-in-flight coalescing, `Clock`-driven `60 s` idle eviction, `payload_mtu` drop tracking)
//! - `Socks5OriginProxy` (`CONNECT` via `PathRacer`, `UDP ASSOCIATE`, denylist)

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(all(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
mod tokio_edge_tests {
    use core::pin::Pin;
    use std::collections::HashMap;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use confluence_core::auth::{
        AuthDenied, AuthRequest, Authorizer, CredentialProvider, CredentialRequest, Lease,
        SessionAuth,
    };
    use confluence_core::path::{ExplicitPath, PathOutcome, PathSource};
    use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime, TaskSpawner};
    use confluence_core::testing::{memory_datagram_channel, memory_stream_channel};
    use confluence_core::{
        CoreError, Credential, Node, Plane, PublicKey, ScopeInstance, ScopeKeypair,
    };
    use confluence_std_edge::core_error_from_io;
    use confluence_std_edge::forward::{
        TcpForwardConfig, TcpForwardEndpoint, TcpForwardOrigin, UdpForwardConfig,
        UdpForwardEndpoint, UdpForwardOrigin, serve_local_tcp,
    };
    use confluence_std_edge::io::E2eStreamIo;
    use confluence_std_edge::policy::{datagram_dialer, policy_hook, stream_dialer};
    use confluence_std_edge::socks5::{
        Socks5Addr, Socks5Config, Socks5OriginProxy, Socks5Target, StaticTargetMapper,
    };
    use confluence_std_routing::PathRacer;
    use confluence_std_tokio::TokioRuntime;
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::Notify;

    struct AllowAll;
    impl Authorizer for AllowAll {
        fn authorize<'a>(
            &'a self,
            _req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(120))) })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RoleClaim {
        role: String,
    }

    struct DynamicRoleAuthorizer {
        role_by_peer: Mutex<HashMap<PublicKey, String>>,
        ttl: Duration,
    }

    impl DynamicRoleAuthorizer {
        fn new(ttl: Duration) -> Arc<Self> {
            Arc::new(Self {
                role_by_peer: Mutex::new(HashMap::new()),
                ttl,
            })
        }

        fn set_role(&self, peer: PublicKey, role: impl Into<String>) {
            self.role_by_peer.lock().insert(peer, role.into());
        }
    }

    impl Authorizer for DynamicRoleAuthorizer {
        fn authorize<'a>(
            &'a self,
            req: AuthRequest<'a>,
        ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            let role = self
                .role_by_peer
                .lock()
                .get(&req.peer)
                .cloned()
                .or_else(|| String::from_utf8(req.credential.to_vec()).ok())
                .unwrap_or_default();
            let ttl = self.ttl;
            Box::pin(async move {
                if role.is_empty() {
                    return Err(AuthDenied::Denied);
                }
                Ok(Lease::new(ttl).with_context(RoleClaim { role }))
            })
        }
    }

    struct StaticCred(String);
    impl CredentialProvider for StaticCred {
        fn credential<'a>(
            &'a self,
            _req: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Credential, CoreError>> {
            let cred = Credential::from_slice(self.0.as_bytes()).unwrap();
            Box::pin(async move { Ok(cred) })
        }
    }

    type RouteMap = HashMap<(PublicKey, Plane), (String, Vec<u8>)>;

    struct MapPathSource {
        routes: Mutex<RouteMap>,
        next_id: AtomicU64,
    }

    impl MapPathSource {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                routes: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            })
        }

        fn add(&self, peer: PublicKey, plane: Plane, carrier: &str, locator: Vec<u8>) {
            self.routes
                .lock()
                .insert((peer, plane), (carrier.to_owned(), locator));
        }
    }

    impl PathSource for MapPathSource {
        fn resolve_path<'a>(
            &'a self,
            peer: PublicKey,
            _endpoint: &'a str,
            plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            let entry = self.routes.lock().get(&(peer, plane)).cloned();
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let (carrier, locator) = entry.ok_or(CoreError::NoPath)?;
                Ok(ExplicitPath::direct(id, carrier, locator))
            })
        }

        fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
    }

    /// Controllable Tokio clock supporting instant offset advances for testing 60s idle eviction!
    struct OffsetClock {
        inner: Arc<dyn Clock>,
        offset_ns: AtomicU64,
        notify: Notify,
    }

    impl OffsetClock {
        fn new(inner: Arc<dyn Clock>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                offset_ns: AtomicU64::new(0),
                notify: Notify::new(),
            })
        }

        fn advance(&self, delta: Duration) {
            let ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
            self.offset_ns.fetch_add(ns, Ordering::AcqRel);
            self.notify.notify_waiters();
        }
    }

    impl Clock for OffsetClock {
        fn now(&self) -> MonotonicTime {
            let base = self.inner.now().as_nanos();
            let off = self.offset_ns.load(Ordering::Acquire);
            MonotonicTime::from_nanos(base.saturating_add(off))
        }

        fn sleep_until(&self, deadline: MonotonicTime) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                loop {
                    let cur = self.now();
                    if cur >= deadline {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(cur);
                    let notified = self.notify.notified();
                    tokio::select! {
                        () = notified => {},
                        () = self.inner.sleep(rem) => return,
                    }
                }
            })
        }
    }

    async fn poll_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
        let start = tokio::time::Instant::now();
        while !pred() {
            assert!(
                start.elapsed() < timeout,
                "condition did not become true within {timeout:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn spawn_tcp_echo_server(spawner: &Arc<dyn TaskSpawner>) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        spawner.spawn(Box::pin(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) => {
                                let _ = sock.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        }));
        addr
    }

    async fn spawn_udp_echo_server(
        spawner: &Arc<dyn TaskSpawner>,
    ) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&received);
        spawner.spawn(Box::pin(async move {
            let mut buf = [0u8; 65_535];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                rec_clone.lock().push(buf[..n].to_vec());
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        }));
        (addr, received)
    }

    fn setup_mem_network(
        rt: &Runtime,
        authorizer: Arc<dyn Authorizer>,
        cred: Option<&str>,
    ) -> (Arc<ScopeInstance>, Arc<ScopeInstance>, Arc<Node>) {
        let paths = MapPathSource::new();
        let mut ob = ScopeInstance::builder(ScopeKeypair::generate(), rt.clone())
            .with_path_source(Arc::clone(&paths) as Arc<dyn PathSource>);
        if let Some(c) = cred {
            ob = ob.with_credentials(Arc::new(StaticCred(c.to_owned())));
        }
        let origin = ob.build();
        let dest = ScopeInstance::builder(ScopeKeypair::generate(), rt.clone())
            .with_authorizer(authorizer)
            .build();
        let node = Node::builder(rt.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();

        let (st_c, st_l, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem-st", st_c).unwrap();
        paths.add(dest.public_key(), Plane::Stream, "mem-st", b"d".to_vec());
        let n_st = Arc::clone(&node);
        rt.spawner.spawn(Box::pin(async move {
            let _ = n_st.serve_stream_listener(st_l).await;
        }));

        let (dg_c, dg_l, _) = memory_datagram_channel(1280);
        origin.register_datagram_carrier("mem-dg", dg_c).unwrap();
        paths.add(dest.public_key(), Plane::Datagram, "mem-dg", b"d".to_vec());
        let n_dg = Arc::clone(&node);
        rt.spawner.spawn(Box::pin(async move {
            let _ = n_dg.serve_datagram_listener(dg_l).await;
        }));

        (origin, dest, node)
    }

    #[tokio::test]
    async fn e2e_stream_io_tokio_and_futures_io_roundtrip_and_error_source() {
        let tokio_rt = TokioRuntime::from_current();
        let rt = tokio_rt.runtime();
        let (origin, dest, _node) = setup_mem_network(&rt, Arc::new(AllowAll), None);

        let echo_addr = spawn_tcp_echo_server(&rt.spawner).await;
        let _g = dest
            .publish_stream_endpoint(
                "echo",
                Arc::new(TcpForwardEndpoint::new(
                    echo_addr,
                    Arc::clone(&rt.clock),
                    Arc::clone(&rt.spawner),
                )),
            )
            .unwrap();

        // Exercise tokio::io::AsyncRead + AsyncWrite via E2eStreamIo::split
        let st1 = origin.dial_stream(dest.public_key(), "echo").await.unwrap();
        let io1 = E2eStreamIo::new(st1);
        let (mut r1, mut w1) = io1.split();
        AsyncWriteExt::write_all(&mut w1, b"tokio-io-hello")
            .await
            .unwrap();
        AsyncWriteExt::shutdown(&mut w1).await.unwrap();
        let mut out1 = Vec::new();
        AsyncReadExt::read_to_end(&mut r1, &mut out1).await.unwrap();
        assert_eq!(out1, b"tokio-io-hello");

        // Exercise runtime-agnostic futures_io::AsyncRead + AsyncWrite on E2eStreamIo directly
        let st2 = origin.dial_stream(dest.public_key(), "echo").await.unwrap();
        let mut io2 = E2eStreamIo::new(st2);
        futures_write_all(&mut io2, b"futures-io-world")
            .await
            .unwrap();
        futures_close(&mut io2).await.unwrap();
        let mut out2 = [0u8; 16];
        futures_read_exact(&mut io2, &mut out2).await.unwrap();
        assert_eq!(&out2, b"futures-io-world");

        // Writing after shutdown fails with io::ErrorKind::BrokenPipe preserving CoreError::Closed!
        let err = AsyncWriteExt::write(&mut w1, b"after-close")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(core_error_from_io(&err), Some(&CoreError::Closed));
    }

    async fn futures_write_all<W: futures_io::AsyncWrite + Unpin>(
        w: &mut W,
        mut data: &[u8],
    ) -> io::Result<()> {
        while !data.is_empty() {
            let n = core::future::poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, data)).await?;
            data = &data[n..];
        }
        Ok(())
    }

    async fn futures_close<W: futures_io::AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
        core::future::poll_fn(|cx| Pin::new(&mut *w).poll_close(cx)).await
    }

    async fn futures_read_exact<R: futures_io::AsyncRead + Unpin>(
        r: &mut R,
        mut buf: &mut [u8],
    ) -> io::Result<()> {
        while !buf.is_empty() {
            let n = core::future::poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, buf)).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_forward_live_loopback_echo_half_close_and_so_linger_abort() {
        let tokio_rt = TokioRuntime::from_current();
        let rt = tokio_rt.runtime();
        let (origin, dest, _node) = setup_mem_network(&rt, Arc::new(AllowAll), None);

        let echo_addr = spawn_tcp_echo_server(&rt.spawner).await;
        let _g1 = dest
            .publish_stream_endpoint(
                "echo",
                Arc::new(TcpForwardEndpoint::new(
                    echo_addr,
                    Arc::clone(&rt.clock),
                    Arc::clone(&rt.spawner),
                )),
            )
            .unwrap();

        // Abrupt-reset endpoint: accepts local TCP connection, reads 4 bytes, then drops with SO_LINGER(0).
        let reset_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let reset_addr = reset_listener.local_addr().unwrap();
        let reset_task_spawner = Arc::clone(&rt.spawner);
        reset_task_spawner.spawn(Box::pin(async move {
            if let Ok((mut s, _)) = reset_listener.accept().await {
                let mut b = [0u8; 4];
                let _ = s.read_exact(&mut b).await;
                let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
                drop(s);
            }
        }));
        let _g2 = dest
            .publish_stream_endpoint(
                "resetter",
                Arc::new(TcpForwardEndpoint::new(
                    reset_addr,
                    Arc::clone(&rt.clock),
                    Arc::clone(&rt.spawner),
                )),
            )
            .unwrap();

        let fwd = serve_local_tcp(
            TcpForwardConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            Arc::clone(&origin),
            dest.public_key(),
            "echo",
            Arc::clone(&rt.clock),
            Arc::clone(&rt.spawner),
        )
        .await
        .unwrap();

        // 1. Live loopback echo + clean half-close FIN
        let mut client = TcpStream::connect(fwd.local_addr()).await.unwrap();
        client.write_all(b"ping-loopback").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ping-loopback");

        poll_until(Duration::from_secs(2), || fwd.stats().active_flows == 0).await;
        let stats = fwd.stats();
        assert_eq!(stats.total_flows, 1);
        assert_eq!(stats.bytes_in, 13);
        assert_eq!(stats.bytes_out, 13);
        fwd.shutdown();
        fwd.wait_drained().await;

        // 2. Abrupt UnexpectedEof -> SO_LINGER(Some(0)) TCP RST propagation
        let fwd_rst = TcpForwardOrigin::bind(
            TcpForwardConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            Arc::clone(&origin),
            dest.public_key(),
            "resetter",
            Arc::clone(&rt.clock),
            Arc::clone(&rt.spawner),
        )
        .await
        .unwrap();

        let mut c_rst = TcpStream::connect(fwd_rst.local_addr()).await.unwrap();
        c_rst.write_all(b"boom").await.unwrap();
        let mut tmp = [0u8; 16];
        let read_res = c_rst.read(&mut tmp).await;
        // Must NOT observe clean Ok(0) FIN after abrupt backend reset!
        assert!(
            matches!(read_res, Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset || e.kind() == io::ErrorKind::UnexpectedEof),
            "expected ConnectionReset/UnexpectedEof after SO_LINGER(0) abort, got {read_res:?}"
        );
        fwd_rst.shutdown();
        fwd_rst.wait_drained().await;
    }

    // -----------------------------------------------------------------------
    // ADV-08: SessionPolicyHook RBAC + Live Claim Downgrade on Renewal
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn adv08_tcp_and_udp_policy_hook_rbac_and_live_claim_downgrade() {
        let tokio_rt = TokioRuntime::from_current();
        let rt = tokio_rt.runtime();
        let authz = DynamicRoleAuthorizer::new(Duration::from_secs(1));
        let (origin, dest, _node) = setup_mem_network(
            &rt,
            Arc::clone(&authz) as Arc<dyn Authorizer>,
            Some("admin"),
        );
        authz.set_role(origin.public_key(), "admin");

        // Backend TCP server tracking whether open() ever touched it!
        let tcp_touched = Arc::new(AtomicUsize::new(0));
        let tcp_touched_c = Arc::clone(&tcp_touched);
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        rt.spawner.spawn(Box::pin(async move {
            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tcp_touched_c.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }));

        let admin_hook = policy_hook(|auth: &SessionAuth| {
            let role = auth
                .context::<RoleClaim>()
                .map(|c| c.role.as_str().to_owned())
                .unwrap_or_default();
            if role == "admin" {
                Ok(())
            } else {
                Err(CoreError::Denied)
            }
        });

        let _g_tcp = dest
            .publish_stream_endpoint(
                "admin-tcp",
                Arc::new(
                    TcpForwardEndpoint::new(
                        tcp_addr,
                        Arc::clone(&rt.clock),
                        Arc::clone(&rt.spawner),
                    )
                    .with_policy_hook(Arc::clone(&admin_hook)),
                ),
            )
            .unwrap();

        let (udp_addr, _udp_rec) = spawn_udp_echo_server(&rt.spawner).await;
        let _g_udp = dest
            .publish_datagram_endpoint(
                "admin-udp",
                1152,
                Arc::new(
                    UdpForwardEndpoint::new(udp_addr, Arc::clone(&rt.spawner))
                        .with_policy_hook(admin_hook),
                ),
            )
            .unwrap();

        // Phase 1: Unauthorized peer ("guest") denied on open() without touching local backend!
        authz.set_role(origin.public_key(), "guest");
        let denied = origin.dial_stream(dest.public_key(), "admin-tcp").await;
        assert_eq!(denied.unwrap_err(), CoreError::Denied);
        assert_eq!(tcp_touched.load(Ordering::Acquire), 0);

        // Phase 2: Authorized ("admin") establishes both TCP & UDP sessions and exchanges data.
        authz.set_role(origin.public_key(), "admin");
        let mut st = origin
            .dial_stream(dest.public_key(), "admin-tcp")
            .await
            .unwrap();
        let dg = origin
            .dial_datagram(dest.public_key(), "admin-udp", 1152)
            .await
            .unwrap();

        let mut st_io = E2eStreamIo::new(st);
        AsyncWriteExt::write_all(&mut st_io, b"ok-admin")
            .await
            .unwrap();
        let mut echo = [0u8; 8];
        AsyncReadExt::read_exact(&mut st_io, &mut echo)
            .await
            .unwrap();
        assert_eq!(&echo, b"ok-admin");

        dg.send_wait(confluence_core::PacketBuf::from_payload(b"udp-admin"))
            .await
            .unwrap();
        let dg_echo = dg.recv().await.unwrap();
        assert_eq!(dg_echo.payload(), b"udp-admin");

        // Phase 3: Downgrade claims to "guest" so the very next ~750ms in-band renewal triggers
        // `spawn_auth_watcher` on `auth.changed().await` and immediately aborts both idle flows!
        authz.set_role(origin.public_key(), "guest");

        let mut buf = [0u8; 16];
        let tcp_abort = tokio::time::timeout(
            Duration::from_secs(3),
            AsyncReadExt::read(&mut st_io, &mut buf),
        )
        .await
        .expect("TCP flow must abort promptly on live claim downgrade");
        assert!(
            matches!(tcp_abort, Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied || e.kind() == io::ErrorKind::UnexpectedEof || e.kind() == io::ErrorKind::ConnectionReset),
            "expected immediate abort on claim downgrade, got {tcp_abort:?}"
        );

        let udp_abort = tokio::time::timeout(Duration::from_secs(3), dg.recv())
            .await
            .expect("UDP flow must abort promptly on live claim downgrade");
        assert!(udp_abort.is_err());
        st = st_io.into_inner();
        drop(st);

        // Phase 4: Also verify composition with `confluence-std-policy` 125-byte Ed25519
        // `TokenIssuer` / `CaAuthorizer` + `CapabilityClaims` via `SessionPolicyHook`!
        {
            use confluence_std_policy::ca::{
                CaAuthorizer, CapabilityClaims, TokenIssuer, TokenSpec,
            };
            let ca_issuer = TokenIssuer::generate();
            let dest_kp = ScopeKeypair::generate();
            let ca_auth = CaAuthorizer::new(
                dest_kp.public_key(),
                dest_kp.scope_kid(),
                Arc::clone(rt.wall_clock()),
            )
            .with_issuer(ca_issuer.verifying_key())
            .unwrap();
            let orig_kp = ScopeKeypair::generate();
            let now_secs = rt.wall_time_ms() / 1_000;
            let mut spec = TokenSpec::endpoint(
                dest_kp.scope_kid(),
                orig_kp.public_key(),
                "ca-tcp",
                Plane::Stream,
                ca_issuer.allocate_serial(),
                now_secs.saturating_sub(10),
                now_secs + 60,
            );
            spec.role_id = 42;
            let tok = ca_issuer.issue(&spec).unwrap();

            struct FixedTokCred(Credential);
            impl CredentialProvider for FixedTokCred {
                fn credential<'a>(
                    &'a self,
                    _req: CredentialRequest<'a>,
                ) -> BoxFuture<'a, Result<Credential, CoreError>> {
                    let c = self.0.clone();
                    Box::pin(async move { Ok(c) })
                }
            }

            let paths = MapPathSource::new();
            let ca_orig = ScopeInstance::builder(orig_kp, rt.clone())
                .with_path_source(Arc::clone(&paths) as Arc<dyn PathSource>)
                .with_credentials(Arc::new(FixedTokCred(tok.to_credential().unwrap())))
                .build();
            let ca_dest = ScopeInstance::builder(dest_kp, rt.clone())
                .with_authorizer(Arc::new(ca_auth))
                .build();
            let ca_node = Node::builder(rt.clone()).build();
            ca_node.add_scope(Arc::clone(&ca_dest)).unwrap();
            let (stc, stl, _) = memory_stream_channel(16_384);
            ca_orig.register_stream_carrier("mem-st", stc).unwrap();
            paths.add(ca_dest.public_key(), Plane::Stream, "mem-st", b"d".to_vec());
            let cn = Arc::clone(&ca_node);
            rt.spawner.spawn(Box::pin(async move {
                let _ = cn.serve_stream_listener(stl).await;
            }));

            let role_hook = policy_hook(|auth: &SessionAuth| {
                let claims = auth
                    .context::<CapabilityClaims>()
                    .ok_or(CoreError::Denied)?;
                if claims.role_id == 42 {
                    Ok(())
                } else {
                    Err(CoreError::Denied)
                }
            });
            let _g = ca_dest
                .publish_stream_endpoint(
                    "ca-tcp",
                    Arc::new(
                        TcpForwardEndpoint::new(
                            tcp_addr,
                            Arc::clone(&rt.clock),
                            Arc::clone(&rt.spawner),
                        )
                        .with_policy_hook(role_hook),
                    ),
                )
                .unwrap();

            let mut s = ca_orig
                .dial_stream(ca_dest.public_key(), "ca-tcp")
                .await
                .unwrap();
            s.write_all(b"ca-ok").await.unwrap();
            s.shutdown().await.unwrap();
            let mut rb = [0u8; 5];
            s.read_exact(&mut rb).await.unwrap();
            assert_eq!(&rb, b"ca-ok");
        }
    }

    #[tokio::test]
    async fn udp_forward_live_loopback_dial_coalescing_idle_eviction_and_mtu_drops() {
        let tokio_rt = TokioRuntime::from_current();
        let rt = tokio_rt.runtime();
        let ctrl_clock = OffsetClock::new(Arc::clone(&rt.clock));
        let ctrl_rt = Runtime::new(
            Arc::clone(&ctrl_clock) as Arc<dyn Clock>,
            Arc::clone(&rt.spawner),
        );
        let (origin, dest, _node) = setup_mem_network(&ctrl_rt, Arc::new(AllowAll), None);

        let (udp_addr, received) = spawn_udp_echo_server(&ctrl_rt.spawner).await;
        let _g = dest
            .publish_datagram_endpoint(
                "udp-echo",
                1152,
                Arc::new(UdpForwardEndpoint::new(
                    udp_addr,
                    Arc::clone(&ctrl_rt.spawner),
                )),
            )
            .unwrap();

        // Gate the dialer behind a Notify so the first 3 packets arrive while dial is in flight!
        let release_dial = Arc::new(Notify::new());
        let dial_gate = Arc::clone(&release_dial);
        let dial_origin = Arc::clone(&origin);
        let dest_pk = dest.public_key();

        let fwd = UdpForwardOrigin::bind_with_dialer(
            UdpForwardConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .with_per_flow_queue_cap(32)
                .with_idle_timeout(Duration::from_secs(60)),
            Arc::clone(&ctrl_clock) as Arc<dyn Clock>,
            Arc::clone(&ctrl_rt.spawner),
            move || {
                let g = Arc::clone(&dial_gate);
                let o = Arc::clone(&dial_origin);
                async move {
                    g.notified().await;
                    o.dial_datagram(dest_pk, "udp-echo", 1152).await
                }
            },
        )
        .await
        .unwrap();

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(fwd.local_addr()).await.unwrap();

        // Send 3 packets BEFORE dial finishes -> must coalesce in FIFO order without loss!
        client.send(b"pkt-1").await.unwrap();
        client.send(b"pkt-2").await.unwrap();
        client.send(b"pkt-3").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(fwd.stats().active_flows, 0);

        release_dial.notify_one();
        poll_until(Duration::from_secs(2), || fwd.stats().active_flows == 1).await;

        let mut replies = Vec::new();
        let mut rbuf = [0u8; 64];
        for _ in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            replies.push(rbuf[..n].to_vec());
        }
        assert_eq!(
            replies,
            vec![b"pkt-1".to_vec(), b"pkt-2".to_vec(), b"pkt-3".to_vec()]
        );
        assert_eq!(received.lock().len(), 3);

        // Oversize datagram exceeding live session max_payload (1250 B) increments mtu_drops_total
        // without closing the flow!
        let oversize = vec![0xAAu8; 1400];
        client.send(&oversize).await.unwrap();
        poll_until(Duration::from_secs(2), || fwd.stats().mtu_drops_total == 1).await;
        assert_eq!(fwd.stats().active_flows, 1);

        // Advance injected Clock by 60 s -> idle eviction fires immediately without waiting 60 real seconds!
        ctrl_clock.advance(Duration::from_secs(60));
        poll_until(Duration::from_secs(2), || fwd.stats().active_flows == 0).await;

        let stats = fwd.stats();
        assert_eq!(stats.total_flows, 1);
        assert_eq!(stats.mtu_drops_total, 1);
        assert_eq!(stats.bytes_in, 15);
        assert_eq!(stats.bytes_out, 15);

        fwd.shutdown();
        fwd.wait_drained().await;

        // Also verify Destination `UdpForwardEndpoint` tracks live `payload_mtu: MtuWatch` drops
        // (dropping oversized backend replies -> `mtu_drops_total`) and closes cleanly on `None`.
        use confluence_core::channel::{DatagramLinkExt as _, MtuWatch};
        use confluence_core::handler::DatagramEndpointHandler;
        let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let ep = UdpForwardEndpoint::new(backend_addr, Arc::clone(&rt.spawner));
        let (mtu_tx, mtu_watch) = MtuWatch::channel(1250);
        let auth = SessionAuth::new(
            ScopeKeypair::generate().public_key(),
            confluence_core::auth::AuthExtensions::empty(),
        );
        let link = ep.open(auth, mtu_watch).await.unwrap();
        link.send(confluence_core::PacketBuf::from_payload(b"probe"))
            .await
            .unwrap();
        let mut bbuf = [0u8; 32];
        let (bn, link_local) = backend.recv_from(&mut bbuf).await.unwrap();
        assert_eq!(&bbuf[..bn], b"probe");

        // Drop live payload_mtu to 64 B -> backend reply of 100 B MUST be dropped, while 32 B succeeds!
        mtu_tx.set(64);
        poll_until(Duration::from_secs(2), || link.current_mtu() == 64).await;
        backend.send_to(&[0xCCu8; 100], link_local).await.unwrap();
        backend.send_to(b"small-reply", link_local).await.unwrap();
        let ok_pkt = tokio::time::timeout(Duration::from_secs(2), link.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ok_pkt.payload(), b"small-reply");

        // Dropping `mtu_tx` sends `None` -> `UdpForwardEndpoint` closes link promptly!
        drop(mtu_tx);
        let closed_res = tokio::time::timeout(Duration::from_secs(2), link.recv())
            .await
            .expect("link must close promptly when payload_mtu.changed() yields None");
        assert_eq!(closed_res.unwrap_err(), CoreError::Closed);
    }

    #[tokio::test]
    async fn socks5_connect_udp_associate_denylist_and_path_racer_dialer() {
        let tokio_rt = TokioRuntime::from_current();
        let rt = tokio_rt.runtime();
        let (origin, dest, _node) = setup_mem_network(&rt, Arc::new(AllowAll), None);

        let tcp_echo_addr = spawn_tcp_echo_server(&rt.spawner).await;
        let _g1 = dest
            .publish_stream_endpoint(
                "socks-tcp",
                Arc::new(TcpForwardEndpoint::new(
                    tcp_echo_addr,
                    Arc::clone(&rt.clock),
                    Arc::clone(&rt.spawner),
                )),
            )
            .unwrap();

        let (udp_echo_addr, _) = spawn_udp_echo_server(&rt.spawner).await;
        let _g2 = dest
            .publish_datagram_endpoint(
                "socks-udp",
                1152,
                Arc::new(UdpForwardEndpoint::new(
                    udp_echo_addr,
                    Arc::clone(&rt.spawner),
                )),
            )
            .unwrap();

        // Plug in `PathRacer` inside the `StreamDialer` closure to prove decoupled Seam 2 + Seam 4!
        let racer = Arc::new(PathRacer::new(Arc::clone(&rt.clock)));
        let origin_st = Arc::clone(&origin);
        let racer_dialer = stream_dialer(move |peer, endpoint| {
            let r = Arc::clone(&racer);
            let o = Arc::clone(&origin_st);
            async move {
                let paths = vec![ExplicitPath::direct(77, "mem-st", b"raced".to_vec())];
                r.race_stream(&o, peer, &endpoint, paths).await
            }
        });
        let origin_dg = Arc::clone(&origin);
        let dgram_dialer = datagram_dialer(move |peer, endpoint, min_mtu| {
            let o = Arc::clone(&origin_dg);
            async move { o.dial_datagram(peer, &endpoint, min_mtu).await }
        });

        let mapper = Arc::new(StaticTargetMapper::new());
        mapper.insert(
            Socks5Addr::Domain("echo.internal".to_owned(), 80),
            Plane::Stream,
            Socks5Target::new(dest.public_key(), "socks-tcp"),
        );
        mapper.insert(
            Socks5Addr::Ipv4(Ipv4Addr::new(10, 0, 0, 53), 53),
            Plane::Datagram,
            Socks5Target::new(dest.public_key(), "socks-udp"),
        );

        let proxy = Socks5OriginProxy::bind(
            Socks5Config::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            Arc::clone(&rt.clock),
            Arc::clone(&rt.spawner),
            racer_dialer,
            dgram_dialer,
            mapper,
        )
        .await
        .unwrap();

        // 1. SOCKS5 CONNECT to allowed domain -> E2E via PathRacer
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet_rep = [0u8; 2];
        s.read_exact(&mut greet_rep).await.unwrap();
        assert_eq!(greet_rep, [0x05, 0x00]);

        let host = b"echo.internal";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[0x05, 0x00]);

        s.write_all(b"socks5-connect-ok").await.unwrap();
        s.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        s.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"socks5-connect-ok");

        // 2. SOCKS5 CONNECT to unlisted target -> fail-closed reply 0x02 (Not Allowed)
        let mut denied_s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        denied_s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        denied_s.read_exact(&mut greet_rep).await.unwrap();
        denied_s
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
            .await
            .unwrap();
        let mut denied_rep = [0u8; 10];
        denied_s.read_exact(&mut denied_rep).await.unwrap();
        assert_eq!(denied_rep[1], 0x02);

        // 3. SOCKS5 UDP ASSOCIATE
        let mut ctrl = TcpStream::connect(proxy.local_addr()).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        ctrl.read_exact(&mut greet_rep).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut assoc_rep = [0u8; 10];
        ctrl.read_exact(&mut assoc_rep).await.unwrap();
        assert_eq!(&assoc_rep[..4], &[0x05, 0x00, 0x00, 0x01]);
        let bnd_ip = Ipv4Addr::new(assoc_rep[4], assoc_rep[5], assoc_rep[6], assoc_rep[7]);
        let bnd_port = u16::from_be_bytes([assoc_rep[8], assoc_rep[9]]);
        let bnd_addr = SocketAddr::new(bnd_ip.into(), bnd_port);

        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp.connect(bnd_addr).await.unwrap();
        let mut udp_pkt = vec![0x00, 0x00, 0x00, 0x01, 10, 0, 0, 53, 0x00, 53];
        udp_pkt.extend_from_slice(b"socks5-udp-ping");
        udp.send(&udp_pkt).await.unwrap();

        let mut udp_rx = [0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut udp_rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &udp_rx[..10],
            &[0x00, 0x00, 0x00, 0x01, 10, 0, 0, 53, 0x00, 53]
        );
        assert_eq!(&udp_rx[10..n], b"socks5-udp-ping");

        drop(ctrl);
        proxy.shutdown();
        proxy.wait_drained().await;
    }
}
