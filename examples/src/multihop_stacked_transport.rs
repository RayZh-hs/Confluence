//! `02-multihop-stacked-transport`: exercises multi-hop `A -> H0 -> B` over stacked
//! `PmtuCarrier<NoiseLinkDatagramCarrier<UdpSocketMux(InterfaceCeiling)>>` on the Datagram plane
//! and `MuxStreamCarrier<TlsStreamCarrier<TcpCarrier>>` on the Stream plane.

use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, DatagramLink, DatagramLinkExt, IntoStreamHalves, MtuWatch, StreamReadExt,
    StreamWriteExt,
};
use confluence_core::constants::{DATAGRAM_MIN_MTU, DATAGRAM_MTU};
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, Node, PacketBuf, ScopeInstance, ScopeKeypair, StaticTransit};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener, UdpConfig, UdpMtuMode, UdpSocketMux};
use confluence_std_transport::{
    LinkKeypair, MuxConfig, MuxStreamCarrier, MuxStreamListener, NoiseLinkConfig,
    NoiseLinkDatagramCarrier, NoiseLinkDatagramListener, PeerKeyPolicy, PmtuCarrier, PmtuConfig,
    PmtuListener, ServerNameSelector, TlsConfig, TlsStreamCarrier, TlsStreamListener,
    tls13_client_config, tls13_server_config,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct EchoStreamEndpoint {
    runtime: Runtime,
}
impl StreamEndpointHandler for EchoStreamEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async {
            let pair = confluence_std_util::queue::ByteRingPipe::pair(16_384);
            let (mut r, mut w) = pair.1.into_halves();
            self.runtime.spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 512];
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
            Ok(BoxedStream::from_stream(pair.0))
        })
    }
}

struct EchoDgramEndpoint {
    runtime: Runtime,
}
impl DatagramEndpointHandler for EchoDgramEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let (a, b) = memory_queue_link_pair(DATAGRAM_MTU);
            let b_task = Arc::clone(&b);
            self.runtime.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b_task.recv().await {
                    if b_task.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(a as Arc<dyn DatagramLink>)
        })
    }
}

struct QueueLink {
    id: confluence_core::LinkId,
    mtu: u16,
    tx: Arc<confluence_std_util::queue::BoundedPacketQueue>,
    rx: Arc<confluence_std_util::queue::BoundedPacketQueue>,
}

impl DatagramLink for QueueLink {
    fn caps(&self) -> confluence_core::channel::ChannelCaps {
        confluence_core::channel::ChannelCaps::fixed(self.mtu, false)
    }

    fn poll_send_ready(
        &self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<(), CoreError>> {
        self.tx.poll_push_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), confluence_core::channel::TrySendError> {
        self.tx.try_push(packet)
    }

    fn poll_recv(
        &self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<PacketBuf, CoreError>> {
        self.rx.poll_pop(cx)
    }

    fn link_id(&self) -> confluence_core::LinkId {
        self.id
    }
}

fn memory_queue_link_pair(mtu: u16) -> (Arc<QueueLink>, Arc<QueueLink>) {
    let ab = Arc::new(confluence_std_util::queue::BoundedPacketQueue::new(32));
    let ba = Arc::new(confluence_std_util::queue::BoundedPacketQueue::new(32));
    (
        Arc::new(QueueLink {
            id: confluence_core::LinkId::allocate(),
            mtu,
            tx: Arc::clone(&ab),
            rx: Arc::clone(&ba),
        }),
        Arc::new(QueueLink {
            id: confluence_core::LinkId::allocate(),
            mtu,
            tx: ba,
            rx: ab,
        }),
    )
}

fn generate_self_signed_tls()
-> Result<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>), CoreError> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert_der.clone())
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let server = tls13_server_config(vec![cert_der], key_der)
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let client = tls13_client_config(roots).map_err(|e| CoreError::Carrier(e.to_string()))?;
    Ok((server, client))
}

/// Runs `A -> H0 -> B` over `PmtuCarrier<NoiseLink<UdpSocketMux(InterfaceCeiling)>>` and
/// `MuxStreamCarrier<TlsStreamCarrier<TcpCarrier>>`.
pub async fn run_multihop_stacked_transport(
    runtime: Runtime,
) -> Result<(Vec<u8>, Vec<u8>, u16), CoreError> {
    let (tls_server_cfg, tls_client_cfg) = generate_self_signed_tls()?;
    let tls_name = ServerName::try_from("localhost").map_err(|_| CoreError::InvalidParameter)?;

    let b_noise_kp = LinkKeypair::generate();
    let b_noise_pk = b_noise_kp.public_key();
    let h0_noise_kp = LinkKeypair::generate();
    let h0_noise_pk = h0_noise_kp.public_key();
    let a_noise_kp = LinkKeypair::generate();
    let a_noise_pk = a_noise_kp.public_key();

    let link_psk_a_h0 = confluence_core::PresharedKey::generate();
    let link_psk_h0_b = confluence_core::PresharedKey::generate();

    let origin_kp = ScopeKeypair::generate();
    let origin_pk = origin_kp.public_key();
    let hop_kp = ScopeKeypair::generate();
    let dest_kp = ScopeKeypair::generate();
    let core_psk_a_h0 = confluence_core::PresharedKey::generate();
    let core_psk_a_b = confluence_core::PresharedKey::generate();

    // Destination B: UdpSocketMux(InterfaceCeiling) -> NoiseLink -> PmtuListener,
    //                TcpListener -> TlsStreamListener -> MuxStreamListener.
    let dest_node = Node::builder(runtime.clone()).build();
    let dest_scope = ScopeInstance::builder(dest_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, core_psk_a_b.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    dest_node.add_scope(Arc::clone(&dest_scope))?;
    let _b_st = dest_scope.publish_stream_endpoint(
        "echo-st",
        Arc::new(EchoStreamEndpoint {
            runtime: runtime.clone(),
        }),
    )?;
    let _b_dg = dest_scope.publish_datagram_endpoint(
        "echo-dg",
        DATAGRAM_MIN_MTU,
        Arc::new(EchoDgramEndpoint {
            runtime: runtime.clone(),
        }),
    )?;

    let b_tcp = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let b_tcp_addr = b_tcp.local_addr();
    let b_tls_listener = TlsStreamListener::new(
        b_tcp,
        Arc::clone(&tls_server_cfg),
        TlsConfig::default(),
        runtime.clone(),
    );
    let b_mux_listener =
        MuxStreamListener::new(b_tls_listener, MuxConfig::default(), runtime.clone());
    let b_node_st = Arc::clone(&dest_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = b_node_st.serve_stream_listener(b_mux_listener).await;
    }));

    let b_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        runtime.clone(),
        b_noise_kp.opening_predicate().into_fn(),
    )
    .await?;
    let b_udp_addr = b_udp.local_addr();
    let b_noise_listener = NoiseLinkDatagramListener::new(
        b_udp.clone(),
        b_noise_kp,
        PeerKeyPolicy::AllowAny,
        Arc::new(
            confluence_core::PskStore::new().with_pair(h0_noise_pk, link_psk_h0_b.clone()),
        ),
        NoiseLinkConfig::default(),
        runtime.clone(),
    );
    let b_pmtu_listener = PmtuListener::new(
        b_noise_listener,
        PmtuConfig::default().with_probe_enabled(true),
        runtime.clone(),
    );
    let b_node_dg = Arc::clone(&dest_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = b_node_dg.serve_datagram_listener(b_pmtu_listener).await;
    }));

    // Intermediate Hop H0: accepts stacked Mux<Tls<Tcp>> and Pmtu<Noise<Udp>>, forwards via StaticTransit!
    let hop_node = Node::builder(runtime.clone()).build();
    let hop_scope = ScopeInstance::builder(hop_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, core_psk_a_h0.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    hop_node.add_scope(Arc::clone(&hop_scope))?;

    let h0_tcp = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let h0_tcp_addr = h0_tcp.local_addr();
    let h0_tls_listener = TlsStreamListener::new(
        h0_tcp,
        tls_server_cfg,
        TlsConfig::default(),
        runtime.clone(),
    );
    let h0_mux_listener =
        MuxStreamListener::new(h0_tls_listener, MuxConfig::default(), runtime.clone());
    let h0_node_st = Arc::clone(&hop_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = h0_node_st.serve_stream_listener(h0_mux_listener).await;
    }));

    let h0_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        runtime.clone(),
        h0_noise_kp.opening_predicate().into_fn(),
    )
    .await?;
    let h0_udp_addr = h0_udp.local_addr();
    let h0_noise_in = NoiseLinkDatagramListener::new(
        h0_udp.clone(),
        h0_noise_kp.clone(),
        PeerKeyPolicy::AllowAny,
        Arc::new(
            confluence_core::PskStore::new().with_pair(a_noise_pk, link_psk_a_h0.clone()),
        ),
        NoiseLinkConfig::default(),
        runtime.clone(),
    );
    let h0_pmtu_in = PmtuListener::new(
        h0_noise_in,
        PmtuConfig::default().with_probe_enabled(true),
        runtime.clone(),
    );
    let h0_node_dg = Arc::clone(&hop_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = h0_node_dg.serve_datagram_listener(h0_pmtu_in).await;
    }));

    let h0_out_st = MuxStreamCarrier::new(
        TlsStreamCarrier::new(
            TcpCarrier::with_defaults(Arc::clone(&runtime.clock)),
            Arc::clone(&tls_client_cfg),
            ServerNameSelector::Fixed(tls_name.clone()),
            TlsConfig::default(),
            runtime.clone(),
        ),
        MuxConfig::default(),
        runtime.clone(),
    );
    let h0_out_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        runtime.clone(),
        |_| false,
    )
    .await?;
    let h0_out_dg = PmtuCarrier::new(
        NoiseLinkDatagramCarrier::new(
            h0_out_udp.clone(),
            h0_noise_kp,
            b_noise_pk,
            link_psk_h0_b,
            NoiseLinkConfig::default(),
            runtime.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(true),
        runtime.clone(),
    );

    let _h0_g1 = hop_scope.publish_stream_transit(
        "hop-b",
        Arc::new(StaticTransit::new(
            Arc::new(h0_out_st),
            b_tcp_addr.to_string().into_bytes(),
        )),
    )?;
    let _h0_g2 = hop_scope.publish_datagram_transit(
        "hop-b",
        Arc::new(StaticTransit::new(
            Arc::new(h0_out_dg),
            b_udp_addr.to_string().into_bytes(),
        )),
    )?;

    // Originator A: registers Mux<Tls<Tcp>> and Pmtu<Noise<Udp(InterfaceCeiling)>>.
    let hop_pk = hop_scope.public_key();
    let dest_pk = dest_scope.public_key();
    let origin = ScopeInstance::builder(origin_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new()
                .with_pair(hop_pk, core_psk_a_h0)
                .with_pair(dest_pk, core_psk_a_b),
        ))
        .build();
    let a_out_st = MuxStreamCarrier::new(
        TlsStreamCarrier::new(
            TcpCarrier::with_defaults(Arc::clone(&runtime.clock)),
            tls_client_cfg,
            ServerNameSelector::Fixed(tls_name),
            TlsConfig::default(),
            runtime.clone(),
        ),
        MuxConfig::default(),
        runtime.clone(),
    );
    let a_udp = UdpSocketMux::bind_opaque(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling),
        runtime.clone(),
        |_| false,
    )
    .await?;
    let a_out_dg = PmtuCarrier::new(
        NoiseLinkDatagramCarrier::new(
            a_udp.clone(),
            a_noise_kp,
            h0_noise_pk,
            link_psk_a_h0,
            NoiseLinkConfig::default(),
            runtime.clone(),
        ),
        PmtuConfig::default().with_probe_enabled(true),
        runtime.clone(),
    );
    origin.register_stream_carrier("mux-tls-tcp", a_out_st)?;
    origin.register_datagram_carrier("pmtu-noise-udp", a_out_dg)?;

    let mut st = origin
        .dial_stream_via(
            dest_pk,
            "echo-st",
            ExplicitPath::direct(1, "mux-tls-tcp", h0_tcp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(hop_pk, "hop-b")]),
        )
        .await?;
    st.write_all(b"stacked-mux-tls-tcp").await?;
    st.shutdown().await?;
    let mut st_out = [0u8; 19];
    st.read_exact(&mut st_out).await?;

    let dg = origin
        .dial_datagram_via(
            dest_pk,
            "echo-dg",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(2, "pmtu-noise-udp", h0_udp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(hop_pk, "hop-b")]),
        )
        .await?;
    // Allow brief DPLPMTUD probe convergence over loopback.
    runtime.clock.sleep(Duration::from_millis(80)).await;
    let observed_mtu = dg.mtu();
    dg.send_wait(PacketBuf::from_payload(b"stacked-pmtu-noise-udp"))
        .await?;
    let dg_out = dg.recv().await?.payload().to_vec();

    dg.close();
    origin.begin_shutdown();
    hop_node.begin_shutdown_all();
    dest_node.begin_shutdown_all();
    a_udp.shutdown();
    h0_out_udp.shutdown();
    h0_udp.shutdown();
    b_udp.shutdown();

    Ok((st_out.to_vec(), dg_out, observed_mtu))
}
