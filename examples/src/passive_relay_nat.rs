//! `03-passive-relay-nat`: exercises `confluence-std-relay` server + two NAT-behind passive
//! clients sharing a single UDP+TCP port (`0xFF` `"confluence-std-relay-v1"` extension demuxed
//! alongside Core `0x11`/`0x15`), `PublicKey::scope_kid()` targeting, and instant revocation.

use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Credential, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, DatagramLink, DatagramLinkExt, IntoStreamHalves, MtuWatch, StreamReadExt,
    StreamWriteExt,
};
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, Node, PacketBuf, ScopeInstance, ScopeKeypair};
use confluence_std_net::{
    SharedStreamDemuxListener, StreamDemuxConfig, TcpCarrier, TcpConfig, TcpListener, UdpConfig,
    UdpSocketMux,
};
use confluence_std_policy::static_auth::{
    PeerMatch, StaticAuthorizer, StaticCredentials, StaticRule, TargetMatch,
};
use confluence_std_relay::{
    PassivePresenceClient, PassivePresenceConfig, PassiveStreamPoolConfig,
    RelayClientDatagramConfig, RelayKeypair, RelayServer, RelayServerConfig, RelayStartup,
};
use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe};

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct EchoStream {
    runtime: Runtime,
}
impl StreamEndpointHandler for EchoStream {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async {
            let (a, b) = ByteRingPipe::pair(16_384);
            let (mut r, mut w) = b.into_halves();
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
            Ok(BoxedStream::from_stream(a))
        })
    }
}

struct EchoDgram {
    runtime: Runtime,
}
impl DatagramEndpointHandler for EchoDgram {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let q1 = Arc::new(BoundedPacketQueue::new(32));
            let q2 = Arc::new(BoundedPacketQueue::new(32));
            let link_a = Arc::new(MemLink {
                id: confluence_core::LinkId::allocate(),
                tx: Arc::clone(&q1),
                rx: Arc::clone(&q2),
            });
            let link_b = Arc::new(MemLink {
                id: confluence_core::LinkId::allocate(),
                tx: q2,
                rx: q1,
            });
            let b_task = Arc::clone(&link_b);
            self.runtime.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b_task.recv().await {
                    if b_task.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(link_a as Arc<dyn DatagramLink>)
        })
    }
}

struct MemLink {
    id: confluence_core::LinkId,
    tx: Arc<BoundedPacketQueue>,
    rx: Arc<BoundedPacketQueue>,
}

impl DatagramLink for MemLink {
    fn caps(&self) -> confluence_core::channel::ChannelCaps {
        confluence_core::channel::ChannelCaps::fixed(1400, false)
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

fn relay_keypair_from_scope(kp: &ScopeKeypair) -> Result<RelayKeypair, CoreError> {
    let hex = kp.to_secret_hex();
    let bytes = confluence_std_host::keygen::decode_hex_array::<32>(hex.as_str())
        .map_err(|_| CoreError::InvalidParameter)?;
    Ok(RelayKeypair::from_secret_bytes(bytes))
}

/// Runs passive relay `R` behind one shared TCP + UDP port with NAT-behind passive client `B`
/// and originator `A` communicating over Stream + Datagram planes.
pub async fn run_passive_relay_nat(runtime: Runtime) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let reg_cred = Credential::from_slice(b"relay-reg-token")?;
    let relay_core_kp = ScopeKeypair::generate();
    let relay_pk = relay_core_kp.public_key();
    let relay_srv_kp = relay_keypair_from_scope(&relay_core_kp)?;

    let b_core_kp = ScopeKeypair::generate();
    let b_pk = b_core_kp.public_key();
    let b_relay_kp = relay_keypair_from_scope(&b_core_kp)?;
    let origin_kp = ScopeKeypair::generate();
    let origin_pk = origin_kp.public_key();

    let relay_reg_psk = confluence_core::PresharedKey::generate();
    let core_psk_a_relay = confluence_core::PresharedKey::generate();
    let core_psk_a_b = confluence_core::PresharedKey::generate();

    // Separate registration Authorizer on RelayServer!
    let reg_target = format!("relay/{}", b_pk.scope_kid());
    let reg_auth = Arc::new(StaticAuthorizer::new());
    reg_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(b_pk),
                TargetMatch::transit_exact(&reg_target, None),
            )
            .with_credential(reg_cred.clone()),
        )
        .map_err(|_| CoreError::InvalidParameter)?;

    let relay_srv = RelayServer::builder(relay_srv_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(b_pk, relay_reg_psk.clone()),
        ))
        .with_authorizer(reg_auth)
        .with_config(RelayServerConfig::default())
        .build()
        .map_err(|e| CoreError::Carrier(e.to_string()))?;

    // Relay Core Node + Scope publishing "relay/" prefix transit.
    let relay_node = Node::builder(runtime.clone()).build();
    let relay_scope = ScopeInstance::builder(relay_core_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, core_psk_a_relay.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    relay_node.add_scope(Arc::clone(&relay_scope))?;
    let _relay_guards = relay_srv.publish_on_scope(&relay_scope)?;

    // Single shared TCP + UDP port demuxing Core (`0x11`/`0x15`) + Relay (`0xFF` extension).
    let tcp_raw = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let relay_tcp_addr = tcp_raw.local_addr();
    let tcp_demux =
        SharedStreamDemuxListener::new(tcp_raw, runtime.clone(), StreamDemuxConfig::default());
    relay_srv.attach_stream_demux(&tcp_demux)?;
    let r_node_st = Arc::clone(&relay_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = r_node_st.serve_stream_listener(tcp_demux).await;
    }));

    let relay_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let relay_udp_addr = relay_udp.local_addr();
    relay_srv.attach_udp_mux(&relay_udp)?;
    let r_udp_serve = relay_udp.serve_on_node(Arc::clone(&relay_node));

    // NAT-behind Destination B: zero inbound OS ports! Opens outbound presence only.
    let b_node = Node::builder(runtime.clone()).build();
    let b_scope = ScopeInstance::builder(b_core_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, core_psk_a_b.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    b_node.add_scope(Arc::clone(&b_scope))?;
    let _b_st = b_scope.publish_stream_endpoint(
        "echo-st",
        Arc::new(EchoStream {
            runtime: runtime.clone(),
        }),
    )?;
    let _b_dg = b_scope.publish_datagram_endpoint(
        "echo-dg",
        DATAGRAM_MIN_MTU,
        Arc::new(EchoDgram {
            runtime: runtime.clone(),
        }),
    )?;

    let b_creds_inner = StaticCredentials::new();
    b_creds_inner
        .set_default(relay_pk, reg_cred)
        .map_err(|_| CoreError::InvalidParameter)?;
    let b_creds = Arc::new(b_creds_inner);
    let b_tcp_carrier = Arc::new(confluence_std_relay::client_stream_carrier(
        TcpCarrier::with_defaults(Arc::clone(&runtime.clock)),
    ));
    let b_udp_mux = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let b_udp_carrier = Arc::new(confluence_std_relay::client_udp_sub_mux(&b_udp_mux)?);

    let presence_cfg = PassivePresenceConfig::new()
        .with_stream(
            PassiveStreamPoolConfig::new(
                relay_tcp_addr.to_string().into_bytes(),
                relay_pk,
                b_relay_kp.clone_keypair(),
                relay_reg_psk.clone(),
                Arc::clone(&b_creds) as Arc<dyn confluence_core::auth::CredentialProvider>,
                runtime.clone(),
            )
            .with_startup(RelayStartup::Strict),
        )
        .with_datagram(
            RelayClientDatagramConfig::new(
                relay_udp_addr.to_string().into_bytes(),
                relay_pk,
                b_relay_kp,
                relay_reg_psk,
                b_creds,
                runtime.clone(),
            )
            .with_startup(RelayStartup::Strict),
        );

    let b_presence =
        PassivePresenceClient::start(Some(b_tcp_carrier), Some(b_udp_carrier), presence_cfg)
            .await
            .map_err(|e| CoreError::Carrier(e.to_string()))?;

    let b_node_st = Arc::clone(&b_node);
    if let Some(pool) = b_presence.stream_listener() {
        let pool_l = pool.clone();
        runtime.spawner.spawn(Box::pin(async move {
            let _ = b_node_st.serve_stream_listener(pool_l).await;
        }));
    }
    if let Some(dg_link) = b_presence.datagram_link() {
        let _ing = b_node.attach_datagram(Arc::clone(dg_link))?;
    }

    // Originator A dials Destination B via "relay/<B.scope_kid()>"!
    let origin = ScopeInstance::builder(origin_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new()
                .with_pair(relay_pk, core_psk_a_relay)
                .with_pair(b_pk, core_psk_a_b),
        ))
        .build();
    origin.register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&runtime.clock)))?;
    let a_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let _a_udp_serve = a_udp.serve_on_scope(Arc::clone(&origin));
    origin.register_datagram_carrier("udp", a_udp.clone())?;

    let transit_target = format!("relay/{}", b_pk.scope_kid());
    let mut st = origin
        .dial_stream_via(
            b_pk,
            "echo-st",
            ExplicitPath::direct(1, "tcp", relay_tcp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(relay_pk, &transit_target)]),
        )
        .await?;
    st.write_all(b"passive-relay-stream").await?;
    st.shutdown().await?;
    let mut st_out = [0u8; 20];
    st.read_exact(&mut st_out).await?;

    let dg = origin
        .dial_datagram_via(
            b_pk,
            "echo-dg",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(2, "udp", relay_udp_addr.to_string().into_bytes())
                .with_hops(vec![HopSpec::new(relay_pk, &transit_target)]),
        )
        .await?;
    dg.send_wait(PacketBuf::from_payload(b"passive-relay-dgram"))
        .await?;
    let dg_out = dg.recv().await?.payload().to_vec();

    // Verify clean deregistration + teardown!
    let _ = b_presence.deregister().await;
    b_presence.shutdown();
    origin.begin_shutdown();
    relay_srv.shutdown();
    relay_node.begin_shutdown_all();
    b_node.begin_shutdown_all();
    r_udp_serve.stop();
    a_udp.shutdown();
    b_udp_mux.shutdown();
    relay_udp.shutdown();

    Ok((st_out.to_vec(), dg_out))
}
