//! **ADV-02** End-to-End Integration Proof:
//! `PmtuCarrier<NoiseLinkDatagramCarrier<UdpSocketMux(InterfaceCeiling)>>` live loopback E2E
//! discovery above `1232 B` delivering a `>= 1300 B` E2E Confluence Core datagram with ZERO
//! Core PR and ZERO UDP byte-peeking!

#![cfg(all(feature = "pmtu", feature = "noise"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener, MtuWatch,
};
use confluence_core::constants::{DATAGRAM_MTU, DG_OVERHEAD};
use confluence_core::handler::DatagramEndpointHandler;
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::MemoryDatagramPair;
use confluence_core::{CoreError, Node, PacketBuf, ScopeKeypair};
use confluence_std_net::addr::format_socket_addr_locator;
use confluence_std_net::udp::{UdpConfig, UdpMtuMode, UdpSocketMux};
use confluence_std_tokio::tokio_runtime;
use confluence_std_transport::noise::{
    LinkKeypair, NoiseLinkConfig, NoiseLinkDatagramCarrier, NoiseLinkDatagramListener,
    PeerKeyPolicy,
};
use confluence_std_transport::pmtu::{PmtuCarrier, PmtuConfig, PmtuListener};

struct AllowAll;

impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct EchoDatagramEndpoint {
    runtime: confluence_core::runtime::Runtime,
}

impl DatagramEndpointHandler for EchoDatagramEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        let spawner = Arc::clone(&self.runtime.spawner);
        Box::pin(async move {
            // Give the local in-process echo bridge generous capacity (>= 2048 B) so the real
            // end-to-end bottleneck is strictly the stacked `Pmtu<Noise<Udp>>` loopback link.
            let pair = MemoryDatagramPair::pair(2048);
            let b_link = Arc::new(pair.b);
            let _watch = payload_mtu;
            spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b_link.recv().await {
                    if b_link.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(Arc::new(pair.a) as Arc<dyn DatagramLink>)
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adv02_stacked_pmtu_noise_udp_live_loopback_e2e_above_1232() {
    let rt = tokio_runtime(tokio::runtime::Handle::current());

    let client_link_kp = LinkKeypair::generate();
    let server_link_kp = LinkKeypair::generate();

    // Configure BOTH loopback UDP sockets with `UdpMtuMode::InterfaceCeiling` (`1472 B` IPv4),
    // and bind the server in Pattern A opaque mode gated strictly by `NoiseOpeningPredicate`
    // (stack-only pre-DH `mac1` check on `0x01` `NOISE_LINK_HS_INIT`, ZERO Core byte-peeking!).
    let udp_cfg = UdpConfig::default().with_mtu_mode(UdpMtuMode::InterfaceCeiling);
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let server_udp = UdpSocketMux::bind_opaque(
        loopback,
        udp_cfg,
        rt.clone(),
        server_link_kp.opening_predicate().into_fn(),
    )
    .await
    .unwrap();
    let server_addr = server_udp.local_addr();

    let client_udp = UdpSocketMux::bind_opaque(
        loopback,
        udp_cfg,
        rt.clone(),
        client_link_kp.opening_predicate().into_fn(),
    )
    .await
    .unwrap();

    // Stack Layer 1 wrappers: `PmtuCarrier<NoiseLinkDatagramCarrier<UdpSocketMux>>`!
    // Expected arithmetic:
    //   Udp(InterfaceCeiling) = 1472 B
    //   NoiseLink overhead    = 29 B  -> NoiseLink::caps().mtu() = 1443 B
    //   PmtuData overhead     = 1 B   -> Pmtu probe ceiling      = 1442 B
    //   Core DG_OVERHEAD      = 30 B  -> E2E max_payload         = 1412 B (>= 1300 B!)
    let noise_carrier = test_noise_dg_carrier(
        client_udp,
        client_link_kp.clone(),
        server_link_kp.public_key(),
        NoiseLinkConfig::default(),
        rt.clone(),
    );
    let pmtu_carrier = PmtuCarrier::new(noise_carrier, PmtuConfig::default(), rt.clone());

    let noise_listener = test_noise_dg_listener(
        server_udp,
        server_link_kp,
        PeerKeyPolicy::AllowedKeys(vec![client_link_kp.public_key()]),
        NoiseLinkConfig::default(),
        rt.clone(),
    );
    let pmtu_listener = PmtuListener::new(noise_listener, PmtuConfig::default(), rt.clone());

    assert_eq!(pmtu_carrier.caps().mtu(), 1472 - 29 - 1);

    // Build full Confluence Core Originator & Destination Nodes/Scopes.
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), rt.clone())
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let dest_node = Node::builder(rt.clone()).build();
    dest_node.add_scope(Arc::clone(&dest)).unwrap();

    origin
        .register_datagram_carrier("stacked", pmtu_carrier)
        .unwrap();
    let _ep_guard = dest
        .publish_datagram_endpoint(
            "echo-dg",
            DATAGRAM_MTU,
            Arc::new(EchoDatagramEndpoint {
                runtime: rt.clone(),
            }),
        )
        .unwrap();

    // Serve accepted `PmtuLink`s directly into `dest_node`.
    let dest_node_srv = Arc::clone(&dest_node);
    let listener_srv = pmtu_listener.clone();
    let srv_handle = tokio::spawn(async move {
        while let Ok(link) = listener_srv.accept_link().await {
            let _ = dest_node_srv.attach_datagram(link);
        }
    });

    // Dial E2E Datagram session over the live loopback stacked carrier!
    let locator = format_socket_addr_locator(server_addr);
    let path = ExplicitPath::direct(1, "stacked", locator);
    let e2e = origin
        .dial_datagram_via(dest.public_key(), "echo-dg", DATAGRAM_MTU, path)
        .await
        .expect("E2E datagram dial over Pmtu<Noise<Udp>> succeeds");

    // Wait for RFC 8899 DPLPMTUD + Core `DG_MTU` to discover and propagate MTU above `1330 B`
    // (`max_payload >= 1300 B`, expected `1412 B`)!
    let mut payload_watch = e2e.payload_mtu_watch();
    let mut live_max_payload = payload_watch.sample();
    tokio::time::timeout(Duration::from_secs(5), async {
        while live_max_payload < 1300 {
            if let Some(next) = payload_watch.changed().await {
                live_max_payload = next;
            } else {
                break;
            }
        }
    })
    .await
    .expect("DPLPMTUD + Core DG_MTU must converge above 1300 B E2E payload within 5s");

    assert!(
        live_max_payload >= 1300,
        "expected E2E max_payload >= 1300 B, got {live_max_payload}"
    );
    assert!(
        e2e.mtu() >= 1300 + DG_OVERHEAD as u16,
        "expected Core path_mtu >= 1330 B, got {}",
        e2e.mtu()
    );

    // Send a live `1350 B` (`>= 1300 B`, well above the `1232 B` baseline!) E2E datagram and
    // verify byte-for-byte loopback echo through Pmtu -> Noise -> Udp -> Noise -> Pmtu -> Core!
    let big_payload: Vec<u8> = (0..1350usize)
        .map(|i| ((i * 29 + 11) & 0xFF) as u8)
        .collect();
    e2e.send_wait(PacketBuf::from_payload(&big_payload))
        .await
        .expect("sending 1350 B E2E datagram succeeds");

    let echoed = tokio::time::timeout(Duration::from_secs(5), e2e.recv())
        .await
        .expect("echo arrives within 5s")
        .expect("E2E recv succeeds");
    assert_eq!(echoed.payload(), big_payload.as_slice());

    srv_handle.abort();
}

#[allow(dead_code)]
fn test_noise_dg_carrier<C: confluence_core::channel::DatagramCarrier>(
    inner: C,
    local_key: LinkKeypair,
    responder_pk: confluence_core::PublicKey,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkDatagramCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    NoiseLinkDatagramCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

#[allow(dead_code)]
fn test_noise_dg_listener<L: confluence_core::channel::DatagramListener>(
    inner: L,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkDatagramListener<L> {
    let psks = std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    NoiseLinkDatagramListener::new(inner, local_key, policy, psks, config, runtime)
}

#[allow(dead_code)]
fn test_noise_st_carrier<C: confluence_core::channel::StreamCarrier>(
    inner: C,
    local_key: LinkKeypair,
    responder_pk: confluence_core::PublicKey,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_transport::NoiseLinkStreamCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    confluence_std_transport::NoiseLinkStreamCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

#[allow(dead_code)]
fn test_noise_st_listener<L: confluence_core::channel::StreamListener>(
    inner: L,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> confluence_std_transport::NoiseLinkStreamListener<L> {
    let psks = std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    confluence_std_transport::NoiseLinkStreamListener::new(inner, local_key, policy, psks, config, runtime)
}
