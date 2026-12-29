//! `05-nested-overlay`: mounts an inner `ScopeInstance` directly over outer `E2eDatagram`
//! (`NestedOverlayOrigin::wrap_datagram`) and outer `E2eStream` (`NestedOverlayOrigin::wrap_stream`)
//! bridged by `NestedOverlayEndpoint` on the outer Destination.

use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease, SessionAuth};
use confluence_core::channel::{
    BoxedStream, DatagramLink, DatagramLinkExt, IntoStreamHalves, MtuWatch, StreamReadExt,
    StreamWriteExt,
};
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, Node, PacketBuf, ScopeInstance, ScopeKeypair};
use confluence_std_edge::{
    NestedDatagramCarrier, NestedIngressTarget, NestedOverlayConfig, NestedOverlayEndpoint,
    NestedStreamCarrier, datagram_dialer, stream_dialer,
};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener, UdpConfig, UdpSocketMux};
use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe};

struct AllowAll;
impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

struct InnerEchoStream {
    runtime: Runtime,
}
impl StreamEndpointHandler for InnerEchoStream {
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

struct InnerEchoDgram {
    runtime: Runtime,
}
impl DatagramEndpointHandler for InnerEchoDgram {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async {
            let q1 = Arc::new(BoundedPacketQueue::new(32));
            let q2 = Arc::new(BoundedPacketQueue::new(32));
            let a = Arc::new(QueueLink {
                id: confluence_core::LinkId::allocate(),
                tx: Arc::clone(&q1),
                rx: Arc::clone(&q2),
            });
            let b = Arc::new(QueueLink {
                id: confluence_core::LinkId::allocate(),
                tx: q2,
                rx: q1,
            });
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
    tx: Arc<BoundedPacketQueue>,
    rx: Arc<BoundedPacketQueue>,
}

impl DatagramLink for QueueLink {
    fn caps(&self) -> confluence_core::channel::ChannelCaps {
        confluence_core::channel::ChannelCaps::fixed(DATAGRAM_MIN_MTU, false)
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

/// Runs an inner Trust Scope (`inner_a -> inner_b`) nested inside an outer Trust Scope
/// (`outer_a -> outer_b`) on both Stream and Datagram planes.
pub async fn run_nested_overlay(runtime: Runtime) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let inner_a_kp = ScopeKeypair::generate();
    let inner_b_kp = ScopeKeypair::generate();
    let outer_a_kp = ScopeKeypair::generate();
    let outer_b_kp = ScopeKeypair::generate();
    let inner_psk = confluence_core::PresharedKey::generate();
    let outer_psk = confluence_core::PresharedKey::generate();

    // 1. Inner Destination Scope mounted on `inner_b_node`.
    let inner_b_node = Node::builder(runtime.clone()).build();
    let inner_b_scope = ScopeInstance::builder(inner_b_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(inner_a_kp.public_key(), inner_psk.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let inner_b_pk = inner_b_scope.public_key();
    inner_b_node.add_scope(Arc::clone(&inner_b_scope))?;
    let _in_st_guard = inner_b_scope.publish_stream_endpoint(
        "inner-st",
        Arc::new(InnerEchoStream {
            runtime: runtime.clone(),
        }),
    )?;
    let _in_dg_guard = inner_b_scope.publish_datagram_endpoint(
        "inner-dg",
        DATAGRAM_MIN_MTU,
        Arc::new(InnerEchoDgram {
            runtime: runtime.clone(),
        }),
    )?;

    // 2. Outer Destination Scope bridging outer sessions directly into `inner_b_node`!
    let outer_b_node = Node::builder(runtime.clone()).build();
    let outer_b_scope = ScopeInstance::builder(outer_b_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(outer_a_kp.public_key(), outer_psk.clone()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let outer_b_pk = outer_b_scope.public_key();
    outer_b_node.add_scope(Arc::clone(&outer_b_scope))?;

    let nested_ep = Arc::new(NestedOverlayEndpoint::new(
        NestedIngressTarget::node(&inner_b_node),
        Arc::clone(&runtime.spawner),
        NestedOverlayConfig::default(),
    ));
    let _out_st_guard = outer_b_scope.publish_stream_endpoint(
        "nested-tunnel-st",
        Arc::clone(&nested_ep) as Arc<dyn StreamEndpointHandler>,
    )?;
    let _out_dg_guard = outer_b_scope.publish_datagram_endpoint(
        "nested-tunnel-dg",
        DATAGRAM_MIN_MTU + 30,
        nested_ep,
    )?;

    let out_tcp = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let out_tcp_addr = out_tcp.local_addr();
    let ob_st = Arc::clone(&outer_b_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = ob_st.serve_stream_listener(out_tcp).await;
    }));

    let out_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let out_udp_addr = out_udp.local_addr();
    let ob_udp_serve = out_udp.serve_on_node(Arc::clone(&outer_b_node));

    // 3. Outer Originator Scope.
    let outer_a = ScopeInstance::builder(outer_a_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(outer_b_pk, outer_psk),
        ))
        .build();
    outer_a
        .register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&runtime.clock)))?;
    let oa_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let _oa_udp_serve = oa_udp.serve_on_scope(Arc::clone(&outer_a));
    outer_a.register_datagram_carrier("udp", oa_udp.clone())?;

    // 4. Inner Originator Scope registering `NestedStreamCarrier` + `NestedDatagramCarrier`.
    let inner_a = ScopeInstance::builder(inner_a_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(inner_b_pk, inner_psk),
        ))
        .build();
    let oa_st = Arc::clone(&outer_a);
    let tcp_loc = out_tcp_addr.to_string().into_bytes();
    let nested_st_carrier = NestedStreamCarrier::fixed(
        stream_dialer(move |_peer, _ep| {
            let s = Arc::clone(&oa_st);
            let l = tcp_loc.clone();
            async move {
                s.dial_stream_via(
                    outer_b_pk,
                    "nested-tunnel-st",
                    ExplicitPath::direct(1, "tcp", l),
                )
                .await
            }
        }),
        outer_b_pk,
        "nested-tunnel-st",
    );

    let oa_dg = Arc::clone(&outer_a);
    let udp_loc = out_udp_addr.to_string().into_bytes();
    let nested_dg_carrier = NestedDatagramCarrier::fixed(
        datagram_dialer(move |_peer, _ep, _min_mtu| {
            let s = Arc::clone(&oa_dg);
            let l = udp_loc.clone();
            async move {
                s.dial_datagram_via(
                    outer_b_pk,
                    "nested-tunnel-dg",
                    DATAGRAM_MIN_MTU + 30,
                    ExplicitPath::direct(2, "udp", l),
                )
                .await
            }
        }),
        outer_b_pk,
        "nested-tunnel-dg",
    );

    inner_a.register_stream_carrier("nested-st", nested_st_carrier)?;
    inner_a.register_datagram_carrier("nested-dg", nested_dg_carrier)?;

    let mut st = inner_a
        .dial_stream_via(
            inner_b_pk,
            "inner-st",
            ExplicitPath::direct(3, "nested-st", b"outer-b".to_vec()),
        )
        .await?;
    st.write_all(b"nested-stream-ok").await?;
    st.shutdown().await?;
    let mut st_out = [0u8; 16];
    st.read_exact(&mut st_out).await?;

    let dg = inner_a
        .dial_datagram_via(
            inner_b_pk,
            "inner-dg",
            DATAGRAM_MIN_MTU,
            ExplicitPath::direct(4, "nested-dg", b"outer-b".to_vec()),
        )
        .await?;
    dg.send_wait(PacketBuf::from_payload(b"nested-dgram-ok"))
        .await?;
    let dg_out = dg.recv().await?.payload().to_vec();

    dg.close();
    inner_a.begin_shutdown();
    outer_a.begin_shutdown();
    inner_b_node.begin_shutdown_all();
    outer_b_node.begin_shutdown_all();
    ob_udp_serve.stop();
    oa_udp.shutdown();
    out_udp.shutdown();

    Ok((st_out.to_vec(), dg_out))
}
