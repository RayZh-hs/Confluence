//! `01-direct-no-host`: proves `confluence-std-host` is strictly optional.
//!
//! Assembles a complete multi-hop (`A -> H0 -> B`) TCP + UDP deployment directly on
//! `confluence_core::{Node, ScopeInstance}` using `confluence-std-tokio`, `confluence-std-net`,
//! `confluence-std-policy`, and `confluence-std-edge` with zero dependency on `confluence-std-host`.

use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::Credential;
use confluence_core::constants::DATAGRAM_MIN_MTU;
use confluence_core::path::{ExplicitPath, HopSpec};
use confluence_core::runtime::Runtime;
use confluence_core::{CoreError, Node, PacketBuf, ScopeInstance, ScopeKeypair, StaticTransit};
use confluence_std_edge::{
    TcpForwardConfig, TcpForwardEndpoint, UdpForwardConfig, UdpForwardEndpoint,
};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener, UdpConfig, UdpSocketMux};
use confluence_std_policy::qos::{QosAuthorizer, QosLimits, RateLimit};
use confluence_std_policy::static_auth::{
    PeerMatch, StaticAuthorizer, StaticCredentials, StaticRule, TargetMatch,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{
    TcpListener as TokioTcpListener, TcpStream as TokioTcpStream, UdpSocket as TokioUdpSocket,
};

/// Runs a complete direct-assembly (`A -> H0 -> B`) TCP & UDP forwarding session without
/// `confluence-std-host`.
pub async fn run_direct_no_host(runtime: Runtime) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    // 1. Local echo TCP + UDP target services behind Destination B.
    let echo_tcp = TokioTcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let echo_tcp_addr = echo_tcp
        .local_addr()
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_tcp.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let echo_udp = Arc::new(
        TokioUdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| CoreError::Carrier(e.to_string()))?,
    );
    let echo_udp_addr = echo_udp
        .local_addr()
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let echo_udp_rx = Arc::clone(&echo_udp);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = echo_udp_rx.recv_from(&mut buf).await {
            let _ = echo_udp_rx.send_to(&buf[..n], peer).await;
        }
    });

    // 2. Originator A identity + credentials.
    let origin_kp = ScopeKeypair::generate();
    let origin_pk = origin_kp.public_key();
    let shared_cred = Credential::from_slice(b"direct-no-host-secret")?;

    // 3. Destination B mounted directly onto a Node (no confluence-std-host!).
    let dest_node = Node::builder(runtime.clone()).build();
    let dest_static = Arc::new(StaticAuthorizer::new());
    dest_static
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(origin_pk),
                TargetMatch::endpoint("tcp-echo", None),
            )
            .with_credential(shared_cred.clone()),
        )
        .map_err(|_| CoreError::InvalidParameter)?;
    dest_static
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(origin_pk),
                TargetMatch::endpoint("udp-echo", None),
            )
            .with_credential(shared_cred.clone()),
        )
        .map_err(|_| CoreError::InvalidParameter)?;
    let dest_auth = Arc::new(QosAuthorizer::new(
        dest_static,
        Arc::clone(&runtime.clock),
        QosLimits::new().with_byte_rate(RateLimit::new(10_000_000, 1_000_000)),
    ));
    let dest_kp = ScopeKeypair::generate();
    let psk_a_dest = confluence_core::PresharedKey::generate();
    let dest_scope = ScopeInstance::builder(dest_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, psk_a_dest.clone()),
        ))
        .with_authorizer(dest_auth)
        .build();
    dest_node.add_scope(Arc::clone(&dest_scope))?;
    let _b_tcp_guard = dest_scope.publish_stream_endpoint(
        "tcp-echo",
        Arc::new(TcpForwardEndpoint::new(
            echo_tcp_addr,
            Arc::clone(&runtime.clock),
            Arc::clone(&runtime.spawner),
        )),
    )?;
    let _b_udp_guard = dest_scope.publish_datagram_endpoint(
        "udp-echo",
        DATAGRAM_MIN_MTU,
        Arc::new(UdpForwardEndpoint::new(
            echo_udp_addr,
            Arc::clone(&runtime.spawner),
        )),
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
    let b_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let b_udp_addr = b_udp.local_addr();
    let b_udp_serve = b_udp.serve_on_node(Arc::clone(&dest_node));
    let b_node_st = Arc::clone(&dest_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = b_node_st.serve_stream_listener(b_tcp).await;
    }));

    // 4. Intermediate Transit H0 mounted directly onto its own Node.
    let hop_node = Node::builder(runtime.clone()).build();
    let hop_auth = Arc::new(StaticAuthorizer::new());
    hop_auth
        .add_rule(
            StaticRule::new(
                PeerMatch::Exact(origin_pk),
                TargetMatch::transit_exact("hop-b", None),
            )
            .with_credential(shared_cred.clone()),
        )
        .map_err(|_| CoreError::InvalidParameter)?;
    let hop_kp = ScopeKeypair::generate();
    let psk_a_hop = confluence_core::PresharedKey::generate();
    let hop_scope = ScopeInstance::builder(hop_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, psk_a_hop.clone()),
        ))
        .with_authorizer(hop_auth)
        .build();
    hop_node.add_scope(Arc::clone(&hop_scope))?;
    let hop_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let hop_udp_addr = hop_udp.local_addr();
    let hop_tcp = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let hop_tcp_addr = hop_tcp.local_addr();
    let _h_st_guard = hop_scope.publish_stream_transit(
        "hop-b",
        Arc::new(StaticTransit::new(
            Arc::new(TcpCarrier::with_defaults(Arc::clone(&runtime.clock))),
            b_tcp_addr.to_string().into_bytes(),
        )),
    )?;
    let _h_dg_guard = hop_scope.publish_datagram_transit(
        "hop-b",
        Arc::new(StaticTransit::new(
            Arc::new(hop_udp.clone()),
            b_udp_addr.to_string().into_bytes(),
        )),
    )?;
    let h_udp_serve = hop_udp.serve_on_node(Arc::clone(&hop_node));
    let h_node_st = Arc::clone(&hop_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = h_node_st.serve_stream_listener(hop_tcp).await;
    }));

    // 5. Originator A ScopeInstance with StaticCredentials.
    let dest_pk = dest_scope.public_key();
    let hop_pk = hop_scope.public_key();
    let creds = StaticCredentials::new();
    creds
        .set_default(dest_pk, shared_cred.clone())
        .map_err(|_| CoreError::InvalidParameter)?;
    creds
        .set_default(hop_pk, shared_cred)
        .map_err(|_| CoreError::InvalidParameter)?;
    let orig_udp = UdpSocketMux::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        UdpConfig::default(),
        runtime.clone(),
    )
    .await?;
    let origin_psks = Arc::new(
        confluence_core::PskStore::new()
            .with_pair(dest_pk, psk_a_dest)
            .with_pair(hop_pk, psk_a_hop),
    );
    let origin = ScopeInstance::builder(origin_kp, runtime.clone())
        .with_psk_provider(origin_psks)
        .with_credentials(Arc::new(creds))
        .build();
    let _o_udp_serve = orig_udp.serve_on_scope(Arc::clone(&origin));
    origin.register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&runtime.clock)))?;
    origin.register_datagram_carrier("udp", orig_udp.clone())?;

    // 6. Serve local TCP + UDP forwarders via confluence-std-edge directly on ScopeInstance!
    let o_st = Arc::clone(&origin);
    let fwd_tcp = confluence_std_edge::serve_local_tcp_with_dialer(
        TcpForwardConfig::new(
            "127.0.0.1:0"
                .parse()
                .map_err(|_| CoreError::InvalidParameter)?,
        ),
        Arc::clone(&runtime.clock),
        Arc::clone(&runtime.spawner),
        move || {
            let s = Arc::clone(&o_st);
            let loc = hop_tcp_addr.to_string().into_bytes();
            async move {
                s.dial_stream_via(
                    dest_pk,
                    "tcp-echo",
                    ExplicitPath::direct(1, "tcp", loc)
                        .with_hops(vec![HopSpec::new(hop_pk, "hop-b")]),
                )
                .await
            }
        },
    )
    .await
    .map_err(|e| CoreError::Carrier(e.to_string()))?;

    let o_dg = Arc::clone(&origin);
    let fwd_udp = confluence_std_edge::serve_local_udp_with_dialer(
        UdpForwardConfig::new(
            "127.0.0.1:0"
                .parse()
                .map_err(|_| CoreError::InvalidParameter)?,
        ),
        Arc::clone(&runtime.clock),
        Arc::clone(&runtime.spawner),
        move || {
            let s = Arc::clone(&o_dg);
            let loc = hop_udp_addr.to_string().into_bytes();
            async move {
                s.dial_datagram_via(
                    dest_pk,
                    "udp-echo",
                    DATAGRAM_MIN_MTU,
                    ExplicitPath::direct(2, "udp", loc)
                        .with_hops(vec![HopSpec::new(hop_pk, "hop-b")]),
                )
                .await
            }
        },
    )
    .await
    .map_err(|e| CoreError::Carrier(e.to_string()))?;

    // Exercise forwarded TCP + UDP traffic end-to-end!
    let mut client_tcp = TokioTcpStream::connect(fwd_tcp.local_addr())
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    client_tcp
        .write_all(b"direct-no-host-tcp")
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let mut tcp_out = [0u8; 18];
    client_tcp
        .read_exact(&mut tcp_out)
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;

    let client_udp = TokioUdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    client_udp
        .send_to(b"direct-no-host-udp", fwd_udp.local_addr())
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;
    let mut udp_buf = [0u8; 64];
    let (n, _) = client_udp
        .recv_from(&mut udp_buf)
        .await
        .map_err(|e| CoreError::Carrier(e.to_string()))?;

    // Clean teardown
    fwd_tcp.shutdown();
    fwd_udp.shutdown();
    origin.begin_shutdown();
    hop_node.begin_shutdown_all();
    dest_node.begin_shutdown_all();
    runtime.clock.sleep(Duration::from_millis(20)).await;
    h_udp_serve.stop();
    b_udp_serve.stop();
    orig_udp.shutdown();
    hop_udp.shutdown();
    b_udp.shutdown();

    let _ = PacketBuf::from_payload(&udp_buf[..n]);
    Ok((tcp_out.to_vec(), udp_buf[..n].to_vec()))
}
