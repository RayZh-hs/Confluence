//! `04-policy-qos-routing`: exercises 125-byte Ed25519 capability tokens (`CaAuthorizer` +
//! `TokenIssuer` + per-peer serial CRL), `QosAuthorizer` (`RateLimit`, `ConcurrencyLimiter`),
//! `FailoverPathSource`, and `PathRacer` Happy Eyeballs racing.

use core::time::Duration;
use std::sync::Arc;

use confluence_core::auth::{Credential, SessionAuth};
use confluence_core::channel::{BoxedStream, IntoStreamHalves, StreamReadExt, StreamWriteExt};
use confluence_core::handler::StreamEndpointHandler;
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, Node, Plane, ScopeInstance, ScopeKeypair};
use confluence_std_net::{TcpCarrier, TcpConfig, TcpListener};
use confluence_std_policy::ca::{CaAuthorizer, CapabilityClaims, TokenIssuer, TokenSpec};
use confluence_std_policy::qos::{QosAuthorizer, QosDecision, QosLimits, RateLimit};
use confluence_std_policy::static_auth::StaticCredentials;
use confluence_std_routing::{FailoverPathSource, PathRacer, RouteCandidate, StaticPathTable};
use confluence_std_util::queue::ByteRingPipe;

struct RoleCheckingEcho {
    runtime: Runtime,
}

impl StreamEndpointHandler for RoleCheckingEcho {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let Some(claims) = auth.context::<CapabilityClaims>() else {
                return Err(CoreError::Denied);
            };
            if claims.role_id != 42 {
                return Err(CoreError::Denied);
            }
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

/// Runs `CaAuthorizer` + `QosAuthorizer` + `FailoverPathSource` + `PathRacer` end-to-end,
/// including CRL revocation of serial #1 after transfer.
pub async fn run_policy_qos_routing(runtime: Runtime) -> Result<Vec<u8>, CoreError> {
    let origin_kp = ScopeKeypair::generate();
    let origin_pk = origin_kp.public_key();
    let dest_kp = ScopeKeypair::generate();
    let dest_pk = dest_kp.public_key();
    let dest_kid = dest_kp.scope_kid();

    // 1. Mint a 93-byte symmetric BLAKE3 MAC capability token bound implicitly to (dest_kid, origin_pk).
    let issuer = TokenIssuer::generate();
    let pair_psk = confluence_core::PresharedKey::generate();
    let now_s = runtime.wall_time_ms() / 1000;
    let tok = issuer
        .issue_next(
            TokenSpec::endpoint(
                dest_kid,
                origin_pk,
                "rbac-echo",
                Plane::Stream,
                1,
                now_s.saturating_sub(10),
                now_s.saturating_add(600),
            )
            .with_role(42)
            .with_tenant(7),
        )
        .map_err(|_| CoreError::InvalidParameter)?;
    let cred: Credential = tok
        .to_credential()
        .map_err(|_| CoreError::InvalidParameter)?;

    // 2. Destination B: CaAuthorizer -> QosAuthorizer + live revocation stream.
    let ca_auth = Arc::new(
        CaAuthorizer::new(dest_pk, dest_kid, Arc::clone(runtime.wall_clock()))
            .with_issuer(issuer.derive_verifier_key(dest_kid))
            .map_err(|_| CoreError::InvalidParameter)?,
    );
    let ca_rev_rx = ca_auth.revocation_stream();
    let qos_auth = Arc::new(QosAuthorizer::with_policy(
        Arc::clone(&ca_auth),
        Arc::clone(&runtime.clock),
        |_req, _lease| {
            Some(QosDecision::per_session(
                QosLimits::new()
                    .with_byte_rate(RateLimit::new(5_000_000, 512_000))
                    .with_max_concurrent_sessions(4),
            ))
        },
    ));

    let dest_node = Node::builder(runtime.clone()).build();
    let dest_scope = ScopeInstance::builder(dest_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(origin_pk, pair_psk.clone()),
        ))
        .with_authorizer(qos_auth)
        .build();
    dest_scope.add_revocation_stream(ca_rev_rx);
    dest_node.add_scope(Arc::clone(&dest_scope))?;
    let _guard = dest_scope.publish_stream_endpoint(
        "rbac-echo",
        Arc::new(RoleCheckingEcho {
            runtime: runtime.clone(),
        }),
    )?;

    let listener = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let good_addr = listener.local_addr();
    let d_node = Arc::clone(&dest_node);
    runtime.spawner.spawn(Box::pin(async move {
        let _ = d_node.serve_stream_listener(listener).await;
    }));

    // Unused closed port for Happy Eyeballs PathRacer fallback demonstration!
    let dead_listener = TcpListener::bind(
        "127.0.0.1:0"
            .parse()
            .map_err(|_| CoreError::InvalidParameter)?,
        TcpConfig::default(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let dead_addr = dead_listener.local_addr();
    drop(dead_listener);

    // 3. Originator A: StaticPathTable -> FailoverPathSource + PathRacer.
    let table = Arc::new(StaticPathTable::new());
    table
        .set_candidates(
            dest_pk,
            Some("rbac-echo".into()),
            Plane::Stream,
            vec![
                RouteCandidate::new(ExplicitPath::direct(
                    1,
                    "tcp",
                    dead_addr.to_string().into_bytes(),
                )),
                RouteCandidate::new(ExplicitPath::direct(
                    2,
                    "tcp",
                    good_addr.to_string().into_bytes(),
                )),
            ],
        )
        .map_err(|_| CoreError::InvalidParameter)?;

    let creds = StaticCredentials::new();
    creds
        .set_default(dest_pk, cred)
        .map_err(|_| CoreError::InvalidParameter)?;
    let failover = Arc::new(FailoverPathSource::new(
        Arc::clone(&table),
        Arc::clone(&runtime.clock),
    ));
    let origin = ScopeInstance::builder(origin_kp, runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::PskStore::new().with_pair(dest_pk, pair_psk),
        ))
        .with_credentials(Arc::new(creds))
        .with_path_source(Arc::clone(&failover) as Arc<dyn confluence_core::path::PathSource>)
        .build();
    origin.register_stream_carrier("tcp", TcpCarrier::with_defaults(Arc::clone(&runtime.clock)))?;

    let racer = PathRacer::new(Arc::clone(&runtime.clock))
        .with_head_start(Duration::from_millis(25))
        .with_max_parallel(2);

    let candidates = vec![
        ExplicitPath::direct(10, "tcp", dead_addr.to_string().into_bytes()),
        ExplicitPath::direct(11, "tcp", good_addr.to_string().into_bytes()),
    ];
    let mut st = racer
        .race_stream(&origin, dest_pk, "rbac-echo", candidates)
        .await?;
    st.write_all(b"policy-qos-routing-ok").await?;
    st.shutdown().await?;
    let mut out = [0u8; 21];
    st.read_exact(&mut out).await?;

    // Demonstrate CRL serial watermark revocation: revoke serial 1 -> redial fails with Denied!
    ca_auth
        .revoke_peer_serial(origin_pk, tok.serial)
        .map_err(|_| CoreError::InvalidParameter)?;
    let redial = origin
        .dial_stream_via(
            dest_pk,
            "rbac-echo",
            ExplicitPath::direct(12, "tcp", good_addr.to_string().into_bytes()),
        )
        .await;
    if !matches!(redial, Err(CoreError::Denied | CoreError::Revoked)) {
        return Err(CoreError::Denied);
    }

    origin.begin_shutdown();
    dest_node.begin_shutdown_all();
    Ok(out.to_vec())
}
