//! Comprehensive unit and `ScopeInstance` conformance tests for `confluence-std-policy`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "ca")]
mod ca_tests {
    use core::time::Duration;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use confluence_core::auth::{AuthDenied, Authorizer, Revocation};
    use confluence_core::channel::{BoxedStream, IntoStreamHalves, StreamReadExt, StreamWriteExt};
    use confluence_core::constants::CREDENTIAL_MAX;
    use confluence_core::handler::StreamEndpointHandler;
    use confluence_core::path::ExplicitPath;
    use confluence_core::runtime::BoxFuture;
    use confluence_core::testing::{
        FixedWallClock, MemoryStreamPair, TestRuntime, memory_stream_channel,
    };
    use confluence_core::{CoreError, Node, Plane, ScopeInstance, ScopeKeypair, TargetRef};
    use confluence_std_policy::ca::{
        CAPABILITY_TOKEN_LEN, CaAuthorizer, CapabilityClaims, CapabilityToken, TokenFlags,
        TokenIssuer, TokenSpec,
    };

    #[test]
    fn token_93b_roundtrip_prefix_len_and_strict_flags_validation() {
        let issuer = TokenIssuer::generate();
        let scope_kp = ScopeKeypair::generate();
        let peer_kp = ScopeKeypair::generate();
        let wall = FixedWallClock::new(1_000_000); // 1000 s

        let ca = CaAuthorizer::new(scope_kp.public_key(), scope_kp.scope_kid(), wall.clone())
            .with_issuer(issuer.derive_verifier_key(scope_kp.scope_kid()))
            .unwrap();

        // 1. Exact endpoint token: 93 B wire size, prefix_len == 0.
        let spec = TokenSpec::endpoint(
            scope_kp.scope_kid(),
            peer_kp.public_key(),
            "echo",
            Plane::Stream,
            1,
            900,
            1_500,
        )
        .with_role(42)
        .with_tenant(7)
        .with_qos_profile(3);
        let tok = issuer.issue(&spec).unwrap();
        let wire = tok.encode();
        assert_eq!(wire.len(), CAPABILITY_TOKEN_LEN);
        assert!(wire.len() <= CREDENTIAL_MAX);
        assert_eq!(tok.prefix_len, 0);

        let decoded = CapabilityToken::decode(&wire).unwrap();
        assert_eq!(decoded, tok);

        let (claims, ttl) = ca
            .verify_token(
                peer_kp.public_key(),
                TargetRef::Endpoint {
                    name: "echo",
                    plane: Plane::Stream,
                },
                &wire,
            )
            .unwrap();
        assert_eq!(claims.subject, peer_kp.public_key());
        assert_eq!(claims.role_id, 42);
        assert_eq!(claims.tenant_id, 7);
        assert_eq!(claims.qos_profile, 3);
        assert_eq!(ttl, Duration::from_secs(300)); // clamped to default max_lease_ttl 300s

        // 2. Prefix transit token with prefix_len.
        let p_spec = TokenSpec::transit_prefix(
            scope_kp.scope_kid(),
            peer_kp.public_key(),
            "relay/",
            Plane::Datagram,
            2,
            900,
            1_200,
        );
        let p_tok = issuer.issue(&p_spec).unwrap();
        assert_eq!(p_tok.prefix_len, 6);
        let p_wire = p_tok.encode();
        assert!(
            ca.verify_token(
                peer_kp.public_key(),
                TargetRef::Transit {
                    name: "relay/bob",
                    plane: Plane::Datagram,
                },
                &p_wire,
            )
            .is_ok()
        );
        // Empty suffix ("relay/") and mismatched prefix must fail.
        assert_eq!(
            ca.verify_token(
                peer_kp.public_key(),
                TargetRef::Transit {
                    name: "relay/",
                    plane: Plane::Datagram,
                },
                &p_wire,
            ),
            Err(AuthDenied::Denied)
        );
        assert_eq!(
            ca.verify_token(
                peer_kp.public_key(),
                TargetRef::Transit {
                    name: "other/bob",
                    plane: Plane::Datagram,
                },
                &p_wire,
            ),
            Err(AuthDenied::Denied)
        );
        // Prefix token must never authorize an Endpoint.
        assert_eq!(
            ca.verify_token(
                peer_kp.public_key(),
                TargetRef::Endpoint {
                    name: "relay/bob",
                    plane: Plane::Datagram,
                },
                &p_wire,
            ),
            Err(AuthDenied::Denied)
        );

        // 3. Invalid flag combinations and prefix_len invariants rejected fail-closed.
        assert!(
            TokenFlags::from_bits(
                TokenFlags::TARGET_IS_WILDCARD
                    | TokenFlags::TARGET_IS_PREFIX
                    | TokenFlags::ALLOW_TRANSIT
                    | TokenFlags::ALLOW_STREAM
            )
            .is_err()
        );
        assert!(
            TokenFlags::from_bits(TokenFlags::ALLOW_STREAM).is_err() // zero kind bits
        );
        assert!(
            TokenFlags::from_bits(TokenFlags::ALLOW_ENDPOINT).is_err() // zero plane bits
        );
        assert!(
            TokenFlags::from_bits(0x40 | TokenFlags::ALLOW_ENDPOINT | TokenFlags::ALLOW_STREAM)
                .is_err() // reserved bit
        );

        // Non-prefix token with non-zero prefix_len -> rejected.
        let mut bad_prefix_len = wire;
        bad_prefix_len[2] = 4;
        assert!(CapabilityToken::decode(&bad_prefix_len).is_err());

        // Prefix token with prefix_len == 0 -> rejected.
        let mut zero_prefix_len = p_wire;
        zero_prefix_len[2] = 0;
        assert!(CapabilityToken::decode(&zero_prefix_len).is_err());

        // Wildcard with non-zero target_hash -> rejected.
        let wc = issuer
            .issue(&TokenSpec::wildcard(
                scope_kp.scope_kid(),
                peer_kp.public_key(),
                TokenFlags::empty().with_endpoint().with_stream(),
                3,
                900,
                1_100,
            ))
            .unwrap();
        let mut bad_wc = wc.encode();
        bad_wc[27] = 1;
        assert!(CapabilityToken::decode(&bad_wc).is_err());
    }

    #[test]
    fn verify_strict_tampering_time_bounds_crl_and_ca_rotation() {
        let issuer_a = TokenIssuer::generate();
        let issuer_b = TokenIssuer::generate();
        let scope_kp = ScopeKeypair::generate();
        let other_scope_kp = ScopeKeypair::generate();
        let peer_a = ScopeKeypair::generate();
        let peer_b = ScopeKeypair::generate();
        let wall = FixedWallClock::new(1_000_000); // 1000 s

        let ca = CaAuthorizer::for_scope_key(scope_kp.public_key(), wall.clone())
            .with_clock_skew(Duration::from_secs(30))
            .with_max_token_ttl(Duration::from_secs(600))
            .with_max_lease_ttl(Duration::from_secs(120))
            .with_issuer(issuer_a.derive_verifier_key(scope_kp.scope_kid()))
            .unwrap()
            .with_issuer(issuer_b.derive_verifier_key(scope_kp.scope_kid()))
            .unwrap();

        let tok = issuer_a
            .issue(&TokenSpec::endpoint(
                scope_kp.scope_kid(),
                peer_a.public_key(),
                "svc",
                Plane::Stream,
                5,
                1_020, // within 30s clock skew of 1000s
                1_090, // 70s lifetime <= max_token_ttl
            ))
            .unwrap();
        let wire = tok.encode();

        // Valid within clock skew, TTL clamped to remaining 90s (< 120s max_lease_ttl).
        let (_, ttl) = ca
            .verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &wire,
            )
            .unwrap();
        assert_eq!(ttl, Duration::from_secs(90));

        // Cross-peer replay fails.
        assert_eq!(
            ca.verify_token(
                peer_b.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &wire,
            ),
            Err(AuthDenied::Denied)
        );

        // Cross-scope replay fails AND per-scope derived VerifierKeys are strictly isolated:
        // a key derived for `scope_kp` is distinct from `other_scope_kp` and cannot forge tokens
        // accepted by `ca_other`.
        assert_ne!(
            issuer_a.derive_verifier_key(scope_kp.scope_kid()),
            issuer_a.derive_verifier_key(other_scope_kp.scope_kid())
        );
        let ca_other = CaAuthorizer::for_scope_key(other_scope_kp.public_key(), wall.clone())
            .with_issuer(issuer_a.derive_verifier_key(other_scope_kp.scope_kid()))
            .unwrap();
        assert_eq!(
            ca_other.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &wire,
            ),
            Err(AuthDenied::Denied)
        );

        // Tampered header or signature fails verify_strict.
        let mut tampered_role = wire;
        tampered_role[46] ^= 0x01;
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &tampered_role,
            ),
            Err(AuthDenied::Denied)
        );

        // Exceeds max_token_ttl -> denied.
        let too_long = issuer_a
            .issue(&TokenSpec::endpoint(
                scope_kp.scope_kid(),
                peer_a.public_key(),
                "svc",
                Plane::Stream,
                6,
                1_000,
                1_700, // 700s > 600s max_token_ttl
            ))
            .unwrap()
            .encode();
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &too_long,
            ),
            Err(AuthDenied::Denied)
        );

        // Too far in future beyond clock_skew -> denied.
        let future_tok = issuer_a
            .issue(&TokenSpec::endpoint(
                scope_kp.scope_kid(),
                peer_a.public_key(),
                "svc",
                Plane::Stream,
                7,
                1_031,
                1_200,
            ))
            .unwrap()
            .encode();
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &future_tok,
            ),
            Err(AuthDenied::Denied)
        );

        // Monotonic serial high-watermark CRL: serial <= 5 denied, serial 6 (valid ttl) accepted.
        ca.revoke_peer_serial(peer_a.public_key(), 5).unwrap();
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &wire,
            ),
            Err(AuthDenied::Denied)
        );
        let tok6 = issuer_b
            .issue(&TokenSpec::endpoint(
                scope_kp.scope_kid(),
                peer_a.public_key(),
                "svc",
                Plane::Stream,
                6,
                1_000,
                1_200,
            ))
            .unwrap()
            .encode();
        assert!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &tok6,
            )
            .is_ok()
        );

        // Revoke issuer_b -> tok6 now rejected, cannot re-add issuer_b.
        ca.revoke_issuer(issuer_b.issuer_kid()).unwrap();
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &tok6,
            ),
            Err(AuthDenied::Denied)
        );
        assert!(
            ca.add_issuer(issuer_b.derive_verifier_key(scope_kp.scope_kid()))
                .is_err()
        );

        // Expiry boundary check.
        wall.set(1_090_000);
        assert_eq!(
            ca.verify_token(
                peer_a.public_key(),
                TargetRef::Endpoint {
                    name: "svc",
                    plane: Plane::Stream,
                },
                &wire,
            ),
            Err(AuthDenied::Denied)
        );
    }

    #[test]
    fn scope_instance_ca_claims_and_add_revocation_stream_live_teardown() {
        struct ClaimCheckEndpoint {
            rt: TestRuntime,
            seen_role: Arc<AtomicUsize>,
        }
        impl StreamEndpointHandler for ClaimCheckEndpoint {
            fn open(
                &self,
                auth: confluence_core::auth::SessionAuth,
            ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
                let seen_role = Arc::clone(&self.seen_role);
                let spawner = Arc::clone(&self.rt.runtime.spawner);
                Box::pin(async move {
                    let claims = auth
                        .context::<CapabilityClaims>()
                        .ok_or(CoreError::Denied)?;
                    seen_role.store(claims.role_id as usize, Ordering::Release);
                    let pair = MemoryStreamPair::pair(16_384);
                    let (mut r, mut w) = pair.b.into_halves();
                    spawner.spawn(Box::pin(async move {
                        let mut buf = [0u8; 64];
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

        let tr = TestRuntime::new();
        tr.wall_clock.set(1_000_000);
        let issuer = TokenIssuer::generate();
        let origin_kp = ScopeKeypair::generate();
        let dest_kp = ScopeKeypair::generate();

        let ca = Arc::new(
            CaAuthorizer::new(
                dest_kp.public_key(),
                dest_kp.scope_kid(),
                Arc::clone(tr.runtime.wall_clock()),
            )
            .with_issuer(issuer.derive_verifier_key(dest_kp.scope_kid()))
            .unwrap(),
        );

        let cred = issuer
            .issue_credential(
                &TokenSpec::endpoint(
                    dest_kp.scope_kid(),
                    origin_kp.public_key(),
                    "echo",
                    Plane::Stream,
                    1,
                    900,
                    1_500,
                )
                .with_role(99),
            )
            .unwrap();

        let creds = Arc::new(confluence_std_policy::static_auth::StaticCredentials::new());
        creds
            .set_endpoint(dest_kp.public_key(), "echo", Some(Plane::Stream), cred)
            .unwrap();

        let psk = confluence_core::PresharedKey::generate();
        let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(dest_kp.public_key(), psk.clone()),
            ))
            .with_credentials(creds)
            .build();
        let dest = ScopeInstance::builder(dest_kp, tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(origin_kp.public_key(), psk),
            ))
            .with_authorizer(Arc::clone(&ca) as Arc<dyn Authorizer>)
            .build();

        // Also verify add_revocation_stream compatibility with a post-build external stream.
        let (ext_tx, ext_rx) = confluence_core::auth::revocation_channel(1024);
        dest.add_revocation_stream(ext_rx);

        let seen_role = Arc::new(AtomicUsize::new(0));
        let _ep = dest
            .publish_stream_endpoint(
                "echo",
                Arc::new(ClaimCheckEndpoint {
                    rt: tr.clone(),
                    seen_role: Arc::clone(&seen_role),
                }),
            )
            .unwrap();

        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();
        let (carrier, listener, _mtu) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", carrier).unwrap();
        let node_srv = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = node_srv.serve_stream_listener(listener).await;
        }));

        let res = tr.spawner.try_block_on(async {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let mut st = origin
                .dial_stream_via(dest.public_key(), "echo", path)
                .await?;
            st.write_all(b"ping").await?;
            let mut buf = [0u8; 4];
            st.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"ping");
            assert_eq!(seen_role.load(Ordering::Acquire), 99);

            // Live teardown via external revocation stream (post-build add_revocation_stream).
            ext_tx.send(Revocation::Peer(origin.public_key()));
            let err = st.read(&mut buf).await.unwrap_err();
            assert_eq!(err, CoreError::Revoked);
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
    }
}

#[cfg(feature = "static-auth")]
mod static_auth_tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::time::Duration;
    use std::sync::Arc;

    use confluence_core::auth::{
        AuthDenied, AuthRequest, Authorizer, CredentialProvider, CredentialRequest, Revocation,
    };
    use confluence_core::channel::{BoxedStream, IntoStreamHalves, StreamReadExt, StreamWriteExt};
    use confluence_core::handler::StreamEndpointHandler;
    use confluence_core::path::ExplicitPath;
    use confluence_core::runtime::BoxFuture;
    use confluence_core::testing::{MemoryStreamPair, TestRuntime, memory_stream_channel};
    use confluence_core::{
        CoreError, Credential, Node, Plane, PublicKey, PublicationId, ScopeInstance, ScopeKeypair,
        SessionId, TargetRef,
    };
    use confluence_std_policy::static_auth::{
        AclAuthorizer, AclRule, AclTable, FetchedCredential, PeerMatch, RefreshingCredentials,
        StaticAuthorizer, StaticCredentials, StaticRule, TargetMatch,
    };

    #[test]
    fn static_credentials_precedence_and_strict_missing() {
        let tr = TestRuntime::new();
        let verifier = PublicKey::from_bytes([1u8; 32]);
        let dest = PublicKey::from_bytes([2u8; 32]);

        let creds = StaticCredentials::new();
        creds
            .set_default(verifier, Credential::from_slice(b"default").unwrap())
            .unwrap();
        creds
            .set_default_for_plane(
                verifier,
                Plane::Stream,
                Credential::from_slice(b"default-st").unwrap(),
            )
            .unwrap();
        creds
            .set_transit_prefix(
                verifier,
                "relay/",
                None,
                Credential::from_slice(b"pfx-short").unwrap(),
            )
            .unwrap();
        creds
            .set_transit_prefix(
                verifier,
                "relay/eu/",
                Some(Plane::Datagram),
                Credential::from_slice(b"pfx-long-dg").unwrap(),
            )
            .unwrap();
        creds
            .set_transit(
                verifier,
                "relay/eu/vip",
                Some(Plane::Datagram),
                Credential::from_slice(b"exact-vip").unwrap(),
            )
            .unwrap();
        creds
            .set_endpoint(
                verifier,
                "echo",
                None,
                Credential::from_slice(b"ep-any").unwrap(),
            )
            .unwrap();
        creds
            .set_endpoint(
                verifier,
                "echo",
                Some(Plane::Stream),
                Credential::from_slice(b"ep-stream").unwrap(),
            )
            .unwrap();

        let fetch = |target: TargetRef<'_>| {
            tr.spawner
                .try_block_on(creds.credential(CredentialRequest {
                    verifier,
                    target,
                    destination: dest,
                    endpoint: "echo",
                    path_id: 1,
                    is_refresh: false,
                    prior: &[],
                }))
                .unwrap()
                .unwrap()
        };

        assert_eq!(
            fetch(TargetRef::Endpoint {
                name: "echo",
                plane: Plane::Stream
            })
            .as_bytes(),
            b"ep-stream"
        );
        assert_eq!(
            fetch(TargetRef::Endpoint {
                name: "echo",
                plane: Plane::Datagram
            })
            .as_bytes(),
            b"ep-any"
        );
        assert_eq!(
            fetch(TargetRef::Transit {
                name: "relay/eu/vip",
                plane: Plane::Datagram
            })
            .as_bytes(),
            b"exact-vip"
        );
        assert_eq!(
            fetch(TargetRef::Transit {
                name: "relay/eu/bob",
                plane: Plane::Datagram
            })
            .as_bytes(),
            b"pfx-long-dg"
        );
        assert_eq!(
            fetch(TargetRef::Transit {
                name: "relay/eu/bob",
                plane: Plane::Stream
            })
            .as_bytes(),
            b"pfx-short"
        );
        assert_eq!(
            fetch(TargetRef::Endpoint {
                name: "other",
                plane: Plane::Stream
            })
            .as_bytes(),
            b"default-st"
        );
        assert_eq!(
            fetch(TargetRef::Endpoint {
                name: "other",
                plane: Plane::Datagram
            })
            .as_bytes(),
            b"default"
        );

        let strict = StaticCredentials::new().with_strict_missing(true);
        let err = tr
            .spawner
            .try_block_on(strict.credential(CredentialRequest {
                verifier,
                target: TargetRef::Endpoint {
                    name: "missing",
                    plane: Plane::Stream,
                },
                destination: dest,
                endpoint: "missing",
                path_id: 1,
                is_refresh: false,
                prior: &[],
            }))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::Unpublished);
    }

    #[test]
    fn refreshing_credentials_single_flight_coalescing_and_proactive_margin() {
        let tr = TestRuntime::new();
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetches_c = Arc::clone(&fetches);
        let clock = Arc::clone(&tr.runtime.clock);

        let provider = Arc::new(
            RefreshingCredentials::new(
                move |req| {
                    let count = fetches_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let clk = Arc::clone(&clock);
                    Box::pin(async move {
                        // Yield across a virtual timer so multiple callers coalesce in-flight.
                        clk.sleep(Duration::from_millis(20)).await;
                        let tag = if req.is_refresh {
                            format!("refreshed-{count}-prior={}", req.prior.len())
                        } else {
                            format!("token-{count}")
                        };
                        Ok(FetchedCredential::new(
                            Credential::from_slice(tag.as_bytes()).unwrap(),
                            Duration::from_secs(60),
                        ))
                    })
                },
                Arc::clone(&tr.runtime.clock),
            )
            .with_refresh_margin(Duration::from_secs(10)),
        );

        let verifier = PublicKey::from_bytes([3u8; 32]);
        let dest = PublicKey::from_bytes([4u8; 32]);
        let results = Arc::new(parking_lot::Mutex::new(Vec::new()));

        for _ in 0..8 {
            let p = Arc::clone(&provider);
            let r = Arc::clone(&results);
            tr.runtime.spawner.spawn(Box::pin(async move {
                let cred = p
                    .credential(CredentialRequest {
                        verifier,
                        target: TargetRef::Endpoint {
                            name: "api",
                            plane: Plane::Stream,
                        },
                        destination: dest,
                        endpoint: "api",
                        path_id: 1,
                        is_refresh: false,
                        prior: &[],
                    })
                    .await
                    .unwrap();
                r.lock().push(cred);
            }));
        }

        tr.spawner.drive_until_idle();
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        tr.clock.advance(Duration::from_millis(20));
        tr.spawner.drive_until_idle();

        {
            let guard = results.lock();
            assert_eq!(guard.len(), 8);
            for c in guard.iter() {
                assert_eq!(c.as_bytes(), b"token-1");
            }
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Cache hit before margin (t = 40s, expiry = 60.02s, margin = 10s).
        tr.clock.advance(Duration::from_secs(40));
        let cached = tr
            .spawner
            .try_block_on(provider.credential(CredentialRequest {
                verifier,
                target: TargetRef::Endpoint {
                    name: "api",
                    plane: Plane::Stream,
                },
                destination: dest,
                endpoint: "api",
                path_id: 1,
                is_refresh: false,
                prior: &[],
            }))
            .unwrap()
            .unwrap();
        assert_eq!(cached.as_bytes(), b"token-1");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Within proactive refresh_margin (t = 52s) -> triggers refresh.
        tr.clock.advance(Duration::from_secs(12));
        let p2 = Arc::clone(&provider);
        let refreshed_out = Arc::new(parking_lot::Mutex::new(None));
        let ro = Arc::clone(&refreshed_out);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let c = p2
                .credential(CredentialRequest {
                    verifier,
                    target: TargetRef::Endpoint {
                        name: "api",
                        plane: Plane::Stream,
                    },
                    destination: dest,
                    endpoint: "api",
                    path_id: 2,
                    is_refresh: true,
                    prior: b"token-1",
                })
                .await
                .unwrap();
            *ro.lock() = Some(c);
        }));
        tr.spawner.drive_until_idle();
        tr.clock.advance(Duration::from_millis(20));
        tr.spawner.drive_until_idle();
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(
            refreshed_out.lock().as_ref().unwrap().as_bytes(),
            b"refreshed-2-prior=7"
        );
    }

    #[test]
    fn static_authorizer_and_acl_authorizer_hot_reload_on_scope() {
        struct EchoEp(TestRuntime);
        impl StreamEndpointHandler for EchoEp {
            fn open(
                &self,
                _auth: confluence_core::auth::SessionAuth,
            ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
                let spawner = Arc::clone(&self.0.runtime.spawner);
                Box::pin(async move {
                    let pair = MemoryStreamPair::pair(16_384);
                    let (mut r, mut w) = pair.b.into_halves();
                    spawner.spawn(Box::pin(async move {
                        let mut buf = [0u8; 32];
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

        let tr = TestRuntime::new();
        let origin_kp = ScopeKeypair::generate();
        let dest_kp = ScopeKeypair::generate();

        // 1. StaticAuthorizer rule verification.
        let static_auth = StaticAuthorizer::new();
        let rule_id = static_auth
            .add_rule(
                StaticRule::new(
                    PeerMatch::Exact(origin_kp.public_key()),
                    TargetMatch::transit_prefix("relay/", Some(Plane::Stream)),
                )
                .with_credential(Credential::from_slice(b"secret").unwrap()),
            )
            .unwrap();
        let ok_req = AuthRequest::new(
            origin_kp.public_key(),
            TargetRef::Transit {
                name: "relay/bob",
                plane: Plane::Stream,
            },
            b"secret",
            false,
            SessionId::next(),
            PublicationId::next(),
        );
        assert!(
            tr.spawner
                .try_block_on(static_auth.authorize(ok_req))
                .unwrap()
                .is_ok()
        );
        let bad_req = AuthRequest::new(
            origin_kp.public_key(),
            TargetRef::Transit {
                name: "relay/bob",
                plane: Plane::Stream,
            },
            b"wrong!",
            false,
            SessionId::next(),
            PublicationId::next(),
        );
        assert_eq!(
            tr.spawner
                .try_block_on(static_auth.authorize(bad_req))
                .unwrap()
                .unwrap_err(),
            AuthDenied::Denied
        );
        let mut rx = static_auth.revocation_stream();
        assert!(static_auth.remove_rule(rule_id).is_some());
        assert_eq!(
            tr.spawner.try_block_on(rx.recv()),
            Some(Ok(Revocation::Peer(origin_kp.public_key())))
        );

        // 2. AclAuthorizer hot-reload + ScopeInstance integration.
        let acl = Arc::new(AclAuthorizer::empty());
        let psk = confluence_core::PresharedKey::generate();
        let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(dest_kp.public_key(), psk.clone()),
            ))
            .build();
        let dest = ScopeInstance::builder(dest_kp, tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(origin_kp.public_key(), psk),
            ))
            .with_authorizer(Arc::clone(&acl) as Arc<dyn Authorizer>)
            .build();
        let ep_guard = dest
            .publish_stream_endpoint("echo", Arc::new(EchoEp(tr.clone())))
            .unwrap();
        let pub_id = ep_guard.publication_id();

        acl.reload(
            AclTable::new(vec![
                AclRule::allow(
                    PeerMatch::Exact(origin.public_key()),
                    TargetMatch::stream_endpoint("echo"),
                )
                .with_publication_id(pub_id),
            ])
            .unwrap(),
        );

        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();
        let (carrier, listener, _mtu) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", carrier).unwrap();
        let node_srv = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = node_srv.serve_stream_listener(listener).await;
        }));

        let res = tr.spawner.try_block_on(async {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let mut st = origin
                .dial_stream_via(dest.public_key(), "echo", path)
                .await?;
            st.write_all(b"hi").await?;
            let mut buf = [0u8; 2];
            st.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"hi");

            // Hot-reload ACL removing origin's access -> live revocation tears down stream!
            acl.reload(AclTable::empty());
            let err = st.read(&mut buf).await.unwrap_err();
            assert_eq!(err, CoreError::Revoked);
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
    }

    #[cfg(feature = "toml")]
    #[test]
    fn toml_static_policy_parses_and_sanitizes_errors() {
        let peer_kp = ScopeKeypair::generate();
        let toml_doc = format!(
            r#"
default_lease_ttl_secs = 120

[[rules]]
peer = "{}"
target_kind = "endpoint"
target = "echo"
plane = "stream"
credential_utf8 = "super-secret-value"
"#,
            peer_kp.public_key()
        );
        let auth = confluence_std_policy::static_auth::StaticPolicy::from_toml(&toml_doc).unwrap();
        assert_eq!(auth.rule_count(), 1);

        // Malformed TOML with embedded secret must NOT leak the secret in Display or Debug.
        let bad_toml = r#"
[[rules]]
peer = "*"
target_kind = "endpoint"
credential_utf8 = "LEAK_TEST_SECRET_999"
unknown_field = 123
"#;
        let err =
            confluence_std_policy::static_auth::StaticPolicy::from_toml(bad_toml).unwrap_err();
        let disp = format!("{err}");
        let dbg = format!("{err:?}");
        assert!(!disp.contains("LEAK_TEST_SECRET_999"));
        assert!(!dbg.contains("LEAK_TEST_SECRET_999"));
    }

    #[test]
    fn sp05_acl_reload_reordering_deny_ahead_of_allow_emits_revocations() {
        let tr = TestRuntime::new();
        let alice = PublicKey::from_bytes([0xA1u8; 32]);
        let bob = PublicKey::from_bytes([0xB2u8; 32]);
        let ep = TargetMatch::stream_endpoint("echo");

        // 1. Swapping [Allow(alice, ep), Deny(alice, ep)] -> [Deny(alice, ep), Allow(alice, ep)]
        //    must emit Revocation::Peer(alice).
        let acl = AclAuthorizer::new(
            AclTable::new(vec![
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
                AclRule::deny(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        let mut rx = acl.revocation_stream();

        let alice_req = AuthRequest::new(
            alice,
            TargetRef::Endpoint {
                name: "echo",
                plane: Plane::Stream,
            },
            &[],
            false,
            SessionId::next(),
            PublicationId::next(),
        );
        assert!(
            tr.spawner
                .try_block_on(acl.authorize(alice_req))
                .unwrap()
                .is_ok()
        );

        acl.reload(
            AclTable::new(vec![
                AclRule::deny(PeerMatch::Exact(alice), ep.clone()),
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        assert_eq!(
            tr.spawner.try_block_on(rx.recv()),
            Some(Ok(Revocation::Peer(alice)))
        );
        assert_eq!(tr.spawner.try_block_on(rx.recv()), None);
        assert_eq!(
            tr.spawner
                .try_block_on(acl.authorize(alice_req))
                .unwrap()
                .unwrap_err(),
            AuthDenied::Denied
        );

        // Identical reload must NOT emit spurious revocations.
        acl.reload(
            AclTable::new(vec![
                AclRule::deny(PeerMatch::Exact(alice), ep.clone()),
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        assert_eq!(tr.spawner.try_block_on(rx.recv()), None);

        // Relaxing order [Deny(alice, ep), Allow(alice, ep)] -> [Allow(alice, ep), Deny(alice, ep)]
        // must NOT emit spurious revocations.
        acl.reload(
            AclTable::new(vec![
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
                AclRule::deny(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        assert_eq!(tr.spawner.try_block_on(rx.recv()), None);

        // 2. Swapping [Allow(alice, ep), Deny(Any, AnyEndpoint)] ->
        //    [Deny(Any, AnyEndpoint), Allow(alice, ep)] must emit Revocation::All.
        let acl_wild = AclAuthorizer::new(
            AclTable::new(vec![
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
                AclRule::deny(PeerMatch::Any, TargetMatch::any_endpoint(None)),
            ])
            .unwrap(),
        );
        let mut rx_wild = acl_wild.revocation_stream();

        acl_wild.reload(
            AclTable::new(vec![
                AclRule::deny(PeerMatch::Any, TargetMatch::any_endpoint(None)),
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        assert_eq!(
            tr.spawner.try_block_on(rx_wild.recv()),
            Some(Ok(Revocation::All))
        );
        assert_eq!(tr.spawner.try_block_on(rx_wild.recv()), None);

        // Identical reload emits zero revocations.
        acl_wild.reload(
            AclTable::new(vec![
                AclRule::deny(PeerMatch::Any, TargetMatch::any_endpoint(None)),
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
            ])
            .unwrap(),
        );
        assert_eq!(tr.spawner.try_block_on(rx_wild.recv()), None);

        // 3. Reordering disjoint rules [Allow(alice, ep), Deny(bob, ep)] ->
        //    [Deny(bob, ep), Allow(alice, ep)] must NOT emit spurious revocations.
        let acl_disjoint = AclAuthorizer::new(
            AclTable::new(vec![
                AclRule::allow(PeerMatch::Exact(alice), ep.clone()),
                AclRule::deny(PeerMatch::Exact(bob), ep.clone()),
            ])
            .unwrap(),
        );
        let mut rx_disjoint = acl_disjoint.revocation_stream();
        acl_disjoint.reload(
            AclTable::new(vec![
                AclRule::deny(PeerMatch::Exact(bob), ep.clone()),
                AclRule::allow(PeerMatch::Exact(alice), ep),
            ])
            .unwrap(),
        );
        assert_eq!(tr.spawner.try_block_on(rx_disjoint.recv()), None);

        // 4. Transit prefix shadowed by reordered exact transit Deny emits targeted Transit revocation.
        let acl_transit = AclAuthorizer::new(
            AclTable::new(vec![
                AclRule::allow(
                    PeerMatch::Any,
                    TargetMatch::transit_prefix("relay/", Some(Plane::Stream)),
                ),
                AclRule::deny(
                    PeerMatch::Any,
                    TargetMatch::transit_exact("relay/bob", Some(Plane::Stream)),
                ),
            ])
            .unwrap(),
        );
        let mut rx_transit = acl_transit.revocation_stream();
        acl_transit.reload(
            AclTable::new(vec![
                AclRule::deny(
                    PeerMatch::Any,
                    TargetMatch::transit_exact("relay/bob", Some(Plane::Stream)),
                ),
                AclRule::allow(
                    PeerMatch::Any,
                    TargetMatch::transit_prefix("relay/", Some(Plane::Stream)),
                ),
            ])
            .unwrap(),
        );
        assert_eq!(
            tr.spawner.try_block_on(rx_transit.recv()),
            Some(Ok(Revocation::Transit("relay/bob".into())))
        );
        assert_eq!(tr.spawner.try_block_on(rx_transit.recv()), None);
    }
}

#[cfg(feature = "qos")]
mod qos_tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::time::Duration;
    use std::sync::Arc;

    use confluence_core::auth::{
        AuthDenied, AuthRequest, Authorizer, DatagramAction, DenyAllAuthorizer, Lease,
        SessionGuard, StreamAction, TrafficGate,
    };
    use confluence_core::channel::{BoxedStream, IntoStreamHalves, StreamReadExt, StreamWriteExt};
    use confluence_core::handler::StreamEndpointHandler;
    use confluence_core::path::ExplicitPath;
    use confluence_core::runtime::BoxFuture;
    use confluence_core::testing::{MemoryStreamPair, TestRuntime, memory_stream_channel};
    use confluence_core::{
        CoreError, Direction, FailureClass, Node, Plane, PublicKey, PublicationId, ScopeInstance,
        ScopeKeypair, SessionId, TargetRef,
    };
    use confluence_std_policy::compose_sovereign;
    use confluence_std_policy::qos::{
        ConcurrencyLimiter, PacketRateLimit, QosAuthorizer, QosDecision, QosLimits, RateGate,
        RateLimit, RateScope, TierEntitlement,
    };

    #[test]
    fn rate_gate_atomic_dual_bucket_and_busy_on_max_stream_delay() {
        let tr = TestRuntime::new();
        let limits = QosLimits {
            byte_rate: Some(RateLimit::new(1_000, 1_000)),
            packet_rate: Some(PacketRateLimit::new(10, 2)),
            max_stream_delay: Duration::from_secs(2),
            max_concurrent_sessions: None,
        };
        let gate = RateGate::new(&limits, Arc::clone(&tr.runtime.clock));

        // 2 packets of 300B succeed (600B consumed, 400B remaining; 0 packets remaining).
        assert_eq!(
            gate.check_datagram(Direction::Ingress, 300),
            DatagramAction::Allow
        );
        assert_eq!(
            gate.check_datagram(Direction::Ingress, 300),
            DatagramAction::Allow
        );

        // 3rd packet fails because packet bucket is empty -> byte bucket MUST NOT debit!
        assert_eq!(
            gate.check_datagram(Direction::Ingress, 300),
            DatagramAction::Drop
        );

        // Egress direction has independent budget!
        assert_eq!(
            gate.check_datagram(Direction::Egress, 800),
            DatagramAction::Allow
        );

        // Advance 100 ms: +100B (= 500B total), +1 pkt (= 1 pkt).
        // Request 600B (fails byte bucket) -> packet bucket MUST NOT debit!
        tr.clock.advance(Duration::from_millis(100));
        assert_eq!(
            gate.check_datagram(Direction::Ingress, 600),
            DatagramAction::Drop
        );
        // Proof packet wasn't burned: 500B fits immediately!
        assert_eq!(
            gate.check_datagram(Direction::Ingress, 500),
            DatagramAction::Allow
        );

        // Stream pacing: egress has 200B left (1000B - 800B + 100B = 300B after 100ms).
        // 300B immediate -> Allow.
        assert_eq!(
            gate.charge_stream(Direction::Egress, 300),
            StreamAction::Allow
        );
        // Next 1000B requires 1s wait <= 2s max_stream_delay -> Delay(1s).
        assert_eq!(
            gate.charge_stream(Direction::Egress, 1000),
            StreamAction::Delay(Duration::from_secs(1))
        );
        // Next 1000B requires 2s total wait <= 2s max_stream_delay -> Delay(2s).
        assert_eq!(
            gate.charge_stream(Direction::Egress, 1000),
            StreamAction::Delay(Duration::from_secs(2))
        );
        // Next 1000B requires 3s > 2s max_stream_delay -> Close(CoreError::Busy) (NEVER Revoked!).
        let action = gate.charge_stream(Direction::Egress, 1000);
        assert_eq!(action, StreamAction::Close(CoreError::Busy));
        assert_eq!(
            CoreError::Busy.failure_class(),
            FailureClass::DestinationApp
        );
        assert!(CoreError::Busy.is_retryable());
    }

    #[test]
    fn concurrency_limiter_zero_entry_cleanup_and_qos_authorizer_guard_scopes() {
        let limiter = ConcurrencyLimiter::new();
        let peer = PublicKey::from_bytes([7u8; 32]);
        let slot1 = limiter.try_acquire(peer, 2).unwrap();
        let slot2 = limiter.try_acquire(peer, 2).unwrap();
        assert_eq!(limiter.active_count(&peer), 2);
        assert_eq!(limiter.tracked_keys(), 1);
        assert_eq!(limiter.try_acquire(peer, 2).unwrap_err(), AuthDenied::Busy);

        drop(slot1);
        assert_eq!(limiter.active_count(&peer), 1);
        assert_eq!(limiter.tracked_keys(), 1);
        drop(slot2);
        assert_eq!(limiter.active_count(&peer), 0);
        assert_eq!(limiter.tracked_keys(), 0);

        // QosAuthorizer copy-and-mutate + guards (!is_renewal) vs lease_guards (epoch swap).
        struct EchoAllow;
        impl Authorizer for EchoAllow {
            fn authorize<'a>(
                &'a self,
                req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                Box::pin(async move {
                    // Verify session_id and publication_id survived copy-and-mutate.
                    assert_ne!(req.session_id.raw(), 0);
                    assert_ne!(req.publication_id.raw(), 0);
                    Ok(Lease::new(Duration::from_secs(30)))
                })
            }
        }

        let tr = TestRuntime::new();
        let tier_counter = Arc::new(AtomicUsize::new(1));
        let tc = Arc::clone(&tier_counter);
        let qos = QosAuthorizer::with_policy(
            EchoAllow,
            Arc::clone(&tr.runtime.clock),
            move |_req, _lease| {
                let tier = tc.load(Ordering::Acquire) as u16;
                Some(
                    QosDecision::per_session(QosLimits::new().with_max_concurrent_sessions(1))
                        .with_tier_entitlement(TierEntitlement::new(tier, 4)),
                )
            },
        );

        let sid = SessionId::next();
        let pid = PublicationId::next();
        let req1 = AuthRequest::new(
            peer,
            TargetRef::Endpoint {
                name: "ep",
                plane: Plane::Stream,
            },
            &[],
            false,
            sid,
            pid,
        );
        let lease1 = tr
            .spawner
            .try_block_on(qos.authorize(req1))
            .unwrap()
            .unwrap();
        assert_eq!(lease1.guards.len(), 1);
        assert_eq!(lease1.lease_guards.len(), 1);
        assert_eq!(qos.session_limiter().active_count(&peer), 1);
        assert_eq!(qos.tier_limiter().active_count(&1), 1);

        // Renewal switches tier 1 -> tier 2, without adding a second session guard!
        tier_counter.store(2, Ordering::Release);
        let req_renew = AuthRequest::new(
            peer,
            TargetRef::Endpoint {
                name: "ep",
                plane: Plane::Stream,
            },
            &[],
            true,
            sid,
            pid,
        );
        let lease2 = tr
            .spawner
            .try_block_on(qos.authorize(req_renew))
            .unwrap()
            .unwrap();
        assert_eq!(lease2.guards.len(), 0);
        assert_eq!(lease2.lease_guards.len(), 1);
        assert_eq!(qos.session_limiter().active_count(&peer), 1);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);

        // Dropping old epoch's lease_guards retires tier 1 while tier 2 stays active.
        drop(lease1.lease_guards);
        assert_eq!(qos.tier_limiter().active_count(&1), 0);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);

        drop(lease2);
        drop(lease1.guards);
        assert_eq!(qos.session_limiter().tracked_keys(), 0);
        assert_eq!(qos.tier_limiter().tracked_keys(), 0);

        // Host Sovereignty via compose_sovereign (IntersectAuthorizer).
        let sovereign = compose_sovereign(Arc::new(DenyAllAuthorizer), Arc::new(qos));
        assert_eq!(
            tr.spawner
                .try_block_on(sovereign.authorize(req1))
                .unwrap()
                .unwrap_err(),
            AuthDenied::Denied
        );
    }

    #[test]
    fn scope_instance_renewal_swaps_lease_guards_atomically() {
        struct DropTracker(Arc<AtomicUsize>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct HoldEp(TestRuntime);
        impl StreamEndpointHandler for HoldEp {
            fn open(
                &self,
                _auth: confluence_core::auth::SessionAuth,
            ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
                let spawner = Arc::clone(&self.0.runtime.spawner);
                Box::pin(async move {
                    let pair = MemoryStreamPair::pair(16_384);
                    let (mut r, mut w) = pair.b.into_halves();
                    spawner.spawn(Box::pin(async move {
                        let mut buf = [0u8; 32];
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

        struct SimpleAllow;
        impl Authorizer for SimpleAllow {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                Box::pin(async { Ok(Lease::new(Duration::from_secs(10))) })
            }
        }

        let tr = TestRuntime::new();
        let retired_epoch_drops = Arc::new(AtomicUsize::new(0));
        let retired_clone = Arc::clone(&retired_epoch_drops);
        let epoch_gen = Arc::new(AtomicUsize::new(0));
        let eg_clone = Arc::clone(&epoch_gen);

        let qos = Arc::new(QosAuthorizer::with_policy(
            SimpleAllow,
            Arc::clone(&tr.runtime.clock),
            move |_req, _lease| {
                let epoch = eg_clone.fetch_add(1, Ordering::SeqCst);
                let mut dec =
                    QosDecision::per_session(QosLimits::new().with_max_concurrent_sessions(2))
                        .with_tier_entitlement(TierEntitlement::new((epoch + 1) as u16, 4))
                        .with_rate_scope(RateScope::Peer);
                if epoch == 0 {
                    let tracker: Arc<dyn SessionGuard> =
                        Arc::new(DropTracker(Arc::clone(&retired_clone)));
                    dec = dec.with_lease_guard_arc(tracker);
                }
                Some(dec)
            },
        ));

        let origin_kp = ScopeKeypair::generate();
        let dest_kp = ScopeKeypair::generate();
        let psk = confluence_core::PresharedKey::generate();
        let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(dest_kp.public_key(), psk.clone()),
            ))
            .build();
        let dest = ScopeInstance::builder(dest_kp, tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(origin_kp.public_key(), psk),
            ))
            .with_authorizer(Arc::clone(&qos) as Arc<dyn Authorizer>)
            .build();
        let _ep = dest
            .publish_stream_endpoint("hold", Arc::new(HoldEp(tr.clone())))
            .unwrap();

        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();
        let (carrier, listener, _mtu) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", carrier).unwrap();
        let node_srv = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = node_srv.serve_stream_listener(listener).await;
        }));

        let origin_pk = origin.public_key();
        let st_holder = Arc::new(parking_lot::Mutex::new(None));
        let st_c = Arc::clone(&st_holder);
        let dest_pk = dest.public_key();
        let origin_c = Arc::clone(&origin);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let st = origin_c
                .dial_stream_via(dest_pk, "hold", path)
                .await
                .unwrap();
            *st_c.lock() = Some(st);
        }));
        tr.spawner.drive_until_idle();
        assert!(st_holder.lock().is_some());
        assert_eq!(qos.session_limiter().active_count(&origin_pk), 1);
        assert_eq!(retired_epoch_drops.load(Ordering::SeqCst), 0);

        // Advance past 80% of 10s TTL (8.5s) -> triggers in-band renewal!
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();

        // Session guard stays 1 (not doubled!), while epoch 0 lease_guard retired!
        assert_eq!(qos.session_limiter().active_count(&origin_pk), 1);
        assert_eq!(retired_epoch_drops.load(Ordering::SeqCst), 1);
        assert_eq!(qos.tier_limiter().active_count(&1), 0);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);

        // Close stream -> cleans up remaining guards.
        drop(st_holder.lock().take());
        tr.clock.advance(Duration::from_millis(100));
        tr.spawner.drive_until_idle();
        assert_eq!(qos.session_limiter().tracked_keys(), 0);
        assert_eq!(qos.tier_limiter().tracked_keys(), 0);
    }

    #[test]
    fn sp04_qos_tier_limiter_allows_same_session_renewal_at_tier_capacity() {
        struct SimpleAllow;
        impl Authorizer for SimpleAllow {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                Box::pin(async { Ok(Lease::new(Duration::from_secs(30))) })
            }
        }

        let tr = TestRuntime::new();
        let active_tier = Arc::new(AtomicUsize::new(1));
        let tier_c = Arc::clone(&active_tier);
        let qos = QosAuthorizer::with_policy(
            SimpleAllow,
            Arc::clone(&tr.runtime.clock),
            move |_req, _lease| {
                let tier_id = tier_c.load(Ordering::Acquire) as u16;
                Some(
                    QosDecision::per_session(QosLimits::new())
                        .with_tier_entitlement(TierEntitlement::new(tier_id, 1)),
                )
            },
        );

        let peer = PublicKey::from_bytes([0x44u8; 32]);
        let sid1 = SessionId::next();
        let sid2 = SessionId::next();
        let pid = PublicationId::next();

        let mk_req = |sid: SessionId, is_renewal: bool| {
            AuthRequest::new(
                peer,
                TargetRef::Endpoint {
                    name: "ep",
                    plane: Plane::Stream,
                },
                &[],
                is_renewal,
                sid,
                pid,
            )
        };

        // 1. Initial authorization claims the sole slot in tier 1 (max_concurrent_leases = 1).
        let lease1 = tr
            .spawner
            .try_block_on(qos.authorize(mk_req(sid1, false)))
            .unwrap()
            .unwrap();
        assert_eq!(qos.tier_limiter().active_count(&1), 1);
        assert_eq!(qos.tier_limiter().total_active(), 1);

        // 2. While lease1.lease_guards is still alive (exact Core LeaseHandle renewal window),
        //    same-session renewal on tier 1 MUST succeed without self-blocking!
        let lease1_renewed = tr
            .spawner
            .try_block_on(qos.authorize(mk_req(sid1, true)))
            .unwrap()
            .unwrap();
        assert_eq!(qos.tier_limiter().active_count(&1), 1);
        assert_eq!(qos.tier_limiter().total_active(), 1);

        // 3. A second distinct SessionId on tier 1 MUST be rejected with AuthDenied::Busy.
        assert_eq!(
            tr.spawner
                .try_block_on(qos.authorize(mk_req(sid2, false)))
                .unwrap()
                .unwrap_err(),
            AuthDenied::Busy
        );

        // 4. Retiring the prior epoch guard keeps sid1 active in tier 1 and tier 1 still full.
        drop(lease1);
        assert_eq!(qos.tier_limiter().active_count(&1), 1);
        assert_eq!(
            tr.spawner
                .try_block_on(qos.authorize(mk_req(sid2, false)))
                .unwrap()
                .unwrap_err(),
            AuthDenied::Busy
        );

        // 5. Switching sid1 from tier 1 -> tier 2 (capacity 1) succeeds while prior tier 1 guard
        //    is still held, and retiring tier 1 frees tier 1 for sid2.
        active_tier.store(2, Ordering::Release);
        let lease1_tier2 = tr
            .spawner
            .try_block_on(qos.authorize(mk_req(sid1, true)))
            .unwrap()
            .unwrap();
        assert_eq!(qos.tier_limiter().active_count(&1), 1);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);
        assert_eq!(qos.tier_limiter().total_active(), 2);

        // Drop retired tier 1 guard -> tier 1 drops to 0 while tier 2 stays 1.
        drop(lease1_renewed);
        assert_eq!(qos.tier_limiter().active_count(&1), 0);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);
        assert_eq!(qos.tier_limiter().tracked_keys(), 1);

        // Now sid2 can acquire tier 1!
        active_tier.store(1, Ordering::Release);
        let lease2_tier1 = tr
            .spawner
            .try_block_on(qos.authorize(mk_req(sid2, false)))
            .unwrap()
            .unwrap();
        assert_eq!(qos.tier_limiter().active_count(&1), 1);
        assert_eq!(qos.tier_limiter().active_count(&2), 1);

        // 6. Dropping all remaining guards restores capacity and tracked keys to 0.
        drop(lease1_tier2);
        drop(lease2_tier1);
        assert_eq!(qos.tier_limiter().active_count(&1), 0);
        assert_eq!(qos.tier_limiter().active_count(&2), 0);
        assert_eq!(qos.tier_limiter().tracked_keys(), 0);
        assert_eq!(qos.tier_limiter().total_active(), 0);
    }

    #[test]
    fn sp04_scope_instance_in_band_renewal_succeeds_at_100_percent_tier_capacity() {
        struct EchoEp(TestRuntime);
        impl StreamEndpointHandler for EchoEp {
            fn open(
                &self,
                _auth: confluence_core::auth::SessionAuth,
            ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
                let spawner = Arc::clone(&self.0.runtime.spawner);
                Box::pin(async move {
                    let pair = MemoryStreamPair::pair(16_384);
                    let (mut r, mut w) = pair.b.into_halves();
                    spawner.spawn(Box::pin(async move {
                        let mut buf = [0u8; 32];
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

        struct ShortLeaseAllow;
        impl Authorizer for ShortLeaseAllow {
            fn authorize<'a>(
                &'a self,
                _req: AuthRequest<'a>,
            ) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
                Box::pin(async { Ok(Lease::new(Duration::from_secs(10))) })
            }
        }

        let tr = TestRuntime::new();
        let renewals_seen = Arc::new(AtomicUsize::new(0));
        let renewals_c = Arc::clone(&renewals_seen);

        // Fixed tier 1 with max_concurrent_leases = 1 (100% full with a single active session).
        let qos = Arc::new(QosAuthorizer::with_policy(
            ShortLeaseAllow,
            Arc::clone(&tr.runtime.clock),
            move |req, _lease| {
                if req.is_renewal {
                    renewals_c.fetch_add(1, Ordering::SeqCst);
                }
                Some(
                    QosDecision::per_session(QosLimits::new())
                        .with_tier_entitlement(TierEntitlement::new(1, 1)),
                )
            },
        ));

        let origin_kp = ScopeKeypair::generate();
        let dest_kp = ScopeKeypair::generate();
        let psk = confluence_core::PresharedKey::generate();
        let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(dest_kp.public_key(), psk.clone()),
            ))
            .build();
        let dest = ScopeInstance::builder(dest_kp, tr.runtime.clone())
            .with_psk_provider(Arc::new(
                confluence_core::PskStore::new().with_pair(origin_kp.public_key(), psk),
            ))
            .with_authorizer(Arc::clone(&qos) as Arc<dyn Authorizer>)
            .build();
        let _ep = dest
            .publish_stream_endpoint("echo", Arc::new(EchoEp(tr.clone())))
            .unwrap();

        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();
        let (carrier, listener, _mtu) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", carrier).unwrap();
        let node_srv = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = node_srv.serve_stream_listener(listener).await;
        }));

        let st_holder = Arc::new(parking_lot::Mutex::new(None));
        let st_c = Arc::clone(&st_holder);
        let dest_pk = dest.public_key();
        let origin_c = Arc::clone(&origin);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let st = origin_c
                .dial_stream_via(dest_pk, "echo", path)
                .await
                .unwrap();
            *st_c.lock() = Some(st);
        }));
        tr.spawner.drive_until_idle();
        assert!(st_holder.lock().is_some());
        assert_eq!(qos.tier_limiter().active_count(&1), 1);

        // Second concurrent session on tier 1 must be rejected with CoreError::Busy.
        let second_err = Arc::new(parking_lot::Mutex::new(None));
        let se_c = Arc::clone(&second_err);
        let origin_c2 = Arc::clone(&origin);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let path = ExplicitPath::direct(2, "mem", b"dest".to_vec());
            let res = origin_c2.dial_stream_via(dest_pk, "echo", path).await;
            *se_c.lock() = Some(res.unwrap_err());
        }));
        tr.spawner.drive_until_idle();
        assert_eq!(*second_err.lock(), Some(CoreError::Busy));

        // Advance past 80% of 10s TTL (8.5s) -> in-band renewal on tier 1 at 100% capacity
        // must succeed rather than self-blocking with Busy!
        tr.clock.advance(Duration::from_millis(8_500));
        tr.spawner.drive_until_idle();
        assert!(
            renewals_seen.load(Ordering::SeqCst) >= 1,
            "expected in-band renewal to execute"
        );
        assert_eq!(qos.tier_limiter().active_count(&1), 1);

        // Advance past original 10s lease expiry (to 12s total) -> stream must remain healthy!
        tr.clock.advance(Duration::from_millis(3_500));
        tr.spawner.drive_until_idle();
        let mut st = st_holder.lock().take().unwrap();
        let echo_ok = tr.spawner.try_block_on(async {
            st.write_all(b"live").await?;
            let mut buf = [0u8; 4];
            st.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"live");
            Ok::<(), CoreError>(())
        });
        assert_eq!(echo_ok, Some(Ok(())));

        // Closing stream restores tier capacity to 0.
        drop(st);
        tr.clock.advance(Duration::from_millis(100));
        tr.spawner.drive_until_idle();
        assert_eq!(qos.tier_limiter().active_count(&1), 0);
        assert_eq!(qos.tier_limiter().tracked_keys(), 0);
    }
}
