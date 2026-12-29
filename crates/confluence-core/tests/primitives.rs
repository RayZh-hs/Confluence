//! Primitive, zero-allocation hot-path, and pure protocol state-machine conformance suite
//! covering Spec §10.1 and pure state machines from §10.2–10.4.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::Cell;
use core::time::Duration;
use std::alloc::System;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use rand_core::RngCore;

use confluence_core::__conformance::{
    AuthEpochTable, AuthGate, CookieDecision, CookieProtector, CredentialFetchOutcome, DatagramRx,
    DatagramTx, DestPathMtu, FeedOutcome, ForwardHeader, FragmentBurst, FragmentReassembler,
    FragmentReceipt, HopFlightInput, HopOkRewriteParams, HopSetupRewrite, Initiator, LeaseHandle,
    LoadTracker, MtuChange, MtuReporter, OpeningVerdict, OriginPathMtu, ParsedSegment,
    PreparedFlight, PublishRegistry, RenewalAction, RenewalDriver, RenewalVerifierState,
    ReplayWindow, Responder, RevocationIndex, RevocationKey, ScopeMetrics, SetupCookieFrame,
    SetupErrFrame, SetupFlightBuilder, SetupFlightParams, SetupFragAck, SetupOkHeader,
    SetupPlaintext, SetupReplay, SlabTable, StreamCipher, TrafficGateCache, TransitEpochTarget,
    TransitMtuEvent, TransitPathMtu, VerifierRenewalAction, advance_epoch, compute_mac1,
    compute_mac2, compute_tail_aad, decode_wire_error, decode_wire_error_bytes,
    derive_cookie_enc_key, derive_mac1_key, derive_scope_kid, e2e_dg, encode_wire_error,
    encode_wire_error_bytes, outer, precheck_datagram_setup_frame, prepend_dg_data_header,
    rewrite_dg_data_cid, route_cid, strip_dg_data_header, unseal_cookie_challenge,
};
use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, CredentialProvider, CredentialRequest, DatagramAction,
    EmptyCredentials, Lease, Revocation, StreamAction, revocation_channel,
};
use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, LinkId, MtuWatch, StreamCarrier, StreamListener, StreamReadExt,
    StreamWriteExt, TrySendError,
};
use confluence_core::constants::{
    DATAGRAM_MIN_MTU, FRAG_MAX_ACTIVE, FRAG_MAX_COMPLETED, HEADROOM_BYTES, MAX_EPOCHS, MAX_SETUP,
    MTU_RETRY_DELAYS, TAILROOM_BYTES,
};
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, DynamicTransit, StaticTransit,
    StreamEndpointHandler, StreamTransitHandler,
};
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, TaskSpawner, WallClock};
use confluence_core::testing::{
    MemoryDatagramPair, MemoryStreamPair, TestRuntime, VirtualClock, memory_datagram_channel,
    memory_stream_channel,
};
use confluence_core::{
    AuthLimits, Cid, CoreError, Credential, FailureClass, IntersectAuthorizer, PacketBuf, Plane,
    PublicationId, PublicKey, ScopeKeypair, SessionId, TargetRef,
};

// ---------------------------------------------------------------------------
// Custom Counting Global Allocator (Per-Thread Const-Init ELF TLS, Zero Noise)
// ---------------------------------------------------------------------------

struct CountingAlloc;

thread_local! {
    static COUNT_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
    static THREAD_DEALLOCS: Cell<usize> = const { Cell::new(0) };
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNT_THIS_THREAD.get() {
            THREAD_ALLOCS.set(THREAD_ALLOCS.get() + 1);
        }
        // SAFETY: Delegates directly to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if COUNT_THIS_THREAD.get() {
            THREAD_DEALLOCS.set(THREAD_DEALLOCS.get() + 1);
        }
        // SAFETY: Delegates directly to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNT_THIS_THREAD.get() {
            THREAD_ALLOCS.set(THREAD_ALLOCS.get() + 1);
        }
        // SAFETY: Delegates directly to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

/// Measures heap allocations and deallocations performed on the calling thread during `f`.
fn measure_allocs<R>(f: impl FnOnce() -> R) -> (usize, usize, R) {
    THREAD_ALLOCS.set(0);
    THREAD_DEALLOCS.set(0);
    COUNT_THIS_THREAD.set(true);
    let result = f();
    COUNT_THIS_THREAD.set(false);
    (THREAD_ALLOCS.get(), THREAD_DEALLOCS.get(), result)
}

struct DetRng(u64);
impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            *b = self.next_u64() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Section 10.1 — Zero-Allocation Hot Path & Invalid MAC1 Proofs
// ---------------------------------------------------------------------------

#[test]
fn counting_allocator_sanity_is_non_vacuous() {
    let (allocs, deallocs, ()) = measure_allocs(|| {
        let mut v = Vec::<u8>::with_capacity(128);
        v.push(42);
        std::hint::black_box(&v);
        drop(v);
    });
    assert!(allocs >= 1, "counting allocator must observe real allocations");
    assert!(deallocs >= 1, "counting allocator must observe real deallocations");
}

#[test]
fn zero_alloc_datagram_hot_path_all_sizes_and_stable_pointer() {
    let e2e_key = [0x33u8; 32];
    let outer_key = [0x99u8; 32];
    let outer_cipher = ChaCha20Poly1305::new((&outer_key).into());
    let mut tx = DatagramTx::new(&e2e_key);
    let mut rx = DatagramRx::new(&e2e_key);
    let cid_origin = Cid::from_parts(2, 100).unwrap();
    let cid_transit = Cid::from_parts(5, 200).unwrap();

    // Spec §10.1 normative size matrix.
    let sizes = [0usize, 1, 17, 128, 1202, 16_000, 65_505];
    for (idx, &size) in sizes.iter().enumerate() {
        let expected: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(31) ^ idx) as u8).collect();
        let mut pkt = PacketBuf::from_payload(&expected);
        assert_eq!(pkt.headroom(), HEADROOM_BYTES);
        assert_eq!(pkt.tailroom(), TAILROOM_BYTES);
        let orig_ptr = pkt.payload().as_ptr();

        let mut outer_nonce_bytes = [0u8; 12];
        outer_nonce_bytes[4..12].copy_from_slice(&(idx as u64).to_be_bytes());
        let outer_nonce = Nonce::from_slice(&outer_nonce_bytes);

        let (allocs, deallocs, res) = measure_allocs(|| {
            // 1. E2E seal in place.
            let seq = tx.seal(e2e_dg::DG_DATA, &mut pkt).unwrap();
            // 2. Prepend 5-byte DG_DATA hop header in place.
            prepend_dg_data_header(&mut pkt, cid_origin).unwrap();
            // 3. Stacked outer link-AEAD wrap in place (12B nonce header + 16B tag).
            let outer_tag = outer_cipher
                .encrypt_in_place_detached(outer_nonce, b"link", pkt.payload_mut())
                .unwrap();
            pkt.prepend_header(&outer_nonce_bytes).unwrap();
            let outer_tag_arr: [u8; 16] = outer_tag.into();
            pkt.append_tag(&outer_tag_arr).unwrap();

            // 4. Stacked outer link-AEAD unwrap in place.
            let stripped_nonce = pkt.strip_header(12).unwrap();
            let mut rx_nonce = [0u8; 12];
            rx_nonce.copy_from_slice(stripped_nonce);
            let stripped_tag = pkt.strip_tail(16).unwrap();
            let mut rx_tag = [0u8; 16];
            rx_tag.copy_from_slice(stripped_tag);
            outer_cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&rx_nonce),
                    b"link",
                    pkt.payload_mut(),
                    Tag::from_slice(&rx_tag),
                )
                .unwrap();

            // 5. Transit hop in-place CID rewrite.
            rewrite_dg_data_cid(&mut pkt, cid_transit).unwrap();
            // 6. Destination strip 5-byte hop header.
            let seen_cid = strip_dg_data_header(&mut pkt).unwrap();
            // 7. E2E open in place.
            let (rx_seq, opcode) = rx.open(&mut pkt).unwrap();
            (seq, seen_cid, rx_seq, opcode)
        });

        assert_eq!(
            (allocs, deallocs),
            (0, 0),
            "size {size} performed heap allocations ({allocs} allocs, {deallocs} deallocs)"
        );
        assert_eq!(res.0, idx as u64);
        assert_eq!(res.1, cid_transit);
        assert_eq!(res.2, idx as u64);
        assert_eq!(res.3, e2e_dg::DG_DATA);
        assert_eq!(pkt.payload(), expected.as_slice());
        assert_eq!(
            pkt.payload().as_ptr(),
            orig_ptr,
            "payload pointer shifted for size {size}"
        );
    }
}

#[test]
fn zero_alloc_datagram_renewal_open_and_in_place_wipe() {
    let key = [0x4Au8; 32];
    let mut tx = DatagramTx::new(&key);
    let mut rx = DatagramRx::new(&key);
    let mut body = Vec::with_capacity(8 + 64);
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&[0x5A; 64]);
    let mut pkt = PacketBuf::from_payload(&body);
    let orig_ptr = pkt.payload().as_ptr();

    let (allocs, deallocs, (seq, op)) = measure_allocs(|| {
        tx.seal(e2e_dg::DG_RENEW, &mut pkt).unwrap();
        let opened = rx.open(&mut pkt).unwrap();
        pkt.zeroize_range(8..24);
        pkt.zeroize_payload();
        pkt.reset();
        opened
    });
    assert_eq!((allocs, deallocs), (0, 0));
    assert_eq!(seq, 0);
    assert_eq!(op, e2e_dg::DG_RENEW);
    assert_eq!(pkt.payload().as_ptr(), orig_ptr);
    assert!(pkt.is_empty());
}

#[test]
fn zero_alloc_invalid_mac1_and_unknown_scope_kid_rejection() {
    let origin = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let other_scope = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin.public_key());
    let dest_psks = confluence_core::testing::TestPairwisePsks::for_scope(dest.public_key());
    let other_psks = confluence_core::testing::TestPairwisePsks::for_scope(other_scope.public_key());
    let t0 = MonotonicTime::ZERO;
    let wall = 1_700_000_000_000u64;
    let cid = Cid::from_parts(1, 12).unwrap();

    let cookies = HashMap::new();
    let (_st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1232,
        min_mtu: 1152,
        upstream_cid: cid,
        destination: dest.public_key(),
        endpoint: "svc",
        dest_credential: b"cred",
        hops: &[],
        cookies: &cookies,
        wall_time_ms: wall,
    })
    .unwrap();

    // Corrupt final bit of mac1.
    let mut bad_mac1_flight = flight.clone();
    let last = bad_mac1_flight.len() - 1;
    bad_mac1_flight[last] ^= 0x01;

    // Also craft a fragmented flight to test frag-0 bad mac1 & unknown ScopeKid.
    let hops_kp: Vec<ScopeKeypair> = (0..5).map(|_| ScopeKeypair::generate()).collect();
    let hops: Vec<HopFlightInput<'_>> = hops_kp
        .iter()
        .map(|k| HopFlightInput {
            peer: k.public_key(),
            target: "hop-long-name-for-fragmentation",
            credential: &[0x77; 128],
        })
        .collect();
    let (_st2, large_flight) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1200,
        min_mtu: 1152,
        upstream_cid: cid,
        destination: dest.public_key(),
        endpoint: "svc",
        dest_credential: &[0x88; 128],
        hops: &hops,
        cookies: &cookies,
        wall_time_ms: wall,
    })
    .unwrap();
    let frag0 = match FragmentBurst::prepare_with_id(&large_flight, 1200, cid, 777).unwrap() {
        PreparedFlight::Fragmented(b) => b.frames()[0].clone(),
        PreparedFlight::Single(_) => panic!("expected fragmented flight"),
    };
    let mut bad_frag0 = frag0.clone();
    // Flip a byte inside the leading encrypted segment's mac1 in frag0.
    bad_frag0.payload_mut()[16 + 8 + 8 + 100] ^= 0xFF;

    let seg_valid = ParsedSegment::parse_full(&flight[8..]).unwrap();
    let seg_bad_mac1 = ParsedSegment::parse_full(&bad_mac1_flight[8..]).unwrap();
    let aad = compute_tail_aad(seg_valid.prefix_bytes, seg_valid.tail);
    let replay = SetupReplay::new(t0);
    let protector = CookieProtector::new(dest.clone(), t0);
    let other_protector = CookieProtector::new(other_scope.clone(), t0);
    let hop0_protector = CookieProtector::new(hops_kp[0].clone(), t0);
    let mut reasm = FragmentReassembler::new();
    let src = [0xAB; 16];

    // All rejections MUST execute with 0 heap allocations and 0 deallocations!
    let (allocs, deallocs, ()) = measure_allocs(|| {
        // 1. Responder::authenticate on invalid mac1 -> BadMac.
        assert!(matches!(
            Responder::authenticate(&dest, &dest_psks, &replay, seg_bad_mac1.encrypted, &aad, t0, wall),
            Err(CoreError::BadMac)
        ));
        // 2. Responder::authenticate on unknown ScopeKid -> BadMac.
        assert!(matches!(
            Responder::authenticate(&other_scope, &other_psks, &replay, seg_valid.encrypted, &aad, t0, wall),
            Err(CoreError::BadMac)
        ));
        // 3. CookieProtector::verify_segment (both !under_load and under_load) -> Drop.
        assert_eq!(
            protector.verify_segment(&src, seg_bad_mac1.encrypted, false, t0),
            CookieDecision::Drop
        );
        assert_eq!(
            other_protector.verify_segment(&src, seg_valid.encrypted, false, t0),
            CookieDecision::Drop
        );
        // 4. Stack-only precheck_datagram_setup_frame on SETUP_FWD & SETUP_FRAG frag 0.
        assert!(!precheck_datagram_setup_frame(&bad_mac1_flight, |kid, seg, has_mac2| {
            kid == dest.scope_kid() && protector.verify_mac1_only(seg, has_mac2)
        }));
        assert!(!precheck_datagram_setup_frame(&flight, |kid, seg, has_mac2| {
            kid == other_scope.scope_kid() && other_protector.verify_mac1_only(seg, has_mac2)
        }));
        assert!(!precheck_datagram_setup_frame(bad_frag0.payload(), |kid, seg, has_mac2| {
            kid == hops_kp[0].scope_kid() && hop0_protector.verify_mac1_only(seg, has_mac2)
        }));
        // 5. FragmentReassembler::feed rejects invalid mac1 frag 0 with 0 allocations.
        assert_eq!(
            reasm.feed(bad_frag0.payload(), t0, |_, _, _| OpeningVerdict::DropMac1),
            FeedOutcome::DropMac1
        );
    });

    assert_eq!((allocs, deallocs), (0, 0));
    assert_eq!(reasm.active_count(), 0);
    assert_eq!(reasm.allocated_bytes(), 0);
}

// ---------------------------------------------------------------------------
// Section 10.1 — Cryptographic Primitives & Normative Transcript Checks
// ---------------------------------------------------------------------------

#[test]
fn blake3_domain_strings_and_key_derivations() {
    let kp = ScopeKeypair::from_secret_bytes([0x19; 32]);
    let pk = kp.public_key();

    assert_eq!(
        derive_scope_kid(&pk).as_bytes(),
        &blake3::derive_key("confluence-v1-kid", pk.as_bytes())[0..8]
    );
    let m1k = derive_mac1_key(&pk);
    assert_eq!(m1k, blake3::derive_key("confluence-v1-mac1", pk.as_bytes()));
    assert_eq!(
        derive_cookie_enc_key(&pk),
        blake3::derive_key("confluence-v1-cookie", pk.as_bytes())
    );
    let data = b"normative v1 mac input";
    let expected_m1 = blake3::keyed_hash(&m1k, data);
    assert_eq!(&compute_mac1(&pk, data), &expected_m1.as_bytes()[0..16]);

    let cookie = [0xFE; 16];
    let m2k = blake3::derive_key("confluence-v1-mac2", &cookie);
    let expected_m2 = blake3::keyed_hash(&m2k, data);
    assert_eq!(&compute_mac2(&cookie, data), &expected_m2.as_bytes()[0..16]);
}

#[test]
fn noise_ik_asymmetry_all_zero_dh_and_prefix_tail_bit_flips() {
    let origin = ScopeKeypair::generate();
    let hop0 = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin.public_key());
    let hop0_psks = confluence_core::testing::TestPairwisePsks::for_scope(hop0.public_key());
    let dest_psks = confluence_core::testing::TestPairwisePsks::for_scope(dest.public_key());
    let t0 = MonotonicTime::ZERO;
    let wall = 1_700_000_000_000u64;

    // Low-order all-zero X25519 public key MUST be rejected with Authentication.
    let zero_pk = PublicKey::from_bytes([0u8; 32]);
    let dummy_psk = confluence_core::PresharedKey::generate();
    let pt = SetupPlaintext::encode(wall, "ep", &[]).unwrap();
    assert!(matches!(
        Initiator::build_message1(&origin, zero_pk, &dummy_psk, &[0u8; 32], &pt, None),
        Err(CoreError::Authentication)
    ));

    // Build 1-hop flight and test flipping every bit in dispatch_prefix and sample bits in tail.
    let cookies = HashMap::new();
    let hops = [HopFlightInput {
        peer: hop0.public_key(),
        target: "next",
        credential: b"hop-cred",
    }];
    let (_st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin,
        psk_provider: &origin_psks,
        plane: Plane::Stream,
        origin_local_mtu: 16_384,
        min_mtu: 20,
        upstream_cid: Cid::UNBOUND,
        destination: dest.public_key(),
        endpoint: "echo",
        dest_credential: b"dest-cred",
        hops: &hops,
        cookies: &cookies,
        wall_time_ms: wall,
    })
    .unwrap();

    let seg = ParsedSegment::parse_full(&flight[8..]).unwrap();
    let replay = SetupReplay::new(t0);

    // Every single bit flip in the 8-byte dispatch prefix MUST fail authentication!
    for byte_idx in 0..seg.prefix_bytes.len() {
        for bit in 0..8u8 {
            let mut mutated_prefix = seg.prefix_bytes.to_vec();
            mutated_prefix[byte_idx] ^= 1u8 << bit;
            let bad_aad = compute_tail_aad(&mutated_prefix, seg.tail);
            assert!(matches!(
                Responder::authenticate(&hop0, &hop0_psks, &replay, seg.encrypted, &bad_aad, t0, wall),
                Err(CoreError::Authentication)
            ));
        }
    }

    // Flipping bits across tail (start, middle, end) MUST fail authentication!
    for &idx in &[0usize, seg.tail.len() / 2, seg.tail.len() - 1] {
        let mut mutated_tail = seg.tail.to_vec();
        mutated_tail[idx] ^= 0x01;
        let bad_aad = compute_tail_aad(seg.prefix_bytes, &mutated_tail);
        assert!(matches!(
            Responder::authenticate(&hop0, &hop0_psks, &replay, seg.encrypted, &bad_aad, t0, wall),
            Err(CoreError::Authentication)
        ));
    }

    // Genuine AAD succeeds and establishes asymmetric keys on Message 2.
    let aad = compute_tail_aad(seg.prefix_bytes, seg.tail);
    let (mut resp, _) =
        Responder::authenticate(&hop0, &hop0_psks, &replay, seg.encrypted, &aad, t0, wall).unwrap();
    resp.commit(&replay, t0, wall).unwrap();

    // Verify independent Message 1 + Message 2 on dest.
    let dest_pair_psk = origin_psks.psk_with(&dest.public_key());
    let (init_d, seg_d) =
        Initiator::build_message1(&origin, dest.public_key(), &dest_pair_psk, &aad, &pt, None)
            .unwrap();
    let replay_d = SetupReplay::new(t0);
    let (mut resp_d, _) =
        Responder::authenticate(&dest, &dest_psks, &replay_d, &seg_d, &aad, t0, wall).unwrap();
    resp_d.commit(&replay_d, t0, wall).unwrap();
    let (reply, resp_keys, _) = resp_d.build_message2(16_384, 60_000).unwrap();
    let (_, _, init_keys, _) = init_d.finish_message2(&reply).unwrap();
    assert_eq!(init_keys.tx_key(), resp_keys.rx_key());
    assert_eq!(init_keys.rx_key(), resp_keys.tx_key());
    assert_ne!(init_keys.tx_key(), init_keys.rx_key());
}

#[test]
fn setup_replay_monotonic_wall_jump_two_phase_and_concurrent_race() {
    let rt = TestRuntime::new();
    let origin = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(
        origin.public_key(),
        dest.public_key(),
    );
    let dest_psks = confluence_core::testing::TestPairwisePsks::for_scope(dest.public_key());
    let replay = Arc::new(SetupReplay::new(rt.clock.now()));

    let wall0 = rt.wall_clock.unix_millis();
    let pt = SetupPlaintext::encode(wall0, "ep", &[]).unwrap();
    let aad = [0x55u8; 32];
    let (_init, seg) =
        Initiator::build_message1(&origin, dest.public_key(), &psk, &aad, &pt, None).unwrap();

    // Authenticate without committing (simulating Authorizer denial): MUST NOT consume replay slot!
    let (_resp_aborted, _) =
        Responder::authenticate(&dest, &dest_psks, &replay, &seg, &aad, rt.clock.now(), wall0)
            .unwrap();
    drop(_resp_aborted);

    // Concurrent commit race across 8 OS threads for the EXACT same E_i: exactly 1 winner!
    let mut responders = Vec::new();
    for _ in 0..8 {
        let (r, _) =
            Responder::authenticate(&dest, &dest_psks, &replay, &seg, &aad, rt.clock.now(), wall0)
                .unwrap();
        responders.push(r);
    }

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let winners = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for mut resp in responders {
        let r_ref = Arc::clone(&replay);
        let b_ref = Arc::clone(&barrier);
        let w_ref = Arc::clone(&winners);
        let mono = rt.clock.now();
        handles.push(thread::spawn(move || {
            b_ref.wait();
            if resp.commit(&r_ref, mono, wall0).is_ok() {
                w_ref.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(winners.load(Ordering::SeqCst), 1);

    // Backward wall-clock jump of 1 hour MUST NOT flush live replay entry!
    rt.wall_clock.step_back_ms(3_600_000);
    assert!(matches!(
        Responder::authenticate(&dest, &dest_psks, &replay, &seg, &aad, rt.clock.now(), wall0),
        Err(CoreError::Replay)
    ));
}

#[test]
fn replay_window_and_hop_key_tamper_resistance() {
    let mut rw = ReplayWindow::new();
    assert!(rw.allows(0));
    rw.commit(0);
    assert!(!rw.allows(0));
    for seq in (1..64u64).rev() {
        assert!(rw.allows(seq));
        rw.commit(seq);
        assert!(!rw.allows(seq));
    }
    rw.commit(100);
    assert!(!rw.allows(36)); // 100 - 36 == 64 (outside window)
    assert!(!rw.allows(37)); // 37 was already committed above
    assert!(rw.allows(64));  // 100 - 64 == 36 < 64 and never committed
    assert!(rw.allows(99));
    rw.commit(64);
    assert!(!rw.allows(64));

    // HopKey tamper resistance across EVERY byte of setup_hop_ack (26 B) and setup_error (28 B).
    let origin = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(
        origin.public_key(),
        dest.public_key(),
    );
    let dest_psks = confluence_core::testing::TestPairwisePsks::for_scope(dest.public_key());
    let wall = 1_700_000_000_000u64;
    let pt = SetupPlaintext::encode(wall, "svc", &[]).unwrap();
    let (init, seg) =
        Initiator::build_message1(&origin, dest.public_key(), &psk, &[0x11; 32], &pt, None)
            .unwrap();
    let replay = SetupReplay::new(MonotonicTime::ZERO);
    let (resp, _) = Responder::authenticate(
        &dest,
        &dest_psks,
        &replay,
        &seg,
        &[0x11; 32],
        MonotonicTime::ZERO,
        wall,
    )
    .unwrap();

    let ack = resp.hop_key().seal_setup_hop_ack(1232, 45_000);
    assert_eq!(init.hop_key().open_setup_hop_ack(&ack), Ok((1232, 45_000)));
    for i in 0..ack.len() {
        let mut flipped = ack;
        flipped[i] ^= 0x01;
        assert_eq!(
            init.hop_key().open_setup_hop_ack(&flipped),
            Err(CoreError::Authentication),
            "hop ack bit flip at byte {i} was not rejected"
        );
    }

    let err1 = resp.hop_key().seal_setup_error(1, 1152);
    let err2 = resp.hop_key().seal_setup_error(1, 1152);
    assert_ne!(err1, err2, "setup_error must use fresh CSPRNG nonce per frame");
    assert_eq!(init.hop_key().open_setup_error(&err1), Ok((1, 1152)));
    for i in 0..err1.len() {
        let mut flipped = err1;
        flipped[i] ^= 0x01;
        assert_eq!(
            init.hop_key().open_setup_error(&flipped),
            Err(CoreError::Authentication),
            "setup error bit flip at byte {i} was not rejected"
        );
    }

    // ControlCipher directional isolation & opcode AAD binding.
    let mut c_origin = init.hop_key().control_cipher(true);
    let mut c_hop = resp.hop_key().control_cipher(false);
    let sealed = c_origin.seal(outer::DG_RENEW, b"cred-payload").unwrap();
    assert_eq!(c_hop.open(outer::DG_CLOSE, &sealed), Err(CoreError::Authentication));
    assert_eq!(&*c_hop.open(outer::DG_RENEW, &sealed).unwrap(), b"cred-payload");
    // StreamCipher reuse & bit-flip rejection.
    let mut st_tx = StreamCipher::new(&[0x44; 32]);
    let mut st_rx = StreamCipher::new(&[0x44; 32]);
    let mut scratch = Vec::new();
    st_tx.seal_into(0x10, b"stream-data", &mut scratch).unwrap();
    let mut bad = scratch.clone();
    bad[5] ^= 0x01;
    assert_eq!(st_rx.open_in_place(&mut bad), Err(CoreError::Authentication));
}

// ---------------------------------------------------------------------------
// Sections 10.2–10.4 — Pure State Machines Conformance
// ---------------------------------------------------------------------------

#[test]
fn cookie_protector_rotation_and_hysteresis_conformance() {
    let clock = VirtualClock::new();
    let origin = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let protector = CookieProtector::new(dest.clone(), clock.now());

    // 75%/25%/5s hysteresis via VirtualClock.
    assert!(!protector.update_load(192, 256, clock.now())); // exactly 75% -> off
    assert!(protector.update_load(193, 256, clock.now()));  // > 75% -> ON
    clock.advance(Duration::from_secs(10));
    assert!(protector.update_load(100, 256, clock.now()));  // hysteresis band -> stays ON
    assert!(protector.update_load(64, 256, clock.now()));   // <= 25% -> starts 5s timer
    clock.advance(Duration::from_millis(4999));
    assert!(protector.update_load(0, 256, clock.now()));    // 4.999s -> still ON
    clock.advance(Duration::from_millis(1));
    assert!(!protector.update_load(0, 256, clock.now()));   // 5.000s -> OFF!

    // Challenge -> unseal -> accept across 1 rotation -> reject after 2 rotations.
    protector.set_under_load(Some(true));
    let psk = confluence_core::PresharedKey::generate();
    let pt = SetupPlaintext::encode(1_700_000_000_000, "ep", &[]).unwrap();
    let (init0, seg0) =
        Initiator::build_message1(&origin, dest.public_key(), &psk, &[0x22; 32], &pt, None)
            .unwrap();
    let src = [0x12; 16];
    let challenge = match protector.verify_segment(&src, &seg0, false, clock.now()) {
        CookieDecision::Challenge(c) => c,
        other => panic!("expected challenge, got {other:?}"),
    };
    let cookie =
        unseal_cookie_challenge(&dest.public_key(), init0.sent_mac1(), &challenge).unwrap();
    let (_init1, seg1) =
        Initiator::build_message1(&origin, dest.public_key(), &psk, &[0x22; 32], &pt, Some(&cookie))
            .unwrap();
    assert!(matches!(
        protector.verify_segment(&src, &seg1, true, clock.now()),
        CookieDecision::Verified(_)
    ));

    // Advance 120s (1 rotation) -> grace period still accepts!
    clock.advance(Duration::from_secs(120));
    assert!(matches!(
        protector.verify_segment(&src, &seg1, true, clock.now()),
        CookieDecision::Verified(_)
    ));

    // Jump 240s (2 rotations at once) -> rejected with new challenge!
    clock.advance(Duration::from_secs(240));
    assert!(matches!(
        protector.verify_segment(&src, &seg1, true, clock.now()),
        CookieDecision::Challenge(_)
    ));

    // Also verify LoadTracker standalone override restoration.
    let mut lt = LoadTracker::new();
    lt.set_override(Some(true));
    assert!(lt.is_under_load());
    lt.set_override(None);
    assert!(!lt.is_under_load());
}

#[test]
fn fragment_reassembler_enforces_16_active_max_setup_and_32_completed_caps() {
    let origin = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin.public_key());
    let dest = ScopeKeypair::generate();
    let hop_kps: Vec<ScopeKeypair> = (0..5).map(|_| ScopeKeypair::generate()).collect();
    let hops: Vec<HopFlightInput<'_>> = hop_kps
        .iter()
        .map(|k| HopFlightInput {
            peer: k.public_key(),
            target: "hop-target-padding-for-fragment-size",
            credential: &[0x55; 128],
        })
        .collect();
    let cookies = HashMap::new();
    let t0 = MonotonicTime::ZERO;
    let reasm = Arc::new(Mutex::new(FragmentReassembler::new()));

    // Fill 16 active assemblies; 17th MUST be ignored without exceeding FRAG_MAX_ACTIVE.
    for msg_id in 1..=(FRAG_MAX_ACTIVE as u64 + 1) {
        let cid = Cid::from_parts(1, msg_id as u32).unwrap();
        let (_st, wire) = SetupFlightBuilder::build(&SetupFlightParams {
            local: &origin,
            psk_provider: &origin_psks,
            plane: Plane::Datagram,
            origin_local_mtu: 1200,
            min_mtu: 1152,
            upstream_cid: cid,
            destination: dest.public_key(),
            endpoint: "ep",
            dest_credential: &[0x66; 128],
            hops: &hops,
            cookies: &cookies,
            wall_time_ms: 1_700_000_000_000,
        })
        .unwrap();
        let burst = match FragmentBurst::prepare_with_id(&wire, 1200, cid, msg_id).unwrap() {
            PreparedFlight::Fragmented(b) => b,
            PreparedFlight::Single(_) => panic!("expected fragmented"),
        };
        let out = reasm
            .lock()
            .unwrap()
            .feed(burst.frames()[0].payload(), t0, |_, _, _| OpeningVerdict::Verified);
        if msg_id <= FRAG_MAX_ACTIVE as u64 {
            assert_eq!(out, FeedOutcome::NeedMore);
        } else {
            assert_eq!(out, FeedOutcome::Ignore);
        }
    }
    assert_eq!(reasm.lock().unwrap().active_count(), FRAG_MAX_ACTIVE);
    assert!(reasm.lock().unwrap().allocated_bytes() <= MAX_SETUP);

    // Expire active flights after 3 s.
    let t1 = t0.saturating_add(Duration::from_secs(3));
    reasm.lock().unwrap().expire(t1);
    assert_eq!(reasm.lock().unwrap().active_count(), 0);
    assert_eq!(reasm.lock().unwrap().allocated_bytes(), 0);

    // Push 35 completed receipts -> FIFO cap stays strictly at 32 (oldest 3 evicted).
    let cid = Cid::from_parts(1, 1).unwrap();
    let (_st, wire) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1200,
        min_mtu: 1152,
        upstream_cid: cid,
        destination: dest.public_key(),
        endpoint: "ep",
        dest_credential: &[0x66; 128],
        hops: &hops,
        cookies: &cookies,
        wall_time_ms: 1_700_000_000_000,
    })
    .unwrap();
    for msg_id in 1..=35u64 {
        let burst = match FragmentBurst::prepare_with_id(&wire, 1200, cid, msg_id).unwrap() {
            PreparedFlight::Fragmented(b) => b,
            PreparedFlight::Single(_) => panic!("expected fragmented"),
        };
        let mut key = None;
        for f in burst.frames() {
            if let FeedOutcome::Complete { key: k, .. } =
                reasm.lock().unwrap().feed(f.payload(), t1, |_, _, _| OpeningVerdict::Verified)
            {
                key = Some(k);
            }
        }
        let receipt = FragmentReceipt::new(Arc::clone(&reasm), key.unwrap());
        let ack = receipt.acknowledge(t1).unwrap();
        assert_eq!(SetupFragAck::parse(&ack.encode()), Ok(ack));
    }
    assert_eq!(reasm.lock().unwrap().completed_count(), FRAG_MAX_COMPLETED);
}

#[test]
fn three_hop_setup_error_cookie_distance_and_wire_error_codes() {
    let origin = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin.public_key());
    let hop0 = ScopeKeypair::generate();
    let hop1 = ScopeKeypair::generate();
    let hop2 = ScopeKeypair::generate();
    let dest = ScopeKeypair::generate();
    let wall = 1_700_000_000_000u64;
    let t0 = MonotonicTime::ZERO;

    let cid_a = Cid::from_parts(1, 1).unwrap();
    let cookies = HashMap::new();
    let hops = [
        HopFlightInput { peer: hop0.public_key(), target: "h0", credential: b"0" },
        HopFlightInput { peer: hop1.public_key(), target: "h1", credential: b"1" },
        HopFlightInput { peer: hop2.public_key(), target: "h2", credential: b"2" },
    ];

    let (origin_st, flight0) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1500,
        min_mtu: DATAGRAM_MIN_MTU,
        upstream_cid: cid_a,
        destination: dest.public_key(),
        endpoint: "ep",
        dest_credential: b"d",
        hops: &hops,
        cookies: &cookies,
        wall_time_ms: wall,
    })
    .unwrap();

    // Walk forward through hop0 -> hop1 -> hop2 -> dest.
    let step_hop = |kp: &ScopeKeypair, flight: &[u8], out_cid: Cid| {
        let hdr = ForwardHeader::parse(flight).unwrap();
        let seg = ParsedSegment::parse_full(&flight[8..]).unwrap();
        let aad = compute_tail_aad(seg.prefix_bytes, seg.tail);
        let replay = SetupReplay::new(t0);
        let kp_psks = confluence_core::testing::TestPairwisePsks::for_scope(kp.public_key());
        let (resp, _) =
            Responder::authenticate(kp, &kp_psks, &replay, seg.encrypted, &aad, t0, wall).unwrap();
        let next_flight = HopSetupRewrite::rewrite_forward(hdr.max_mtu, 1400, 1300, out_cid, seg.tail);
        (resp, next_flight, hdr.upstream)
    };

    let (r0, f1, _) = step_hop(&hop0, &flight0, Cid::from_parts(1, 2).unwrap());
    let (r1, f2, _) = step_hop(&hop1, &f1, Cid::from_parts(1, 3).unwrap());
    let (r2, f3, _) = step_hop(&hop2, &f2, Cid::from_parts(1, 4).unwrap());

    // Simulate hop1 emitting SETUP_ERR(Denied) at distance 0 -> hop0 increments to distance 1!
    let (code, arg) = encode_wire_error(&CoreError::Denied);
    let err_at_h1 = SetupErrFrame {
        distance: 0,
        target_cid: Cid::from_parts(1, 2).unwrap(),
        body: r1.hop_key().seal_setup_error(code, arg),
    };
    let forwarded_err_bytes = HopSetupRewrite::rewrite_err(&err_at_h1, cid_a).unwrap();
    assert_eq!(route_cid(&forwarded_err_bytes), Some(cid_a));
    let forwarded_err = SetupErrFrame::parse(&forwarded_err_bytes).unwrap();
    assert_eq!(forwarded_err.distance, 1);
    let opened = origin_st.open_setup_err(&forwarded_err).unwrap();
    assert_eq!(opened, CoreError::hop_rejected(1, CoreError::Denied));
    assert_eq!(opened.failure_class(), FailureClass::PathFailure);

    // Simulate dest emitting SETUP_COOKIE at distance 0 -> hop2 (1) -> hop1 (2) -> hop0 (3)!
    let seg_d = ParsedSegment::parse_full(&f3[8..]).unwrap();
    let dest_prot = CookieProtector::new(dest.clone(), t0);
    dest_prot.set_under_load(Some(true));
    let challenge = match dest_prot.verify_segment(&[0xEE; 16], seg_d.encrypted, false, t0) {
        CookieDecision::Challenge(c) => c,
        other => panic!("expected challenge, got {other:?}"),
    };
    let c0 = SetupCookieFrame { distance: 0, target_cid: Cid::from_parts(1, 4).unwrap(), challenge };
    let c1 = SetupCookieFrame::parse(&HopSetupRewrite::rewrite_cookie(&c0, Cid::from_parts(1, 3).unwrap()).unwrap()).unwrap();
    let c2 = SetupCookieFrame::parse(&HopSetupRewrite::rewrite_cookie(&c1, Cid::from_parts(1, 2).unwrap()).unwrap()).unwrap();
    let c3 = SetupCookieFrame::parse(&HopSetupRewrite::rewrite_cookie(&c2, cid_a).unwrap()).unwrap();
    assert_eq!(c3.distance, 3);
    let (node_idx, _cookie) = origin_st.unseal_setup_cookie(&c3).unwrap();
    assert_eq!(node_idx, 3);

    // Finish full 3-hop SETUP_OK with distinct MTUs and spoofed reverse_mtu.
    let aad_d = compute_tail_aad(seg_d.prefix_bytes, seg_d.tail);
    let replay_d = SetupReplay::new(t0);
    let dest_psks = confluence_core::testing::TestPairwisePsks::for_scope(dest.public_key());
    let (rd, _) =
        Responder::authenticate(&dest, &dest_psks, &replay_d, seg_d.encrypted, &aad_d, t0, wall)
            .unwrap();
    let (reply, _dk, _) = rd.build_message2(1240, 120_000).unwrap();
    let mut ok = SetupOkHeader {
        hop_acks: 0,
        reverse_mtu: 1240,
        target_cid: Cid::from_parts(1, 4).unwrap(),
        responder_cid: Cid::from_parts(1, 99).unwrap(),
    }
    .encode_base(&reply);

    HopSetupRewrite::rewrite_ok(&mut ok, &HopOkRewriteParams {
        plane: Plane::Datagram,
        expected_right_cid: Cid::from_parts(1, 4).unwrap(),
        inbound_upstream_cid: Cid::from_parts(1, 3).unwrap(),
        left_binding_cid: Cid::from_parts(1, 98).unwrap(),
        physical_mtu: 1190,
        hop_lease_ttl_ms: 80_000,
        hop_key: r2.hop_key(),
        max_wire_len: 1200,
    }).unwrap();
    HopSetupRewrite::rewrite_ok(&mut ok, &HopOkRewriteParams {
        plane: Plane::Datagram,
        expected_right_cid: Cid::from_parts(1, 3).unwrap(),
        inbound_upstream_cid: Cid::from_parts(1, 2).unwrap(),
        left_binding_cid: Cid::from_parts(1, 97).unwrap(),
        physical_mtu: 1280,
        hop_lease_ttl_ms: 70_000,
        hop_key: r1.hop_key(),
        max_wire_len: 1280,
    }).unwrap();
    HopSetupRewrite::rewrite_ok(&mut ok, &HopOkRewriteParams {
        plane: Plane::Datagram,
        expected_right_cid: Cid::from_parts(1, 2).unwrap(),
        inbound_upstream_cid: cid_a,
        left_binding_cid: Cid::from_parts(1, 96).unwrap(),
        physical_mtu: 1350,
        hop_lease_ttl_ms: 60_000,
        hop_key: r0.hop_key(),
        max_wire_len: 1350,
    }).unwrap();

    // Spoof cleartext reverse_mtu upward -> ignored!
    ok[2..4].copy_from_slice(&9000u16.to_be_bytes());
    let est = origin_st.finish_setup_ok(&ok).unwrap();
    assert_eq!(est.legs, vec![1500, 1350, 1280, 1190, 1240]);
    assert_eq!(est.path_mtu, 1190);

    // Wire error code 10 & non-zero arg on 2..=13 verification.
    assert_eq!(decode_wire_error(2, 0x1234), Ok(CoreError::Denied));
    let c10 = decode_wire_error_bytes(&encode_wire_error_bytes(&CoreError::Replay)).unwrap();
    assert!(matches!(c10, CoreError::Carrier(_)));
    assert!(!c10.is_retryable());
}

#[test]
fn slab_table_600_wrap_cycles_bounded_memory_and_zero_aliasing() {
    let clock = VirtualClock::new();
    let mut slab = SlabTable::<u64>::new();
    let mut active_set = HashSet::new();

    // Cycle 600 times across > 2 complete 255-generation wraps, advancing 60 s after each wrap.
    for round in 0..600u64 {
        let cid = slab.insert(round, clock.now()).unwrap();
        assert!(!cid.is_unbound());
        assert!(active_set.insert(cid) || round >= 255);
        assert_eq!(slab.get(cid), Some(&round));
        assert_eq!(slab.remove(cid, clock.now()), Some(round));
        if slab.quarantined_len() > 0 {
            clock.advance(Duration::from_secs(60));
        }
    }
    // Backing vector stayed tiny (1 slot reused after 60 s quarantine reclamation!).
    assert!(slab.slot_count() <= 2, "slot_count grew unboundedly: {}", slab.slot_count());
}

#[test]
fn mtu_reporter_renewal_driver_and_trust_enforcement_conformance() {
    let rt = TestRuntime::new();

    // MtuReporter + Origin/Dest/Transit PathMtu.
    assert!(advance_epoch(u32::MAX, 0));
    let mut rep = MtuReporter::with_initial(1232);
    assert_eq!(rep.publish(1200, rt.clock.now()), Some((1, 1200)));
    for delay in MTU_RETRY_DELAYS {
        rt.clock.advance(delay);
        assert_eq!(rep.poll_retry(rt.clock.now()), Some((1, 1200)));
    }
    let mut orig_mtu = OriginPathMtu::new(vec![1232, 1232], 1152);
    assert_eq!(orig_mtu.on_dest_mtu(1, 1180), MtuChange::Changed(1180));
    let mut dest_mtu = DestPathMtu::new(1232, 1232, 1152);
    assert_eq!(dest_mtu.on_origin_mtu(1, 1180), MtuChange::Changed(1180));
    assert_eq!(dest_mtu.on_origin_mtu(1, 1160), MtuChange::Unchanged);
    let mut tr_mtu = TransitPathMtu::new(1232, 1232, 1152);
    assert!(matches!(
        tr_mtu.clamp_leg(true, 1100, rt.clock.now()),
        TransitMtuEvent::FloorViolation { mtu: 1100, .. }
    ));

    // RenewalDriver + RenewalVerifierState.
    let mut rng = DetRng(12345);
    let mut drv = RenewalDriver::new(
        Plane::Stream,
        Duration::from_secs(10),
        Credential::empty(),
        vec![(Duration::from_secs(10), Credential::empty())],
        rt.clock.now(),
        &mut rng,
    );
    let dl = drv.next_deadline().unwrap();
    rt.clock.advance_to(dl);
    let acts = drv.poll_actions(rt.clock.now(), &mut rng);
    assert!(!acts.is_empty());
    let first_slot = match &acts[0] {
        RenewalAction::FetchCredential { slot, .. } => *slot,
        other => panic!("expected fetch, got {other:?}"),
    };
    let send = drv.on_credential_fetched(
        first_slot,
        Ok(Credential::from_slice(b"tok2").unwrap()),
        rt.clock.now(),
        &mut rng,
    );
    assert!(matches!(send, CredentialFetchOutcome::Send { renewal_id: 1, .. }));
    let mut verifier = RenewalVerifierState::new();
    assert_eq!(verifier.classify(1), VerifierRenewalAction::AuthorizeNew(1));
    verifier.complete(1, true);
    assert_eq!(verifier.classify(1), VerifierRenewalAction::ReplyIdempotent(1));
    assert_eq!(
        drv.on_ack(first_slot, 1, Duration::from_secs(10), rt.clock.now(), &mut rng),
        Ok(true)
    );

    // AuthGate + LeaseHandle + IntersectAuthorizer + PublishRegistry + AuthEpochTable overflow.
    let metrics = Arc::new(ScopeMetrics::new());
    let reg = Arc::new(PublishRegistry::new(Arc::clone(&metrics)));
    let peer = PublicKey::from_bytes([0xCC; 32]);

    struct StaticAuth(Duration, &'static str);
    impl Authorizer for StaticAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async move { Ok(Lease::new(self.0).with_context(self.1.to_string())) })
        }
    }
    let combined = Arc::new(IntersectAuthorizer::new(
        Arc::new(StaticAuth(Duration::from_secs(30), "local")),
        Arc::new(StaticAuth(Duration::from_secs(90), "ext")),
    ));
    let gate = AuthGate::new(
        combined,
        AuthLimits::default(),
        rt.clock.clone(),
        Arc::clone(&reg),
        Arc::clone(&metrics),
    );
    let _pending = gate.acquire_pending(peer).unwrap();
    let lease = rt
        .spawner
        .try_block_on(gate.authorize(AuthRequest::new(
            peer,
            TargetRef::Endpoint {
                name: "ep",
                plane: Plane::Datagram,
            },
            &[],
            false,
            SessionId::next(),
            PublicationId::next(),
        )))
        .unwrap()
        .unwrap();
    assert_eq!(lease.ttl, Duration::from_secs(30));
    assert_eq!(
        lease.extensions.get::<String>().as_deref().map(String::as_str),
        Some("local")
    );

    let handle = LeaseHandle::new(peer, lease, Duration::from_secs(60), rt.clock.clone()).unwrap();
    let mut cache = TrafficGateCache::new();
    assert!(cache.get(&handle).is_none());

    let idx = RevocationIndex::new();
    idx.insert(RevocationKey::Peer(peer), &handle);
    assert_eq!(idx.revoke_key(&RevocationKey::Peer(peer), &CoreError::Revoked), 1);
    assert_eq!(handle.remaining(), Err(CoreError::Revoked));

    // AuthEpochTable overflow bound.
    let mut epochs = AuthEpochTable::new();
    for i in 0..=MAX_EPOCHS {
        epochs.bump_endpoint(&format!("e{i}"));
    }
    assert_eq!(epochs.global_epoch(), 1);
    assert_eq!(epochs.total_entries(), 0);

    // TransitEpochTarget TOCTOU check.
    struct DummyDgTr;
    impl DatagramTransitHandler for DummyDgTr {
        fn caps(&self) -> ChannelCaps { ChannelCaps::fixed(1232, false) }
        fn open<'a>(&'a self, _: &'a str, _: confluence_core::auth::SessionAuth) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }
    struct DummyStEp;
    impl StreamEndpointHandler for DummyStEp {
        fn open(&self, _: confluence_core::auth::SessionAuth) -> BoxFuture<'_, Result<confluence_core::channel::BoxedStream, CoreError>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }
    struct DummyDgEp;
    impl DatagramEndpointHandler for DummyDgEp {
        fn open(
            &self,
            _: confluence_core::auth::SessionAuth,
            _: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }

    let _ep_st = reg.publish_stream_endpoint("st-ep", Arc::new(DummyStEp)).unwrap();
    let _ep_dg = reg.publish_datagram_endpoint("dg-ep", 1152, Arc::new(DummyDgEp)).unwrap();
    let g_tr = reg.publish_datagram_transit_prefix("p/", Arc::new(DummyDgTr)).unwrap();
    let res = reg.resolve_transit("p/sub", Plane::Datagram).unwrap();
    let target = TransitEpochTarget {
        peer,
        plane: Plane::Datagram,
        full_name: "p/sub",
        matched_prefix: Some("p/"),
        pub_id: res.pub_id,
        subtarget: "sub",
    };
    let snap = reg.epoch_for_transit(&target);
    g_tr.revoker().unwrap().revoke_target("sub").unwrap();
    let h2 = LeaseHandle::from_ttl(peer, Duration::from_secs(10), Duration::from_secs(60), rt.clock.clone()).unwrap();
    assert_eq!(reg.track_transit(&snap, &target, &res.active, &h2), Err(CoreError::Revoked));
}

#[test]
fn seam_ergonomics_rpitit_arc_link_ext_and_combinators() {
    let rt = TestRuntime::new();

    // Custom RPITIT vertical wrapper composing statically over MemoryDatagramCarrier.
    struct PrefixLink<L> {
        inner: L,
        id: LinkId,
    }
    impl<L: DatagramLink> DatagramLink for PrefixLink<L> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps().with_overhead(4)
        }
        fn poll_send_ready(&self, cx: &mut core::task::Context<'_>) -> core::task::Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
            if let Err(err) = packet.prepend_header(&[0xDE, 0xAD, 0xBE, 0xEF]) {
                return Err(TrySendError::new(err, packet));
            }
            self.inner.try_send(packet).map_err(|mut err| {
                let _ = err.packet.strip_header(4);
                if let CoreError::MtuTooSmall(m) = err.error {
                    err.error = CoreError::MtuTooSmall(m.saturating_sub(4));
                }
                err
            })
        }
        fn poll_recv(&self, cx: &mut core::task::Context<'_>) -> core::task::Poll<Result<PacketBuf, CoreError>> {
            match self.inner.poll_recv(cx) {
                core::task::Poll::Ready(Ok(mut pkt)) => {
                    pkt.strip_header(4)?;
                    core::task::Poll::Ready(Ok(pkt))
                }
                other => other,
            }
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }
    struct PrefixCarrier<C>(C);
    impl<C: DatagramCarrier> DatagramCarrier for PrefixCarrier<C> {
        type Link = PrefixLink<C::Link>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps().with_overhead(4)
        }
        async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
            let inner = self.0.open_link(locator).await?;
            Ok(PrefixLink { inner, id: LinkId::allocate() })
        }
    }

    let (dg_carrier, dg_listener, _dg_mtu) = memory_datagram_channel(1232);
    let wrapped = Arc::new(PrefixCarrier(dg_carrier));
    assert_eq!(wrapped.caps().mtu(), 1228);

    // StaticTransit & DynamicTransit over RPITIT carriers + Arc<L> blanket DatagramLink.
    let static_dg = StaticTransit::new(Arc::clone(&wrapped), b"peer-a".to_vec());
    let dyn_dg = DynamicTransit::new(Arc::clone(&wrapped));
    assert_eq!(static_dg.caps().mtu(), 1228);
    assert_eq!(dyn_dg.caps().mtu(), 1228);

    let (st_carrier, st_listener, _st_mtu) = memory_stream_channel(16_384);
    let st_arc = Arc::new(st_carrier);
    let static_st = StaticTransit::new(Arc::clone(&st_arc), b"loc".to_vec());
    let dyn_st = DynamicTransit::new(Arc::clone(&st_arc));
    assert_eq!(static_st.caps().mtu(), 16_384);
    assert_eq!(dyn_st.caps().mtu(), 16_384);

    // StreamReadExt / StreamWriteExt & DatagramLinkExt zero-alloc async helpers.
    let st_pair = MemoryStreamPair::pair(4096);
    let (_ar, mut aw) = st_pair.a.into_halves();
    let (mut br, _bw) = st_pair.b.into_halves();
    rt.spawner.spawn(Box::pin(async move {
        aw.write_all(b"confluence").await.unwrap();
        aw.flush().await.unwrap();
        aw.shutdown().await.unwrap();
    }));
    let mut read_buf = [0u8; 10];
    assert_eq!(rt.spawner.try_block_on(br.read_exact(&mut read_buf)), Some(Ok(())));
    assert_eq!(&read_buf, b"confluence");

    let dg_pair = MemoryDatagramPair::pair(1232);
    assert_eq!(
        rt.spawner.try_block_on(dg_pair.a.send(PacketBuf::from_payload(b"ping"))),
        Some(Ok(()))
    );
    let got = rt.spawner.try_block_on(dg_pair.b.recv()).unwrap().unwrap();
    assert_eq!(got.payload(), b"ping");

    // EmptyCredentials & revocation_channel & MtuWatch basic smoke.
    let creds = EmptyCredentials;
    let c = rt
        .spawner
        .try_block_on(creds.credential(CredentialRequest {
            verifier: PublicKey::from_bytes([1; 32]),
            target: TargetRef::Endpoint { name: "ep", plane: Plane::Stream },
            destination: PublicKey::from_bytes([1; 32]),
            endpoint: "ep",
            path_id: 1,
            is_refresh: false,
            prior: &[],
        }))
        .unwrap()
        .unwrap();
    assert!(c.is_empty());

    let (rtx, mut rrx) = revocation_channel(2);
    rtx.send(Revocation::All);
    assert_eq!(rt.spawner.try_block_on(rrx.recv()), Some(Ok(Revocation::All)));

    let (_mtx, mw) = MtuWatch::channel(1500);
    assert_eq!(mw.with_overhead(28).with_cap(1232).current(), 1232);

    // Exercise RPITIT StreamCarrier/StreamListener and DatagramCarrier/DatagramListener end-to-end.
    let _dialed_st = rt.spawner.try_block_on(st_arc.dial_stream(b"loc")).unwrap().unwrap();
    let _accepted_st = rt.spawner.try_block_on(st_listener.accept()).unwrap().unwrap();
    let _opened_dg = rt.spawner.try_block_on(wrapped.open_link(b"peer")).unwrap().unwrap();
    let _accepted_dg = rt.spawner.try_block_on(dg_listener.accept_link()).unwrap().unwrap();

    let _ = (
        <StaticTransit<PrefixCarrier<_>> as DatagramTransitHandler>::caps(&static_dg),
        <DynamicTransit<_> as StreamTransitHandler>::caps(&dyn_st),
        MemoryStreamPair::pair(1200).a.caps().mtu(),
        DatagramAction::Allow,
        StreamAction::Allow,
    );
}

#[test]
fn independent_noise_ik_transcript_verifies_tail_aad_before_target_pk() {
    use x25519_dalek::{PublicKey as XPk, StaticSecret as XSec};

    let origin_secret = [0x11u8; 32];
    let dest_secret = [0x22u8; 32];
    let psk_bytes = [0x33u8; 32];
    let psk = confluence_core::PresharedKey::from_bytes(psk_bytes).unwrap();
    let origin = ScopeKeypair::from_secret_bytes(origin_secret);
    let dest = ScopeKeypair::from_secret_bytes(dest_secret);
    let tail_aad = *blake3::hash(b"exact-dispatch-prefix-and-tail").as_bytes();
    let wall = 1_700_000_000_000u64;
    let pt = SetupPlaintext::encode(wall, "verify", b"secret").unwrap();

    let (_init, seg) =
        Initiator::build_message1(&origin, dest.public_key(), &psk, &tail_aad, &pt, None).unwrap();

    // Independently decrypt Message 1 directly from Section 4.4 formulas!
    let mix_hash = |h: &mut [u8; 32], data: &[u8]| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(h);
        hasher.update(data);
        *h = *hasher.finalize().as_bytes();
    };
    let mix_key = |ck: &mut [u8; 32], k: &mut [u8; 32], dh: &[u8; 32]| {
        let prk = *blake3::keyed_hash(ck, dh).as_bytes();
        *ck = *blake3::keyed_hash(&prk, b"chaining key").as_bytes();
        *k = *blake3::keyed_hash(&prk, b"cipher key").as_bytes();
    };
    let mix_key_and_hash = |ck: &mut [u8; 32], h: &mut [u8; 32], k: &mut [u8; 32], psk: &[u8; 32]| {
        let prk = *blake3::keyed_hash(ck, psk).as_bytes();
        *ck = *blake3::keyed_hash(&prk, b"chaining key").as_bytes();
        let temp_h = *blake3::keyed_hash(&prk, b"psk hash").as_bytes();
        *k = *blake3::keyed_hash(&prk, b"cipher key").as_bytes();
        mix_hash(h, &temp_h);
    };

    let init_hash =
        *blake3::hash(b"Noise_IKpsk1_25519_ChaChaPoly_BLAKE3+confluence-v2").as_bytes();
    let mut ck = init_hash;
    let mut h = init_hash;
    let mut k = [0u8; 32];

    // Spec §4.4.1: MUST mix `tail_aad` BEFORE `target_pk`.
    mix_hash(&mut h, &tail_aad);
    mix_hash(&mut h, dest.public_key().as_bytes());

    let e_i: [u8; 32] = seg[8..40].try_into().unwrap();
    mix_hash(&mut h, &e_i);

    let s_r = XSec::from(dest_secret);
    let dh_es = s_r.diffie_hellman(&XPk::from(e_i)).to_bytes();
    mix_key(&mut ck, &mut k, &dh_es);

    let mut dec_s = seg[40..72].to_vec();
    let tag_s = Tag::from_slice(&seg[72..88]);
    ChaCha20Poly1305::new((&k).into())
        .decrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), &h, &mut dec_s, tag_s)
        .expect("Message 1 static key decryption failed — check tail_aad ordering!");
    assert_eq!(dec_s.as_slice(), origin.public_key().as_bytes());

    let mut ct_s_with_tag = Vec::new();
    ct_s_with_tag.extend_from_slice(&seg[40..88]);
    mix_hash(&mut h, &ct_s_with_tag);

    let s_i: [u8; 32] = dec_s.try_into().unwrap();
    let dh_ss = s_r.diffie_hellman(&XPk::from(s_i)).to_bytes();
    mix_key(&mut ck, &mut k, &dh_ss);
    mix_key_and_hash(&mut ck, &mut h, &mut k, &psk_bytes);

    let ct_end = seg.len() - 32;
    let mut dec_pt = seg[88..ct_end].to_vec();
    let tag_p = Tag::from_slice(&seg[ct_end..ct_end + 16]);
    ChaCha20Poly1305::new((&k).into())
        .decrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), &h, &mut dec_pt, tag_p)
        .expect("Message 1 payload decryption failed!");
    assert_eq!(dec_pt.as_slice(), &*pt);
}

// ---------------------------------------------------------------------------
// PR-0002 — PublicKey::scope_kid() & Public wire::outer Zero-Alloc & Truth-Table Proofs
// ---------------------------------------------------------------------------

#[test]
fn public_key_scope_kid_zero_alloc_and_wire_outer_public_surface() {
    use confluence_core::wire::outer as pub_outer;

    const _: () = {
        assert!(pub_outer::SETUP_FWD == 0x11);
        assert!(pub_outer::SETUP_FRAG == 0x15);
        assert!(pub_outer::DG_PADDED == 0x21);
        assert!(pub_outer::is_datagram(pub_outer::SETUP_FWD));
        assert!(pub_outer::is_datagram(pub_outer::SETUP_FRAG));
        assert!(pub_outer::is_datagram(pub_outer::DG_PADDED));
        assert!(pub_outer::is_stream(pub_outer::SETUP_FWD));
        assert!(pub_outer::is_stream(0x31));
        assert!(!pub_outer::is_stream(pub_outer::SETUP_FRAG));
        assert!(!pub_outer::is_stream(pub_outer::DG_PADDED));
        assert!(!pub_outer::is_stream(0x16));
        assert!(pub_outer::is_datagram(0x16));
        assert!(pub_outer::is_core(0x16));
        assert!(!pub_outer::is_reserved(0x21));
        assert!(pub_outer::is_reserved(0x22));
        assert!(!pub_outer::is_reserved(0x31));
        assert!(pub_outer::is_reserved(0x32));
        assert!(!pub_outer::is_core(0x00));
        assert!(!pub_outer::is_core(0x40));
    };

    let kp = ScopeKeypair::from_secret_bytes([0x37; 32]);
    let pk = kp.public_key();
    let expected_kid = &blake3::derive_key("confluence-v1-kid", pk.as_bytes())[0..8];

    // PublicKey::scope_kid() MUST perform 0 heap allocations and 0 deallocations.
    let (allocs, deallocs, derived) = measure_allocs(|| pk.scope_kid());
    assert_eq!((allocs, deallocs), (0, 0));
    assert_eq!(derived, kp.scope_kid());
    assert_eq!(derived, derive_scope_kid(&pk));
    assert_eq!(derived.as_bytes(), expected_kid);

    // Exhaustive 256-byte check on public confluence_core::wire::outer classifiers (0 allocs).
    let (o_allocs, o_deallocs, ()) = measure_allocs(|| {
        for op in 0u8..=255u8 {
            let probe = if op == pub_outer::DG_PADDED {
                [op, 0, 0, 0, pub_outer::SETUP_FWD, 0, 0, 0]
            } else {
                [op, 0, 0, 0, 0, 0, 0, 0]
            };
            assert_eq!(pub_outer::is_datagram(op), route_cid(&probe).is_some());

            let expected_st = matches!(op, 0x11..=0x14 | 0x30 | 0x31 | 0x33..=0x35);
            let expected_res = matches!(op, 0x22 | 0x32);
            assert_eq!(pub_outer::is_stream(op), expected_st);
            assert_eq!(pub_outer::is_reserved(op), expected_res);
            assert_eq!(
                pub_outer::is_core(op),
                pub_outer::is_datagram(op) || pub_outer::is_stream(op) || pub_outer::is_reserved(op)
            );
            assert!(!(pub_outer::is_reserved(op) && pub_outer::is_datagram(op)));
            assert!(!(pub_outer::is_reserved(op) && pub_outer::is_stream(op)));
        }
    });
    assert_eq!((o_allocs, o_deallocs), (0, 0));
    for op in 0x00u8..=0x03u8 {
        assert!(!pub_outer::is_core(op));
    }
    for op in 0x40u8..=0xFFu8 {
        assert!(!pub_outer::is_core(op));
    }
}

// ---------------------------------------------------------------------------
// PR-0006 — PacketBuf Owned Vec<u8> Conversions, Sensitivity & Zero-Alloc Proofs
// ---------------------------------------------------------------------------

#[test]
fn zero_alloc_packet_buf_owned_vec_roundtrip_sensitivity_and_partial_eq() {
    let key = [0x6Bu8; 32];
    let mut tx = DatagramTx::new(&key);
    let mut rx = DatagramRx::new(&key);

    // 1. PacketBuf::into_vec() on a non-sensitive buffer: (0 allocs, 0 deallocs).
    let pkt_non_sens = PacketBuf::from_payload(b"owned-vec-zero-alloc-payload");
    let (a1, d1, extracted) = measure_allocs(|| pkt_non_sens.into_vec().unwrap());
    assert_eq!((a1, d1), (0, 0));
    assert_eq!(extracted, b"owned-vec-zero-alloc-payload");
    assert!(extracted.capacity() >= extracted.len() + HEADROOM_BYTES + TAILROOM_BYTES);

    // 2. PacketBuf::from_vec(v) with sufficient capacity (>= len + 128): (0 allocs, 0 deallocs).
    let (a2, d2, pkt_from_v) = measure_allocs(|| PacketBuf::from_vec(extracted));
    assert_eq!((a2, d2), (0, 0));
    assert_eq!(pkt_from_v.headroom(), HEADROOM_BYTES);
    assert_eq!(pkt_from_v.tailroom(), TAILROOM_BYTES);
    assert_eq!(pkt_from_v.payload(), b"owned-vec-zero-alloc-payload");

    // 3. PacketBuf::into_vec() on a sensitive-marked buffer AFTER DatagramTx::seal: (0, 0).
    let mut sens_seal = PacketBuf::from_payload(b"sensitive-then-sealed-payload");
    sens_seal.mark_payload_sensitive();
    assert!(sens_seal.is_sensitive());
    let (a3, d3, sealed_vec) = measure_allocs(|| {
        tx.seal(e2e_dg::DG_DATA, &mut sens_seal).unwrap();
        assert!(!sens_seal.is_sensitive());
        sens_seal.into_vec().unwrap()
    });
    assert_eq!((a3, d3), (0, 0));
    let mut rx_check = PacketBuf::from_vec(sealed_vec);
    assert_eq!(rx.open(&mut rx_check).unwrap(), (0, e2e_dg::DG_DATA));
    assert_eq!(rx_check.payload(), b"sensitive-then-sealed-payload");

    // 4. Full cycle: into_vec() -> mutate in place -> from_vec() -> DatagramTx::seal ->
    //    DatagramRx::open -> into_vec() with (0 allocs, 0 deallocs)!
    let mut cycle_pkt = PacketBuf::with_capacity(256);
    cycle_pkt.spare_payload()[..16].copy_from_slice(b"initial-cycle-00");
    cycle_pkt.advance_payload(16).unwrap();

    let (a4, d4, final_vec) = measure_allocs(|| {
        let mut v = cycle_pkt.into_vec().unwrap();
        v.clear();
        v.extend_from_slice(b"mutated-in-place-zero-alloc-body");
        let mut p = PacketBuf::from_vec(v);
        tx.seal(e2e_dg::DG_DATA, &mut p).unwrap();
        let (_seq, op) = rx.open(&mut p).unwrap();
        assert_eq!(op, e2e_dg::DG_DATA);
        p.into_vec().unwrap()
    });
    assert_eq!((a4, d4), (0, 0));
    assert_eq!(final_vec, b"mutated-in-place-zero-alloc-body");

    // 5. mark_payload_sensitive() + reset() -> (0, 0); mark_payload_sensitive() + Drop ->
    //    0 extra allocations and exactly 1 expected backing Vec<u8> deallocation.
    let mut reset_pkt = PacketBuf::from_payload(b"wipe-on-reset-zero-alloc");
    let (a5a, d5a, ()) = measure_allocs(|| {
        reset_pkt.mark_payload_sensitive();
        assert!(reset_pkt.is_sensitive());
        reset_pkt.reset();
        assert!(!reset_pkt.is_sensitive());
    });
    assert_eq!((a5a, d5a), (0, 0));

    let mut drop_pkt = PacketBuf::from_payload(b"wipe-on-drop-zero-extra-alloc");
    let (a5b, d5b, ()) = measure_allocs(|| {
        drop_pkt.mark_payload_sensitive();
        drop(drop_pkt);
    });
    assert_eq!(a5b, 0, "mark_payload_sensitive() + Drop must perform 0 heap allocations");
    assert_eq!(
        d5b, 1,
        "mark_payload_sensitive() + Drop must perform only the 1 backing Vec<u8> deallocation"
    );

    // 6. Payload-scoped PartialEq across post-seal/open, stripped residue, pooled reuse, & sensitivity.
    let mut opened = PacketBuf::from_payload(b"eq-check-payload");
    tx.seal(e2e_dg::DG_DATA, &mut opened).unwrap();
    rx.open(&mut opened).unwrap();
    let fresh = PacketBuf::from_payload(b"eq-check-payload");
    let mut sens_eq = PacketBuf::from_payload(b"eq-check-payload");
    sens_eq.mark_payload_sensitive();
    assert_eq!(opened, fresh);
    assert_eq!(fresh, sens_eq);
    assert_eq!(opened, sens_eq);
    assert_eq!(sens_eq, opened);
}

// ---------------------------------------------------------------------------
// PR-0001 — Zero-Alloc Blanket Arc<T> TrafficGate & Generic Wrapper Proofs
// ---------------------------------------------------------------------------

#[test]
fn zero_alloc_arc_traffic_gate_and_generic_wrapper() {
    use confluence_core::Direction;
    use confluence_core::auth::TrafficGate;

    struct CountingGate {
        dg_calls: AtomicUsize,
        st_calls: AtomicUsize,
    }

    impl TrafficGate for CountingGate {
        fn check_datagram(&self, _dir: Direction, bytes: usize) -> DatagramAction {
            self.dg_calls.fetch_add(1, Ordering::Relaxed);
            if bytes > 1000 {
                DatagramAction::Drop
            } else {
                DatagramAction::Allow
            }
        }

        fn charge_stream(&self, _dir: Direction, bytes: usize) -> StreamAction {
            self.st_calls.fetch_add(1, Ordering::Relaxed);
            if bytes > 4096 {
                StreamAction::Delay(Duration::from_millis(1))
            } else {
                StreamAction::Allow
            }
        }
    }

    struct WrapGate<G: TrafficGate>(G);

    impl<G: TrafficGate> TrafficGate for WrapGate<G> {
        fn check_datagram(&self, dir: Direction, bytes: usize) -> DatagramAction {
            self.0.check_datagram(dir, bytes)
        }

        fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
            self.0.charge_stream(dir, bytes)
        }
    }

    let concrete = Arc::new(CountingGate {
        dg_calls: AtomicUsize::new(0),
        st_calls: AtomicUsize::new(0),
    });
    let erased: Arc<dyn TrafficGate> = Arc::clone(&concrete) as Arc<dyn TrafficGate>;
    let wrapped: WrapGate<Arc<dyn TrafficGate>> = WrapGate(Arc::clone(&erased));

    let (a1, d1, ()) = measure_allocs(|| {
        for _ in 0..64 {
            assert_eq!(
                concrete.check_datagram(Direction::Ingress, 512),
                DatagramAction::Allow
            );
            assert_eq!(
                concrete.charge_stream(Direction::Egress, 2048),
                StreamAction::Allow
            );
            assert_eq!(
                erased.check_datagram(Direction::Ingress, 1200),
                DatagramAction::Drop
            );
            assert_eq!(
                erased.charge_stream(Direction::Egress, 8192),
                StreamAction::Delay(Duration::from_millis(1))
            );
            assert_eq!(
                wrapped.check_datagram(Direction::Egress, 256),
                DatagramAction::Allow
            );
            assert_eq!(
                wrapped.charge_stream(Direction::Ingress, 512),
                StreamAction::Allow
            );
        }
    });
    assert_eq!(
        (a1, d1),
        (0, 0),
        "PR-0001: Arc<ConcreteGate>, Arc<dyn TrafficGate>, and Wrap<Arc<dyn TrafficGate>> must allocate 0 bytes"
    );
    assert_eq!(concrete.dg_calls.load(Ordering::Relaxed), 192);
    assert_eq!(concrete.st_calls.load(Ordering::Relaxed), 192);
}

// ---------------------------------------------------------------------------
// PR-0005 — Zero-Alloc DatagramLink::try_send WouldBlock Retry & Vertical Decorator Rollback
// ---------------------------------------------------------------------------

#[test]
fn zero_alloc_try_send_would_block_retry_and_vertical_decorator_rollback() {
    const HDR: [u8; 8] = *b"VERT_HDR";

    /// Decorator exporting `inner.caps().with_overhead(8).with_cap(cap)`.
    struct OverheadThenCapLink<L> {
        inner: L,
        cap: u16,
        id: LinkId,
    }
    impl<L: DatagramLink> DatagramLink for OverheadThenCapLink<L> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps().with_overhead(HDR.len() as u16).with_cap(self.cap)
        }
        fn poll_send_ready(
            &self,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
            if let Err(err) = packet.prepend_header(&HDR) {
                return Err(TrySendError::new(err, packet));
            }
            self.inner.try_send(packet).map_err(|mut err| {
                let _ = err.packet.strip_header(HDR.len());
                if let CoreError::MtuTooSmall(m) = err.error {
                    err.error =
                        CoreError::MtuTooSmall(m.saturating_sub(HDR.len() as u16).min(self.cap));
                }
                err
            })
        }
        fn poll_recv(
            &self,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Result<PacketBuf, CoreError>> {
            match self.inner.poll_recv(cx) {
                core::task::Poll::Ready(Ok(mut pkt)) => {
                    pkt.strip_header(HDR.len())?;
                    core::task::Poll::Ready(Ok(pkt))
                }
                other => other,
            }
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    /// Decorator exporting `inner.caps().with_cap(cap).with_overhead(8)`.
    struct CapThenOverheadLink<L> {
        inner: L,
        cap: u16,
        id: LinkId,
    }
    impl<L: DatagramLink> DatagramLink for CapThenOverheadLink<L> {
        fn caps(&self) -> ChannelCaps {
            self.inner.caps().with_cap(self.cap).with_overhead(HDR.len() as u16)
        }
        fn poll_send_ready(
            &self,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Result<(), CoreError>> {
            self.inner.poll_send_ready(cx)
        }
        fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
            if let Err(err) = packet.prepend_header(&HDR) {
                return Err(TrySendError::new(err, packet));
            }
            self.inner.try_send(packet).map_err(|mut err| {
                let _ = err.packet.strip_header(HDR.len());
                if let CoreError::MtuTooSmall(m) = err.error {
                    err.error =
                        CoreError::MtuTooSmall(m.min(self.cap).saturating_sub(HDR.len() as u16));
                }
                err
            })
        }
        fn poll_recv(
            &self,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Result<PacketBuf, CoreError>> {
            self.inner.poll_recv(cx)
        }
        fn link_id(&self) -> LinkId {
            self.id
        }
    }

    let rt = TestRuntime::new();
    let noop_waker = core::task::Waker::noop();

    // 1. Direct MemoryDatagramLink: WouldBlock -> recover -> drain -> retry -> Ok(()) with (0, 0) allocs!
    let pair = MemoryDatagramPair::pair(1_400);
    for _ in 0..256 {
        pair.a.try_send(PacketBuf::from_payload(b"fill")).unwrap();
    }
    let pkt = PacketBuf::from_payload(b"zero-alloc-direct-retry");
    let orig_ptr = pkt.payload().as_ptr();
    let orig_head = pkt.headroom();
    let orig_tail = pkt.tailroom();

    let (a_direct, d_direct, drained_direct) = measure_allocs(|| {
        let mut cx = core::task::Context::from_waker(noop_waker);
        let mut p = pkt;
        for _ in 0..8 {
            let err = pair.a.try_send(p).unwrap_err();
            assert_eq!(err.error, CoreError::WouldBlock);
            assert_eq!(err.packet.payload(), b"zero-alloc-direct-retry");
            assert_eq!(err.packet.payload().as_ptr(), orig_ptr);
            assert_eq!(err.packet.headroom(), orig_head);
            assert_eq!(err.packet.tailroom(), orig_tail);
            p = err.packet;
        }
        // Drain one slot via zero-alloc poll_recv (return drained packet so its drop is outside measure_allocs).
        let core::task::Poll::Ready(Ok(drained)) = pair.b.poll_recv(&mut cx) else {
            panic!("expected ready filler packet");
        };
        pair.a.try_send(p).unwrap();
        drained
    });
    drop(drained_direct);
    assert_eq!((a_direct, d_direct), (0, 0));

    // 2. Stacked vertical decorator OverheadThenCapLink: WouldBlock retries with (0, 0) allocs
    //    AND exact header stripping + cursor/pointer restoration!
    let pair2 = MemoryDatagramPair::pair(1_400);
    for _ in 0..256 {
        pair2.a.try_send(PacketBuf::from_payload(b"fill")).unwrap();
    }
    let wrapped_a = OverheadThenCapLink {
        inner: Arc::clone(&pair2.a),
        cap: 1_300,
        id: LinkId::allocate(),
    };
    let wrapped_b = OverheadThenCapLink {
        inner: Arc::clone(&pair2.b),
        cap: 1_300,
        id: LinkId::allocate(),
    };
    assert_eq!(wrapped_a.caps().mtu(), 1_300);

    let pkt2 = PacketBuf::from_payload(b"zero-alloc-decorator-retry");
    let ptr2 = pkt2.payload().as_ptr();
    let head2 = pkt2.headroom();
    let tail2 = pkt2.tailroom();

    let (a_wrap, d_wrap, drained_from_b) = measure_allocs(|| {
        let mut cx = core::task::Context::from_waker(noop_waker);
        let mut p = pkt2;
        for _ in 0..8 {
            let err = wrapped_a.try_send(p).unwrap_err();
            assert_eq!(err.error, CoreError::WouldBlock);
            assert_eq!(err.packet.payload(), b"zero-alloc-decorator-retry");
            assert_eq!(err.packet.payload().as_ptr(), ptr2);
            assert_eq!(err.packet.headroom(), head2);
            assert_eq!(err.packet.tailroom(), tail2);
            p = err.packet;
        }
        let core::task::Poll::Ready(Ok(drained)) = pair2.b.poll_recv(&mut cx) else {
            panic!("expected ready filler packet");
        };
        wrapped_a.try_send(p).unwrap();
        drained
    });
    drop(drained_from_b);
    assert_eq!(
        (a_wrap, d_wrap),
        (0, 0),
        "PR-0005: stacked decorator try_send WouldBlock retry loop must perform (0, 0) allocs/deallocs"
    );

    // Drain remaining 255 filler packets and verify our retried framed packet decodes cleanly!
    for _ in 0..255 {
        let _ = rt.spawner.try_block_on(pair2.b.recv()).unwrap().unwrap();
    }
    let received = rt.spawner.try_block_on(wrapped_b.recv()).unwrap().unwrap();
    assert_eq!(received.payload(), b"zero-alloc-decorator-retry");

    // 3. Mandatory MtuTooSmall adjustment for BOTH `.with_overhead().with_cap()` AND `.with_cap().with_overhead()`!
    // 3a. OverheadThenCapLink(overhead=8, cap=1300):
    //     - Inner MTU 1400 -> (1400 - 8).min(1300) == 1300
    let big1 = PacketBuf::with_payload_len(1_395); // +8 header = 1403 > 1400
    let big1_ptr = big1.payload().as_ptr();
    let big1_head = big1.headroom();
    let big1_tail = big1.tailroom();
    let mtu_err1 = wrapped_a.try_send(big1).unwrap_err();
    assert_eq!(mtu_err1.error, CoreError::MtuTooSmall(1_300));
    assert_eq!(mtu_err1.packet.payload().as_ptr(), big1_ptr);
    assert_eq!(mtu_err1.packet.headroom(), big1_head);
    assert_eq!(mtu_err1.packet.tailroom(), big1_tail);
    assert_eq!(mtu_err1.packet.len(), 1_395);

    //     - Drop inner MTU to 1200 -> (1200 - 8).min(1300) == 1192
    pair2.a_faults.set_mtu(1_200);
    assert_eq!(wrapped_a.caps().mtu(), 1_192);
    let big2 = PacketBuf::with_payload_len(1_195); // +8 header = 1203 > 1200
    let mtu_err2 = wrapped_a.try_send(big2).unwrap_err();
    assert_eq!(mtu_err2.error, CoreError::MtuTooSmall(1_192));
    assert_eq!(mtu_err2.packet.len(), 1_195);
    assert_eq!(mtu_err2.packet.headroom(), HEADROOM_BYTES);
    assert_eq!(mtu_err2.packet.tailroom(), TAILROOM_BYTES);

    // 3b. CapThenOverheadLink(cap=1300, overhead=8) over inner MTU 1400:
    //     - Inner MTU 1400 -> 1400.min(1300) - 8 == 1292 (matches caps().mtu())
    let pair3 = MemoryDatagramPair::pair(1_400);
    let cap_then_ov = CapThenOverheadLink {
        inner: Arc::clone(&pair3.a),
        cap: 1_300,
        id: LinkId::allocate(),
    };
    assert_eq!(cap_then_ov.caps().mtu(), 1_292);
    let big3 = PacketBuf::with_payload_len(1_395);
    let mtu_err3 = cap_then_ov.try_send(big3).unwrap_err();
    assert_eq!(mtu_err3.error, CoreError::MtuTooSmall(1_292));
    assert_eq!(mtu_err3.packet.len(), 1_395);

    // 4. Sensitive PacketBuf dropped inside TrySendError (directly and via CoreError::from)
    //    performs 0 heap allocations and exactly 1 backing Vec deallocation.
    let mut sens_direct = PacketBuf::from_payload(b"sensitive-try-send-drop");
    sens_direct.mark_payload_sensitive();
    let err_direct = TrySendError::new(CoreError::WouldBlock, sens_direct);
    let (a_sd, d_sd, ()) = measure_allocs(|| drop(err_direct));
    assert_eq!((a_sd, d_sd), (0, 1));

    let mut sens_from = PacketBuf::from_payload(b"sensitive-try-send-from");
    sens_from.mark_payload_sensitive();
    let err_from = TrySendError::new(CoreError::WouldBlock, sens_from);
    let (a_sf, d_sf, ce) = measure_allocs(|| CoreError::from(err_from));
    assert_eq!(ce, CoreError::WouldBlock);
    assert_eq!((a_sf, d_sf), (0, 1));
}

// ---------------------------------------------------------------------------
// PR-0008 — Zero-Alloc `E2eDatagram` / `E2eDatagramLink` Hot Path & Nested Sealing
// ---------------------------------------------------------------------------

#[test]
fn pr0008_zero_alloc_e2e_datagram_link_poll_queues_and_nested_sealing() {
    use core::task::{Context, Poll, Waker};
    use std::task::Wake;
    use confluence_core::auth::SessionAuth;
    use confluence_core::path::ExplicitPath;
    use confluence_core::{E2eDatagramLink, ScopeInstance};

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct AllowAll;
    impl Authorizer for AllowAll {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
    }

    struct EchoEp(TestRuntime);
    impl DatagramEndpointHandler for EchoEp {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            let spawner = Arc::clone(&self.0.runtime.spawner);
            Box::pin(async move {
                let pair = MemoryDatagramPair::pair(65_535);
                let b = pair.b;
                spawner.spawn(Box::pin(async move {
                    while let Ok(pkt) = b.recv().await {
                        if b.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }));
                Ok(pair.a as Arc<dyn DatagramLink>)
            })
        }
    }

    struct SingleCarrier(Arc<confluence_core::testing::MemoryDatagramLink>);
    impl DatagramCarrier for SingleCarrier {
        type Link = Arc<confluence_core::testing::MemoryDatagramLink>;
        fn caps(&self) -> ChannelCaps {
            self.0.caps()
        }
        async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
            Ok(Arc::clone(&self.0))
        }
    }

    let tr = TestRuntime::new();
    let origin_kp = ScopeKeypair::generate();
    let dest_kp = ScopeKeypair::generate();
    let origin = ScopeInstance::builder(origin_kp.clone(), tr.runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key()),
        ))
        .build();
    let dest = ScopeInstance::builder(dest_kp.clone(), tr.runtime.clone())
        .with_psk_provider(Arc::new(
            confluence_core::testing::TestPairwisePsks::for_scope(dest_kp.public_key()),
        ))
        .with_authorizer(Arc::new(AllowAll))
        .build();
    let pair = MemoryDatagramPair::pair(1_500);
    origin
        .register_datagram_carrier("mem", SingleCarrier(Arc::clone(&pair.a)))
        .unwrap();
    let _ep = dest
        .publish_datagram_endpoint("echo", 1_152, Arc::new(EchoEp(tr.clone())))
        .unwrap();
    let _ing = dest.attach_datagram(Arc::clone(&pair.b)).unwrap();
    tr.drive_until_idle();

    let e2e = tr
        .spawner
        .try_block_on(origin.dial_datagram_via(
            dest.public_key(),
            "echo",
            1_152,
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    let link: E2eDatagramLink = e2e.clone().into_link();

    // 1. Pre-allocate PacketBufs outside measurement window; verify 0 allocs on `E2eDatagram::send`,
    //    `E2eDatagramLink::try_send` (`Ok`, `WouldBlock`, `MtuTooSmall`), `current_mtu`, `source_tag`.
    let mut batch: Vec<PacketBuf> = (0..16)
        .map(|i| PacketBuf::from_payload(&[i as u8; 64]))
        .collect();
    let p_e2e = batch.pop().unwrap();
    let (a_send, d_send, res_send) = measure_allocs(|| e2e.send(p_e2e));
    assert_eq!(res_send, Ok(()));
    assert_eq!((a_send, d_send), (0, 0), "E2eDatagram::send must do 0 allocs");

    let (a_try, d_try, ()) = measure_allocs(|| {
        for pkt in batch.drain(..) {
            link.try_send(pkt).unwrap();
        }
    });
    assert_eq!((a_try, d_try), (0, 0), "E2eDatagramLink::try_send Ok must do 0 allocs");

    // 17th packet -> WouldBlock returning PacketBuf with 0 allocs!
    let p_wb = PacketBuf::from_payload(b"would-block");
    let (a_wb, d_wb, err_wb) = measure_allocs(|| link.try_send(p_wb).unwrap_err());
    assert_eq!(err_wb.error, CoreError::WouldBlock);
    assert_eq!((a_wb, d_wb), (0, 0), "E2eDatagramLink::try_send WouldBlock must do 0 allocs");

    // Oversized packet -> MtuTooSmall returning PacketBuf with 0 allocs!
    let p_big = PacketBuf::with_payload_len(1_471);
    let (a_big, d_big, err_big) = measure_allocs(|| link.try_send(p_big).unwrap_err());
    assert_eq!(err_big.error, CoreError::MtuTooSmall(1_470));
    assert_eq!((a_big, d_big), (0, 0), "E2eDatagramLink::try_send MtuTooSmall must do 0 allocs");

    // Lock-free `current_mtu` and precomputed `source_tag` -> 0 allocs!
    let (a_meta, d_meta, (mtu_val, tag_val)) = measure_allocs(|| (link.current_mtu(), link.source_tag()));
    assert_eq!(mtu_val, 1_470);
    assert_eq!(
        tag_val,
        blake3::derive_key("confluence-v1-e2e-source-tag", dest.public_key().as_bytes())[..16]
    );
    assert_eq!((a_meta, d_meta), (0, 0));

    // 2. Repeated `poll_send_ready -> Pending` -> worker drain -> wake -> `poll_send_ready -> Ready`
    //    AND `poll_recv` cycles (32 cycles) proving 0 allocations on `poll_send_ready` & `poll_recv`!
    let cw = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&cw));
    let mut cx = Context::from_waker(&waker);

    // First drain the initial 16 packets so queue is synced.
    let (a_pr, d_pr, p_res) = measure_allocs(|| link.poll_send_ready(&mut cx));
    assert!(matches!(p_res, Poll::Pending));
    assert_eq!((a_pr, d_pr), (0, 0));
    tr.drive_until_idle();
    assert!(cw.0.load(Ordering::SeqCst) >= 1);

    let mut rx_drain_buf = Vec::with_capacity(16);
    let (a_rx, d_rx, ()) = measure_allocs(|| {
        for _ in 0..16 {
            match link.poll_recv(&mut cx) {
                Poll::Ready(Ok(p)) => rx_drain_buf.push(p),
                other => panic!("expected Ready(Ok), got {other:?}"),
            }
        }
        assert!(matches!(link.poll_recv(&mut cx), Poll::Pending));
    });
    assert_eq!((a_rx, d_rx), (0, 0), "poll_recv draining 16 packets + Pending must do 0 allocs");
    drop(rx_drain_buf);

    for _ in 0..32 {
        let mut fill: Vec<PacketBuf> = (0..16).map(|_| PacketBuf::from_payload(b"cyc")).collect();
        let (a_cyc, d_cyc, ()) = measure_allocs(|| {
            assert!(matches!(link.poll_send_ready(&mut cx), Poll::Ready(Ok(()))));
            for pkt in fill.drain(..) {
                link.try_send(pkt).unwrap();
            }
            assert!(matches!(link.poll_send_ready(&mut cx), Poll::Pending));
            // Re-poll dedup via `will_wake` must also do 0 allocs!
            assert!(matches!(link.poll_send_ready(&mut cx), Poll::Pending));
        });
        assert_eq!(
            (a_cyc, d_cyc),
            (0, 0),
            "repeated poll_send_ready saturate/Pending cycles must perform (0, 0) allocs"
        );
        tr.drive_until_idle();
        let mut drained = Vec::with_capacity(16);
        let (a_r2, d_r2, ()) = measure_allocs(|| {
            assert!(matches!(link.poll_send_ready(&mut cx), Poll::Ready(Ok(()))));
            for _ in 0..16 {
                match link.poll_recv(&mut cx) {
                    Poll::Ready(Ok(p)) => drained.push(p),
                    other => panic!("expected echoed packet, got {other:?}"),
                }
            }
        });
        assert_eq!((a_r2, d_r2), (0, 0));
        drop(drained);
    }

    // 3. Nested double-layer `PacketBuf` sealing (`14 + 14 = 28 <= 64 B` headroom,
    //    `16 + 16 = 32 <= 64 B` tailroom) executes with strictly (0, 0) heap allocations
    //    and an identical backing pointer across BOTH layers!
    let inner_key = [0x11u8; 32];
    let outer_key = [0x22u8; 32];
    let mut inner_tx = DatagramTx::new(&inner_key);
    let mut inner_rx = DatagramRx::new(&inner_key);
    let mut outer_tx = DatagramTx::new(&outer_key);
    let mut outer_rx = DatagramRx::new(&outer_key);
    let inner_cid = Cid::from_parts(3, 7).unwrap();
    let outer_cid = Cid::from_parts(9, 13).unwrap();

    let mut nested_pkt = PacketBuf::with_payload_len(1_240);
    nested_pkt.payload_mut().fill(0x42);
    let ptr_before = nested_pkt.payload().as_ptr();
    assert_eq!(nested_pkt.headroom(), HEADROOM_BYTES);
    assert_eq!(nested_pkt.tailroom(), TAILROOM_BYTES);

    let (a_nest, d_nest, ()) = measure_allocs(|| {
        // Inner seal (+9 B head, +16 B tail) + inner hop header (+5 B head) = +14 head, +16 tail.
        inner_tx.seal(e2e_dg::DG_DATA, &mut nested_pkt).unwrap();
        prepend_dg_data_header(&mut nested_pkt, inner_cid).unwrap();
        assert_eq!(nested_pkt.headroom(), HEADROOM_BYTES - 14);
        assert_eq!(nested_pkt.tailroom(), TAILROOM_BYTES - 16);

        // Outer seal (+9 B head, +16 B tail) + outer hop header (+5 B head) = +28 head, +32 tail.
        outer_tx.seal(e2e_dg::DG_DATA, &mut nested_pkt).unwrap();
        prepend_dg_data_header(&mut nested_pkt, outer_cid).unwrap();
        assert_eq!(nested_pkt.headroom(), HEADROOM_BYTES - 28);
        assert_eq!(nested_pkt.tailroom(), TAILROOM_BYTES - 32);

        // Unwrap outer -> unwrap inner -> original payload restored in place!
        assert_eq!(strip_dg_data_header(&mut nested_pkt).unwrap(), outer_cid);
        assert_eq!(outer_rx.open(&mut nested_pkt).unwrap().1, e2e_dg::DG_DATA);
        assert_eq!(strip_dg_data_header(&mut nested_pkt).unwrap(), inner_cid);
        assert_eq!(inner_rx.open(&mut nested_pkt).unwrap().1, e2e_dg::DG_DATA);
    });
    assert_eq!(
        (a_nest, d_nest),
        (0, 0),
        "nested double-layer Datagram PacketBuf sealing/opening must perform (0, 0) allocs"
    );
    assert_eq!(nested_pkt.payload().as_ptr(), ptr_before);
    assert_eq!(nested_pkt.len(), 1_240);
    assert!(nested_pkt.payload().iter().all(|&b| b == 0x42));
}

// ---------------------------------------------------------------------------
// PR-0003 & PR-0009 — CountingAlloc Zero-Alloc Verification
// ---------------------------------------------------------------------------

#[test]
fn pr0003_pr0009_zero_alloc_accessors_unregister_and_node_is_drained() {
    use confluence_core::auth::{AuthExtensions, SessionAuth};
    use confluence_core::{Node, ScopeInstance};

    let tr = TestRuntime::new();
    let scope_a = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let scope_b = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&scope_a)).unwrap();
    node.add_scope(Arc::clone(&scope_b)).unwrap();

    // 1. PR-0003 3A: absent / invalid-length carrier unregistration performs (0, 0) allocs.
    let too_long = "x".repeat(256);
    let (a_unreg, d_unreg, ()) = measure_allocs(|| {
        assert!(!scope_a.unregister_stream_carrier("missing"));
        assert!(!scope_a.unregister_stream_carrier(""));
        assert!(!scope_a.unregister_stream_carrier(&too_long));
        assert!(!scope_a.unregister_datagram_carrier("missing"));
        assert!(!scope_a.unregister_datagram_carrier(""));
        assert!(!scope_a.unregister_datagram_carrier(&too_long));
    });
    assert_eq!(
        (a_unreg, d_unreg),
        (0, 0),
        "absent/invalid unregister_*_carrier must perform (0, 0) allocs"
    );

    // 2. PR-0003 3C: `Node::is_drained()` performs (0, 0) allocs across mounted scopes.
    let (a_drain, d_drain, drained) = measure_allocs(|| node.is_drained());
    assert!(drained);
    assert_eq!(
        (a_drain, d_drain),
        (0, 0),
        "Node::is_drained() must perform (0, 0) allocs"
    );

    // 3. PR-0009 #12a & #15a: `SessionAuth::session_id()` and `SessionAuth::target()` perform
    //    (0, 0) allocs on repeated reads.
    let sid = SessionId::next();
    let target = TargetRef::Transit {
        name: "relay/eu/bob",
        plane: Plane::Datagram,
    };
    let auth = SessionAuth::new(scope_a.public_key(), AuthExtensions::empty())
        .with_session_id(sid)
        .with_target(target);
    let (a_sa, d_sa, (got_sid, got_target)) = measure_allocs(|| {
        let mut last_sid = None;
        let mut last_plane = None;
        for _ in 0..32 {
            last_sid = auth.session_id();
            last_plane = auth.target().map(|t| (t.name().len(), t.plane()));
        }
        (last_sid, last_plane)
    });
    assert_eq!(got_sid, Some(sid));
    assert_eq!(got_target, Some(("relay/eu/bob".len(), Plane::Datagram)));
    assert_eq!(
        (a_sa, d_sa),
        (0, 0),
        "SessionAuth::session_id() and SessionAuth::target() must perform (0, 0) allocs"
    );
}

#[test]
fn pr0011_zero_alloc_setup_timeout_accessor_and_precheck() {
    use confluence_core::ScopeInstance;
    use confluence_core::constants::{MAX_SETUP_TIMEOUT, MIN_SETUP_TIMEOUT, SETUP_TIMEOUT};

    let tr = TestRuntime::new();
    let scope = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_secs(10))
        .build();
    let other_kp = ScopeKeypair::generate();
    let origin_kp = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key());

    // Build a valid flight for `scope` (corrupted mac1) and a flight for an unknown scope.
    let cookies = HashMap::new();
    let (_st1, mut bad_mac1) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin_kp,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1232,
        min_mtu: 1152,
        upstream_cid: Cid::from_parts(1, 1).unwrap(),
        destination: scope.public_key(),
        endpoint: "ep",
        dest_credential: b"",
        hops: &[],
        cookies: &cookies,
        wall_time_ms: 1_700_000_000_000,
    })
    .unwrap();
    let last = bad_mac1.len() - 1;
    bad_mac1[last] ^= 0x01;

    let (_st2, unknown_scope) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin_kp,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1232,
        min_mtu: 1152,
        upstream_cid: Cid::from_parts(2, 1).unwrap(),
        destination: other_kp.public_key(),
        endpoint: "ep",
        dest_credential: b"",
        hops: &[],
        cookies: &cookies,
        wall_time_ms: 1_700_000_000_000,
    })
    .unwrap();

    let (a, d, (t, bad, unk)) = measure_allocs(|| {
        let t = scope.setup_timeout();
        let bad = scope.precheck_datagram_setup(&bad_mac1);
        let unk = scope.precheck_datagram_setup(&unknown_scope);
        (t, bad, unk)
    });
    assert_eq!(t, Duration::from_secs(10));
    assert!(!bad);
    assert!(!unk);
    assert_eq!(MIN_SETUP_TIMEOUT, Duration::from_secs(1));
    assert_eq!(SETUP_TIMEOUT, Duration::from_secs(3));
    assert_eq!(MAX_SETUP_TIMEOUT, Duration::from_secs(15));
    assert_eq!(
        (a, d),
        (0, 0),
        "setup_timeout() and pre-DH precheck rejections must perform (0, 0) allocs"
    );
}

// ---------------------------------------------------------------------------
// PR-0012 — Zero-Allocation Padding Hot Paths, Reused Zero-Fill & Serde
// ---------------------------------------------------------------------------

#[test]
fn pr0012_zero_alloc_dg_padded_precheck_route_cid_stacked_seal_open_and_pad_policy() {
    use confluence_core::channel::{NoPadding, PadFrameKind, PadPolicy};
    use confluence_core::constants::{
        DG_E2E_PAD_HEADER, DG_PADDED_HEADER, MAX_CONSECUTIVE_PAD, MAX_SETUP_PAD,
    };
    use confluence_core::{ScopeInstance, __conformance};

    assert_eq!(MAX_SETUP_PAD, 2048);
    assert_eq!(MAX_CONSECUTIVE_PAD, 1);
    assert_eq!(DG_PADDED_HEADER, 4);
    assert_eq!(DG_E2E_PAD_HEADER, 2);

    // 1. `NoPadding` + blanket `Arc<P>` impl perform (0, 0) allocs.
    let arc_no_pad: Arc<dyn PadPolicy> = Arc::new(NoPadding);
    let (np_a, np_d, np_val) = measure_allocs(|| {
        arc_no_pad.pad_len(PadFrameKind::Setup, 0, 140)
            + arc_no_pad.pad_len(PadFrameKind::HopControl, 1, 30)
            + arc_no_pad.pad_len(PadFrameKind::E2eControl, 2, 30)
            + arc_no_pad.pad_len(PadFrameKind::Data, 3, 500)
    });
    assert_eq!(np_val, 0);
    assert_eq!((np_a, np_d), (0, 0));

    // 2. `precheck_datagram_setup` and `route_cid` on `0x21`-wrapped `SETUP_FWD`, `SETUP_FRAG`
    //    frag 0, nested `0x21`, and corrupted `mac1` perform (0, 0) heap allocations!
    let tr = TestRuntime::new();
    let scope = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let origin_kp = ScopeKeypair::generate();
    let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key());
    let cookies = HashMap::new();
    let cid = Cid::from_parts(1, 42).unwrap();

    let (_st1, fwd_wire) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin_kp,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1400,
        min_mtu: 1152,
        upstream_cid: cid,
        destination: scope.public_key(),
        endpoint: "ep",
        dest_credential: b"",
        hops: &[],
        cookies: &cookies,
        wall_time_ms: 1_700_000_000_000,
    })
    .unwrap();

    let mut wrapped_fwd = PacketBuf::with_capacity(1400);
    wrapped_fwd.spare_payload()[..fwd_wire.len()].copy_from_slice(&fwd_wire);
    wrapped_fwd.advance_payload(fwd_wire.len()).unwrap();
    __conformance::wrap_dg_padded(&mut wrapped_fwd, 96).unwrap();

    let mut bad_mac_fwd = fwd_wire.clone();
    let last = bad_mac_fwd.len() - 1;
    bad_mac_fwd[last] ^= 0xFF;
    let mut wrapped_bad_mac = PacketBuf::from_payload(&bad_mac_fwd);
    __conformance::wrap_dg_padded(&mut wrapped_bad_mac, 32).unwrap();

    // Multi-hop oversized flight fragmented into `SETUP_FRAG`, wrap fragment 0 in `0x21`.
    let hop_kps: Vec<ScopeKeypair> = (0..5).map(|_| ScopeKeypair::generate()).collect();
    let hop_inputs: Vec<HopFlightInput<'_>> = hop_kps
        .iter()
        .map(|kp| HopFlightInput {
            peer: kp.public_key(),
            target: "relay-hop-with-long-name-to-force-fragmentation-across-mtu",
            credential: &[0x42u8; 100],
        })
        .collect();
    let (_st_big, big_wire) = SetupFlightBuilder::build(&SetupFlightParams {
        local: &origin_kp,
        psk_provider: &origin_psks,
        plane: Plane::Datagram,
        origin_local_mtu: 1200,
        min_mtu: 1152,
        upstream_cid: cid,
        destination: scope.public_key(),
        endpoint: "ep",
        dest_credential: &[0x11u8; 64],
        hops: &hop_inputs,
        cookies: &cookies,
        wall_time_ms: 1_700_000_000_000,
    })
    .unwrap();
    let PreparedFlight::Fragmented(burst) = FragmentBurst::prepare(&big_wire, 1200, cid).unwrap()
    else {
        panic!("expected fragmented setup burst");
    };
    let mut wrapped_frag0 = PacketBuf::with_capacity(1400);
    let f0 = burst.frames()[0].payload();
    wrapped_frag0.spare_payload()[..f0.len()].copy_from_slice(f0);
    wrapped_frag0.advance_payload(f0.len()).unwrap();
    __conformance::wrap_dg_padded(&mut wrapped_frag0, 24).unwrap();

    let mut nested_wire = vec![outer::DG_PADDED, 0x00, 0x00, 0x00];
    nested_wire.extend_from_slice(wrapped_fwd.payload());

    let (pc_a, pc_d, (ok_fwd, ok_frag0, bad_ok, nested_ok, r_fwd, r_nested)) = measure_allocs(|| {
        let ok_fwd = scope.precheck_datagram_setup(wrapped_fwd.payload());
        let ok_frag0 = __conformance::precheck_datagram_setup_frame(
            wrapped_frag0.payload(),
            |kid, _seg, _m2| kid == hop_kps[0].scope_kid(),
        );
        let bad_ok = scope.precheck_datagram_setup(wrapped_bad_mac.payload());
        let nested_ok = scope.precheck_datagram_setup(&nested_wire);
        let r_fwd = route_cid(wrapped_fwd.payload());
        let r_nested = route_cid(&nested_wire);
        (ok_fwd, ok_frag0, bad_ok, nested_ok, r_fwd, r_nested)
    });
    assert!(ok_fwd);
    assert!(ok_frag0);
    assert!(!bad_ok);
    assert!(!nested_ok);
    assert_eq!(r_fwd, Some(Cid::UNBOUND));
    assert_eq!(r_nested, None);
    assert_eq!(
        (pc_a, pc_d),
        (0, 0),
        "0x21 precheck and route_cid must perform (0, 0) allocs"
    );

    // 3. Stacked `0x02 e2e::DG_DATA_PADDED` + `0x21 DG_PADDED` TX + RX on pre-sized
    //    `PacketBuf::with_capacity(1400)` performs (0, 0) heap allocations and keeps
    //    the interior payload pointer identical!
    let key = [0x5Au8; 32];
    let mut tx = DatagramTx::new(&key);
    let mut rx = DatagramRx::new(&key);
    let mut pkt = PacketBuf::with_capacity(1400);
    // Dirty tail residue after reset() to verify explicit zero-fill on the 0-alloc fast path.
    pkt.spare_payload()[..400].fill(0xCC);
    pkt.advance_payload(400).unwrap();
    pkt.reset();
    let msg = b"zero-alloc-stacked-padding-payload";
    pkt.spare_payload()[..msg.len()].copy_from_slice(msg);
    pkt.advance_payload(msg.len()).unwrap();
    let orig_ptr = pkt.payload().as_ptr();

    let (st_a, st_d, (hr_after, tr_after, pad_zeros_ok)) = measure_allocs(|| {
        __conformance::prepare_dg_data_padded(&mut pkt, 80).unwrap();
        let e2e_pad_zeros = pkt.payload()[2 + msg.len()..].iter().all(|&b| b == 0);
        tx.seal(e2e_dg::DG_DATA_PADDED, &mut pkt).unwrap();
        prepend_dg_data_header(&mut pkt, cid).unwrap();
        let wrapped = __conformance::try_wrap_dg_padded(&mut pkt, 64, 1400);
        assert!(wrapped);
        let hr = pkt.headroom();
        let tr = pkt.tailroom();
        let outer_pad_len = usize::from(u16::from_be_bytes([pkt.payload()[2], pkt.payload()[3]]));
        let outer_pad_zeros = pkt.payload()[pkt.len() - outer_pad_len..]
            .iter()
            .all(|&b| b == 0);

        assert_eq!(__conformance::unwrap_dg_padded_in_place(&mut pkt), Ok(true));
        assert_eq!(strip_dg_data_header(&mut pkt), Ok(cid));
        let (seq, op) = rx.open(&mut pkt).unwrap();
        assert_eq!((seq, op), (0, e2e_dg::DG_DATA_PADDED));
        __conformance::unwrap_dg_data_padded_in_place(&mut pkt).unwrap();
        (hr, tr, e2e_pad_zeros && outer_pad_zeros)
    });
    assert_eq!(
        (st_a, st_d),
        (0, 0),
        "stacked 0x02 + 0x21 seal/wrap/unwrap/open must perform (0, 0) allocs"
    );
    assert!(hr_after >= 44, "headroom must stay >= 44 B (got {hr_after})");
    assert!(tr_after >= 48, "tailroom must stay >= 48 B (got {tr_after})");
    assert!(pad_zeros_ok, "both E2E and outer pad tails must be all 0x00");
    assert_eq!(pkt.payload(), msg);
    assert_eq!(pkt.payload().as_ptr(), orig_ptr);

    // 4. `ForwardHeader::parse` rejects `ST_PAD (0x31)` at byte 0 with 0 allocs.
    let st_pad_opening = [outer::ST_PAD, 0x00, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
    let (fh_a, fh_d, fh_res) = measure_allocs(|| ForwardHeader::parse(&st_pad_opening));
    assert_eq!(fh_res, Err(CoreError::Malformed));
    assert_eq!((fh_a, fh_d), (0, 0));

    // 5. Opt-in `serde` round-trip for `PadFrameKind`.
    #[cfg(feature = "serde")]
    {
        for kind in [
            PadFrameKind::Setup,
            PadFrameKind::HopControl,
            PadFrameKind::E2eControl,
            PadFrameKind::Data,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            let decoded: PadFrameKind = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, kind);
        }
    }
}
