//! Integration tests for `noise` (`0x01..=0x04`): Datagram + Stream E2E, `NoiseOpeningPredicate`,
//! nonce-safe `TrySendError` rollback, `MtuTooSmall` scaling, `PacketBuf::into_vec()` wire
//! compatibility, 64-packet replay rejection, and forward-secret `sid` rekey rotation.

#![cfg(feature = "noise")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::future::poll_fn;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt, TrySendError,
};
use confluence_core::testing::{TestRuntime, memory_datagram_channel, memory_stream_channel};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_transport::noise::{
    LinkKeypair, NOISE_LINK_DATA, NOISE_LINK_DATAGRAM_OVERHEAD, NOISE_LINK_HS_INIT,
    NOISE_LINK_HS_RESP, NOISE_LINK_STREAM_OVERHEAD, NoiseLinkConfig, NoiseLinkDatagramCarrier,
    NoiseLinkDatagramListener, NoiseLinkStreamCarrier, NoiseLinkStreamListener,
    NoiseOpeningPredicate, PeerKeyPolicy,
};

// ---------------------------------------------------------------------------
// Inspecting / Fault-Injecting DatagramLink Wrapper for Rollback & Replay Tests
// ---------------------------------------------------------------------------

struct InspectState {
    fail_next: VecDeque<CoreError>,
    sent_wire: Vec<Vec<u8>>,
    injected_rx: VecDeque<PacketBuf>,
}

struct InspectLink<D: DatagramLink> {
    inner: D,
    state: Arc<Mutex<InspectState>>,
}

impl<D: DatagramLink> InspectLink<D> {
    fn new(inner: D) -> (Self, Arc<Mutex<InspectState>>) {
        let state = Arc::new(Mutex::new(InspectState {
            fail_next: VecDeque::new(),
            sent_wire: Vec::new(),
            injected_rx: VecDeque::new(),
        }));
        (
            Self {
                inner,
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl<D: DatagramLink> DatagramLink for InspectLink<D> {
    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.inner.poll_send_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        // Verify outbound wire packets NEVER have `is_sensitive() == true` so `into_vec()` works!
        assert!(
            !packet.is_sensitive(),
            "outbound wire PacketBuf MUST NOT be marked sensitive"
        );
        let wire_bytes = packet
            .clone()
            .into_vec()
            .expect("outbound wire PacketBuf::into_vec() must succeed");

        let mut st = self.state.lock().unwrap();
        st.sent_wire.push(wire_bytes);
        if let Some(err) = st.fail_next.pop_front() {
            return Err(TrySendError::new(err, packet));
        }
        drop(st);
        self.inner.try_send(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Some(pkt) = self.state.lock().unwrap().injected_rx.pop_front() {
            return Poll::Ready(Ok(pkt));
        }
        self.inner.poll_recv(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn link_id(&self) -> LinkId {
        self.inner.link_id()
    }
}

struct InspectCarrier<C: DatagramCarrier> {
    inner: C,
    states: Arc<Mutex<Vec<Arc<Mutex<InspectState>>>>>,
}

impl<C: DatagramCarrier> InspectCarrier<C> {
    fn new(inner: C) -> Self {
        Self {
            inner,
            states: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn last_state(&self) -> Arc<Mutex<InspectState>> {
        Arc::clone(self.states.lock().unwrap().last().unwrap())
    }
}

impl<C: DatagramCarrier> DatagramCarrier for InspectCarrier<C> {
    type Link = InspectLink<C::Link>;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let link = self.inner.open_link(locator).await?;
        let (wrapped, st) = InspectLink::new(link);
        self.states.lock().unwrap().push(st);
        Ok(wrapped)
    }
}

struct InspectListener<L: DatagramListener> {
    inner: L,
    states: Arc<Mutex<Vec<Arc<Mutex<InspectState>>>>>,
}

impl<L: DatagramListener> InspectListener<L> {
    fn new(inner: L) -> Self {
        Self {
            inner,
            states: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn last_state(&self) -> Arc<Mutex<InspectState>> {
        Arc::clone(self.states.lock().unwrap().last().unwrap())
    }
}

impl<L: DatagramListener> DatagramListener for InspectListener<L> {
    type Link = InspectLink<L::Link>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        let link = self.inner.accept_link().await?;
        let (wrapped, st) = InspectLink::new(link);
        self.states.lock().unwrap().push(st);
        Ok(wrapped)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn noise_datagram_e2e_rollback_nonce_safety_mtu_scaling_and_predicate() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();
    let wrong_kp = LinkKeypair::generate();

    let (mem_c, mem_l, _mtu_tx) = memory_datagram_channel(1400);
    let insp_c = Arc::new(InspectCarrier::new(mem_c));
    let insp_l = Arc::new(InspectListener::new(mem_l));

    let carrier = NoiseLinkDatagramCarrier::new(
        Arc::clone(&insp_c),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = NoiseLinkDatagramListener::new(
        Arc::clone(&insp_l),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    assert_eq!(carrier.caps().mtu(), 1400 - NOISE_LINK_DATAGRAM_OVERHEAD);

    let (c_link, s_link) = tr
        .spawner
        .try_block_on(async {
            let accept_fut = listener.accept_link();
            let open_fut = carrier.open_link(b"peer-1");
            // Drive concurrently via spawn on TestSpawner.
            let (tx, rx) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
            let tx_c = Arc::clone(&tx);
            let rx_c = Arc::clone(&rx);
            let listener_c = listener.clone();
            let carrier_c = carrier.clone();
            drop(accept_fut);
            drop(open_fut);

            tr.runtime.spawner.spawn(Box::pin(async move {
                *tx_c.lock().unwrap() = Some(listener_c.accept_link().await);
            }));
            tr.runtime.spawner.spawn(Box::pin(async move {
                *rx_c.lock().unwrap() = Some(carrier_c.open_link(b"peer-1").await);
            }));

            poll_fn(|cx| {
                let s = tx.lock().unwrap().take();
                let c = rx.lock().unwrap().take();
                match (c, s) {
                    (Some(c), Some(s)) => Poll::Ready((c, s)),
                    (c_opt, s_opt) => {
                        if let Some(c) = c_opt {
                            *rx.lock().unwrap() = Some(c);
                        }
                        if let Some(s) = s_opt {
                            *tx.lock().unwrap() = Some(s);
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            })
            .await
        })
        .expect("handshake resolves");
    let c_link = c_link.expect("client link");
    let s_link = s_link.expect("server link");

    assert_eq!(c_link.peer_public_key(), server_kp.public_key());
    assert_eq!(s_link.peer_public_key(), client_kp.public_key());
    assert_eq!(c_link.caps().mtu(), 1400 - 29);
    assert_eq!(c_link.link_id(), c_link.inner().link_id());

    // Validate `NoiseOpeningPredicate` against the captured `0x01` handshake wire bytes!
    let c_state = insp_c.last_state();
    let s_state = insp_l.last_state();
    let hs_init_wire = c_state.lock().unwrap().sent_wire[0].clone();
    let hs_resp_wire = s_state.lock().unwrap().sent_wire[0].clone();
    assert_eq!(hs_init_wire[0], NOISE_LINK_HS_INIT);
    assert_eq!(hs_resp_wire[0], NOISE_LINK_HS_RESP);

    let pred_good = NoiseOpeningPredicate::new(server_kp.public_key());
    let pred_wrong = NoiseOpeningPredicate::new(wrong_kp.public_key());
    assert!(pred_good.matches(&hs_init_wire));
    assert!(!pred_wrong.matches(&hs_init_wire));

    let mut tampered = hs_init_wire.clone();
    tampered[120] ^= 0xFF;
    assert!(!pred_good.matches(&tampered));
    assert!(!pred_good.matches(&hs_init_wire[..100]));

    // Test nonce-safe `TrySendError` rollback on `WouldBlock`:
    // 1. Inject WouldBlock on first data send -> verify exact payload/headroom/tailroom rollback.
    let original = b"confluence-noise-rollback-payload";
    let pkt = PacketBuf::from_payload(original);
    let orig_headroom = pkt.headroom();
    let orig_tailroom = pkt.tailroom();

    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::WouldBlock);
    let err = c_link.try_send(pkt).unwrap_err();
    assert_eq!(err.error, CoreError::WouldBlock);
    assert_eq!(err.packet.payload(), original);
    assert_eq!(err.packet.headroom(), orig_headroom);
    assert_eq!(err.packet.tailroom(), orig_tailroom);

    let failed_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert_eq!(failed_wire[0], NOISE_LINK_DATA);
    let seq_attempt_1 = u64::from_be_bytes(failed_wire[5..13].try_into().unwrap());

    // 2. Retry exact returned `PacketBuf` -> MUST consume fresh `seq = seq_1 + 1` (zero nonce reuse)!
    c_link.try_send(err.packet).expect("retry succeeds");
    let ok_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    let seq_attempt_2 = u64::from_be_bytes(ok_wire[5..13].try_into().unwrap());
    assert_eq!(
        seq_attempt_2,
        seq_attempt_1 + 1,
        "ChaCha20 nonce MUST NOT be reused"
    );
    assert_ne!(&failed_wire[13..], &ok_wire[13..]);

    // Server decrypts cleanly!
    let recvd = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(recvd.payload(), original);

    // 3. Test `MtuTooSmall(m) -> MtuTooSmall(m.saturating_sub(29))` scaling + cursor restoration!
    let pkt2 = PacketBuf::from_payload(b"mtu-scaling-check");
    let h2 = pkt2.headroom();
    let t2 = pkt2.tailroom();
    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::MtuTooSmall(1300));
    let mtu_err = c_link.try_send(pkt2).unwrap_err();
    assert_eq!(mtu_err.error, CoreError::MtuTooSmall(1300 - 29));
    assert_eq!(mtu_err.packet.payload(), b"mtu-scaling-check");
    assert_eq!(mtu_err.packet.headroom(), h2);
    assert_eq!(mtu_err.packet.tailroom(), t2);
}

#[test]
fn noise_datagram_replay_rejection_and_sid_rekey_grace_window() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();
    let (mem_c, mem_l, _mtu_tx) = memory_datagram_channel(1400);
    let insp_c = Arc::new(InspectCarrier::new(mem_c));
    let insp_l = Arc::new(InspectListener::new(mem_l));

    let cfg = NoiseLinkConfig {
        rekey_grace_window: Duration::from_secs(5),
        ..NoiseLinkConfig::default()
    };
    let carrier = NoiseLinkDatagramCarrier::new(
        Arc::clone(&insp_c),
        client_kp,
        server_kp.public_key(),
        cfg,
        tr.runtime.clone(),
    );
    let listener = NoiseLinkDatagramListener::new(
        Arc::clone(&insp_l),
        server_kp,
        PeerKeyPolicy::AllowAny,
        cfg,
        tr.runtime.clone(),
    );

    let (c_link, s_link) = tr
        .spawner
        .try_block_on(async {
            let c_slot = Arc::new(Mutex::new(None));
            let s_slot = Arc::new(Mutex::new(None));
            let c_slot2 = Arc::clone(&c_slot);
            let s_slot2 = Arc::clone(&s_slot);
            let l2 = listener.clone();
            let c2 = carrier.clone();
            tr.runtime.spawner.spawn(Box::pin(async move {
                *s_slot2.lock().unwrap() = Some(l2.accept_link().await.unwrap());
            }));
            tr.runtime.spawner.spawn(Box::pin(async move {
                *c_slot2.lock().unwrap() = Some(c2.open_link(b"rekey-peer").await.unwrap());
            }));
            poll_fn(|cx| {
                let c = c_slot.lock().unwrap().take();
                let s = s_slot.lock().unwrap().take();
                match (c, s) {
                    (Some(c), Some(s)) => Poll::Ready((c, s)),
                    (c_opt, s_opt) => {
                        if let Some(c) = c_opt {
                            *c_slot.lock().unwrap() = Some(c);
                        }
                        if let Some(s) = s_opt {
                            *s_slot.lock().unwrap() = Some(s);
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            })
            .await
        })
        .unwrap();

    let c_state = insp_c.last_state();
    let s_state = insp_l.last_state();

    // Send pkt A, capture its wire bytes, receive pkt A, then replay pkt A -> MUST be rejected!
    c_link.try_send(PacketBuf::from_payload(b"pkt-A")).unwrap();
    let wire_a = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    let got_a = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got_a.payload(), b"pkt-A");

    // Inject replayed wire_a followed by fresh pkt B -> only pkt B must emerge.
    s_state
        .lock()
        .unwrap()
        .injected_rx
        .push_back(PacketBuf::from_payload(&wire_a));
    c_link.try_send(PacketBuf::from_payload(b"pkt-B")).unwrap();
    let got_b = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got_b.payload(), b"pkt-B");

    // Prepare an in-flight packet under `old_sid` (drop on wire before rekey so we can inject
    // it AFTER rekey to prove the grace window works!).
    let old_sid = c_link.current_tx_sid();
    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::WouldBlock);
    let _ = c_link.try_send(PacketBuf::from_payload(b"inflight-old-sid"));
    let wire_old_inflight = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    // Capture a second old-sid packet for testing post-grace rejection.
    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::WouldBlock);
    let _ = c_link.try_send(PacketBuf::from_payload(b"expired-old-sid"));
    let wire_old_expired = c_state.lock().unwrap().sent_wire.last().unwrap().clone();

    // Trigger `0x04` sid rekey rotation!
    let new_sid = c_link.rekey().expect("rekey succeeds");
    assert_ne!(new_sid, old_sid);
    assert_eq!(c_link.current_tx_sid(), new_sid);

    // Send a packet under `new_sid` -> server processes `0x04`, rotates RX sid, delivers payload.
    c_link
        .try_send(PacketBuf::from_payload(b"after-rekey"))
        .unwrap();
    let got_new = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got_new.payload(), b"after-rekey");
    assert_eq!(s_link.current_rx_sid(), new_sid);

    // Deliver delayed in-flight `old_sid` packet within grace window -> accepted!
    s_state
        .lock()
        .unwrap()
        .injected_rx
        .push_back(PacketBuf::from_payload(&wire_old_inflight));
    let got_old = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got_old.payload(), b"inflight-old-sid");

    // Advance virtual clock past `rekey_grace_window` (5 s) -> expired `old_sid` MUST be dropped!
    tr.clock.advance(Duration::from_secs(6));
    s_state
        .lock()
        .unwrap()
        .injected_rx
        .push_back(PacketBuf::from_payload(&wire_old_expired));
    c_link
        .try_send(PacketBuf::from_payload(b"fresh-after-grace"))
        .unwrap();
    let got_fresh = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got_fresh.payload(), b"fresh-after-grace");
}

#[test]
fn noise_stream_e2e_keepalive_half_close_and_policy_denial() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();
    let rogue_kp = LinkKeypair::generate();

    let (mem_c, mem_l, _mtu_tx) = memory_stream_channel(16_384);
    let carrier = NoiseLinkStreamCarrier::new(
        mem_c.clone(),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = NoiseLinkStreamListener::new(
        mem_l,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    assert_eq!(carrier.caps().mtu(), 16_384 - NOISE_LINK_STREAM_OVERHEAD);

    // 1. Rogue peer is rejected by PeerKeyPolicy.
    let rogue_carrier = NoiseLinkStreamCarrier::new(
        mem_c,
        rogue_kp,
        server_kp.public_key(),
        NoiseLinkConfig {
            handshake_timeout: Duration::from_millis(200),
            ..NoiseLinkConfig::default()
        },
        tr.runtime.clone(),
    );

    // Start listener driver and dial valid client concurrently.
    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let c_slot2 = Arc::clone(&c_slot);
    let s_slot2 = Arc::clone(&s_slot);
    let l_clone = listener.clone();
    let c_clone = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *s_slot2.lock().unwrap() = Some(l_clone.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *c_slot2.lock().unwrap() = Some(c_clone.dial_stream(b"srv").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_stream = c_slot.lock().unwrap().take().unwrap();
    let s_stream = s_slot.lock().unwrap().take().unwrap();
    assert_eq!(c_stream.peer_public_key(), server_kp.public_key());
    assert_eq!(s_stream.peer_public_key(), client_kp.public_key());
    assert_eq!(c_stream.caps().mtu(), 16_384 - 18);

    // Verify rogue dial fails cleanly (server rejects without pushing to accept queue).
    let rogue_err = Arc::new(Mutex::new(None));
    let rogue_err2 = Arc::clone(&rogue_err);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *rogue_err2.lock().unwrap() = Some(rogue_carrier.dial_stream(b"srv").await.unwrap_err());
    }));
    tr.advance_and_drive(Duration::from_millis(500));
    assert!(rogue_err.lock().unwrap().is_some());

    // 2. Bidirectional transfer + `len == 0` authenticated keepalive + independent half-close.
    let (mut c_rd, mut c_wr) = c_stream.into_halves();
    let (mut s_rd, mut s_wr) = s_stream.into_halves();

    let res = tr.spawner.try_block_on(async {
        c_wr.send_keepalive().await?;
        c_wr.write_all(b"hello-noise-stream").await?;
        c_wr.send_keepalive().await?;
        c_wr.shutdown().await?;

        let mut buf = [0u8; 32];
        let n = s_rd.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"hello-noise-stream");
        assert_eq!(
            s_rd.read(&mut buf).await?,
            0,
            "clean EOF after peer shutdown"
        );

        // Reverse direction remains fully open after client write half-close!
        s_wr.write_all(b"server-reply").await?;
        s_wr.shutdown().await?;

        let mut rbuf = [0u8; 32];
        let rn = c_rd.read(&mut rbuf).await?;
        assert_eq!(&rbuf[..rn], b"server-reply");
        assert_eq!(c_rd.read(&mut rbuf).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
}
