//! Integration tests for `noise` (`0x01..=0x04`): Datagram + Stream E2E, `NoiseOpeningPredicate`,
//! nonce-safe `TrySendError` rollback, `MtuTooSmall` scaling, `PacketBuf::into_vec()` wire
//! compatibility, 64-packet replay rejection, and forward-secret `sid` rekey rotation.

#![cfg(feature = "noise")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener,
    IntoStreamHalves, StreamCarrier, StreamListener, StreamRead, StreamReadExt, StreamWrite,
    StreamWriteExt, TrySendError,
};
use confluence_core::testing::{TestRuntime, memory_datagram_channel, memory_stream_channel};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_transport::noise::{
    LinkKeypair, NOISE_LINK_DATA, NOISE_LINK_DATAGRAM_OVERHEAD, NOISE_LINK_HS_INIT,
    NOISE_LINK_HS_RESP, NOISE_LINK_REKEY, NOISE_LINK_STREAM_OVERHEAD, NoiseLinkConfig,
    NoiseLinkDatagramCarrier, NoiseLinkDatagramListener, NoiseLinkStreamCarrier,
    NoiseLinkStreamListener, NoiseOpeningPredicate, PeerKeyPolicy,
};
use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};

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

    let carrier = test_noise_dg_carrier(
        Arc::clone(&insp_c),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = test_noise_dg_listener(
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
    let carrier = test_noise_dg_carrier(
        Arc::clone(&insp_c),
        client_kp,
        server_kp.public_key(),
        cfg,
        tr.runtime.clone(),
    );
    let listener = test_noise_dg_listener(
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
    let carrier = test_noise_st_carrier(
        mem_c.clone(),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = test_noise_st_listener(
        mem_l,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    assert_eq!(carrier.caps().mtu(), 16_384 - NOISE_LINK_STREAM_OVERHEAD);

    // 1. Rogue peer is rejected by PeerKeyPolicy.
    let rogue_carrier = test_noise_st_carrier(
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

// ---------------------------------------------------------------------------
// Regression Tests: ST-02, ST-09, ST-10, ST-11, ST-12
// ---------------------------------------------------------------------------

struct RawDgPipe {
    q: Mutex<VecDeque<PacketBuf>>,
    waker: Mutex<Option<Waker>>,
    drop_rekey_remaining: AtomicUsize,
    drop_hs_resp_remaining: AtomicUsize,
    captured_hs_init: Mutex<Option<Vec<u8>>>,
}

impl RawDgPipe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            drop_rekey_remaining: AtomicUsize::new(0),
            drop_hs_resp_remaining: AtomicUsize::new(0),
            captured_hs_init: Mutex::new(None),
        })
    }

    fn push(&self, pkt: PacketBuf) {
        let op = pkt.payload().first().copied();
        if op == Some(NOISE_LINK_HS_INIT) {
            let mut cap = self.captured_hs_init.lock().unwrap();
            if cap.is_none() {
                *cap = Some(pkt.payload().to_vec());
            }
        }
        if op == Some(NOISE_LINK_REKEY) {
            let rem = self.drop_rekey_remaining.load(Ordering::Acquire);
            if rem > 0 {
                self.drop_rekey_remaining.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }
        if op == Some(NOISE_LINK_HS_RESP) {
            let rem = self.drop_hs_resp_remaining.load(Ordering::Acquire);
            if rem > 0 {
                self.drop_hs_resp_remaining.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }
        self.q.lock().unwrap().push_back(pkt);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Some(pkt) = self.q.lock().unwrap().pop_front() {
            return Poll::Ready(Ok(pkt));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Clone)]
struct RawDgLink {
    link_id: LinkId,
    tx: Arc<RawDgPipe>,
    rx: Arc<RawDgPipe>,
}

impl DatagramLink for RawDgLink {
    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(1400, false)
    }
    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(Ok(()))
    }
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.tx.push(packet);
        Ok(())
    }
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.rx.poll_pop(cx)
    }
    fn source_tag(&self) -> [u8; 16] {
        [0x77; 16]
    }
    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

#[derive(Clone)]
struct PersistentDgCarrier(RawDgLink);
impl DatagramCarrier for PersistentDgCarrier {
    type Link = RawDgLink;
    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }
    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(self.0.clone())
    }
}

struct QueueDgListener {
    q: Mutex<VecDeque<RawDgLink>>,
    waker: Mutex<Option<Waker>>,
}

impl QueueDgListener {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
        })
    }

    fn push_link(&self, link: RawDgLink) {
        self.q.lock().unwrap().push_back(link);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

impl DatagramListener for QueueDgListener {
    type Link = RawDgLink;
    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        poll_fn(|cx| {
            if let Some(l) = self.q.lock().unwrap().pop_front() {
                return Poll::Ready(Ok(l));
            }
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// Regression test for `ST-02` (`NoiseLinkDatagramCarrier`): concurrent single-flight `open_link`
/// callers must never deadlock when the leader finishes or aborts while waiters race to subscribe.
#[test]
fn st02_noise_open_link_single_flight_no_lost_wakeup() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let std_rt = confluence_std_tokio::tokio_runtime(rt.handle().clone());

    rt.block_on(async move {
        let client_kp = LinkKeypair::generate();
        let server_kp = LinkKeypair::generate();

        for _ in 0..40 {
            let c_to_s = RawDgPipe::new();
            let s_to_c = RawDgPipe::new();
            let link_id = LinkId::allocate();
            let c_raw = RawDgLink {
                link_id,
                tx: Arc::clone(&c_to_s),
                rx: Arc::clone(&s_to_c),
            };
            let s_raw = RawDgLink {
                link_id,
                tx: Arc::clone(&s_to_c),
                rx: Arc::clone(&c_to_s),
            };
            let raw_l = QueueDgListener::new();
            raw_l.push_link(s_raw);

            let carrier = test_noise_dg_carrier(
                PersistentDgCarrier(c_raw),
                client_kp.clone(),
                server_kp.public_key(),
                NoiseLinkConfig::default(),
                std_rt.clone(),
            );
            let listener = test_noise_dg_listener(
                Arc::clone(&raw_l),
                server_kp.clone(),
                PeerKeyPolicy::AllowAny,
                NoiseLinkConfig::default(),
                std_rt.clone(),
            );

            let srv = tokio::spawn({
                let l = listener.clone();
                async move { l.accept_link().await.unwrap() }
            });

            let mut handles = Vec::new();
            for _ in 0..8 {
                let c = carrier.clone();
                handles.push(tokio::spawn(async move { c.open_link(b"sf-peer").await.unwrap() }));
            }

            let links = tokio::time::timeout(Duration::from_secs(3), async {
                let _s = srv.await.unwrap();
                let mut out = Vec::new();
                for h in handles {
                    out.push(h.await.unwrap());
                }
                out
            })
            .await
            .expect("single-flight open_link waiters must never deadlock on lost wakeup");

            assert!(
                links
                    .windows(2)
                    .all(|w| w[0].current_tx_sid() == w[1].current_tx_sid())
            );
            drop(links);
            listener.close();
        }
    });
}

/// Regression test for `ST-09`: when a client drops its `NoiseDatagramLink` and immediately
/// redials over the SAME persistent underlying peer link (e.g., UDP peer link alive for 120 s),
/// the server's existing `NoiseDatagramLink` re-keys in-place for the same static peer key and
/// rejects any reconnect attempt from a different static peer key.
#[test]
fn st09_noise_datagram_reconnect_same_peer_rekeys_in_place_and_rejects_different_peer() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let rogue_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    let c_to_s = RawDgPipe::new();
    let s_to_c = RawDgPipe::new();
    let link_id = LinkId::allocate();
    let c_raw = RawDgLink {
        link_id,
        tx: Arc::clone(&c_to_s),
        rx: Arc::clone(&s_to_c),
    };
    let s_raw = RawDgLink {
        link_id,
        tx: Arc::clone(&s_to_c),
        rx: Arc::clone(&c_to_s),
    };
    let raw_l = QueueDgListener::new();
    raw_l.push_link(s_raw);

    let carrier = test_noise_dg_carrier(
        PersistentDgCarrier(c_raw.clone()),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = test_noise_dg_listener(
        Arc::clone(&raw_l),
        server_kp.clone(),
        PeerKeyPolicy::AllowAny,
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    // 1. Initial connection + data exchange.
    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let c2 = carrier.clone();
    let l2 = listener.clone();
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.open_link(b"udp-peer").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link_1 = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();

    c_link_1.try_send(PacketBuf::from_payload(b"session-1")).unwrap();
    let rx1 = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(rx1.payload(), b"session-1");
    let first_sid = s_link.current_rx_sid();

    // 2. Client drops `c_link_1` while server keeps `s_link` alive!
    drop(c_link_1);

    // 3. A DIFFERENT static key (`rogue_kp`) tries to handshake over the same underlying peer link:
    //    server MUST reject it (never re-key an existing peer link to another identity!).
    let rogue_carrier = test_noise_dg_carrier(
        PersistentDgCarrier(c_raw),
        rogue_kp,
        server_kp.public_key(),
        NoiseLinkConfig {
            handshake_timeout: Duration::from_millis(200),
            ..NoiseLinkConfig::default()
        },
        tr.runtime.clone(),
    );
    let rogue_res = Arc::new(Mutex::new(None));
    let rogue_res2 = Arc::clone(&rogue_res);
    let s_poll = s_link.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *rogue_res2.lock().unwrap() = Some(rogue_carrier.open_link(b"udp-peer").await);
    }));
    // Poll server recv concurrently so it sees rogue's `0x01`.
    let s_rx_rogue = Arc::new(Mutex::new(None));
    let s_rx_rogue2 = Arc::clone(&s_rx_rogue);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *s_rx_rogue2.lock().unwrap() = Some(s_poll.recv().await);
    }));
    tr.drive_until_idle();
    tr.advance_and_drive(Duration::from_millis(300));
    assert!(
        matches!(rogue_res.lock().unwrap().as_ref(), Some(Err(CoreError::Timeout))),
        "different peer key MUST NOT re-key existing NoiseDatagramLink"
    );
    assert_eq!(s_link.current_rx_sid(), first_sid);

    // 4. Legitimate original client (`client_kp`) immediately redials over the SAME underlying link!
    let c_slot2 = Arc::new(Mutex::new(None));
    let cs2 = Arc::clone(&c_slot2);
    let c3 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs2.lock().unwrap() = Some(c3.open_link(b"udp-peer").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link_2 = c_slot2
        .lock()
        .unwrap()
        .take()
        .expect("reconnecting client must succeed immediately without 120s lockout");

    // Exchange bidirectional encrypted data on the re-keyed link!
    c_link_2.try_send(PacketBuf::from_payload(b"session-2-c2s")).unwrap();
    tr.drive_until_idle();
    let got_c2s = s_rx_rogue.lock().unwrap().take().unwrap().unwrap();
    assert_eq!(got_c2s.payload(), b"session-2-c2s");

    s_link.try_send(PacketBuf::from_payload(b"session-2-s2c")).unwrap();
    let got_s2c = tr.spawner.try_block_on(c_link_2.recv()).unwrap().unwrap();
    assert_eq!(got_s2c.payload(), b"session-2-s2c");
}

/// Regression test for `ST-10`: dropping the initial `0x04` (`NOISE_LINK_REKEY`) datagram(s) on
/// a lossy channel must NOT blackhole traffic; rekey completes reliably via retransmission/resync.
#[test]
fn st10_noise_datagram_rekey_survives_dropped_rekey_packet_without_blackhole() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    let c_to_s = RawDgPipe::new();
    let s_to_c = RawDgPipe::new();
    let link_id = LinkId::allocate();
    let c_raw = RawDgLink {
        link_id,
        tx: Arc::clone(&c_to_s),
        rx: Arc::clone(&s_to_c),
    };
    let s_raw = RawDgLink {
        link_id,
        tx: Arc::clone(&s_to_c),
        rx: Arc::clone(&c_to_s),
    };
    let raw_l = QueueDgListener::new();
    raw_l.push_link(s_raw);

    let carrier = test_noise_dg_carrier(
        PersistentDgCarrier(c_raw),
        client_kp,
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = test_noise_dg_listener(
        Arc::clone(&raw_l),
        server_kp,
        PeerKeyPolicy::AllowAny,
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let c2 = carrier.clone();
    let l2 = listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.open_link(b"lossy-rekey").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();

    // Scenario A: Drop the first `0x04` rekey packet emitted by `rekey()`.
    c_to_s.drop_rekey_remaining.store(1, Ordering::Release);
    let new_sid = c_link.rekey().expect("rekey succeeds");
    assert_eq!(c_link.current_tx_sid(), new_sid);

    // Send data immediately -> rekey retries cleanly before data and server decrypts seamlessly!
    c_link
        .try_send(PacketBuf::from_payload(b"survived-dropped-rekey"))
        .unwrap();
    let got = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got.payload(), b"survived-dropped-rekey");
    assert_eq!(s_link.current_rx_sid(), new_sid);

    // Let client process the server's `REKEY_ACK` by sending a server->client datagram.
    s_link.try_send(PacketBuf::from_payload(b"ack-piggy")).unwrap();
    let got_c = tr.spawner.try_block_on(c_link.recv()).unwrap().unwrap();
    assert_eq!(got_c.payload(), b"ack-piggy");

    // Scenario B: Drop THREE consecutive `0x04` packets so all immediate retries vanish,
    // forcing server's `REKEY_KIND_RESYNC` prompt + retry_interval recovery!
    c_to_s.drop_rekey_remaining.store(3, Ordering::Release);
    let new_sid_2 = c_link.rekey().expect("second rekey");
    c_link.try_send(PacketBuf::from_payload(b"lost-under-burst")).unwrap();
    c_link.try_send(PacketBuf::from_payload(b"also-lost-burst")).unwrap();

    // Server polls recv (drops unknown-sid data, emits `REKEY_KIND_RESYNC`), client polls recv
    // (handles `REKEY_KIND_RESYNC` and retransmits `0x04(ROTATE)`!), then client sends fresh data!
    tr.clock.advance(Duration::from_millis(300));
    let s_rx_slot = Arc::new(Mutex::new(None));
    let s_rx_slot2 = Arc::clone(&s_rx_slot);
    let s_l = s_link.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *s_rx_slot2.lock().unwrap() = Some(s_l.recv().await.unwrap());
    }));
    tr.drive_until_idle();

    // Poll client recv to consume server's `REKEY_KIND_RESYNC` (which triggers retransmit).
    let mut c_recv_fut = Box::pin(c_link.recv());
    let w = Waker::noop();
    let mut cx = Context::from_waker(w);
    let _ = c_recv_fut.as_mut().poll(&mut cx);
    drop(c_recv_fut);

    c_link.try_send(PacketBuf::from_payload(b"recovered-after-resync")).unwrap();
    tr.drive_until_idle();

    let got2 = s_rx_slot.lock().unwrap().take().expect("server must recover after resync");
    assert_eq!(got2.payload(), b"recovered-after-resync");
    assert_eq!(s_link.current_rx_sid(), new_sid_2);
}

/// Regression test for `ST-11`: replaying a captured `NOISE_LINK_HS_INIT` (`0x01`) packet to
/// either `NoiseLinkStreamListener` or `NoiseLinkDatagramListener` must be rejected (never
/// enqueuing a second link/stream), while legitimate same-link UDP retransmission of `0x01`
/// still receives the cached `0x02` response.
#[test]
fn st11_noise_hs_init_replay_rejected_on_stream_and_datagram_while_same_link_retry_succeeds() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    // --- Part A: Datagram listener (same-link UDP retry works + cross-link replay rejected) ---
    let c_to_s_1 = RawDgPipe::new();
    let s_to_c_1 = RawDgPipe::new();
    // Drop the server's FIRST `0x02` response so the client MUST retransmit its exact same `0x01`!
    s_to_c_1.drop_hs_resp_remaining.store(1, Ordering::Release);
    let link_id_1 = LinkId::allocate();
    let c_raw_1 = RawDgLink {
        link_id: link_id_1,
        tx: Arc::clone(&c_to_s_1),
        rx: Arc::clone(&s_to_c_1),
    };
    let s_raw_1 = RawDgLink {
        link_id: link_id_1,
        tx: Arc::clone(&s_to_c_1),
        rx: Arc::clone(&c_to_s_1),
    };
    let raw_dg_l = QueueDgListener::new();
    raw_dg_l.push_link(s_raw_1);

    let dg_carrier = test_noise_dg_carrier(
        PersistentDgCarrier(c_raw_1),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig {
            retry_interval: Duration::from_millis(50),
            handshake_timeout: Duration::from_millis(500),
            ..NoiseLinkConfig::default()
        },
        tr.runtime.clone(),
    );
    let dg_listener = test_noise_dg_listener(
        Arc::clone(&raw_dg_l),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig {
            handshake_timeout: Duration::from_millis(300),
            ..NoiseLinkConfig::default()
        },
        tr.runtime.clone(),
    );

    let c_dg = Arc::new(Mutex::new(None));
    let s_dg = Arc::new(Mutex::new(None));
    let c_dg2 = Arc::clone(&c_dg);
    let s_dg2 = Arc::clone(&s_dg);
    let dgl2 = dg_listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *s_dg2.lock().unwrap() = Some(dgl2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *c_dg2.lock().unwrap() = Some(dg_carrier.open_link(b"udp-1").await.unwrap());
    }));
    // First attempt's `0x02` is dropped; advance past retry_interval -> server resends cached `0x02`!
    tr.drive_until_idle();
    let s_link_1 = s_dg.lock().unwrap().take().expect("server accepted initial link");
    // Spawn server poll_recv so it receives the client's same-link UDP retry of `0x01` and
    // resends cached `0x02`!
    let s_poll = s_link_1.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = s_poll.recv().await;
    }));
    tr.advance_and_drive(Duration::from_millis(100));
    let _c_link_1 = c_dg
        .lock()
        .unwrap()
        .take()
        .expect("same-link UDP retry of 0x01 MUST get cached 0x02 and succeed");

    // Now capture the exact 133-byte `0x01` wire packet and REPLAY it on a brand-new link!
    let captured_dg_init = c_to_s_1
        .captured_hs_init
        .lock()
        .unwrap()
        .clone()
        .expect("captured 0x01");
    let c_to_s_replay = RawDgPipe::new();
    let s_to_c_replay = RawDgPipe::new();
    let s_raw_replay = RawDgLink {
        link_id: LinkId::allocate(),
        tx: Arc::clone(&s_to_c_replay),
        rx: Arc::clone(&c_to_s_replay),
    };
    raw_dg_l.push_link(s_raw_replay);
    c_to_s_replay.push(PacketBuf::from_payload(&captured_dg_init));

    let replayed_accepted = Arc::new(AtomicBool::new(false));
    let replayed_accepted2 = Arc::clone(&replayed_accepted);
    let dgl3 = dg_listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        if dgl3.accept_link().await.is_ok() {
            replayed_accepted2.store(true, Ordering::Release);
        }
    }));
    tr.advance_and_drive(Duration::from_millis(400));
    assert!(
        !replayed_accepted.load(Ordering::Acquire),
        "NoiseLinkDatagramListener MUST reject replayed 0x01 handshake packet"
    );
    assert!(
        s_to_c_replay.q.lock().unwrap().is_empty(),
        "listener must not emit 0x02 response to a replayed 0x01"
    );

    // --- Part B: Stream listener (replay of captured 133-byte `0x01` rejected) ---
    struct CaptureWrite {
        inner: PipeWrite,
        captured: Arc<Mutex<Vec<u8>>>,
    }
    impl StreamWrite for CaptureWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    let mut c = self.captured.lock().unwrap();
                    if c.len() < 133 {
                        let take = (133 - c.len()).min(n);
                        c.extend_from_slice(&buf[..take]);
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    struct CaptureStream {
        caps: ChannelCaps,
        read: PipeRead,
        write: CaptureWrite,
    }
    impl IntoStreamHalves for CaptureStream {
        type Read = PipeRead;
        type Write = CaptureWrite;
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }
        fn source_tag(&self) -> [u8; 16] {
            [1; 16]
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }
    struct StreamAcceptQ {
        items: VecDeque<PipeStream>,
        waker: Option<Waker>,
    }
    #[derive(Clone)]
    struct CapStreamCarrier {
        q: Arc<Mutex<StreamAcceptQ>>,
        captured: Arc<Mutex<Vec<u8>>>,
    }
    struct CapStreamListener {
        q: Arc<Mutex<StreamAcceptQ>>,
    }
    impl StreamCarrier for CapStreamCarrier {
        type Stream = CaptureStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (c, s) =
                ByteRingPipe::with_config(16_384, self.caps(), self.caps(), [1; 16], [2; 16]);
            let (c_rd, c_wr) = c.into_halves();
            let w = {
                let mut q = self.q.lock().unwrap();
                q.items.push_back(s);
                q.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            Ok(CaptureStream {
                caps: self.caps(),
                read: c_rd,
                write: CaptureWrite {
                    inner: c_wr,
                    captured: Arc::clone(&self.captured),
                },
            })
        }
    }
    impl StreamListener for CapStreamListener {
        type Stream = PipeStream;
        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            poll_fn(|cx| {
                let mut q = self.q.lock().unwrap();
                if let Some(s) = q.items.pop_front() {
                    return Poll::Ready(Ok(s));
                }
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    let sq = Arc::new(Mutex::new(StreamAcceptQ {
        items: VecDeque::new(),
        waker: None,
    }));
    let captured_st = Arc::new(Mutex::new(Vec::new()));
    let st_carrier = test_noise_st_carrier(
        CapStreamCarrier {
            q: Arc::clone(&sq),
            captured: Arc::clone(&captured_st),
        },
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let st_listener = test_noise_st_listener(
        CapStreamListener { q: Arc::clone(&sq) },
        server_kp,
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig {
            handshake_timeout: Duration::from_millis(300),
            ..NoiseLinkConfig::default()
        },
        tr.runtime.clone(),
    );

    let s1 = Arc::new(Mutex::new(None));
    let c1 = Arc::new(Mutex::new(None));
    let s1_c = Arc::clone(&s1);
    let c1_c = Arc::clone(&c1);
    let stl2 = st_listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *s1_c.lock().unwrap() = Some(stl2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *c1_c.lock().unwrap() = Some(st_carrier.dial_stream(b"st-1").await.unwrap());
    }));
    tr.drive_until_idle();
    assert!(s1.lock().unwrap().is_some());
    assert!(c1.lock().unwrap().is_some());

    let captured_init = captured_st.lock().unwrap().clone();
    assert_eq!(captured_init.len(), 133);

    // Replay the captured 133-byte `0x01` on a brand-new raw stream!
    let (raw_c_replay, raw_s_replay) = ByteRingPipe::with_config(
        16_384,
        ChannelCaps::fixed(16_384, true),
        ChannelCaps::fixed(16_384, true),
        [3; 16],
        [4; 16],
    );
    {
        let w = {
            let mut q = sq.lock().unwrap();
            q.items.push_back(raw_s_replay);
            q.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }
    let st_replayed_accepted = Arc::new(AtomicBool::new(false));
    let st_replayed_accepted2 = Arc::clone(&st_replayed_accepted);
    let stl3 = st_listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        if stl3.accept().await.is_ok() {
            st_replayed_accepted2.store(true, Ordering::Release);
        }
    }));

    let (mut replay_rd, mut replay_wr) = raw_c_replay.into_halves();
    let replay_eof = Arc::new(AtomicBool::new(false));
    let replay_eof2 = Arc::clone(&replay_eof);
    tr.runtime.spawner.spawn(Box::pin(async move {
        replay_wr.write_all(&captured_init).await.unwrap();
        replay_wr.flush().await.unwrap();
        let mut resp = [0u8; 69];
        // Server must close stream without sending 0x02!
        let r = replay_rd.read(&mut resp).await;
        assert!(matches!(r, Ok(0) | Err(_)));
        replay_eof2.store(true, Ordering::Release);
    }));
    tr.advance_and_drive(Duration::from_millis(400));
    assert!(replay_eof.load(Ordering::Acquire));
    assert!(
        !st_replayed_accepted.load(Ordering::Acquire),
        "NoiseLinkStreamListener MUST reject replayed 0x01 handshake"
    );
}

/// Regression test for `ST-12` (`NoiseStream`): one-shot retryable underlay errors
/// (`CarrierFailure { transient: true }`) on read/write/flush MUST NOT permanently poison
/// `NoiseStreamRead` or `NoiseStreamWrite`.
#[test]
fn st12_noise_stream_does_not_poison_on_retryable_errors() {
    struct GlitchRead {
        inner: PipeRead,
        fail_once: Arc<AtomicBool>,
    }
    impl StreamRead for GlitchRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, CoreError>> {
            if self.fail_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient noise read error".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    struct GlitchWrite {
        inner: PipeWrite,
        fail_write_once: Arc<AtomicBool>,
        fail_flush_once: Arc<AtomicBool>,
    }
    impl StreamWrite for GlitchWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            if self.fail_write_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient noise write error".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            if self.fail_flush_once.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Err(CoreError::CarrierFailure {
                    message: "transient noise flush error".to_owned(),
                    transient: true,
                }));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct GlitchStream {
        caps: ChannelCaps,
        read: GlitchRead,
        write: GlitchWrite,
    }
    impl IntoStreamHalves for GlitchStream {
        type Read = GlitchRead;
        type Write = GlitchWrite;
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }
        fn source_tag(&self) -> [u8; 16] {
            [1; 16]
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }

    struct GlitchQueue {
        items: VecDeque<PipeStream>,
        waker: Option<Waker>,
    }
    struct GlitchCarrier {
        q: Arc<Mutex<GlitchQueue>>,
        fail_read: Arc<AtomicBool>,
        fail_write: Arc<AtomicBool>,
        fail_flush: Arc<AtomicBool>,
    }
    struct GlitchListener {
        q: Arc<Mutex<GlitchQueue>>,
    }
    impl StreamCarrier for GlitchCarrier {
        type Stream = GlitchStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (c, s) =
                ByteRingPipe::with_config(64 * 1024, self.caps(), self.caps(), [1; 16], [2; 16]);
            let (c_rd, c_wr) = c.into_halves();
            let w = {
                let mut q = self.q.lock().unwrap();
                q.items.push_back(s);
                q.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            Ok(GlitchStream {
                caps: self.caps(),
                read: GlitchRead {
                    inner: c_rd,
                    fail_once: Arc::clone(&self.fail_read),
                },
                write: GlitchWrite {
                    inner: c_wr,
                    fail_write_once: Arc::clone(&self.fail_write),
                    fail_flush_once: Arc::clone(&self.fail_flush),
                },
            })
        }
    }
    impl StreamListener for GlitchListener {
        type Stream = PipeStream;
        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            poll_fn(|cx| {
                let mut q = self.q.lock().unwrap();
                if let Some(s) = q.items.pop_front() {
                    return Poll::Ready(Ok(s));
                }
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();
    let fail_read = Arc::new(AtomicBool::new(false));
    let fail_write = Arc::new(AtomicBool::new(false));
    let fail_flush = Arc::new(AtomicBool::new(false));
    let q = Arc::new(Mutex::new(GlitchQueue {
        items: VecDeque::new(),
        waker: None,
    }));

    let carrier = test_noise_st_carrier(
        GlitchCarrier {
            q: Arc::clone(&q),
            fail_read: Arc::clone(&fail_read),
            fail_write: Arc::clone(&fail_write),
            fail_flush: Arc::clone(&fail_flush),
        },
        client_kp,
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let listener = test_noise_st_listener(
        GlitchListener { q },
        server_kp,
        PeerKeyPolicy::AllowAny,
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(carrier.dial_stream(b"glitch").await.unwrap());
    }));
    tr.drive_until_idle();

    let (mut c_rd, mut c_wr) = c_slot.lock().unwrap().take().unwrap().into_halves();
    let (mut s_rd, mut s_wr) = s_slot.lock().unwrap().take().unwrap().into_halves();

    // 1. Inject one-shot transient write error during `write_all` + one-shot transient flush error.
    fail_write.store(true, Ordering::Release);
    fail_flush.store(true, Ordering::Release);
    tr.spawner
        .try_block_on(async {
            // `write_all` seals the record; opportunistic drain hits transient write error without
            // poisoning `NoiseStreamWrite`; next `flush()` hits transient flush error and retries!
            c_wr.write_all(b"noise-retry-write").await.unwrap();
            let err = c_wr.flush().await.unwrap_err();
            assert!(err.is_retryable());
            c_wr.flush().await.unwrap();

            let mut buf = [0u8; 32];
            let n = s_rd.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"noise-retry-write");
        })
        .unwrap();

    // 2. Inject one-shot transient read error -> retry must decrypt exact payload cleanly!
    tr.spawner
        .try_block_on(async {
            s_wr.write_all(b"noise-retry-read").await.unwrap();
            s_wr.flush().await.unwrap();

            fail_read.store(true, Ordering::Release);
            let mut buf = [0u8; 32];
            let err = c_rd.read(&mut buf).await.unwrap_err();
            assert!(err.is_retryable());
            let n = c_rd.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"noise-retry-read");
        })
        .unwrap();
}


#[test]
fn noise_datagram_and_stream_ext_pad_handshake_rekey_rollback_and_dos() {
    use core::pin::Pin;
    use core::task::Waker;
    use confluence_core::channel::{PadPolicy, StreamWrite};
    use confluence_core::constants::STREAM_CHUNK;
    use confluence_std_transport::noise::NOISE_LINK_REKEY;
    use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
    use confluence_std_util::pad::FixedPadPolicy;
    use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};

    // =========================================================================
    // Part 1: Noise Datagram `EXT_PAD` (HS_INIT, HS_RESP, DATA, KEEPALIVE, REKEY,
    //         MTU clamp, in-place + large-pad TrySendError rollback, DoS drop).
    // =========================================================================
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();
    let wrong_kp = LinkKeypair::generate();

    let (mem_c, mem_l, _mtu_tx) = memory_datagram_channel(1400);
    let insp_c = Arc::new(InspectCarrier::new(mem_c));
    let insp_l = Arc::new(InspectListener::new(mem_l));

    let pad_64: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(64));
    let pad_48: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(48));
    let carrier = test_noise_dg_carrier(
        Arc::clone(&insp_c),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(Arc::clone(&pad_64)));
    let listener = test_noise_dg_listener(
        Arc::clone(&insp_l),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(Arc::clone(&pad_48)));

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let lc = listener.clone();
    let cc = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(lc.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(cc.open_link(b"noise-pad-peer").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();

    let c_state = insp_c.last_state();
    let s_state = insp_l.last_state();

    // 1. Verify HS_INIT and HS_RESP are wrapped with single-level `EXT_PAD (0xFE)` + zero-fill.
    //    `FixedPadPolicy::uniform(N)` targets N B total overhead => `pad_len = N - 3`.
    let pad_c_body = 64 - EXT_PAD_HEADER_LEN;
    let pad_s_body = 48 - EXT_PAD_HEADER_LEN;
    let hs_init_wire = c_state.lock().unwrap().sent_wire[0].clone();
    assert_eq!(hs_init_wire[0], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([hs_init_wire[1], hs_init_wire[2]]) as usize,
        pad_c_body
    );
    assert_eq!(hs_init_wire[EXT_PAD_HEADER_LEN], NOISE_LINK_HS_INIT);
    assert!(
        hs_init_wire[hs_init_wire.len() - pad_c_body..]
            .iter()
            .all(|&b| b == 0)
    );

    let hs_resp_wire = s_state.lock().unwrap().sent_wire[0].clone();
    assert_eq!(hs_resp_wire[0], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([hs_resp_wire[1], hs_resp_wire[2]]) as usize,
        pad_s_body
    );
    assert_eq!(hs_resp_wire[EXT_PAD_HEADER_LEN], NOISE_LINK_HS_RESP);
    assert!(
        hs_resp_wire[hs_resp_wire.len() - pad_s_body..]
            .iter()
            .all(|&b| b == 0)
    );

    // 2. Verify `NoiseOpeningPredicate` accepts single-level padded HS_INIT & rejects nested/oversized!
    let pred_good = NoiseOpeningPredicate::new(server_kp.public_key());
    let pred_wrong = NoiseOpeningPredicate::new(wrong_kp.public_key());
    assert!(pred_good.matches(&hs_init_wire));
    assert!(!pred_wrong.matches(&hs_init_wire));

    let mut nested_hs = vec![EXT_PAD_OPCODE, 0x00, 0x04];
    nested_hs.extend_from_slice(&hs_init_wire);
    nested_hs.extend_from_slice(&[0u8; 4]);
    assert!(!pred_good.matches(&nested_hs));

    let too_big = (MAX_EXT_PAD_LEN + 1) as u16;
    let mut big_hs = vec![EXT_PAD_OPCODE];
    big_hs.extend_from_slice(&too_big.to_be_bytes());
    big_hs.extend_from_slice(&hs_init_wire[EXT_PAD_HEADER_LEN..hs_init_wire.len() - pad_c_body]);
    big_hs.resize(big_hs.len() + MAX_EXT_PAD_LEN + 1, 0);
    assert!(!pred_good.matches(&big_hs));

    // 3. Large-pad fallback rollback (`pad_len = 61 > default tailroom`):
    //    exact payload/headroom/tailroom restored & retry consumes fresh seq = seq1 + 1.
    let orig = b"noise-extpad-large-fallback-rollback";
    let pkt = PacketBuf::from_payload(orig);
    let h0 = pkt.headroom();
    let t0 = pkt.tailroom();
    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::WouldBlock);
    let err = c_link.try_send(pkt).unwrap_err();
    assert_eq!(err.error, CoreError::WouldBlock);
    assert_eq!(err.packet.payload(), orig);
    assert_eq!(err.packet.headroom(), h0);
    assert_eq!(err.packet.tailroom(), t0);

    let failed_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert_eq!(failed_wire[0], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([failed_wire[1], failed_wire[2]]) as usize,
        pad_c_body
    );
    assert_eq!(failed_wire[EXT_PAD_HEADER_LEN], NOISE_LINK_DATA);
    let seq1 = u64::from_be_bytes(
        failed_wire[EXT_PAD_HEADER_LEN + 5..EXT_PAD_HEADER_LEN + 13]
            .try_into()
            .unwrap(),
    );

    c_link.try_send(err.packet).expect("retry must succeed");
    let ok_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert_eq!(ok_wire[0], EXT_PAD_OPCODE);
    let seq2 = u64::from_be_bytes(
        ok_wire[EXT_PAD_HEADER_LEN + 5..EXT_PAD_HEADER_LEN + 13]
            .try_into()
            .unwrap(),
    );
    assert_eq!(seq2, seq1 + 1, "retry must advance nonce seq");
    assert_eq!(
        tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap().payload(),
        orig
    );

    // 4. In-place fast-path rollback (`pad_len = 8` fits comfortably inside `PacketBuf` tailroom):
    let (mem_c2, mem_l2, _) = memory_datagram_channel(1400);
    let insp_c2 = Arc::new(InspectCarrier::new(mem_c2));
    let insp_l2 = Arc::new(InspectListener::new(mem_l2));
    let pad_8: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(8));
    let c_fast = test_noise_dg_carrier(
        Arc::clone(&insp_c2),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(pad_8));
    // Asymmetric compat: padded client <-> unpadded server!
    let l_fast = test_noise_dg_listener(
        Arc::clone(&insp_l2),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let cf_slot = Arc::new(Mutex::new(None));
    let sf_slot = Arc::new(Mutex::new(None));
    let cfs = Arc::clone(&cf_slot);
    let sfs = Arc::clone(&sf_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *sfs.lock().unwrap() = Some(l_fast.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cfs.lock().unwrap() = Some(c_fast.open_link(b"fast-path").await.unwrap());
    }));
    tr.drive_until_idle();
    let cf_link = cf_slot.lock().unwrap().take().unwrap();
    let sf_link = sf_slot.lock().unwrap().take().unwrap();
    let cf_state = insp_c2.last_state();

    let mut pkt_fast = PacketBuf::with_capacity(64);
    pkt_fast.extend_tail(b"inplace-extpad").unwrap();
    let fh = pkt_fast.headroom();
    let ft = pkt_fast.tailroom();
    assert!(ft >= 16 + 8);
    cf_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::WouldBlock);
    let ferr = cf_link.try_send(pkt_fast).unwrap_err();
    assert_eq!(ferr.error, CoreError::WouldBlock);
    assert_eq!(ferr.packet.payload(), b"inplace-extpad");
    assert_eq!(ferr.packet.headroom(), fh);
    assert_eq!(ferr.packet.tailroom(), ft);
    cf_link.try_send(ferr.packet).unwrap();
    assert_eq!(
        tr.spawner.try_block_on(sf_link.recv()).unwrap().unwrap().payload(),
        b"inplace-extpad"
    );

    // 5. MTU clamping near link MTU (`1400`): wire packet MUST never exceed `1400 B`!
    let near_mtu = vec![0x55u8; 1400 - usize::from(NOISE_LINK_DATAGRAM_OVERHEAD) - 10];
    c_link.try_send(PacketBuf::from_payload(&near_mtu)).unwrap();
    let clamped_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert!(
        clamped_wire.len() <= 1400,
        "EXT_PAD MUST clamp strictly to inner MTU (got {})",
        clamped_wire.len()
    );
    assert_eq!(clamped_wire[0], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([clamped_wire[1], clamped_wire[2]]),
        7,
        "10 B remaining minus 3 B EXT_PAD header leaves 7 B clamped pad"
    );
    assert_eq!(
        tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap().payload(),
        near_mtu.as_slice()
    );

    // 6. Keepalive & `rekey()` emit padded `NOISE_LINK_REKEY (0x04)` frames and rotate cleanly!
    c_link.send_keepalive().unwrap();
    let ka_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert_eq!(ka_wire[0], EXT_PAD_OPCODE);
    assert_eq!(ka_wire[EXT_PAD_HEADER_LEN], NOISE_LINK_REKEY);

    let new_sid = c_link.rekey().unwrap();
    let rk_wire = c_state.lock().unwrap().sent_wire.last().unwrap().clone();
    assert_eq!(rk_wire[0], EXT_PAD_OPCODE);
    assert_eq!(rk_wire[EXT_PAD_HEADER_LEN], NOISE_LINK_REKEY);

    // 7. Datagram ingress DoS rejection: nested `0xFE(0xFE(...))` and oversized `pad_len = 2049`
    //    are silently dropped without disturbing subsequent valid post-rekey packets!
    let mut nested_rx = vec![EXT_PAD_OPCODE, 0x00, 0x02];
    nested_rx.extend_from_slice(&ok_wire);
    nested_rx.extend_from_slice(&[0u8; 2]);
    let mut big_rx = vec![EXT_PAD_OPCODE];
    big_rx.extend_from_slice(&too_big.to_be_bytes());
    big_rx.resize(big_rx.len() + 32, 0);
    {
        let mut st = s_state.lock().unwrap();
        st.injected_rx.push_back(PacketBuf::from_payload(&nested_rx));
        st.injected_rx.push_back(PacketBuf::from_payload(&big_rx));
    }
    c_link
        .try_send(PacketBuf::from_payload(b"survives-dos-and-rekey"))
        .unwrap();
    let survived = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(survived.payload(), b"survives-dos-and-rekey");
    assert_eq!(s_link.current_rx_sid(), new_sid);

    // =========================================================================
    // Part 2: Noise Stream `EXT_PAD` (HS_INIT, keepalive, data, 1-byte reads,
    //         and consecutive / oversized `EXT_PAD` -> `CoreError::Malformed`).
    // =========================================================================
    struct CapStreamWrite {
        inner: PipeWrite,
        wire: Arc<Mutex<Vec<u8>>>,
    }
    impl StreamWrite for CapStreamWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    if n > 0 {
                        self.wire.lock().unwrap().extend_from_slice(&buf[..n]);
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    struct CapStream {
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: PipeRead,
        write: CapStreamWrite,
    }
    impl IntoStreamHalves for CapStream {
        type Read = PipeRead;
        type Write = CapStreamWrite;
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }
        fn source_tag(&self) -> [u8; 16] {
            self.source_tag
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }
    struct StreamQ {
        items: VecDeque<PipeStream>,
        waker: Option<Waker>,
    }
    type WireLog = Arc<Mutex<Vec<u8>>>;

    #[derive(Clone)]
    struct CapStreamCarrier {
        q: Arc<Mutex<StreamQ>>,
        wires: Arc<Mutex<Vec<WireLog>>>,
    }
    struct CapStreamListener {
        q: Arc<Mutex<StreamQ>>,
    }
    impl StreamCarrier for CapStreamCarrier {
        type Stream = CapStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(STREAM_CHUNK as u16, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (a, b) = ByteRingPipe::with_config(
                65_536,
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                [0x33; 16],
                [0x33; 16],
            );
            let wire = Arc::new(Mutex::new(Vec::new()));
            self.wires.lock().unwrap().push(Arc::clone(&wire));
            let w = {
                let mut st = self.q.lock().unwrap();
                st.items.push_back(b);
                st.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            let caps = a.caps();
            let source_tag = a.source_tag();
            let (read, write) = a.into_halves();
            Ok(CapStream {
                caps,
                source_tag,
                read,
                write: CapStreamWrite { inner: write, wire },
            })
        }
    }
    impl StreamListener for CapStreamListener {
        type Stream = PipeStream;
        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            poll_fn(|cx| {
                let mut st = self.q.lock().unwrap();
                if let Some(item) = st.items.pop_front() {
                    return Poll::Ready(Ok(item));
                }
                st.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    let tr_s = TestRuntime::new();
    let sq = Arc::new(Mutex::new(StreamQ {
        items: VecDeque::new(),
        waker: None,
    }));
    let sc_raw = CapStreamCarrier {
        q: Arc::clone(&sq),
        wires: Arc::new(Mutex::new(Vec::new())),
    };
    let sl_raw = CapStreamListener { q: Arc::clone(&sq) };

    let st_carrier = test_noise_st_carrier(
        sc_raw.clone(),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr_s.runtime.clone(),
    )
    .with_ext_pad_policy(Some(Arc::clone(&pad_48)));
    // Asymmetric compat: padded client <-> unpadded server.
    let st_listener = test_noise_st_listener(
        sl_raw,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr_s.runtime.clone(),
    );

    let sc_slot = Arc::new(Mutex::new(None));
    let ss_slot = Arc::new(Mutex::new(None));
    let sc2 = Arc::clone(&sc_slot);
    let ss2 = Arc::clone(&ss_slot);
    let stl2 = st_listener.clone();
    let stc2 = st_carrier.clone();
    tr_s.runtime.spawner.spawn(Box::pin(async move {
        *ss2.lock().unwrap() = Some(stl2.accept().await.unwrap());
    }));
    tr_s.runtime.spawner.spawn(Box::pin(async move {
        *sc2.lock().unwrap() = Some(stc2.dial_stream(b"ns-pad").await.unwrap());
    }));
    tr_s.drive_until_idle();

    let c_st = sc_slot.lock().unwrap().take().unwrap();
    let s_st = ss_slot.lock().unwrap().take().unwrap();
    let (mut _c_rd, mut c_wr) = c_st.into_halves();
    let (mut s_rd, mut _s_wr) = s_st.into_halves();

    let msg = b"noise-stream-extpad-1byte-reads";
    let res = tr_s.spawner.try_block_on(async {
        c_wr.send_keepalive().await?;
        c_wr.write_all(msg).await?;
        c_wr.flush().await?;
        c_wr.shutdown().await?;

        // Read 1 byte at a time to stress the `NoiseStreamRead` EXT_PAD state machine!
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = s_rd.read(&mut b).await?;
            if n == 0 {
                break;
            }
            out.push(b[0]);
        }
        assert_eq!(out, msg);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));

    // Walk captured client->server wire: HS_INIT(133) + EXT_PAD(45), keepalive(18) + EXT_PAD(45),
    // data(2 + msg.len() + 16) + EXT_PAD(45)!
    let st_pad_body = 48 - EXT_PAD_HEADER_LEN;
    let wire = sc_raw.wires.lock().unwrap()[0].lock().unwrap().clone();
    let mut pos = 0usize;
    // Frame 1: HS_INIT (133 B) + EXT_PAD (3 + 45 B)
    assert_eq!(wire[pos], NOISE_LINK_HS_INIT);
    pos += 133;
    assert_eq!(wire[pos], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize,
        st_pad_body
    );
    assert!(wire[pos + 3..pos + 3 + st_pad_body].iter().all(|&b| b == 0));
    pos += 3 + st_pad_body;
    // Frame 2: Keepalive record (len=0 => 2 + 16 B) + EXT_PAD (3 + 45 B)
    assert_eq!(u16::from_be_bytes([wire[pos], wire[pos + 1]]), 0);
    pos += 2 + 16;
    assert_eq!(wire[pos], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize,
        st_pad_body
    );
    assert!(wire[pos + 3..pos + 3 + st_pad_body].iter().all(|&b| b == 0));
    pos += 3 + st_pad_body;
    // Frame 3: Data record (len=msg.len() => 2 + msg.len() + 16 B) + EXT_PAD (3 + 45 B)
    assert_eq!(
        u16::from_be_bytes([wire[pos], wire[pos + 1]]) as usize,
        msg.len()
    );
    pos += 2 + msg.len() + 16;
    assert_eq!(wire[pos], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize,
        st_pad_body
    );
    assert!(wire[pos + 3..pos + 3 + st_pad_body].iter().all(|&b| b == 0));
    pos += 3 + st_pad_body;
    assert_eq!(pos, wire.len());

    // Stream DoS rejection: inject raw bytes directly onto the underlying server `PipeRead`
    // after a valid Noise handshake via a tee'd `PipeWrite` (consecutive `0xFE` & oversized `0xFE`).
    struct TeeWrite {
        inner: PipeWrite,
        hijack: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl StreamWrite for TeeWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            let raw_opt = self.hijack.lock().unwrap().take();
            if let Some(raw) = raw_opt {
                // Replace the caller's write with raw malicious bytes!
                let _ = Pin::new(&mut self.inner).poll_write(cx, &raw);
                return Poll::Ready(Ok(buf.len()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    struct TeeStream {
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: PipeRead,
        write: TeeWrite,
    }
    impl IntoStreamHalves for TeeStream {
        type Read = PipeRead;
        type Write = TeeWrite;
        fn caps(&self) -> ChannelCaps {
            self.caps.clone()
        }
        fn source_tag(&self) -> [u8; 16] {
            self.source_tag
        }
        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }
    #[derive(Clone)]
    struct TeeCarrier {
        q: Arc<Mutex<StreamQ>>,
        hijack: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl StreamCarrier for TeeCarrier {
        type Stream = TeeStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(STREAM_CHUNK as u16, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (a, b) = ByteRingPipe::with_config(
                65_536,
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                [0x44; 16],
                [0x44; 16],
            );
            let w = {
                let mut st = self.q.lock().unwrap();
                st.items.push_back(b);
                st.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            let caps = a.caps();
            let source_tag = a.source_tag();
            let (read, write) = a.into_halves();
            Ok(TeeStream {
                caps,
                source_tag,
                read,
                write: TeeWrite {
                    inner: write,
                    hijack: Arc::clone(&self.hijack),
                },
            })
        }
    }

    for malicious_payload in [
        // Case A: 2 consecutive EXT_PAD frames right after handshake!
        vec![
            EXT_PAD_OPCODE,
            0x00,
            0x04,
            0,
            0,
            0,
            0,
            EXT_PAD_OPCODE,
            0x00,
            0x04,
            0,
            0,
            0,
            0,
        ],
        // Case B: oversized EXT_PAD (pad_len = 2049)!
        vec![EXT_PAD_OPCODE, 0x08, 0x01],
    ] {
        let tr_d = TestRuntime::new();
        let dq = Arc::new(Mutex::new(StreamQ {
            items: VecDeque::new(),
            waker: None,
        }));
        let hijack = Arc::new(Mutex::new(None));
        let tc = TeeCarrier {
            q: Arc::clone(&dq),
            hijack: Arc::clone(&hijack),
        };
        let tl = CapStreamListener { q: Arc::clone(&dq) };
        let nc = test_noise_st_carrier(
            tc,
            client_kp.clone(),
            server_kp.public_key(),
            NoiseLinkConfig::default(),
            tr_d.runtime.clone(),
        );
        let nl = test_noise_st_listener(
            tl,
            server_kp.clone(),
            PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
            NoiseLinkConfig::default(),
            tr_d.runtime.clone(),
        );

        let cslot = Arc::new(Mutex::new(None));
        let sslot = Arc::new(Mutex::new(None));
        let cs2 = Arc::clone(&cslot);
        let ss2 = Arc::clone(&sslot);
        tr_d.runtime.spawner.spawn(Box::pin(async move {
            *ss2.lock().unwrap() = Some(nl.accept().await.unwrap());
        }));
        tr_d.runtime.spawner.spawn(Box::pin(async move {
            *cs2.lock().unwrap() = Some(nc.dial_stream(b"dos").await.unwrap());
        }));
        tr_d.drive_until_idle();

        let (_, mut cw) = cslot.lock().unwrap().take().unwrap().into_halves();
        let (mut sr, _) = sslot.lock().unwrap().take().unwrap().into_halves();
        *hijack.lock().unwrap() = Some(malicious_payload);
        tr_d.spawner
            .try_block_on(async {
                cw.write_all(b"x").await.unwrap();
                cw.flush().await.unwrap();
            })
            .unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            tr_d.spawner.try_block_on(sr.read(&mut buf)).unwrap(),
            Err(CoreError::Malformed),
            "malicious NoiseStream EXT_PAD must fail with CoreError::Malformed"
        );
    }
}

#[test]
fn noise_datagram_ext_pad_mtu_shrink_peel_retry_and_rekey_lock_freedom() {
    use confluence_core::channel::{PadFrameKind, PadPolicy};
    use confluence_std_transport::noise::NoiseDatagramLink;
    use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE};
    use confluence_std_util::pad::FixedPadPolicy;

    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    // -------------------------------------------------------------------------
    // 1. Concurrent MTU shrink (`MtuTooSmall`) peel-and-retry on alloc path:
    //    `unpadded_noise_len <= bound` retries unpadded ciphertext ONCE with
    //    the exact same `seq` & ciphertext (zero nonce reuse).
    // -------------------------------------------------------------------------
    let (mem_c, mem_l, _) = memory_datagram_channel(1400);
    let insp_c = Arc::new(InspectCarrier::new(mem_c));
    let insp_l = Arc::new(InspectListener::new(mem_l));
    let carrier = test_noise_dg_carrier(
        Arc::clone(&insp_c),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(64))));
    let listener = test_noise_dg_listener(
        Arc::clone(&insp_l),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(listener.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(carrier.open_link(b"peel-alloc").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();
    let c_state = insp_c.last_state();

    let msg_alloc = b"peel-retry-alloc";
    let unpadded_len = msg_alloc.len() + usize::from(NOISE_LINK_DATAGRAM_OVERHEAD); // 16 + 29 = 45 B
    let before = c_state.lock().unwrap().sent_wire.len();
    // Simulate concurrent shrink to 80 B: padded (45 + 64 = 109 B) fails, unpadded (45 B) fits!
    c_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::MtuTooSmall(80));
    c_link
        .try_send(PacketBuf::from_payload(msg_alloc))
        .expect("alloc path must peel 0xFE and succeed on unpadded retry");

    let wires = c_state.lock().unwrap().sent_wire[before..].to_vec();
    assert_eq!(wires.len(), 2, "must emit padded attempt + unpadded retry");
    assert_eq!(wires[0][0], EXT_PAD_OPCODE);
    assert_eq!(wires[1][0], NOISE_LINK_DATA);
    assert_eq!(wires[1].len(), unpadded_len);
    // Exact same sealed ciphertext & seq (zero nonce reuse)!
    assert_eq!(
        &wires[0][EXT_PAD_HEADER_LEN..EXT_PAD_HEADER_LEN + unpadded_len],
        wires[1].as_slice()
    );
    assert_eq!(
        tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap().payload(),
        msg_alloc
    );

    // -------------------------------------------------------------------------
    // 2. Concurrent MTU shrink peel-and-retry on IN-PLACE fast path + true
    //    oversize rollback (`bound < unpadded_noise_len`).
    // -------------------------------------------------------------------------
    let (mem_c2, mem_l2, _) = memory_datagram_channel(1400);
    let insp_c2 = Arc::new(InspectCarrier::new(mem_c2));
    let insp_l2 = Arc::new(InspectListener::new(mem_l2));
    let carrier2 = test_noise_dg_carrier(
        Arc::clone(&insp_c2),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(8))));
    let listener2 = test_noise_dg_listener(
        Arc::clone(&insp_l2),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c2_slot = Arc::new(Mutex::new(None));
    let s2_slot = Arc::new(Mutex::new(None));
    let cs2 = Arc::clone(&c2_slot);
    let ss2 = Arc::clone(&s2_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss2.lock().unwrap() = Some(listener2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs2.lock().unwrap() = Some(carrier2.open_link(b"peel-inplace").await.unwrap());
    }));
    tr.drive_until_idle();

    let c2_link = c2_slot.lock().unwrap().take().unwrap();
    let s2_link = s2_slot.lock().unwrap().take().unwrap();
    let c2_state = insp_c2.last_state();

    let msg_inplace = b"peel-retry-inplace";
    let unpadded_inplace = msg_inplace.len() + usize::from(NOISE_LINK_DATAGRAM_OVERHEAD); // 18 + 29 = 47 B
    let mut pkt_in = PacketBuf::with_capacity(64);
    pkt_in.extend_tail(msg_inplace).unwrap();
    assert!(pkt_in.tailroom() >= 16 + 8);
    let before2 = c2_state.lock().unwrap().sent_wire.len();
    // Padded (47 + 8 = 55 B) > 50, unpadded (47 B) <= 50!
    c2_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::MtuTooSmall(50));
    c2_link
        .try_send(pkt_in)
        .expect("in-place fast path must peel 0xFE and succeed on unpadded retry");

    let wires2 = c2_state.lock().unwrap().sent_wire[before2..].to_vec();
    assert_eq!(wires2.len(), 2);
    assert_eq!(wires2[0][0], EXT_PAD_OPCODE);
    assert_eq!(wires2[1][0], NOISE_LINK_DATA);
    assert_eq!(wires2[1].len(), unpadded_inplace);
    assert_eq!(
        &wires2[0][EXT_PAD_HEADER_LEN..EXT_PAD_HEADER_LEN + unpadded_inplace],
        wires2[1].as_slice()
    );
    assert_eq!(
        tr.spawner.try_block_on(s2_link.recv()).unwrap().unwrap().payload(),
        msg_inplace
    );

    // True oversize (`bound = 40 < unpadded 47 B`): NO retry, exact rollback, mapped MtuTooSmall(11)!
    let mut pkt_over = PacketBuf::with_capacity(64);
    pkt_over.extend_tail(msg_inplace).unwrap();
    let h0 = pkt_over.headroom();
    let t0 = pkt_over.tailroom();
    let before3 = c2_state.lock().unwrap().sent_wire.len();
    c2_state
        .lock()
        .unwrap()
        .fail_next
        .push_back(CoreError::MtuTooSmall(40));
    let err = c2_link.try_send(pkt_over).unwrap_err();
    assert_eq!(
        err.error,
        CoreError::MtuTooSmall(40 - NOISE_LINK_DATAGRAM_OVERHEAD)
    );
    assert_eq!(err.packet.payload(), msg_inplace);
    assert_eq!(err.packet.headroom(), h0);
    assert_eq!(err.packet.tailroom(), t0);
    assert_eq!(
        c2_state.lock().unwrap().sent_wire.len() - before3,
        1,
        "must not retry when unpadded packet already exceeds bound"
    );

    // -------------------------------------------------------------------------
    // 3. `rekey()` lock-freedom: re-entrant `PadPolicy::pad_len` querying
    //    `current_tx_sid()` (which acquires `self.shared.tx`) MUST NOT deadlock!
    // -------------------------------------------------------------------------
    type LinkSlot =
        Arc<Mutex<Option<Arc<NoiseDatagramLink<InspectLink<Arc<confluence_core::testing::MemoryDatagramLink>>>>>>>;
    struct ReentrantSidPadPolicy {
        link: LinkSlot,
        observed_sid: Arc<Mutex<Option<u32>>>,
    }
    impl PadPolicy for ReentrantSidPadPolicy {
        fn pad_len(&self, _kind: PadFrameKind, _frame_index: u64, _wire_len: usize) -> usize {
            if let Some(link) = self.link.lock().unwrap().as_ref() {
                // Acquires `self.shared.tx` internally — would deadlock if `rekey()` held `tx`!
                *self.observed_sid.lock().unwrap() = Some(link.current_tx_sid());
            }
            32
        }
    }

    let link_slot: LinkSlot = Arc::new(Mutex::new(None));
    let observed_sid = Arc::new(Mutex::new(None));
    let reentrant_pad: Arc<dyn PadPolicy> = Arc::new(ReentrantSidPadPolicy {
        link: Arc::clone(&link_slot),
        observed_sid: Arc::clone(&observed_sid),
    });

    let (mem_c3, mem_l3, _) = memory_datagram_channel(1400);
    let insp_c3 = Arc::new(InspectCarrier::new(mem_c3));
    let insp_l3 = Arc::new(InspectListener::new(mem_l3));
    let carrier3 = test_noise_dg_carrier(
        Arc::clone(&insp_c3),
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_ext_pad_policy(Some(reentrant_pad));
    let listener3 = test_noise_dg_listener(
        Arc::clone(&insp_l3),
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c3_slot = Arc::new(Mutex::new(None));
    let s3_slot = Arc::new(Mutex::new(None));
    let cs3 = Arc::clone(&c3_slot);
    let ss3 = Arc::clone(&s3_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss3.lock().unwrap() = Some(listener3.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs3.lock().unwrap() = Some(carrier3.open_link(b"rekey-lock-free").await.unwrap());
    }));
    tr.drive_until_idle();

    let c3_link = Arc::new(c3_slot.lock().unwrap().take().unwrap());
    let s3_link = s3_slot.lock().unwrap().take().unwrap();
    let old_sid = c3_link.current_tx_sid();
    *link_slot.lock().unwrap() = Some(Arc::clone(&c3_link));

    let new_sid = c3_link
        .rekey()
        .expect("rekey() must invoke PadPolicy::pad_len without holding tx lock");
    assert_ne!(new_sid, old_sid);
    assert_eq!(*observed_sid.lock().unwrap(), Some(old_sid));

    c3_link
        .try_send(PacketBuf::from_payload(b"post-lockfree-rekey"))
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(s3_link.recv()).unwrap().unwrap().payload(),
        b"post-lockfree-rekey"
    );
    assert_eq!(s3_link.current_rx_sid(), new_sid);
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
) -> NoiseLinkStreamCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    NoiseLinkStreamCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

#[allow(dead_code)]
fn test_noise_st_listener<L: confluence_core::channel::StreamListener>(
    inner: L,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkStreamListener<L> {
    let psks = std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    NoiseLinkStreamListener::new(inner, local_key, policy, psks, config, runtime)
}
