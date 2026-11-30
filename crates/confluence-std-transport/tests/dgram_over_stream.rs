//! Integration tests for `dgram_over_stream` (`0x01..=0x03`):
//! single-lane framing + `TrySendError` rollback, and multi-lane HoL bypass when Lane 0 stalls,
//! pre-write freshness TTL shedding, stalled-lane generation replacement, and
//! `reliable_underlay == false` verification.

#![cfg(feature = "dgram-over-stream")]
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
    IntoStreamHalves, StreamCarrier, StreamListener, StreamWrite,
};
use confluence_core::constants::{DATAGRAM_MIN_MTU, STREAM_CHUNK};
use confluence_core::testing::{TestRuntime, memory_stream_channel};
use confluence_core::{CoreError, PacketBuf};
use confluence_std_transport::dgram_over_stream::{
    DgramOverStreamCarrier, DgramOverStreamConfig, DgramOverStreamListener, StripedConfig,
    StripedStreamDatagramCarrier, StripedStreamDatagramListener,
};
use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};

// ---------------------------------------------------------------------------
// Controllable Multi-Lane Stream Carrier (Allows Stalling Individual Lanes!)
// ---------------------------------------------------------------------------

struct LaneControl {
    stall_write: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl LaneControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stall_write: AtomicBool::new(false),
            waker: Mutex::new(None),
        })
    }

    fn set_stalled(&self, stalled: bool) {
        self.stall_write.store(stalled, Ordering::Release);
        if !stalled {
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }
}

struct ControllableWrite {
    inner: PipeWrite,
    ctrl: Arc<LaneControl>,
}

impl StreamWrite for ControllableWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if self.ctrl.stall_write.load(Ordering::Acquire) {
            *self.ctrl.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.ctrl.stall_write.load(Ordering::Acquire) {
            *self.ctrl.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ControllableStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    read: PipeRead,
    write: ControllableWrite,
}

impl IntoStreamHalves for ControllableStream {
    type Read = PipeRead;
    type Write = ControllableWrite;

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

struct AcceptQ {
    items: VecDeque<PipeStream>,
    waker: Option<Waker>,
}

#[derive(Clone)]
struct ControllableStreamCarrier {
    controls: Arc<Mutex<Vec<Arc<LaneControl>>>>,
    dialed: Arc<AtomicUsize>,
    queue: Arc<Mutex<AcceptQ>>,
}

struct ControllableStreamListener {
    queue: Arc<Mutex<AcceptQ>>,
}

fn controllable_stream_channel() -> (ControllableStreamCarrier, ControllableStreamListener) {
    let queue = Arc::new(Mutex::new(AcceptQ {
        items: VecDeque::new(),
        waker: None,
    }));
    (
        ControllableStreamCarrier {
            controls: Arc::new(Mutex::new(Vec::new())),
            dialed: Arc::new(AtomicUsize::new(0)),
            queue: Arc::clone(&queue),
        },
        ControllableStreamListener { queue },
    )
}

impl StreamCarrier for ControllableStreamCarrier {
    type Stream = ControllableStream;

    fn caps(&self) -> ChannelCaps {
        // Deliberately smaller than `DATAGRAM_MIN_MTU` to prove cross-plane `ChannelCaps` decoupling!
        ChannelCaps::fixed(512, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        self.dialed.fetch_add(1, Ordering::AcqRel);
        let ctrl = LaneControl::new();
        self.controls.lock().unwrap().push(Arc::clone(&ctrl));
        let (a, b) = ByteRingPipe::with_config(
            65_536,
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            [0x77; 16],
            [0x77; 16],
        );
        let w = {
            let mut st = self.queue.lock().unwrap();
            st.items.push_back(b);
            st.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
        let caps = a.caps();
        let source_tag = a.source_tag();
        let (read, write) = a.into_halves();
        Ok(ControllableStream {
            caps,
            source_tag,
            read,
            write: ControllableWrite { inner: write, ctrl },
        })
    }
}

impl StreamListener for ControllableStreamListener {
    type Stream = PipeStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        poll_fn(|cx| {
            let mut st = self.queue.lock().unwrap();
            if let Some(item) = st.items.pop_front() {
                return Poll::Ready(Ok(item));
            }
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn dgram_over_stream_single_lane_and_caps_rollback() {
    let tr = TestRuntime::new();
    let (raw_c, raw_l, _mtu) = memory_stream_channel(512);

    let cfg = DgramOverStreamConfig {
        max_datagram_mtu: 1280,
        queue_cap: 4,
        max_queue_ttl: None,
        ..DgramOverStreamConfig::default()
    };
    let carrier = DgramOverStreamCarrier::new(raw_c, cfg, tr.runtime.clone());
    let listener = DgramOverStreamListener::new(raw_l, cfg, tr.runtime.clone());

    assert_eq!(carrier.caps().mtu(), 1280);
    assert!(carrier.caps().mtu() >= DATAGRAM_MIN_MTU);
    assert!(
        carrier.caps().reliable_underlay(),
        "strict non-dropping single-lane mode exports reliable_underlay == true"
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    let c2 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.open_link(b"dos-peer").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();

    // Oversize packet -> MtuTooSmall(1280) with untouched PacketBuf rollback.
    let big = PacketBuf::from_payload(&vec![0x5Au8; 1300]);
    let h = big.headroom();
    let t = big.tailroom();
    let err = c_link.try_send(big).unwrap_err();
    assert_eq!(err.error, CoreError::MtuTooSmall(1280));
    assert_eq!(err.packet.len(), 1300);
    assert_eq!(err.packet.headroom(), h);
    assert_eq!(err.packet.tailroom(), t);

    // Normal bidirectional datagram delivery (even though inner stream MTU was 512 B!).
    let msg = vec![0x42u8; 1200];
    c_link.try_send(PacketBuf::from_payload(&msg)).unwrap();
    let got = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got.payload(), msg.as_slice());

    s_link.try_send(PacketBuf::from_payload(b"pong")).unwrap();
    let reply = tr.spawner.try_block_on(c_link.recv()).unwrap().unwrap();
    assert_eq!(reply.payload(), b"pong");
}

#[test]
fn striped_hol_bypass_freshness_ttl_lane_replacement_and_unreliable_caps() {
    let tr = TestRuntime::new();
    let (raw_c, raw_l) = controllable_stream_channel();
    let controls = Arc::clone(&raw_c.controls);

    let cfg = StripedConfig {
        lanes: 4,
        max_datagram_mtu: 1280,
        queue_cap: 64,
        max_queue_ttl: Duration::from_millis(150),
        lane_stall_timeout: Duration::from_secs(4),
        ping_interval: Duration::from_secs(1),
        dropping_enabled: true,
        ..StripedConfig::default()
    };

    let carrier = StripedStreamDatagramCarrier::new(raw_c, cfg, tr.runtime.clone());
    let listener = StripedStreamDatagramListener::new(raw_l, cfg, tr.runtime.clone());

    assert_eq!(carrier.caps().mtu(), 1280);
    assert!(
        !carrier.caps().reliable_underlay(),
        "striped HoL-mitigated mode MUST export reliable_underlay == false"
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    let c2 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.open_link(b"striped-peer").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();
    assert!(!c_link.caps().reliable_underlay());
    assert!(!s_link.caps().reliable_underlay());

    // 1. Send warm-up packets to ramp up all 4 lanes (`0..4`).
    for i in 0u8..8 {
        c_link
            .try_send(PacketBuf::from_payload(&[b'W', i]))
            .unwrap();
        tr.drive_until_idle();
    }
    tr.advance_and_drive(Duration::from_millis(100));
    assert_eq!(
        controls.lock().unwrap().len(),
        4,
        "staggered ramp-up should have opened all 4 lanes"
    );

    // Drain warm-up packets on receiver.
    let mut warmup_got = 0usize;
    while let Some(Ok(_)) = tr.spawner.try_block_on(async {
        let mut got = None;
        poll_fn(|cx| match s_link.poll_recv(cx) {
            Poll::Ready(res) => {
                got = Some(res);
                Poll::Ready(())
            }
            Poll::Pending => Poll::Ready(()),
        })
        .await;
        got.ok_or(CoreError::WouldBlock).and_then(|r| r)
    }) {
        warmup_got += 1;
    }
    assert_eq!(warmup_got, 8);

    // 2. Stall Lane 0 completely -> Lanes 1..3 MUST bypass Lane 0 with zero HoL stall!
    let lane0_ctrl = Arc::clone(&controls.lock().unwrap()[0]);
    lane0_ctrl.set_stalled(true);

    // Send 12 packets: at most 1 may land in Lane 0 and stall; the rest MUST flow through Lanes 1..3!
    for i in 0u8..12 {
        c_link
            .try_send(PacketBuf::from_payload(&[b'B', i]))
            .unwrap();
        tr.drive_until_idle();
    }

    let mut bypassed = Vec::new();
    for _ in 0..12 {
        let maybe = tr.spawner.try_block_on(async {
            poll_fn(|cx| match s_link.poll_recv(cx) {
                Poll::Ready(Ok(p)) => Poll::Ready(Some(p)),
                _ => Poll::Ready(None),
            })
            .await
        });
        if let Some(Some(p)) = maybe {
            bypassed.push(p.payload().to_vec());
        } else {
            break;
        }
    }
    assert!(
        bypassed.len() >= 10,
        "sibling lanes must bypass stalled Lane 0 (delivered {} of 12)",
        bypassed.len()
    );

    // 3. Advance VirtualClock past `lane_stall_timeout (4 s)` -> Lane 0 MUST be replaced with gen >= 2!
    let gen_before = c_link.lane_generation(0).unwrap();
    for _ in 0..10 {
        tr.advance_and_drive(Duration::from_millis(500));
    }
    let gen_after = c_link.lane_generation(0).unwrap();
    assert!(
        gen_after > gen_before,
        "stalled Lane 0 must be replaced with incremented generation ({gen_before} -> {gen_after})"
    );
    assert!(c_link.stats().lane_replacements_total >= 1);

    // 4. Freshness TTL shedding (`150 ms`): stall ALL active lanes, enqueue stale packets,
    //    advance clock by `200 ms`, unblock lanes, and verify stale packets were shed!
    {
        let ctrls = controls.lock().unwrap();
        for c in ctrls.iter() {
            c.set_stalled(true);
        }
    }
    for i in 0u8..10 {
        c_link
            .try_send(PacketBuf::from_payload(&[b'S', i]))
            .unwrap();
    }
    tr.drive_until_idle();
    tr.advance_and_drive(Duration::from_millis(200));

    {
        let ctrls = controls.lock().unwrap();
        for c in ctrls.iter() {
            c.set_stalled(false);
        }
    }
    tr.drive_until_idle();

    assert!(
        c_link.stats().ttl_drops_total > 0,
        "queued packets exceeding 150 ms freshness TTL MUST be dropped before lane write"
    );

    // Fresh packet sent after recovery arrives cleanly.
    c_link
        .try_send(PacketBuf::from_payload(b"fresh-ok"))
        .unwrap();
    tr.drive_until_idle();
    let mut found_fresh = false;
    for _ in 0..16 {
        let maybe = tr.spawner.try_block_on(async {
            poll_fn(|cx| match s_link.poll_recv(cx) {
                Poll::Ready(Ok(p)) => Poll::Ready(Some(p)),
                _ => Poll::Ready(None),
            })
            .await
        });
        if let Some(Some(p)) = maybe {
            if p.payload() == b"fresh-ok" {
                found_fresh = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(
        found_fresh,
        "fresh packet must arrive cleanly after TTL shedding"
    );
}

#[test]
fn dgram_over_stream_and_striped_ext_pad_wire_check_compat_and_dos() {
    use confluence_core::channel::{PadPolicy, StreamReadExt, StreamWriteExt};
    use confluence_std_transport::dgram_over_stream::{
        DG_OVER_ST_FRAME, STRIPE_BIND, STRIPE_PING_PONG,
    };
    use confluence_std_util::opcodes::{EXT_PAD_HEADER_LEN, EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
    use confluence_std_util::pad::FixedPadPolicy;

    struct CaptureWrite {
        inner: PipeWrite,
        wire: Arc<Mutex<Vec<u8>>>,
        chunks: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl StreamWrite for CaptureWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    if n > 0 {
                        self.wire.lock().unwrap().extend_from_slice(&buf[..n]);
                        self.chunks.lock().unwrap().push(buf[..n].to_vec());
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

    struct CaptureStream {
        caps: ChannelCaps,
        source_tag: [u8; 16],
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
            self.source_tag
        }

        fn into_halves(self) -> (Self::Read, Self::Write) {
            (self.read, self.write)
        }
    }

    type WireLog = Arc<Mutex<Vec<u8>>>;
    type ChunkLog = Arc<Mutex<Vec<Vec<u8>>>>;

    #[derive(Clone)]
    struct CaptureCarrier {
        queue: Arc<Mutex<AcceptQ>>,
        wires: Arc<Mutex<Vec<WireLog>>>,
        chunks: Arc<Mutex<Vec<ChunkLog>>>,
    }

    struct CaptureListener {
        queue: Arc<Mutex<AcceptQ>>,
    }

    impl CaptureListener {
        fn inject_raw_stream(&self) -> PipeStream {
            let (client_raw, server_raw) = ByteRingPipe::with_config(
                65_536,
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                [0x99; 16],
                [0x99; 16],
            );
            let w = {
                let mut st = self.queue.lock().unwrap();
                st.items.push_back(server_raw);
                st.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            client_raw
        }
    }

    impl StreamCarrier for CaptureCarrier {
        type Stream = CaptureStream;

        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(STREAM_CHUNK as u16, true)
        }

        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (a, b) = ByteRingPipe::with_config(
                65_536,
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                ChannelCaps::fixed(STREAM_CHUNK as u16, true),
                [0x66; 16],
                [0x66; 16],
            );
            let wire = Arc::new(Mutex::new(Vec::new()));
            let chunk_log = Arc::new(Mutex::new(Vec::new()));
            self.wires.lock().unwrap().push(Arc::clone(&wire));
            self.chunks.lock().unwrap().push(Arc::clone(&chunk_log));
            let w = {
                let mut st = self.queue.lock().unwrap();
                st.items.push_back(b);
                st.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            let caps = a.caps();
            let source_tag = a.source_tag();
            let (read, write) = a.into_halves();
            Ok(CaptureStream {
                caps,
                source_tag,
                read,
                write: CaptureWrite {
                    inner: write,
                    wire,
                    chunks: chunk_log,
                },
            })
        }
    }

    impl StreamListener for CaptureListener {
        type Stream = PipeStream;

        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            poll_fn(|cx| {
                let mut st = self.queue.lock().unwrap();
                if let Some(item) = st.items.pop_front() {
                    return Poll::Ready(Ok(item));
                }
                st.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    fn capture_channel() -> (CaptureCarrier, CaptureListener) {
        let queue = Arc::new(Mutex::new(AcceptQ {
            items: VecDeque::new(),
            waker: None,
        }));
        (
            CaptureCarrier {
                queue: Arc::clone(&queue),
                wires: Arc::new(Mutex::new(Vec::new())),
                chunks: Arc::new(Mutex::new(Vec::new())),
            },
            CaptureListener { queue },
        )
    }

    // -----------------------------------------------------------------------
    // 1. Single-lane `DgramOverStream`: coalesced `0xFE`, compat, and DoS.
    // -----------------------------------------------------------------------
    let tr = TestRuntime::new();
    let (raw_c, raw_l) = capture_channel();
    let pad_40: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(40));
    let cfg = DgramOverStreamConfig::default();

    let carrier = DgramOverStreamCarrier::new(raw_c.clone(), cfg, tr.runtime.clone())
        .with_ext_pad_policy(Some(Arc::clone(&pad_40)));
    // Asymmetric compat: padded client -> unpadded server (`ext_pad_policy == None`)!
    let listener = DgramOverStreamListener::new(raw_l, cfg, tr.runtime.clone());

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    let c2 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.open_link(b"dos-extpad").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_link = c_slot.lock().unwrap().take().unwrap();
    let s_link = s_slot.lock().unwrap().take().unwrap();

    let payload = b"hello-dos-extpad";
    c_link.try_send(PacketBuf::from_payload(payload)).unwrap();
    let got = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got.payload(), payload);

    // Server reply (unpadded) arrives cleanly at padded client.
    s_link.try_send(PacketBuf::from_payload(b"unpadded-reply")).unwrap();
    let reply = tr.spawner.try_block_on(c_link.recv()).unwrap().unwrap();
    assert_eq!(reply.payload(), b"unpadded-reply");

    // Verify client wire was a single coalesced `[0x01 | len | body | 0xFE | 37 | zeros]`
    // (`FixedPadPolicy::uniform(40)` targets 40 B total overhead = 3 B header + 37 B zeros).
    let first_chunk = raw_c.chunks.lock().unwrap()[0].lock().unwrap()[0].clone();
    let expected_data_len = 3 + payload.len();
    let expected_pad_body = 40 - EXT_PAD_HEADER_LEN;
    assert_eq!(
        first_chunk.len(),
        expected_data_len + EXT_PAD_HEADER_LEN + expected_pad_body,
        "DG_OVER_ST_FRAME and trailing EXT_PAD must be atomically coalesced"
    );
    assert_eq!(first_chunk[0], DG_OVER_ST_FRAME);
    assert_eq!(
        u16::from_be_bytes([first_chunk[1], first_chunk[2]]) as usize,
        payload.len()
    );
    assert_eq!(&first_chunk[3..expected_data_len], payload);
    assert_eq!(first_chunk[expected_data_len], EXT_PAD_OPCODE);
    assert_eq!(
        u16::from_be_bytes([
            first_chunk[expected_data_len + 1],
            first_chunk[expected_data_len + 2]
        ]),
        expected_pad_body as u16
    );
    assert!(
        first_chunk[expected_data_len + EXT_PAD_HEADER_LEN..]
            .iter()
            .all(|&b| b == 0),
        "EXT_PAD payload MUST be explicit 0x00 zero-fill"
    );

    // DoS tests on single-lane `DgramOverStreamListener`:
    let queue_dos = Arc::new(Mutex::new(AcceptQ {
        items: VecDeque::new(),
        waker: None,
    }));
    let dos_injector = CaptureListener {
        queue: Arc::clone(&queue_dos),
    };
    let dos_listener = DgramOverStreamListener::new(
        CaptureListener {
            queue: Arc::clone(&queue_dos),
        },
        cfg,
        tr.runtime.clone(),
    );

    // (a) Leading EXT_PAD before any real frame -> Malformed.
    let bad_lead = dos_injector.inject_raw_stream();
    let (_, mut bad_lead_w) = bad_lead.into_halves();
    let srv_lead = tr
        .spawner
        .try_block_on(dos_listener.accept_link())
        .unwrap()
        .unwrap();
    tr.spawner
        .try_block_on(async {
            bad_lead_w
                .write_all(&[EXT_PAD_OPCODE, 0x00, 0x04, 0, 0, 0, 0])
                .await
                .unwrap();
            bad_lead_w.flush().await.unwrap();
        })
        .unwrap();
    assert_eq!(
        tr.spawner.try_block_on(srv_lead.recv()).unwrap(),
        Err(CoreError::Malformed)
    );

    // (b) Two consecutive EXT_PAD frames -> first real frame delivered, second 0xFE -> Malformed!
    let bad_consec = dos_injector.inject_raw_stream();
    let (_, mut bad_consec_w) = bad_consec.into_halves();
    let srv_consec = tr
        .spawner
        .try_block_on(dos_listener.accept_link())
        .unwrap()
        .unwrap();
    tr.spawner
        .try_block_on(async {
            let mut wire = vec![DG_OVER_ST_FRAME, 0x00, 0x04];
            wire.extend_from_slice(b"good");
            wire.extend_from_slice(&[EXT_PAD_OPCODE, 0x00, 0x02, 0, 0]);
            wire.extend_from_slice(&[EXT_PAD_OPCODE, 0x00, 0x02, 0, 0]);
            bad_consec_w.write_all(&wire).await.unwrap();
            bad_consec_w.flush().await.unwrap();
        })
        .unwrap();
    let good_pkt = tr.spawner.try_block_on(srv_consec.recv()).unwrap().unwrap();
    assert_eq!(good_pkt.payload(), b"good");
    assert_eq!(
        tr.spawner.try_block_on(srv_consec.recv()).unwrap(),
        Err(CoreError::Malformed)
    );

    // (c) Oversized EXT_PAD (`MAX_EXT_PAD_LEN + 1 = 2049`) -> Malformed!
    let bad_big = dos_injector.inject_raw_stream();
    let (_, mut bad_big_w) = bad_big.into_halves();
    let srv_big = tr
        .spawner
        .try_block_on(dos_listener.accept_link())
        .unwrap()
        .unwrap();
    tr.spawner
        .try_block_on(async {
            let too_big = (MAX_EXT_PAD_LEN + 1) as u16;
            let mut wire = vec![DG_OVER_ST_FRAME, 0x00, 0x02, b'o', b'k'];
            wire.push(EXT_PAD_OPCODE);
            wire.extend_from_slice(&too_big.to_be_bytes());
            bad_big_w.write_all(&wire).await.unwrap();
            bad_big_w.flush().await.unwrap();
        })
        .unwrap();
    assert_eq!(
        tr.spawner
            .try_block_on(srv_big.recv())
            .unwrap()
            .unwrap()
            .payload(),
        b"ok"
    );
    assert_eq!(
        tr.spawner.try_block_on(srv_big.recv()).unwrap(),
        Err(CoreError::Malformed)
    );

    // -----------------------------------------------------------------------
    // 2. Multi-lane `StripedStreamDatagram`: `STRIPE_BIND`, `STRIPE_PING_PONG`,
    //    `DG_OVER_ST_FRAME` all carry trailing `EXT_PAD`, plus lane DoS teardown.
    // -----------------------------------------------------------------------
    let tr2 = TestRuntime::new();
    let s_queue = Arc::new(Mutex::new(AcceptQ {
        items: VecDeque::new(),
        waker: None,
    }));
    let s_raw_c = CaptureCarrier {
        queue: Arc::clone(&s_queue),
        wires: Arc::new(Mutex::new(Vec::new())),
        chunks: Arc::new(Mutex::new(Vec::new())),
    };
    let s_injector = CaptureListener {
        queue: Arc::clone(&s_queue),
    };
    let s_raw_l = CaptureListener {
        queue: Arc::clone(&s_queue),
    };

    let pad_36: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(36));
    let scfg = StripedConfig {
        lanes: 2,
        ping_interval: Duration::from_millis(200),
        ..StripedConfig::default()
    };
    let s_carrier = StripedStreamDatagramCarrier::new(s_raw_c.clone(), scfg, tr2.runtime.clone())
        .with_ext_pad_policy(Some(Arc::clone(&pad_36)));
    let s_listener = StripedStreamDatagramListener::new(s_raw_l, scfg, tr2.runtime.clone())
        .with_ext_pad_policy(Some(Arc::clone(&pad_36)));

    let sc_slot = Arc::new(Mutex::new(None));
    let ss_slot = Arc::new(Mutex::new(None));
    let sc2 = Arc::clone(&sc_slot);
    let ss2 = Arc::clone(&ss_slot);
    let sl2 = s_listener.clone();
    let sr2 = s_carrier.clone();
    tr2.runtime.spawner.spawn(Box::pin(async move {
        *ss2.lock().unwrap() = Some(sl2.accept_link().await.unwrap());
    }));
    tr2.runtime.spawner.spawn(Box::pin(async move {
        *sc2.lock().unwrap() = Some(sr2.open_link(b"striped-pad").await.unwrap());
    }));
    tr2.drive_until_idle();

    let sc_link = sc_slot.lock().unwrap().take().unwrap();
    let ss_link = ss_slot.lock().unwrap().take().unwrap();

    sc_link
        .try_send(PacketBuf::from_payload(b"striped-padded-payload"))
        .unwrap();
    tr2.drive_until_idle();
    let got_striped = tr2.spawner.try_block_on(ss_link.recv()).unwrap().unwrap();
    assert_eq!(got_striped.payload(), b"striped-padded-payload");

    // Advance clock past `ping_interval (200 ms)` so `STRIPE_PING_PONG` fires with trailing `0xFE`!
    tr2.advance_and_drive(Duration::from_millis(250));

    // Walk all captured lane wire streams and verify EVERY `STRIPE_BIND`, `DG_OVER_ST_FRAME`,
    // and `STRIPE_PING_PONG` was followed by `[0xFE | 0x00, 0x24 | 36 zeros]`.
    let mut saw_bind_pad = false;
    let mut saw_data_pad = false;
    let mut saw_ping_pad = false;
    for lane_wire in s_raw_c.wires.lock().unwrap().iter() {
        let bytes = lane_wire.lock().unwrap().clone();
        let mut i = 0usize;
        while i < bytes.len() {
            let op = bytes[i];
            let frame_len = match op {
                STRIPE_BIND => 22,
                STRIPE_PING_PONG => 10,
                DG_OVER_ST_FRAME => {
                    let body_len = u16::from_be_bytes([bytes[i + 1], bytes[i + 2]]) as usize;
                    5 + body_len
                }
                other => panic!("unexpected opcode 0x{other:02X} at offset {i}"),
            };
            i += frame_len;
            assert_eq!(
                bytes[i], EXT_PAD_OPCODE,
                "opcode 0x{op:02X} MUST be followed by EXT_PAD_OPCODE"
            );
            let pad_len = u16::from_be_bytes([bytes[i + 1], bytes[i + 2]]) as usize;
            assert_eq!(pad_len, 36 - EXT_PAD_HEADER_LEN);
            assert!(bytes[i + 3..i + 3 + pad_len].iter().all(|&b| b == 0));
            i += 3 + pad_len;

            match op {
                STRIPE_BIND => saw_bind_pad = true,
                DG_OVER_ST_FRAME => saw_data_pad = true,
                STRIPE_PING_PONG => saw_ping_pad = true,
                _ => {}
            }
        }
    }
    assert!(saw_bind_pad, "must observe padded STRIPE_BIND on the wire");
    assert!(
        saw_data_pad,
        "must observe padded DG_OVER_ST_FRAME on the wire"
    );
    assert!(
        saw_ping_pad,
        "must observe padded STRIPE_PING_PONG on the wire"
    );

    // Striped lane DoS: raw lane sends valid `STRIPE_BIND` + 2 consecutive `EXT_PAD` frames
    // -> server tears down the abusive lane immediately (client read hits EOF).
    let rogue_lane = s_injector.inject_raw_stream();
    let (mut rogue_r, mut rogue_w) = rogue_lane.into_halves();
    let mut rogue_wire = vec![STRIPE_BIND];
    rogue_wire.extend_from_slice(&[0xAB; 16]); // pool_id
    rogue_wire.push(0); // lane_id
    rogue_wire.extend_from_slice(&1u32.to_be_bytes()); // generation
    rogue_wire.extend_from_slice(&[EXT_PAD_OPCODE, 0x00, 0x04, 0, 0, 0, 0]);
    rogue_wire.extend_from_slice(&[EXT_PAD_OPCODE, 0x00, 0x04, 0, 0, 0, 0]);
    tr2.runtime.spawner.spawn(Box::pin(async move {
        let _ = rogue_w.write_all(&rogue_wire).await;
        let _ = rogue_w.flush().await;
    }));
    tr2.drive_until_idle();
    let mut eof_buf = [0u8; 8];
    let rogue_res = tr2.spawner.try_block_on(rogue_r.read(&mut eof_buf)).unwrap();
    assert!(
        matches!(rogue_res, Ok(0) | Err(_)),
        "abusive consecutive EXT_PAD lane must be torn down by listener (got {rogue_res:?})"
    );

    drop(sc_link);
    drop(ss_link);
    drop(s_listener);
}
