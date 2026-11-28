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
