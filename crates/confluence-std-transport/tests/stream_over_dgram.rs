//! Integration tests for `stream_over_dgram` (`0x01..=0x04`), including **ADV-03**:
//! mid-flight live `MtuWatch` drop (`1400 B -> 1200 B`) while dropping the `1400 B` packet,
//! proving 32-bit byte-offset ARQ dynamically re-segments cleanly without deadlock!

#![cfg(feature = "stream-over-dgram")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, IntoStreamHalves, MtuSender,
    MtuWatch, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt, TrySendError,
};
use confluence_core::testing::{TestRuntime, memory_datagram_channel};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_transport::stream_over_dgram::{
    SOD_DATA_HEADER_LEN, ST_OVER_DG_DATA, ST_OVER_DG_SYN, SodConfig, SodOpeningPredicate,
    StreamOverDgramCarrier, StreamOverDgramListener,
};

// ---------------------------------------------------------------------------
// Controllable Path-MTU-Enforcing Datagram Channel for ADV-03 & SACK Tests
// ---------------------------------------------------------------------------

struct ControlledPipe {
    inner: Mutex<VecDeque<PacketBuf>>,
    waker: Mutex<Option<Waker>>,
    wire_drop_above: AtomicU16,
    dropped_oversize: AtomicUsize,
    max_wire_seen: AtomicUsize,
    drop_next_data_count: AtomicUsize,
    on_first_large_data: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    post_shrink_max_wire: AtomicUsize,
    shrunk: Mutex<bool>,
}

impl ControlledPipe {
    fn new(wire_cap: u16) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            wire_drop_above: AtomicU16::new(wire_cap),
            dropped_oversize: AtomicUsize::new(0),
            max_wire_seen: AtomicUsize::new(0),
            drop_next_data_count: AtomicUsize::new(0),
            on_first_large_data: Mutex::new(None),
            post_shrink_max_wire: AtomicUsize::new(0),
            shrunk: Mutex::new(false),
        })
    }

    fn push(&self, pkt: PacketBuf) {
        let len = pkt.len();
        self.max_wire_seen.fetch_max(len, Ordering::AcqRel);

        let is_data = pkt.payload().first() == Some(&ST_OVER_DG_DATA);

        if is_data && len > 1250 {
            let cb = self.on_first_large_data.lock().unwrap().take();
            if let Some(f) = cb {
                // Trigger mid-flight MTU shrink & drop this large packet!
                f();
                *self.shrunk.lock().unwrap() = true;
                self.dropped_oversize.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }

        if is_data {
            let cur = self.drop_next_data_count.load(Ordering::Acquire);
            if cur > 0 {
                self.drop_next_data_count.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }

        let cap = usize::from(self.wire_drop_above.load(Ordering::Acquire));
        if len > cap {
            self.dropped_oversize.fetch_add(1, Ordering::AcqRel);
            return;
        }

        if *self.shrunk.lock().unwrap() {
            self.post_shrink_max_wire.fetch_max(len, Ordering::AcqRel);
        }

        self.inner.lock().unwrap().push_back(pkt);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Some(pkt) = self.inner.lock().unwrap().pop_front() {
            return Poll::Ready(Ok(pkt));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Clone)]
struct PathLink {
    link_id: LinkId,
    caps: ChannelCaps,
    tx: Arc<ControlledPipe>,
    rx: Arc<ControlledPipe>,
}

impl DatagramLink for PathLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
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
        [0x55; 16]
    }

    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

#[derive(Clone)]
struct SinglePairCarrier(PathLink);

impl DatagramCarrier for SinglePairCarrier {
    type Link = PathLink;

    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(self.0.clone())
    }
}

struct SinglePairListener(Mutex<Option<PathLink>>);

impl DatagramListener for SinglePairListener {
    type Link = PathLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        if let Some(l) = self.0.lock().unwrap().take() {
            Ok(l)
        } else {
            core::future::pending().await
        }
    }
}

fn make_controlled_pair(
    initial_mtu: u16,
) -> (
    SinglePairCarrier,
    SinglePairListener,
    MtuSender,
    Arc<ControlledPipe>,
    Arc<ControlledPipe>,
) {
    let a_to_b = ControlledPipe::new(initial_mtu);
    let b_to_a = ControlledPipe::new(initial_mtu);
    let (mtu_tx_a, mtu_rx_a) = MtuWatch::channel(initial_mtu);
    let (_mtu_tx_b, mtu_rx_b) = MtuWatch::channel(initial_mtu);

    let link_a = PathLink {
        link_id: LinkId::allocate(),
        caps: ChannelCaps::dynamic(initial_mtu, false, mtu_rx_a),
        tx: Arc::clone(&a_to_b),
        rx: Arc::clone(&b_to_a),
    };
    let link_b = PathLink {
        link_id: LinkId::allocate(),
        caps: ChannelCaps::dynamic(initial_mtu, false, mtu_rx_b),
        tx: Arc::clone(&b_to_a),
        rx: Arc::clone(&a_to_b),
    };

    (
        SinglePairCarrier(link_a),
        SinglePairListener(Mutex::new(Some(link_b))),
        mtu_tx_a,
        a_to_b,
        b_to_a,
    )
}

// ---------------------------------------------------------------------------
// ADV-03: Mid-Flight Live `MtuWatch` Drop (`1400 B -> 1200 B`) Re-Segmentation!
// ---------------------------------------------------------------------------

#[test]
fn adv03_stream_over_dgram_live_pmtu_shrink_resegmentation() {
    let tr = TestRuntime::new();
    let (dg_c, dg_l, mtu_tx_a, a_to_b, _b_to_a) = make_controlled_pair(1400);

    let carrier = StreamOverDgramCarrier::new(dg_c, SodConfig::default(), tr.runtime.clone());
    let listener = StreamOverDgramListener::new(dg_l, SodConfig::default(), tr.runtime.clone());

    // Establish 3-way handshake at initial 1400 B MTU.
    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    let c2 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.dial_stream(b"adv03").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_stream = c_slot.lock().unwrap().take().expect("client connected");
    let s_stream = s_slot.lock().unwrap().take().expect("server accepted");
    assert_eq!(c_stream.current_mss(), 1400 - SOD_DATA_HEADER_LEN);

    // Arm the ADV-03 mid-flight fault:
    // The instant the first large (`> 1250 B`) DATA packet hits the wire, DROP that `1400 B`
    // packet, clamp the path wire drop ceiling to `1200 B`, and drop live `MtuWatch` to `1200 B`!
    let a_to_b_cb = Arc::clone(&a_to_b);
    let mtu_tx_cb = mtu_tx_a.clone();
    *a_to_b.on_first_large_data.lock().unwrap() = Some(Box::new(move || {
        a_to_b_cb.wire_drop_above.store(1200, Ordering::Release);
        mtu_tx_cb.set(1200);
    }));

    // Write 16 KiB (> 10 full segments) and perform clean FIN-ACK `shutdown()`.
    let payload: Vec<u8> = (0..16_384usize)
        .map(|i| ((i * 7 + 3) & 0xFF) as u8)
        .collect();
    let expected = payload.clone();

    let (_c_rd, mut c_wr) = c_stream.into_halves();
    let (mut s_rd, _s_wr) = s_stream.into_halves();

    let write_done = Arc::new(Mutex::new(false));
    let read_buf = Arc::new(Mutex::new(Vec::new()));
    let read_done = Arc::new(Mutex::new(false));
    let wd2 = Arc::clone(&write_done);
    let rb2 = Arc::clone(&read_buf);
    let rd2 = Arc::clone(&read_done);

    tr.runtime.spawner.spawn(Box::pin(async move {
        c_wr.write_all(&payload).await.unwrap();
        c_wr.shutdown().await.unwrap();
        *wd2.lock().unwrap() = true;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        let mut chunk = [0u8; 2048];
        loop {
            let n = s_rd.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            rb2.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
        *rd2.lock().unwrap() = true;
    }));

    // Step deterministic VirtualClock cleanly to allow RTO / re-segmentation / ACKs / FIN-ACK!
    for _ in 0..40 {
        tr.advance_and_drive(Duration::from_millis(25));
        if *write_done.lock().unwrap() && *read_done.lock().unwrap() {
            break;
        }
    }

    assert!(
        *write_done.lock().unwrap(),
        "writer FIN-ACK poll_shutdown MUST complete without PMTU-shrink deadlock"
    );
    assert!(
        *read_done.lock().unwrap(),
        "reader MUST observe clean FIN EOF after re-segmented delivery"
    );
    assert_eq!(*read_buf.lock().unwrap(), expected);
    assert!(
        a_to_b.max_wire_seen.load(Ordering::Acquire) == 1400,
        "initial segment before shrink should have been full 1400 B wire packet"
    );
    assert!(
        a_to_b.dropped_oversize.load(Ordering::Acquire) >= 1,
        "the 1400 B packet MUST have been dropped on wire"
    );
    assert!(
        a_to_b.post_shrink_max_wire.load(Ordering::Acquire) <= 1200,
        "all re-segmented packets post-shrink MUST fit in <= 1200 B"
    );
}

#[test]
fn stream_over_dgram_multistream_sack_loss_recovery_and_opening_predicate() {
    let tr = TestRuntime::new();
    let (dg_c, dg_l, _mtu_tx, a_to_b, _b_to_a) = make_controlled_pair(1232);

    // Verify `SodOpeningPredicate` accepts valid 16-byte SYN (ACK=0) and rejects SYN_ACK/DATA.
    let mut syn = [0u8; 16];
    syn[0] = ST_OVER_DG_SYN;
    syn[1] = 0x00;
    assert!(SodOpeningPredicate::matches(&syn));
    syn[1] = 0x01; // SYN_ACK
    assert!(!SodOpeningPredicate::matches(&syn));
    assert!(!SodOpeningPredicate::matches(&[ST_OVER_DG_DATA; 16]));
    assert!(!SodOpeningPredicate::matches(&[ST_OVER_DG_SYN; 10]));

    let carrier = StreamOverDgramCarrier::new(dg_c, SodConfig::default(), tr.runtime.clone());
    let listener = StreamOverDgramListener::new(dg_l, SodConfig::default(), tr.runtime.clone());

    // Multiplex 3 concurrent reliable streams over ONE shared DatagramLink with packet loss!
    let srv_done = Arc::new(AtomicUsize::new(0));
    let cli_done = Arc::new(AtomicUsize::new(0));

    let l2 = listener.clone();
    let sd2 = Arc::clone(&srv_done);
    let spawner = Arc::clone(&tr.runtime.spawner);
    tr.runtime.spawner.spawn(Box::pin(async move {
        for _ in 0..3 {
            let st = l2.accept().await.unwrap();
            let sd3 = Arc::clone(&sd2);
            spawner.spawn(Box::pin(async move {
                let (mut rd, mut wr) = st.into_halves();
                let mut buf = [0u8; 2048];
                loop {
                    let n = rd.read(&mut buf).await.unwrap();
                    if n == 0 {
                        wr.shutdown().await.unwrap();
                        break;
                    }
                    wr.write_all(&buf[..n]).await.unwrap();
                }
                sd3.fetch_add(1, Ordering::AcqRel);
            }));
        }
    }));

    // Drop the very first data packet to force SACK + fast retransmit / RTO recovery!
    a_to_b.drop_next_data_count.store(1, Ordering::Release);

    for idx in 0..3usize {
        let c2 = carrier.clone();
        let cd2 = Arc::clone(&cli_done);
        let spawner2 = Arc::clone(&tr.runtime.spawner);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let st = c2.dial_stream(b"shared-dg").await.unwrap();
            let (mut rd, mut wr) = st.into_halves();
            let expected: Vec<u8> = (0..8192).map(|j| ((j + idx * 19) & 0xFF) as u8).collect();
            let send_data = expected.clone();
            spawner2.spawn(Box::pin(async move {
                wr.write_all(&send_data).await.unwrap();
                wr.shutdown().await.unwrap();
            }));
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let n = rd.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, expected);
            cd2.fetch_add(1, Ordering::AcqRel);
        }));
    }

    for _ in 0..60 {
        tr.advance_and_drive(Duration::from_millis(25));
        if cli_done.load(Ordering::Acquire) == 3 && srv_done.load(Ordering::Acquire) == 3 {
            break;
        }
    }

    assert_eq!(cli_done.load(Ordering::Acquire), 3);
    assert_eq!(srv_done.load(Ordering::Acquire), 3);

    // Also verify connect timeout (`5 s`) when peer is unreachable.
    let (dead_c, _dead_l, _mtu) = memory_datagram_channel(1232);
    let timeout_carrier = StreamOverDgramCarrier::new(
        dead_c,
        SodConfig {
            connect_timeout: Duration::from_secs(5),
            ..SodConfig::default()
        },
        tr.runtime.clone(),
    );
    let err_slot = Arc::new(Mutex::new(None));
    let es2 = Arc::clone(&err_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *es2.lock().unwrap() = Some(timeout_carrier.dial_stream(b"blackhole").await.unwrap_err());
    }));
    tr.drive_until_idle();
    tr.advance_and_drive(Duration::from_secs(6));
    assert_eq!(*err_slot.lock().unwrap(), Some(CoreError::Timeout));
}

#[test]
fn stream_over_dgram_3sack_fast_retransmit_and_idle_timeout() {
    let tr = TestRuntime::new();
    let (dg_c, dg_l, _mtu_tx, a_to_b, b_to_a) = make_controlled_pair(1000);

    // High initial RTO (2 s) so any recovery inside 50 ms proves 3-SACK fast retransmit!
    let cfg = SodConfig {
        initial_rto: Duration::from_secs(2),
        min_rto: Duration::from_secs(2),
        max_rto: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(15),
        ..SodConfig::default()
    };
    let carrier = StreamOverDgramCarrier::new(dg_c, cfg, tr.runtime.clone());
    let listener = StreamOverDgramListener::new(dg_l, cfg, tr.runtime.clone());

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let l2 = listener.clone();
    let c2 = carrier.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(l2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(c2.dial_stream(b"fast-rtx").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_stream = c_slot.lock().unwrap().take().unwrap();
    let s_stream = s_slot.lock().unwrap().take().unwrap();

    // Drop ONLY the first data packet so packets 2, 3, 4 arrive out-of-order and trigger 3 SACKs!
    a_to_b.drop_next_data_count.store(1, Ordering::Release);

    let payload: Vec<u8> = (0..3900usize).map(|i| (i & 0xFF) as u8).collect();
    let expected = payload.clone();
    let (mut c_rd, mut c_wr) = c_stream.into_halves();
    let (mut s_rd, _s_wr) = s_stream.into_halves();

    let got = Arc::new(Mutex::new(Vec::new()));
    let got2 = Arc::clone(&got);
    let flush_done = Arc::new(Mutex::new(false));
    let fd2 = Arc::clone(&flush_done);
    tr.runtime.spawner.spawn(Box::pin(async move {
        c_wr.write_all(&payload).await.unwrap();
        c_wr.flush().await.unwrap();
        *fd2.lock().unwrap() = true;
        // Keep `c_wr` alive until test finishes so we don't send an early FIN on drop.
        core::future::pending::<()>().await;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        let mut buf = vec![0u8; 3900];
        s_rd.read_exact(&mut buf).await.unwrap();
        *got2.lock().unwrap() = buf;
        core::future::pending::<()>().await;
    }));

    // Drive initial burst + 3-SACK fast retransmit at t = 0, then advance 50 ms for delayed ACK
    // (still far below the 2 s RTO!).
    tr.drive_until_idle();
    tr.advance_and_drive(Duration::from_millis(50));
    assert_eq!(
        *got.lock().unwrap(),
        expected,
        "3-SACK fast retransmit must recover lost segment well before 2s RTO"
    );
    assert!(
        *flush_done.lock().unwrap(),
        "flush must complete after delayed ACK"
    );

    // Now blackhole the reverse path and verify 15 s idle timeout aborts cleanly with UnexpectedEof.
    b_to_a.wire_drop_above.store(0, Ordering::Release);
    let read_err = Arc::new(Mutex::new(None));
    let re2 = Arc::clone(&read_err);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let mut b = [0u8; 16];
        *re2.lock().unwrap() = Some(c_rd.read(&mut b).await.unwrap_err());
    }));
    tr.drive_until_idle();
    tr.advance_and_drive(Duration::from_secs(16));
    assert_eq!(*read_err.lock().unwrap(), Some(CoreError::UnexpectedEof));
}
