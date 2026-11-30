//! Integration tests for RFC 8899 DPLPMTUD `pmtu` (`0x01..=0x03`):
//! step/binary discovery, spoofed-token ACK rejection, blackhole fallback to baseline,
//! `strip_pmtu_data`, and exact `TrySendError` rollback + `MtuTooSmall` scaling.

#![cfg(feature = "pmtu")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener, MtuWatch,
    TrySendError,
};
use confluence_core::constants::DATAGRAM_MTU;
use confluence_core::testing::TestRuntime;
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_transport::pmtu::{
    PMTU_ACK, PMTU_DATA, PMTU_PROBE, PmtuCarrier, PmtuConfig, PmtuListener, PmtuPhase,
    strip_pmtu_data,
};

struct DropCapPipe {
    q: Mutex<VecDeque<PacketBuf>>,
    waker: Mutex<Option<Waker>>,
    wire_cap: AtomicU16,
    fail_next: Mutex<VecDeque<CoreError>>,
}

impl DropCapPipe {
    fn new(cap: u16) -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            wire_cap: AtomicU16::new(cap),
            fail_next: Mutex::new(VecDeque::new()),
        })
    }

    fn send(&self, pkt: PacketBuf) -> Result<(), TrySendError> {
        if let Some(err) = self.fail_next.lock().unwrap().pop_front() {
            return Err(TrySendError::new(err, pkt));
        }
        let cap = usize::from(self.wire_cap.load(Ordering::Acquire));
        if pkt.len() > cap {
            // Silently drop oversize packets (simulating blackhole / intermediate hop drop).
            return Ok(());
        }
        self.q.lock().unwrap().push_back(pkt);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(())
    }

    fn inject_raw(&self, pkt: PacketBuf) {
        self.q.lock().unwrap().push_back(pkt);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Some(pkt) = self.q.lock().unwrap().pop_front() {
            return Poll::Ready(Ok(pkt));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Clone)]
struct CapLink {
    link_id: LinkId,
    caps: ChannelCaps,
    tx: Arc<DropCapPipe>,
    rx: Arc<DropCapPipe>,
}

impl DatagramLink for CapLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(Ok(()))
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.tx.send(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.rx.poll_recv(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        [0x99; 16]
    }

    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

#[derive(Clone)]
struct FixedCarrier(CapLink);
impl DatagramCarrier for FixedCarrier {
    type Link = CapLink;
    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }
    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(self.0.clone())
    }
}

struct FixedListener(Mutex<Option<CapLink>>);
impl DatagramListener for FixedListener {
    type Link = CapLink;
    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        if let Some(l) = self.0.lock().unwrap().take() {
            Ok(l)
        } else {
            core::future::pending().await
        }
    }
}

fn make_pmtu_pair(
    interface_ceiling: u16,
    initial_path_cap: u16,
) -> (
    FixedCarrier,
    FixedListener,
    Arc<DropCapPipe>,
    Arc<DropCapPipe>,
) {
    let a_to_b = DropCapPipe::new(initial_path_cap);
    let b_to_a = DropCapPipe::new(initial_path_cap);
    let (_tx_a, rx_a) = MtuWatch::channel(interface_ceiling);
    let (_tx_b, rx_b) = MtuWatch::channel(interface_ceiling);
    let link_a = CapLink {
        link_id: LinkId::allocate(),
        caps: ChannelCaps::dynamic(interface_ceiling, false, rx_a),
        tx: Arc::clone(&a_to_b),
        rx: Arc::clone(&b_to_a),
    };
    let link_b = CapLink {
        link_id: LinkId::allocate(),
        caps: ChannelCaps::dynamic(interface_ceiling, false, rx_b),
        tx: Arc::clone(&b_to_a),
        rx: Arc::clone(&a_to_b),
    };
    (
        FixedCarrier(link_a),
        FixedListener(Mutex::new(Some(link_b))),
        a_to_b,
        b_to_a,
    )
}

#[test]
fn pmtu_discovery_spoofed_ack_rejection_blackhole_fallback_and_rollback() {
    let tr = TestRuntime::new();
    // Interface ceiling 1472 B, actual hidden path MTU = 1361 B wire (= 1360 B inner payload).
    let (raw_c, raw_l, a_to_b, b_to_a) = make_pmtu_pair(1472, 1361);

    let cfg_client = PmtuConfig::default();
    let cfg_server = PmtuConfig::default().with_probe_enabled(false);

    let carrier = PmtuCarrier::new(raw_c, cfg_client, tr.runtime.clone());
    let listener = PmtuListener::new(raw_l, cfg_server, tr.runtime.clone());

    let c_link = tr
        .spawner
        .try_block_on(carrier.open_link(b"pmtu-peer"))
        .unwrap()
        .unwrap();
    let s_link = tr
        .spawner
        .try_block_on(listener.accept_link())
        .unwrap()
        .unwrap();

    // Verify `strip_pmtu_data` helper.
    assert_eq!(strip_pmtu_data(&[PMTU_DATA, 1, 2, 3]), Some(&[1, 2, 3][..]));
    assert_eq!(strip_pmtu_data(&[PMTU_PROBE, 1, 2, 3]), None);
    assert_eq!(strip_pmtu_data(&[]), None);

    // Immediately usable at baseline `1232 B` before discovery converges!
    assert_eq!(c_link.confirmed_mtu(), DATAGRAM_MTU);
    assert_eq!(c_link.link_id(), c_link.inner().link_id());
    c_link
        .try_send(PacketBuf::from_payload(b"baseline-ok"))
        .unwrap();
    let got = tr.spawner.try_block_on(s_link.recv()).unwrap().unwrap();
    assert_eq!(got.payload(), b"baseline-ok");

    // Inject a SPOOFED `PMTU_ACK (0x03)` claiming `1472 B` with a bogus token!
    let mut forged = PacketBuf::with_payload_len(11);
    forged.payload_mut()[0] = PMTU_ACK;
    forged.payload_mut()[1..9].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4]);
    forged.payload_mut()[9..11].copy_from_slice(&1472u16.to_be_bytes());
    b_to_a.inject_raw(forged);
    tr.drive_until_idle();

    assert_eq!(
        c_link.confirmed_mtu(),
        DATAGRAM_MTU,
        "spoofed PMTU_ACK token MUST NOT raise confirmed MTU"
    );
    assert!(c_link.stats().spoofed_acks_rejected >= 1);

    // Advance VirtualClock so binary search converges right near `1360 B` (`16 B` granularity)!
    for _ in 0..30 {
        tr.advance_and_drive(Duration::from_millis(500));
        if c_link.phase() == PmtuPhase::SearchComplete {
            break;
        }
    }
    assert_eq!(c_link.phase(), PmtuPhase::SearchComplete);
    let discovered = c_link.confirmed_mtu();
    assert!(
        (1344..=1360).contains(&discovered),
        "expected discovered PLPMTU within 16 B of 1360, got {discovered}"
    );

    // Test exact `TrySendError` rollback (stripping 1 B `0x01` prefix) + `MtuTooSmall` scaling!
    let sample = b"pmtu-rollback-test";
    let pkt = PacketBuf::from_payload(sample);
    let orig_h = pkt.headroom();
    let orig_t = pkt.tailroom();
    a_to_b
        .fail_next
        .lock()
        .unwrap()
        .push_back(CoreError::WouldBlock);
    let err = c_link.try_send(pkt).unwrap_err();
    assert_eq!(err.error, CoreError::WouldBlock);
    assert_eq!(err.packet.payload(), sample);
    assert_eq!(err.packet.headroom(), orig_h);
    assert_eq!(err.packet.tailroom(), orig_t);

    let pkt2 = PacketBuf::from_payload(sample);
    a_to_b
        .fail_next
        .lock()
        .unwrap()
        .push_back(CoreError::MtuTooSmall(1300));
    let mtu_err = c_link.try_send(pkt2).unwrap_err();
    assert_eq!(mtu_err.error, CoreError::MtuTooSmall(1299));
    assert_eq!(mtu_err.packet.payload(), sample);
    assert_eq!(mtu_err.packet.headroom(), orig_h);
    assert_eq!(mtu_err.packet.tailroom(), orig_t);
    assert!(c_link.confirmed_mtu() <= 1299);

    // Re-converge above baseline, then simulate a path blackhole dropping packets > 1233 B!
    a_to_b.wire_cap.store(1233, Ordering::Release);
    // Advance past `reprobe_interval (30 s)` + `blackhole_threshold (3) * probe_timeout (500 ms)`.
    tr.advance_and_drive(Duration::from_secs(30));
    for _ in 0..8 {
        tr.advance_and_drive(Duration::from_millis(500));
    }

    assert_eq!(
        c_link.confirmed_mtu(),
        DATAGRAM_MTU,
        "blackhole detection MUST fall back cleanly to baseline DATAGRAM_MTU (1232)"
    );
    assert!(c_link.stats().blackholes_detected >= 1);
}

struct EmsgsizePipe {
    q: Mutex<VecDeque<PacketBuf>>,
    waker: Mutex<Option<Waker>>,
    wire_cap: AtomicU16,
}

impl EmsgsizePipe {
    fn new(cap: u16) -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::new()),
            waker: Mutex::new(None),
            wire_cap: AtomicU16::new(cap),
        })
    }

    fn send(&self, pkt: PacketBuf) -> Result<(), TrySendError> {
        let cap = usize::from(self.wire_cap.load(Ordering::Acquire));
        if pkt.len() > cap {
            // Simulate macOS/FreeBSD/Windows `EMSGSIZE` fallback reporting `pkt.len() - 1`
            // without exposing the kernel's true path MTU!
            let bound = u16::try_from(pkt.len().saturating_sub(1)).unwrap_or(u16::MAX);
            return Err(TrySendError::new(CoreError::MtuTooSmall(bound), pkt));
        }
        self.q.lock().unwrap().push_back(pkt);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Some(pkt) = self.q.lock().unwrap().pop_front() {
            return Poll::Ready(Ok(pkt));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Clone)]
struct EmsgsizeLink {
    link_id: LinkId,
    caps: ChannelCaps,
    tx: Arc<EmsgsizePipe>,
    rx: Arc<EmsgsizePipe>,
}

impl DatagramLink for EmsgsizeLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }
    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Poll::Ready(Ok(()))
    }
    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.tx.send(packet)
    }
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.rx.poll_recv(cx)
    }
    fn source_tag(&self) -> [u8; 16] {
        [0xAA; 16]
    }
    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

#[derive(Clone)]
struct EmsgsizeCarrier(EmsgsizeLink);
impl DatagramCarrier for EmsgsizeCarrier {
    type Link = EmsgsizeLink;
    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }
    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        Ok(self.0.clone())
    }
}

struct EmsgsizeListener(Mutex<Option<EmsgsizeLink>>);
impl DatagramListener for EmsgsizeListener {
    type Link = EmsgsizeLink;
    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        if let Some(l) = self.0.lock().unwrap().take() {
            Ok(l)
        } else {
            core::future::pending().await
        }
    }
}

/// Regression test for `ST-14`: when `inner.try_send` returns `MtuTooSmall(pkt.len() - 1)`
/// (no kernel PMTU hint) after the path shrinks from `1450 B` to `1280 B`, `PmtuLink` must
/// converge promptly to `<= 1280 B` (within seconds, not 85 minutes of 30 s sleeps) both
/// during `Verifying` and on data `MtuTooSmall` in `SearchComplete`.
#[test]
fn st14_pmtu_minus_one_fallback_converges_promptly_on_path_shrink() {
    // Subcase A: Path shrinks from 1450 B to 1280 B and is caught during `Verifying`.
    {
        let tr = TestRuntime::new();
        let a_to_b = EmsgsizePipe::new(1451); // 1450 B payload + 1 B PMTU_DATA
        let b_to_a = EmsgsizePipe::new(1451);
        let (_tx_a, rx_a) = MtuWatch::channel(1451);
        let (_tx_b, rx_b) = MtuWatch::channel(1451);
        let link_a = EmsgsizeLink {
            link_id: LinkId::allocate(),
            caps: ChannelCaps::dynamic(1451, false, rx_a),
            tx: Arc::clone(&a_to_b),
            rx: Arc::clone(&b_to_a),
        };
        let link_b = EmsgsizeLink {
            link_id: LinkId::allocate(),
            caps: ChannelCaps::dynamic(1451, false, rx_b),
            tx: Arc::clone(&b_to_a),
            rx: Arc::clone(&a_to_b),
        };

        let carrier = PmtuCarrier::new(EmsgsizeCarrier(link_a), PmtuConfig::default(), tr.runtime.clone());
        let listener = PmtuListener::new(
            EmsgsizeListener(Mutex::new(Some(link_b))),
            PmtuConfig::default().with_probe_enabled(false),
            tr.runtime.clone(),
        );
        let c_link = tr.spawner.try_block_on(carrier.open_link(b"p")).unwrap().unwrap();
        let _s_link = tr.spawner.try_block_on(listener.accept_link()).unwrap().unwrap();

        tr.drive_until_idle();
        assert_eq!(c_link.phase(), PmtuPhase::SearchComplete);
        assert_eq!(c_link.confirmed_mtu(), 1450);

        // Shrink path to 1280 B payload (1281 B wire)!
        a_to_b.wire_cap.store(1281, Ordering::Release);
        b_to_a.wire_cap.store(1281, Ordering::Release);

        // Trigger the periodic `Verifying` probe after 30 s, then advance at most 2 seconds.
        tr.advance_and_drive(Duration::from_secs(30));
        tr.advance_and_drive(Duration::from_secs(2));

        assert_eq!(c_link.phase(), PmtuPhase::SearchComplete);
        let converged = c_link.confirmed_mtu();
        assert!(
            (1264..=1280).contains(&converged),
            "expected prompt convergence near 1280 B during Verifying, got {converged}"
        );
        assert!(c_link.stats().blackholes_detected >= 1);
    }

    // Subcase B: Path shrinks from 1450 B to 1280 B and is hit by data `try_send` in `SearchComplete`.
    {
        let tr = TestRuntime::new();
        let a_to_b = EmsgsizePipe::new(1451);
        let b_to_a = EmsgsizePipe::new(1451);
        let (_tx_a, rx_a) = MtuWatch::channel(1451);
        let (_tx_b, rx_b) = MtuWatch::channel(1451);
        let link_a = EmsgsizeLink {
            link_id: LinkId::allocate(),
            caps: ChannelCaps::dynamic(1451, false, rx_a),
            tx: Arc::clone(&a_to_b),
            rx: Arc::clone(&b_to_a),
        };
        let link_b = EmsgsizeLink {
            link_id: LinkId::allocate(),
            caps: ChannelCaps::dynamic(1451, false, rx_b),
            tx: Arc::clone(&b_to_a),
            rx: Arc::clone(&a_to_b),
        };

        let carrier = PmtuCarrier::new(EmsgsizeCarrier(link_a), PmtuConfig::default(), tr.runtime.clone());
        let listener = PmtuListener::new(
            EmsgsizeListener(Mutex::new(Some(link_b))),
            PmtuConfig::default().with_probe_enabled(false),
            tr.runtime.clone(),
        );
        let c_link = tr.spawner.try_block_on(carrier.open_link(b"p2")).unwrap().unwrap();
        let _s_link = tr.spawner.try_block_on(listener.accept_link()).unwrap().unwrap();

        tr.drive_until_idle();
        assert_eq!(c_link.phase(), PmtuPhase::SearchComplete);
        assert_eq!(c_link.confirmed_mtu(), 1450);

        // Shrink path to 1280 B payload (1281 B wire), then send a 1450 B data packet!
        a_to_b.wire_cap.store(1281, Ordering::Release);
        b_to_a.wire_cap.store(1281, Ordering::Release);
        let big = PacketBuf::from_payload(&vec![0x42u8; 1450]);
        let err = c_link.try_send(big).unwrap_err();
        assert!(matches!(err.error, CoreError::MtuTooSmall(_)));

        // Without waiting 30 s, advancing just 1 s must converge cleanly to ~1280 B!
        tr.advance_and_drive(Duration::from_secs(1));
        assert_eq!(c_link.phase(), PmtuPhase::SearchComplete);
        let converged = c_link.confirmed_mtu();
        assert!(
            (1264..=1280).contains(&converged),
            "expected prompt convergence near 1280 B after data MtuTooSmall, got {converged}"
        );
        // Verify a 1264 B packet now sends cleanly with zero blackhole!
        c_link
            .try_send(PacketBuf::from_payload(&vec![0x77u8; usize::from(converged)]))
            .expect("post-convergence send must succeed");
    }
}
