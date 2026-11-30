//! Runtime-agnostic cleanroom reliable byte stream over any [`DatagramLink`] (`0x01..=0x04`,
//! extension [`STREAM_OVER_DGRAM_EXTENSION`]).
//!
//! # Wire Format (`0x01..=0x04`)
//!
//! - `0x01` (`ST_OVER_DG_SYN` — `SYN` / `SYN_ACK`, exact `16 B`):
//!   `[0x01 | flags:1B (bit0=ACK) | conn_id:4B | isn:4B | win:4B | mss:2B]`
//! - `0x02` (`ST_OVER_DG_DATA`, `12 B` header + payload):
//!   `[0x02 | flags:1B (bit0=FIN) | conn_id:4B | byte_seq:4B | len:2B | payload...]`
//! - `0x03` (`ST_OVER_DG_ACK`, `14 B + 8*N`, `N <= 4`):
//!   `[0x03 | sack_count:1B | conn_id:4B | cum_ack:4B | rcv_win:4B | (sack_start:4B, sack_end:4B)*]`
//! - `0x04` (`ST_OVER_DG_RST`, exact `10 B`):
//!   `[0x04 | reason:1B | conn_id:4B | byte_seq:4B]`
//!
//! # 32-Bit Byte-Offset Sequence Numbers & Live-PMTU Shrink Re-Segmentation
//!
//! Unacknowledged outbound bytes live in a contiguous byte ring indexed by wrapping 32-bit
//! `byte_seq` offsets rather than frozen packet buffers. Whenever the underlying link's live
//! [`MtuWatch`] shrinks mid-flight (or `try_send` returns [`CoreError::MtuTooSmall`]),
//! retransmissions and new segments dynamically re-segment to `live_mtu.saturating_sub(12)` —
//! eliminating PMTU-shrink deadlocks completely.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, IntoStreamHalves, MtuWatch,
    PadPolicy, StreamCarrier, StreamListener, StreamRead, StreamWrite, TrySendError,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime};
use confluence_core::{CoreError, LinkId, PacketBuf};
use rand_core::{OsRng, RngCore};

use crate::sync::{
    BoundedQueue, NotifyFlag, QueuePushError, SharedPadPolicyOverride, WakeSignal, lock_unpoisoned,
    sleep_or_shutdown, yield_once,
};

/// Extension name used when multiplexing `StreamOverDgram` over a `0xFF` extension demuxer.
pub const STREAM_OVER_DGRAM_EXTENSION: &str = "confluence-std-stream-over-dgram-v1";
/// Local `StreamOverDgram` opcode: ARQ `SYN` / `SYN_ACK` 3-way handshake frame.
pub const ST_OVER_DG_SYN: u8 = 0x01;
/// Local `StreamOverDgram` opcode: ARQ 32-bit byte-offset data segment + `FIN` flag.
pub const ST_OVER_DG_DATA: u8 = 0x02;
/// Local `StreamOverDgram` opcode: cumulative ACK + SACK blocks + receive window.
pub const ST_OVER_DG_ACK: u8 = 0x03;
/// Local `StreamOverDgram` opcode: immediate connection reset.
pub const ST_OVER_DG_RST: u8 = 0x04;

/// `ST_OVER_DG_DATA` `flags` bit 0 signaling clean outbound half-close (`FIN`).
pub const SOD_FLAG_FIN: u8 = 0x01;

/// Wire header size in bytes for `ST_OVER_DG_DATA` (`0x02`) segments (`12 B`).
pub const SOD_DATA_HEADER_LEN: usize = 12;

const SOD_SYN_FLAG_ACK: u8 = 0x01;
const SOD_SYN_LEN: usize = 16;
const SOD_ACK_BASE_LEN: usize = 14;
const SOD_RST_LEN: usize = 10;
const MAX_SACK_BLOCKS: usize = 4;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_LINK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MIN_RTO: Duration = Duration::from_millis(50);
const DEFAULT_MAX_RTO: Duration = Duration::from_secs(5);
const DEFAULT_INITIAL_RTO: Duration = Duration::from_millis(200);
const DEFAULT_DELAYED_ACK_MAX: Duration = Duration::from_millis(10);
const DEFAULT_SEND_BUF_CAP: usize = 64 * 1024;
const DEFAULT_RECV_BUF_CAP: usize = 64 * 1024;
const DEFAULT_MAX_STREAMS_PER_LINK: usize = 256;
const DEFAULT_MAX_LINKS: usize = 1024;
const DEFAULT_ACCEPT_QUEUE_CAP: usize = 256;
const CLOCK_GRANULARITY_NS: u64 = 1_000_000; // 1 ms
const FAST_RETRANSMIT_THRESHOLD: u32 = 3;
const MAX_PENDING_RSTS: usize = 64;
const MAX_TX_PER_STEP: usize = 32;
const MAX_RX_PER_STEP: usize = 32;
const MAX_DRIVER_BURST: usize = 32;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// Wrapping 32-Bit Byte-Offset Arithmetic
// ---------------------------------------------------------------------------

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
const fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[inline]
const fn seq_dist(from: u32, to: u32) -> u32 {
    to.wrapping_sub(from)
}

#[inline]
const fn seq_min(a: u32, b: u32) -> u32 {
    if seq_le(a, b) { a } else { b }
}

#[inline]
const fn seq_max(a: u32, b: u32) -> u32 {
    if seq_ge(a, b) { a } else { b }
}

// ---------------------------------------------------------------------------
// Configuration, Opening Predicate & Telemetry
// ---------------------------------------------------------------------------

/// Timing, buffer, and multiplexing configuration for [`StreamOverDgramCarrier`] and
/// [`StreamOverDgramListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SodConfig {
    /// Maximum duration for 3-way `SYN -> SYN_ACK -> ACK` handshake (default: `5 s`).
    pub connect_timeout: Duration,
    /// Maximum idle / unacked stall duration before aborting with `UnexpectedEof` (default: `15 s`).
    pub idle_timeout: Duration,
    /// Maximum idle time a link multiplexer stays alive with zero active streams (default: `30 s`).
    pub link_idle_timeout: Duration,
    /// Minimum Jacobson/Karels RTO floor (default: `50 ms`).
    pub min_rto: Duration,
    /// Maximum Jacobson/Karels RTO ceiling (default: `5 s`).
    pub max_rto: Duration,
    /// Initial RTO prior to first RTT measurement (default: `200 ms`).
    pub initial_rto: Duration,
    /// Delayed ACK upper bound before emitting an immediate ACK (default: `10 ms`).
    pub delayed_ack_max: Duration,
    /// Maximum outbound application byte buffer capacity per stream (default: `64 KiB`).
    pub send_buf_cap: usize,
    /// Maximum inbound receive window / reorder buffer capacity per stream (default: `64 KiB`).
    pub recv_buf_cap: usize,
    /// Maximum concurrent streams multiplexed over a single [`DatagramLink`] (default: `256`).
    pub max_streams_per_link: usize,
    /// Maximum cached underlying links tracked by a carrier (default: `1024`).
    pub max_links: usize,
    /// Bounded ready-stream accept queue capacity on [`StreamOverDgramListener`] (default: `256`).
    pub accept_queue_cap: usize,
}

impl Default for SodConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            link_idle_timeout: DEFAULT_LINK_IDLE_TIMEOUT,
            min_rto: DEFAULT_MIN_RTO,
            max_rto: DEFAULT_MAX_RTO,
            initial_rto: DEFAULT_INITIAL_RTO,
            delayed_ack_max: DEFAULT_DELAYED_ACK_MAX,
            send_buf_cap: DEFAULT_SEND_BUF_CAP,
            recv_buf_cap: DEFAULT_RECV_BUF_CAP,
            max_streams_per_link: DEFAULT_MAX_STREAMS_PER_LINK,
            max_links: DEFAULT_MAX_LINKS,
            accept_queue_cap: DEFAULT_ACCEPT_QUEUE_CAP,
        }
    }
}

impl SodConfig {
    /// Returns a copy with all fields clamped to safe positive bounds.
    #[must_use]
    pub fn clamped(self) -> Self {
        let min_rto = self.min_rto.max(Duration::from_millis(1));
        let max_rto = self.max_rto.max(min_rto);
        let initial_rto = self.initial_rto.clamp(min_rto, max_rto);
        Self {
            connect_timeout: self.connect_timeout.max(Duration::from_millis(10)),
            idle_timeout: self.idle_timeout.max(Duration::from_millis(10)),
            link_idle_timeout: self.link_idle_timeout.max(Duration::from_millis(10)),
            min_rto,
            max_rto,
            initial_rto,
            delayed_ack_max: self.delayed_ack_max.max(Duration::from_millis(1)),
            send_buf_cap: self.send_buf_cap.max(4096),
            recv_buf_cap: self.recv_buf_cap.max(4096),
            max_streams_per_link: self.max_streams_per_link.max(1),
            max_links: self.max_links.max(1),
            accept_queue_cap: self.accept_queue_cap.max(1),
        }
    }
}

/// Stack-only opening predicate for Pattern A UDP listeners wrapping [`StreamOverDgramListener`].
///
/// Validates byte 0 (`0x01` `ST_OVER_DG_SYN`), exact 16-byte header length, and `ACK == 0`
/// without heap allocation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SodOpeningPredicate;

impl SodOpeningPredicate {
    /// Returns `true` iff `wire` is a structurally valid `ST_OVER_DG_SYN` initiation frame.
    #[must_use]
    pub fn matches(wire: &[u8]) -> bool {
        wire.len() == SOD_SYN_LEN && wire[0] == ST_OVER_DG_SYN && (wire[1] & SOD_SYN_FLAG_ACK) == 0
    }

    /// Converts this predicate into a closure suitable for Pattern A UDP listeners.
    pub fn into_fn(self) -> impl Fn(&[u8]) -> bool + Send + Sync + 'static {
        Self::matches
    }
}

/// Lock-free telemetry counters exported by [`SodStream::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SodStats {
    /// Total `DATA` segments transmitted (initial + retransmitted).
    pub data_tx_total: u64,
    /// Total `DATA` segments received.
    pub data_rx_total: u64,
    /// Total RTO-triggered retransmissions.
    pub rto_retransmits_total: u64,
    /// Total 3-SACK fast retransmissions.
    pub fast_retransmits_total: u64,
    /// Total times live MTU shrinks re-segmented outbound flight.
    pub resegmentations_total: u64,
}

#[derive(Default)]
struct SodCounters {
    data_tx_total: AtomicU64,
    data_rx_total: AtomicU64,
    rto_retransmits_total: AtomicU64,
    fast_retransmits_total: AtomicU64,
    resegmentations_total: AtomicU64,
}

impl SodCounters {
    fn snapshot(&self) -> SodStats {
        SodStats {
            data_tx_total: self.data_tx_total.load(Ordering::Relaxed),
            data_rx_total: self.data_rx_total.load(Ordering::Relaxed),
            rto_retransmits_total: self.rto_retransmits_total.load(Ordering::Relaxed),
            fast_retransmits_total: self.fast_retransmits_total.load(Ordering::Relaxed),
            resegmentations_total: self.resegmentations_total.load(Ordering::Relaxed),
        }
    }
}

// ---------------------------------------------------------------------------
// Wire Frame Codec (`0x01..=0x04`)
// ---------------------------------------------------------------------------

enum WireFrame<'a> {
    Syn {
        is_ack: bool,
        conn_id: u32,
        isn: u32,
        win: u32,
        mss: u16,
    },
    Data {
        fin: bool,
        conn_id: u32,
        byte_seq: u32,
        payload: &'a [u8],
    },
    Ack {
        conn_id: u32,
        cum_ack: u32,
        rcv_win: u32,
        sacks: [(u32, u32); MAX_SACK_BLOCKS],
        sack_count: usize,
    },
    Rst {
        conn_id: u32,
    },
}

#[inline]
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn decode_wire_frame(wire: &[u8]) -> Option<WireFrame<'_>> {
    let &op = wire.first()?;
    match op {
        ST_OVER_DG_SYN if wire.len() == SOD_SYN_LEN => Some(WireFrame::Syn {
            is_ack: (wire[1] & SOD_SYN_FLAG_ACK) != 0,
            conn_id: u32_be(&wire[2..6]),
            isn: u32_be(&wire[6..10]),
            win: u32_be(&wire[10..14]),
            mss: u16_be(&wire[14..16]),
        }),
        ST_OVER_DG_DATA if wire.len() >= SOD_DATA_HEADER_LEN => {
            let declared_len = usize::from(u16_be(&wire[10..12]));
            if wire.len() != SOD_DATA_HEADER_LEN + declared_len {
                return None;
            }
            Some(WireFrame::Data {
                fin: (wire[1] & SOD_FLAG_FIN) != 0,
                conn_id: u32_be(&wire[2..6]),
                byte_seq: u32_be(&wire[6..10]),
                payload: &wire[SOD_DATA_HEADER_LEN..],
            })
        }
        ST_OVER_DG_ACK if wire.len() >= SOD_ACK_BASE_LEN => {
            let sack_count = usize::from(wire[1]);
            if sack_count > MAX_SACK_BLOCKS || wire.len() != SOD_ACK_BASE_LEN + 8 * sack_count {
                return None;
            }
            let mut sacks = [(0u32, 0u32); MAX_SACK_BLOCKS];
            for (i, slot) in sacks.iter_mut().enumerate().take(sack_count) {
                let off = SOD_ACK_BASE_LEN + i * 8;
                *slot = (u32_be(&wire[off..off + 4]), u32_be(&wire[off + 4..off + 8]));
            }
            Some(WireFrame::Ack {
                conn_id: u32_be(&wire[2..6]),
                cum_ack: u32_be(&wire[6..10]),
                rcv_win: u32_be(&wire[10..14]),
                sacks,
                sack_count,
            })
        }
        ST_OVER_DG_RST if wire.len() == SOD_RST_LEN => Some(WireFrame::Rst {
            conn_id: u32_be(&wire[2..6]),
        }),
        _ => None,
    }
}

fn encode_syn(is_ack: bool, conn_id: u32, isn: u32, win: u32, mss: u16) -> PacketBuf {
    let mut pkt = PacketBuf::with_payload_len(SOD_SYN_LEN);
    let b = pkt.payload_mut();
    b[0] = ST_OVER_DG_SYN;
    b[1] = if is_ack { SOD_SYN_FLAG_ACK } else { 0 };
    b[2..6].copy_from_slice(&conn_id.to_be_bytes());
    b[6..10].copy_from_slice(&isn.to_be_bytes());
    b[10..14].copy_from_slice(&win.to_be_bytes());
    b[14..16].copy_from_slice(&mss.to_be_bytes());
    pkt
}

fn encode_data(fin: bool, conn_id: u32, byte_seq: u32, payload: &[u8]) -> PacketBuf {
    let len_u16 = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let len = usize::from(len_u16);
    let mut pkt = PacketBuf::with_payload_len(SOD_DATA_HEADER_LEN + len);
    let b = pkt.payload_mut();
    b[0] = ST_OVER_DG_DATA;
    b[1] = if fin { SOD_FLAG_FIN } else { 0 };
    b[2..6].copy_from_slice(&conn_id.to_be_bytes());
    b[6..10].copy_from_slice(&byte_seq.to_be_bytes());
    b[10..12].copy_from_slice(&len_u16.to_be_bytes());
    b[SOD_DATA_HEADER_LEN..].copy_from_slice(&payload[..len]);
    pkt
}

fn encode_ack(conn_id: u32, cum_ack: u32, rcv_win: u32, sacks: &[(u32, u32)]) -> PacketBuf {
    let count = sacks.len().min(MAX_SACK_BLOCKS);
    let mut pkt = PacketBuf::with_payload_len(SOD_ACK_BASE_LEN + 8 * count);
    let b = pkt.payload_mut();
    b[0] = ST_OVER_DG_ACK;
    b[1] = count as u8;
    b[2..6].copy_from_slice(&conn_id.to_be_bytes());
    b[6..10].copy_from_slice(&cum_ack.to_be_bytes());
    b[10..14].copy_from_slice(&rcv_win.to_be_bytes());
    for (i, &(start, end)) in sacks.iter().take(count).enumerate() {
        let off = SOD_ACK_BASE_LEN + i * 8;
        b[off..off + 4].copy_from_slice(&start.to_be_bytes());
        b[off + 4..off + 8].copy_from_slice(&end.to_be_bytes());
    }
    pkt
}

fn encode_rst(reason: u8, conn_id: u32, byte_seq: u32) -> PacketBuf {
    let mut pkt = PacketBuf::with_payload_len(SOD_RST_LEN);
    let b = pkt.payload_mut();
    b[0] = ST_OVER_DG_RST;
    b[1] = reason;
    b[2..6].copy_from_slice(&conn_id.to_be_bytes());
    b[6..10].copy_from_slice(&byte_seq.to_be_bytes());
    pkt
}

// ---------------------------------------------------------------------------
// Jacobson / Karels RTO Estimator
// ---------------------------------------------------------------------------

struct RttEstimator {
    has_sample: bool,
    srtt_ns: u64,
    rttvar_ns: u64,
    rto_ns: u64,
    min_rto_ns: u64,
    max_rto_ns: u64,
}

impl RttEstimator {
    fn new(config: SodConfig) -> Self {
        let min_rto_ns = u64::try_from(config.min_rto.as_nanos()).unwrap_or(u64::MAX);
        let max_rto_ns = u64::try_from(config.max_rto.as_nanos()).unwrap_or(u64::MAX);
        let init_ns = u64::try_from(config.initial_rto.as_nanos()).unwrap_or(u64::MAX);
        Self {
            has_sample: false,
            srtt_ns: init_ns,
            rttvar_ns: init_ns / 2,
            rto_ns: init_ns.clamp(min_rto_ns, max_rto_ns),
            min_rto_ns,
            max_rto_ns,
        }
    }

    fn record_sample(&mut self, rtt: Duration) {
        let sample = u64::try_from(rtt.as_nanos())
            .unwrap_or(self.max_rto_ns)
            .max(1);
        if !self.has_sample {
            self.has_sample = true;
            self.srtt_ns = sample;
            self.rttvar_ns = sample / 2;
        } else {
            let diff = self.srtt_ns.abs_diff(sample);
            self.rttvar_ns = (self.rttvar_ns.saturating_mul(3).saturating_add(diff)) / 4;
            self.srtt_ns = (self.srtt_ns.saturating_mul(7).saturating_add(sample)) / 8;
        }
        let k_var = self.rttvar_ns.saturating_mul(4).max(CLOCK_GRANULARITY_NS);
        self.rto_ns = self
            .srtt_ns
            .saturating_add(k_var)
            .clamp(self.min_rto_ns, self.max_rto_ns);
    }

    fn backoff(&mut self) {
        self.rto_ns = self
            .rto_ns
            .saturating_mul(2)
            .clamp(self.min_rto_ns, self.max_rto_ns);
    }

    fn rto(&self) -> Duration {
        Duration::from_nanos(self.rto_ns)
    }
}

// ---------------------------------------------------------------------------
// Per-Connection Byte-Offset ARQ State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnPhase {
    SynSent {
        started_at: MonotonicTime,
        next_tx_at: MonotonicTime,
        backoff: Duration,
    },
    SynReceived {
        peer_isn: u32,
        started_at: MonotonicTime,
        next_tx_at: MonotonicTime,
        backoff: Duration,
    },
    Established,
    TimeWait {
        expires_at: MonotonicTime,
    },
    Dead,
}

enum TxAction {
    Packet { pkt: PacketBuf, commit: TxCommit },
}

enum TxCommit {
    Syn,
    SynAck,
    Ack,
    KeepaliveAck,
    Data {
        end_seq: u32,
        is_rtx: bool,
        wire_len: usize,
    },
}

struct DialWaiterState {
    result: Option<Result<(), CoreError>>,
    waker: Option<Waker>,
}

struct DialWaiter {
    state: Mutex<DialWaiterState>,
}

impl DialWaiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(DialWaiterState {
                result: None,
                waker: None,
            }),
        }
    }

    fn complete(&self, res: Result<(), CoreError>, wakers: &mut Vec<Waker>) {
        let mut st = lock_unpoisoned(&self.state);
        if st.result.is_none() {
            st.result = Some(res);
            if let Some(w) = st.waker.take() {
                wakers.push(w);
            }
        }
    }

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let mut st = lock_unpoisoned(&self.state);
        if let Some(ref res) = st.result {
            return Poll::Ready(res.clone());
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct InboundSynParams {
    conn_id: u32,
    local_isn: u32,
    peer_isn: u32,
    peer_win: u32,
    peer_mss: u16,
}

struct SodConn {
    conn_id: u32,
    phase: ConnPhase,
    config: SodConfig,
    counters: Arc<SodCounters>,
    dial_waiter: Option<Arc<DialWaiter>>,

    // Send side (32-bit byte-offset sequence space)
    local_isn: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_buf: VecDeque<u8>,
    local_fin_seq: Option<u32>,
    rtx_cursor: Option<u32>,
    rtx_limit: u32,
    sacked_ranges: Vec<(u32, u32)>,
    dup_sack_count: u32,
    fast_rtx_target: Option<u32>,
    peer_rwnd: u32,
    peer_mss: u16,

    // Congestion control (AIMD, byte units)
    cwnd: usize,
    ssthresh: usize,
    ca_acked_acc: usize,

    // RTO & RTT timing (Karn's algorithm)
    rtt: RttEstimator,
    rtt_sample: Option<(u32, MonotonicTime)>,
    rto_deadline: Option<MonotonicTime>,
    persist_deadline: Option<MonotonicTime>,
    stall_since: Option<MonotonicTime>,
    last_rx_at: MonotonicTime,
    last_keepalive_at: MonotonicTime,
    last_sent_wire_len: usize,

    // Receive side (32-bit byte-offset reorder buffer)
    rcv_nxt: u32,
    rcv_ready: VecDeque<u8>,
    rcv_ooo: Vec<(u32, Vec<u8>)>,
    rcv_ooo_bytes: usize,
    peer_fin_seq: Option<u32>,
    peer_fin_reached: bool,

    // Delayed ACK
    ack_immediate: bool,
    ack_deadline: Option<MonotonicTime>,
    unacked_rx_segs: u32,

    // Stream half lifecycle & wakers
    read_dropped: bool,
    write_dropped: bool,
    terminal_error: Option<CoreError>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    shutdown_waker: Option<Waker>,
}

impl SodConn {
    fn new_outbound(
        conn_id: u32,
        local_isn: u32,
        now: MonotonicTime,
        config: SodConfig,
        link_mtu: u16,
        dial_waiter: Arc<DialWaiter>,
    ) -> Self {
        let init_mss = Self::compute_mss(link_mtu, u16::MAX);
        Self {
            conn_id,
            phase: ConnPhase::SynSent {
                started_at: now,
                next_tx_at: now,
                backoff: config.initial_rto,
            },
            config,
            counters: Arc::new(SodCounters::default()),
            dial_waiter: Some(dial_waiter),
            local_isn,
            snd_una: local_isn,
            snd_nxt: local_isn,
            snd_buf: VecDeque::new(),
            local_fin_seq: None,
            rtx_cursor: None,
            rtx_limit: local_isn,
            sacked_ranges: Vec::new(),
            dup_sack_count: 0,
            fast_rtx_target: None,
            peer_rwnd: config.recv_buf_cap as u32,
            peer_mss: u16::MAX,
            cwnd: init_mss.saturating_mul(4).max(init_mss.saturating_mul(2)),
            ssthresh: config.send_buf_cap,
            ca_acked_acc: 0,
            rtt: RttEstimator::new(config),
            rtt_sample: None,
            rto_deadline: None,
            persist_deadline: None,
            stall_since: None,
            last_rx_at: now,
            last_keepalive_at: now,
            last_sent_wire_len: 0,
            rcv_nxt: 0,
            rcv_ready: VecDeque::new(),
            rcv_ooo: Vec::new(),
            rcv_ooo_bytes: 0,
            peer_fin_seq: None,
            peer_fin_reached: false,
            ack_immediate: false,
            ack_deadline: None,
            unacked_rx_segs: 0,
            read_dropped: false,
            write_dropped: false,
            terminal_error: None,
            read_waker: None,
            write_waker: None,
            shutdown_waker: None,
        }
    }

    fn new_inbound(
        params: InboundSynParams,
        now: MonotonicTime,
        config: SodConfig,
        link_mtu: u16,
    ) -> Self {
        let InboundSynParams {
            conn_id,
            local_isn,
            peer_isn,
            peer_win,
            peer_mss,
        } = params;
        let init_mss = Self::compute_mss(link_mtu, peer_mss);
        Self {
            conn_id,
            phase: ConnPhase::SynReceived {
                peer_isn,
                started_at: now,
                next_tx_at: now,
                backoff: config.initial_rto,
            },
            config,
            counters: Arc::new(SodCounters::default()),
            dial_waiter: None,
            local_isn,
            snd_una: local_isn,
            snd_nxt: local_isn,
            snd_buf: VecDeque::new(),
            local_fin_seq: None,
            rtx_cursor: None,
            rtx_limit: local_isn,
            sacked_ranges: Vec::new(),
            dup_sack_count: 0,
            fast_rtx_target: None,
            peer_rwnd: peer_win,
            peer_mss: peer_mss.max(1),
            cwnd: init_mss.saturating_mul(4).max(init_mss.saturating_mul(2)),
            ssthresh: config.send_buf_cap,
            ca_acked_acc: 0,
            rtt: RttEstimator::new(config),
            rtt_sample: None,
            rto_deadline: None,
            persist_deadline: None,
            stall_since: None,
            last_rx_at: now,
            last_keepalive_at: now,
            last_sent_wire_len: 0,
            rcv_nxt: peer_isn,
            rcv_ready: VecDeque::new(),
            rcv_ooo: Vec::new(),
            rcv_ooo_bytes: 0,
            peer_fin_seq: None,
            peer_fin_reached: false,
            ack_immediate: false,
            ack_deadline: None,
            unacked_rx_segs: 0,
            read_dropped: false,
            write_dropped: false,
            terminal_error: None,
            read_waker: None,
            write_waker: None,
            shutdown_waker: None,
        }
    }

    #[inline]
    fn compute_mss(link_mtu: u16, peer_mss: u16) -> usize {
        let local_mss = link_mtu.saturating_sub(SOD_DATA_HEADER_LEN as u16).max(1);
        usize::from(local_mss.min(peer_mss.max(1)))
    }

    #[inline]
    fn live_mss(&self, link_mtu: u16) -> usize {
        Self::compute_mss(link_mtu, self.peer_mss)
    }

    #[inline]
    fn snd_end(&self) -> u32 {
        match self.local_fin_seq {
            Some(fin_seq) => fin_seq.wrapping_add(1),
            None => self.snd_una.wrapping_add(self.snd_buf.len() as u32),
        }
    }

    #[inline]
    fn fin_acked(&self) -> bool {
        self.local_fin_seq
            .is_some_and(|fin| seq_gt(self.snd_una, fin))
    }

    #[inline]
    fn rcv_window_avail(&self) -> u32 {
        let used = self.rcv_ready.len().saturating_add(self.rcv_ooo_bytes);
        self.config.recv_buf_cap.saturating_sub(used) as u32
    }

    #[inline]
    fn bytes_in_flight(&self) -> usize {
        let total = seq_dist(self.snd_una, self.snd_nxt) as usize;
        let sacked: usize = self
            .sacked_ranges
            .iter()
            .map(|&(s, e)| seq_dist(s, e) as usize)
            .sum();
        total.saturating_sub(sacked)
    }

    fn wake_all(&mut self, wakers: &mut Vec<Waker>) {
        if let Some(w) = self.read_waker.take() {
            wakers.push(w);
        }
        if let Some(w) = self.write_waker.take() {
            wakers.push(w);
        }
        if let Some(w) = self.shutdown_waker.take() {
            wakers.push(w);
        }
    }

    fn fail(&mut self, err: CoreError, wakers: &mut Vec<Waker>) {
        if self.terminal_error.is_none() {
            self.terminal_error = Some(err.clone());
        }
        let had_stream_handles = !matches!(
            self.phase,
            ConnPhase::SynSent { .. } | ConnPhase::SynReceived { .. }
        );
        self.phase = ConnPhase::Dead;
        if !had_stream_handles {
            self.read_dropped = true;
            self.write_dropped = true;
        }
        self.rto_deadline = None;
        self.persist_deadline = None;
        self.ack_deadline = None;
        if let Some(dw) = self.dial_waiter.take() {
            dw.complete(Err(err), wakers);
        }
        self.wake_all(wakers);
    }

    fn maybe_enter_time_wait(&mut self, now: MonotonicTime) {
        if self.phase == ConnPhase::Established
            && self.fin_acked()
            && self.peer_fin_reached
            && self.rcv_ready.is_empty()
            && self.read_dropped
            && self.write_dropped
        {
            let tw = (self.rtt.rto().saturating_mul(2)).min(Duration::from_millis(500));
            self.phase = ConnPhase::TimeWait {
                expires_at: now.saturating_add(tw),
            };
        }
    }

    fn on_mtu_shrink(&mut self, new_link_mtu: u16, now: MonotonicTime) {
        let new_mss = self.live_mss(new_link_mtu);
        if self.phase != ConnPhase::Established {
            return;
        }
        let new_wire_max = new_mss + SOD_DATA_HEADER_LEN;
        if seq_gt(self.snd_nxt, self.snd_una) && self.last_sent_wire_len > new_wire_max {
            // An unacked segment larger than the newly shrunk path MTU is in flight; trigger
            // immediate byte-offset re-segmentation on the next transmit step!
            self.rtx_cursor = Some(self.snd_una);
            self.rtx_limit = self.snd_nxt;
            self.rto_deadline = Some(now.saturating_add(self.rtt.rto()));
            self.counters
                .resegmentations_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn merge_sack_range(&mut self, start: u32, end: u32) -> bool {
        // Clamp strictly within (snd_una, snd_nxt].
        let s = seq_max(start, self.snd_una);
        let e = seq_min(end, self.snd_nxt);
        if !seq_lt(s, e) {
            return false;
        }
        let mut inserted_new = true;
        for &(es, ee) in &self.sacked_ranges {
            if seq_le(es, s) && seq_ge(ee, e) {
                inserted_new = false;
                break;
            }
        }
        self.sacked_ranges.push((s, e));
        let base = self.snd_una;
        self.sacked_ranges
            .sort_unstable_by_key(|&(a, _)| seq_dist(base, a));
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.sacked_ranges.len());
        for (a, b) in self.sacked_ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if seq_le(a, last.1) {
                    last.1 = seq_max(last.1, b);
                    continue;
                }
            }
            merged.push((a, b));
        }
        self.sacked_ranges = merged;
        inserted_new
    }

    fn trim_sacks_to_una(&mut self) {
        let una = self.snd_una;
        let mut kept = Vec::with_capacity(self.sacked_ranges.len());
        for (s, e) in self.sacked_ranges.drain(..) {
            if seq_gt(e, una) {
                kept.push((seq_max(s, una), e));
            }
        }
        self.sacked_ranges = kept;
    }

    fn process_ack(
        &mut self,
        cum_ack: u32,
        rcv_win: u32,
        sacks: &[(u32, u32)],
        now: MonotonicTime,
        link_mtu: u16,
        wakers: &mut Vec<Waker>,
    ) {
        self.last_rx_at = now;
        let old_rwnd = self.peer_rwnd;
        self.peer_rwnd = rcv_win;
        if old_rwnd == 0 && rcv_win > 0 {
            self.persist_deadline = None;
            if seq_lt(self.snd_nxt, self.snd_end()) {
                self.stall_since = None;
            }
        }

        let mss = self.live_mss(link_mtu);
        let max_valid_ack = self.snd_nxt;

        if seq_gt(cum_ack, self.snd_una) && seq_le(cum_ack, max_valid_ack) {
            let acked_seq_span = seq_dist(self.snd_una, cum_ack) as usize;
            let data_drain = acked_seq_span.min(self.snd_buf.len());
            self.snd_buf.drain(..data_drain);
            self.snd_una = cum_ack;
            self.trim_sacks_to_una();
            self.dup_sack_count = 0;
            self.fast_rtx_target = None;
            self.stall_since = None;

            // Advance retransmission cursor if ACK covered it.
            if let Some(cur) = self.rtx_cursor {
                if seq_le(cur, self.snd_una) {
                    if seq_lt(self.snd_una, self.rtx_limit) {
                        self.rtx_cursor = Some(self.snd_una);
                    } else {
                        self.rtx_cursor = None;
                    }
                }
            }

            // Karn's algorithm RTT sample.
            if let Some((sample_end, sent_at)) = self.rtt_sample {
                if seq_ge(cum_ack, sample_end) {
                    self.rtt
                        .record_sample(now.saturating_duration_since(sent_at));
                    self.rtt_sample = None;
                }
            }

            // AIMD congestion window growth.
            if self.cwnd < self.ssthresh {
                self.cwnd = self
                    .cwnd
                    .saturating_add(acked_seq_span)
                    .min(self.config.send_buf_cap);
            } else {
                self.ca_acked_acc = self.ca_acked_acc.saturating_add(acked_seq_span);
                if self.ca_acked_acc >= self.cwnd {
                    self.ca_acked_acc -= self.cwnd;
                    self.cwnd = self.cwnd.saturating_add(mss).min(self.config.send_buf_cap);
                }
            }

            // Reset or clear RTO timer.
            if seq_gt(self.snd_nxt, self.snd_una) {
                self.rto_deadline = Some(now.saturating_add(self.rtt.rto()));
            } else {
                self.rto_deadline = None;
            }

            if let Some(w) = self.write_waker.take() {
                wakers.push(w);
            }
            if self.fin_acked() {
                if let Some(w) = self.shutdown_waker.take() {
                    wakers.push(w);
                }
            }
            self.maybe_enter_time_wait(now);
        }

        // Process SACK ranges & 3-SACK fast retransmit.
        let mut any_sack = false;
        for &(s, e) in sacks {
            if seq_lt(s, e) && seq_gt(e, self.snd_una) && seq_le(s, self.snd_nxt) {
                let _ = self.merge_sack_range(s, e);
                any_sack = true;
            }
        }

        if any_sack && seq_gt(self.snd_nxt, self.snd_una) && !self.sacked_ranges.is_empty() {
            self.dup_sack_count = self.dup_sack_count.saturating_add(1);
            let sacked_bytes_above_una: usize = self
                .sacked_ranges
                .iter()
                .map(|&(s, e)| seq_dist(s, e) as usize)
                .sum();
            let sack_segs_threshold = mss.saturating_mul(FAST_RETRANSMIT_THRESHOLD as usize);
            let trigger_fast_rtx = self.dup_sack_count >= FAST_RETRANSMIT_THRESHOLD
                || sacked_bytes_above_una >= sack_segs_threshold;
            if trigger_fast_rtx && self.fast_rtx_target != Some(self.snd_una) {
                self.fast_rtx_target = Some(self.snd_una);
                self.ssthresh = (self.cwnd / 2).max(mss.saturating_mul(2));
                self.cwnd = self.ssthresh;
                self.rtx_cursor = Some(self.snd_una);
                self.rtx_limit = self.sacked_ranges[0].0;
                self.rtt_sample = None;
                self.counters
                    .fast_retransmits_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn process_data(
        &mut self,
        byte_seq: u32,
        payload: &[u8],
        fin: bool,
        now: MonotonicTime,
        wakers: &mut Vec<Waker>,
    ) {
        self.last_rx_at = now;
        let seg_end = byte_seq.wrapping_add(payload.len() as u32);
        let win_end = self.rcv_nxt.wrapping_add(self.rcv_window_avail());

        // Handle duplicate/old segments by scheduling an immediate ACK so peer's una advances.
        if !payload.is_empty() && seq_le(seg_end, self.rcv_nxt) {
            self.ack_immediate = true;
            return;
        }
        if fin && self.peer_fin_reached {
            self.ack_immediate = true;
            return;
        }

        let mut in_order_progress = false;
        let mut out_of_order = false;

        if !payload.is_empty() {
            // Trim prefix < rcv_nxt and suffix > win_end.
            let trim_start = if seq_lt(byte_seq, self.rcv_nxt) {
                seq_dist(byte_seq, self.rcv_nxt) as usize
            } else {
                0
            };
            let clamped_start = byte_seq.wrapping_add(trim_start as u32);
            if seq_lt(clamped_start, win_end) {
                let max_take = seq_dist(clamped_start, win_end) as usize;
                let avail = payload.len().saturating_sub(trim_start).min(max_take);
                if avail > 0 {
                    let slice = &payload[trim_start..trim_start + avail];
                    if clamped_start == self.rcv_nxt {
                        self.rcv_ready.extend(slice);
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(avail as u32);
                        in_order_progress = true;
                    } else {
                        self.insert_ooo(clamped_start, slice);
                        out_of_order = true;
                    }
                }
            }
        }

        if fin && !self.peer_fin_reached && self.peer_fin_seq.is_none() {
            self.peer_fin_seq = Some(seg_end);
        }

        // Drain contiguous OOO segments into `rcv_ready`.
        while let Some((start, _)) = self.rcv_ooo.first() {
            if seq_gt(*start, self.rcv_nxt) {
                break;
            }
            let (s, bytes) = self.rcv_ooo.remove(0);
            self.rcv_ooo_bytes = self.rcv_ooo_bytes.saturating_sub(bytes.len());
            let end = s.wrapping_add(bytes.len() as u32);
            if seq_gt(end, self.rcv_nxt) {
                let skip = seq_dist(s, self.rcv_nxt) as usize;
                self.rcv_ready.extend(&bytes[skip..]);
                self.rcv_nxt = end;
                in_order_progress = true;
            }
        }

        // Check if peer FIN boundary is reached.
        if !self.peer_fin_reached {
            if let Some(fin_seq) = self.peer_fin_seq {
                if self.rcv_nxt == fin_seq {
                    self.peer_fin_reached = true;
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    self.ack_immediate = true;
                    in_order_progress = true;
                    self.maybe_enter_time_wait(now);
                }
            }
        }

        if in_order_progress {
            if let Some(w) = self.read_waker.take() {
                wakers.push(w);
            }
        }

        // Delayed ACK policy: immediate on OOO, FIN, or every 2 segments; else 10 ms timer.
        if out_of_order || fin {
            self.ack_immediate = true;
            self.ack_deadline = None;
            self.unacked_rx_segs = 0;
        } else {
            self.unacked_rx_segs = self.unacked_rx_segs.saturating_add(1);
            if self.unacked_rx_segs >= 2 {
                self.ack_immediate = true;
                self.ack_deadline = None;
                self.unacked_rx_segs = 0;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now.saturating_add(self.config.delayed_ack_max));
            }
        }
    }

    fn insert_ooo(&mut self, start: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let end = start.wrapping_add(data.len() as u32);
        let base = self.rcv_nxt;

        // Avoid growing OOO beyond recv_buf_cap.
        if self.rcv_ooo_bytes.saturating_add(data.len()) > self.config.recv_buf_cap {
            return;
        }

        // Insert and merge overlapping/adjacent OOO chunks cleanly.
        let mut new_vec = Vec::with_capacity(self.rcv_ooo.len() + 1);
        let mut cur_start = start;
        let mut cur_bytes = data.to_vec();
        let mut cur_end = end;
        let mut inserted = false;

        for (s, bytes) in self.rcv_ooo.drain(..) {
            let e = s.wrapping_add(bytes.len() as u32);
            if seq_lt(e, cur_start) {
                new_vec.push((s, bytes));
            } else if seq_gt(s, cur_end) {
                if !inserted {
                    new_vec.push((cur_start, core::mem::take(&mut cur_bytes)));
                    inserted = true;
                }
                new_vec.push((s, bytes));
            } else {
                // Overlapping or adjacent: merge preserving bytes.
                let merged_start = seq_min(s, cur_start);
                let merged_end = seq_max(e, cur_end);
                let total_len = seq_dist(merged_start, merged_end) as usize;
                let mut merged = vec![0u8; total_len];
                let off_old = seq_dist(merged_start, s) as usize;
                merged[off_old..off_old + bytes.len()].copy_from_slice(&bytes);
                let off_cur = seq_dist(merged_start, cur_start) as usize;
                merged[off_cur..off_cur + cur_bytes.len()].copy_from_slice(&cur_bytes);
                cur_start = merged_start;
                cur_end = merged_end;
                cur_bytes = merged;
            }
        }
        if !inserted {
            new_vec.push((cur_start, cur_bytes));
        }

        new_vec.sort_unstable_by_key(|(s, _)| seq_dist(base, *s));
        self.rcv_ooo_bytes = new_vec.iter().map(|(_, b)| b.len()).sum();
        self.rcv_ooo = new_vec;
    }

    fn build_sack_blocks(&self) -> Vec<(u32, u32)> {
        self.rcv_ooo
            .iter()
            .take(MAX_SACK_BLOCKS)
            .map(|(s, b)| (*s, s.wrapping_add(b.len() as u32)))
            .collect()
    }

    fn on_timers(
        &mut self,
        now: MonotonicTime,
        link_mtu: u16,
        wakers: &mut Vec<Waker>,
        rst_queue: &mut VecDeque<PacketBuf>,
    ) {
        match self.phase {
            ConnPhase::SynSent { started_at, .. } => {
                if now.saturating_duration_since(started_at) >= self.config.connect_timeout {
                    self.fail(CoreError::Timeout, wakers);
                }
            }
            ConnPhase::SynReceived { started_at, .. } => {
                if now.saturating_duration_since(started_at) >= self.config.connect_timeout {
                    self.fail(CoreError::Timeout, wakers);
                }
            }
            ConnPhase::TimeWait { expires_at } => {
                if now >= expires_at {
                    self.phase = ConnPhase::Dead;
                }
            }
            ConnPhase::Dead => {}
            ConnPhase::Established => {
                // Idle / stall timeout enforcement (`15 s` default).
                let idle_exceeded =
                    now.saturating_duration_since(self.last_rx_at) >= self.config.idle_timeout;
                let stall_exceeded = self
                    .stall_since
                    .is_some_and(|s| now.saturating_duration_since(s) >= self.config.idle_timeout);
                if idle_exceeded || stall_exceeded {
                    if rst_queue.len() < MAX_PENDING_RSTS {
                        rst_queue.push_back(encode_rst(1, self.conn_id, self.snd_nxt));
                    }
                    self.fail(CoreError::UnexpectedEof, wakers);
                    return;
                }

                // Delayed ACK timer.
                if let Some(dl) = self.ack_deadline {
                    if now >= dl {
                        self.ack_immediate = true;
                        self.ack_deadline = None;
                        self.unacked_rx_segs = 0;
                    }
                }

                // RTO timeout -> retransmit starting from `snd_una` using CURRENT `live_mss`!
                if let Some(rto_dl) = self.rto_deadline {
                    if !seq_gt(self.snd_nxt, self.snd_una) {
                        self.rto_deadline = None;
                    } else if now >= rto_dl {
                        let mss = self.live_mss(link_mtu);
                        self.ssthresh = (self.cwnd / 2).max(mss.saturating_mul(2));
                        self.cwnd = mss;
                        self.ca_acked_acc = 0;
                        self.rtt.backoff();
                        self.rtt_sample = None;
                        self.rtx_cursor = Some(self.snd_una);
                        self.rtx_limit = self.snd_nxt;
                        self.rto_deadline = Some(now.saturating_add(self.rtt.rto()));
                        if self.stall_since.is_none() {
                            self.stall_since = Some(now);
                        }
                        self.counters
                            .rto_retransmits_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    fn next_deadline(&self) -> Option<MonotonicTime> {
        let mut earliest: Option<MonotonicTime> = None;
        let mut consider = |t: MonotonicTime| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        match self.phase {
            ConnPhase::SynSent {
                started_at,
                next_tx_at,
                ..
            } => {
                consider(started_at.saturating_add(self.config.connect_timeout));
                consider(next_tx_at);
            }
            ConnPhase::SynReceived {
                started_at,
                next_tx_at,
                ..
            } => {
                consider(started_at.saturating_add(self.config.connect_timeout));
                consider(next_tx_at);
            }
            ConnPhase::TimeWait { expires_at } => {
                consider(expires_at);
            }
            ConnPhase::Dead => {}
            ConnPhase::Established => {
                consider(self.last_rx_at.saturating_add(self.config.idle_timeout));
                // Schedule quiet keepalive probe at `idle_timeout / 3`.
                let ka_interval = (self.config.idle_timeout / 3).max(Duration::from_millis(50));
                consider(self.last_keepalive_at.saturating_add(ka_interval));
                if let Some(s) = self.stall_since {
                    consider(s.saturating_add(self.config.idle_timeout));
                }
                if let Some(dl) = self.ack_deadline {
                    consider(dl);
                }
                if let Some(dl) = self.rto_deadline {
                    consider(dl);
                }
                if let Some(dl) = self.persist_deadline {
                    consider(dl);
                }
            }
        }
        earliest
    }

    fn build_next_tx(&mut self, now: MonotonicTime, link_mtu: u16) -> Option<TxAction> {
        let local_mss = link_mtu.saturating_sub(SOD_DATA_HEADER_LEN as u16).max(1);

        match self.phase {
            ConnPhase::SynSent { next_tx_at, .. } => {
                if now >= next_tx_at {
                    let pkt = encode_syn(
                        false,
                        self.conn_id,
                        self.local_isn,
                        self.rcv_window_avail(),
                        local_mss,
                    );
                    return Some(TxAction::Packet {
                        pkt,
                        commit: TxCommit::Syn,
                    });
                }
                None
            }
            ConnPhase::SynReceived { next_tx_at, .. } => {
                if now >= next_tx_at {
                    let pkt = encode_syn(
                        true,
                        self.conn_id,
                        self.local_isn,
                        self.rcv_window_avail(),
                        local_mss,
                    );
                    return Some(TxAction::Packet {
                        pkt,
                        commit: TxCommit::SynAck,
                    });
                }
                None
            }
            ConnPhase::TimeWait { .. } => {
                if self.ack_immediate {
                    let sacks = self.build_sack_blocks();
                    let pkt =
                        encode_ack(self.conn_id, self.rcv_nxt, self.rcv_window_avail(), &sacks);
                    return Some(TxAction::Packet {
                        pkt,
                        commit: TxCommit::Ack,
                    });
                }
                None
            }
            ConnPhase::Dead => None,
            ConnPhase::Established => {
                // 1. Immediate ACK / SACK takes priority to keep peer's pipeline moving.
                if self.ack_immediate {
                    let sacks = self.build_sack_blocks();
                    let pkt =
                        encode_ack(self.conn_id, self.rcv_nxt, self.rcv_window_avail(), &sacks);
                    return Some(TxAction::Packet {
                        pkt,
                        commit: TxCommit::Ack,
                    });
                }

                let mss = self.live_mss(link_mtu);

                // 2. Retransmission path (byte-offset re-segmentation under live `mss`!).
                if let Some(mut cur) = self.rtx_cursor {
                    // Advance past any already-ACKed or SACKed ranges.
                    if seq_lt(cur, self.snd_una) {
                        cur = self.snd_una;
                    }
                    loop {
                        let mut skipped = false;
                        for &(s, e) in &self.sacked_ranges {
                            if seq_ge(cur, s) && seq_lt(cur, e) {
                                cur = e;
                                skipped = true;
                            }
                        }
                        if !skipped {
                            break;
                        }
                    }

                    let end_limit = seq_min(self.rtx_limit, self.snd_end());
                    if seq_lt(cur, end_limit) {
                        // Do not cross into the next SACK block.
                        let mut hole_end = end_limit;
                        for &(s, _) in &self.sacked_ranges {
                            if seq_gt(s, cur) && seq_lt(s, hole_end) {
                                hole_end = s;
                            }
                        }
                        let (pkt, next_end, _) = self.slice_segment(cur, hole_end, mss);
                        let wire_len = pkt.len();
                        return Some(TxAction::Packet {
                            pkt,
                            commit: TxCommit::Data {
                                end_seq: next_end,
                                is_rtx: true,
                                wire_len,
                            },
                        });
                    } else {
                        self.rtx_cursor = None;
                    }
                }

                // 3. New data / FIN transmission bounded by `min(cwnd, peer_rwnd)`.
                let snd_end = self.snd_end();
                if seq_lt(self.snd_nxt, snd_end) {
                    let rwnd_limit = self.snd_una.wrapping_add(self.peer_rwnd);
                    let in_flight = self.bytes_in_flight();

                    if self.peer_rwnd == 0 && !self.snd_buf.is_empty() {
                        // Zero-window persist probing.
                        let persist_due = self.persist_deadline.is_none_or(|dl| now >= dl);
                        if persist_due {
                            let one_end = self.snd_nxt.wrapping_add(1);
                            let target_end = seq_min(one_end, snd_end);
                            let (pkt, next_end, _) =
                                self.slice_segment(self.snd_nxt, target_end, 1);
                            let wire_len = pkt.len();
                            return Some(TxAction::Packet {
                                pkt,
                                commit: TxCommit::Data {
                                    end_seq: next_end,
                                    is_rtx: false,
                                    wire_len,
                                },
                            });
                        }
                        return None;
                    }

                    // Always allow standalone FIN even if peer_rwnd == 0.
                    let only_fin_left = self.local_fin_seq == Some(self.snd_nxt);
                    let cwnd_avail = self.cwnd.saturating_sub(in_flight);
                    if only_fin_left || (cwnd_avail > 0 && seq_lt(self.snd_nxt, rwnd_limit)) {
                        let max_end = if only_fin_left {
                            snd_end
                        } else {
                            let by_cwnd = self.snd_nxt.wrapping_add(cwnd_avail.min(mss) as u32);
                            let by_rwnd = rwnd_limit;
                            let data_cap = seq_min(by_cwnd, by_rwnd);
                            // Include FIN if it sits right at `data_cap`.
                            if self.local_fin_seq == Some(data_cap) {
                                data_cap.wrapping_add(1)
                            } else {
                                seq_min(data_cap, snd_end)
                            }
                        };
                        if seq_gt(max_end, self.snd_nxt) {
                            let (pkt, next_end, _) = self.slice_segment(self.snd_nxt, max_end, mss);
                            let wire_len = pkt.len();
                            return Some(TxAction::Packet {
                                pkt,
                                commit: TxCommit::Data {
                                    end_seq: next_end,
                                    is_rtx: false,
                                    wire_len,
                                },
                            });
                        }
                    }
                }

                // 4. Periodic quiet keepalive ACK so live idle connections survive past `idle_timeout`.
                let ka_interval = (self.config.idle_timeout / 3).max(Duration::from_millis(50));
                if now.saturating_duration_since(self.last_keepalive_at) >= ka_interval {
                    let sacks = self.build_sack_blocks();
                    let pkt =
                        encode_ack(self.conn_id, self.rcv_nxt, self.rcv_window_avail(), &sacks);
                    return Some(TxAction::Packet {
                        pkt,
                        commit: TxCommit::KeepaliveAck,
                    });
                }

                None
            }
        }
    }

    fn slice_segment(
        &self,
        start_seq: u32,
        max_end_seq: u32,
        mss: usize,
    ) -> (PacketBuf, u32, bool) {
        let data_end = self.snd_una.wrapping_add(self.snd_buf.len() as u32);
        let data_avail = if seq_lt(start_seq, data_end) {
            let offset = seq_dist(self.snd_una, start_seq) as usize;
            let limit_bytes = seq_dist(start_seq, seq_min(max_end_seq, data_end)) as usize;
            limit_bytes
                .min(mss)
                .min(self.snd_buf.len().saturating_sub(offset))
        } else {
            0
        };

        let mut payload = Vec::with_capacity(data_avail);
        if data_avail > 0 {
            let offset = seq_dist(self.snd_una, start_seq) as usize;
            let (s1, s2) = self.snd_buf.as_slices();
            if offset < s1.len() {
                let first = (s1.len() - offset).min(data_avail);
                payload.extend_from_slice(&s1[offset..offset + first]);
                let rem = data_avail - first;
                if rem > 0 {
                    payload.extend_from_slice(&s2[..rem]);
                }
            } else {
                let off2 = offset - s1.len();
                payload.extend_from_slice(&s2[off2..off2 + data_avail]);
            }
        }

        let after_data = start_seq.wrapping_add(data_avail as u32);
        let contains_fin =
            self.local_fin_seq == Some(after_data) && seq_gt(max_end_seq, after_data);
        let next_end = if contains_fin {
            after_data.wrapping_add(1)
        } else {
            after_data
        };

        let pkt = encode_data(contains_fin, self.conn_id, start_seq, &payload);
        (pkt, next_end, contains_fin)
    }

    fn commit_tx(&mut self, commit: TxCommit, now: MonotonicTime) {
        match commit {
            TxCommit::Syn => {
                if let ConnPhase::SynSent {
                    next_tx_at,
                    backoff,
                    ..
                } = &mut self.phase
                {
                    *next_tx_at = now.saturating_add(*backoff);
                    *backoff = backoff.saturating_mul(2).min(self.config.max_rto);
                }
            }
            TxCommit::SynAck => {
                if let ConnPhase::SynReceived {
                    next_tx_at,
                    backoff,
                    ..
                } = &mut self.phase
                {
                    *next_tx_at = now.saturating_add(*backoff);
                    *backoff = backoff.saturating_mul(2).min(self.config.max_rto);
                }
            }
            TxCommit::Ack => {
                self.ack_immediate = false;
                self.ack_deadline = None;
                self.unacked_rx_segs = 0;
                self.last_keepalive_at = now;
            }
            TxCommit::KeepaliveAck => {
                self.last_keepalive_at = now;
            }
            TxCommit::Data {
                end_seq,
                is_rtx,
                wire_len,
            } => {
                self.counters.data_tx_total.fetch_add(1, Ordering::Relaxed);
                self.last_sent_wire_len = wire_len;
                self.last_keepalive_at = now;
                if is_rtx {
                    if seq_lt(end_seq, self.rtx_limit) {
                        self.rtx_cursor = Some(end_seq);
                    } else {
                        self.rtx_cursor = None;
                    }
                } else {
                    if seq_gt(end_seq, self.snd_nxt) {
                        self.snd_nxt = end_seq;
                        if self.rtt_sample.is_none() {
                            self.rtt_sample = Some((end_seq, now));
                        }
                    }
                    if self.peer_rwnd == 0 {
                        self.persist_deadline = Some(now.saturating_add(self.rtt.rto()));
                        if self.stall_since.is_none() {
                            self.stall_since = Some(now);
                        }
                    }
                }
                if self.rto_deadline.is_none() && seq_gt(self.snd_nxt, self.snd_una) {
                    self.rto_deadline = Some(now.saturating_add(self.rtt.rto()));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-DatagramLink Stream Multiplexer (`SodMux`)
// ---------------------------------------------------------------------------

struct MuxState {
    conns: HashMap<u32, SodConn>,
    pending_rsts: VecDeque<PacketBuf>,
    link_mtu: u16,
    closed: bool,
    terminal_error: Option<CoreError>,
    idle_since: Option<MonotonicTime>,
}

struct SodMuxShared<D: DatagramLink> {
    link: D,
    config: SodConfig,
    runtime: Runtime,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    is_listener: bool,
    accept_queue: Option<Arc<BoundedQueue<SodStream>>>,
    state: Mutex<MuxState>,
    driver_wake: WakeSignal,
    shutdown: NotifyFlag,
}

impl<D: DatagramLink> SodMuxShared<D> {
    fn spawn(
        link: D,
        config: SodConfig,
        runtime: Runtime,
        pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
        is_listener: bool,
        accept_queue: Option<Arc<BoundedQueue<SodStream>>>,
    ) -> Arc<Self> {
        let initial_mtu = link.caps().mtu();
        let source_tag = link.source_tag();
        let pad_policy = match pad_policy_override {
            Some(override_policy) => override_policy,
            None => link.pad_policy(),
        };
        let now = runtime.clock.now();
        let shared = Arc::new(Self {
            link,
            config,
            runtime: runtime.clone(),
            source_tag,
            pad_policy,
            is_listener,
            accept_queue,
            state: Mutex::new(MuxState {
                conns: HashMap::new(),
                pending_rsts: VecDeque::new(),
                link_mtu: initial_mtu,
                closed: false,
                terminal_error: None,
                idle_since: Some(now),
            }),
            driver_wake: WakeSignal::new(),
            shutdown: NotifyFlag::new(),
        });

        let drv = Arc::clone(&shared);
        runtime.spawner.spawn(Box::pin(async move {
            run_sod_mux_driver(drv).await;
        }));
        shared
    }

    fn is_dead(&self) -> bool {
        lock_unpoisoned(&self.state).closed
    }

    fn close_all(&self, err: CoreError) {
        let mut wakers = Vec::new();
        {
            let mut st = lock_unpoisoned(&self.state);
            if !st.closed {
                st.closed = true;
                st.terminal_error = Some(err.clone());
            }
            for conn in st.conns.values_mut() {
                conn.fail(err.clone(), &mut wakers);
            }
            st.conns.clear();
        }
        self.shutdown.trigger();
        self.driver_wake.notify();
        for w in wakers {
            w.wake();
        }
    }

    async fn open_outbound(self: &Arc<Self>) -> Result<SodStream, CoreError> {
        let (conn_id, waiter, counters) = {
            let mut st = lock_unpoisoned(&self.state);
            if st.closed {
                return Err(st.terminal_error.clone().unwrap_or(CoreError::Closed));
            }
            if st.conns.len() >= self.config.max_streams_per_link {
                return Err(CoreError::Busy);
            }
            let conn_id = loop {
                let candidate = OsRng.next_u32();
                if candidate != 0 && !st.conns.contains_key(&candidate) {
                    break candidate;
                }
            };
            let local_isn = OsRng.next_u32();
            let now = self.runtime.clock.now();
            let waiter = Arc::new(DialWaiter::new());
            let conn = SodConn::new_outbound(
                conn_id,
                local_isn,
                now,
                self.config,
                st.link_mtu,
                Arc::clone(&waiter),
            );
            let counters = Arc::clone(&conn.counters);
            st.idle_since = None;
            st.conns.insert(conn_id, conn);
            (conn_id, waiter, counters)
        };

        self.driver_wake.notify();
        poll_fn(|cx| waiter.poll_ready(cx)).await?;

        Ok(SodStream::from_mux(
            Arc::clone(self) as Arc<dyn SodConnOps>,
            conn_id,
            self.source_tag,
            self.pad_policy.clone(),
            counters,
        ))
    }
}

fn sync_sleep<'a>(
    clock: &'a dyn Clock,
    deadline: Option<MonotonicTime>,
    active: &mut Option<(MonotonicTime, BoxFuture<'a, ()>)>,
) {
    match deadline {
        None => *active = None,
        Some(dl) => {
            if active.as_ref().is_none_or(|(cur, _)| *cur != dl) {
                *active = Some((dl, clock.sleep_until(dl)));
            }
        }
    }
}

async fn wait_mtu_change(watch: &mut MtuWatch) -> u16 {
    match watch.changed().await {
        Some(next) => next,
        None => core::future::pending().await,
    }
}

async fn run_sod_mux_driver<D: DatagramLink>(shared: Arc<SodMuxShared<D>>) {
    let mut mtu_watch = shared.link.caps().mtu_watch();
    let sampled_mtu = mtu_watch.sample();
    {
        let mut st = lock_unpoisoned(&shared.state);
        st.link_mtu = sampled_mtu;
    }

    let mut wake_sub = shared.driver_wake.subscribe();
    let mut active_timer: Option<(MonotonicTime, BoxFuture<'_, ()>)> = None;
    let mut send_blocked = false;
    let mut burst = 0usize;

    loop {
        if shared.shutdown.is_triggered() {
            break;
        }
        if burst >= MAX_DRIVER_BURST {
            burst = 0;
            yield_once().await;
            if shared.shutdown.is_triggered() {
                break;
            }
        }

        // 1. Process timers across all connections and prune Dead entries.
        let now = shared.runtime.clock.now();
        let (next_deadline, link_idle_expired) = {
            let mut wakers = Vec::new();
            let mut st = lock_unpoisoned(&shared.state);
            let link_mtu = st.link_mtu;
            let mut rsts = core::mem::take(&mut st.pending_rsts);

            for conn in st.conns.values_mut() {
                conn.on_timers(now, link_mtu, &mut wakers, &mut rsts);
            }
            st.pending_rsts = rsts;
            st.conns.retain(|_, c| {
                c.phase != ConnPhase::Dead
                    || (c.terminal_error.is_some() && !(c.read_dropped && c.write_dropped))
            });

            let mut earliest: Option<MonotonicTime> = None;
            for conn in st.conns.values() {
                if let Some(dl) = conn.next_deadline() {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(dl),
                        None => dl,
                    });
                }
            }

            let idle_expired = if st.conns.is_empty() && st.pending_rsts.is_empty() {
                let since = *st.idle_since.get_or_insert(now);
                let exp = since.saturating_add(shared.config.link_idle_timeout);
                if now >= exp {
                    true
                } else {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(exp),
                        None => exp,
                    });
                    false
                }
            } else {
                st.idle_since = None;
                false
            };

            drop(st);
            for w in wakers {
                w.wake();
            }
            (earliest, idle_expired)
        };

        if link_idle_expired {
            shared.close_all(CoreError::Closed);
            break;
        }

        // 2. Transmit pending RSTs and connection frames while the underlay accepts packets.
        if !send_blocked {
            let mut sent_this_round = 0usize;
            while sent_this_round < MAX_TX_PER_STEP {
                // 2a. Pending RSTs first.
                let next_rst = { lock_unpoisoned(&shared.state).pending_rsts.pop_front() };
                if let Some(rst_pkt) = next_rst {
                    match shared.link.try_send(rst_pkt) {
                        Ok(()) => {
                            sent_this_round += 1;
                            continue;
                        }
                        Err(TrySendError {
                            error: CoreError::WouldBlock,
                            packet,
                        }) => {
                            lock_unpoisoned(&shared.state)
                                .pending_rsts
                                .push_front(packet);
                            send_blocked = true;
                            break;
                        }
                        Err(TrySendError { error, .. }) if error.is_retryable() => {
                            send_blocked = true;
                            break;
                        }
                        Err(TrySendError { error, .. }) => {
                            shared.close_all(error);
                            return;
                        }
                    }
                }

                // 2b. Next connection packet.
                let now = shared.runtime.clock.now();
                let next_tx: Option<(u32, PacketBuf, TxCommit)> = {
                    let mut st = lock_unpoisoned(&shared.state);
                    let link_mtu = st.link_mtu;
                    let mut chosen = None;
                    for (&cid, conn) in st.conns.iter_mut() {
                        if let Some(TxAction::Packet { pkt, commit }) =
                            conn.build_next_tx(now, link_mtu)
                        {
                            chosen = Some((cid, pkt, commit));
                            break;
                        }
                    }
                    chosen
                };

                let Some((cid, pkt, commit)) = next_tx else {
                    break;
                };

                match shared.link.try_send(pkt) {
                    Ok(()) => {
                        let now = shared.runtime.clock.now();
                        let mut st = lock_unpoisoned(&shared.state);
                        if let Some(conn) = st.conns.get_mut(&cid) {
                            conn.commit_tx(commit, now);
                        }
                        sent_this_round += 1;
                    }
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        ..
                    }) => {
                        send_blocked = true;
                        break;
                    }
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(bound),
                        ..
                    }) => {
                        let now = shared.runtime.clock.now();
                        let mut st = lock_unpoisoned(&shared.state);
                        let clamped = bound.max((SOD_DATA_HEADER_LEN + 1) as u16);
                        if clamped < st.link_mtu {
                            st.link_mtu = clamped;
                            for conn in st.conns.values_mut() {
                                conn.on_mtu_shrink(clamped, now);
                            }
                        }
                        // Immediately loop and re-segment at the tighter MSS!
                        sent_this_round += 1;
                    }
                    Err(TrySendError { error, .. }) if error.is_retryable() => {
                        send_blocked = true;
                        break;
                    }
                    Err(TrySendError { error, .. }) => {
                        shared.close_all(error);
                        return;
                    }
                }
            }
            if sent_this_round > 0 {
                burst += 1;
                continue;
            }
        }

        // 3. Recompute earliest deadline freshly after any commits and wait for next event.
        let wait_deadline = {
            let st = lock_unpoisoned(&shared.state);
            let mut earliest: Option<MonotonicTime> = None;
            for conn in st.conns.values() {
                if let Some(dl) = conn.next_deadline() {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(dl),
                        None => dl,
                    });
                }
            }
            if st.conns.is_empty() && st.pending_rsts.is_empty() {
                if let Some(since) = st.idle_since {
                    let exp = since.saturating_add(shared.config.link_idle_timeout);
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(exp),
                        None => exp,
                    });
                }
            }
            earliest
        };
        let _ = next_deadline;
        sync_sleep(
            shared.runtime.clock.as_ref(),
            wait_deadline,
            &mut active_timer,
        );

        enum MuxEvent {
            Shutdown,
            Woken,
            Timer,
            SendReady(Result<(), CoreError>),
            MtuChanged(u16),
            Recv(Result<PacketBuf, CoreError>),
        }

        let event = {
            let mut mtu_fut = core::pin::pin!(wait_mtu_change(&mut mtu_watch));
            poll_fn(|cx| {
                if shared.shutdown.poll_triggered(cx).is_ready() {
                    return Poll::Ready(MuxEvent::Shutdown);
                }
                if let Poll::Ready(res) = shared.link.poll_recv(cx) {
                    return Poll::Ready(MuxEvent::Recv(res));
                }
                if let Poll::Ready(new_mtu) = mtu_fut.as_mut().poll(cx) {
                    return Poll::Ready(MuxEvent::MtuChanged(new_mtu));
                }
                if send_blocked {
                    if let Poll::Ready(res) = shared.link.poll_send_ready(cx) {
                        return Poll::Ready(MuxEvent::SendReady(res));
                    }
                }
                if let Some((_, timer)) = active_timer.as_mut() {
                    if timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(MuxEvent::Timer);
                    }
                }
                if wake_sub.poll_changed(cx).is_ready() {
                    return Poll::Ready(MuxEvent::Woken);
                }
                Poll::Pending
            })
            .await
        };

        match event {
            MuxEvent::Shutdown => break,
            MuxEvent::Woken => {
                burst += 1;
            }
            MuxEvent::Timer => {
                active_timer = None;
                burst += 1;
            }
            MuxEvent::SendReady(Ok(())) => {
                send_blocked = false;
                burst += 1;
            }
            MuxEvent::SendReady(Err(err)) => {
                shared.close_all(err);
                return;
            }
            MuxEvent::MtuChanged(new_mtu) => {
                let now = shared.runtime.clock.now();
                let mut st = lock_unpoisoned(&shared.state);
                let prev = st.link_mtu;
                st.link_mtu = new_mtu;
                if new_mtu < prev {
                    for conn in st.conns.values_mut() {
                        conn.on_mtu_shrink(new_mtu, now);
                    }
                }
                burst += 1;
            }
            MuxEvent::Recv(Err(err)) => {
                shared.close_all(err);
                return;
            }
            MuxEvent::Recv(Ok(first_pkt)) => {
                if !handle_inbound_packet(&shared, first_pkt) {
                    // Opportunistically drain a small batch of already-queued inbound packets,
                    // stopping immediately whenever an OOO/FIN segment requests an immediate ACK
                    // (RFC 5681 §4.2: emit an individual SACK per out-of-order segment).
                    let noop_waker = Waker::noop();
                    let mut noop_cx = Context::from_waker(noop_waker);
                    for _ in 1..MAX_RX_PER_STEP {
                        match shared.link.poll_recv(&mut noop_cx) {
                            Poll::Ready(Ok(pkt)) => {
                                if handle_inbound_packet(&shared, pkt) {
                                    break;
                                }
                            }
                            Poll::Ready(Err(err)) => {
                                shared.close_all(err);
                                return;
                            }
                            Poll::Pending => break,
                        }
                    }
                }
                burst += 1;
            }
        }
    }
}

/// Processes one inbound wire datagram. Returns `true` if an immediate ACK/SACK should be
/// transmitted right away rather than coalesced with further batched RX packets.
fn handle_inbound_packet<D: DatagramLink>(shared: &Arc<SodMuxShared<D>>, pkt: PacketBuf) -> bool {
    let Some(frame) = decode_wire_frame(pkt.payload()) else {
        return false;
    };

    let now = shared.runtime.clock.now();
    let mut wakers = Vec::new();
    let mut accepted_stream: Option<SodStream> = None;
    let mut immediate_ack_requested = false;

    {
        let mut st = lock_unpoisoned(&shared.state);
        if st.closed {
            return false;
        }
        let link_mtu = st.link_mtu;

        match frame {
            WireFrame::Syn {
                is_ack: false,
                conn_id,
                isn,
                win,
                mss,
            } => {
                if !shared.is_listener || conn_id == 0 {
                    return false;
                }
                if let Some(existing) = st.conns.get_mut(&conn_id) {
                    match &mut existing.phase {
                        ConnPhase::SynReceived {
                            peer_isn,
                            next_tx_at,
                            ..
                        } if *peer_isn == isn => {
                            *next_tx_at = now;
                        }
                        ConnPhase::Established => {
                            existing.ack_immediate = true;
                        }
                        _ => {}
                    }
                } else if st.conns.len() < shared.config.max_streams_per_link {
                    let local_isn = OsRng.next_u32();
                    let conn = SodConn::new_inbound(
                        InboundSynParams {
                            conn_id,
                            local_isn,
                            peer_isn: isn,
                            peer_win: win,
                            peer_mss: mss,
                        },
                        now,
                        shared.config,
                        link_mtu,
                    );
                    st.idle_since = None;
                    st.conns.insert(conn_id, conn);
                }
            }
            WireFrame::Syn {
                is_ack: true,
                conn_id,
                isn: server_isn,
                win,
                mss,
            } => {
                if let Some(conn) = st.conns.get_mut(&conn_id) {
                    match conn.phase {
                        ConnPhase::SynSent { .. } => {
                            conn.phase = ConnPhase::Established;
                            conn.rcv_nxt = server_isn;
                            conn.peer_rwnd = win;
                            conn.peer_mss = mss.max(1);
                            let init_mss = conn.live_mss(link_mtu);
                            conn.cwnd = init_mss.saturating_mul(4).max(init_mss.saturating_mul(2));
                            conn.last_rx_at = now;
                            conn.ack_immediate = true;
                            if let Some(dw) = conn.dial_waiter.take() {
                                dw.complete(Ok(()), &mut wakers);
                            }
                        }
                        ConnPhase::Established => {
                            // Duplicate SYN_ACK -> re-ACK.
                            conn.ack_immediate = true;
                            conn.last_rx_at = now;
                        }
                        _ => {}
                    }
                }
            }
            WireFrame::Ack {
                conn_id,
                cum_ack,
                rcv_win,
                sacks,
                sack_count,
            } => {
                if let Some(conn) = st.conns.get_mut(&conn_id) {
                    if matches!(conn.phase, ConnPhase::SynReceived { .. }) {
                        conn.phase = ConnPhase::Established;
                        conn.last_rx_at = now;
                        let counters = Arc::clone(&conn.counters);
                        accepted_stream = Some(SodStream::from_mux(
                            Arc::clone(shared) as Arc<dyn SodConnOps>,
                            conn_id,
                            shared.source_tag,
                            shared.pad_policy.clone(),
                            counters,
                        ));
                    }
                    if conn.phase == ConnPhase::Established {
                        conn.process_ack(
                            cum_ack,
                            rcv_win,
                            &sacks[..sack_count],
                            now,
                            link_mtu,
                            &mut wakers,
                        );
                    }
                }
            }
            WireFrame::Data {
                fin,
                conn_id,
                byte_seq,
                payload,
            } => {
                if let Some(conn) = st.conns.get_mut(&conn_id) {
                    if matches!(conn.phase, ConnPhase::SynReceived { .. }) {
                        conn.phase = ConnPhase::Established;
                        conn.last_rx_at = now;
                        let counters = Arc::clone(&conn.counters);
                        accepted_stream = Some(SodStream::from_mux(
                            Arc::clone(shared) as Arc<dyn SodConnOps>,
                            conn_id,
                            shared.source_tag,
                            shared.pad_policy.clone(),
                            counters,
                        ));
                    }
                    if matches!(
                        conn.phase,
                        ConnPhase::Established | ConnPhase::TimeWait { .. }
                    ) {
                        conn.counters.data_rx_total.fetch_add(1, Ordering::Relaxed);
                        conn.process_data(byte_seq, payload, fin, now, &mut wakers);
                        immediate_ack_requested = conn.ack_immediate;
                    }
                } else if st.pending_rsts.len() < MAX_PENDING_RSTS {
                    st.pending_rsts.push_back(encode_rst(2, conn_id, byte_seq));
                }
            }
            WireFrame::Rst { conn_id } => {
                if let Some(conn) = st.conns.get_mut(&conn_id) {
                    conn.fail(CoreError::UnexpectedEof, &mut wakers);
                }
            }
        }
    }

    for w in wakers {
        w.wake();
    }

    if let Some(stream) = accepted_stream {
        if let Some(ref queue) = shared.accept_queue {
            if let Err(QueuePushError::Full(excess) | QueuePushError::Closed(excess)) =
                queue.try_push(stream)
            {
                drop(excess);
            }
        }
    }
    immediate_ack_requested
}

// ---------------------------------------------------------------------------
// Type-Erased Stream Handle Bridge (avoids generic `D` leaking into `SodStream`)
// ---------------------------------------------------------------------------

trait SodConnOps: Send + Sync + 'static {
    fn poll_read_conn(
        &self,
        conn_id: u32,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>>;
    fn poll_write_conn(
        &self,
        conn_id: u32,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>>;
    fn poll_flush_conn(&self, conn_id: u32, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;
    fn poll_shutdown_conn(&self, conn_id: u32, cx: &mut Context<'_>)
    -> Poll<Result<(), CoreError>>;
    fn on_read_drop(&self, conn_id: u32);
    fn on_write_drop(&self, conn_id: u32);
    fn current_mss(&self, conn_id: u32) -> usize;
}

impl<D: DatagramLink> SodConnOps for SodMuxShared<D> {
    fn poll_read_conn(
        &self,
        conn_id: u32,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut notify_driver = false;
        let res = {
            let mut st = lock_unpoisoned(&self.state);
            let Some(conn) = st.conns.get_mut(&conn_id) else {
                return Poll::Ready(Err(st
                    .terminal_error
                    .clone()
                    .unwrap_or(CoreError::UnexpectedEof)));
            };

            if !conn.rcv_ready.is_empty() {
                let before_win = conn.rcv_window_avail();
                let n = buf.len().min(conn.rcv_ready.len());
                for slot in buf.iter_mut().take(n) {
                    if let Some(b) = conn.rcv_ready.pop_front() {
                        *slot = b;
                    }
                }
                let after_win = conn.rcv_window_avail();
                if before_win == 0 && after_win > 0 {
                    conn.ack_immediate = true;
                    notify_driver = true;
                }
                Poll::Ready(Ok(n))
            } else if conn.peer_fin_reached {
                Poll::Ready(Ok(0))
            } else if let Some(ref err) = conn.terminal_error {
                Poll::Ready(Err(err.clone()))
            } else {
                conn.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if notify_driver {
            self.driver_wake.notify();
        }
        res
    }

    fn poll_write_conn(
        &self,
        conn_id: u32,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut notify_driver = false;
        let res = {
            let mut st = lock_unpoisoned(&self.state);
            let Some(conn) = st.conns.get_mut(&conn_id) else {
                return Poll::Ready(Err(st.terminal_error.clone().unwrap_or(CoreError::Closed)));
            };

            if let Some(ref err) = conn.terminal_error {
                Poll::Ready(Err(err.clone()))
            } else if conn.local_fin_seq.is_some() {
                Poll::Ready(Err(CoreError::Closed))
            } else {
                let free = conn.config.send_buf_cap.saturating_sub(conn.snd_buf.len());
                if free == 0 {
                    conn.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    let n = buf.len().min(free);
                    conn.snd_buf.extend(&buf[..n]);
                    notify_driver = true;
                    Poll::Ready(Ok(n))
                }
            }
        };
        if notify_driver {
            self.driver_wake.notify();
        }
        res
    }

    fn poll_flush_conn(&self, conn_id: u32, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let mut st = lock_unpoisoned(&self.state);
        let Some(conn) = st.conns.get_mut(&conn_id) else {
            return Poll::Ready(Err(st.terminal_error.clone().unwrap_or(CoreError::Closed)));
        };
        if let Some(ref err) = conn.terminal_error {
            return Poll::Ready(Err(err.clone()));
        }
        if conn.snd_buf.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            conn.write_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_shutdown_conn(
        &self,
        conn_id: u32,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        let mut notify_driver = false;
        let res = {
            let mut st = lock_unpoisoned(&self.state);
            let Some(conn) = st.conns.get_mut(&conn_id) else {
                return Poll::Ready(Err(st.terminal_error.clone().unwrap_or(CoreError::Closed)));
            };
            if let Some(ref err) = conn.terminal_error {
                Poll::Ready(Err(err.clone()))
            } else {
                if conn.local_fin_seq.is_none() {
                    let fin_seq = conn.snd_una.wrapping_add(conn.snd_buf.len() as u32);
                    conn.local_fin_seq = Some(fin_seq);
                    notify_driver = true;
                }
                if conn.fin_acked() {
                    Poll::Ready(Ok(()))
                } else {
                    conn.shutdown_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        };
        if notify_driver {
            self.driver_wake.notify();
        }
        res
    }

    fn on_read_drop(&self, conn_id: u32) {
        let now = self.runtime.clock.now();
        let mut st = lock_unpoisoned(&self.state);
        let rst_seq = if let Some(conn) = st.conns.get_mut(&conn_id) {
            conn.read_dropped = true;
            conn.read_waker = None;
            conn.maybe_enter_time_wait(now);
            if conn.read_dropped && conn.write_dropped && !conn.fin_acked() {
                conn.phase = ConnPhase::Dead;
                Some(conn.snd_nxt)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(seq) = rst_seq {
            if st.pending_rsts.len() < MAX_PENDING_RSTS {
                st.pending_rsts.push_back(encode_rst(0, conn_id, seq));
            }
        }
        drop(st);
        self.driver_wake.notify();
    }

    fn on_write_drop(&self, conn_id: u32) {
        let now = self.runtime.clock.now();
        let mut st = lock_unpoisoned(&self.state);
        let rst_seq = if let Some(conn) = st.conns.get_mut(&conn_id) {
            conn.write_dropped = true;
            conn.write_waker = None;
            conn.shutdown_waker = None;
            if conn.local_fin_seq.is_none() && conn.phase == ConnPhase::Established {
                conn.local_fin_seq = Some(conn.snd_una.wrapping_add(conn.snd_buf.len() as u32));
            }
            conn.maybe_enter_time_wait(now);
            if conn.read_dropped && conn.write_dropped && !conn.fin_acked() {
                conn.phase = ConnPhase::Dead;
                Some(conn.snd_nxt)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(seq) = rst_seq {
            if st.pending_rsts.len() < MAX_PENDING_RSTS {
                st.pending_rsts.push_back(encode_rst(0, conn_id, seq));
            }
        }
        drop(st);
        self.driver_wake.notify();
    }

    fn current_mss(&self, conn_id: u32) -> usize {
        let st = lock_unpoisoned(&self.state);
        st.conns
            .get(&conn_id)
            .map_or(0, |c| c.live_mss(st.link_mtu))
    }
}

/// Read half of a reliable [`SodStream`].
pub struct SodStreamRead {
    ops: Arc<dyn SodConnOps>,
    conn_id: u32,
}

impl StreamRead for SodStreamRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        self.ops.poll_read_conn(self.conn_id, cx, buf)
    }
}

impl Drop for SodStreamRead {
    fn drop(&mut self) {
        self.ops.on_read_drop(self.conn_id);
    }
}

impl fmt::Debug for SodStreamRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SodStreamRead")
            .field("conn_id", &self.conn_id)
            .finish()
    }
}

/// Write half of a reliable [`SodStream`].
pub struct SodStreamWrite {
    ops: Arc<dyn SodConnOps>,
    conn_id: u32,
}

impl StreamWrite for SodStreamWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        self.ops.poll_write_conn(self.conn_id, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.ops.poll_flush_conn(self.conn_id, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.ops.poll_shutdown_conn(self.conn_id, cx)
    }
}

impl Drop for SodStreamWrite {
    fn drop(&mut self) {
        self.ops.on_write_drop(self.conn_id);
    }
}

impl fmt::Debug for SodStreamWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SodStreamWrite")
            .field("conn_id", &self.conn_id)
            .finish()
    }
}

/// Reliable ordered byte stream layered over a [`DatagramLink`], implementing [`IntoStreamHalves`].
pub struct SodStream {
    ops: Arc<dyn SodConnOps>,
    conn_id: u32,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    counters: Arc<SodCounters>,
    read: SodStreamRead,
    write: SodStreamWrite,
}

impl SodStream {
    fn from_mux(
        ops: Arc<dyn SodConnOps>,
        conn_id: u32,
        source_tag: [u8; 16],
        pad_policy: Option<Arc<dyn PadPolicy>>,
        counters: Arc<SodCounters>,
    ) -> Self {
        Self {
            read: SodStreamRead {
                ops: Arc::clone(&ops),
                conn_id,
            },
            write: SodStreamWrite {
                ops: Arc::clone(&ops),
                conn_id,
            },
            ops,
            conn_id,
            source_tag,
            pad_policy,
            counters,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns this stream's 32-bit `conn_id`.
    #[must_use]
    pub const fn conn_id(&self) -> u32 {
        self.conn_id
    }

    /// Returns the current live maximum segment payload size (`live_mtu - 12`, clamped by peer MSS).
    #[must_use]
    pub fn current_mss(&self) -> usize {
        self.ops.current_mss(self.conn_id)
    }

    /// Returns a lock-free [`SodStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> SodStats {
        self.counters.snapshot()
    }
}

impl IntoStreamHalves for SodStream {
    type Read = SodStreamRead;
    type Write = SodStreamWrite;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.read, self.write)
    }
}

impl fmt::Debug for SodStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SodStream")
            .field("conn_id", &self.conn_id)
            .field("stats", &self.stats())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// StreamOverDgramCarrier<C> & StreamOverDgramListener<L>
// ---------------------------------------------------------------------------

type SodMuxTable<D> = HashMap<LinkId, Weak<SodMuxShared<D>>>;

/// Cross-plane Seam 1 [`StreamCarrier`] adapting any [`DatagramCarrier`] into reliable ordered
/// byte streams using 32-bit byte-offset ARQ (`0x01..=0x04`).
pub struct StreamOverDgramCarrier<C: DatagramCarrier> {
    inner: C,
    config: SodConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    muxes: Arc<Mutex<SodMuxTable<C::Link>>>,
}

impl<C: DatagramCarrier + Clone> Clone for StreamOverDgramCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            muxes: Arc::clone(&self.muxes),
        }
    }
}

impl<C: DatagramCarrier> StreamOverDgramCarrier<C> {
    /// Wraps `inner` with byte-offset ARQ reliable streaming driven on `runtime`.
    #[must_use]
    pub fn new(inner: C, config: SodConfig, runtime: Runtime) -> Self {
        Self {
            inner,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            muxes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by dialed [`SodStream`]s instead of forwarding
    /// `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Borrows the underlying [`DatagramCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`SodConfig`].
    #[must_use]
    pub const fn config(&self) -> SodConfig {
        self.config
    }
}

impl<C: DatagramCarrier> StreamCarrier for StreamOverDgramCarrier<C> {
    type Stream = SodStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let link = self.inner.open_link(locator).await?;
        let link_id = link.link_id();

        let mux = {
            let mut table = lock_unpoisoned(&self.muxes);
            if let Some(existing) = table.get(&link_id).and_then(Weak::upgrade) {
                if !existing.is_dead() {
                    existing
                } else {
                    table.remove(&link_id);
                    let fresh = SodMuxShared::spawn(
                        link,
                        self.config,
                        self.runtime.clone(),
                        self.pad_policy_override.clone(),
                        false,
                        None,
                    );
                    table.insert(link_id, Arc::downgrade(&fresh));
                    fresh
                }
            } else {
                if table.len() >= self.config.max_links {
                    table.retain(|_, w| w.upgrade().is_some_and(|m| !m.is_dead()));
                }
                if table.len() >= self.config.max_links {
                    return Err(CoreError::Busy);
                }
                let fresh = SodMuxShared::spawn(
                    link,
                    self.config,
                    self.runtime.clone(),
                    self.pad_policy_override.clone(),
                    false,
                    None,
                );
                table.insert(link_id, Arc::downgrade(&fresh));
                fresh
            }
        };

        let mut stream = mux.open_outbound().await?;
        if let Some(ref override_policy) = self.pad_policy_override {
            stream = stream.with_pad_policy(override_policy.clone());
        }
        Ok(stream)
    }
}

impl<C: DatagramCarrier> fmt::Debug for StreamOverDgramCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamOverDgramCarrier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct SodListenerShared<L: DatagramListener> {
    inner: Arc<L>,
    config: SodConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ready: Arc<BoundedQueue<SodStream>>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: DatagramListener> Drop for SodListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close();
    }
}

/// Cross-plane Seam 1 [`StreamListener`] accepting reliable byte streams (`0x01..=0x04`) over
/// any [`DatagramListener`].
pub struct StreamOverDgramListener<L: DatagramListener> {
    shared: Arc<SodListenerShared<L>>,
}

impl<L: DatagramListener> Clone for StreamOverDgramListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: DatagramListener> StreamOverDgramListener<L> {
    /// Wraps `inner` with a byte-offset ARQ listener driven strictly on `runtime`.
    #[must_use]
    pub fn new(inner: L, config: SodConfig, runtime: Runtime) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(SodListenerShared {
                inner: Arc::new(inner),
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`SodStream`]s instead of forwarding
    /// `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Returns a stack-only [`SodOpeningPredicate`] matching `0x01` `SYN` frames.
    #[must_use]
    pub const fn opening_predicate() -> SodOpeningPredicate {
        SodOpeningPredicate
    }

    /// Closes this listener and its ready queue.
    pub fn close(&self) {
        self.shared.shutdown.trigger();
        self.shared.ready.close();
    }

    fn ensure_started(&self) {
        if self.shared.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let inner = Arc::clone(&self.shared.inner);
        let config = self.shared.config;
        let runtime = self.shared.runtime.clone();
        let ready = Arc::clone(&self.shared.ready);
        let shutdown = Arc::clone(&self.shared.shutdown);
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut active_muxes: HashMap<LinkId, Weak<SodMuxShared<L::Link>>> = HashMap::new();
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<T> {
                    Closed,
                    Accepted(Result<T, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept_link());
                    poll_fn(|cx| {
                        if shutdown.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let link = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(l)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        l
                    }
                    Tick::Accepted(Err(err)) if err.is_retryable() => {
                        if sleep_or_shutdown(runtime.clock.as_ref(), backoff, &shutdown).await {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                    Tick::Accepted(Err(err)) => {
                        ready.close_with_error(err);
                        return;
                    }
                };

                let link_id = link.link_id();
                active_muxes.retain(|_, w| w.upgrade().is_some_and(|m| !m.is_dead()));
                if active_muxes.contains_key(&link_id) || active_muxes.len() >= config.max_links {
                    continue;
                }
                let policy_override = lock_unpoisoned(&pad_policy_override).clone();
                let mux = SodMuxShared::spawn(
                    link,
                    config,
                    runtime.clone(),
                    policy_override,
                    true,
                    Some(Arc::clone(&ready)),
                );
                active_muxes.insert(link_id, Arc::downgrade(&mux));
            }
            ready.close();
        }));
    }
}

impl<L: DatagramListener> StreamListener for StreamOverDgramListener<L> {
    type Stream = SodStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: DatagramListener> fmt::Debug for StreamOverDgramListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamOverDgramListener")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}
