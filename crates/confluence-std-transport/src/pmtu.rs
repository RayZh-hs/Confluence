//! Runtime-agnostic RFC 8899 DPLPMTUD decorator (`0x01..=0x03`, extension
//! [`PMTU_EXTENSION`]) over any [`DatagramCarrier`] / [`DatagramListener`] / [`DatagramLink`].
//!
//! # Exact 3-Frame Wire Layout (`0x01..=0x03`)
//!
//! - **`0x01` (`PMTU_DATA`):** `[0x01 | opaque_inner_payload]` (`1 B` headroom prefix, zero copy;
//!   see [`strip_pmtu_data`] for Pattern A UDP opening predicates).
//! - **`0x02` (`PMTU_PROBE`):** `[0x02 | token:8B | probe_wire_len:u16 BE | zero_padding...]`
//!   padded to exact `probe_wire_len` bytes.
//! - **`0x03` (`PMTU_ACK`):** `[0x03 | token:8B | echoed_wire_len:u16 BE]` = exact `11 B`
//!   unpadded anti-spoof receipt echoing the 64-bit random probe `token` and `probe_wire_len`.
//!
//! # Stacked Encrypted Composition (`PmtuCarrier<NoiseLink<UdpSocketMux(InterfaceCeiling)>>`)
//!
//! Each [`PmtuLink`] exports its own fresh `(MtuSender, MtuWatch)` initialized conservatively at
//! `min(baseline_mtu (1232), ceiling)` so Core is immediately usable at baseline, while probing
//! cleanly up to `inner.caps().mtu()` (e.g. `1472 - 29 = 1443 B` wire -> `1442 B` inner payload
//! over `NoiseLink<UdpSocketMux(InterfaceCeiling)>`) with zero Core PR and zero byte-peeking.
//!
//! On inner `try_send` failure, [`PmtuLink::try_send`] strips the `1 B` `0x01` prefix restoring
//! exact `payload()`, `headroom()`, and `tailroom()`, and scales
//! `MtuTooSmall(m) -> MtuTooSmall(m.saturating_sub(1))`.

use core::fmt;
use core::future::{Future, poll_fn};
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, MtuSender, MtuWatch, PadPolicy,
    TrySendError,
};
use confluence_core::constants::DATAGRAM_MTU;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_util::queue::BoundedPacketQueue;
use rand_core::{OsRng, RngCore};

use crate::sync::{NotifyFlag, WakeSignal, lock_unpoisoned, yield_once};

/// Extension name used when multiplexing `PmtuCarrier` over a `0xFF` extension demuxer.
pub const PMTU_EXTENSION: &str = "confluence-std-pmtu-v1";
/// Local `PmtuCarrier` opcode: inline pass-through data tag (`1 B` overhead).
pub const PMTU_DATA: u8 = 0x01;
/// Local `PmtuCarrier` opcode: RFC 8899 padded probe.
pub const PMTU_PROBE: u8 = 0x02;
/// Local `PmtuCarrier` opcode: anti-spoof probe receipt.
pub const PMTU_ACK: u8 = 0x03;

const PMTU_CTRL_LEN: usize = 11; // [op:1B | token:8B | wire_len:2B]
const PMTU_DATA_OVERHEAD: u16 = 1;
const DEFAULT_STEP_GRANULARITY: u16 = 16;
const DEFAULT_MAX_PROBES: u32 = 3;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_REPROBE_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_BLACKHOLE_THRESHOLD: u32 = 3;
const DEFAULT_MAX_ACTIVE_LINKS: usize = 4096;
const DEFAULT_DATA_QUEUE_CAP: usize = 128;
const PROBE_WOULDBLOCK_RETRY: Duration = Duration::from_millis(10);
const MAX_PENDING_ACKS: usize = 8;
const MAX_PROBE_STEPS_PER_ITER: usize = 8;
const MAX_DRIVER_WORK_PER_POLL: usize = 32;

/// Strips the leading [`PMTU_DATA`] (`0x01`) prefix byte from an unencrypted wire datagram.
///
/// Intended for Pattern A UDP opening predicates wrapping unencrypted Core datagrams in
/// [`PmtuListener`] (e.g., `|wire| strip_pmtu_data(wire).is_some_and(|inner| node.precheck_datagram_setup(inner))`).
#[must_use]
pub fn strip_pmtu_data(wire: &[u8]) -> Option<&[u8]> {
    match wire.split_first() {
        Some((&PMTU_DATA, rest)) => Some(rest),
        _ => None,
    }
}

fn encode_probe(token: [u8; 8], wire_len: u16) -> PacketBuf {
    let total = usize::from(wire_len).max(PMTU_CTRL_LEN);
    let mut pkt = PacketBuf::with_payload_len(total);
    let buf = pkt.payload_mut();
    buf[0] = PMTU_PROBE;
    buf[1..9].copy_from_slice(&token);
    buf[9..11].copy_from_slice(&wire_len.to_be_bytes());
    pkt
}

/// Validates and decodes a `PMTU_PROBE` wire frame (`0x02 | token:8B | len:2B BE | zero_pad...`),
/// strictly rejecting truncated, mismatched-length, or non-zero-padded frames.
fn decode_probe(bytes: &[u8]) -> Option<([u8; 8], u16)> {
    if bytes.len() < PMTU_CTRL_LEN || bytes[0] != PMTU_PROBE {
        return None;
    }
    let declared_len = u16::from_be_bytes([bytes[9], bytes[10]]);
    if usize::from(declared_len) != bytes.len() {
        return None;
    }
    if bytes[PMTU_CTRL_LEN..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut token = [0u8; 8];
    token.copy_from_slice(&bytes[1..9]);
    Some((token, declared_len))
}

fn encode_ack(token: [u8; 8], echoed_wire_len: u16) -> PacketBuf {
    let mut pkt = PacketBuf::with_payload_len(PMTU_CTRL_LEN);
    let buf = pkt.payload_mut();
    buf[0] = PMTU_ACK;
    buf[1..9].copy_from_slice(&token);
    buf[9..11].copy_from_slice(&echoed_wire_len.to_be_bytes());
    pkt
}

fn decode_ack(bytes: &[u8]) -> Option<([u8; 8], u16)> {
    if bytes.len() != PMTU_CTRL_LEN || bytes[0] != PMTU_ACK {
        return None;
    }
    let mut token = [0u8; 8];
    token.copy_from_slice(&bytes[1..9]);
    let echoed_len = u16::from_be_bytes([bytes[9], bytes[10]]);
    Some((token, echoed_len))
}

fn random_token() -> [u8; 8] {
    let mut token = [0u8; 8];
    OsRng.fill_bytes(&mut token);
    token
}

// ---------------------------------------------------------------------------
// Configuration, Phase & Telemetry
// ---------------------------------------------------------------------------

/// RFC 8899 DPLPMTUD state machine phase exported for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmtuPhase {
    /// Initial baseline state (`<= baseline_mtu`), immediately usable.
    Base,
    /// Actively probing upward via step/binary search toward `inner.caps().mtu()`.
    Searching,
    /// Converged at a verified PLPMTU; awaiting periodic `reprobe_interval`.
    SearchComplete,
    /// Verifying current confirmed PLPMTU against blackholes (`blackhole_threshold`).
    Verifying,
    /// Blackhole detected; fell back cleanly to `baseline_mtu` until next reprobe.
    Error,
}

/// Configuration for [`PmtuCarrier`] and [`PmtuListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmtuConfig {
    /// Conservative immediately-usable baseline inner payload MTU (default: `DATAGRAM_MTU = 1232`).
    pub baseline_mtu: u16,
    /// Optional explicit upper payload MTU cap (`None` probes up to `inner.caps().mtu() - 1`).
    pub max_mtu: Option<u16>,
    /// Binary/step search granularity in bytes (default: `16 B`).
    pub step_granularity: u16,
    /// Retransmission attempts per probe size before marking it failed (default: `3`).
    pub max_probes: u32,
    /// Timeout awaiting `PMTU_ACK` for each probe transmission (default: `500 ms`).
    pub probe_timeout: Duration,
    /// Interval between periodic verification / upward re-probing cycles (default: `30 s`).
    pub reprobe_interval: Duration,
    /// Consecutive verification probe timeouts triggering blackhole fallback to baseline
    /// (default: `3`).
    pub blackhole_threshold: u32,
    /// Whether this side actively originates `PMTU_PROBE`s (default: `true` for both carrier and
    /// listener so bidirectional Core paths discover higher MTU symmetrically).
    pub probe_enabled: bool,
    /// Maximum cached active links per [`PmtuCarrier`] (default: `4096`).
    pub max_active_links: usize,
    /// Bounded RX data queue capacity per [`PmtuLink`] (default: `128`).
    pub data_queue_cap: usize,
}

impl Default for PmtuConfig {
    fn default() -> Self {
        Self {
            baseline_mtu: DATAGRAM_MTU,
            max_mtu: None,
            step_granularity: DEFAULT_STEP_GRANULARITY,
            max_probes: DEFAULT_MAX_PROBES,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            reprobe_interval: DEFAULT_REPROBE_INTERVAL,
            blackhole_threshold: DEFAULT_BLACKHOLE_THRESHOLD,
            probe_enabled: true,
            max_active_links: DEFAULT_MAX_ACTIVE_LINKS,
            data_queue_cap: DEFAULT_DATA_QUEUE_CAP,
        }
    }
}

impl PmtuConfig {
    /// Returns a copy with all fields clamped to safe positive bounds.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            baseline_mtu: self.baseline_mtu.max(1),
            max_mtu: self.max_mtu.map(|m| m.max(1)),
            step_granularity: self.step_granularity.max(1),
            max_probes: self.max_probes.max(1),
            probe_timeout: self.probe_timeout.max(Duration::from_millis(1)),
            reprobe_interval: self.reprobe_interval.max(Duration::from_millis(1)),
            blackhole_threshold: self.blackhole_threshold.max(1),
            probe_enabled: self.probe_enabled,
            max_active_links: self.max_active_links.max(1),
            data_queue_cap: self.data_queue_cap.max(1),
        }
    }

    /// Sets the conservative baseline payload MTU.
    #[must_use]
    pub const fn with_baseline_mtu(mut self, mtu: u16) -> Self {
        self.baseline_mtu = mtu;
        self
    }

    /// Sets an optional upper payload MTU cap.
    #[must_use]
    pub const fn with_max_mtu(mut self, max_mtu: Option<u16>) -> Self {
        self.max_mtu = max_mtu;
        self
    }

    /// Enables or disables active outbound probing on this side (peer probes are always ACKed).
    #[must_use]
    pub const fn with_probe_enabled(mut self, enabled: bool) -> Self {
        self.probe_enabled = enabled;
        self
    }
}

/// Lock-free telemetry snapshot exported by [`PmtuLink::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PmtuStats {
    /// Total `PMTU_PROBE` packets transmitted.
    pub probes_sent: u64,
    /// Total verified `PMTU_ACK` packets accepted.
    pub acks_accepted: u64,
    /// Total `PMTU_ACK` packets rejected due to spoofed/mismatched token or length.
    pub spoofed_acks_rejected: u64,
    /// Total peer `PMTU_PROBE` packets echoed with `PMTU_ACK`.
    pub peer_probes_acked: u64,
    /// Total blackhole fallbacks triggered.
    pub blackholes_detected: u64,
}

#[derive(Default)]
struct PmtuCounters {
    probes_sent: AtomicU64,
    acks_accepted: AtomicU64,
    spoofed_acks_rejected: AtomicU64,
    peer_probes_acked: AtomicU64,
    blackholes_detected: AtomicU64,
}

impl PmtuCounters {
    fn snapshot(&self) -> PmtuStats {
        PmtuStats {
            probes_sent: self.probes_sent.load(Ordering::Relaxed),
            acks_accepted: self.acks_accepted.load(Ordering::Relaxed),
            spoofed_acks_rejected: self.spoofed_acks_rejected.load(Ordering::Relaxed),
            peer_probes_acked: self.peer_probes_acked.load(Ordering::Relaxed),
            blackholes_detected: self.blackholes_detected.load(Ordering::Relaxed),
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 8899 State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct InFlightProbe {
    candidate: u16,
    token: [u8; 8],
    attempts: u32,
    pending_send: bool,
    wouldblock_streak: u32,
    next_deadline: MonotonicTime,
}

#[derive(Debug, Clone, Copy)]
enum ProbePhase {
    Base,
    Searching {
        low: u16,
        high: u16,
        try_high_first: bool,
        in_flight: Option<InFlightProbe>,
    },
    SearchComplete {
        next_reprobe_at: MonotonicTime,
    },
    Verifying {
        in_flight: InFlightProbe,
        consecutive_failures: u32,
    },
    Error {
        next_reprobe_at: MonotonicTime,
    },
}

enum ProbeStep {
    SendProbe { token: [u8; 8], wire_len: u16 },
    WaitUntil(Option<MonotonicTime>),
}

struct PmtuStateMachine {
    config: PmtuConfig,
    baseline: u16,
    ceiling: u16,
    confirmed: u16,
    mtu_tx: MtuSender,
    phase: ProbePhase,
    counters: Arc<PmtuCounters>,
}

impl PmtuStateMachine {
    fn new(
        config: PmtuConfig,
        inner_mtu: u16,
        mtu_tx: MtuSender,
        counters: Arc<PmtuCounters>,
    ) -> Self {
        let ceiling = Self::compute_ceiling(config, inner_mtu);
        let baseline = config.baseline_mtu.min(ceiling).max(1);
        let confirmed = baseline;
        mtu_tx.set(confirmed);
        Self {
            config,
            baseline,
            ceiling,
            confirmed,
            mtu_tx,
            phase: ProbePhase::Base,
            counters,
        }
    }

    fn compute_ceiling(config: PmtuConfig, inner_mtu: u16) -> u16 {
        let from_inner = inner_mtu.saturating_sub(PMTU_DATA_OVERHEAD).max(1);
        match config.max_mtu {
            Some(cap) => from_inner.min(cap).max(1),
            None => from_inner,
        }
    }

    fn public_phase(&self) -> PmtuPhase {
        match self.phase {
            ProbePhase::Base => PmtuPhase::Base,
            ProbePhase::Searching { .. } => PmtuPhase::Searching,
            ProbePhase::SearchComplete { .. } => PmtuPhase::SearchComplete,
            ProbePhase::Verifying { .. } => PmtuPhase::Verifying,
            ProbePhase::Error { .. } => PmtuPhase::Error,
        }
    }

    fn set_confirmed(&mut self, mtu: u16) {
        let clamped = mtu.max(1);
        if clamped != self.confirmed {
            self.confirmed = clamped;
            self.mtu_tx.set(clamped);
        }
    }

    fn pick_candidate(&self, low: u16, high: u16, try_high_first: bool) -> Option<u16> {
        if high <= low {
            return None;
        }
        if try_high_first {
            return Some(high);
        }
        let span = high - low;
        if span <= self.config.step_granularity {
            return Some(high);
        }
        let mid_raw = low.saturating_add(span / 2);
        let aligned = low.saturating_add(
            ((mid_raw - low) / self.config.step_granularity) * self.config.step_granularity,
        );
        if aligned > low {
            Some(aligned)
        } else {
            Some(mid_raw.max(low.saturating_add(1)))
        }
    }

    fn poll_step(&mut self, now: MonotonicTime) -> ProbeStep {
        if !self.config.probe_enabled {
            return ProbeStep::WaitUntil(None);
        }

        for _ in 0..MAX_PROBE_STEPS_PER_ITER {
            match self.phase {
                ProbePhase::Base => {
                    if self.ceiling > self.confirmed
                        && usize::from(self.ceiling).saturating_add(1) >= PMTU_CTRL_LEN
                    {
                        self.phase = ProbePhase::Searching {
                            low: self.confirmed,
                            high: self.ceiling,
                            try_high_first: true,
                            in_flight: None,
                        };
                        continue;
                    }
                    let next_dl = now.saturating_add(self.config.reprobe_interval);
                    self.phase = ProbePhase::SearchComplete {
                        next_reprobe_at: next_dl,
                    };
                    return ProbeStep::WaitUntil(Some(next_dl));
                }

                ProbePhase::Searching {
                    low,
                    high,
                    try_high_first,
                    in_flight: None,
                } => {
                    let Some(candidate) = self.pick_candidate(low, high, try_high_first) else {
                        let next_dl = now.saturating_add(self.config.reprobe_interval);
                        self.phase = ProbePhase::SearchComplete {
                            next_reprobe_at: next_dl,
                        };
                        return ProbeStep::WaitUntil(Some(next_dl));
                    };
                    let probe = InFlightProbe {
                        candidate,
                        token: random_token(),
                        attempts: 0,
                        pending_send: true,
                        wouldblock_streak: 0,
                        next_deadline: now,
                    };
                    self.phase = ProbePhase::Searching {
                        low,
                        high,
                        try_high_first: false,
                        in_flight: Some(probe),
                    };
                    return ProbeStep::SendProbe {
                        token: probe.token,
                        wire_len: candidate.saturating_add(PMTU_DATA_OVERHEAD),
                    };
                }

                ProbePhase::Searching {
                    low,
                    high,
                    try_high_first,
                    in_flight: Some(mut probe),
                } => {
                    if now < probe.next_deadline {
                        return ProbeStep::WaitUntil(Some(probe.next_deadline));
                    }
                    if probe.pending_send {
                        return ProbeStep::SendProbe {
                            token: probe.token,
                            wire_len: probe.candidate.saturating_add(PMTU_DATA_OVERHEAD),
                        };
                    }
                    if probe.attempts < self.config.max_probes {
                        probe.token = random_token();
                        probe.pending_send = true;
                        probe.wouldblock_streak = 0;
                        probe.next_deadline = now;
                        self.phase = ProbePhase::Searching {
                            low,
                            high,
                            try_high_first,
                            in_flight: Some(probe),
                        };
                        return ProbeStep::SendProbe {
                            token: probe.token,
                            wire_len: probe.candidate.saturating_add(PMTU_DATA_OVERHEAD),
                        };
                    }

                    // Candidate failed after `max_probes` attempts: narrow upper bound.
                    let next_high = probe.candidate.saturating_sub(1);
                    if self.confirmed > next_high {
                        let fallback = low.min(next_high);
                        self.set_confirmed(fallback);
                        self.counters
                            .blackholes_detected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    if next_high <= low || (next_high - low) < self.config.step_granularity {
                        let next_dl = now.saturating_add(self.config.reprobe_interval);
                        self.phase = ProbePhase::SearchComplete {
                            next_reprobe_at: next_dl,
                        };
                        return ProbeStep::WaitUntil(Some(next_dl));
                    }
                    self.phase = ProbePhase::Searching {
                        low,
                        high: next_high,
                        try_high_first: false,
                        in_flight: None,
                    };
                    continue;
                }

                ProbePhase::SearchComplete { next_reprobe_at }
                | ProbePhase::Error { next_reprobe_at } => {
                    if now < next_reprobe_at {
                        return ProbeStep::WaitUntil(Some(next_reprobe_at));
                    }
                    // If currently above baseline, verify current confirmed MTU for blackholes.
                    if self.confirmed > self.baseline
                        && usize::from(self.confirmed).saturating_add(1) >= PMTU_CTRL_LEN
                    {
                        let probe = InFlightProbe {
                            candidate: self.confirmed,
                            token: random_token(),
                            attempts: 0,
                            pending_send: true,
                            wouldblock_streak: 0,
                            next_deadline: now,
                        };
                        self.phase = ProbePhase::Verifying {
                            in_flight: probe,
                            consecutive_failures: 0,
                        };
                        return ProbeStep::SendProbe {
                            token: probe.token,
                            wire_len: probe.candidate.saturating_add(PMTU_DATA_OVERHEAD),
                        };
                    }

                    // At baseline (or recovering from Error): search upward if ceiling > confirmed.
                    if self.ceiling > self.confirmed
                        && usize::from(self.ceiling).saturating_add(1) >= PMTU_CTRL_LEN
                    {
                        self.phase = ProbePhase::Searching {
                            low: self.confirmed,
                            high: self.ceiling,
                            try_high_first: true,
                            in_flight: None,
                        };
                        continue;
                    }

                    let next_dl = now.saturating_add(self.config.reprobe_interval);
                    self.phase = ProbePhase::SearchComplete {
                        next_reprobe_at: next_dl,
                    };
                    return ProbeStep::WaitUntil(Some(next_dl));
                }

                ProbePhase::Verifying {
                    mut in_flight,
                    consecutive_failures,
                } => {
                    if now < in_flight.next_deadline {
                        return ProbeStep::WaitUntil(Some(in_flight.next_deadline));
                    }
                    if in_flight.pending_send {
                        return ProbeStep::SendProbe {
                            token: in_flight.token,
                            wire_len: in_flight.candidate.saturating_add(PMTU_DATA_OVERHEAD),
                        };
                    }

                    let next_failures = consecutive_failures.saturating_add(1);
                    if next_failures >= self.config.blackhole_threshold {
                        // Blackhole detected -> fall back immediately to conservative baseline!
                        let fallback = self.baseline.min(self.confirmed);
                        self.set_confirmed(fallback);
                        self.counters
                            .blackholes_detected
                            .fetch_add(1, Ordering::Relaxed);
                        let next_dl = now.saturating_add(self.config.reprobe_interval);
                        self.phase = ProbePhase::Error {
                            next_reprobe_at: next_dl,
                        };
                        return ProbeStep::WaitUntil(Some(next_dl));
                    }

                    in_flight.token = random_token();
                    in_flight.pending_send = true;
                    in_flight.wouldblock_streak = 0;
                    in_flight.next_deadline = now;
                    self.phase = ProbePhase::Verifying {
                        in_flight,
                        consecutive_failures: next_failures,
                    };
                    return ProbeStep::SendProbe {
                        token: in_flight.token,
                        wire_len: in_flight.candidate.saturating_add(PMTU_DATA_OVERHEAD),
                    };
                }
            }
        }

        ProbeStep::WaitUntil(Some(now.saturating_add(self.config.probe_timeout)))
    }

    fn on_probe_sent(&mut self, now: MonotonicTime) {
        self.counters.probes_sent.fetch_add(1, Ordering::Relaxed);
        let deadline = now.saturating_add(self.config.probe_timeout);
        match &mut self.phase {
            ProbePhase::Searching {
                in_flight: Some(probe),
                ..
            } => {
                probe.attempts = probe.attempts.saturating_add(1);
                probe.pending_send = false;
                probe.wouldblock_streak = 0;
                probe.next_deadline = deadline;
            }
            ProbePhase::Verifying { in_flight, .. } => {
                in_flight.attempts = in_flight.attempts.saturating_add(1);
                in_flight.pending_send = false;
                in_flight.wouldblock_streak = 0;
                in_flight.next_deadline = deadline;
            }
            _ => {}
        }
    }

    fn on_probe_would_block(&mut self, now: MonotonicTime) -> bool {
        let probe = match &mut self.phase {
            ProbePhase::Searching {
                in_flight: Some(probe),
                ..
            } => probe,
            ProbePhase::Verifying { in_flight, .. } => in_flight,
            _ => return false,
        };
        probe.pending_send = true;
        probe.wouldblock_streak = probe.wouldblock_streak.saturating_add(1);
        let delay = PROBE_WOULDBLOCK_RETRY.saturating_mul(probe.wouldblock_streak.min(4));
        probe.next_deadline = now.saturating_add(delay);
        probe.wouldblock_streak == 1
    }

    fn on_probe_send_ready(&mut self, now: MonotonicTime) {
        match &mut self.phase {
            ProbePhase::Searching {
                in_flight: Some(probe),
                ..
            } if probe.pending_send && probe.wouldblock_streak <= 1 => {
                probe.next_deadline = now;
            }
            ProbePhase::Verifying { in_flight, .. }
                if in_flight.pending_send && in_flight.wouldblock_streak <= 1 =>
            {
                in_flight.next_deadline = now;
            }
            _ => {}
        }
    }

    fn on_ack(&mut self, token: [u8; 8], echoed_wire_len: u16, now: MonotonicTime) {
        match self.phase {
            ProbePhase::Searching {
                low,
                high,
                try_high_first,
                in_flight: Some(probe),
            } => {
                let expected_wire = probe.candidate.saturating_add(PMTU_DATA_OVERHEAD);
                if probe.token != token || echoed_wire_len != expected_wire {
                    self.counters
                        .spoofed_acks_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.counters.acks_accepted.fetch_add(1, Ordering::Relaxed);
                let next_low = low.max(probe.candidate);
                let next_confirmed = self.confirmed.max(next_low);
                self.set_confirmed(next_confirmed);
                if next_low >= high || (high - next_low) < self.config.step_granularity {
                    self.phase = ProbePhase::SearchComplete {
                        next_reprobe_at: now.saturating_add(self.config.reprobe_interval),
                    };
                } else {
                    self.phase = ProbePhase::Searching {
                        low: next_low,
                        high,
                        try_high_first,
                        in_flight: None,
                    };
                }
            }
            ProbePhase::Verifying { in_flight, .. } => {
                let expected_wire = in_flight.candidate.saturating_add(PMTU_DATA_OVERHEAD);
                if in_flight.token != token || echoed_wire_len != expected_wire {
                    self.counters
                        .spoofed_acks_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.counters.acks_accepted.fetch_add(1, Ordering::Relaxed);
                if self.confirmed < self.ceiling
                    && usize::from(self.ceiling).saturating_add(1) >= PMTU_CTRL_LEN
                {
                    self.phase = ProbePhase::Searching {
                        low: self.confirmed,
                        high: self.ceiling,
                        try_high_first: true,
                        in_flight: None,
                    };
                } else {
                    self.phase = ProbePhase::SearchComplete {
                        next_reprobe_at: now.saturating_add(self.config.reprobe_interval),
                    };
                }
            }
            _ => {
                self.counters
                    .spoofed_acks_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn on_probe_mtu_too_small(
        &mut self,
        failed_wire_len: u16,
        inner_bound: u16,
        now: MonotonicTime,
    ) {
        let strict_wire_bound = inner_bound.min(failed_wire_len.saturating_sub(1));
        let is_minus_one_fallback =
            failed_wire_len > 0 && inner_bound >= failed_wire_len.saturating_sub(1);
        self.handle_mtu_too_small(strict_wire_bound, is_minus_one_fallback, true, now);
    }

    fn on_data_mtu_too_small(
        &mut self,
        failed_wire_len: u16,
        inner_bound: u16,
        now: MonotonicTime,
    ) {
        let is_minus_one_fallback =
            failed_wire_len > 0 && inner_bound == failed_wire_len.saturating_sub(1);
        self.handle_mtu_too_small(inner_bound, is_minus_one_fallback, false, now);
    }

    fn handle_mtu_too_small(
        &mut self,
        inner_bound: u16,
        is_minus_one_fallback: bool,
        from_probe: bool,
        now: MonotonicTime,
    ) {
        let payload_bound = inner_bound.saturating_sub(PMTU_DATA_OVERHEAD).max(1);
        let prev_confirmed = self.confirmed;
        let try_high_first = !is_minus_one_fallback;

        if !self.config.probe_enabled {
            if payload_bound < self.confirmed {
                self.set_confirmed(payload_bound);
            }
            return;
        }

        match self.phase {
            ProbePhase::Searching { low, high, .. } => {
                let next_high = high.min(payload_bound);
                let next_low = low.min(next_high);
                if payload_bound < self.confirmed {
                    let next_confirmed = if is_minus_one_fallback {
                        next_low.min(self.baseline).min(payload_bound)
                    } else {
                        payload_bound
                    };
                    self.set_confirmed(next_confirmed);
                    if from_probe && self.confirmed < prev_confirmed {
                        self.counters
                            .blackholes_detected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                if next_high <= next_low
                    || (is_minus_one_fallback
                        && (next_high - next_low) < self.config.step_granularity)
                {
                    self.phase = ProbePhase::SearchComplete {
                        next_reprobe_at: now.saturating_add(self.config.reprobe_interval),
                    };
                } else {
                    self.phase = ProbePhase::Searching {
                        low: next_low,
                        high: next_high,
                        try_high_first,
                        in_flight: None,
                    };
                }
            }
            ProbePhase::Verifying { .. } => {
                if from_probe || is_minus_one_fallback || payload_bound < self.confirmed {
                    let fallback = self.baseline.min(payload_bound);
                    let next_confirmed = if from_probe || is_minus_one_fallback {
                        fallback
                    } else {
                        self.confirmed.min(payload_bound)
                    };
                    self.set_confirmed(next_confirmed);
                    if from_probe || self.confirmed < prev_confirmed {
                        self.counters
                            .blackholes_detected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    if payload_bound > fallback
                        && usize::from(payload_bound).saturating_add(1) >= PMTU_CTRL_LEN
                        && (!is_minus_one_fallback
                            || (payload_bound - fallback) >= self.config.step_granularity)
                    {
                        self.phase = ProbePhase::Searching {
                            low: fallback,
                            high: payload_bound,
                            try_high_first,
                            in_flight: None,
                        };
                    } else {
                        self.phase = ProbePhase::Error {
                            next_reprobe_at: now.saturating_add(self.config.reprobe_interval),
                        };
                    }
                }
            }
            ProbePhase::SearchComplete { .. } | ProbePhase::Error { .. } | ProbePhase::Base => {
                if payload_bound < self.confirmed {
                    let fallback = self.baseline.min(payload_bound);
                    if is_minus_one_fallback {
                        self.set_confirmed(fallback);
                        if self.confirmed < prev_confirmed {
                            self.counters
                                .blackholes_detected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        self.set_confirmed(payload_bound);
                    }
                    if payload_bound > fallback
                        && usize::from(payload_bound).saturating_add(1) >= PMTU_CTRL_LEN
                        && (!is_minus_one_fallback
                            || (payload_bound - fallback) >= self.config.step_granularity)
                    {
                        self.phase = ProbePhase::Searching {
                            low: fallback,
                            high: payload_bound,
                            try_high_first,
                            in_flight: None,
                        };
                    } else {
                        self.phase = ProbePhase::Error {
                            next_reprobe_at: now.saturating_add(self.config.reprobe_interval),
                        };
                    }
                }
            }
        }
    }

    fn on_inner_mtu_changed(&mut self, new_inner_mtu: u16, now: MonotonicTime) {
        let new_ceiling = Self::compute_ceiling(self.config, new_inner_mtu);
        self.ceiling = new_ceiling;
        self.baseline = self.config.baseline_mtu.min(new_ceiling).max(1);
        if new_ceiling < self.confirmed {
            self.handle_mtu_too_small(new_inner_mtu, false, false, now);
        }
    }
}

// ---------------------------------------------------------------------------
// PmtuLink<D> & Background DPLPMTUD Driver
// ---------------------------------------------------------------------------

struct PmtuShared<D: DatagramLink> {
    inner: D,
    link_id: LinkId,
    caps: ChannelCaps,
    clock: Arc<dyn Clock>,
    sm: Mutex<PmtuStateMachine>,
    counters: Arc<PmtuCounters>,
    rx_queue: BoundedPacketQueue,
    wakeup: WakeSignal,
    shutdown: NotifyFlag,
    closed: AtomicBool,
}

impl<D: DatagramLink> PmtuShared<D> {
    fn close_with(&self, err: CoreError) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.trigger();
        self.wakeup.notify();
        self.rx_queue.close_with_error(err);
    }
}

struct PmtuHandle<D: DatagramLink> {
    shared: Arc<PmtuShared<D>>,
}

impl<D: DatagramLink> Drop for PmtuHandle<D> {
    fn drop(&mut self) {
        self.shared.close_with(CoreError::Closed);
    }
}

/// RFC 8899 DPLPMTUD-wrapped [`DatagramLink`] produced by [`PmtuCarrier`] or [`PmtuListener`].
///
/// Immediately usable at conservative baseline (`<= 1232 B`), discovers wider path MTU upward
/// through `inner.caps().mtu()` asynchronously on Core's `Runtime`, delegates `inner.link_id()`
/// and `inner.source_tag()` unchanged, and restores exact `PacketBuf` framing on [`TrySendError`].
pub struct PmtuLink<D: DatagramLink> {
    handle: Arc<PmtuHandle<D>>,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
}

impl<D: DatagramLink> Clone for PmtuLink<D> {
    fn clone(&self) -> Self {
        Self {
            handle: Arc::clone(&self.handle),
            pad_policy_override: self.pad_policy_override.clone(),
        }
    }
}

impl<D: DatagramLink> PmtuLink<D> {
    /// Wraps `inner` directly in a DPLPMTUD link driven on `runtime`.
    #[must_use]
    pub fn new(inner: D, config: PmtuConfig, runtime: Runtime) -> Self {
        let config = config.clamped();
        let inner_caps = inner.caps();
        let inner_mtu = inner_caps.mtu();
        let ceiling = PmtuStateMachine::compute_ceiling(config, inner_mtu);
        let initial = config.baseline_mtu.min(ceiling).max(1);
        let (mtu_tx, mtu_watch) = MtuWatch::channel(initial);
        let caps = ChannelCaps::dynamic(initial, inner_caps.reliable_underlay(), mtu_watch);
        let counters = Arc::new(PmtuCounters::default());
        let sm = PmtuStateMachine::new(config, inner_mtu, mtu_tx, Arc::clone(&counters));
        let link_id = inner.link_id();

        let shared = Arc::new(PmtuShared {
            inner,
            link_id,
            caps,
            clock: Arc::clone(&runtime.clock),
            sm: Mutex::new(sm),
            counters,
            rx_queue: BoundedPacketQueue::new(config.data_queue_cap),
            wakeup: WakeSignal::new(),
            shutdown: NotifyFlag::new(),
            closed: AtomicBool::new(false),
        });

        let drv = Arc::clone(&shared);
        runtime.spawner.spawn(Box::pin(async move {
            run_pmtu_driver(drv).await;
        }));

        Self {
            handle: Arc::new(PmtuHandle { shared }),
            pad_policy_override: None,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by [`DatagramLink::pad_policy`] instead of
    /// forwarding `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Returns the currently confirmed inner payload MTU exported via `caps().mtu()`.
    #[must_use]
    pub fn confirmed_mtu(&self) -> u16 {
        self.handle.shared.caps.mtu()
    }

    /// Returns the current RFC 8899 [`PmtuPhase`].
    #[must_use]
    pub fn phase(&self) -> PmtuPhase {
        lock_unpoisoned(&self.handle.shared.sm).public_phase()
    }

    /// Returns a lock-free [`PmtuStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> PmtuStats {
        self.handle.shared.counters.snapshot()
    }

    /// Borrows the underlying [`DatagramLink`].
    #[must_use]
    pub fn inner(&self) -> &D {
        &self.handle.shared.inner
    }

    /// Explicitly closes this link and stops its background DPLPMTUD driver.
    pub fn close(&self) {
        self.handle.shared.close_with(CoreError::Closed);
    }
}

impl<D: DatagramLink> DatagramLink for PmtuLink<D> {
    fn caps(&self) -> ChannelCaps {
        self.handle.shared.caps.clone()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.handle.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(CoreError::Closed));
        }
        self.handle.shared.inner.poll_send_ready(cx)
    }

    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        let shared = &self.handle.shared;
        if shared.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }

        let confirmed = shared.caps.mtu();
        if packet.len() > usize::from(confirmed) {
            return Err(TrySendError::new(CoreError::MtuTooSmall(confirmed), packet));
        }
        if packet.headroom() < usize::from(PMTU_DATA_OVERHEAD) {
            return Err(TrySendError::new(CoreError::InvalidParameter, packet));
        }

        if packet.prepend_header(&[PMTU_DATA]).is_err() {
            return Err(TrySendError::new(CoreError::InvalidParameter, packet));
        }

        match shared.inner.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError { error, mut packet }) => {
                let failed_wire_len = u16::try_from(packet.len()).unwrap_or(u16::MAX);
                // Exact rollback: strip 1 B `0x01` prefix restoring payload, headroom, and tailroom.
                let _ = packet.strip_header(usize::from(PMTU_DATA_OVERHEAD));
                let mapped_error = match error {
                    CoreError::MtuTooSmall(inner_bound) => {
                        let now = shared.clock.now();
                        lock_unpoisoned(&shared.sm).on_data_mtu_too_small(
                            failed_wire_len,
                            inner_bound,
                            now,
                        );
                        shared.wakeup.notify();
                        CoreError::MtuTooSmall(inner_bound.saturating_sub(PMTU_DATA_OVERHEAD))
                    }
                    other => other,
                };
                Err(TrySendError::new(mapped_error, packet))
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.handle.shared.rx_queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.handle.shared.inner.source_tag()
    }

    fn link_id(&self) -> LinkId {
        self.handle.shared.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => self.handle.shared.inner.pad_policy(),
        }
    }
}

impl<D: DatagramLink> fmt::Debug for PmtuLink<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PmtuLink")
            .field("link_id", &self.handle.shared.link_id)
            .field("confirmed_mtu", &self.confirmed_mtu())
            .field("phase", &self.phase())
            .finish()
    }
}

async fn wait_inner_mtu_change(watch: &mut MtuWatch) -> u16 {
    match watch.changed().await {
        Some(next) => next,
        None => core::future::pending().await,
    }
}

fn sync_driver_timer<'a>(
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

async fn run_pmtu_driver<D: DatagramLink>(shared: Arc<PmtuShared<D>>) {
    let mut inner_mtu_watch = shared.inner.caps().mtu_watch();
    let initial_inner_mtu = inner_mtu_watch.sample();
    lock_unpoisoned(&shared.sm).on_inner_mtu_changed(initial_inner_mtu, shared.clock.now());

    let mut pending_acks: VecDeque<PacketBuf> = VecDeque::with_capacity(MAX_PENDING_ACKS);
    let mut ack_wouldblock_streak: u32 = 0;
    let mut ack_waiting_send_ready = false;
    let mut ack_retry_at: Option<MonotonicTime> = None;
    let mut ack_retry_now = false;

    let mut probe_waiting_send_ready = false;
    let mut wake_sub = shared.wakeup.subscribe();
    let mut shutdown_waiter = shared.shutdown.subscribe();
    let mut active_timer: Option<(MonotonicTime, BoxFuture<'_, ()>)> = None;
    let mut consecutive_ready: usize = 0;

    'driver: loop {
        if shared.closed.load(Ordering::Acquire) {
            break;
        }
        if consecutive_ready >= MAX_DRIVER_WORK_PER_POLL {
            consecutive_ready = 0;
            yield_once().await;
            if shared.closed.load(Ordering::Acquire) {
                break;
            }
        }

        // 1. Flush any queued `PMTU_ACK` frames.
        let can_flush_acks = !pending_acks.is_empty()
            && (ack_retry_now || ack_retry_at.is_none_or(|t| shared.clock.now() >= t));
        if can_flush_acks {
            ack_retry_now = false;
            let mut ack_steps = 0usize;
            while ack_steps < MAX_PENDING_ACKS {
                let Some(ack) = pending_acks.pop_front() else {
                    break;
                };
                ack_steps += 1;
                match shared.inner.try_send(ack) {
                    Ok(()) => {
                        ack_wouldblock_streak = 0;
                        ack_waiting_send_ready = false;
                        ack_retry_at = None;
                    }
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        packet,
                    }) => {
                        pending_acks.push_front(packet);
                        ack_wouldblock_streak = ack_wouldblock_streak.saturating_add(1);
                        let delay =
                            PROBE_WOULDBLOCK_RETRY.saturating_mul(ack_wouldblock_streak.min(4));
                        ack_retry_at = Some(shared.clock.now().saturating_add(delay));
                        ack_waiting_send_ready = ack_wouldblock_streak == 1;
                        break;
                    }
                    Err(TrySendError { error, packet }) if error.is_retryable() => {
                        pending_acks.push_front(packet);
                        ack_wouldblock_streak = ack_wouldblock_streak.saturating_add(1);
                        let delay =
                            PROBE_WOULDBLOCK_RETRY.saturating_mul(ack_wouldblock_streak.min(4));
                        ack_retry_at = Some(shared.clock.now().saturating_add(delay));
                        ack_waiting_send_ready = false;
                        break;
                    }
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(_),
                        ..
                    }) => {
                        // 11-byte ACK rejected; drop without crashing link.
                    }
                    Err(TrySendError { error, .. }) => {
                        shared.close_with(error);
                        break 'driver;
                    }
                }
            }
        }

        // 2. Advance RFC 8899 probe state machine.
        let now = shared.clock.now();
        let step = lock_unpoisoned(&shared.sm).poll_step(now);
        let probe_deadline = match step {
            ProbeStep::WaitUntil(dl) => dl,
            ProbeStep::SendProbe { token, wire_len } => {
                let probe_pkt = encode_probe(token, wire_len);
                match shared.inner.try_send(probe_pkt) {
                    Ok(()) => {
                        probe_waiting_send_ready = false;
                        lock_unpoisoned(&shared.sm).on_probe_sent(shared.clock.now());
                        consecutive_ready += 1;
                        continue;
                    }
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        ..
                    }) => {
                        probe_waiting_send_ready =
                            lock_unpoisoned(&shared.sm).on_probe_would_block(shared.clock.now());
                        consecutive_ready += 1;
                        continue;
                    }
                    Err(TrySendError { error, .. }) if error.is_retryable() => {
                        let _ =
                            lock_unpoisoned(&shared.sm).on_probe_would_block(shared.clock.now());
                        probe_waiting_send_ready = false;
                        consecutive_ready += 1;
                        continue;
                    }
                    Err(TrySendError {
                        error: CoreError::MtuTooSmall(bound),
                        ..
                    }) => {
                        probe_waiting_send_ready = false;
                        lock_unpoisoned(&shared.sm).on_probe_mtu_too_small(
                            wire_len,
                            bound,
                            shared.clock.now(),
                        );
                        consecutive_ready += 1;
                        continue;
                    }
                    Err(TrySendError { error, .. }) => {
                        shared.close_with(error);
                        break 'driver;
                    }
                }
            }
        };

        // 3. Wait for next RX packet, inner MTU update, timer, send readiness, or wakeup.
        let combined_deadline = match (probe_deadline, ack_retry_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        sync_driver_timer(shared.clock.as_ref(), combined_deadline, &mut active_timer);

        let watch_send_ready = ack_waiting_send_ready || probe_waiting_send_ready;

        enum DriverEvent {
            Shutdown,
            Recv(Result<PacketBuf, CoreError>),
            InnerMtu(u16),
            SendReady(Result<(), CoreError>),
            Timer,
            Woken,
        }

        let event = {
            let mut mtu_fut = core::pin::pin!(wait_inner_mtu_change(&mut inner_mtu_watch));
            poll_fn(|cx| {
                if shutdown_waiter.poll_triggered(cx).is_ready() {
                    return Poll::Ready(DriverEvent::Shutdown);
                }
                if let Poll::Ready(res) = shared.inner.poll_recv(cx) {
                    return Poll::Ready(DriverEvent::Recv(res));
                }
                if let Poll::Ready(new_mtu) = mtu_fut.as_mut().poll(cx) {
                    return Poll::Ready(DriverEvent::InnerMtu(new_mtu));
                }
                if watch_send_ready {
                    if let Poll::Ready(res) = shared.inner.poll_send_ready(cx) {
                        return Poll::Ready(DriverEvent::SendReady(res));
                    }
                }
                if let Some((_, timer)) = active_timer.as_mut() {
                    if timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(DriverEvent::Timer);
                    }
                }
                if wake_sub.poll_changed(cx).is_ready() {
                    return Poll::Ready(DriverEvent::Woken);
                }
                Poll::Pending
            })
            .await
        };

        match event {
            DriverEvent::Shutdown => break,
            DriverEvent::Timer => {
                active_timer = None;
                consecutive_ready += 1;
            }
            DriverEvent::Woken => {
                consecutive_ready += 1;
            }
            DriverEvent::InnerMtu(new_mtu) => {
                lock_unpoisoned(&shared.sm).on_inner_mtu_changed(new_mtu, shared.clock.now());
                consecutive_ready += 1;
            }
            DriverEvent::SendReady(Ok(())) => {
                if ack_waiting_send_ready {
                    ack_waiting_send_ready = false;
                    ack_retry_now = true;
                }
                if probe_waiting_send_ready {
                    probe_waiting_send_ready = false;
                    lock_unpoisoned(&shared.sm).on_probe_send_ready(shared.clock.now());
                }
                consecutive_ready += 1;
            }
            DriverEvent::SendReady(Err(err)) => {
                shared.close_with(err);
                break;
            }
            DriverEvent::Recv(Err(err)) => {
                shared.close_with(err);
                break;
            }
            DriverEvent::Recv(Ok(mut pkt)) => {
                consecutive_ready += 1;
                let payload = pkt.payload();
                let Some(&op) = payload.first() else {
                    continue;
                };
                match op {
                    PMTU_DATA => {
                        if pkt.strip_header(usize::from(PMTU_DATA_OVERHEAD)).is_ok() {
                            // Drop newest on saturated RX queue so the driver never stalls ACK/probe handling.
                            let _ = shared.rx_queue.try_push(pkt);
                        }
                    }
                    PMTU_PROBE => {
                        if let Some((token, wire_len)) = decode_probe(payload) {
                            shared
                                .counters
                                .peer_probes_acked
                                .fetch_add(1, Ordering::Relaxed);
                            if pending_acks.len() >= MAX_PENDING_ACKS {
                                pending_acks.pop_front();
                            }
                            pending_acks.push_back(encode_ack(token, wire_len));
                        }
                    }
                    PMTU_ACK => {
                        if let Some((token, echoed_len)) = decode_ack(payload) {
                            lock_unpoisoned(&shared.sm).on_ack(
                                token,
                                echoed_len,
                                shared.clock.now(),
                            );
                        } else {
                            shared
                                .counters
                                .spoofed_acks_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PmtuCarrier<C> & PmtuListener<L>
// ---------------------------------------------------------------------------

type PmtuLinkTable<D> = HashMap<LinkId, Weak<PmtuHandle<D>>>;

/// Composable Seam 1 [`DatagramCarrier`] decorating any inner [`DatagramCarrier`] with RFC 8899
/// DPLPMTUD (`0x01..=0x03`).
pub struct PmtuCarrier<C: DatagramCarrier> {
    inner: C,
    config: PmtuConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    links: Arc<Mutex<PmtuLinkTable<C::Link>>>,
}

impl<C: DatagramCarrier + Clone> Clone for PmtuCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            links: Arc::clone(&self.links),
        }
    }
}

impl<C: DatagramCarrier> PmtuCarrier<C> {
    /// Wraps `inner` with RFC 8899 DPLPMTUD driven strictly on `runtime`.
    #[must_use]
    pub fn new(inner: C, config: PmtuConfig, runtime: Runtime) -> Self {
        Self {
            inner,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            links: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by opened [`PmtuLink`]s instead of forwarding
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

    /// Returns the active [`PmtuConfig`].
    #[must_use]
    pub const fn config(&self) -> PmtuConfig {
        self.config
    }
}

impl<C: DatagramCarrier> DatagramCarrier for PmtuCarrier<C> {
    type Link = PmtuLink<C::Link>;

    fn caps(&self) -> ChannelCaps {
        let base = self.inner.caps().with_overhead(PMTU_DATA_OVERHEAD);
        match self.config.max_mtu {
            Some(cap) => base.with_cap(cap),
            None => base,
        }
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let inner_link = self.inner.open_link(locator).await?;
        let link_id = inner_link.link_id();

        let mut table = lock_unpoisoned(&self.links);
        if let Some(existing) = table.get(&link_id).and_then(Weak::upgrade) {
            if !existing.shared.closed.load(Ordering::Acquire) {
                return Ok(PmtuLink {
                    handle: existing,
                    pad_policy_override: self.pad_policy_override.clone(),
                });
            }
            table.remove(&link_id);
        }

        if table.len() >= self.config.max_active_links {
            table.retain(|_, w| {
                w.upgrade()
                    .is_some_and(|h| !h.shared.closed.load(Ordering::Acquire))
            });
        }
        if table.len() >= self.config.max_active_links {
            return Err(CoreError::Busy);
        }

        let mut link = PmtuLink::new(inner_link, self.config, self.runtime.clone());
        link.pad_policy_override = self.pad_policy_override.clone();
        table.insert(link_id, Arc::downgrade(&link.handle));
        Ok(link)
    }
}

impl<C: DatagramCarrier> fmt::Debug for PmtuCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PmtuCarrier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Composable Seam 1 [`DatagramListener`] decorating accepted links with RFC 8899 DPLPMTUD
/// (`0x01..=0x03`).
pub struct PmtuListener<L: DatagramListener> {
    inner: L,
    config: PmtuConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    links: Arc<Mutex<PmtuLinkTable<L::Link>>>,
}

impl<L: DatagramListener + Clone> Clone for PmtuListener<L> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            links: Arc::clone(&self.links),
        }
    }
}

impl<L: DatagramListener> PmtuListener<L> {
    /// Wraps `inner` with RFC 8899 DPLPMTUD driven strictly on `runtime`.
    #[must_use]
    pub fn new(inner: L, config: PmtuConfig, runtime: Runtime) -> Self {
        Self {
            inner,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            links: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`PmtuLink`]s instead of forwarding
    /// `inner.pad_policy()`.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Borrows the underlying [`DatagramListener`].
    #[must_use]
    pub const fn inner(&self) -> &L {
        &self.inner
    }

    /// Returns the active [`PmtuConfig`].
    #[must_use]
    pub const fn config(&self) -> PmtuConfig {
        self.config
    }
}

impl<L: DatagramListener> DatagramListener for PmtuListener<L> {
    type Link = PmtuLink<L::Link>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        let inner_link = self.inner.accept_link().await?;
        let link_id = inner_link.link_id();

        let mut table = lock_unpoisoned(&self.links);
        if let Some(existing) = table.get(&link_id).and_then(Weak::upgrade) {
            if !existing.shared.closed.load(Ordering::Acquire) {
                return Ok(PmtuLink {
                    handle: existing,
                    pad_policy_override: self.pad_policy_override.clone(),
                });
            }
            table.remove(&link_id);
        }

        if table.len() >= self.config.max_active_links {
            table.retain(|_, w| {
                w.upgrade()
                    .is_some_and(|h| !h.shared.closed.load(Ordering::Acquire))
            });
        }
        if table.len() >= self.config.max_active_links {
            return Err(CoreError::Busy);
        }

        let mut link = PmtuLink::new(inner_link, self.config, self.runtime.clone());
        link.pad_policy_override = self.pad_policy_override.clone();
        table.insert(link_id, Arc::downgrade(&link.handle));
        Ok(link)
    }
}

impl<L: DatagramListener> fmt::Debug for PmtuListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PmtuListener")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_probe_enforces_exact_len_and_zero_padding() {
        let token = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut pkt = encode_probe(token, 1300);
        assert_eq!(pkt.len(), 1300);
        assert_eq!(decode_probe(pkt.payload()), Some((token, 1300)));

        // Non-zero padding byte must be rejected.
        pkt.payload_mut()[500] = 0x01;
        assert_eq!(decode_probe(pkt.payload()), None);

        // Mismatched length must be rejected.
        let pkt2 = encode_probe(token, 1300);
        assert_eq!(decode_probe(&pkt2.payload()[..1200]), None);
    }
}
