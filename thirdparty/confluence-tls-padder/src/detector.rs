//! TLS record header detection, streaming record framing tracker, and padding planner.
//!
//! Pure, runtime-agnostic state machine with zero async I/O. Used by both
//! [`crate::TlsPaddedStream`] (opcode-level `PaddedWriteSink` mode) and
//! [`crate::FramedTlsPadder`] / [`crate::TlsPaddedEndpoint`] (framed fallback mode).

use crate::policy::{PadderConfig, PadderMode, PadderStats, TlsDetectConfig};
use crate::rng::PadRng;

/// Length of a TLS record header in bytes (`content_type:1 | version:2 | length:2`).
pub const TLS_RECORD_HEADER_LEN: usize = 5;

/// Maximum accepted TLS record payload length (`16384` plaintext + `2048` RFC 5246/8446
/// compression/AEAD expansion = `18432` bytes = `0x4800`).
pub const TLS_MAX_RECORD_LEN: usize = 16_384 + 2_048;

/// TLS `ChangeCipherSpec` record content type (`0x14`).
pub const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
/// TLS `Alert` record content type (`0x15`).
pub const TLS_CONTENT_ALERT: u8 = 0x15;
/// TLS `Handshake` record content type (`0x16`).
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
/// TLS `ApplicationData` record content type (`0x17`).
pub const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

/// Major version byte of SSL 3.0 / TLS 1.0–1.3 record headers (`0x03`).
pub const TLS_MAJOR_VERSION: u8 = 0x03;

/// TLS record content types recognized during handshake progression tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsContentType {
    /// `0x14` — ChangeCipherSpec.
    ChangeCipherSpec,
    /// `0x15` — Alert.
    Alert,
    /// `0x16` — Handshake (ClientHello, ServerHello, Certificate, Finished, ...).
    Handshake,
    /// `0x17` — ApplicationData (including TLS 1.3 encrypted handshake & app records).
    ApplicationData,
}

/// Parses a 5-byte TLS record header `[content_type, 0x03, 0x00..=0x04, len_hi, len_lo]`.
///
/// Validates both protocol version (`0x03 0x00..=0x04`) and payload length
/// (`<= TLS_MAX_RECORD_LEN`; non-zero for non-`ApplicationData` records).
#[must_use]
pub fn parse_tls_record_header(buf: &[u8]) -> Option<(TlsContentType, u16)> {
    if buf.len() < TLS_RECORD_HEADER_LEN {
        return None;
    }
    let content_type = match buf[0] {
        TLS_CONTENT_CHANGE_CIPHER_SPEC => TlsContentType::ChangeCipherSpec,
        TLS_CONTENT_ALERT => TlsContentType::Alert,
        TLS_CONTENT_HANDSHAKE => TlsContentType::Handshake,
        TLS_CONTENT_APPLICATION_DATA => TlsContentType::ApplicationData,
        _ => return None,
    };
    if buf[1] != TLS_MAJOR_VERSION || !(0x00..=0x04).contains(&buf[2]) {
        return None;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]);
    let len_usize = usize::from(len);
    if len_usize > TLS_MAX_RECORD_LEN {
        return None;
    }
    if len_usize == 0 && content_type != TlsContentType::ApplicationData {
        return None;
    }
    Some((content_type, len))
}

/// Returns `true` if `buf` begins with a valid 5-byte TLS Handshake record header
/// (`0x16 0x03 0x00..=0x04` with `1 <= record_len <= 18432`).
#[must_use]
pub fn is_tls_handshake_header(buf: &[u8]) -> bool {
    matches!(
        parse_tls_record_header(buf),
        Some((TlsContentType::Handshake, len)) if len > 0
    )
}

/// Returns `true` if `prefix` (of any length `0..`) could still be the prefix of a valid
/// 5-byte TLS Handshake record header.
///
/// Enables immediate zero-buffering rejection of non-TLS 1-byte/2-byte writes (e.g.,
/// interactive ASCII protocols whose first byte is not `0x16`).
#[must_use]
pub fn is_tls_handshake_prefix(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if prefix[0] != TLS_CONTENT_HANDSHAKE {
        return false;
    }
    if prefix.len() >= 2 && prefix[1] != TLS_MAJOR_VERSION {
        return false;
    }
    if prefix.len() >= 3 && !(0x00..=0x04).contains(&prefix[2]) {
        return false;
    }
    if prefix.len() == 4 {
        // Maximum valid length is 0x4800; any high byte > 0x48 can never yield <= 0x4800.
        return prefix[3] <= (TLS_MAX_RECORD_LEN >> 8) as u8;
    }
    if prefix.len() >= TLS_RECORD_HEADER_LEN {
        return is_tls_handshake_header(prefix);
    }
    true
}

/// Current detection and padding phase of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionState {
    /// Padding explicitly disabled (`PadderMode::Disabled`).
    Disabled,
    /// Unconditional `FirstN` padding with `remaining` padded writes left.
    FirstN {
        /// Number of remaining writes to pad before entering passthrough.
        remaining: usize,
    },
    /// Probing opening writes for a TLS Handshake (`0x16 0x03 0x00..=0x04`) header.
    Probing {
        /// Number of completed non-TLS probe writes so far.
        probes_completed: usize,
    },
    /// TLS detected; actively padding handshake (`0x16`) and `ChangeCipherSpec` (`0x14`) records.
    TlsHandshake,
    /// TLS handshake reached `ApplicationData` (`0x17`); padding the first
    /// `post_handshake_app_writes` writes before transitioning permanently to passthrough.
    TlsPostHandshake {
        /// Number of post-handshake `ApplicationData` writes padded so far.
        app_writes_padded: usize,
    },
    /// Permanently in 0-byte raw passthrough mode.
    Passthrough,
}

impl DetectionState {
    /// Returns `true` if the engine is permanently in 0-byte raw passthrough.
    #[must_use]
    pub const fn is_passthrough(self) -> bool {
        matches!(self, Self::Disabled | Self::Passthrough)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordParseState {
    Header {
        buf: [u8; TLS_RECORD_HEADER_LEN],
        filled: usize,
    },
    Body {
        content_type: TlsContentType,
        remaining: usize,
    },
    Desynced,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ObservedRecords {
    pub saw_handshake: bool,
    pub saw_ccs: bool,
    pub saw_app_data: bool,
    pub saw_alert: bool,
    pub desynced: bool,
}

impl ObservedRecords {
    const fn merge(self, other: Self) -> Self {
        Self {
            saw_handshake: self.saw_handshake || other.saw_handshake,
            saw_ccs: self.saw_ccs || other.saw_ccs,
            saw_app_data: self.saw_app_data || other.saw_app_data,
            saw_alert: self.saw_alert || other.saw_alert,
            desynced: self.desynced || other.desynced,
        }
    }
}

fn compute_tls_next_state(
    cfg: &TlsDetectConfig,
    prev_state: DetectionState,
    obs: ObservedRecords,
    next_tls_writes: usize,
) -> DetectionState {
    if next_tls_writes >= cfg.max_padded_writes {
        return DetectionState::Passthrough;
    }

    match prev_state {
        DetectionState::Probing { .. } => {
            if obs.saw_app_data || obs.desynced {
                if cfg.post_handshake_app_writes == 0 {
                    DetectionState::Passthrough
                } else {
                    DetectionState::TlsPostHandshake {
                        app_writes_padded: 0,
                    }
                }
            } else {
                DetectionState::TlsHandshake
            }
        }
        DetectionState::TlsHandshake => {
            if obs.saw_app_data || obs.desynced {
                if obs.saw_handshake {
                    if cfg.post_handshake_app_writes == 0 {
                        DetectionState::Passthrough
                    } else {
                        DetectionState::TlsPostHandshake {
                            app_writes_padded: 0,
                        }
                    }
                } else if cfg.post_handshake_app_writes <= 1 {
                    DetectionState::Passthrough
                } else {
                    DetectionState::TlsPostHandshake {
                        app_writes_padded: 1,
                    }
                }
            } else {
                DetectionState::TlsHandshake
            }
        }
        DetectionState::TlsPostHandshake { app_writes_padded } => {
            let next_app = app_writes_padded + 1;
            if next_app >= cfg.post_handshake_app_writes {
                DetectionState::Passthrough
            } else {
                DetectionState::TlsPostHandshake {
                    app_writes_padded: next_app,
                }
            }
        }
        other => other,
    }
}

/// Streaming TLS record boundary tracker.
///
/// Tracks `5 B` record headers and payload lengths across arbitrary chunk splits so
/// splitting a `3–4 KB` `ServerHello + Certificate` burst into randomized chunks never
/// loses track of which TLS content type is currently in flight.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TlsRecordTracker {
    state: RecordParseState,
}

impl Default for TlsRecordTracker {
    fn default() -> Self {
        Self {
            state: RecordParseState::Header {
                buf: [0u8; TLS_RECORD_HEADER_LEN],
                filled: 0,
            },
        }
    }
}

impl TlsRecordTracker {
    fn record_type(obs: &mut ObservedRecords, ty: TlsContentType) {
        match ty {
            TlsContentType::Handshake => obs.saw_handshake = true,
            TlsContentType::ChangeCipherSpec => obs.saw_ccs = true,
            TlsContentType::ApplicationData => obs.saw_app_data = true,
            TlsContentType::Alert => obs.saw_alert = true,
        }
    }

    fn observe(&mut self, bytes: &[u8]) -> ObservedRecords {
        let mut obs = ObservedRecords::default();
        let mut offset = 0usize;

        while offset < bytes.len() {
            match self.state {
                RecordParseState::Header {
                    mut buf,
                    mut filled,
                } => {
                    let take = (TLS_RECORD_HEADER_LEN - filled).min(bytes.len() - offset);
                    buf[filled..filled + take].copy_from_slice(&bytes[offset..offset + take]);
                    filled += take;
                    offset += take;

                    if filled == TLS_RECORD_HEADER_LEN {
                        if let Some((ty, len)) = parse_tls_record_header(&buf) {
                            Self::record_type(&mut obs, ty);
                            if len > 0 {
                                self.state = RecordParseState::Body {
                                    content_type: ty,
                                    remaining: usize::from(len),
                                };
                            } else {
                                self.state = RecordParseState::Header {
                                    buf: [0u8; TLS_RECORD_HEADER_LEN],
                                    filled: 0,
                                };
                            }
                        } else {
                            self.state = RecordParseState::Desynced;
                            obs.desynced = true;
                            break;
                        }
                    } else {
                        self.state = RecordParseState::Header { buf, filled };
                    }
                }
                RecordParseState::Body {
                    content_type,
                    remaining,
                } => {
                    Self::record_type(&mut obs, content_type);
                    let take = remaining.min(bytes.len() - offset);
                    offset += take;
                    let left = remaining - take;
                    if left == 0 {
                        self.state = RecordParseState::Header {
                            buf: [0u8; TLS_RECORD_HEADER_LEN],
                            filled: 0,
                        };
                    } else {
                        self.state = RecordParseState::Body {
                            content_type,
                            remaining: left,
                        };
                    }
                }
                RecordParseState::Desynced => {
                    obs.desynced = true;
                    break;
                }
            }
        }

        obs
    }
}

/// Cached RNG draw reused if a write returns `Poll::Pending` and is polled again.
#[derive(Debug, Clone, Copy, Default)]
struct PendingDraw {
    /// Optional randomized split chunk cap drawn for a large burst write.
    split_chunk: Option<usize>,
    /// Sampled padding length (None until drawn for this write).
    pad_sample: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CommitAction {
    StayPassthrough,
    EnterPassthrough,
    FirstNAdvance,
    NonTlsProbe {
        exhausted: bool,
    },
    TlsEmit {
        detected_now: bool,
        split_applied: bool,
        next_state: DetectionState,
        next_tracker: TlsRecordTracker,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum WritePlan {
    /// Caller bytes `buf[..take]` match a partial `< 5 B` TLS Handshake header prefix;
    /// buffer them inside the engine's 5-byte probe buffer without writing to the sink yet.
    BufferProbe { take: usize },

    /// Emit `probe_buf[..probe_len]` followed by `buf[..from_buf]` as ONE atomic write
    /// with `pad_len` padding bytes.
    Emit {
        /// Number of bytes to take from the caller's `buf` (in addition to `probe_buf`).
        from_buf: usize,
        /// Padding bytes to attach to this write (guaranteed to satisfy single-write atomicity).
        pad_len: usize,
        /// Whether this emission transitions the engine permanently to 0-byte passthrough.
        end_padding_after: bool,
        /// State transition to apply once the underlying sink accepts `>= 1` byte.
        commit: CommitAction,
    },
}

/// Pure TLS-detecting and padding decision state machine.
#[derive(Debug)]
pub(crate) struct PadderEngine<G: PadRng> {
    mode: PadderMode,
    state: DetectionState,
    rng: G,
    probe_buf: [u8; TLS_RECORD_HEADER_LEN],
    probe_len: usize,
    tls_tracker: TlsRecordTracker,
    tls_writes_processed: usize,
    stats: PadderStats,
    pending_draw: Option<PendingDraw>,
}

impl<G: PadRng> PadderEngine<G> {
    pub(crate) fn new(config: &PadderConfig, rng: G) -> Self {
        let mode = config.mode.sanitized();
        let state = match &mode {
            PadderMode::Disabled => DetectionState::Disabled,
            PadderMode::FirstN { writes: 0, .. } => DetectionState::Passthrough,
            PadderMode::FirstN { writes, .. } => DetectionState::FirstN { remaining: *writes },
            PadderMode::TlsDetect(cfg) if cfg.max_padded_writes == 0 => DetectionState::Passthrough,
            PadderMode::TlsDetect(_) => DetectionState::Probing {
                probes_completed: 0,
            },
        };
        let passthrough = state.is_passthrough();
        Self {
            mode,
            state,
            rng,
            probe_buf: [0u8; TLS_RECORD_HEADER_LEN],
            probe_len: 0,
            tls_tracker: TlsRecordTracker::default(),
            tls_writes_processed: 0,
            stats: PadderStats {
                passthrough,
                ..PadderStats::default()
            },
            pending_draw: None,
        }
    }

    #[inline]
    pub(crate) const fn state(&self) -> DetectionState {
        self.state
    }

    #[inline]
    pub(crate) const fn is_passthrough(&self) -> bool {
        self.state.is_passthrough()
    }

    #[inline]
    pub(crate) const fn stats(&self) -> PadderStats {
        self.stats
    }

    #[inline]
    pub(crate) fn probe_bytes(&self) -> &[u8] {
        &self.probe_buf[..self.probe_len]
    }

    #[inline]
    pub(crate) const fn probe_len(&self) -> usize {
        self.probe_len
    }

    pub(crate) fn fill_pad_bytes(&mut self, dest: &mut [u8]) {
        self.rng.fill_bytes(dest);
    }

    pub(crate) fn record_drained_probe_bytes(&mut self, bytes: &[u8], feed_tls_tracker: bool) {
        self.stats.app_bytes = self.stats.app_bytes.saturating_add(bytes.len() as u64);
        if feed_tls_tracker && !bytes.is_empty() {
            let _ = self.tls_tracker.observe(bytes);
        }
    }

    /// Absorbs `bytes` into the internal 5-byte probe buffer (only valid after `BufferProbe`).
    pub(crate) fn push_probe_bytes(&mut self, bytes: &[u8]) {
        debug_assert!(self.probe_len + bytes.len() < TLS_RECORD_HEADER_LEN);
        let take = bytes
            .len()
            .min(TLS_RECORD_HEADER_LEN.saturating_sub(self.probe_len));
        self.probe_buf[self.probe_len..self.probe_len + take].copy_from_slice(&bytes[..take]);
        self.probe_len += take;
    }

    /// Consumes and returns any buffered `< 5 B` probe bytes when the caller flushes or
    /// shuts down before completing a 5-byte header.
    ///
    /// Returns `(buf, len, end_padding_after)`.
    pub(crate) fn take_probe_for_flush(&mut self) -> ([u8; TLS_RECORD_HEADER_LEN], usize, bool) {
        let buf = self.probe_buf;
        let len = self.probe_len;
        self.probe_len = 0;
        self.pending_draw = None;

        if len == 0 {
            return (buf, 0, self.is_passthrough());
        }

        let end_padding_after = match (&self.mode, self.state) {
            (PadderMode::TlsDetect(cfg), DetectionState::Probing { probes_completed }) => {
                let next = probes_completed + 1;
                self.stats.non_tls_probes += 1;
                if next >= cfg.probe_writes {
                    self.state = DetectionState::Passthrough;
                    self.stats.passthrough = true;
                    true
                } else {
                    self.state = DetectionState::Probing {
                        probes_completed: next,
                    };
                    false
                }
            }
            _ => self.is_passthrough(),
        };

        (buf, len, end_padding_after)
    }

    /// Plans the next write operation for non-empty `buf` without mutating engine state
    /// (except caching an RNG draw so `Poll::Pending` retries stay deterministic).
    ///
    /// When `emit_padding` is `false` (used by `EndpointMode::Native` burst chunk-splitting),
    /// TLS detection and randomized handshake burst splitting still run, while `pad_len` is
    /// forced to `0` without shrinking `chunk_len` to reserve discarded padding space.
    ///
    /// Caller MUST call [`Self::commit_emit`] once the underlying sink accepts bytes.
    pub(crate) fn plan_write(
        &mut self,
        buf: &[u8],
        max_write_size: usize,
        pad_overhead: usize,
        always_reserve_overhead: bool,
        emit_padding: bool,
    ) -> WritePlan {
        self.plan_write_inner(
            buf,
            max_write_size,
            pad_overhead,
            always_reserve_overhead,
            emit_padding,
            true,
        )
    }

    /// Plans the single opening 1.0 RTT confirmation flight (`StagedTlsPadder`).
    ///
    /// Disables artificial chunk splitting (`handshake_split_threshold`) on this single flight so
    /// modern post-quantum TLS 1.3 `ClientHello` records (e.g. `X25519MLKEM768`, ~1.6–1.9 KB)
    /// transmit intact inside `confirm_with_data_padded(seq = 0)` + `e2e::ST_PAD(seq = 1)`
    /// instead of stalling a full extra RTT waiting for `OPEN_OK` to deliver the trailing fragment.
    pub(crate) fn plan_write_staged(
        &mut self,
        buf: &[u8],
        max_write_size: usize,
        pad_overhead: usize,
    ) -> WritePlan {
        self.plan_write_inner(buf, max_write_size, pad_overhead, false, true, false)
    }

    fn plan_write_inner(
        &mut self,
        buf: &[u8],
        max_write_size: usize,
        pad_overhead: usize,
        always_reserve_overhead: bool,
        emit_padding: bool,
        allow_split: bool,
    ) -> WritePlan {
        debug_assert!(!buf.is_empty());
        let max_write = max_write_size.max(1);
        let no_pad_limit = if always_reserve_overhead {
            max_write.saturating_sub(pad_overhead).max(1)
        } else {
            max_write
        };

        match self.state {
            DetectionState::Disabled | DetectionState::Passthrough => {
                let from_buf = buf.len().min(no_pad_limit);
                WritePlan::Emit {
                    from_buf,
                    pad_len: 0,
                    end_padding_after: true,
                    commit: CommitAction::StayPassthrough,
                }
            }
            DetectionState::FirstN { remaining } => {
                let (min_pad, max_pad) = match &self.mode {
                    PadderMode::FirstN {
                        min_pad, max_pad, ..
                    } => (*min_pad, *max_pad),
                    _ => (0, 0),
                };
                let desired_pad = if emit_padding {
                    self.draw_first_n_pad(min_pad, max_pad)
                } else {
                    0
                };
                let (chunk_len, pad_len) =
                    enforce_atomicity(buf.len(), desired_pad, max_write, pad_overhead, 0);
                let chunk_len = if pad_len == 0 {
                    chunk_len.min(no_pad_limit)
                } else {
                    chunk_len
                };
                let end_padding_after = remaining <= 1;
                WritePlan::Emit {
                    from_buf: chunk_len,
                    pad_len,
                    end_padding_after,
                    commit: CommitAction::FirstNAdvance,
                }
            }
            DetectionState::Probing { probes_completed } => {
                let cfg = match &self.mode {
                    PadderMode::TlsDetect(cfg) => cfg.clone(),
                    _ => {
                        return WritePlan::Emit {
                            from_buf: buf.len().min(no_pad_limit),
                            pad_len: 0,
                            end_padding_after: true,
                            commit: CommitAction::StayPassthrough,
                        };
                    }
                };
                self.plan_probing(
                    &cfg,
                    probes_completed,
                    buf,
                    max_write,
                    pad_overhead,
                    no_pad_limit,
                    emit_padding,
                    allow_split,
                )
            }
            DetectionState::TlsHandshake => {
                let cfg = match &self.mode {
                    PadderMode::TlsDetect(cfg) => cfg.clone(),
                    _ => {
                        return WritePlan::Emit {
                            from_buf: buf.len().min(no_pad_limit),
                            pad_len: 0,
                            end_padding_after: true,
                            commit: CommitAction::StayPassthrough,
                        };
                    }
                };
                self.plan_tls_active(
                    &cfg,
                    false,
                    0,
                    buf,
                    max_write,
                    pad_overhead,
                    no_pad_limit,
                    emit_padding,
                )
            }
            DetectionState::TlsPostHandshake { app_writes_padded } => {
                let cfg = match &self.mode {
                    PadderMode::TlsDetect(cfg) => cfg.clone(),
                    _ => {
                        return WritePlan::Emit {
                            from_buf: buf.len().min(no_pad_limit),
                            pad_len: 0,
                            end_padding_after: true,
                            commit: CommitAction::StayPassthrough,
                        };
                    }
                };
                self.plan_tls_active(
                    &cfg,
                    true,
                    app_writes_padded,
                    buf,
                    max_write,
                    pad_overhead,
                    no_pad_limit,
                    emit_padding,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_probing(
        &mut self,
        cfg: &TlsDetectConfig,
        probes_completed: usize,
        buf: &[u8],
        max_write: usize,
        pad_overhead: usize,
        no_pad_limit: usize,
        emit_padding: bool,
        allow_split: bool,
    ) -> WritePlan {
        let total_avail = self.probe_len + buf.len();
        let check_len = total_avail.min(TLS_RECORD_HEADER_LEN);
        let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
        hdr[..self.probe_len].copy_from_slice(&self.probe_buf[..self.probe_len]);
        let from_buf_for_hdr = check_len - self.probe_len;
        hdr[self.probe_len..check_len].copy_from_slice(&buf[..from_buf_for_hdr]);

        if !is_tls_handshake_prefix(&hdr[..check_len]) {
            // Definitively NOT a TLS Handshake record.
            let exhausted = probes_completed + 1 >= cfg.probe_writes;
            let total_emit = total_avail.min(no_pad_limit);
            let from_buf = total_emit.saturating_sub(self.probe_len);
            return WritePlan::Emit {
                from_buf,
                pad_len: 0,
                end_padding_after: exhausted,
                commit: CommitAction::NonTlsProbe { exhausted },
            };
        }

        if check_len < TLS_RECORD_HEADER_LEN {
            // Prefix matches TLS so far, but fewer than 5 bytes accumulated.
            return WritePlan::BufferProbe { take: buf.len() };
        }

        // Valid 5-byte TLS Handshake header detected!
        let (desired_chunk, split_applied) = if allow_split {
            self.choose_tls_chunk_len(cfg, total_avail)
        } else {
            (total_avail, false)
        };
        let desired_pad = if emit_padding {
            self.choose_handshake_pad(cfg, desired_chunk)
        } else {
            0
        };
        let (total_chunk, pad_len) =
            enforce_atomicity(desired_chunk, desired_pad, max_write, pad_overhead, self.probe_len);
        let total_chunk = if pad_len == 0 {
            total_chunk.min(no_pad_limit)
        } else {
            total_chunk
        };
        let from_buf = total_chunk.saturating_sub(self.probe_len);

        // Track TLS record progression on the exact emitted bytes.
        let mut next_tracker = TlsRecordTracker::default();
        let probe_take = total_chunk.min(self.probe_len);
        let obs_probe = next_tracker.observe(&self.probe_buf[..probe_take]);
        let obs_buf = next_tracker.observe(&buf[..from_buf]);
        let combined_obs = obs_probe.merge(obs_buf);

        let next_state = compute_tls_next_state(
            cfg,
            self.state,
            combined_obs,
            self.tls_writes_processed + 1,
        );
        let end_padding_after = next_state.is_passthrough();

        WritePlan::Emit {
            from_buf,
            pad_len,
            end_padding_after,
            commit: CommitAction::TlsEmit {
                detected_now: true,
                split_applied: split_applied && total_chunk < total_avail,
                next_state,
                next_tracker,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_tls_active(
        &mut self,
        cfg: &TlsDetectConfig,
        in_post_handshake: bool,
        _app_writes_padded: usize,
        buf: &[u8],
        max_write: usize,
        pad_overhead: usize,
        no_pad_limit: usize,
        emit_padding: bool,
    ) -> WritePlan {
        // Check if `post_handshake_app_writes == 0` when entering AppData.
        if !in_post_handshake && cfg.post_handshake_app_writes == 0 {
            let mut peek_tracker = self.tls_tracker;
            let peek_obs = peek_tracker.observe(&buf[..buf.len().min(TLS_RECORD_HEADER_LEN)]);
            if (peek_obs.saw_app_data || peek_obs.desynced)
                && !peek_obs.saw_handshake
                && !peek_obs.saw_ccs
            {
                let from_buf = buf.len().min(no_pad_limit);
                return WritePlan::Emit {
                    from_buf,
                    pad_len: 0,
                    end_padding_after: true,
                    commit: CommitAction::EnterPassthrough,
                };
            }
        }

        // Split oversized bursts during handshake OR early post-handshake (TLS 1.3 encrypted cert).
        let (desired_chunk, split_applied) = self.choose_tls_chunk_len(cfg, buf.len());

        // Peek TLS record types for the candidate chunk.
        let mut next_tracker = self.tls_tracker;
        let obs = next_tracker.observe(&buf[..desired_chunk]);
        let is_handshake_like = !in_post_handshake && !obs.saw_app_data && !obs.desynced;

        let desired_pad = if !emit_padding {
            0
        } else if is_handshake_like {
            self.choose_handshake_pad(cfg, desired_chunk)
        } else {
            self.choose_app_pad(cfg)
        };

        let (chunk_len, pad_len) =
            enforce_atomicity(desired_chunk, desired_pad, max_write, pad_overhead, 0);
        let chunk_len = if pad_len == 0 {
            chunk_len.min(no_pad_limit)
        } else {
            chunk_len
        };

        // Recompute exact tracker progression for the final `chunk_len`.
        let mut final_tracker = self.tls_tracker;
        let final_obs = final_tracker.observe(&buf[..chunk_len]);

        let next_state = compute_tls_next_state(
            cfg,
            self.state,
            final_obs,
            self.tls_writes_processed + 1,
        );
        let end_padding_after = next_state.is_passthrough();

        WritePlan::Emit {
            from_buf: chunk_len,
            pad_len,
            end_padding_after,
            commit: CommitAction::TlsEmit {
                detected_now: false,
                split_applied: split_applied && chunk_len < buf.len(),
                next_state,
                next_tracker: final_tracker,
            },
        }
    }

    /// Commits a previously planned emission once the underlying sink accepted `written_app_bytes`
    /// (which includes any `probe_len` prefix bytes that were transmitted).
    pub(crate) fn commit_emit(
        &mut self,
        written_app_bytes: usize,
        pad_len: usize,
        action: CommitAction,
        actual_emitted_slice: Option<&[u8]>,
    ) {
        self.pending_draw = None;
        self.stats.app_bytes = self.stats.app_bytes.saturating_add(written_app_bytes as u64);
        if pad_len > 0 {
            self.stats.padded_writes += 1;
            self.stats.pad_bytes = self.stats.pad_bytes.saturating_add(pad_len as u64);
        }

        match action {
            CommitAction::StayPassthrough => {
                self.stats.passthrough = true;
            }
            CommitAction::EnterPassthrough => {
                self.probe_len = 0;
                self.state = DetectionState::Passthrough;
                self.stats.passthrough = true;
            }
            CommitAction::FirstNAdvance => {
                if let DetectionState::FirstN { remaining } = self.state {
                    let next = remaining.saturating_sub(1);
                    if next == 0 {
                        self.state = DetectionState::Passthrough;
                        self.stats.passthrough = true;
                    } else {
                        self.state = DetectionState::FirstN { remaining: next };
                    }
                }
            }
            CommitAction::NonTlsProbe { exhausted } => {
                self.probe_len = 0;
                self.stats.non_tls_probes += 1;
                if exhausted {
                    self.state = DetectionState::Passthrough;
                    self.stats.passthrough = true;
                } else if let DetectionState::Probing { probes_completed } = self.state {
                    self.state = DetectionState::Probing {
                        probes_completed: probes_completed + 1,
                    };
                }
            }
            CommitAction::TlsEmit {
                detected_now,
                split_applied,
                next_state,
                next_tracker,
            } => {
                let prev_state = self.state;
                self.probe_len = 0;
                self.tls_writes_processed += 1;
                if detected_now {
                    self.stats.tls_detected = true;
                }
                if split_applied {
                    self.stats.burst_splits += 1;
                }
                // If the underlying sink performed a partial write smaller than planned,
                // advance BOTH `tls_tracker` AND `state` strictly over the bytes actually written!
                let resolved_state = if let Some(partial_slice) = actual_emitted_slice {
                    let mut partial_tracker = if detected_now {
                        TlsRecordTracker::default()
                    } else {
                        self.tls_tracker
                    };
                    let partial_obs = partial_tracker.observe(partial_slice);
                    self.tls_tracker = partial_tracker;
                    match &self.mode {
                        PadderMode::TlsDetect(cfg) => compute_tls_next_state(
                            cfg,
                            prev_state,
                            partial_obs,
                            self.tls_writes_processed,
                        ),
                        _ => next_state,
                    }
                } else {
                    self.tls_tracker = next_tracker;
                    next_state
                };
                self.state = resolved_state;
                self.stats.passthrough = resolved_state.is_passthrough();
            }
        }
    }

    fn draw_first_n_pad(&mut self, min_pad: usize, max_pad: usize) -> usize {
        if let Some(PendingDraw {
            pad_sample: Some(s),
            ..
        }) = self.pending_draw
        {
            return s.clamp(min_pad, max_pad);
        }
        let sample = self.rng.gen_range_inclusive(min_pad, max_pad);
        let draw = self.pending_draw.get_or_insert_with(PendingDraw::default);
        draw.pad_sample = Some(sample);
        sample
    }

    fn choose_tls_chunk_len(&mut self, cfg: &TlsDetectConfig, avail: usize) -> (usize, bool) {
        if avail <= cfg.handshake_split_threshold {
            return (avail, false);
        }
        let split_chunk = if let Some(PendingDraw {
            split_chunk: Some(c),
            ..
        }) = self.pending_draw
        {
            c
        } else {
            let c = self
                .rng
                .gen_range_inclusive(cfg.handshake_chunk_min, cfg.handshake_chunk_max);
            let draw = self.pending_draw.get_or_insert_with(PendingDraw::default);
            draw.split_chunk = Some(c);
            c
        };
        (split_chunk.min(avail).max(1), true)
    }

    fn choose_handshake_pad(&mut self, cfg: &TlsDetectConfig, chunk_len: usize) -> usize {
        let low = cfg
            .handshake_target_min
            .saturating_sub(chunk_len)
            .clamp(cfg.min_pad, cfg.max_pad);
        let raw_high = if chunk_len < cfg.handshake_target_max {
            cfg.handshake_target_max
                .saturating_sub(chunk_len)
                .max(cfg.min_pad)
        } else {
            cfg.min_pad.saturating_add(256)
        };
        let high = raw_high.clamp(low, cfg.max_pad);

        if let Some(PendingDraw {
            pad_sample: Some(s),
            ..
        }) = self.pending_draw
        {
            if s >= low && s <= high {
                return s;
            }
        }
        let sample = self.rng.gen_range_inclusive(low, high);
        let draw = self.pending_draw.get_or_insert_with(PendingDraw::default);
        draw.pad_sample = Some(sample);
        sample
    }

    fn choose_app_pad(&mut self, cfg: &TlsDetectConfig) -> usize {
        if let Some(PendingDraw {
            pad_sample: Some(s),
            ..
        }) = self.pending_draw
        {
            if s >= cfg.min_pad && s <= cfg.max_pad {
                return s;
            }
        }
        let sample = self.rng.gen_range_inclusive(cfg.min_pad, cfg.max_pad);
        let draw = self.pending_draw.get_or_insert_with(PendingDraw::default);
        draw.pad_sample = Some(sample);
        sample
    }
}

/// Enforces the **Single-Write Atomicity Invariant**:
///
/// - Always returns `(chunk_len, pad_len)` with `1 <= chunk_len <= desired_chunk`.
/// - Whenever `pad_len > 0`, guarantees `chunk_len + pad_len + pad_overhead <= max_write_size`
///   (and therefore `chunk_len + pad_len <= max_write_size`).
/// - Whenever `min_chunk_floor > 0` (buffered probe bytes + at least 1 byte of new input),
///   avoids squeezing `chunk_len` below `min_chunk_floor + 1` by degrading `pad_len` to `0`
///   on extreme tiny-MTU links.
#[must_use]
pub(crate) fn enforce_atomicity(
    desired_chunk: usize,
    desired_pad: usize,
    max_write_size: usize,
    pad_overhead: usize,
    probe_len: usize,
) -> (usize, usize) {
    let max_write = max_write_size.max(1);
    let desired_chunk = desired_chunk.max(1);

    if desired_pad == 0 {
        return (desired_chunk.min(max_write), 0);
    }

    let budget = max_write.saturating_sub(pad_overhead);
    let min_useful_chunk = if probe_len > 0 && max_write > probe_len {
        probe_len + 1
    } else {
        1
    };

    // Need room for at least `min_useful_chunk` data bytes AND 1 padding byte inside `budget`.
    if budget < min_useful_chunk.saturating_add(1) {
        return (desired_chunk.min(max_write), 0);
    }

    if desired_chunk < budget {
        let max_pad = budget - desired_chunk;
        let pad_len = desired_pad.min(max_pad);
        (desired_chunk, pad_len)
    } else {
        // Large write exceeding `budget`: reserve up to half the budget (keeping at least
        // `min_useful_chunk` data bytes) so padding is never starved to 0 on big buffers.
        let max_pad_share = (budget / 2)
            .max(1)
            .min(budget.saturating_sub(min_useful_chunk));
        let pad_len = desired_pad.min(max_pad_share);
        let chunk_len = desired_chunk.min(budget - pad_len).max(1);
        (chunk_len, pad_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededPadRng;
    use confluence_core::constants::{ST_MAX_BODY, ST_OVERHEAD};

    fn make_tls_record(content_type: u8, minor: u8, payload_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload_len);
        out.push(content_type);
        out.push(0x03);
        out.push(minor);
        out.extend_from_slice(&(payload_len as u16).to_be_bytes());
        out.resize(5 + payload_len, 0xAB);
        out
    }

    #[test]
    fn tls_header_and_prefix_validation() {
        // TLS 1.0..1.3 + SSL 3.0 Handshake headers
        for minor in 0x00..=0x04 {
            let rec = make_tls_record(0x16, minor, 200);
            assert!(is_tls_handshake_header(&rec));
            for len in 0..=5 {
                assert!(is_tls_handshake_prefix(&rec[..len]));
            }
        }

        // Invalid minor version
        assert!(!is_tls_handshake_header(&[0x16, 0x03, 0x05, 0x00, 0x40]));
        assert!(!is_tls_handshake_prefix(&[0x16, 0x03, 0x05]));

        // Zero-length handshake is invalid
        assert!(!is_tls_handshake_header(&[0x16, 0x03, 0x03, 0x00, 0x00]));

        // Oversized record length (> 16384 + 2048 = 18432 = 0x4800)
        assert!(is_tls_handshake_header(&[0x16, 0x03, 0x03, 0x48, 0x00]));
        assert!(!is_tls_handshake_header(&[0x16, 0x03, 0x03, 0x48, 0x01]));
        assert!(!is_tls_handshake_prefix(&[0x16, 0x03, 0x03, 0x49]));

        // Non-TLS immediate rejection on byte 0
        assert!(!is_tls_handshake_prefix(b"G"));
        assert!(!is_tls_handshake_prefix(b"SSH-2.0-"));
        assert!(!is_tls_handshake_header(&[0x17, 0x03, 0x03, 0x00, 0x10]));
    }

    #[test]
    fn atomicity_invariant_holds_for_extreme_sizes() {
        for max_w in [1, 2, 5, 19, 20, 21, 22, 50, 500, 1400, ST_MAX_BODY] {
            for overhead in [0, 5, ST_OVERHEAD] {
                for desired_chunk in [1, 3, 10, 500, 4096, 65_535] {
                    for desired_pad in [0, 1, 64, 800, 2000] {
                        for probe_len in [0, 1, 2, 4] {
                            if desired_chunk <= probe_len {
                                continue;
                            }
                            let (c, p) = enforce_atomicity(
                                desired_chunk,
                                desired_pad,
                                max_w,
                                overhead,
                                probe_len,
                            );
                            assert!(c >= 1 && c <= desired_chunk);
                            if p > 0 {
                                assert!(
                                    c + p + overhead <= max_w,
                                    "violated: c={c} p={p} overhead={overhead} max_w={max_w}"
                                );
                                assert!(c + p <= max_w);
                            } else {
                                assert!(c <= max_w);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tls12_and_tls13_client_progression_terminates_in_passthrough() {
        let mut engine = PadderEngine::new(&PadderConfig::tls_detect(), SeededPadRng::new(7));

        // 1. ClientHello (300 B) -> padded into 900..=1400 target band
        let ch = make_tls_record(0x16, 0x01, 295);
        match engine.plan_write(&ch, ST_MAX_BODY, ST_OVERHEAD, false, true) {
            WritePlan::Emit {
                from_buf,
                pad_len,
                end_padding_after,
                commit,
            } => {
                assert_eq!(from_buf, 300);
                assert!((900..=1400).contains(&(from_buf + pad_len)));
                assert!(!end_padding_after);
                engine.commit_emit(from_buf, pad_len, commit, None);
            }
            WritePlan::BufferProbe { .. } => panic!("expected immediate Emit"),
        }
        assert!(engine.stats().tls_detected);
        assert_eq!(engine.state(), DetectionState::TlsHandshake);

        // 2. CCS (0x14) -> still handshake phase, padded
        let ccs = make_tls_record(0x14, 0x03, 1);
        let WritePlan::Emit {
            from_buf,
            pad_len,
            end_padding_after,
            commit,
        } = engine.plan_write(&ccs, ST_MAX_BODY, ST_OVERHEAD, false, true)
        else {
            panic!("expected Emit");
        };
        assert_eq!(from_buf, 6);
        assert!(pad_len >= 64);
        assert!(!end_padding_after);
        engine.commit_emit(from_buf, pad_len, commit, None);
        assert_eq!(engine.state(), DetectionState::TlsHandshake);

        // 3..5. Three post-handshake AppData (0x17) writes -> 3rd triggers Passthrough
        let app = make_tls_record(0x17, 0x03, 200);
        for i in 1..=3 {
            let WritePlan::Emit {
                from_buf,
                pad_len,
                end_padding_after,
                commit,
            } = engine.plan_write(&app, ST_MAX_BODY, ST_OVERHEAD, false, true)
            else {
                panic!("expected Emit");
            };
            assert_eq!(from_buf, 205);
            assert!(pad_len >= 64);
            assert_eq!(end_padding_after, i == 3);
            engine.commit_emit(from_buf, pad_len, commit, None);
        }
        assert!(engine.is_passthrough());

        // 6. Steady-state AppData -> pad_len == 0
        let WritePlan::Emit { pad_len, .. } =
            engine.plan_write(&app, ST_MAX_BODY, ST_OVERHEAD, false, true)
        else {
            panic!("expected Emit");
        };
        assert_eq!(pad_len, 0);
    }

    #[test]
    fn large_server_certificate_burst_splits_and_flattens() {
        let mut engine = PadderEngine::new(&PadderConfig::tls_detect(), SeededPadRng::new(99));

        // 3.8 KB ServerHello + Certificate
        let mut burst = make_tls_record(0x16, 0x03, 120);
        burst.extend_from_slice(&make_tls_record(0x16, 0x03, 3600));

        let mut offset = 0usize;
        let mut chunks = Vec::new();
        while offset < burst.len() {
            let WritePlan::Emit {
                from_buf,
                pad_len,
                commit,
                ..
            } = engine.plan_write(&burst[offset..], ST_MAX_BODY, ST_OVERHEAD, false, true)
            else {
                panic!("expected Emit");
            };
            assert!(from_buf > 0);
            assert!(pad_len >= 64);
            chunks.push((from_buf, pad_len));
            engine.commit_emit(from_buf, pad_len, commit, None);
            offset += from_buf;
        }
        assert!(chunks.len() >= 4, "expected burst split into >= 4 chunks: {chunks:?}");
        assert!(engine.stats().burst_splits >= 3);
        assert_eq!(engine.state(), DetectionState::TlsHandshake);
    }
}
