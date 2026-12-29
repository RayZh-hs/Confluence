//! Comprehensive integration test suite for `confluence-tls-padder`.
//!
//! Tests use deterministic seeded RNGs (`SeededPadRng`, `SeededPadRngFactory`) and
//! Confluence Core's `TestRuntime` (zero real sleeps, zero OS sockets, zero `__conformance`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, DatagramAction, Lease, SessionAuth, StreamAction,
    TrafficGate,
};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, IntoStreamHalves, StreamCarrier, StreamRead, StreamReadExt,
    StreamWrite, StreamWriteExt,
};
use confluence_core::constants::{ST_HOP_HEADER, ST_MAX_BODY, ST_OVERHEAD};
use confluence_core::handler::StreamEndpointHandler;
use confluence_core::path::ExplicitPath;
use confluence_core::runtime::BoxFuture;
use confluence_core::testing::{
    MemoryStreamCarrier, MemoryStreamPair, MemoryStreamRead, MemoryStreamWrite, TestRuntime,
    memory_stream_channel,
};
use confluence_core::{CoreError, Direction, Node, PublicKey, ScopeInstance, ScopeKeypair};

#[cfg(feature = "tokio")]
use confluence_tls_padder::{core_error_from_io, core_error_to_io};
use confluence_tls_padder::{
    DetectionState, EndpointMode, FLAG_DATA, FLAG_END_PADDING, FRAMED_HEADER_LEN,
    FramedTlsPadder, FramedTlsRead, FramedTlsWrite, PaddedWriteSink, PaddedWriteSinkExt,
    PadderConfig, PadderMode, SeededPadRng, SeededPadRngFactory, StagedTlsPadder, TlsDetectConfig,
    TlsPaddedEndpoint, TlsPaddedRead, TlsPaddedStream, TlsPaddedWrite,
};

// ---------------------------------------------------------------------------
// Realistic Synthetic TLS Record Builders
// ---------------------------------------------------------------------------

/// Builds a realistic TLS record `[content_type, 0x03, minor, len_hi, len_lo, payload...]`.
fn tls_record(content_type: u8, minor: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.push(0x03);
    out.push(minor);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Builds a realistic TLS 1.2 ClientHello (`0x16 0x03 0x01`, handshake type `0x01`).
fn tls12_client_hello(body_len: usize) -> Vec<u8> {
    let mut hs = vec![0x01, 0x00, 0x00, 0x00]; // HandshakeType::ClientHello + 24-bit len
    let hs_body_len = body_len.saturating_sub(4).max(38);
    hs[1] = ((hs_body_len >> 16) & 0xFF) as u8;
    hs[2] = ((hs_body_len >> 8) & 0xFF) as u8;
    hs[3] = (hs_body_len & 0xFF) as u8;
    hs.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
    for i in 0..(hs_body_len - 2) {
        hs.push((i.wrapping_mul(31) ^ 0x5A) as u8);
    }
    tls_record(0x16, 0x01, &hs)
}

/// Builds a realistic TLS 1.3 ClientHello (`0x16 0x03 0x03` legacy record version).
fn tls13_client_hello(body_len: usize) -> Vec<u8> {
    let mut hs = vec![0x01, 0x00, 0x00, 0x00];
    let hs_body_len = body_len.saturating_sub(4).max(64);
    hs[1] = ((hs_body_len >> 16) & 0xFF) as u8;
    hs[2] = ((hs_body_len >> 8) & 0xFF) as u8;
    hs[3] = (hs_body_len & 0xFF) as u8;
    hs.extend_from_slice(&[0x03, 0x03]);
    for i in 0..(hs_body_len - 2) {
        hs.push((i.wrapping_mul(17) ^ 0xA5) as u8);
    }
    tls_record(0x16, 0x03, &hs)
}

/// Builds a realistic TLS 1.2 ServerHello + multi-KB Certificate + ServerKeyExchange burst.
fn tls12_server_hello_and_cert(cert_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    // ServerHello (0x02)
    let mut sh = vec![0x02, 0x00, 0x00, 0x46, 0x03, 0x03];
    sh.resize(74, 0x22);
    out.extend_from_slice(&tls_record(0x16, 0x03, &sh));
    // Certificate (0x0b)
    let mut cert = vec![0x0b, 0x00, 0x00, 0x00];
    let mut body = Vec::with_capacity(cert_bytes);
    for i in 0..cert_bytes {
        body.push((i.wrapping_mul(73) ^ 0x3C) as u8);
    }
    cert[1] = ((body.len() >> 16) & 0xFF) as u8;
    cert[2] = ((body.len() >> 8) & 0xFF) as u8;
    cert[3] = (body.len() & 0xFF) as u8;
    cert.extend_from_slice(&body);
    out.extend_from_slice(&tls_record(0x16, 0x03, &cert));
    // ServerHelloDone (0x0e)
    out.extend_from_slice(&tls_record(0x16, 0x03, &[0x0e, 0x00, 0x00, 0x00]));
    out
}

/// Builds a realistic TLS 1.3 coalesced ServerHello + dummy CCS + encrypted Cert/Finished (0x17).
fn tls13_server_flight(enc_cert_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut sh = vec![0x02, 0x00, 0x00, 0x76, 0x03, 0x03];
    sh.resize(122, 0x33);
    out.extend_from_slice(&tls_record(0x16, 0x03, &sh));
    out.extend_from_slice(&tls_record(0x14, 0x03, &[0x01]));
    let enc_cert: Vec<u8> = (0..enc_cert_bytes).map(|i| (i * 13 + 7) as u8).collect();
    out.extend_from_slice(&tls_record(0x17, 0x03, &enc_cert));
    out
}

fn tls_ccs() -> Vec<u8> {
    tls_record(0x14, 0x03, &[0x01])
}

fn tls_app_data(len: usize, tag: u8) -> Vec<u8> {
    let payload: Vec<u8> = (0..len).map(|i| tag.wrapping_add(i as u8)).collect();
    tls_record(0x17, 0x03, &payload)
}

// ---------------------------------------------------------------------------
// Recording & Fault-Injecting Mock PaddedWriteSink
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedWrite {
    data: Vec<u8>,
    pad_len: usize,
}

#[derive(Debug, Default)]
struct SinkLog {
    writes: Vec<RecordedWrite>,
    flushes: usize,
    shutdowns: usize,
}

impl SinkLog {
    fn all_data(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for w in &self.writes {
            out.extend_from_slice(&w.data);
        }
        out
    }
}

/// Mock `PaddedWriteSink` verifying the Single-Write Atomicity Invariant on every write,
/// optionally injecting `Poll::Pending`, partial writes, and forwarding raw bytes to a
/// downstream `StreamWrite` if present.
struct RecordingSink {
    max_write_size: usize,
    pad_overhead: usize,
    log: Arc<Mutex<SinkLog>>,
    /// Optional cap on how many bytes each `poll_write_padded` call accepts (simulating partial writes).
    partial_limit: Option<usize>,
    /// Number of `Poll::Pending` responses to inject before each ready write (auto-waking immediately).
    pending_before_write: usize,
    pending_countdown: usize,
    /// Optional downstream writer receiving the raw data bytes (ignoring `pad_len`, simulating Core `e2e::ST_PAD` strip).
    forward: Option<Box<dyn StreamWrite>>,
}

impl RecordingSink {
    fn new(max_write_size: usize) -> (Self, Arc<Mutex<SinkLog>>) {
        let log = Arc::new(Mutex::new(SinkLog::default()));
        let sink = Self {
            max_write_size,
            pad_overhead: ST_OVERHEAD,
            log: Arc::clone(&log),
            partial_limit: None,
            pending_before_write: 0,
            pending_countdown: 0,
            forward: None,
        };
        (sink, log)
    }

    fn with_pad_overhead(mut self, overhead: usize) -> Self {
        self.pad_overhead = overhead;
        self
    }

    fn with_partial_limit(mut self, limit: usize) -> Self {
        self.partial_limit = Some(limit);
        self
    }

    fn with_pending_per_write(mut self, n: usize) -> Self {
        self.pending_before_write = n;
        self.pending_countdown = n;
        self
    }

    fn with_forward(mut self, writer: Box<dyn StreamWrite>) -> Self {
        self.forward = Some(writer);
        self
    }
}

impl PaddedWriteSink for RecordingSink {
    fn max_write_size(&self) -> usize {
        self.max_write_size
    }

    fn pad_overhead(&self) -> usize {
        self.pad_overhead
    }

    fn poll_write_padded(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        // Strictly enforce the Single-Write Atomicity Invariant on every write!
        if pad_len > 0 {
            assert!(
                data.len() + pad_len + self.pad_overhead <= self.max_write_size,
                "atomicity violated: data={} + pad={} + overhead={} > max={}",
                data.len(),
                pad_len,
                self.pad_overhead,
                self.max_write_size
            );
            assert!(data.len() + pad_len <= self.max_write_size);
        } else {
            assert!(
                data.len() <= self.max_write_size,
                "unpadded write exceeded max_write_size: {} > {}",
                data.len(),
                self.max_write_size
            );
        }

        if self.pending_countdown > 0 {
            self.pending_countdown -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_countdown = self.pending_before_write;

        let accept = self
            .partial_limit
            .map_or(data.len(), |lim| data.len().min(lim));

        if let Some(fwd) = self.forward.as_mut() {
            match Pin::new(fwd).poll_write(cx, &data[..accept]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => {
                    self.log.lock().unwrap().writes.push(RecordedWrite {
                        data: data[..n].to_vec(),
                        pad_len,
                    });
                    return Poll::Ready(Ok(n));
                }
            }
        }

        self.log.lock().unwrap().writes.push(RecordedWrite {
            data: data[..accept].to_vec(),
            pad_len,
        });
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Some(fwd) = self.forward.as_mut() {
            match Pin::new(fwd).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        self.log.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        if let Some(fwd) = self.forward.as_mut() {
            match Pin::new(fwd).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        self.log.lock().unwrap().shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

struct AllowAllAuthorizer;
impl Authorizer for AllowAllAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
    }
}

// ---------------------------------------------------------------------------
// 1. Static Send + Unpin Trait Proofs (Zero Shared Mutexes)
// ---------------------------------------------------------------------------

#[test]
fn stream_and_halves_are_send_unpin_static() {
    fn assert_send_unpin<T: Send + Unpin + 'static>() {}

    assert_send_unpin::<TlsPaddedRead<Box<dyn StreamRead>>>();
    assert_send_unpin::<TlsPaddedWrite<RecordingSink, SeededPadRng>>();
    assert_send_unpin::<TlsPaddedStream<Box<dyn StreamRead>, RecordingSink, SeededPadRng>>();
    assert_send_unpin::<FramedTlsRead<Box<dyn StreamRead>>>();
    assert_send_unpin::<FramedTlsWrite<Box<dyn StreamWrite>, SeededPadRng>>();
    assert_send_unpin::<FramedTlsPadder<Box<dyn StreamRead>, Box<dyn StreamWrite>, SeededPadRng>>();
}

// ---------------------------------------------------------------------------
// 2. TLS 1.2 & TLS 1.3 ClientHello Detection, Handshake Progression, & Steady-State 0B Passthrough
// ---------------------------------------------------------------------------

#[test]
fn tls12_and_tls13_client_hello_padding_and_passthrough() {
    let tr = TestRuntime::new();

    for (label, client_hello) in [
        ("TLS 1.2 (0x16 0x03 0x01)", tls12_client_hello(280)),
        ("TLS 1.3 (0x16 0x03 0x03)", tls13_client_hello(512)),
    ] {
        let (sink, log) = RecordingSink::new(ST_MAX_BODY);
        let mut writer =
            TlsPaddedWrite::with_rng(sink, PadderConfig::tls_detect(), SeededPadRng::new(1337));

        let ccs = tls_ccs();
        let app1 = tls_app_data(120, 0x10);
        let app2 = tls_app_data(220, 0x20);
        let app3 = tls_app_data(320, 0x30);
        let app4 = tls_app_data(4096, 0x40);
        let app5 = tls_app_data(8192, 0x50);

        let mut expected = Vec::new();
        for part in [&client_hello, &ccs, &app1, &app2, &app3, &app4, &app5] {
            expected.extend_from_slice(part);
        }

        let res = tr.spawner.try_block_on(async {
            writer.write_all(&client_hello).await?;
            assert!(writer.stats().tls_detected, "{label}: expected TLS detected");
            assert_eq!(writer.state(), DetectionState::TlsHandshake);

            writer.write_all(&ccs).await?;
            assert_eq!(writer.state(), DetectionState::TlsHandshake);

            writer.write_all(&app1).await?;
            assert_eq!(
                writer.state(),
                DetectionState::TlsPostHandshake {
                    app_writes_padded: 1
                }
            );
            writer.write_all(&app2).await?;
            assert_eq!(
                writer.state(),
                DetectionState::TlsPostHandshake {
                    app_writes_padded: 2
                }
            );
            writer.write_all(&app3).await?;
            assert!(
                writer.is_passthrough(),
                "{label}: expected passthrough after 3 post-handshake app writes"
            );

            // Steady-state writes MUST carry pad_len == 0!
            writer.write_all(&app4).await?;
            writer.write_all(&app5).await?;
            writer.flush().await?;
            writer.shutdown().await?;
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));

        let guard = log.lock().unwrap();
        assert_eq!(guard.all_data(), expected);
        assert_eq!(guard.writes.len(), 7);

        // ClientHello padded into 900..=1400 range!
        let ch_total = guard.writes[0].data.len() + guard.writes[0].pad_len;
        assert!(
            (900..=1400).contains(&ch_total),
            "{label}: ClientHello total {ch_total} outside 900..=1400"
        );
        // CCS + first 3 AppData writes all padded >= min_pad (64)
        for idx in 1..=4 {
            assert!(
                guard.writes[idx].pad_len >= 64,
                "{label}: write {idx} pad_len={}",
                guard.writes[idx].pad_len
            );
        }
        // Steady-state writes 5 & 6 MUST have pad_len == 0!
        assert_eq!(guard.writes[5].pad_len, 0, "{label}: steady-state must be 0 B pad");
        assert_eq!(guard.writes[6].pad_len, 0, "{label}: steady-state must be 0 B pad");
        assert_eq!(guard.flushes, 1);
        assert_eq!(guard.shutdowns, 1);

        let stats = writer.stats();
        assert!(stats.tls_detected);
        assert!(stats.passthrough);
        assert_eq!(stats.padded_writes, 5);
        assert_eq!(stats.app_bytes, expected.len() as u64);
        assert!(stats.pad_bytes > 0);
    }
}

// ---------------------------------------------------------------------------
// 3. ServerHello + Multi-KB Certificate Chunk Splitting & Padding (TLS 1.2 & TLS 1.3)
// ---------------------------------------------------------------------------

#[test]
fn server_hello_and_certificate_burst_splits_and_caps_at_max_padded_writes() {
    let tr = TestRuntime::new();

    // TLS 1.2: 3.8 KB ServerHello + Cert + ServerHelloDone
    let burst12 = tls12_server_hello_and_cert(3600);
    let (sink, log) = RecordingSink::new(ST_MAX_BODY);
    let mut writer =
        TlsPaddedWrite::with_rng(sink, PadderConfig::tls_detect(), SeededPadRng::new(2026));

    let steady = tls_app_data(2000, 0xEE);
    tr.spawner
        .try_block_on(async {
            writer.write_all(&burst12).await.unwrap();
            // Send 6 more AppData writes so safety cap (max_padded_writes = 8) triggers cleanly.
            for _ in 0..6 {
                writer.write_all(&steady).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert!(writer.stats().tls_detected);
    assert!(writer.stats().burst_splits >= 3);
    assert!(writer.stats().padded_writes <= 8);
    assert!(writer.is_passthrough());
    // Every burst chunk from the 3.8 KB cert must be smaller than the full burst and padded.
    assert!(guard.writes[0].data.len() <= 1100);
    assert!(guard.writes[0].pad_len >= 64);
    // Final steady-state writes must have pad_len == 0.
    assert_eq!(guard.writes.last().unwrap().pad_len, 0);

    // TLS 1.3: Coalesced ServerHello (0x16) + CCS (0x14) + 3.5 KB Encrypted Cert (0x17)
    let burst13 = tls13_server_flight(3500);
    let (sink13, log13) = RecordingSink::new(ST_MAX_BODY);
    let mut writer13 =
        TlsPaddedWrite::with_rng(sink13, PadderConfig::tls_detect(), SeededPadRng::new(77));

    tr.spawner
        .try_block_on(async {
            writer13.write_all(&burst13).await.unwrap();
            writer13.write_all(&steady).await.unwrap();
            writer13.write_all(&steady).await.unwrap();
            writer13.shutdown().await.unwrap();
        })
        .unwrap();

    let guard13 = log13.lock().unwrap();
    assert!(writer13.stats().tls_detected);
    assert!(writer13.stats().burst_splits >= 3);
    assert!(writer13.is_passthrough());
    assert_eq!(guard13.writes.last().unwrap().pad_len, 0);
    let mut expected13 = burst13.clone();
    expected13.extend_from_slice(&steady);
    expected13.extend_from_slice(&steady);
    assert_eq!(guard13.all_data(), expected13);
}

// ---------------------------------------------------------------------------
// 4. Non-TLS Detection (HTTP, SSH, Random Bytes) -> Immediate 0-Byte Passthrough
// ---------------------------------------------------------------------------

#[test]
fn non_tls_protocols_switch_immediately_to_zero_byte_passthrough() {
    let tr = TestRuntime::new();

    let payloads: &[(&str, &[u8])] = &[
        ("HTTP", b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        ("SSH", b"SSH-2.0-OpenSSH_9.6p1\r\n"),
        ("Random", &[0x99, 0x42, 0x10, 0xFE, 0xCA, 0xBA, 0xBE, 0x00]),
        ("WrongTLSVersion", &[0x16, 0x03, 0x09, 0x00, 0x20, 0x01, 0x02]),
        ("ZeroLenHandshake", &[0x16, 0x03, 0x03, 0x00, 0x00, 0xFF]),
        ("HugeRecordLen", &[0x16, 0x03, 0x03, 0x50, 0x00, 0x01]),
    ];

    for (name, first_msg) in payloads {
        let (sink, log) = RecordingSink::new(ST_MAX_BODY);
        let mut writer =
            TlsPaddedWrite::with_rng(sink, PadderConfig::tls_detect(), SeededPadRng::new(1));

        let second_msg = b"subsequent application payload bytes";
        tr.spawner
            .try_block_on(async {
                writer.write_all(first_msg).await.unwrap();
                assert!(
                    writer.is_passthrough(),
                    "{name}: expected immediate passthrough after write 1"
                );
                assert!(!writer.stats().tls_detected);
                writer.write_all(second_msg).await.unwrap();
                writer.shutdown().await.unwrap();
            })
            .unwrap();

        let guard = log.lock().unwrap();
        assert_eq!(guard.writes.len(), 2);
        assert_eq!(guard.writes[0].pad_len, 0, "{name}: write 0 must have 0 pad");
        assert_eq!(guard.writes[1].pad_len, 0, "{name}: write 1 must have 0 pad");
        assert_eq!(writer.stats().pad_bytes, 0);
        assert_eq!(writer.stats().padded_writes, 0);
        assert_eq!(writer.stats().non_tls_probes, 1);
    }
}

// ---------------------------------------------------------------------------
// 5. STARTTLS (`probe_writes = 4`): Upgrade & Non-Upgrade Paths
// ---------------------------------------------------------------------------

#[test]
fn starttls_detects_tls_after_plaintext_greeting_and_falls_back_otherwise() {
    let tr = TestRuntime::new();

    // Case A: SMTP STARTTLS upgrade on write #3 -> TLS padded, then steady-state 0 B!
    let (sink, log) = RecordingSink::new(ST_MAX_BODY);
    let mut writer =
        TlsPaddedWrite::with_rng(sink, PadderConfig::starttls(4), SeededPadRng::new(55));

    let ehlo = b"EHLO client.example\r\n";
    let starttls = b"STARTTLS\r\n";
    let ch = tls13_client_hello(350);
    let app1 = tls_app_data(100, 1);
    let app2 = tls_app_data(100, 2);
    let app3 = tls_app_data(100, 3);
    let app4 = tls_app_data(500, 4);

    tr.spawner
        .try_block_on(async {
            writer.write_all(ehlo).await.unwrap();
            assert_eq!(writer.state(), DetectionState::Probing { probes_completed: 1 });
            writer.write_all(starttls).await.unwrap();
            assert_eq!(writer.state(), DetectionState::Probing { probes_completed: 2 });
            writer.write_all(&ch).await.unwrap();
            assert!(writer.stats().tls_detected);
            assert_eq!(writer.state(), DetectionState::TlsHandshake);
            writer.write_all(&app1).await.unwrap();
            writer.write_all(&app2).await.unwrap();
            writer.write_all(&app3).await.unwrap();
            assert!(writer.is_passthrough());
            writer.write_all(&app4).await.unwrap();
            writer.shutdown().await.unwrap();
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert_eq!(guard.writes[0].pad_len, 0); // EHLO unpadded
    assert_eq!(guard.writes[1].pad_len, 0); // STARTTLS unpadded
    assert!((900..=1400).contains(&(guard.writes[2].data.len() + guard.writes[2].pad_len))); // ClientHello padded!
    assert!(guard.writes[3].pad_len >= 64);
    assert!(guard.writes[4].pad_len >= 64);
    assert!(guard.writes[5].pad_len >= 64);
    assert_eq!(guard.writes[6].pad_len, 0); // Steady state!

    // Case B: Plain SMTP (no STARTTLS) -> after 4 non-TLS probes, permanent passthrough.
    let (sink_plain, log_plain) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_plain =
        TlsPaddedWrite::with_rng(sink_plain, PadderConfig::starttls(4), SeededPadRng::new(56));

    tr.spawner
        .try_block_on(async {
            for i in 1..=4 {
                writer_plain
                    .write_all(format!("CMD {i}\r\n").as_bytes())
                    .await
                    .unwrap();
                assert_eq!(writer_plain.is_passthrough(), i == 4);
            }
            // Even a TLS-looking byte sequence AFTER probe_writes is exhausted stays passthrough.
            writer_plain.write_all(&ch).await.unwrap();
        })
        .unwrap();

    let guard_plain = log_plain.lock().unwrap();
    assert!(guard_plain.writes.iter().all(|w| w.pad_len == 0));
    assert!(!writer_plain.stats().tls_detected);
}

// ---------------------------------------------------------------------------
// 6. FirstN & Disabled Modes
// ---------------------------------------------------------------------------

#[test]
fn first_n_pads_exact_count_and_disabled_emits_zero_padding() {
    let tr = TestRuntime::new();

    // FirstN { writes: 8, min_pad: 64, max_pad: 256 }
    let (sink, log) = RecordingSink::new(ST_MAX_BODY);
    let mut writer = TlsPaddedWrite::with_rng(
        sink,
        PadderConfig::new(PadderMode::first_n_default()),
        SeededPadRng::new(88),
    );

    tr.spawner
        .try_block_on(async {
            for i in 0..12u8 {
                writer.write_all(&[i; 100]).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert_eq!(guard.writes.len(), 12);
    for (idx, rec) in guard.writes.iter().enumerate() {
        if idx < 8 {
            assert!(
                (64..=256).contains(&rec.pad_len),
                "write {idx} pad_len={}",
                rec.pad_len
            );
        } else {
            assert_eq!(rec.pad_len, 0, "write {idx} must have 0 pad");
        }
    }
    assert_eq!(writer.stats().padded_writes, 8);
    assert!(writer.is_passthrough());

    // Disabled mode
    let (sink_dis, log_dis) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_dis =
        TlsPaddedWrite::with_rng(sink_dis, PadderConfig::disabled(), SeededPadRng::new(1));
    let ch = tls13_client_hello(300);
    tr.spawner
        .try_block_on(async {
            assert!(writer_dis.is_passthrough());
            writer_dis.write_all(&ch).await.unwrap();
        })
        .unwrap();
    assert_eq!(log_dis.lock().unwrap().writes[0].pad_len, 0);
}

// ---------------------------------------------------------------------------
// 7. Edge Cases: 1-Byte/2-Byte Fragmented Writes, Flush/Shutdown of Probe,
//    Writes > max_write_size, Pending Retries & Partial Sink Writes
// ---------------------------------------------------------------------------

#[test]
fn tiny_fragmented_writes_detect_tls_and_reject_non_tls_without_deadlock() {
    let tr = TestRuntime::new();

    // 7a. TLS ClientHello fed 1 byte at a time for the first 4 bytes, then rest of record!
    let ch = tls12_client_hello(240);
    let (sink, log) = RecordingSink::new(ST_MAX_BODY);
    let mut writer =
        TlsPaddedWrite::with_rng(sink, PadderConfig::tls_detect(), SeededPadRng::new(11));

    tr.spawner
        .try_block_on(async {
            // Bytes 0..4 buffered silently (matching TLS prefix 0x16 0x03 0x01 len_hi)
            for i in 0..4 {
                assert_eq!(writer.write(&ch[i..i + 1]).await.unwrap(), 1);
            }
            assert_eq!(log.lock().unwrap().writes.len(), 0);

            // Byte 4 + body completes the 5-byte TLS header -> coalesced into ONE padded write!
            writer.write_all(&ch[4..]).await.unwrap();
            assert!(writer.stats().tls_detected);
            assert_eq!(writer.state(), DetectionState::TlsHandshake);
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert_eq!(guard.writes.len(), 1, "buffered 4B + remainder must coalesce into 1 write");
    assert_eq!(guard.writes[0].data, ch);
    assert!((900..=1400).contains(&(guard.writes[0].data.len() + guard.writes[0].pad_len)));

    // 7b. Single non-TLS byte `b"A"` MUST NOT buffer (early rejection avoids interactive deadlock!)
    let (sink_imm, log_imm) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_imm =
        TlsPaddedWrite::with_rng(sink_imm, PadderConfig::tls_detect(), SeededPadRng::new(12));
    tr.spawner
        .try_block_on(async {
            assert_eq!(writer_imm.write(b"A").await.unwrap(), 1);
        })
        .unwrap();
    assert_eq!(log_imm.lock().unwrap().writes.len(), 1);
    assert_eq!(log_imm.lock().unwrap().writes[0].data, b"A");
    assert_eq!(log_imm.lock().unwrap().writes[0].pad_len, 0);
    assert!(writer_imm.is_passthrough());

    // 7c. Partial TLS prefix `[0x16, 0x03]` followed by non-TLS `[0x99, 0x00]` -> coalesced 0-pad emit!
    let (sink_rej, log_rej) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_rej =
        TlsPaddedWrite::with_rng(sink_rej, PadderConfig::tls_detect(), SeededPadRng::new(13));
    tr.spawner
        .try_block_on(async {
            writer_rej.write_all(&[0x16, 0x03]).await.unwrap();
            assert_eq!(log_rej.lock().unwrap().writes.len(), 0);
            writer_rej.write_all(&[0x99, 0x00]).await.unwrap();
        })
        .unwrap();
    assert_eq!(log_rej.lock().unwrap().all_data(), &[0x16, 0x03, 0x99, 0x00]);
    assert_eq!(log_rej.lock().unwrap().writes[0].pad_len, 0);
    assert!(writer_rej.is_passthrough());

    // 7d. Partial TLS prefix `[0x16, 0x03, 0x01]` followed by `flush()` -> flushed intact with 0 pad!
    let (sink_fl, log_fl) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_fl =
        TlsPaddedWrite::with_rng(sink_fl, PadderConfig::tls_detect(), SeededPadRng::new(14));
    tr.spawner
        .try_block_on(async {
            writer_fl.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
            assert_eq!(log_fl.lock().unwrap().writes.len(), 0);
            writer_fl.flush().await.unwrap();
            assert!(writer_fl.is_passthrough());
        })
        .unwrap();
    assert_eq!(log_fl.lock().unwrap().all_data(), &[0x16, 0x03, 0x01]);
    assert_eq!(log_fl.lock().unwrap().writes[0].pad_len, 0);
    assert_eq!(log_fl.lock().unwrap().flushes, 1);

    // 7e. Partial TLS prefix `[0x16, 0x03]` followed by `shutdown()` -> drained & half-closed cleanly!
    let (sink_sd, log_sd) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_sd =
        TlsPaddedWrite::with_rng(sink_sd, PadderConfig::tls_detect(), SeededPadRng::new(15));
    tr.spawner
        .try_block_on(async {
            writer_sd.write_all(&[0x16, 0x03]).await.unwrap();
            writer_sd.shutdown().await.unwrap();
        })
        .unwrap();
    assert_eq!(log_sd.lock().unwrap().all_data(), &[0x16, 0x03]);
    assert_eq!(log_sd.lock().unwrap().shutdowns, 1);
}

#[test]
fn writes_larger_than_max_write_size_and_pending_partial_sink_preserve_atomicity() {
    let tr = TestRuntime::new();

    // Small max_write_size = 512 B (with ST_OVERHEAD = 19 B), huge 10 KB FirstN write!
    let (sink, log) = RecordingSink::new(512);
    let sink = sink.with_pending_per_write(2);
    let mut writer = TlsPaddedWrite::with_rng(
        sink,
        PadderConfig::first_n(4, 64, 200),
        SeededPadRng::new(404),
    );
    let payload: Vec<u8> = (0..10_000).map(|i| (i * 37) as u8).collect();

    tr.spawner
        .try_block_on(async {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert_eq!(guard.all_data(), payload);
    assert_eq!(writer.stats().padded_writes, 4);
    for (idx, w) in guard.writes.iter().enumerate() {
        if idx < 4 {
            assert!(w.pad_len > 0);
            assert!(w.data.len() + w.pad_len + ST_OVERHEAD <= 512);
        } else {
            assert_eq!(w.pad_len, 0);
            assert!(w.data.len() <= 512);
        }
    }

    // Extreme partial sink accepting only 2 bytes per call while coalescing a 3-byte probe prefix!
    let ch = tls13_client_hello(120);
    let (sink_p, log_p) = RecordingSink::new(1024);
    let sink_p = sink_p.with_partial_limit(2).with_pending_per_write(1);
    let mut writer_p =
        TlsPaddedWrite::with_rng(sink_p, PadderConfig::tls_detect(), SeededPadRng::new(505));
    tr.spawner
        .try_block_on(async {
            writer_p.write_all(&ch[..3]).await.unwrap();
            writer_p.write_all(&ch[3..]).await.unwrap();
            writer_p.shutdown().await.unwrap();
        })
        .unwrap();
    assert_eq!(log_p.lock().unwrap().all_data(), ch);
    assert!(writer_p.stats().tls_detected);
    assert_eq!(writer_p.stats().app_bytes, ch.len() as u64);

    // Extreme tiny MTU sink (`max_write_size = 2`) gracefully degrades pad_len to 0 without panic/stall.
    let (sink_tiny, log_tiny) = RecordingSink::new(2);
    let sink_tiny = sink_tiny.with_pad_overhead(ST_OVERHEAD);
    let mut writer_tiny =
        TlsPaddedWrite::with_rng(sink_tiny, PadderConfig::tls_detect(), SeededPadRng::new(606));
    tr.spawner
        .try_block_on(async {
            writer_tiny.write_all(&ch[..3]).await.unwrap();
            writer_tiny.write_all(&ch[3..]).await.unwrap();
            writer_tiny.shutdown().await.unwrap();
        })
        .unwrap();
    assert_eq!(log_tiny.lock().unwrap().all_data(), ch);
    assert!(log_tiny.lock().unwrap().writes.iter().all(|w| w.data.len() <= 2 && w.pad_len == 0));
}

// ---------------------------------------------------------------------------
// 8. Reverse-Direction `TlsPaddedEndpoint::native` + `bridge_with_sink`
// ---------------------------------------------------------------------------

struct MockTlsServerEndpoint {
    rt: TestRuntime,
    server_flight: Vec<u8>,
    steady_reply: Vec<u8>,
}

impl StreamEndpointHandler for MockTlsServerEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let rt = self.rt.clone();
        let flight = self.server_flight.clone();
        let reply = self.steady_reply.clone();
        Box::pin(async move {
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            rt.runtime.spawner.spawn(Box::pin(async move {
                // Read ClientHello from client
                let mut ch_buf = [0u8; 2048];
                let n = r.read(&mut ch_buf).await.unwrap();
                assert!(n >= 5 && ch_buf[0] == 0x16);

                // Send 3.8 KB ServerHello + Certificate burst
                w.write_all(&flight).await.unwrap();
                w.flush().await.unwrap();

                // Echo 5 AppData records back
                for _ in 0..5 {
                    let mut app = [0u8; 2048];
                    let m = r.read(&mut app).await.unwrap();
                    assert!(m > 0);
                    w.write_all(&reply).await.unwrap();
                }

                // Wait for clean client EOF (ST_FIN), then half-close server write side
                let mut eof = [0u8; 8];
                assert_eq!(r.read(&mut eof).await.unwrap(), 0);
                w.shutdown().await.unwrap();
            }));
            Ok(BoxedStream::from_stream(pair.a))
        })
    }
}

#[test]
fn native_endpoint_bridge_with_sink_pads_reverse_server_hello_and_cert() {
    let tr = TestRuntime::new();
    let server_flight = tls12_server_hello_and_cert(3600);
    let steady_reply = tls_app_data(300, 0x77);

    let endpoint = TlsPaddedEndpoint::native(
        MockTlsServerEndpoint {
            rt: tr.clone(),
            server_flight: server_flight.clone(),
            steady_reply: steady_reply.clone(),
        },
        PadderConfig::tls_detect(),
    )
    .with_rng_factory(SeededPadRngFactory::new(909));

    // In-memory pair between client and endpoint bridge
    let pair = MemoryStreamPair::pair(16_384);
    let (mut client_read, mut client_write) = pair.a.into_halves();
    let (bridge_read, bridge_write) = pair.b.into_halves();
    let (recording_sink, sink_log) = RecordingSink::new(ST_MAX_BODY);
    let recording_sink = recording_sink.with_forward(Box::new(bridge_write));

    let auth = SessionAuth::new(
        PublicKey::from_bytes([7u8; 32]),
        confluence_core::auth::AuthExtensions::empty(),
    );

    let (stats_tx, stats_rx) = shared_slot_pair();
    let tr_clone = tr.clone();
    tr_clone.runtime.spawner.spawn(Box::pin(async move {
        let stats = endpoint
            .bridge_with_sink(auth, bridge_read, recording_sink)
            .await
            .unwrap();
        let _ = stats_tx.lock().unwrap().replace(stats);
    }));

    let ch = tls12_client_hello(260);
    let app = tls_app_data(120, 0x11);

    let res = tr.spawner.try_block_on(async {
        client_write.write_all(&ch).await?;

        let mut got_flight = vec![0u8; server_flight.len()];
        client_read.read_exact(&mut got_flight).await?;
        assert_eq!(got_flight, server_flight);

        for _ in 0..5 {
            client_write.write_all(&app).await?;
            let mut got_reply = vec![0u8; steady_reply.len()];
            client_read.read_exact(&mut got_reply).await?;
            assert_eq!(got_reply, steady_reply);
        }

        // Clean half-close
        client_write.shutdown().await?;
        let mut eof = [0u8; 16];
        assert_eq!(client_read.read(&mut eof).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    tr.spawner.drive_until_idle();

    let stats = stats_rx.lock().unwrap().expect("bridge should complete");
    assert!(stats.tls_detected);
    assert!(stats.burst_splits >= 3);
    assert!(stats.passthrough);
    assert!(stats.padded_writes >= 4 && stats.padded_writes <= 8);

    let guard = sink_log.lock().unwrap();
    // ServerHello+Cert burst was split & padded; final steady-state reply had pad_len == 0!
    assert!(guard.writes[0].data.len() <= 1100);
    assert!(guard.writes[0].pad_len >= 64);
    assert_eq!(guard.writes.last().unwrap().pad_len, 0);
}

type SharedSlot<T> = Arc<Mutex<Option<T>>>;

fn shared_slot_pair<T>() -> (SharedSlot<T>, SharedSlot<T>) {
    let slot = Arc::new(Mutex::new(None));
    (Arc::clone(&slot), slot)
}

// ---------------------------------------------------------------------------
// 9. Full End-to-End `FramedTlsPadder` + `TlsPaddedEndpoint::framed` Over REAL
//    `confluence-core` `E2eStream`!
// ---------------------------------------------------------------------------

struct EchoEndpoint {
    rt: TestRuntime,
}

impl StreamEndpointHandler for EchoEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let rt = self.rt.clone();
        Box::pin(async move {
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            rt.runtime.spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        let _ = w.flush().await;
                        let _ = w.shutdown().await;
                        break;
                    }
                    if w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(BoxedStream::from_stream(pair.a))
        })
    }
}

fn setup_core_pair(
    tr: &TestRuntime,
    endpoint_name: &str,
    handler: Arc<dyn StreamEndpointHandler>,
) -> (
    Arc<ScopeInstance>,
    Arc<ScopeInstance>,
    Arc<Node>,
    confluence_core::PublishGuard,
) {
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(AllowAllAuthorizer))
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    let (carrier, listener, _mtu) = memory_stream_channel(16_384);
    origin.register_stream_carrier("mem", carrier).unwrap();
    let guard = dest.publish_stream_endpoint(endpoint_name, handler).unwrap();

    let node_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_stream_listener(listener).await;
    }));

    (origin, dest, node, guard)
}

#[test]
fn framed_padder_full_tls_round_trip_over_real_confluence_e2e_stream() {
    let tr = TestRuntime::new();
    let server_flight = tls12_server_hello_and_cert(3700);
    let steady_reply = tls_app_data(1024, 0x9A);

    let framed_ep = Arc::new(
        TlsPaddedEndpoint::framed(
            MockTlsServerEndpoint {
                rt: tr.clone(),
                server_flight: server_flight.clone(),
                steady_reply: steady_reply.clone(),
            },
            PadderConfig::tls_detect(),
        )
        .with_rng_factory(SeededPadRngFactory::new(42)),
    );
    assert_eq!(framed_ep.mode(), EndpointMode::Framed);

    let (origin, dest, _node, _guard) = setup_core_pair(&tr, "tls-svc", framed_ep);

    let ch = tls12_client_hello(310);
    let app = tls_app_data(256, 0x55);

    let res = tr.spawner.try_block_on(async {
        let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
        let raw_e2e = origin
            .dial_stream_via(dest.public_key(), "tls-svc", path)
            .await?;

        let padded = FramedTlsPadder::from_e2e_with_rng(
            raw_e2e,
            PadderConfig::tls_detect(),
            SeededPadRng::new(100),
        );
        // Split into independent concurrent halves!
        let (mut r, mut w) = padded.split();

        // ClientHello (1-byte fragmented write to test probe buffering over real E2eStream!)
        w.write_all(&ch[..2]).await?;
        w.write_all(&ch[2..]).await?;
        assert!(w.stats().tls_detected);

        // Receive 3.7 KB ServerHello + Certificate (split, padded & framed by TlsPaddedEndpoint!)
        let mut got_flight = vec![0u8; server_flight.len()];
        r.read_exact(&mut got_flight).await?;
        assert_eq!(got_flight, server_flight);

        // Exchange 5 AppData messages (first 3 padded, last 2 raw 0-byte passthrough!)
        for i in 0..5 {
            w.write_all(&app).await?;
            let mut got = vec![0u8; steady_reply.len()];
            r.read_exact(&mut got).await?;
            assert_eq!(got, steady_reply, "mismatch at reply {i}");
        }

        assert!(w.is_passthrough(), "originator write must enter 0-byte passthrough");
        assert!(r.is_passthrough(), "originator read must enter 0-byte passthrough");

        // Clean ST_FIN half-close in both directions!
        w.flush().await?;
        w.shutdown().await?;
        let mut eof = [0u8; 8];
        assert_eq!(r.read(&mut eof).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn framed_padder_non_tls_and_starttls_and_disabled_over_real_e2e_stream() {
    let tr = TestRuntime::new();

    // 1. Non-TLS HTTP over FramedTlsPadder <-> TlsPaddedEndpoint::framed (immediate END_PADDING!)
    let ep_http = Arc::new(
        TlsPaddedEndpoint::framed(EchoEndpoint { rt: tr.clone() }, PadderConfig::tls_detect())
            .with_rng_factory(SeededPadRngFactory::new(1)),
    );
    let (origin, dest, _node, _guard) = setup_core_pair(&tr, "echo", ep_http);

    let res = tr.spawner.try_block_on(async {
        let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
        let raw_e2e = origin
            .dial_stream_via(dest.public_key(), "echo", path)
            .await?;
        let mut stream = FramedTlsPadder::from_e2e_with_rng(
            raw_e2e,
            PadderConfig::tls_detect(),
            SeededPadRng::new(2),
        );

        let req1 = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        stream.write_all(req1).await?;
        assert!(stream.is_write_passthrough());
        assert_eq!(stream.stats().pad_bytes, 0);

        let mut resp1 = vec![0u8; req1.len()];
        stream.read_exact(&mut resp1).await?;
        assert_eq!(&resp1, req1);
        assert!(stream.is_read_passthrough());

        // Bulk 32 KB transfer in pure 0-byte raw passthrough!
        let bulk: Vec<u8> = (0..32_768).map(|i| (i * 19 + 3) as u8).collect();
        let (mut r, mut w) = stream.split();
        let bulk_send = bulk.clone();
        tr.runtime.spawner.spawn(Box::pin(async move {
            w.write_all(&bulk_send).await.unwrap();
            w.shutdown().await.unwrap();
        }));
        let mut got_bulk = vec![0u8; bulk.len()];
        r.read_exact(&mut got_bulk).await?;
        assert_eq!(got_bulk, bulk);
        assert_eq!(r.read(&mut [0u8; 8]).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));

    // 2. STARTTLS over real E2eStream (echoes plaintext greeting, then upgrades to TLS!)
    let ep_starttls = Arc::new(
        TlsPaddedEndpoint::framed(
            EchoEndpoint { rt: tr.clone() },
            PadderConfig::starttls(4),
        )
        .with_rng_factory(SeededPadRngFactory::new(10)),
    );
    let (origin2, dest2, _node2, _guard2) = setup_core_pair(&tr, "smtp", ep_starttls);

    let res2 = tr.spawner.try_block_on(async {
        let path = ExplicitPath::direct(2, "mem", b"dest".to_vec());
        let raw_e2e = origin2
            .dial_stream_via(dest2.public_key(), "smtp", path)
            .await?;
        let mut stream = FramedTlsPadder::from_e2e_with_rng(
            raw_e2e,
            PadderConfig::starttls(4),
            SeededPadRng::new(20),
        );

        for plain in [&b"EHLO test\r\n"[..], &b"STARTTLS\r\n"[..]] {
            stream.write_all(plain).await?;
            let mut got = vec![0u8; plain.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(&got, plain);
            assert!(!stream.stats().tls_detected);
        }

        let ch = tls13_client_hello(300);
        stream.write_all(&ch).await?;
        assert!(stream.stats().tls_detected);
        assert!(stream.stats().pad_bytes > 0);
        let mut got_ch = vec![0u8; ch.len()];
        stream.read_exact(&mut got_ch).await?;
        assert_eq!(got_ch, ch);

        for i in 0..4u8 {
            let app = tls_app_data(180, i);
            stream.write_all(&app).await?;
            let mut got = vec![0u8; app.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, app);
        }
        assert!(stream.is_write_passthrough());
        assert!(stream.is_read_passthrough());

        stream.shutdown().await?;
        assert_eq!(stream.read(&mut [0u8; 4]).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res2, Some(Ok(())));
}

// ---------------------------------------------------------------------------
// 10. Framed Wire Protocol Verification: Exact 0-Byte Steady-State Overhead & Malformed/Truncated Errors
// ---------------------------------------------------------------------------

#[test]
fn framed_wire_format_verifies_zero_overhead_passthrough_and_rejects_malformed() {
    let tr = TestRuntime::new();

    // Verify exact raw wire bytes emitted by FramedTlsWrite!
    let pair = MemoryStreamPair::pair(16_384);
    let (mut wire_read, wire_write) = (pair.b.into_halves().0, pair.a.into_halves().1);
    let mut framed_w = FramedTlsWrite::with_rng(
        wire_write,
        ST_MAX_BODY,
        PadderConfig::first_n(1, 10, 10),
        SeededPadRng::new(7),
    );

    let res = tr.spawner.try_block_on(async {
        // Write 1: FirstN(1) with exact pad_len = 10 -> MUST emit [FLAG_END_PADDING, 5, 10, "hello", 10B pad] = 20B!
        framed_w.write_all(b"hello").await?;
        assert!(framed_w.is_passthrough());
        let mut raw1 = [0u8; 20];
        wire_read.read_exact(&mut raw1).await?;
        assert_eq!(raw1[0], FLAG_END_PADDING);
        assert_eq!(u16::from_be_bytes([raw1[1], raw1[2]]), 5);
        assert_eq!(u16::from_be_bytes([raw1[3], raw1[4]]), 10);
        assert_eq!(&raw1[FRAMED_HEADER_LEN..FRAMED_HEADER_LEN + 5], b"hello");

        // Write 2: Permanent 0-byte raw passthrough -> exact raw bytes on wire!
        framed_w.write_all(b"RAW_STEADY_STATE").await?;
        let mut raw2 = [0u8; 16];
        wire_read.read_exact(&mut raw2).await?;
        assert_eq!(&raw2, b"RAW_STEADY_STATE");
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));

    // Malformed unknown flag bit (0x80) -> CoreError::Malformed
    let pair_bad = MemoryStreamPair::pair(1024);
    let (r_bad, mut w_bad) = (pair_bad.b.into_halves().0, pair_bad.a.into_halves().1);
    let mut framed_r = FramedTlsRead::new(r_bad);
    let err = tr.spawner.try_block_on(async {
        w_bad.write_all(&[0x80, 0x00, 0x03, 0x00, 0x00, 1, 2, 3]).await.unwrap();
        let mut dst = [0u8; 16];
        framed_r.read(&mut dst).await
    });
    assert_eq!(err, Some(Err(CoreError::Malformed)));

    // Truncated header (3 bytes then EOF) -> CoreError::UnexpectedEof
    let pair_tr1 = MemoryStreamPair::pair(1024);
    let (r_tr1, mut w_tr1) = (pair_tr1.b.into_halves().0, pair_tr1.a.into_halves().1);
    let mut framed_tr1 = FramedTlsRead::new(r_tr1);
    let err1 = tr.spawner.try_block_on(async {
        w_tr1.write_all(&[FLAG_DATA, 0x00, 0x05]).await.unwrap();
        w_tr1.shutdown().await.unwrap();
        let mut dst = [0u8; 16];
        framed_tr1.read(&mut dst).await
    });
    assert_eq!(err1, Some(Err(CoreError::UnexpectedEof)));

    // Truncated padding body -> CoreError::UnexpectedEof
    let pair_tr2 = MemoryStreamPair::pair(1024);
    let (r_tr2, mut w_tr2) = (pair_tr2.b.into_halves().0, pair_tr2.a.into_halves().1);
    let mut framed_tr2 = FramedTlsRead::new(r_tr2);
    let err2 = tr.spawner.try_block_on(async {
        // Declares data_len=2, pad_len=10, but only sends 2 data bytes + 3 pad bytes then EOF!
        w_tr2
            .write_all(&[FLAG_DATA, 0x00, 0x02, 0x00, 0x0A, b'o', b'k', 0, 0, 0])
            .await
            .unwrap();
        w_tr2.shutdown().await.unwrap();
        let mut dst = [0u8; 2];
        framed_tr2.read_exact(&mut dst).await.unwrap();
        assert_eq!(&dst, b"ok");
        framed_tr2.read(&mut dst).await
    });
    assert_eq!(err2, Some(Err(CoreError::UnexpectedEof)));

    // FramedTlsWrite probe flush/shutdown of <5 B prefix decodes cleanly on FramedTlsRead!
    let pair_pf = MemoryStreamPair::pair(1024);
    let (r_pf, w_pf) = (pair_pf.b.into_halves().0, pair_pf.a.into_halves().1);
    let mut fw = FramedTlsWrite::with_rng(w_pf, 1024, PadderConfig::tls_detect(), SeededPadRng::new(9));
    let mut fr = FramedTlsRead::new(r_pf);
    let res_pf = tr.spawner.try_block_on(async {
        fw.write_all(&[0x16, 0x03, 0x01]).await?;
        fw.shutdown().await?;
        let mut out = Vec::new();
        let mut chunk = [0u8; 16];
        loop {
            let n = fr.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, &[0x16, 0x03, 0x01]);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res_pf, Some(Ok(())));
}

// ---------------------------------------------------------------------------
// 11. `futures_io` Runtime-Agnostic Adapter & `TlsPaddedEndpoint::native` Over Real Core
// ---------------------------------------------------------------------------

#[test]
fn native_endpoint_handler_splits_reverse_tls_burst_over_real_e2e_stream() {
    let tr = TestRuntime::new();
    let server_flight = tls12_server_hello_and_cert(3600);
    let steady_reply = tls_app_data(512, 0x33);

    let native_ep = Arc::new(
        TlsPaddedEndpoint::native(
            MockTlsServerEndpoint {
                rt: tr.clone(),
                server_flight: server_flight.clone(),
                steady_reply: steady_reply.clone(),
            },
            PadderConfig::tls_detect(),
        )
        .with_rng_factory(SeededPadRngFactory::new(707)),
    );
    assert_eq!(native_ep.mode(), EndpointMode::Native);

    let (origin, dest, _node, _guard) = setup_core_pair(&tr, "native-tls", native_ep);
    let ch = tls12_client_hello(280);
    let app = tls_app_data(128, 0x44);

    let res = tr.spawner.try_block_on(async {
        let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
        // Originator reads raw E2eStream (zero Destination-side deframing required in Native mode!)
        let mut e2e = origin
            .dial_stream_via(dest.public_key(), "native-tls", path)
            .await?;

        e2e.write_all(&ch).await?;

        // Read the full 3.6 KB ServerHello + Cert byte-for-byte intact across split chunks!
        let mut got_flight = Vec::with_capacity(server_flight.len());
        let mut chunk_reads = 0usize;
        let mut tmp = [0u8; 4096];
        while got_flight.len() < server_flight.len() {
            let n = e2e.read(&mut tmp).await?;
            assert!(n > 0);
            got_flight.extend_from_slice(&tmp[..n]);
            chunk_reads += 1;
        }
        assert_eq!(got_flight, server_flight);
        assert!(
            chunk_reads >= 2,
            "expected multi-KB server burst split into multiple chunks, got {chunk_reads}"
        );

        for _ in 0..5 {
            e2e.write_all(&app).await?;
            let mut got = vec![0u8; steady_reply.len()];
            e2e.read_exact(&mut got).await?;
            assert_eq!(got, steady_reply);
        }

        e2e.shutdown().await?;
        assert_eq!(e2e.read(&mut tmp).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn framed_endpoint_rejects_malformed_and_truncated_client_frames() {
    let tr = TestRuntime::new();
    let framed_ep = Arc::new(
        TlsPaddedEndpoint::framed(EchoEndpoint { rt: tr.clone() }, PadderConfig::tls_detect())
            .with_rng_factory(SeededPadRngFactory::new(808)),
    );
    let auth = SessionAuth::new(
        PublicKey::from_bytes([9u8; 32]),
        confluence_core::auth::AuthExtensions::empty(),
    );

    // 1. Unknown flag bit on FramedEndpointWrite -> CoreError::Malformed
    let err_malformed = tr.spawner.try_block_on(async {
        let boxed = framed_ep.open(auth.clone()).await.unwrap();
        let (_r, mut w) = boxed.into_halves();
        w.write_all(&[0x40, 0x00, 0x02, 0x00, 0x00, 1, 2]).await
    });
    assert_eq!(err_malformed, Some(Err(CoreError::Malformed)));

    // 2. Truncated frame followed by shutdown -> CoreError::UnexpectedEof
    let err_trunc = tr.spawner.try_block_on(async {
        let boxed = framed_ep.open(auth).await.unwrap();
        let (_r, mut w) = boxed.into_halves();
        w.write_all(&[FLAG_DATA, 0x00, 0x10, 0x00, 0x04, b'a', b'b'])
            .await
            .unwrap();
        w.shutdown().await
    });
    assert_eq!(err_trunc, Some(Err(CoreError::UnexpectedEof)));
}

// ---------------------------------------------------------------------------
// 12. Optional `tokio` AsyncRead/AsyncWrite Integration & CoreError Preservation
// ---------------------------------------------------------------------------

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_async_io_round_trip_and_core_error_preservation() {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    async fn exchange_via_tokio<S: AsyncRead + AsyncWrite + Unpin>(
        a: &mut S,
        b: &mut S,
        ch: &[u8],
        sh: &[u8],
    ) {
        a.write_all(ch).await.unwrap();
        a.flush().await.unwrap();

        let mut got_ch = vec![0u8; ch.len()];
        b.read_exact(&mut got_ch).await.unwrap();
        assert_eq!(got_ch, ch);

        b.write_all(sh).await.unwrap();
        b.flush().await.unwrap();

        let mut got_sh = vec![0u8; sh.len()];
        a.read_exact(&mut got_sh).await.unwrap();
        assert_eq!(got_sh, sh);

        a.shutdown().await.unwrap();
        let mut eof = [0u8; 8];
        assert_eq!(b.read(&mut eof).await.unwrap(), 0);
    }

    let pair = MemoryStreamPair::pair(16_384);
    let mut a =
        FramedTlsPadder::new_with_rng(pair.a, PadderConfig::tls_detect(), SeededPadRng::new(3));
    let mut b =
        FramedTlsPadder::new_with_rng(pair.b, PadderConfig::tls_detect(), SeededPadRng::new(4));

    let ch = tls13_client_hello(256);
    let sh = tls12_server_hello_and_cert(2200);
    exchange_via_tokio(&mut a, &mut b, &ch, &sh).await;

    // Verify `CoreError` preservation through `tokio::io::AsyncRead` on malformed framed input!
    let pair_err = MemoryStreamPair::pair(1024);
    let (r_err, mut w_err) = (pair_err.b.into_halves().0, pair_err.a.into_halves().1);
    let mut reader = FramedTlsRead::new(r_err);
    w_err
        .write_all(&[0xFF, 0x00, 0x01, 0x00, 0x00, 0x42])
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    let io_err = AsyncReadExt::read(&mut reader, &mut buf).await.unwrap_err();
    assert_eq!(io_err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(core_error_from_io(&io_err), Some(&CoreError::Malformed));

    // Also test TlsPaddedStream over tokio::io::AsyncWrite + CoreError preservation!
    struct FailSink;
    impl PaddedWriteSink for FailSink {
        fn max_write_size(&self) -> usize {
            1024
        }
        fn poll_write_padded(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
            _pad_len: usize,
        ) -> Poll<Result<usize, CoreError>> {
            Poll::Ready(Err(CoreError::Revoked))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Err(CoreError::Revoked))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), CoreError>> {
            Poll::Ready(Err(CoreError::Revoked))
        }
    }

    let dummy_read = MemoryStreamPair::pair(64).a.into_halves().0;
    let mut padded_st =
        TlsPaddedStream::from_halves(dummy_read, FailSink, PadderConfig::tls_detect());
    let io_err = AsyncWriteExt::write_all(&mut padded_st, b"GET / HTTP/1.1\r\n")
        .await
        .unwrap_err();
    assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(core_error_from_io(&io_err), Some(&CoreError::Revoked));
    assert_eq!(
        core_error_from_io(&core_error_to_io(CoreError::Timeout)),
        Some(&CoreError::Timeout)
    );
}

// ---------------------------------------------------------------------------
// 14. Verifier R1 Regression Tests (Findings 1–4 + Zero-Data Frame Hardening)
// ---------------------------------------------------------------------------

/// Sink whose `max_write_size` can drop to 0 dynamically and whose per-write partial cap
/// can be controlled write-by-write.
struct ScriptedSink {
    max_write_size: Arc<std::sync::atomic::AtomicUsize>,
    pad_overhead: usize,
    partial_limits: std::collections::VecDeque<usize>,
    log: Arc<Mutex<SinkLog>>,
}

impl ScriptedSink {
    fn new(max_write_size: usize, partial_limits: impl Into<Vec<usize>>) -> (Self, Arc<Mutex<SinkLog>>) {
        let log = Arc::new(Mutex::new(SinkLog::default()));
        (
            Self {
                max_write_size: Arc::new(std::sync::atomic::AtomicUsize::new(max_write_size)),
                pad_overhead: ST_OVERHEAD,
                partial_limits: partial_limits.into().into(),
                log: Arc::clone(&log),
            },
            log,
        )
    }
}

impl PaddedWriteSink for ScriptedSink {
    fn max_write_size(&self) -> usize {
        self.max_write_size.load(std::sync::atomic::Ordering::Acquire)
    }

    fn pad_overhead(&self) -> usize {
        self.pad_overhead
    }

    fn poll_write_padded(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
        pad_len: usize,
    ) -> Poll<Result<usize, CoreError>> {
        let max_w = self.max_write_size();
        assert!(max_w > 0, "caller must reject max_write_size == 0 before calling sink");
        if pad_len > 0 {
            assert!(data.len() + pad_len + self.pad_overhead <= max_w);
        } else {
            assert!(
                data.len() <= max_w,
                "unpadded write {} exceeded max_write_size {}",
                data.len(),
                max_w
            );
        }
        let accept = self
            .partial_limits
            .pop_front()
            .map_or(data.len(), |lim| data.len().min(lim));
        self.log.lock().unwrap().writes.push(RecordedWrite {
            data: data[..accept].to_vec(),
            pad_len,
        });
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.log.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.log.lock().unwrap().shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

#[test]
fn regression_1_probe_drain_clamps_max_write_counts_app_bytes_and_syncs_tls_tracker() {
    let tr = TestRuntime::new();

    // 1a. Flushing and shutting down a 3-byte buffered probe on a tiny max_write_size = 2 sink
    // must clamp every sink write to <= 2 bytes and account for all 3 app_bytes.
    for do_shutdown in [false, true] {
        let (sink, log) = RecordingSink::new(2);
        let mut writer =
            TlsPaddedWrite::with_rng(sink, PadderConfig::tls_detect(), SeededPadRng::new(101));
        tr.spawner
            .try_block_on(async {
                writer.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
                if do_shutdown {
                    writer.shutdown().await.unwrap();
                } else {
                    writer.flush().await.unwrap();
                }
            })
            .unwrap();
        let guard = log.lock().unwrap();
        assert_eq!(guard.all_data(), &[0x16, 0x03, 0x01]);
        assert!(guard.writes.iter().all(|w| w.data.len() <= 2 && w.pad_len == 0));
        assert_eq!(writer.stats().app_bytes, 3);
    }

    // 1a-zero. Draining buffered probe when max_write_size drops to 0 returns InvalidParameter.
    let (sink_zero, _log_zero) = ScriptedSink::new(16, vec![]);
    let max_handle = Arc::clone(&sink_zero.max_write_size);
    let mut writer_zero =
        TlsPaddedWrite::with_rng(sink_zero, PadderConfig::tls_detect(), SeededPadRng::new(102));
    let err = tr.spawner.try_block_on(async {
        writer_zero.write_all(&[0x16, 0x03]).await.unwrap();
        max_handle.store(0, std::sync::atomic::Ordering::Release);
        writer_zero.flush().await
    });
    assert_eq!(err, Some(Err(CoreError::InvalidParameter)));

    // 1b & 1c. Partial probe write (`n = 2 < probe_len = 3`) must:
    // - Count all drained probe bytes in `stats.app_bytes`
    // - Feed the drained probe byte (`0x01`) into `tls_tracker` so record boundaries stay synced!
    let ch = tls12_client_hello(64);
    let ccs = tls_ccs();
    let app1 = tls_app_data(40, 1);
    let app2 = tls_app_data(40, 2);
    let app3 = tls_app_data(40, 3);
    let app4 = tls_app_data(40, 4);

    // First sink write accepts only 2 bytes (`[0x16, 0x03]`), leaving `[0x01]` in `probe_drain`;
    // subsequent writes accept full chunks.
    let (sink_p, log_p) = ScriptedSink::new(ST_MAX_BODY, vec![2]);
    let mut writer_p =
        TlsPaddedWrite::with_rng(sink_p, PadderConfig::tls_detect(), SeededPadRng::new(103));

    tr.spawner
        .try_block_on(async {
            writer_p.write_all(&ch[..3]).await.unwrap();
            writer_p.write_all(&ch[3..]).await.unwrap();
            assert!(writer_p.stats().tls_detected);
            assert_eq!(writer_p.state(), DetectionState::TlsHandshake);
            assert_eq!(writer_p.stats().app_bytes, ch.len() as u64);

            // If `tls_tracker` had desynced, CCS would be treated as Desynced -> TlsPostHandshake!
            writer_p.write_all(&ccs).await.unwrap();
            assert_eq!(
                writer_p.state(),
                DetectionState::TlsHandshake,
                "tls_tracker must remain synced after draining partial probe byte"
            );

            // Exactly 3 post-handshake AppData writes pad, then 4th drops to 0-byte passthrough.
            writer_p.write_all(&app1).await.unwrap();
            assert_eq!(
                writer_p.state(),
                DetectionState::TlsPostHandshake {
                    app_writes_padded: 1
                }
            );
            writer_p.write_all(&app2).await.unwrap();
            assert_eq!(
                writer_p.state(),
                DetectionState::TlsPostHandshake {
                    app_writes_padded: 2
                }
            );
            writer_p.write_all(&app3).await.unwrap();
            assert!(writer_p.is_passthrough());
            writer_p.write_all(&app4).await.unwrap();
            writer_p.shutdown().await.unwrap();
        })
        .unwrap();

    let mut expected = Vec::new();
    for s in [&ch, &ccs, &app1, &app2, &app3, &app4] {
        expected.extend_from_slice(s);
    }
    let guard_p = log_p.lock().unwrap();
    assert_eq!(guard_p.all_data(), expected);
    assert_eq!(writer_p.stats().app_bytes, expected.len() as u64);
    assert_eq!(guard_p.writes.last().unwrap().pad_len, 0);
}

#[test]
fn regression_2_partial_write_of_coalesced_ccs_appdata_does_not_prematurely_advance_state() {
    let tr = TestRuntime::new();
    let cfg = PadderConfig::new(PadderMode::TlsDetect(TlsDetectConfig {
        post_handshake_app_writes: 1,
        ..TlsDetectConfig::default()
    }));

    let ch = tls12_client_hello(80);
    let ccs = tls_ccs();
    let app = tls_app_data(60, 0xAA);
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&ccs);
    coalesced.extend_from_slice(&app);

    // Write 1 (ClientHello): full accept.
    // Write 2 (coalesced `[CCS (6B) || AppData (65B)]`): partial sink accepts ONLY 6B (`CCS`)!
    // Write 3 (remaining `AppData`): full accept.
    let (sink, log) = ScriptedSink::new(ST_MAX_BODY, vec![ch.len(), ccs.len()]);
    let mut writer = TlsPaddedWrite::with_rng(sink, cfg, SeededPadRng::new(202));

    tr.spawner
        .try_block_on(async {
            writer.write_all(&ch).await.unwrap();
            assert_eq!(writer.state(), DetectionState::TlsHandshake);

            // Single `write` returns partial `ccs.len()` (6 B); MUST NOT jump to Passthrough!
            let n = writer.write(&coalesced).await.unwrap();
            assert_eq!(n, ccs.len());
            assert_eq!(
                writer.state(),
                DetectionState::TlsHandshake,
                "partial write that stopped before AppData must stay in TlsHandshake"
            );

            // Now writing the AppData portion pads it once and transitions to Passthrough.
            writer.write_all(&coalesced[n..]).await.unwrap();
            assert!(writer.is_passthrough());

            // Next AppData write must be 0-byte passthrough.
            writer.write_all(&app).await.unwrap();
        })
        .unwrap();

    let guard = log.lock().unwrap();
    assert!(guard.writes[2].pad_len >= 64, "first AppData write must still be padded");
    assert_eq!(guard.writes[3].pad_len, 0, "second AppData write must be passthrough");
}

#[test]
fn regression_3_zero_post_handshake_app_writes_transitions_immediately_on_coalesced_tls13() {
    let tr = TestRuntime::new();
    let cfg = PadderConfig::new(PadderMode::TlsDetect(TlsDetectConfig {
        post_handshake_app_writes: 0,
        ..TlsDetectConfig::default()
    }));
    assert!(cfg.validate().is_ok());

    // Coalesced TLS 1.3 flight (`ServerHello 0x16 + CCS 0x14 + Encrypted Cert 0x17`, total < 1400 B)
    let flight = tls13_server_flight(300);
    let next_app = tls_app_data(120, 0xCC);

    // 3a. PaddedWriteSink mode
    let (sink, log) = RecordingSink::new(ST_MAX_BODY);
    let mut writer = TlsPaddedWrite::with_rng(sink, cfg.clone(), SeededPadRng::new(301));
    tr.spawner
        .try_block_on(async {
            writer.write_all(&flight).await.unwrap();
            assert!(
                writer.is_passthrough(),
                "coalesced TLS 1.3 flight with post_handshake_app_writes=0 must enter Passthrough immediately"
            );
            writer.write_all(&next_app).await.unwrap();
        })
        .unwrap();
    let guard = log.lock().unwrap();
    assert!(guard.writes[0].pad_len >= 64);
    assert_eq!(guard.writes[1].pad_len, 0);

    // 3b. FramedTlsWrite mode: MUST set FLAG_END_PADDING on the coalesced flight itself!
    let pair = MemoryStreamPair::pair(16_384);
    let (mut wire_r, wire_w) = (pair.b.into_halves().0, pair.a.into_halves().1);
    let mut fw = FramedTlsWrite::with_rng(wire_w, ST_MAX_BODY, cfg.clone(), SeededPadRng::new(302));
    tr.spawner
        .try_block_on(async {
            fw.write_all(&flight).await.unwrap();
            assert!(fw.is_passthrough(), "FramedTlsWrite must set FLAG_END_PADDING immediately");
            let mut hdr = [0u8; FRAMED_HEADER_LEN];
            wire_r.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], FLAG_END_PADDING);
            let data_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            let pad_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            assert_eq!(data_len, flight.len());
            assert!(pad_len >= 64);
            let mut body = vec![0u8; data_len + pad_len];
            wire_r.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..data_len], &flight[..]);

            // Next write MUST appear raw on the wire (0 framing bytes)!
            fw.write_all(&next_app).await.unwrap();
            let mut raw = vec![0u8; next_app.len()];
            wire_r.read_exact(&mut raw).await.unwrap();
            assert_eq!(raw, next_app);
        })
        .unwrap();

    // 3c. Coalesced `[Finished (0x16) || AppData (0x17)]` from `TlsHandshake` with `post_handshake_app_writes = 0`.
    let (sink_c, log_c) = RecordingSink::new(ST_MAX_BODY);
    let mut writer_c = TlsPaddedWrite::with_rng(sink_c, cfg, SeededPadRng::new(303));
    let ch = tls12_client_hello(100);
    let mut fin_plus_app = tls_record(0x16, 0x03, &[0x14; 36]);
    fin_plus_app.extend_from_slice(&next_app);
    tr.spawner
        .try_block_on(async {
            writer_c.write_all(&ch).await.unwrap();
            assert_eq!(writer_c.state(), DetectionState::TlsHandshake);
            writer_c.write_all(&fin_plus_app).await.unwrap();
            assert!(writer_c.is_passthrough());
            writer_c.write_all(&next_app).await.unwrap();
        })
        .unwrap();
    assert_eq!(log_c.lock().unwrap().writes[2].pad_len, 0);
}

#[test]
fn regression_4_native_endpoint_tiny_dst_no_padding_shrinkage_and_zero_data_frame_rejection() {
    let tr = TestRuntime::new();

    // 4a. Native EndpointPaddedRead with tiny `with_max_write_size(2)` (clamped >= 5) and tiny
    // 2-byte caller `dst`, with a fragmented 3-byte TLS prefix from backend -> zero desync / data loss!
    struct FragmentedTlsBackend {
        rt: TestRuntime,
        payload: Vec<u8>,
    }
    impl StreamEndpointHandler for FragmentedTlsBackend {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let rt = self.rt.clone();
            let payload = self.payload.clone();
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(4096);
                let (_r, mut w) = pair.b.into_halves();
                rt.runtime.spawner.spawn(Box::pin(async move {
                    w.write_all(&payload[..3]).await.unwrap();
                    w.write_all(&payload[3..]).await.unwrap();
                    w.shutdown().await.unwrap();
                }));
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }

    let full_tls = {
        let mut v = tls12_client_hello(90);
        v.extend_from_slice(&tls_app_data(40, 0x5E));
        v
    };
    let native_tiny = TlsPaddedEndpoint::native(
        FragmentedTlsBackend {
            rt: tr.clone(),
            payload: full_tls.clone(),
        },
        PadderConfig::tls_detect(),
    )
    .with_max_write_size(2)
    .with_rng_factory(SeededPadRngFactory::new(401));

    let auth = SessionAuth::new(
        PublicKey::from_bytes([1u8; 32]),
        confluence_core::auth::AuthExtensions::empty(),
    );
    let res = tr.spawner.try_block_on(async {
        let boxed = native_tiny.open(auth.clone()).await?;
        let (mut r, _w) = boxed.into_halves();
        let mut out = Vec::new();
        let mut tiny_dst = [0u8; 2];
        loop {
            let n = r.read(&mut tiny_dst).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tiny_dst[..n]);
        }
        assert_eq!(out, full_tls);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));

    // 4b. Native EndpointPaddedRead MUST NOT shrink non-split writes to reserve discarded padding!
    let msg_700 = tls12_client_hello(695); // 700 B total (< split threshold 1400, <= max_write_size 800)
    assert_eq!(msg_700.len(), 700);
    struct SingleBurstBackend {
        rt: TestRuntime,
        payload: Vec<u8>,
    }
    impl StreamEndpointHandler for SingleBurstBackend {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let rt = self.rt.clone();
            let payload = self.payload.clone();
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(4096);
                let (_r, mut w) = pair.b.into_halves();
                rt.runtime.spawner.spawn(Box::pin(async move {
                    w.write_all(&payload).await.unwrap();
                    w.shutdown().await.unwrap();
                }));
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }

    let native_800 = TlsPaddedEndpoint::native(
        SingleBurstBackend {
            rt: tr.clone(),
            payload: msg_700.clone(),
        },
        PadderConfig::new(PadderMode::TlsDetect(TlsDetectConfig {
            min_pad: 300,
            max_pad: 400,
            ..TlsDetectConfig::default()
        })),
    )
    .with_max_write_size(800)
    .with_rng_factory(SeededPadRngFactory::new(402));

    let res_800 = tr.spawner.try_block_on(async {
        let boxed = native_800.open(auth.clone()).await?;
        let (mut r, _w) = boxed.into_halves();
        let mut buf = [0u8; 2048];
        let n = r.read(&mut buf).await?;
        assert_eq!(
            n,
            msg_700.len(),
            "Native mode must not shrink 700B chunk to reserve discarded padding"
        );
        assert_eq!(&buf[..n], &msg_700[..]);
        assert_eq!(r.read(&mut buf).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res_800, Some(Ok(())));

    // 4c. Minor hardening: zero-data continuation frame (`data_len == 0 && !end_after`)
    // MUST fail closed with `CoreError::Malformed`, while empty `FLAG_END_PADDING` succeeds!
    let pair_zd = MemoryStreamPair::pair(1024);
    let (r_zd, mut w_zd) = (pair_zd.b.into_halves().0, pair_zd.a.into_halves().1);
    let mut fr_zd = FramedTlsRead::new(r_zd);
    let err_zd = tr.spawner.try_block_on(async {
        w_zd.write_all(&[FLAG_DATA, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4])
            .await
            .unwrap();
        let mut dst = [0u8; 16];
        fr_zd.read(&mut dst).await
    });
    assert_eq!(err_zd, Some(Err(CoreError::Malformed)));

    // Same rejection on FramedEndpointWrite!
    let framed_ep = TlsPaddedEndpoint::framed(EchoEndpoint { rt: tr.clone() }, PadderConfig::tls_detect());
    let err_ep_zd = tr.spawner.try_block_on(async {
        let boxed = framed_ep.open(auth).await.unwrap();
        let (_r, mut w) = boxed.into_halves();
        w.write_all(&[FLAG_DATA, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4])
            .await
    });
    assert_eq!(err_ep_zd, Some(Err(CoreError::Malformed)));

    // Empty `FLAG_END_PADDING` marker (`data_len == 0, pad_len == 0, flags == FLAG_END_PADDING`)
    // transitions cleanly to 0-byte raw passthrough!
    let pair_empty_end = MemoryStreamPair::pair(1024);
    let (r_ee, mut w_ee) = (pair_empty_end.b.into_halves().0, pair_empty_end.a.into_halves().1);
    let mut fr_ee = FramedTlsRead::new(r_ee);
    let res_ee = tr.spawner.try_block_on(async {
        w_ee.write_all(&[FLAG_END_PADDING, 0x00, 0x00, 0x00, 0x00])
            .await
            .unwrap();
        w_ee.write_all(b"RAW_AFTER_EMPTY_END").await.unwrap();
        let mut dst = [0u8; 19];
        fr_ee.read_exact(&mut dst).await?;
        assert_eq!(&dst, b"RAW_AFTER_EMPTY_END");
        assert!(fr_ee.is_passthrough());
        Ok::<(), CoreError>(())
    });
    assert_eq!(res_ee, Some(Ok(())));
}

// ---------------------------------------------------------------------------
// 15. Native PR-0012 `E2eStream` / `E2eStreamWrite` Opcode Padding Integration Tests
// ---------------------------------------------------------------------------

struct CountingTrafficGate {
    ingress_bytes: std::sync::atomic::AtomicU64,
    egress_bytes: std::sync::atomic::AtomicU64,
}

impl CountingTrafficGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ingress_bytes: std::sync::atomic::AtomicU64::new(0),
            egress_bytes: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn ingress(&self) -> u64 {
        self.ingress_bytes.load(std::sync::atomic::Ordering::Acquire)
    }

    fn egress(&self) -> u64 {
        self.egress_bytes.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl TrafficGate for CountingTrafficGate {
    fn check_datagram(&self, _dir: Direction, _bytes: usize) -> DatagramAction {
        DatagramAction::Allow
    }

    fn charge_stream(&self, dir: Direction, bytes: usize) -> StreamAction {
        match dir {
            Direction::Ingress => {
                self.ingress_bytes
                    .fetch_add(bytes as u64, std::sync::atomic::Ordering::AcqRel);
            }
            Direction::Egress => {
                self.egress_bytes
                    .fetch_add(bytes as u64, std::sync::atomic::Ordering::AcqRel);
            }
        }
        StreamAction::Allow
    }
}

struct GatedAllowAllAuthorizer {
    gate: Arc<CountingTrafficGate>,
}

impl Authorizer for GatedAllowAllAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let gate = Arc::clone(&self.gate);
        Box::pin(async move { Ok(Lease::new(Duration::from_secs(60)).with_gate(gate)) })
    }
}

/// Pure Seam 1 wrapper around `MemoryStreamCarrier` capturing exact raw outbound wire bytes
/// written by Originator Core so tests can inspect outer `ST_DATA (0x30)` chunk lengths
/// without importing any private or `__conformance` APIs.
struct WireSpyWrite {
    inner: MemoryStreamWrite,
    wire_tx: Arc<Mutex<Vec<u8>>>,
}

impl StreamWrite for WireSpyWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.wire_tx.lock().unwrap().extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct WireSpyStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    read: MemoryStreamRead,
    write: WireSpyWrite,
}

impl IntoStreamHalves for WireSpyStream {
    type Read = MemoryStreamRead;
    type Write = WireSpyWrite;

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

struct WireSpyCarrier {
    inner: MemoryStreamCarrier,
    wire_tx: Arc<Mutex<Vec<u8>>>,
}

impl StreamCarrier for WireSpyCarrier {
    type Stream = WireSpyStream;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let st = self.inner.dial_stream(locator).await?;
        let caps = st.caps();
        let source_tag = st.source_tag();
        let (read, write) = st.into_halves();
        Ok(WireSpyStream {
            caps,
            source_tag,
            read,
            write: WireSpyWrite {
                inner: write,
                wire_tx: Arc::clone(&self.wire_tx),
            },
        })
    }
}

/// Parses a single outer Confluence Stream `ST_DATA` (`0x30`) frame from `bytes`
/// (`[0x30 | dist:u8 | len:u16 BE | payload[len]]`) and returns `len`.
fn parse_single_outer_st_data_len(bytes: &[u8]) -> usize {
    assert!(
        bytes.len() >= ST_HOP_HEADER,
        "expected outer ST_DATA frame (>= 4B), got {}B",
        bytes.len()
    );
    assert_eq!(bytes[0], 0x30, "expected outer ST_DATA opcode 0x30, got {:#04x}", bytes[0]);
    let body_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    assert_eq!(
        bytes.len(),
        ST_HOP_HEADER + body_len,
        "expected exactly ONE atomic outer ST_DATA frame ({}+{}B), got {}B",
        ST_HOP_HEADER,
        body_len,
        bytes.len()
    );
    body_len
}

struct NativeCoreFixture {
    origin: Arc<ScopeInstance>,
    dest: Arc<ScopeInstance>,
    _node: Arc<Node>,
    _guard: confluence_core::PublishGuard,
    wire_tx: Arc<Mutex<Vec<u8>>>,
    gate: Arc<CountingTrafficGate>,
}

fn setup_native_core_pair(
    tr: &TestRuntime,
    endpoint_name: &str,
    handler: Arc<dyn StreamEndpointHandler>,
) -> NativeCoreFixture {
    let gate = CountingTrafficGate::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_authorizer(Arc::new(GatedAllowAllAuthorizer {
            gate: Arc::clone(&gate),
        }))
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    let (carrier, listener, _mtu) = memory_stream_channel(16_384);
    let wire_tx = Arc::new(Mutex::new(Vec::new()));
    let spy = WireSpyCarrier {
        inner: carrier,
        wire_tx: Arc::clone(&wire_tx),
    };
    origin.register_stream_carrier("mem", spy).unwrap();
    let guard = dest.publish_stream_endpoint(endpoint_name, handler).unwrap();

    let node_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_stream_listener(listener).await;
    }));

    NativeCoreFixture {
        origin,
        dest,
        _node: node,
        _guard: guard,
        wire_tx,
        gate,
    }
}

#[test]
fn native_e2e_tls13_pads_via_st_pad_unmodified_dest_zero_traffic_gate_charge_and_zero_steady_state()
{
    let tr = TestRuntime::new();
    // Completely UNMODIFIED standard Destination StreamEndpointHandler (ZERO Seam 4 wrapper!).
    let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
    let fx = setup_native_core_pair(&tr, "raw-echo", raw_dest);
    let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);

    let ch = tls13_client_hello(380);
    let ccs = tls_ccs();
    let app1 = tls_app_data(140, 0x11);
    let app2 = tls_app_data(210, 0x22);
    let app3 = tls_app_data(260, 0x33);
    let steady1 = tls_app_data(1500, 0x44);
    let steady2 = tls_app_data(3000, 0x55);

    let total_plaintext = (ch.len()
        + ccs.len()
        + app1.len()
        + app2.len()
        + app3.len()
        + steady1.len()
        + steady2.len()) as u64;

    let res = tr.spawner.try_block_on(async {
        let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
        let raw_e2e = origin
            .dial_stream_via(dest.public_key(), "raw-echo", path)
            .await?;

        let mut padded = TlsPaddedStream::from_e2e_native_with_rng(
            raw_e2e,
            PadderConfig::tls_detect(),
            SeededPadRng::new(2027),
        );

        let mut total_wire_pad: u64 = 0;

        // 1. TLS 1.3 ClientHello -> ONE atomic outer ST_DATA chunk carrying [ST_DATA || ST_PAD]!
        let before = wire_tx.lock().unwrap().len();
        padded.write_all(&ch).await?;
        padded.flush().await?;
        let mut echo = vec![0u8; ch.len()];
        padded.read_exact(&mut echo).await?;
        assert_eq!(echo, ch, "unmodified destination must receive exact raw ClientHello");

        let ch_wire_body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
        let ch_pad_wire = ch_wire_body
            .checked_sub(ST_OVERHEAD + ch.len())
            .expect("ClientHello outer ST_DATA must include encrypted e2e::ST_PAD");
        assert!(
            (900..=1400).contains(&(ch.len() + ch_pad_wire)),
            "ClientHello E2E data+pad={} outside 900..=1400",
            ch.len() + ch_pad_wire
        );
        total_wire_pad += ch_pad_wire as u64;

        // 2. CCS + first 3 post-handshake AppData writes -> each carries encrypted e2e::ST_PAD
        for msg in [&ccs, &app1, &app2, &app3] {
            let before = wire_tx.lock().unwrap().len();
            padded.write_all(msg).await?;
            padded.flush().await?;
            let mut echo = vec![0u8; msg.len()];
            padded.read_exact(&mut echo).await?;
            assert_eq!(&echo, msg);

            let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
            let pad_wire = body
                .checked_sub(ST_OVERHEAD + msg.len())
                .expect("handshake/early app write must carry e2e::ST_PAD");
            assert!(pad_wire >= 64, "expected >= 64 B e2e::ST_PAD, got {pad_wire}");
            total_wire_pad += pad_wire as u64;
        }
        assert!(padded.is_passthrough());

        // 3. Steady-state post-handshake AppData writes -> EXACTLY ZERO e2e::ST_PAD bytes!
        for msg in [&steady1, &steady2] {
            let before = wire_tx.lock().unwrap().len();
            padded.write_all(msg).await?;
            padded.flush().await?;
            let mut echo = vec![0u8; msg.len()];
            padded.read_exact(&mut echo).await?;
            assert_eq!(&echo, msg);

            let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
            assert_eq!(
                body,
                ST_OVERHEAD + msg.len(),
                "steady-state write must emit ZERO e2e::ST_PAD bytes on wire"
            );
        }

        // Verify stats match exact wire padding emitted!
        let stats = padded.stats();
        assert!(stats.tls_detected);
        assert!(stats.passthrough);
        assert_eq!(stats.padded_writes, 5);
        assert_eq!(stats.app_bytes, total_plaintext);
        assert_eq!(stats.pad_bytes, total_wire_pad);
        assert!(total_wire_pad > 0);

        // Clean ST_FIN half-close in both directions!
        padded.shutdown().await?;
        let mut eof = [0u8; 8];
        assert_eq!(padded.read(&mut eof).await?, 0);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    tr.spawner.drive_until_idle();

    // Destination TrafficGate MUST charge ONLY real application payload bytes (ZERO e2e::ST_PAD!).
    assert_eq!(gate.ingress(), total_plaintext);
    assert_eq!(gate.egress(), total_plaintext);
}

#[test]
fn native_e2e_non_tls_http_and_ssh_emit_zero_st_pad_on_wire() {
    let tr = TestRuntime::new();

    for (name, opening) in [
        ("HTTP", &b"GET /status HTTP/1.1\r\nHost: example.org\r\n\r\n"[..]),
        ("SSH", &b"SSH-2.0-OpenSSH_9.7\r\n"[..]),
    ] {
        let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
        let fx = setup_native_core_pair(&tr, "plain-echo", raw_dest);
        let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);
        let follow_up = b"second plain application message";

        let res = tr.spawner.try_block_on(async {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let raw_e2e = origin
                .dial_stream_via(dest.public_key(), "plain-echo", path)
                .await?;
            let mut padded = TlsPaddedStream::from_e2e_native_with_rng(
                raw_e2e,
                PadderConfig::tls_detect(),
                SeededPadRng::new(71),
            );

            for msg in [opening, &follow_up[..]] {
                let before = wire_tx.lock().unwrap().len();
                padded.write_all(msg).await?;
                padded.flush().await?;
                let mut echo = vec![0u8; msg.len()];
                padded.read_exact(&mut echo).await?;
                assert_eq!(&echo[..], msg);

                let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
                assert_eq!(
                    body,
                    ST_OVERHEAD + msg.len(),
                    "{name}: non-TLS stream must emit ZERO e2e::ST_PAD on wire"
                );
            }
            assert!(!padded.stats().tls_detected);
            assert!(padded.is_passthrough());
            assert_eq!(padded.stats().pad_bytes, 0);

            padded.shutdown().await?;
            assert_eq!(padded.read(&mut [0u8; 4]).await?, 0);
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
        tr.spawner.drive_until_idle();

        let expected = (opening.len() + follow_up.len()) as u64;
        assert_eq!(gate.ingress(), expected);
        assert_eq!(gate.egress(), expected);
    }
}

#[test]
fn native_e2e_first_n_and_starttls_work_against_unmodified_destination() {
    let tr = TestRuntime::new();

    // Case A: FirstN { writes: 4, min_pad: 64, max_pad: 200 } over native E2eStream
    {
        let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
        let fx = setup_native_core_pair(&tr, "firstn-echo", raw_dest);
        let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);
        let msg = b"first-n opaque payload chunk";

        let res = tr.spawner.try_block_on(async {
            let path = ExplicitPath::direct(1, "mem", b"dest".to_vec());
            let raw_e2e = origin
                .dial_stream_via(dest.public_key(), "firstn-echo", path)
                .await?;
            let mut padded = TlsPaddedStream::from_e2e_native_with_rng(
                raw_e2e,
                PadderConfig::first_n(4, 64, 200),
                SeededPadRng::new(81),
            );

            for idx in 0..6 {
                let before = wire_tx.lock().unwrap().len();
                padded.write_all(msg).await?;
                padded.flush().await?;
                let mut echo = vec![0u8; msg.len()];
                padded.read_exact(&mut echo).await?;
                assert_eq!(&echo[..], msg);

                let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
                let pad_wire = body - (ST_OVERHEAD + msg.len());
                if idx < 4 {
                    assert!(
                        (64..=200).contains(&pad_wire),
                        "FirstN write {idx}: expected pad in 64..=200, got {pad_wire}"
                    );
                } else {
                    assert_eq!(pad_wire, 0, "FirstN write {idx} must emit 0 pad");
                }
            }
            assert!(padded.is_passthrough());
            assert_eq!(padded.stats().padded_writes, 4);
            padded.shutdown().await?;
            assert_eq!(padded.read(&mut [0u8; 4]).await?, 0);
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
        tr.spawner.drive_until_idle();
        assert_eq!(gate.ingress(), (msg.len() * 6) as u64);
    }

    // Case B: STARTTLS (`probe_writes = 4`) over native E2eStream against unmodified Destination
    {
        let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
        let fx = setup_native_core_pair(&tr, "starttls-echo", raw_dest);
        let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);

        let ehlo = b"EHLO client.example\r\n";
        let starttls = b"STARTTLS\r\n";
        let ch = tls13_client_hello(300);
        let app1 = tls_app_data(120, 1);
        let app2 = tls_app_data(120, 2);
        let app3 = tls_app_data(120, 3);
        let steady = tls_app_data(400, 4);
        let total_plain = (ehlo.len()
            + starttls.len()
            + ch.len()
            + app1.len()
            + app2.len()
            + app3.len()
            + steady.len()) as u64;

        let res = tr.spawner.try_block_on(async {
            let path = ExplicitPath::direct(2, "mem", b"dest".to_vec());
            let raw_e2e = origin
                .dial_stream_via(dest.public_key(), "starttls-echo", path)
                .await?;
            let mut padded = TlsPaddedStream::from_e2e_native_with_rng(
                raw_e2e,
                PadderConfig::starttls(4),
                SeededPadRng::new(82),
            );

            // Plaintext SMTP greeting -> 0 pad on wire
            for plain in [&ehlo[..], &starttls[..]] {
                let before = wire_tx.lock().unwrap().len();
                padded.write_all(plain).await?;
                padded.flush().await?;
                let mut echo = vec![0u8; plain.len()];
                padded.read_exact(&mut echo).await?;
                assert_eq!(&echo[..], plain);
                let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
                assert_eq!(body, ST_OVERHEAD + plain.len());
            }

            // Upgrade to TLS 1.3 ClientHello -> padded via e2e::ST_PAD!
            let before = wire_tx.lock().unwrap().len();
            padded.write_all(&ch).await?;
            padded.flush().await?;
            let mut echo_ch = vec![0u8; ch.len()];
            padded.read_exact(&mut echo_ch).await?;
            assert_eq!(echo_ch, ch);
            let ch_body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
            let ch_pad = ch_body - (ST_OVERHEAD + ch.len());
            assert!((900..=1400).contains(&(ch.len() + ch_pad)));

            // 3 post-handshake AppData writes -> padded via e2e::ST_PAD
            for msg in [&app1, &app2, &app3] {
                let before = wire_tx.lock().unwrap().len();
                padded.write_all(msg).await?;
                padded.flush().await?;
                let mut echo = vec![0u8; msg.len()];
                padded.read_exact(&mut echo).await?;
                assert_eq!(&echo, msg);
                let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
                assert!(body - (ST_OVERHEAD + msg.len()) >= 64);
            }
            assert!(padded.is_passthrough());

            // Steady state -> 0 pad on wire
            let before = wire_tx.lock().unwrap().len();
            padded.write_all(&steady).await?;
            padded.flush().await?;
            let mut echo_st = vec![0u8; steady.len()];
            padded.read_exact(&mut echo_st).await?;
            assert_eq!(echo_st, steady);
            let st_body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
            assert_eq!(st_body, ST_OVERHEAD + steady.len());

            padded.shutdown().await?;
            assert_eq!(padded.read(&mut [0u8; 4]).await?, 0);
            Ok::<(), CoreError>(())
        });
        assert_eq!(res, Some(Ok(())));
        tr.spawner.drive_until_idle();
        assert_eq!(gate.ingress(), total_plain);
    }
}

#[test]
fn native_e2e_stream_and_write_half_direct_sink_constructors() {
    let tr = TestRuntime::new();
    let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
    let fx = setup_native_core_pair(&tr, "direct-sink", raw_dest);
    let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);

    let res = tr.spawner.try_block_on(async {
        // 1. Direct `impl PaddedWriteSink for E2eStream` (calling `PaddedWriteSinkExt::write_padded`)
        let path1 = ExplicitPath::direct(1, "mem", b"dest".to_vec());
        let mut e2e_direct = origin
            .dial_stream_via(dest.public_key(), "direct-sink", path1)
            .await?;
        assert_eq!(PaddedWriteSink::pad_overhead(&e2e_direct), ST_OVERHEAD);
        let before = wire_tx.lock().unwrap().len();
        let n = e2e_direct.write_padded(b"direct-st-pad", 128).await?;
        assert_eq!(n, 13);
        e2e_direct.flush_padded().await?;
        let mut echo = [0u8; 13];
        e2e_direct.read_exact(&mut echo).await?;
        assert_eq!(&echo, b"direct-st-pad");
        let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
        assert_eq!(body, ST_OVERHEAD + 13 + 128);
        e2e_direct.shutdown_padded().await?;
        assert_eq!(e2e_direct.read(&mut [0u8; 4]).await?, 0);

        // 2. `TlsPaddedWrite::from_e2e_write` + `TlsPaddedStream::from_e2e_native` (OS CSPRNG defaults)
        let path2 = ExplicitPath::direct(2, "mem", b"dest".to_vec());
        let e2e_split = origin
            .dial_stream_via(dest.public_key(), "direct-sink", path2)
            .await?;
        let (mut r, w_raw) = e2e_split.split();
        let mut w = TlsPaddedWrite::from_e2e_write(w_raw, PadderConfig::tls_detect());
        let ch = tls13_client_hello(250);
        w.write_all(&ch).await?;
        w.flush().await?;
        let mut got = vec![0u8; ch.len()];
        r.read_exact(&mut got).await?;
        assert_eq!(got, ch);
        assert!(w.stats().tls_detected);
        assert!(w.stats().pad_bytes >= 64);
        w.shutdown().await?;
        assert_eq!(r.read(&mut [0u8; 4]).await?, 0);

        let path3 = ExplicitPath::direct(3, "mem", b"dest".to_vec());
        let e2e_native = origin
            .dial_stream_via(dest.public_key(), "direct-sink", path3)
            .await?;
        let mut st = TlsPaddedStream::from_e2e_native(e2e_native, PadderConfig::tls_detect());
        st.write_all(&ch).await?;
        st.flush().await?;
        let mut got2 = vec![0u8; ch.len()];
        st.read_exact(&mut got2).await?;
        assert_eq!(got2, ch);
        assert!(st.stats().tls_detected);
        st.shutdown().await?;
        assert_eq!(st.read(&mut [0u8; 4]).await?, 0);

        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    tr.spawner.drive_until_idle();
    assert_eq!(gate.ingress(), (13 + 255 + 255) as u64);
}

// ---------------------------------------------------------------------------
// 13. Optional `serde` Config Serialization Round-Trip
// ---------------------------------------------------------------------------

#[cfg(feature = "serde")]
#[test]
fn serde_config_modes_round_trip() {
    let configs = [
        PadderConfig::tls_detect(),
        PadderConfig::starttls(4),
        PadderConfig::first_n(8, 64, 256),
        PadderConfig::disabled(),
        PadderConfig::new(PadderMode::TlsDetect(TlsDetectConfig {
            probe_writes: 3,
            handshake_target_min: 800,
            handshake_target_max: 1300,
            min_pad: 32,
            max_pad: 1000,
            handshake_split_threshold: 1200,
            handshake_chunk_min: 300,
            handshake_chunk_max: 900,
            post_handshake_app_writes: 2,
            max_padded_writes: 6,
        })),
    ];

    for cfg in configs {
        let json = serde_json::to_string(&cfg).unwrap();
        let back: PadderConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
        assert!(back.validate().is_ok());
    }
}

#[test]
fn native_e2e_staged_tls_padder_confirm_with_data_padded() {
    let tr = TestRuntime::new();
    let raw_dest = Arc::new(EchoEndpoint { rt: tr.clone() });
    let fx = setup_native_core_pair(&tr, "staged-pad", raw_dest);
    let (origin, dest, wire_tx, gate) = (&fx.origin, &fx.dest, &fx.wire_tx, &fx.gate);

    let ch = tls13_client_hello(300);
    let app1 = tls_app_data(120, 1);
    let app2 = tls_app_data(120, 2);
    let app3 = tls_app_data(120, 3);
    let steady = tls_app_data(400, 4);
    let short_tls_prefix = &[0x16u8, 0x03, 0x01];
    let plain_http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    let res = tr.spawner.try_block_on(async {
        // 1. Staged TLS ClientHello -> atomic e2e::ST_DATA(seq=0) + e2e::ST_PAD(seq=1)
        let staged = origin
            .dial_stream_staged_via(
                dest.public_key(),
                "staged-pad",
                ExplicitPath::direct(1, "mem", b"dest".to_vec()),
            )
            .await?;
        let sp = StagedTlsPadder::plan_initial_with_rng(
            PadderConfig::tls_detect(),
            SeededPadRng::new(91),
            &ch,
            staged.max_confirm_data_size(),
            ST_OVERHEAD,
        );
        let take = sp.initial_slice_len();
        let pad_len = sp.pad_len();
        assert_eq!(take, ch.len());
        assert!(pad_len >= 64);

        let before = wire_tx.lock().unwrap().len();
        let (e2e, consumed) = staged.confirm_with_data_padded(&ch[..take], pad_len).await?;
        assert_eq!(consumed, take);
        let confirm_body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before..]);
        assert_eq!(
            confirm_body,
            ST_OVERHEAD + take + pad_len,
            "confirm flight must coalesce e2e::ST_DATA(seq=0) + e2e::ST_PAD(seq=1)"
        );

        let (mut r, raw_w) = e2e.split();
        let (mut w, handled) = sp.commit_into_write(raw_w, &ch[..consumed]);
        assert_eq!(handled, ch.len());
        assert!(w.stats().tls_detected);
        assert_eq!(w.stats().padded_writes, 1);
        assert_eq!(w.stats().pad_bytes, pad_len as u64);

        let mut echo_ch = vec![0u8; ch.len()];
        r.read_exact(&mut echo_ch).await?;
        assert_eq!(echo_ch, ch);

        for msg in [&app1, &app2, &app3] {
            let b = wire_tx.lock().unwrap().len();
            w.write_all(msg).await?;
            w.flush().await?;
            let mut echo = vec![0u8; msg.len()];
            r.read_exact(&mut echo).await?;
            assert_eq!(echo, *msg);
            let body = parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[b..]);
            assert!(body - (ST_OVERHEAD + msg.len()) >= 64);
        }
        assert!(w.is_passthrough());

        let b = wire_tx.lock().unwrap().len();
        w.write_all(&steady).await?;
        w.flush().await?;
        let mut echo_st = vec![0u8; steady.len()];
        r.read_exact(&mut echo_st).await?;
        assert_eq!(echo_st, steady);
        assert_eq!(
            parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[b..]),
            ST_OVERHEAD + steady.len()
        );
        w.shutdown().await?;
        assert_eq!(r.read(&mut [0u8; 4]).await?, 0);

        // 2. `< 5 B` valid TLS prefix buffered in StagedTlsPadder and flushed cleanly after confirm.
        let staged2 = origin
            .dial_stream_staged_via(
                dest.public_key(),
                "staged-pad",
                ExplicitPath::direct(2, "mem", b"dest".to_vec()),
            )
            .await?;
        let sp2 = StagedTlsPadder::plan_initial_with_rng(
            PadderConfig::tls_detect(),
            SeededPadRng::new(92),
            short_tls_prefix,
            staged2.max_confirm_data_size(),
            ST_OVERHEAD,
        );
        assert_eq!(sp2.initial_slice_len(), 0);
        assert_eq!(sp2.pad_len(), 0);
        let (e2e2, consumed2) = staged2.confirm_with_data_padded(&[], 0).await?;
        assert_eq!(consumed2, 0);
        let (mut r2, raw_w2) = e2e2.split();
        let (mut w2, handled2) = sp2.commit_into_write(raw_w2, &[]);
        assert_eq!(handled2, short_tls_prefix.len());
        w2.flush().await?;
        let mut echo_short = [0u8; 3];
        r2.read_exact(&mut echo_short).await?;
        assert_eq!(&echo_short, short_tls_prefix);
        assert!(!w2.stats().tls_detected);
        assert_eq!(w2.stats().pad_bytes, 0);
        w2.shutdown().await?;
        assert_eq!(r2.read(&mut [0u8; 4]).await?, 0);

        // 3. Plain non-TLS opening -> 0 pad on confirm flight and immediate passthrough.
        let staged3 = origin
            .dial_stream_staged_via(
                dest.public_key(),
                "staged-pad",
                ExplicitPath::direct(3, "mem", b"dest".to_vec()),
            )
            .await?;
        let sp3 = StagedTlsPadder::plan_initial_with_rng(
            PadderConfig::tls_detect(),
            SeededPadRng::new(93),
            plain_http,
            staged3.max_confirm_data_size(),
            ST_OVERHEAD,
        );
        assert_eq!(sp3.initial_slice_len(), plain_http.len());
        assert_eq!(sp3.pad_len(), 0);
        let before3 = wire_tx.lock().unwrap().len();
        let (e2e3, consumed3) = staged3.confirm_with_data_padded(plain_http, 0).await?;
        assert_eq!(consumed3, plain_http.len());
        assert_eq!(
            parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before3..]),
            ST_OVERHEAD + plain_http.len()
        );
        let (mut r3, raw_w3) = e2e3.split();
        let (mut w3, handled3) = sp3.commit_into_write(raw_w3, plain_http);
        assert_eq!(handled3, plain_http.len());
        assert!(w3.is_passthrough());
        let mut echo_http = vec![0u8; plain_http.len()];
        r3.read_exact(&mut echo_http).await?;
        assert_eq!(echo_http, plain_http);
        w3.shutdown().await?;
        assert_eq!(r3.read(&mut [0u8; 4]).await?, 0);

        // 4. Post-quantum TLS 1.3 ClientHello (~1,750 B > handshake_split_threshold 1400 B)
        // must NOT split across OPEN_OK; the entire ClientHello + random e2e::ST_PAD must
        // fit in the single 1.0 RTT confirmation flight!
        let pq_ch = tls13_client_hello(1750);
        let staged4 = origin
            .dial_stream_staged_via(
                dest.public_key(),
                "staged-pad",
                ExplicitPath::direct(4, "mem", b"dest".to_vec()),
            )
            .await?;
        let sp4 = StagedTlsPadder::plan_initial_with_rng(
            PadderConfig::tls_detect(),
            SeededPadRng::new(94),
            &pq_ch,
            staged4.max_confirm_data_size(),
            ST_OVERHEAD,
        );
        assert_eq!(
            sp4.initial_slice_len(),
            pq_ch.len(),
            "PQ ClientHello must not be split across OPEN_OK on staged confirmation"
        );
        assert!(
            sp4.pad_len() >= 64,
            "PQ ClientHello must still emit random e2e::ST_PAD on seq=1"
        );
        let before4 = wire_tx.lock().unwrap().len();
        let (e2e4, consumed4) = staged4
            .confirm_with_data_padded(&pq_ch[..sp4.initial_slice_len()], sp4.pad_len())
            .await?;
        assert_eq!(consumed4, pq_ch.len());
        assert_eq!(
            parse_single_outer_st_data_len(&wire_tx.lock().unwrap()[before4..]),
            ST_OVERHEAD + pq_ch.len() + sp4.pad_len()
        );
        let (mut r4, raw_w4) = e2e4.split();
        let (mut w4, handled4) = sp4.commit_into_write(raw_w4, &pq_ch[..consumed4]);
        assert_eq!(handled4, pq_ch.len());
        assert!(w4.stats().tls_detected);
        assert_eq!(w4.stats().burst_splits, 0);
        let mut echo_pq = vec![0u8; pq_ch.len()];
        r4.read_exact(&mut echo_pq).await?;
        assert_eq!(echo_pq, pq_ch);
        w4.shutdown().await?;
        assert_eq!(r4.read(&mut [0u8; 4]).await?, 0);

        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
    tr.spawner.drive_until_idle();
    let pq_len = tls13_client_hello(1750).len();
    let expected = (ch.len()
        + app1.len()
        + app2.len()
        + app3.len()
        + steady.len()
        + short_tls_prefix.len()
        + plain_http.len()
        + pq_len) as u64;
    assert_eq!(gate.ingress(), expected);
}
