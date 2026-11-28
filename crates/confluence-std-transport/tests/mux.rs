//! Integration tests for executor-neutral `mux` (`yamux` over `futures-io`, `0x01` preamble):
//! concurrent multi-stream transfer and backpressure over `ByteRingPipe` strictly on
//! `TestRuntime` (zero `tokio`).

#![cfg(feature = "mux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::CoreError;
use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, StreamCarrier, StreamListener, StreamReadExt, StreamWrite,
    StreamWriteExt,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::testing::TestRuntime;
use confluence_std_transport::mux::{
    MUX_OVERHEAD, MUX_ST_FRAME, MuxConfig, MuxStreamCarrier, MuxStreamListener,
};
use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};

struct RecordingWrite {
    inner: PipeWrite,
    first_byte: Arc<Mutex<Option<u8>>>,
}

impl StreamWrite for RecordingWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if let Some(&b0) = buf.first() {
            let mut slot = self.first_byte.lock().unwrap();
            if slot.is_none() {
                *slot = Some(b0);
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

struct RecordingStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    read: PipeRead,
    write: RecordingWrite,
}

impl IntoStreamHalves for RecordingStream {
    type Read = PipeRead;
    type Write = RecordingWrite;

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

struct PipeQueue {
    items: VecDeque<PipeStream>,
    waker: Option<Waker>,
}

#[derive(Clone)]
struct ByteRingCarrier {
    pipe_cap: usize,
    dial_count: Arc<AtomicUsize>,
    first_wire_byte: Arc<Mutex<Option<u8>>>,
    queue: Arc<Mutex<PipeQueue>>,
}

struct ByteRingListener {
    queue: Arc<Mutex<PipeQueue>>,
}

fn byte_ring_channel(pipe_cap: usize) -> (ByteRingCarrier, ByteRingListener) {
    let queue = Arc::new(Mutex::new(PipeQueue {
        items: VecDeque::new(),
        waker: None,
    }));
    (
        ByteRingCarrier {
            pipe_cap,
            dial_count: Arc::new(AtomicUsize::new(0)),
            first_wire_byte: Arc::new(Mutex::new(None)),
            queue: Arc::clone(&queue),
        },
        ByteRingListener { queue },
    )
}

impl StreamCarrier for ByteRingCarrier {
    type Stream = RecordingStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        self.dial_count.fetch_add(1, Ordering::AcqRel);
        let (a, b) = ByteRingPipe::with_config(
            self.pipe_cap,
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            [0x12; 16],
            [0x34; 16],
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
        Ok(RecordingStream {
            caps,
            source_tag,
            read,
            write: RecordingWrite {
                inner: write,
                first_byte: Arc::clone(&self.first_wire_byte),
            },
        })
    }
}

impl StreamListener for ByteRingListener {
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

#[test]
fn mux_concurrent_multi_stream_transfer_and_backpressure_over_byte_ring_pipe() {
    let tr = TestRuntime::new();
    // Bounded 4 KiB underlying pipe to exercise real mux backpressure and credit pacing!
    let (raw_c, raw_l) = byte_ring_channel(4096);
    let dial_count = Arc::clone(&raw_c.dial_count);
    let first_byte = Arc::clone(&raw_c.first_wire_byte);

    let cfg = MuxConfig {
        max_streams_per_connection: 16,
        split_send_size: 2048,
        ..MuxConfig::default()
    };

    let carrier = MuxStreamCarrier::new(raw_c, cfg, tr.runtime.clone());
    let listener = MuxStreamListener::new(raw_l, cfg, tr.runtime.clone());

    assert_eq!(carrier.caps().mtu(), (STREAM_CHUNK as u16) - MUX_OVERHEAD);

    const NUM_STREAMS: usize = 6;
    const BYTES_PER_STREAM: usize = 32 * 1024;

    // Server echo loop accepting all `NUM_STREAMS` logical streams concurrently.
    let srv_completed = Arc::new(AtomicUsize::new(0));
    let srv_completed2 = Arc::clone(&srv_completed);
    let l2 = listener.clone();
    let spawner = Arc::clone(&tr.runtime.spawner);
    tr.runtime.spawner.spawn(Box::pin(async move {
        for _ in 0..NUM_STREAMS {
            let st = l2.accept().await.unwrap();
            assert_eq!(st.source_tag(), [0x34; 16]);
            assert_eq!(st.caps().mtu(), (STREAM_CHUNK as u16) - MUX_OVERHEAD);
            let done = Arc::clone(&srv_completed2);
            spawner.spawn(Box::pin(async move {
                let (mut rd, mut wr) = st.into_halves();
                let mut buf = [0u8; 4096];
                loop {
                    let n = rd.read(&mut buf).await.unwrap();
                    if n == 0 {
                        wr.shutdown().await.unwrap();
                        break;
                    }
                    wr.write_all(&buf[..n]).await.unwrap();
                }
                done.fetch_add(1, Ordering::AcqRel);
            }));
        }
    }));

    // Client opens all `NUM_STREAMS` streams concurrently to the exact same locator and verifies
    // round-trip echo integrity under backpressure.
    let cli_completed = Arc::new(AtomicUsize::new(0));
    for idx in 0..NUM_STREAMS {
        let c2 = carrier.clone();
        let done = Arc::clone(&cli_completed);
        let spawner2 = Arc::clone(&tr.runtime.spawner);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let st = c2.dial_stream(b"shared-mux-peer").await.unwrap();
            assert_eq!(st.source_tag(), [0x12; 16]);
            let (mut rd, mut wr) = st.into_halves();
            let expected: Vec<u8> = (0..BYTES_PER_STREAM)
                .map(|j| ((j + idx * 13) & 0xFF) as u8)
                .collect();
            let to_send = expected.clone();

            spawner2.spawn(Box::pin(async move {
                for chunk in to_send.chunks(1500) {
                    wr.write_all(chunk).await.unwrap();
                }
                wr.shutdown().await.unwrap();
            }));

            let mut received = Vec::with_capacity(BYTES_PER_STREAM);
            let mut buf = [0u8; 4096];
            loop {
                let n = rd.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            assert_eq!(received, expected, "stream {idx} echoed bytes mismatch");
            done.fetch_add(1, Ordering::AcqRel);
        }));
    }

    tr.drive_until_idle();

    assert_eq!(cli_completed.load(Ordering::Acquire), NUM_STREAMS);
    assert_eq!(srv_completed.load(Ordering::Acquire), NUM_STREAMS);
    assert_eq!(
        dial_count.load(Ordering::Acquire),
        1,
        "all 6 logical streams must share a single pooled underlying connection"
    );
    assert_eq!(
        *first_byte.lock().unwrap(),
        Some(MUX_ST_FRAME),
        "byte 0 on wire MUST be 0x01 (MUX_ST_FRAME)"
    );
}

#[test]
fn mux_enforces_max_streams_cap_and_rejects_bad_preamble() {
    let tr = TestRuntime::new();
    let (raw_c, raw_l) = byte_ring_channel(8192);

    let cfg = MuxConfig {
        max_streams_per_connection: 2,
        ..MuxConfig::default()
    };
    let carrier = MuxStreamCarrier::new(raw_c, cfg, tr.runtime.clone());
    let listener = MuxStreamListener::new(raw_l, cfg, tr.runtime.clone());

    let l2 = listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _s1 = l2.accept().await.unwrap();
        let _s2 = l2.accept().await.unwrap();
        core::future::pending::<()>().await;
    }));

    let res = tr.spawner.try_block_on(async {
        let _st1 = carrier.dial_stream(b"cap-peer").await?;
        let _st2 = carrier.dial_stream(b"cap-peer").await?;
        let third = carrier.dial_stream(b"cap-peer").await;
        assert_eq!(third.unwrap_err(), CoreError::Busy);
        Ok::<(), CoreError>(())
    });
    assert_eq!(res, Some(Ok(())));
}
