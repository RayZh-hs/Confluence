//! Executor-neutral `yamux` stream multiplexer Seam 1 wrapper (`0x01` `MUX_ST_FRAME`,
//! extension [`MUX_STREAM_EXTENSION`]).
//!
//! Bridges Core's [`StreamRead`] / [`StreamWrite`] directly to `yamux` over `futures-io` and
//! drives every pooled connection, idle timeout, and graceful close drain strictly on Core's
//! injected [`confluence_core::runtime::Runtime`] (`Clock` + `TaskSpawner`) with **zero**
//! `tokio` dependency.
//!
//! Every pooled underlying stream begins with a single [`MUX_ST_FRAME`] (`0x01`) local
//! discriminator preamble so `0xFF` extension demuxers can route multiplexed streams cleanly
//! alongside Core (`0x11`), TLS (`0x16`), and other extensions.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::CoreError;
use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, PadPolicy, StreamCarrier, StreamListener, StreamRead,
    StreamReadExt, StreamWrite, StreamWriteExt,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_std_util::time::with_clock_timeout;

use crate::sync::{
    AsyncLock, BoundedQueue, NotifyFlag, OneshotSender, OwnedWakeListener, PermitPool,
    QueuePushError, SharedPadPolicyOverride, StreamHalvesIo, WakeSignal, io_to_core_error,
    lock_unpoisoned, oneshot_channel, sleep_or_shutdown,
};

/// Extension name used when multiplexing `MuxStream` over a `0xFF` extension demuxer.
pub const MUX_STREAM_EXTENSION: &str = "confluence-std-mux-v1";
/// Local `MuxStream` opcode: initial stream preamble byte.
pub const MUX_ST_FRAME: u8 = 0x01;

/// Per-frame `yamux` header overhead in bytes (`12 B`).
pub const MUX_OVERHEAD: u16 = 12;

const DEFAULT_MAX_CONNECTIONS: usize = 256;
const DEFAULT_MAX_STREAMS_PER_CONNECTION: usize = 128;
const DEFAULT_MAX_CONNECTION_RECV_WINDOW: usize = 64 * 1024 * 1024;
const DEFAULT_ACCEPT_QUEUE_CAP: usize = 256;
const DEFAULT_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_CHANNEL_CAP: usize = 64;
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

const YAMUX_HEADER_LEN: usize = 12;
const YAMUX_TAG_DATA: u8 = 0;
const YAMUX_TAG_WINDOW_UPDATE: u8 = 1;
const YAMUX_TAG_GO_AWAY: u8 = 3;
const YAMUX_FLAG_FIN: u16 = 0x0004;
const YAMUX_FLAG_RST: u16 = 0x0008;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Resource limits and `yamux` tuning parameters for [`MuxStreamCarrier`] and [`MuxStreamListener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxConfig {
    /// Maximum concurrent pooled outbound or accepted inbound underlying connections (default: `256`).
    pub max_connections: usize,
    /// Maximum concurrent logical sub-streams per pooled underlying connection (default: `128`).
    pub max_streams_per_connection: usize,
    /// Upper cap on total `yamux` receive window bytes per connection (default: `64 MiB`).
    ///
    /// Automatically clamped to at least `256 KiB * max_streams_per_connection` as required by `yamux`.
    pub max_connection_receive_window: usize,
    /// Maximum data payload bytes per `yamux` DATA frame (default: `16_384`).
    pub split_send_size: usize,
    /// Bounded ready sub-stream queue capacity on [`MuxStreamListener`] (default: `256`).
    pub accept_queue_cap: usize,
    /// Maximum time an inbound pooled connection may remain idle with zero live sub-streams
    /// (default: `30 s`).
    pub idle_connection_timeout: Duration,
    /// Upper bound on graceful `yamux` connection close drain when shutting down (default: `2 s`).
    pub close_drain_timeout: Duration,
    /// Timeout for reading/writing the initial `0x01` (`MUX_ST_FRAME`) connection preamble
    /// (default: `5 s`).
    pub preamble_timeout: Duration,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_streams_per_connection: DEFAULT_MAX_STREAMS_PER_CONNECTION,
            max_connection_receive_window: DEFAULT_MAX_CONNECTION_RECV_WINDOW,
            split_send_size: STREAM_CHUNK,
            accept_queue_cap: DEFAULT_ACCEPT_QUEUE_CAP,
            idle_connection_timeout: DEFAULT_IDLE_CONNECTION_TIMEOUT,
            close_drain_timeout: DEFAULT_CLOSE_DRAIN_TIMEOUT,
            preamble_timeout: DEFAULT_PREAMBLE_TIMEOUT,
        }
    }
}

impl MuxConfig {
    /// Returns a copy with all fields clamped to safe positive bounds.
    #[must_use]
    pub fn clamped(self) -> Self {
        let max_streams = self.max_streams_per_connection.max(1);
        let min_win = max_streams.saturating_mul(yamux::DEFAULT_CREDIT as usize);
        Self {
            max_connections: self.max_connections.max(1),
            max_streams_per_connection: max_streams,
            max_connection_receive_window: self.max_connection_receive_window.max(min_win),
            split_send_size: self.split_send_size.max(1024),
            accept_queue_cap: self.accept_queue_cap.max(1),
            idle_connection_timeout: self.idle_connection_timeout.max(Duration::from_millis(1)),
            close_drain_timeout: self.close_drain_timeout.max(Duration::from_millis(1)),
            preamble_timeout: self.preamble_timeout.max(Duration::from_millis(1)),
        }
    }

    fn to_yamux_config(self) -> yamux::Config {
        let mut cfg = yamux::Config::default();
        cfg.set_max_num_streams(self.max_streams_per_connection);
        cfg.set_max_connection_receive_window(Some(self.max_connection_receive_window));
        cfg.set_split_send_size(self.split_send_size);
        cfg.set_read_after_close(true);
        cfg
    }
}

fn map_yamux_error(err: yamux::ConnectionError) -> CoreError {
    match err {
        yamux::ConnectionError::Io(io_err) => io_to_core_error(io_err, "mux"),
        yamux::ConnectionError::Closed => CoreError::Closed,
        yamux::ConnectionError::TooManyStreams => CoreError::Busy,
        yamux::ConnectionError::Decode(_) => CoreError::Malformed,
        other => CoreError::CarrierFailure {
            message: format!("yamux connection error: {other}"),
            transient: false,
        },
    }
}

// ---------------------------------------------------------------------------
// Connection Tracking, Flush Barriers & FIN vs RST Sniffing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamCloseCause {
    Fin,
    Reset,
}

struct CloseCauseTable {
    live_streams: HashSet<u32>,
    causes: HashMap<u32, StreamCloseCause>,
    non_live_order: VecDeque<u32>,
    max_non_live: usize,
}

impl CloseCauseTable {
    fn new(max_non_live: usize) -> Self {
        Self {
            live_streams: HashSet::new(),
            causes: HashMap::new(),
            non_live_order: VecDeque::new(),
            max_non_live: max_non_live.max(16),
        }
    }

    fn mark_live(&mut self, stream_id: u32) {
        if stream_id != 0 {
            self.live_streams.insert(stream_id);
        }
    }

    fn record(&mut self, stream_id: u32, cause: StreamCloseCause) {
        if stream_id == 0 {
            return;
        }
        if self.live_streams.contains(&stream_id) {
            match (self.causes.get(&stream_id), cause) {
                (Some(StreamCloseCause::Reset), StreamCloseCause::Fin) => {}
                _ => {
                    self.causes.insert(stream_id, cause);
                }
            }
            return;
        }
        if self.causes.contains_key(&stream_id) {
            match (self.causes.get(&stream_id), cause) {
                (Some(StreamCloseCause::Reset), StreamCloseCause::Fin) => {}
                _ => {
                    self.causes.insert(stream_id, cause);
                }
            }
            return;
        }
        while self.non_live_order.len() >= self.max_non_live {
            if let Some(oldest) = self.non_live_order.pop_front() {
                if !self.live_streams.contains(&oldest) {
                    self.causes.remove(&oldest);
                }
            }
        }
        self.non_live_order.push_back(stream_id);
        self.causes.insert(stream_id, cause);
    }

    fn get(&self, stream_id: u32) -> Option<StreamCloseCause> {
        self.causes.get(&stream_id).copied()
    }

    fn remove(&mut self, stream_id: u32) {
        if stream_id != 0 {
            self.live_streams.remove(&stream_id);
            self.causes.remove(&stream_id);
        }
    }
}

struct MuxConnTrack {
    dead: AtomicBool,
    terminal_error: Mutex<Option<CoreError>>,
    write_blocked: AtomicBool,
    flushed_epoch: AtomicU64,
    flush_barrier_req: AtomicU64,
    flush_barrier_done: AtomicU64,
    pending_retires: AtomicUsize,
    driver_wake: Arc<WakeSignal>,
    flush_done_wake: Arc<WakeSignal>,
    close_causes: Mutex<CloseCauseTable>,
}

impl MuxConnTrack {
    fn new(max_streams: usize) -> Arc<Self> {
        Arc::new(Self {
            dead: AtomicBool::new(false),
            terminal_error: Mutex::new(None),
            write_blocked: AtomicBool::new(false),
            flushed_epoch: AtomicU64::new(0),
            flush_barrier_req: AtomicU64::new(0),
            flush_barrier_done: AtomicU64::new(0),
            pending_retires: AtomicUsize::new(0),
            driver_wake: Arc::new(WakeSignal::new()),
            flush_done_wake: Arc::new(WakeSignal::new()),
            close_causes: Mutex::new(CloseCauseTable::new(
                max_streams.saturating_mul(4).max(64),
            )),
        })
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn mark_dead(&self, err: CoreError) {
        let mut slot = lock_unpoisoned(&self.terminal_error);
        if slot.is_none() {
            *slot = Some(err);
        }
        drop(slot);
        self.dead.store(true, Ordering::Release);
        self.flush_done_wake.notify();
        self.driver_wake.notify();
    }

    fn terminal_error(&self) -> CoreError {
        lock_unpoisoned(&self.terminal_error)
            .clone()
            .unwrap_or(CoreError::UnexpectedEof)
    }

    fn request_flush_barrier(&self) -> u64 {
        let seq = self.flush_barrier_req.fetch_add(1, Ordering::AcqRel) + 1;
        self.driver_wake.notify();
        seq
    }

    fn complete_flush_barrier(&self, up_to: u64) {
        let prev = self.flush_barrier_done.fetch_max(up_to, Ordering::AcqRel);
        if up_to > prev {
            self.flush_done_wake.notify();
        }
    }

    fn mark_stream_live(&self, stream_id: u32) {
        lock_unpoisoned(&self.close_causes).mark_live(stream_id);
    }

    fn record_stream_cause(&self, stream_id: u32, cause: StreamCloseCause) {
        lock_unpoisoned(&self.close_causes).record(stream_id, cause);
    }

    fn close_cause(&self, stream_id: u32) -> Option<StreamCloseCause> {
        lock_unpoisoned(&self.close_causes).get(stream_id)
    }

    fn remove_stream_cause(&self, stream_id: u32) {
        lock_unpoisoned(&self.close_causes).remove(stream_id);
    }
}

/// Passive Yamux RX frame header parser capturing per-stream `FIN` vs `RST` flags so
/// [`MuxStreamRead::poll_read`] distinguishes clean peer half-close (`Ok(0)`) from abrupt
/// reset (`CoreError::UnexpectedEof`).
struct YamuxRxSniffer {
    hdr: [u8; YAMUX_HEADER_LEN],
    hdr_pos: usize,
    skip_body: usize,
}

impl YamuxRxSniffer {
    const fn new() -> Self {
        Self {
            hdr: [0u8; YAMUX_HEADER_LEN],
            hdr_pos: 0,
            skip_body: 0,
        }
    }

    fn observe(&mut self, mut bytes: &[u8], track: &MuxConnTrack) {
        while !bytes.is_empty() {
            if self.skip_body > 0 {
                let take = self.skip_body.min(bytes.len());
                self.skip_body -= take;
                bytes = &bytes[take..];
                continue;
            }
            let need = YAMUX_HEADER_LEN - self.hdr_pos;
            let take = need.min(bytes.len());
            self.hdr[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&bytes[..take]);
            self.hdr_pos += take;
            bytes = &bytes[take..];

            if self.hdr_pos == YAMUX_HEADER_LEN {
                self.hdr_pos = 0;
                let tag = self.hdr[1];
                let flags = u16::from_be_bytes([self.hdr[2], self.hdr[3]]);
                let stream_id =
                    u32::from_be_bytes([self.hdr[4], self.hdr[5], self.hdr[6], self.hdr[7]]);
                let length =
                    u32::from_be_bytes([self.hdr[8], self.hdr[9], self.hdr[10], self.hdr[11]]);

                if tag == YAMUX_TAG_DATA || tag == YAMUX_TAG_WINDOW_UPDATE {
                    if (flags & YAMUX_FLAG_RST) != 0 {
                        track.record_stream_cause(stream_id, StreamCloseCause::Reset);
                    } else if (flags & YAMUX_FLAG_FIN) != 0 {
                        track.record_stream_cause(stream_id, StreamCloseCause::Fin);
                    }
                } else if tag == YAMUX_TAG_GO_AWAY {
                    // GoAway has no body.
                }

                if tag == YAMUX_TAG_DATA {
                    self.skip_body = length as usize;
                }
            }
        }
    }
}

struct TrackedMuxIo<R: StreamRead, W: StreamWrite> {
    inner: StreamHalvesIo<R, W>,
    track: Arc<MuxConnTrack>,
    sniffer: YamuxRxSniffer,
}

impl<R: StreamRead, W: StreamWrite> TrackedMuxIo<R, W> {
    fn new(read: R, write: W, track: Arc<MuxConnTrack>) -> Self {
        Self {
            inner: StreamHalvesIo::new(read, write),
            track,
            sniffer: YamuxRxSniffer::new(),
        }
    }
}

impl<R: StreamRead, W: StreamWrite> futures_io::AsyncRead for TrackedMuxIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match futures_io::AsyncRead::poll_read(Pin::new(&mut this.inner), cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.sniffer.observe(&buf[..n], &this.track);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }
}

impl<R: StreamRead, W: StreamWrite> futures_io::AsyncWrite for TrackedMuxIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match futures_io::AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf) {
            Poll::Pending => {
                self.track.write_blocked.store(true, Ordering::Release);
                Poll::Pending
            }
            Poll::Ready(Ok(n)) => {
                self.track.write_blocked.store(false, Ordering::Release);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match futures_io::AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx) {
            Poll::Pending => {
                self.track.write_blocked.store(true, Ordering::Release);
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.track.write_blocked.store(false, Ordering::Release);
                self.track.flushed_epoch.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        futures_io::AsyncWrite::poll_close(Pin::new(&mut self.inner), cx)
    }
}

// ---------------------------------------------------------------------------
// Stream Slot Guard & Split `yamux::Stream` Halves (Zero `tokio`)
// ---------------------------------------------------------------------------

struct StreamSlotGuard {
    live_handles: Arc<AtomicUsize>,
    track: Arc<MuxConnTrack>,
    stream_id: AtomicU32,
    counts_for_yamux_retire: AtomicBool,
}

impl StreamSlotGuard {
    fn set_stream_opened(&self, stream_id: u32) {
        self.stream_id.store(stream_id, Ordering::Release);
        self.counts_for_yamux_retire.store(true, Ordering::Release);
        self.track.mark_stream_live(stream_id);
    }
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        let sid = self.stream_id.load(Ordering::Acquire);
        self.track.remove_stream_cause(sid);
        if self.counts_for_yamux_retire.load(Ordering::Acquire) {
            self.track.pending_retires.fetch_add(1, Ordering::AcqRel);
        }
        self.live_handles.fetch_sub(1, Ordering::AcqRel);
        self.track.driver_wake.notify();
    }
}

fn try_acquire_stream_slot(
    live_handles: &Arc<AtomicUsize>,
    limit: usize,
    track: &Arc<MuxConnTrack>,
) -> Option<Arc<StreamSlotGuard>> {
    let mut cur = live_handles.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match live_handles.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                return Some(Arc::new(StreamSlotGuard {
                    live_handles: Arc::clone(live_handles),
                    track: Arc::clone(track),
                    stream_id: AtomicU32::new(0),
                    counts_for_yamux_retire: AtomicBool::new(false),
                }));
            }
            Err(actual) => cur = actual,
        }
    }
}

/// Read half of a logical multiplexed [`MuxStream`].
///
/// Field declaration order guarantees `stream` drops before `_slot`.
pub struct MuxStreamRead {
    stream: Arc<Mutex<yamux::Stream>>,
    stream_id: u32,
    track: Arc<MuxConnTrack>,
    _slot: Arc<StreamSlotGuard>,
}

impl StreamRead for MuxStreamRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // `yamux::Stream` maintains independent reader/writer wakers and separate command
        // channels (`window_update_sender` vs `sender`) and never blocks inside `poll_read`.
        let poll_res = {
            let mut guard = lock_unpoisoned(&self.stream);
            futures_io::AsyncRead::poll_read(Pin::new(&mut *guard), cx, buf)
        };
        match poll_res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) if n > 0 => Poll::Ready(Ok(n)),
            Poll::Ready(Ok(_)) => match self.track.close_cause(self.stream_id) {
                Some(StreamCloseCause::Fin) => Poll::Ready(Ok(0)),
                Some(StreamCloseCause::Reset) | None => Poll::Ready(Err(CoreError::UnexpectedEof)),
            },
            Poll::Ready(Err(err)) => Poll::Ready(Err(io_to_core_error(err, "mux"))),
        }
    }
}

impl fmt::Debug for MuxStreamRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStreamRead")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

/// Write half of a logical multiplexed [`MuxStream`].
///
/// Field declaration order guarantees `stream` drops before `_slot`.
pub struct MuxStreamWrite {
    stream: Arc<Mutex<yamux::Stream>>,
    track: Arc<MuxConnTrack>,
    flush_wait: OwnedWakeListener,
    pending_flush_target: Option<u64>,
    shutdown_inner_done: bool,
    pending_shutdown_target: Option<u64>,
    _slot: Arc<StreamSlotGuard>,
}

impl MuxStreamWrite {
    fn poll_barrier(
        track: &MuxConnTrack,
        flush_wait: &mut OwnedWakeListener,
        target_slot: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        let target = *target_slot.get_or_insert_with(|| {
            flush_wait.reset_to_current();
            track.request_flush_barrier()
        });
        loop {
            if track.flush_barrier_done.load(Ordering::Acquire) >= target {
                *target_slot = None;
                return Poll::Ready(Ok(()));
            }
            if track.is_dead() {
                *target_slot = None;
                return Poll::Ready(Err(track.terminal_error()));
            }
            match flush_wait.poll_changed(cx) {
                Poll::Ready(()) => continue,
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl StreamWrite for MuxStreamWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let poll_res = {
            let mut guard = lock_unpoisoned(&self.stream);
            futures_io::AsyncWrite::poll_write(Pin::new(&mut *guard), cx, buf)
        };
        match poll_res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(io_to_core_error(err, "mux"))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        let this = &mut *self;
        if this.pending_flush_target.is_none() {
            let poll_res = {
                let mut guard = lock_unpoisoned(&this.stream);
                futures_io::AsyncWrite::poll_flush(Pin::new(&mut *guard), cx)
            };
            match poll_res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io_to_core_error(err, "mux"))),
            }
        }
        Self::poll_barrier(
            &this.track,
            &mut this.flush_wait,
            &mut this.pending_flush_target,
            cx,
        )
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        let this = &mut *self;
        if !this.shutdown_inner_done {
            let poll_res = {
                let mut guard = lock_unpoisoned(&this.stream);
                futures_io::AsyncWrite::poll_close(Pin::new(&mut *guard), cx)
            };
            match poll_res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.shutdown_inner_done = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io_to_core_error(err, "mux"))),
            }
        }
        Self::poll_barrier(
            &this.track,
            &mut this.flush_wait,
            &mut this.pending_shutdown_target,
            cx,
        )
    }
}

impl fmt::Debug for MuxStreamWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStreamWrite").finish_non_exhaustive()
    }
}

/// Logical sub-stream multiplexed over a pooled `yamux` connection.
///
/// Field declaration order guarantees `stream` drops before `slot`.
pub struct MuxStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    stream_id: u32,
    stream: yamux::Stream,
    track: Arc<MuxConnTrack>,
    slot: Arc<StreamSlotGuard>,
}

impl MuxStream {
    fn new(
        stream: yamux::Stream,
        caps: ChannelCaps,
        source_tag: [u8; 16],
        pad_policy: Option<Arc<dyn PadPolicy>>,
        track: Arc<MuxConnTrack>,
        slot: Arc<StreamSlotGuard>,
    ) -> Self {
        let stream_id = stream.id().val();
        Self {
            caps,
            source_tag,
            pad_policy,
            stream_id,
            stream,
            track,
            slot,
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by [`IntoStreamHalves::pad_policy`].
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    /// Returns the numeric `yamux` logical stream identifier.
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl IntoStreamHalves for MuxStream {
    type Read = MuxStreamRead;
    type Write = MuxStreamWrite;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad_policy.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        let shared = Arc::new(Mutex::new(self.stream));
        let flush_wait = self.track.flush_done_wake.subscribe_owned();
        (
            MuxStreamRead {
                stream: Arc::clone(&shared),
                stream_id: self.stream_id,
                track: Arc::clone(&self.track),
                _slot: Arc::clone(&self.slot),
            },
            MuxStreamWrite {
                stream: shared,
                track: self.track,
                flush_wait,
                pending_flush_target: None,
                shutdown_inner_done: false,
                pending_shutdown_target: None,
                _slot: self.slot,
            },
        )
    }
}

impl fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStream")
            .field("stream_id", &self.stream_id)
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Outbound Pooled Connection & MuxStreamCarrier<C>
// ---------------------------------------------------------------------------

struct OpenStreamRequest {
    slot: Arc<StreamSlotGuard>,
    reply: OneshotSender<Result<MuxStream, CoreError>>,
}

struct PendingSynStream {
    stream: yamux::Stream,
    req: OpenStreamRequest,
    syn_queued: bool,
    syn_epoch: u64,
}

#[derive(Clone)]
struct PooledConn {
    id: u64,
    open_queue: Arc<BoundedQueue<OpenStreamRequest>>,
    live_handles: Arc<AtomicUsize>,
    max_streams: usize,
    track: Arc<MuxConnTrack>,
}

impl PooledConn {
    fn spawn_client<R: StreamRead, W: StreamWrite>(
        read: R,
        write: W,
        caps: ChannelCaps,
        source_tag: [u8; 16],
        pad_policy: Option<Arc<dyn PadPolicy>>,
        config: MuxConfig,
        runtime: &Runtime,
    ) -> Self {
        let track = MuxConnTrack::new(config.max_streams_per_connection);
        let io = TrackedMuxIo::new(read, write, Arc::clone(&track));
        let yamux_cfg = config.to_yamux_config();
        let mut conn = yamux::Connection::new(io, yamux_cfg, yamux::Mode::Client);

        let open_queue = Arc::new(BoundedQueue::<OpenStreamRequest>::new(OPEN_CHANNEL_CAP));
        let live_handles = Arc::new(AtomicUsize::new(0));
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);

        let open_rx = Arc::clone(&open_queue);
        let live_driver = Arc::clone(&live_handles);
        let track_driver = Arc::clone(&track);
        let clock = Arc::clone(&runtime.clock);

        runtime.spawner.spawn(Box::pin(async move {
            let mut pending_open: Option<OpenStreamRequest> = None;
            let mut pending_syn: Option<PendingSynStream> = None;
            let mut open_rx_closed = false;
            let mut yamux_slots_in_use: usize = 0;
            let mut in_flight_retires: usize = 0;
            let mut wake_sub = track_driver.driver_wake.subscribe_owned();

            enum DriverExit {
                GracefulClose,
                Fatal(CoreError),
            }

            let exit = poll_fn(|cx| {
                loop {
                    let _ = wake_sub.poll_changed(cx);

                    // 1. Drive Yamux I/O and stream retirements BEFORE opening new streams.
                    let newly_retired = track_driver.pending_retires.swap(0, Ordering::AcqRel);
                    in_flight_retires = in_flight_retires.saturating_add(newly_retired);
                    let flush_req_before = track_driver.flush_barrier_req.load(Ordering::Acquire);
                    let epoch_before = track_driver.flushed_epoch.load(Ordering::Acquire);

                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(_unexpected))) => continue,
                        Poll::Ready(None) => {
                            return Poll::Ready(DriverExit::Fatal(CoreError::UnexpectedEof));
                        }
                        Poll::Ready(Some(Err(err))) => {
                            return Poll::Ready(DriverExit::Fatal(map_yamux_error(err)));
                        }
                        Poll::Pending => {
                            let flushed = !track_driver.write_blocked.load(Ordering::Acquire)
                                && track_driver.flushed_epoch.load(Ordering::Acquire)
                                    > epoch_before;
                            if flushed {
                                if in_flight_retires > 0 {
                                    yamux_slots_in_use =
                                        yamux_slots_in_use.saturating_sub(in_flight_retires);
                                    in_flight_retires = 0;
                                }
                                track_driver.complete_flush_barrier(flush_req_before);
                                if let Some(ps) = pending_syn.as_ref() {
                                    if ps.syn_queued
                                        && track_driver.flushed_epoch.load(Ordering::Acquire)
                                            > ps.syn_epoch
                                    {
                                        if let Some(ps) = pending_syn.take() {
                                            let mux_stream = MuxStream::new(
                                                ps.stream,
                                                caps.clone(),
                                                source_tag,
                                                pad_policy.clone(),
                                                Arc::clone(&track_driver),
                                                ps.req.slot,
                                            );
                                            if ps.req.reply.send(Ok(mux_stream)).is_err() {
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2. Queue explicit 0-byte SYN on newly opened stream so server accepts eagerly.
                    if let Some(ps) = pending_syn.as_mut() {
                        if ps.req.reply.is_closed() {
                            drop(pending_syn.take());
                            continue;
                        }
                        if !ps.syn_queued {
                            match futures_io::AsyncWrite::poll_write(
                                Pin::new(&mut ps.stream),
                                cx,
                                &[],
                            ) {
                                Poll::Ready(Ok(_)) => {
                                    ps.syn_queued = true;
                                    ps.syn_epoch =
                                        track_driver.flushed_epoch.load(Ordering::Acquire);
                                    continue;
                                }
                                Poll::Ready(Err(err)) => {
                                    let mapped = io_to_core_error(err, "mux");
                                    if let Some(ps) = pending_syn.take() {
                                        let _ = ps.req.reply.send(Err(mapped.clone()));
                                    }
                                    return Poll::Ready(DriverExit::Fatal(mapped));
                                }
                                Poll::Pending => {}
                            }
                        }
                    }

                    // 3. Check if detached connection has drained all live sub-streams.
                    if open_rx_closed
                        && pending_open.is_none()
                        && pending_syn.is_none()
                        && live_driver.load(Ordering::Acquire) == 0
                    {
                        return Poll::Ready(DriverExit::GracefulClose);
                    }

                    // 4. Pull next open request when idle.
                    if pending_open.is_none() && pending_syn.is_none() && !open_rx_closed {
                        match open_rx.poll_pop(cx) {
                            Poll::Ready(Ok(req)) => {
                                if req.reply.is_closed() {
                                    drop(req);
                                    continue;
                                }
                                pending_open = Some(req);
                            }
                            Poll::Ready(Err(_)) => {
                                open_rx_closed = true;
                                if live_driver.load(Ordering::Acquire) == 0 {
                                    return Poll::Ready(DriverExit::GracefulClose);
                                }
                            }
                            Poll::Pending => {}
                        }
                    }

                    // 5. Open new outbound stream when yamux has confirmed slot room.
                    if pending_open.is_some()
                        && pending_syn.is_none()
                        && yamux_slots_in_use < config.max_streams_per_connection
                    {
                        if pending_open.as_ref().is_some_and(|r| r.reply.is_closed()) {
                            pending_open = None;
                            continue;
                        }
                        match conn.poll_new_outbound(cx) {
                            Poll::Ready(Ok(stream)) => {
                                yamux_slots_in_use = yamux_slots_in_use.saturating_add(1);
                                if let Some(req) = pending_open.take() {
                                    req.slot.set_stream_opened(stream.id().val());
                                    let syn_epoch =
                                        track_driver.flushed_epoch.load(Ordering::Acquire);
                                    pending_syn = Some(PendingSynStream {
                                        stream,
                                        req,
                                        syn_queued: false,
                                        syn_epoch,
                                    });
                                    continue;
                                }
                            }
                            Poll::Ready(Err(err)) => {
                                let mapped = map_yamux_error(err);
                                if let Some(req) = pending_open.take() {
                                    let _ = req.reply.send(Err(mapped.clone()));
                                }
                                return Poll::Ready(DriverExit::Fatal(mapped));
                            }
                            Poll::Pending => {}
                        }
                    }

                    if track_driver.flush_barrier_req.load(Ordering::Acquire)
                        > track_driver.flush_barrier_done.load(Ordering::Acquire)
                        && !track_driver.write_blocked.load(Ordering::Acquire)
                    {
                        continue;
                    }

                    return Poll::Pending;
                }
            })
            .await;

            open_rx.close();
            let terminal_err = match exit {
                DriverExit::GracefulClose => {
                    let _ = with_clock_timeout(
                        clock.as_ref(),
                        config.close_drain_timeout,
                        poll_fn(|cx| conn.poll_close(cx)),
                    )
                    .await;
                    CoreError::Closed
                }
                DriverExit::Fatal(err) => err,
            };
            track_driver.mark_dead(terminal_err.clone());
            if let Some(req) = pending_open.take() {
                let _ = req.reply.send(Err(terminal_err.clone()));
            }
            if let Some(ps) = pending_syn.take() {
                let _ = ps.req.reply.send(Err(terminal_err));
            }
        }));

        Self {
            id,
            open_queue,
            live_handles,
            max_streams: config.max_streams_per_connection,
            track,
        }
    }

    fn is_dead(&self) -> bool {
        self.track.is_dead() || self.open_queue.is_closed()
    }

    fn is_idle(&self) -> bool {
        self.live_handles.load(Ordering::Acquire) == 0
    }

    async fn open_stream(&self) -> Result<MuxStream, CoreError> {
        if self.is_dead() {
            return Err(CoreError::UnexpectedEof);
        }
        let Some(slot) = try_acquire_stream_slot(&self.live_handles, self.max_streams, &self.track)
        else {
            return Err(CoreError::Busy);
        };
        let (reply_tx, reply_rx) = oneshot_channel();
        if self
            .open_queue
            .push(OpenStreamRequest {
                slot,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Err(CoreError::UnexpectedEof);
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(()) => Err(CoreError::UnexpectedEof),
        }
    }
}

struct LocatorEntry {
    conn: AsyncLock<Option<PooledConn>>,
    pins: AtomicUsize,
}

struct SlotPinGuard {
    entry: Arc<LocatorEntry>,
}

impl Drop for SlotPinGuard {
    fn drop(&mut self) {
        self.entry.pins.fetch_sub(1, Ordering::AcqRel);
    }
}

struct MuxCarrierPool {
    entries: Mutex<HashMap<Vec<u8>, Arc<LocatorEntry>>>,
}

impl Drop for MuxCarrierPool {
    fn drop(&mut self) {
        let entries = core::mem::take(&mut *lock_unpoisoned(&self.entries));
        for (_, entry) in entries {
            if let Some(guard) = entry.conn.try_lock() {
                guard.with_ref(|opt| {
                    if let Some(c) = opt.as_ref() {
                        c.open_queue.close();
                    }
                });
            }
        }
    }
}

/// Executor-neutral Seam 1 [`StreamCarrier`] multiplexing logical streams per locator over `yamux`.
pub struct MuxStreamCarrier<C: StreamCarrier> {
    inner: C,
    config: MuxConfig,
    runtime: Runtime,
    pad_policy_override: Option<Option<Arc<dyn PadPolicy>>>,
    pool: Arc<MuxCarrierPool>,
}

impl<C: StreamCarrier + Clone> Clone for MuxStreamCarrier<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
            runtime: self.runtime.clone(),
            pad_policy_override: self.pad_policy_override.clone(),
            pool: Arc::clone(&self.pool),
        }
    }
}

impl<C: StreamCarrier> MuxStreamCarrier<C> {
    /// Wraps `inner` with an executor-neutral `yamux` connection pool driven on `runtime`.
    #[must_use]
    pub fn new(inner: C, config: MuxConfig, runtime: Runtime) -> Self {
        Self {
            inner,
            config: config.clamped(),
            runtime,
            pad_policy_override: None,
            pool: Arc::new(MuxCarrierPool {
                entries: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by multiplexed [`MuxStream`]s instead of
    /// forwarding the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy_override = Some(policy);
        self
    }

    /// Borrows the underlying [`StreamCarrier`].
    #[must_use]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns the active [`MuxConfig`].
    #[must_use]
    pub const fn config(&self) -> MuxConfig {
        self.config
    }

    fn pin_or_create_slot(&self, locator: &[u8]) -> Result<SlotPinGuard, CoreError> {
        let mut pool = lock_unpoisoned(&self.pool.entries);
        if let Some(existing) = pool.get(locator) {
            existing.pins.fetch_add(1, Ordering::AcqRel);
            return Ok(SlotPinGuard {
                entry: Arc::clone(existing),
            });
        }

        if pool.len() >= self.config.max_connections {
            pool.retain(|_, entry| {
                if entry.pins.load(Ordering::Acquire) > 0 {
                    return true;
                }
                match entry.conn.try_lock() {
                    Some(guard) => guard.with_ref(|opt| opt.as_ref().is_some_and(|c| !c.is_dead())),
                    None => true,
                }
            });
        }

        if pool.len() >= self.config.max_connections {
            let idle_key = pool.iter().find_map(|(k, entry)| {
                if entry.pins.load(Ordering::Acquire) > 0 {
                    return None;
                }
                entry.conn.try_lock().and_then(|guard| {
                    guard.with_ref(|opt| opt.as_ref().filter(|c| c.is_idle()).map(|_| k.clone()))
                })
            });
            if let Some(key) = idle_key {
                if let Some(removed) = pool.remove(&key) {
                    if let Some(guard) = removed.conn.try_lock() {
                        guard.with_ref(|opt| {
                            if let Some(c) = opt.as_ref() {
                                c.open_queue.close();
                            }
                        });
                    }
                }
            } else {
                return Err(CoreError::Busy);
            }
        }

        let entry = Arc::new(LocatorEntry {
            conn: AsyncLock::new(None),
            pins: AtomicUsize::new(1),
        });
        pool.insert(locator.to_vec(), Arc::clone(&entry));
        Ok(SlotPinGuard { entry })
    }

    async fn dial_pooled_conn(&self, locator: &[u8]) -> Result<PooledConn, CoreError> {
        let raw = self.inner.dial_stream(locator).await?;
        let caps = raw.caps().with_overhead(MUX_OVERHEAD);
        let source_tag = raw.source_tag();
        let pad_policy = match &self.pad_policy_override {
            Some(override_policy) => override_policy.clone(),
            None => raw.pad_policy(),
        };
        let (rd, mut wr) = raw.into_halves();

        with_clock_timeout(
            self.runtime.clock.as_ref(),
            self.config.preamble_timeout,
            async {
                wr.write_all(&[MUX_ST_FRAME]).await?;
                wr.flush().await?;
                Ok::<(), CoreError>(())
            },
        )
        .await??;

        Ok(PooledConn::spawn_client(
            rd,
            wr,
            caps,
            source_tag,
            pad_policy,
            self.config,
            &self.runtime,
        ))
    }
}

impl<C: StreamCarrier> StreamCarrier for MuxStreamCarrier<C> {
    type Stream = MuxStream;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps().with_overhead(MUX_OVERHEAD)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let pin = self.pin_or_create_slot(locator)?;

        for attempt in 0..2 {
            let conn = {
                let mut guard = pin.entry.conn.lock().await;
                let existing = guard.with_ref(|opt| opt.as_ref().filter(|c| !c.is_dead()).cloned());
                if let Some(c) = existing {
                    c
                } else {
                    let fresh = self.dial_pooled_conn(locator).await?;
                    guard.with_mut(|opt| {
                        if let Some(old) = opt.replace(fresh.clone()) {
                            old.open_queue.close();
                        }
                    });
                    fresh
                }
            };

            match conn.open_stream().await {
                Ok(mut stream) => {
                    if let Some(ref override_policy) = self.pad_policy_override {
                        stream = stream.with_pad_policy(override_policy.clone());
                    }
                    return Ok(stream);
                }
                Err(CoreError::Busy) => return Err(CoreError::Busy),
                Err(err) if attempt == 0 => {
                    let mut guard = pin.entry.conn.lock().await;
                    guard.with_mut(|opt| {
                        if opt.as_ref().is_some_and(|c| c.id == conn.id) {
                            if let Some(old) = opt.take() {
                                old.open_queue.close();
                            }
                        }
                    });
                    let _ = err;
                }
                Err(err) => return Err(err),
            }
        }

        Err(CoreError::UnexpectedEof)
    }
}

impl<C: StreamCarrier> fmt::Debug for MuxStreamCarrier<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStreamCarrier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Inbound Multiplexed Listener (`MuxStreamListener<L>`)
// ---------------------------------------------------------------------------

struct MuxListenerShared<L: StreamListener> {
    inner: Arc<L>,
    config: MuxConfig,
    runtime: Runtime,
    pad_policy_override: SharedPadPolicyOverride,
    ready: Arc<BoundedQueue<MuxStream>>,
    conn_permits: Arc<PermitPool>,
    shutdown: Arc<NotifyFlag>,
    started: AtomicBool,
}

impl<L: StreamListener> Drop for MuxListenerShared<L> {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.ready.close_discard();
    }
}

/// Executor-neutral Seam 1 [`StreamListener`] demultiplexing inbound `yamux` sub-streams from
/// pooled underlying connections carrying the `0x01` (`MUX_ST_FRAME`) preamble.
pub struct MuxStreamListener<L: StreamListener> {
    shared: Arc<MuxListenerShared<L>>,
}

impl<L: StreamListener> Clone for MuxStreamListener<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: StreamListener> MuxStreamListener<L> {
    /// Wraps `inner` with an executor-neutral `yamux` listener driven on `runtime`.
    #[must_use]
    pub fn new(inner: L, config: MuxConfig, runtime: Runtime) -> Self {
        let config = config.clamped();
        Self {
            shared: Arc::new(MuxListenerShared {
                inner: Arc::new(inner),
                config,
                runtime,
                pad_policy_override: Arc::new(Mutex::new(None)),
                ready: Arc::new(BoundedQueue::new(config.accept_queue_cap)),
                conn_permits: PermitPool::new(config.max_connections),
                shutdown: Arc::new(NotifyFlag::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Overrides the Core [`PadPolicy`] reported by accepted [`MuxStream`]s instead of forwarding
    /// the underlying stream's policy.
    #[must_use]
    pub fn with_pad_policy(self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        *lock_unpoisoned(&self.shared.pad_policy_override) = Some(policy);
        self
    }

    /// Stops accepting new underlying connections and closes the ready accept queue.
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
        let conn_permits = Arc::clone(&self.shared.conn_permits);
        let shutdown = Arc::clone(&self.shared.shutdown);
        let pad_policy_override = Arc::clone(&self.shared.pad_policy_override);

        self.shared.runtime.spawner.spawn(Box::pin(async move {
            let mut backoff = ACCEPT_BACKOFF_INITIAL;
            let mut shutdown_waiter = shutdown.subscribe();
            loop {
                if shutdown.is_triggered() {
                    break;
                }
                enum Tick<S> {
                    Closed,
                    Accepted(Result<S, CoreError>),
                }
                let tick = {
                    let mut fut = core::pin::pin!(inner.accept());
                    poll_fn(|cx| {
                        if shutdown_waiter.poll_triggered(cx).is_ready() {
                            return Poll::Ready(Tick::Closed);
                        }
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(Tick::Accepted(res));
                        }
                        Poll::Pending
                    })
                    .await
                };

                let raw = match tick {
                    Tick::Closed => break,
                    Tick::Accepted(Ok(s)) => {
                        backoff = ACCEPT_BACKOFF_INITIAL;
                        s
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

                let Some(permit) = conn_permits.try_acquire() else {
                    tracing::debug!("mux listener max_connections cap reached; dropping conn");
                    continue;
                };

                let mut ready_conn = Some(Arc::clone(&ready));
                let shutdown_conn = Arc::clone(&shutdown);
                let clock_conn = Arc::clone(&runtime.clock);
                let policy_override_conn = lock_unpoisoned(&pad_policy_override).clone();

                runtime.spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    let mut conn_shutdown_waiter = shutdown_conn.subscribe();
                    let caps = raw.caps().with_overhead(MUX_OVERHEAD);
                    let source_tag = raw.source_tag();
                    let pad_policy = match policy_override_conn {
                        Some(override_policy) => override_policy,
                        None => raw.pad_policy(),
                    };
                    let (mut rd, wr) = raw.into_halves();

                    // Validate and consume the 1-byte `0x01` (`MUX_ST_FRAME`) preamble,
                    // cancelling promptly on listener shutdown.
                    let preamble_ok =
                        with_clock_timeout(clock_conn.as_ref(), config.preamble_timeout, async {
                            let mut op = [0u8; 1];
                            {
                                let mut fut = core::pin::pin!(rd.read_exact(&mut op));
                                poll_fn(|cx| {
                                    if conn_shutdown_waiter.poll_triggered(cx).is_ready() {
                                        return Poll::Ready(Err(CoreError::Closed));
                                    }
                                    fut.as_mut().poll(cx)
                                })
                                .await?;
                            }
                            if op[0] != MUX_ST_FRAME {
                                return Err(CoreError::Malformed);
                            }
                            Ok::<(), CoreError>(())
                        })
                        .await;
                    if !matches!(preamble_ok, Ok(Ok(()))) || shutdown_conn.is_triggered() {
                        tracing::debug!(
                            "mux listener rejected connection with invalid MUX_ST_FRAME preamble"
                        );
                        return;
                    }

                    let track = MuxConnTrack::new(config.max_streams_per_connection);
                    let io = TrackedMuxIo::new(rd, wr, Arc::clone(&track));
                    let mut conn =
                        yamux::Connection::new(io, config.to_yamux_config(), yamux::Mode::Server);
                    let live_handles = Arc::new(AtomicUsize::new(0));
                    let mut wake_sub = track.driver_wake.subscribe_owned();
                    let mut idle_timer: Option<BoxFuture<'_, ()>> = None;

                    enum InboundExit {
                        GracefulClose,
                        Closed(CoreError),
                    }

                    let exit = poll_fn(|cx| {
                        loop {
                            let _ = wake_sub.poll_changed(cx);
                            if conn_shutdown_waiter.poll_triggered(cx).is_ready() {
                                // Drop our reference to `ready` immediately so unread streams
                                // cannot keep a self-referential cycle alive across shutdown/drop.
                                ready_conn = None;
                                if live_handles.load(Ordering::Acquire) == 0 {
                                    return Poll::Ready(InboundExit::GracefulClose);
                                }
                            }

                            let flush_req_before = track.flush_barrier_req.load(Ordering::Acquire);
                            let epoch_before = track.flushed_epoch.load(Ordering::Acquire);

                            match conn.poll_next_inbound(cx) {
                                Poll::Ready(Some(Ok(stream))) => {
                                    if shutdown_conn.is_triggered() {
                                        ready_conn = None;
                                        drop(stream);
                                        continue;
                                    }
                                    let Some(ref ready_q) = ready_conn else {
                                        drop(stream);
                                        continue;
                                    };
                                    let Some(slot) = try_acquire_stream_slot(
                                        &live_handles,
                                        config.max_streams_per_connection,
                                        &track,
                                    ) else {
                                        drop(stream);
                                        continue;
                                    };
                                    slot.set_stream_opened(stream.id().val());
                                    let mux_stream = MuxStream::new(
                                        stream,
                                        caps.clone(),
                                        source_tag,
                                        pad_policy.clone(),
                                        Arc::clone(&track),
                                        slot,
                                    );
                                    match ready_q.try_push(mux_stream) {
                                        Ok(()) => {
                                            idle_timer = None;
                                        }
                                        Err(
                                            QueuePushError::Full(excess)
                                            | QueuePushError::Closed(excess),
                                        ) => {
                                            drop(excess);
                                        }
                                    }
                                    continue;
                                }
                                Poll::Ready(Some(Err(err))) => {
                                    return Poll::Ready(InboundExit::Closed(map_yamux_error(err)));
                                }
                                Poll::Ready(None) => {
                                    return Poll::Ready(InboundExit::Closed(
                                        CoreError::UnexpectedEof,
                                    ));
                                }
                                Poll::Pending => {
                                    let flushed = !track.write_blocked.load(Ordering::Acquire)
                                        && track.flushed_epoch.load(Ordering::Acquire)
                                            > epoch_before;
                                    if flushed {
                                        track.complete_flush_barrier(flush_req_before);
                                    }
                                }
                            }

                            if live_handles.load(Ordering::Acquire) == 0 {
                                if shutdown_conn.is_triggered() {
                                    return Poll::Ready(InboundExit::GracefulClose);
                                }
                                let timer = idle_timer.get_or_insert_with(|| {
                                    clock_conn.sleep(config.idle_connection_timeout)
                                });
                                if timer.as_mut().poll(cx).is_ready() {
                                    return Poll::Ready(InboundExit::GracefulClose);
                                }
                            } else {
                                idle_timer = None;
                            }

                            if track.flush_barrier_req.load(Ordering::Acquire)
                                > track.flush_barrier_done.load(Ordering::Acquire)
                                && !track.write_blocked.load(Ordering::Acquire)
                            {
                                continue;
                            }

                            return Poll::Pending;
                        }
                    })
                    .await;

                    match exit {
                        InboundExit::GracefulClose => {
                            let _ = with_clock_timeout(
                                clock_conn.as_ref(),
                                config.close_drain_timeout,
                                poll_fn(|cx| conn.poll_close(cx)),
                            )
                            .await;
                            track.mark_dead(CoreError::Closed);
                        }
                        InboundExit::Closed(err) => {
                            track.mark_dead(err);
                        }
                    }
                }));
            }
            ready.close();
        }));
    }
}

impl<L: StreamListener> StreamListener for MuxStreamListener<L> {
    type Stream = MuxStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.ensure_started();
        self.shared.ready.pop().await
    }
}

impl<L: StreamListener> fmt::Debug for MuxStreamListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStreamListener")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core::task::Waker;
    use confluence_core::testing::TestRuntime;
    use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};

    struct TrackedDropWrite {
        inner: PipeWrite,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for TrackedDropWrite {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    impl StreamWrite for TrackedDropWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, CoreError>> {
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

    struct TrackedDropStream {
        caps: ChannelCaps,
        source_tag: [u8; 16],
        read: PipeRead,
        write: TrackedDropWrite,
    }

    impl IntoStreamHalves for TrackedDropStream {
        type Read = PipeRead;
        type Write = TrackedDropWrite;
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

    struct PipeQueue<S> {
        items: VecDeque<S>,
        waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct TestStreamCarrier {
        queue: Arc<Mutex<PipeQueue<TrackedDropStream>>>,
        server_drops: Arc<AtomicUsize>,
        client_drops: Arc<AtomicUsize>,
    }

    struct TestStreamListener {
        queue: Arc<Mutex<PipeQueue<TrackedDropStream>>>,
    }

    fn test_channel() -> (
        TestStreamCarrier,
        TestStreamListener,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let queue = Arc::new(Mutex::new(PipeQueue {
            items: VecDeque::new(),
            waker: None,
        }));
        let server_drops = Arc::new(AtomicUsize::new(0));
        let client_drops = Arc::new(AtomicUsize::new(0));
        (
            TestStreamCarrier {
                queue: Arc::clone(&queue),
                server_drops: Arc::clone(&server_drops),
                client_drops: Arc::clone(&client_drops),
            },
            TestStreamListener { queue },
            server_drops,
            client_drops,
        )
    }

    impl StreamCarrier for TestStreamCarrier {
        type Stream = TrackedDropStream;

        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(STREAM_CHUNK as u16, true)
        }

        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let (c, s): (PipeStream, PipeStream) = ByteRingPipe::with_config(
                16 * 1024,
                self.caps(),
                self.caps(),
                [1; 16],
                [2; 16],
            );
            let (c_rd, c_wr) = c.into_halves();
            let (s_rd, s_wr) = s.into_halves();
            let server_stream = TrackedDropStream {
                caps: self.caps(),
                source_tag: [2; 16],
                read: s_rd,
                write: TrackedDropWrite {
                    inner: s_wr,
                    dropped: Arc::clone(&self.server_drops),
                },
            };
            let w = {
                let mut q = self.queue.lock().unwrap();
                q.items.push_back(server_stream);
                q.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            Ok(TrackedDropStream {
                caps: self.caps(),
                source_tag: [1; 16],
                read: c_rd,
                write: TrackedDropWrite {
                    inner: c_wr,
                    dropped: Arc::clone(&self.client_drops),
                },
            })
        }
    }

    impl StreamListener for TestStreamListener {
        type Stream = TrackedDropStream;

        async fn accept(&self) -> Result<Self::Stream, CoreError> {
            poll_fn(|cx| {
                let mut q = self.queue.lock().unwrap();
                if let Some(s) = q.items.pop_front() {
                    return Poll::Ready(Ok(s));
                }
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    /// Regression test for `ST-04`: opening and closing 500+ underlying connections on
    /// `MuxStreamListener` must not leak per-connection wakers into `shutdown` `NotifyFlag`.
    #[test]
    fn st04_mux_listener_does_not_leak_shutdown_waiters_across_500_connections() {
        let tr = TestRuntime::new();
        let (raw_c, raw_l, server_drops, _client_drops) = test_channel();
        let listener = MuxStreamListener::new(raw_l, MuxConfig::default(), tr.runtime.clone());
        listener.ensure_started();
        tr.drive_until_idle();

        let baseline = listener.shared.shutdown.slab_allocated();
        assert!(baseline <= 1, "baseline shutdown waiters should be <= 1, got {baseline}");

        for i in 0..520usize {
            let raw_c_i = raw_c.clone();
            let rt_i = tr.runtime.clone();
            let l_i = listener.clone();
            tr.spawner
                .try_block_on(async move {
                    let carrier = MuxStreamCarrier::new(raw_c_i, MuxConfig::default(), rt_i);
                    let c_stream = carrier.dial_stream(b"peer").await.unwrap();
                    let s_stream = l_i.accept().await.unwrap();
                    let (mut c_rd, mut c_wr) = c_stream.into_halves();
                    let (mut s_rd, mut s_wr) = s_stream.into_halves();
                    c_wr.write_all(b"hi").await.unwrap();
                    c_wr.shutdown().await.unwrap();
                    let mut buf = [0u8; 4];
                    let n = s_rd.read(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"hi");
                    assert_eq!(s_rd.read(&mut buf).await.unwrap(), 0);
                    s_wr.shutdown().await.unwrap();
                    assert_eq!(c_rd.read(&mut buf).await.unwrap(), 0);
                    drop(c_rd);
                    drop(c_wr);
                    drop(s_rd);
                    drop(s_wr);
                    drop(carrier);
                })
                .unwrap();
            tr.drive_until_idle();
            if i == 519 {
                assert!(
                    server_drops.load(Ordering::Acquire) >= 500,
                    "closed inbound connections should terminate cleanly"
                );
            }
        }

        tr.advance_and_drive(Duration::from_secs(3));
        let final_alloc = listener.shared.shutdown.slab_allocated();
        let final_active = listener.shared.shutdown.slab_active();
        assert!(
            final_alloc <= baseline + 1,
            "shutdown waiter slab leaked across 520 connections: allocated={final_alloc}, baseline={baseline}"
        );
        assert!(
            final_active <= baseline + 1,
            "shutdown waiter slab active leaked: active={final_active}, baseline={baseline}"
        );
    }

    /// Regression test for `ST-13` (part a): dropping `MuxStreamListener` with unread queued
    /// `MuxStream`s in `ready` must break the self-referential cycle and drop the inbound
    /// connection promptly; dropping `MuxStreamCarrier` must close its pooled outbound connection.
    #[test]
    fn st13_mux_listener_and_carrier_drop_break_cycle_and_close_connections() {
        let tr = TestRuntime::new();
        let (raw_c, raw_l, server_drops, client_drops) = test_channel();
        let cfg = MuxConfig {
            close_drain_timeout: Duration::from_millis(50),
            ..MuxConfig::default()
        };
        let carrier = MuxStreamCarrier::new(raw_c, cfg, tr.runtime.clone());
        let listener = MuxStreamListener::new(raw_l, cfg, tr.runtime.clone());
        listener.ensure_started();

        // Dial a stream so the server queues a `MuxStream` inside `listener.shared.ready`,
        // but NEVER call `listener.accept()`!
        let c_stream = tr
            .spawner
            .try_block_on(carrier.dial_stream(b"cycle-peer"))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(listener.shared.ready.len(), 1);
        assert_eq!(server_drops.load(Ordering::Acquire), 0);

        // Drop `listener` while `ready` still holds the unread `MuxStream`!
        drop(listener);
        tr.drive_until_idle();
        tr.advance_and_drive(Duration::from_millis(100));
        assert_eq!(
            server_drops.load(Ordering::Acquire),
            1,
            "inbound yamux task MUST exit and drop underlying stream when listener drops with unread ready streams"
        );

        // Drop user `c_stream` and `carrier` -> carrier pool Drop closes `open_queue` so client task exits too!
        drop(c_stream);
        drop(carrier);
        tr.drive_until_idle();
        tr.advance_and_drive(Duration::from_millis(100));
        assert_eq!(
            client_drops.load(Ordering::Acquire),
            1,
            "client yamux task MUST exit when MuxStreamCarrier is dropped"
        );
    }

    /// Regression test for `ST-13` (part b): flooding 600+ dummy `WINDOW_UPDATE(FIN)` frames
    /// (and cycling streams where local drop precedes remote FIN) must not starve `close_causes`
    /// or break clean `Ok(0)` EOF detection on subsequent streams.
    #[test]
    fn st13_yamux_rx_sniffer_dummy_fin_flood_does_not_break_clean_eof() {
        // 1. Unit test YamuxRxSniffer + MuxConnTrack directly with 700 dummy WINDOW_UPDATE(FIN) frames.
        let track = MuxConnTrack::new(128);
        let mut sniffer = YamuxRxSniffer::new();

        // Mark an active live stream (stream_id = 1) and deliver its FIN first.
        track.mark_stream_live(1);
        let mut live_fin_hdr = [0u8; YAMUX_HEADER_LEN];
        live_fin_hdr[1] = YAMUX_TAG_WINDOW_UPDATE;
        live_fin_hdr[2..4].copy_from_slice(&YAMUX_FLAG_FIN.to_be_bytes());
        live_fin_hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
        sniffer.observe(&live_fin_hdr, &track);

        // Flood 700 dummy WINDOW_UPDATE(FIN) frames for bogus stream IDs!
        for dummy_id in 10_000u32..10_700u32 {
            let mut hdr = [0u8; YAMUX_HEADER_LEN];
            hdr[1] = YAMUX_TAG_WINDOW_UPDATE;
            hdr[2..4].copy_from_slice(&YAMUX_FLAG_FIN.to_be_bytes());
            hdr[4..8].copy_from_slice(&dummy_id.to_be_bytes());
            sniffer.observe(&hdr, &track);
        }

        // Live stream 1 MUST NOT have been evicted!
        assert_eq!(track.close_cause(1), Some(StreamCloseCause::Fin));

        // A brand-new subsequent stream (stream_id = 99999) receiving SYN|FIN before being
        // marked live MUST still record `Fin` by evicting oldest stale dummy entry!
        let mut new_fin_hdr = [0u8; YAMUX_HEADER_LEN];
        new_fin_hdr[1] = YAMUX_TAG_WINDOW_UPDATE;
        new_fin_hdr[2..4].copy_from_slice(&YAMUX_FLAG_FIN.to_be_bytes());
        new_fin_hdr[4..8].copy_from_slice(&99_999u32.to_be_bytes());
        sniffer.observe(&new_fin_hdr, &track);
        assert_eq!(track.close_cause(99_999), Some(StreamCloseCause::Fin));

        // 2. End-to-end test: cycle 600 streams on one pooled connection where local drops before
        //    remote FIN arrives, then verify stream #601 still receives clean `Ok(0)` EOF!
        let tr = TestRuntime::new();
        let (raw_c, raw_l, _, _) = test_channel();
        let cfg = MuxConfig {
            max_streams_per_connection: 16, // max_non_live = 64; 200 cycles >> 64!
            ..MuxConfig::default()
        };
        let carrier = MuxStreamCarrier::new(raw_c, cfg, tr.runtime.clone());
        let listener = MuxStreamListener::new(raw_l, cfg, tr.runtime.clone());
        listener.ensure_started();

        for _ in 0..200 {
            tr.spawner
                .try_block_on(async {
                    let c = carrier.dial_stream(b"fin-cycle").await.unwrap();
                    let s = listener.accept().await.unwrap();
                    // Drop client immediately before server closes -> server's FIN/RST arrives after local drop.
                    drop(c);
                    let (_s_rd, mut s_wr) = s.into_halves();
                    let _ = s_wr.shutdown().await;
                })
                .unwrap();
            tr.drive_until_idle();
        }

        // Now verify stream #201 receives clean `Ok(0)` on peer `shutdown()`!
        tr.spawner
            .try_block_on(async {
                let c = carrier.dial_stream(b"fin-cycle").await.unwrap();
                let s = listener.accept().await.unwrap();
                let (mut c_rd, mut c_wr) = c.into_halves();
                let (mut s_rd, mut s_wr) = s.into_halves();
                c_wr.write_all(b"clean").await.unwrap();
                c_wr.shutdown().await.unwrap();
                let mut buf = [0u8; 16];
                let n = s_rd.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"clean");
                assert_eq!(
                    s_rd.read(&mut buf).await.unwrap(),
                    0,
                    "server must observe clean Ok(0) EOF after 200+ stale stream cycles"
                );
                s_wr.write_all(b"reply").await.unwrap();
                s_wr.shutdown().await.unwrap();
                let n2 = c_rd.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n2], b"reply");
                assert_eq!(
                    c_rd.read(&mut buf).await.unwrap(),
                    0,
                    "client must observe clean Ok(0) EOF after 200+ stale stream cycles"
                );
            })
            .unwrap();
    }
}
