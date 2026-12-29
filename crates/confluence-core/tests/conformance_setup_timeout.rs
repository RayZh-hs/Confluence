//! End-to-end deterministic conformance & regression tests for PR-0011:
//! configurable per-scope setup timeout (`[1 s, 15 s]`, default `3 s`), Category I vs. Category II
//! deadline boundaries, unified post-confirm Stream Destination budget, partial `SETUP_OK`
//! non-corruption, `0 ms` shutdown draining across all setup & admission phases (including stalled
//! carrier writers and active gracefully-draining Stream Destination `e2e::ST_RENEW` preservation),
//! and `ScopeInstance`-drop-without-`begin_shutdown` cookie-retry cleanup.

#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use confluence_core::__conformance::{
    FragmentBurst, FragmentReassembler, HopFlightInput, OpeningVerdict, PreparedFlight,
    SetupFlightBuilder, SetupFlightParams, StHopHeader, StreamCipher, e2e_st, outer,
};
use confluence_core::auth::{
    AuthDenied, AuthRequest, Authorizer, CredentialProvider, CredentialRequest, DatagramAction,
    Lease, SessionAuth, StreamAction, TrafficGate,
};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, DatagramLinkExt, IntoStreamHalves,
    MtuWatch, StreamCarrier, StreamReadExt, StreamWrite, StreamWriteExt, TrySendError,
};
use confluence_core::constants::{
    FRAG_RETRY_DELAYS, MAX_AUTH_TIMEOUT, MAX_SETUP_TIMEOUT, MIN_SETUP_TIMEOUT, SETUP_TIMEOUT,
    STREAM_WRITE_RETRY_BUDGET,
};
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, StaticTransit, StreamEndpointHandler,
    StreamTransitHandler,
};
use confluence_core::path::{ExplicitPath, HopSpec, PathOutcome, PathSource};
use confluence_core::runtime::{BoxFuture, Clock};
use confluence_core::testing::{
    MemoryDatagramLink, MemoryDatagramPair, MemoryStream, MemoryStreamPair, MemoryStreamRead,
    MemoryStreamWrite, TestRuntime, memory_stream_channel,
};
use confluence_core::{
    AuthLimits, Cid, CoreError, Credential, Direction, LinkId, Node, PacketBuf, Plane, PublicKey,
    ScopeInstance, ScopeKeypair,
};

// ---------------------------------------------------------------------------
// Shared Deterministic Helpers
// ---------------------------------------------------------------------------

struct AllowAll(Duration);

impl Authorizer for AllowAll {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let ttl = self.0;
        Box::pin(async move { Ok(Lease::new(ttl)) })
    }
}

struct DenyAllAuth;

impl Authorizer for DenyAllAuth {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async { Err(AuthDenied::Denied) })
    }
}

struct ActiveDropGuard(Arc<AtomicUsize>);

impl ActiveDropGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveDropGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct DropBoolGuard(Arc<AtomicBool>);

impl Drop for DropBoolGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Authorizer that sleeps `delay` on `VirtualClock` for initial setups.
struct DelayedAuthorizer {
    clock: Arc<dyn Clock>,
    initial_delay: Duration,
    initial_ttl: Duration,
    active_initial: Arc<AtomicUsize>,
}

impl DelayedAuthorizer {
    fn new(clock: Arc<dyn Clock>, initial_delay: Duration, initial_ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            clock,
            initial_delay,
            initial_ttl,
            active_initial: Arc::new(AtomicUsize::new(0)),
        })
    }
}

impl Authorizer for DelayedAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let clock = Arc::clone(&self.clock);
        let delay = self.initial_delay;
        let ttl = self.initial_ttl;
        let active = Arc::clone(&self.active_initial);
        Box::pin(async move {
            let _guard = ActiveDropGuard::enter(&active);
            if !delay.is_zero() {
                clock.sleep(delay).await;
            }
            Ok(Lease::new(ttl))
        })
    }
}

struct GateAuthorizer {
    clock: Arc<dyn Clock>,
    allow_fast: Arc<AtomicBool>,
    stall_delay: Duration,
    initial_ttl: Duration,
    renew_ttl: Duration,
    active_stalled: Arc<AtomicUsize>,
    renewal_calls: Arc<AtomicUsize>,
}

impl Authorizer for GateAuthorizer {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        if req.is_renewal {
            self.renewal_calls.fetch_add(1, Ordering::SeqCst);
            let ttl = self.renew_ttl;
            return Box::pin(async move { Ok(Lease::new(ttl)) });
        }
        if self.allow_fast.load(Ordering::SeqCst) {
            let ttl = self.initial_ttl;
            return Box::pin(async move { Ok(Lease::new(ttl)) });
        }
        let clock = Arc::clone(&self.clock);
        let delay = self.stall_delay;
        let ttl = self.initial_ttl;
        let active = Arc::clone(&self.active_stalled);
        Box::pin(async move {
            let _guard = ActiveDropGuard::enter(&active);
            clock.sleep(delay).await;
            Ok(Lease::new(ttl))
        })
    }
}

struct StreamEchoEndpoint {
    rt: TestRuntime,
    delay: Duration,
    opens: Arc<AtomicUsize>,
    fail_with: Option<CoreError>,
}

impl StreamEchoEndpoint {
    fn new(rt: &TestRuntime, delay: Duration) -> (Arc<Self>, Arc<AtomicUsize>) {
        let opens = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(Self {
                rt: rt.clone(),
                delay,
                opens: Arc::clone(&opens),
                fail_with: None,
            }),
            opens,
        )
    }

    fn failing(rt: &TestRuntime, err: CoreError) -> Arc<Self> {
        Arc::new(Self {
            rt: rt.clone(),
            delay: Duration::ZERO,
            opens: Arc::new(AtomicUsize::new(0)),
            fail_with: Some(err),
        })
    }
}

impl StreamEndpointHandler for StreamEchoEndpoint {
    fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let rt = self.rt.clone();
        let delay = self.delay;
        let fail_with = self.fail_with.clone();
        Box::pin(async move {
            if !delay.is_zero() {
                rt.clock.sleep(delay).await;
            }
            if let Some(err) = fail_with {
                return Err(err);
            }
            let pair = MemoryStreamPair::pair(16_384);
            let (mut r, mut w) = pair.b.into_halves();
            rt.runtime.spawner.spawn(Box::pin(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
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

struct DatagramEchoEndpoint {
    rt: TestRuntime,
    delay: Duration,
    opens: Arc<AtomicUsize>,
    fail_with: Option<CoreError>,
}

impl DatagramEchoEndpoint {
    fn new(rt: &TestRuntime, delay: Duration) -> (Arc<Self>, Arc<AtomicUsize>) {
        let opens = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(Self {
                rt: rt.clone(),
                delay,
                opens: Arc::clone(&opens),
                fail_with: None,
            }),
            opens,
        )
    }

    fn failing(rt: &TestRuntime, err: CoreError) -> Arc<Self> {
        Arc::new(Self {
            rt: rt.clone(),
            delay: Duration::ZERO,
            opens: Arc::new(AtomicUsize::new(0)),
            fail_with: Some(err),
        })
    }
}

impl DatagramEndpointHandler for DatagramEchoEndpoint {
    fn open(
        &self,
        _auth: SessionAuth,
        _payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let rt = self.rt.clone();
        let delay = self.delay;
        let fail_with = self.fail_with.clone();
        Box::pin(async move {
            if !delay.is_zero() {
                rt.clock.sleep(delay).await;
            }
            if let Some(err) = fail_with {
                return Err(err);
            }
            let pair = MemoryDatagramPair::pair(65_535);
            let b = pair.b;
            rt.runtime.spawner.spawn(Box::pin(async move {
                while let Ok(pkt) = b.recv().await {
                    if b.send(pkt).await.is_err() {
                        break;
                    }
                }
            }));
            Ok(pair.a as Arc<dyn DatagramLink>)
        })
    }
}

#[derive(Clone)]
struct SharedDgCarrier {
    link: Arc<dyn DatagramLink>,
    delay: Duration,
    clock: Option<Arc<dyn Clock>>,
}

impl DatagramCarrier for SharedDgCarrier {
    type Link = Arc<dyn DatagramLink>;

    fn caps(&self) -> ChannelCaps {
        self.link.caps()
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        if let (Some(clk), d) = (&self.clock, self.delay) {
            if !d.is_zero() {
                clk.sleep(d).await;
            }
        }
        Ok(Arc::clone(&self.link))
    }
}

struct SharedDgChannel {
    carrier: SharedDgCarrier,
    a_link: Arc<MemoryDatagramLink>,
    b_link: Arc<MemoryDatagramLink>,
}

fn shared_dg_channel(mtu: u16) -> SharedDgChannel {
    let pair = MemoryDatagramPair::pair(mtu);
    SharedDgChannel {
        carrier: SharedDgCarrier {
            link: Arc::clone(&pair.a) as Arc<dyn DatagramLink>,
            delay: Duration::ZERO,
            clock: None,
        },
        a_link: pair.a,
        b_link: pair.b,
    }
}

fn static_stream_transit<C: StreamCarrier>(
    carrier: C,
    locator: Vec<u8>,
) -> Arc<dyn StreamTransitHandler> {
    Arc::new(StaticTransit::new(Arc::new(carrier), locator))
}

fn static_dg_transit<C: DatagramCarrier>(
    carrier: C,
    locator: Vec<u8>,
) -> Arc<dyn DatagramTransitHandler> {
    Arc::new(StaticTransit::new(Arc::new(carrier), locator))
}

struct DelayedStreamTransit<C: StreamCarrier> {
    carrier: C,
    locator: Vec<u8>,
    clock: Arc<dyn Clock>,
    delay: Duration,
    fail_with: Option<CoreError>,
}

impl<C: StreamCarrier> StreamTransitHandler for DelayedStreamTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open(
        &self,
        _subtarget: &str,
        _auth: SessionAuth,
    ) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        let clock = Arc::clone(&self.clock);
        let delay = self.delay;
        let fail_with = self.fail_with.clone();
        Box::pin(async move {
            if !delay.is_zero() {
                clock.sleep(delay).await;
            }
            if let Some(err) = fail_with {
                return Err(err);
            }
            self.carrier
                .dial_stream(&self.locator)
                .await
                .map(BoxedStream::from_stream)
        })
    }
}

struct DelayedDatagramTransit<C: DatagramCarrier> {
    carrier: C,
    locator: Vec<u8>,
    clock: Arc<dyn Clock>,
    delay: Duration,
}

impl<C: DatagramCarrier> DatagramTransitHandler for DelayedDatagramTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open(
        &self,
        _subtarget: &str,
        _auth: SessionAuth,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        let clock = Arc::clone(&self.clock);
        let delay = self.delay;
        Box::pin(async move {
            if !delay.is_zero() {
                clock.sleep(delay).await;
            }
            self.carrier
                .open_link(&self.locator)
                .await
                .map(|l| Arc::new(l) as Arc<dyn DatagramLink>)
        })
    }
}

/// Configurable stream write wrapper supporting unconditional stalling, stalling after N writes,
/// and partial-prefix interception on a target frame opcode (e.g., `outer::SETUP_OK`).
#[derive(Clone)]
enum WriteScript {
    AlwaysStall,
    StallAfterWrites {
        remaining: Arc<AtomicUsize>,
    },
    PartialThenFail {
        prefix_len: usize,
        fail_err: Option<CoreError>, // None => stall forever after prefix
        written_bytes: Arc<Mutex<Vec<u8>>>,
        prefix_sent: Arc<AtomicBool>,
    },
}

struct ScriptedStreamWrite {
    inner: MemoryStreamWrite,
    script: WriteScript,
    partial_emitted: usize,
}

impl StreamWrite for ScriptedStreamWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        let script = self.script.clone();
        match script {
            WriteScript::AlwaysStall => Poll::Pending,
            WriteScript::StallAfterWrites { remaining } => {
                let prev = remaining.load(Ordering::SeqCst);
                if prev == 0 {
                    Poll::Pending
                } else {
                    match Pin::new(&mut self.inner).poll_write(cx, buf) {
                        Poll::Ready(Ok(n)) => {
                            remaining.fetch_sub(1, Ordering::SeqCst);
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    }
                }
            }
            WriteScript::PartialThenFail {
                prefix_len,
                fail_err,
                written_bytes,
                prefix_sent,
            } => {
                if self.partial_emitted < prefix_len {
                    let take = (prefix_len - self.partial_emitted).min(buf.len());
                    match Pin::new(&mut self.inner).poll_write(cx, &buf[..take]) {
                        Poll::Ready(Ok(n)) => {
                            written_bytes.lock().unwrap().extend_from_slice(&buf[..n]);
                            self.partial_emitted += n;
                            if self.partial_emitted >= prefix_len {
                                prefix_sent.store(true, Ordering::SeqCst);
                            }
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    }
                } else if let Some(err) = fail_err {
                    Poll::Ready(Err(err))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        match &self.script {
            WriteScript::AlwaysStall => Poll::Pending,
            WriteScript::StallAfterWrites { remaining } if remaining.load(Ordering::SeqCst) == 0 => {
                // Allow flushing earlier frames (like SETUP_OK) before stalling on the next write.
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            WriteScript::PartialThenFail {
                prefix_len,
                fail_err,
                ..
            } if self.partial_emitted >= *prefix_len => {
                if let Some(err) = fail_err {
                    Poll::Ready(Err(err.clone()))
                } else {
                    Poll::Pending
                }
            }
            _ => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        match &self.script {
            WriteScript::AlwaysStall => Poll::Pending,
            _ => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

struct ScriptedStream {
    caps: ChannelCaps,
    source_tag: [u8; 16],
    reader: MemoryStreamRead,
    writer: ScriptedStreamWrite,
}

impl ScriptedStream {
    fn from_memory(stream: MemoryStream, script: WriteScript) -> Self {
        let caps = stream.caps();
        let source_tag = stream.source_tag();
        let (reader, writer) = stream.into_halves();
        Self {
            caps,
            source_tag,
            reader,
            writer: ScriptedStreamWrite {
                inner: writer,
                script,
                partial_emitted: 0,
            },
        }
    }
}

impl IntoStreamHalves for ScriptedStream {
    type Read = MemoryStreamRead;
    type Write = ScriptedStreamWrite;

    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        (self.reader, self.writer)
    }
}

/// Controllable `DatagramLink` wrapper that can stall sends (`WouldBlock` + `Poll::Pending`)
/// immediately or after N sends, and optionally notify a `DropBoolGuard` when dropped.
struct ControllableDgLink {
    inner: Arc<MemoryDatagramLink>,
    stalled: Arc<AtomicBool>,
    allow_sends_before_stall: Arc<AtomicUsize>,
    waker: Mutex<Option<Waker>>,
    _drop_flag: Option<DropBoolGuard>,
}

impl ControllableDgLink {
    fn new(inner: Arc<MemoryDatagramLink>, stalled: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            stalled,
            allow_sends_before_stall: Arc::new(AtomicUsize::new(0)),
            waker: Mutex::new(None),
            _drop_flag: None,
        })
    }

    fn stall_after(inner: Arc<MemoryDatagramLink>, allow: usize) -> (Arc<Self>, Arc<AtomicBool>) {
        let stalled = Arc::new(AtomicBool::new(false));
        let link = Arc::new(Self {
            inner,
            stalled: Arc::clone(&stalled),
            allow_sends_before_stall: Arc::new(AtomicUsize::new(allow)),
            waker: Mutex::new(None),
            _drop_flag: None,
        });
        (link, stalled)
    }

    fn with_drop_flag(inner: Arc<MemoryDatagramLink>, dropped: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            stalled: Arc::new(AtomicBool::new(false)),
            allow_sends_before_stall: Arc::new(AtomicUsize::new(0)),
            waker: Mutex::new(None),
            _drop_flag: Some(DropBoolGuard(dropped)),
        })
    }
}

impl DatagramLink for ControllableDgLink {
    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.stalled.load(Ordering::SeqCst) {
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.inner.poll_send_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if self.stalled.load(Ordering::SeqCst) {
            return Err(TrySendError {
                packet,
                error: CoreError::WouldBlock,
            });
        }
        let rem = self.allow_sends_before_stall.load(Ordering::SeqCst);
        if rem > 0 {
            let res = self.inner.try_send(packet);
            if res.is_ok() && self.allow_sends_before_stall.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.stalled.store(true, Ordering::SeqCst);
            }
            return res;
        }
        self.inner.try_send(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.inner.poll_recv(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn link_id(&self) -> LinkId {
        self.inner.link_id()
    }
}

struct TrafficGateAuthorizer {
    ttl: Duration,
    gate: Arc<dyn TrafficGate>,
}

impl Authorizer for TrafficGateAuthorizer {
    fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        let ttl = self.ttl;
        let gate = Arc::clone(&self.gate);
        Box::pin(async move { Ok(Lease::new(ttl).with_gate(gate)) })
    }
}

struct DelayStreamGate(Duration);

impl TrafficGate for DelayStreamGate {
    fn charge_stream(&self, _dir: Direction, _bytes: usize) -> StreamAction {
        StreamAction::Delay(self.0)
    }

    fn check_datagram(&self, _dir: Direction, _bytes: usize) -> DatagramAction {
        DatagramAction::Allow
    }
}

struct CloseStreamGate(CoreError);

impl TrafficGate for CloseStreamGate {
    fn charge_stream(&self, _dir: Direction, _bytes: usize) -> StreamAction {
        StreamAction::Close(self.0.clone())
    }

    fn check_datagram(&self, _dir: Direction, _bytes: usize) -> DatagramAction {
        DatagramAction::Allow
    }
}

struct DelayedPathSource {
    clock: Arc<dyn Clock>,
    delay: Duration,
    path: ExplicitPath,
}

impl PathSource for DelayedPathSource {
    fn resolve_path<'a>(
        &'a self,
        _peer: PublicKey,
        _endpoint: &'a str,
        _plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        let clock = Arc::clone(&self.clock);
        let delay = self.delay;
        let path = self.path.clone();
        Box::pin(async move {
            if !delay.is_zero() {
                clock.sleep(delay).await;
            }
            Ok(path)
        })
    }

    fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
}

struct HangingCredentials {
    clock: Arc<dyn Clock>,
    delay: Duration,
}

impl CredentialProvider for HangingCredentials {
    fn credential<'a>(
        &'a self,
        _req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        let clock = Arc::clone(&self.clock);
        let delay = self.delay;
        Box::pin(async move {
            clock.sleep(delay).await;
            Ok(Credential::empty())
        })
    }
}

struct HangingStreamCarrier;

impl StreamCarrier for HangingStreamCarrier {
    type Stream = BoxedStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(16_384, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        core::future::pending().await
    }
}

struct HangingDgCarrier;

impl DatagramCarrier for HangingDgCarrier {
    type Link = Arc<dyn DatagramLink>;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(1_500, false)
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        core::future::pending().await
    }
}

/// Spawns a stream listener serving `scope`.
fn spawn_stream_listener(
    tr: &TestRuntime,
    scope: &Arc<ScopeInstance>,
    listener: confluence_core::testing::MemoryStreamListener,
) {
    let s = Arc::clone(scope);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = s.serve_stream_listener(listener).await;
    }));
}

// ---------------------------------------------------------------------------
// 1. Clamping, Default & Debug Formatting
// ---------------------------------------------------------------------------

#[test]
fn pr0011_builder_clamping_default_and_debug() {
    assert_eq!(MIN_SETUP_TIMEOUT, Duration::from_secs(1));
    assert_eq!(SETUP_TIMEOUT, Duration::from_secs(3));
    assert_eq!(MAX_SETUP_TIMEOUT, Duration::from_secs(15));

    let tr = TestRuntime::new();

    // Default = 3 s
    let s_default = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
    assert_eq!(s_default.setup_timeout(), SETUP_TIMEOUT);

    // Below minimum -> clamped to 1 s
    let b_low = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_millis(100));
    let dbg_low = format!("{b_low:?}");
    assert!(
        dbg_low.contains("setup_timeout"),
        "ScopeBuilder Debug must include setup_timeout: {dbg_low}"
    );
    assert!(dbg_low.contains("100ms"), "Debug must format configured duration: {dbg_low}");
    assert_eq!(b_low.build().setup_timeout(), MIN_SETUP_TIMEOUT);

    let s_zero = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::ZERO)
        .build();
    assert_eq!(s_zero.setup_timeout(), MIN_SETUP_TIMEOUT);

    // Above maximum -> clamped to 15 s
    let s_high = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_secs(60))
        .build();
    assert_eq!(s_high.setup_timeout(), MAX_SETUP_TIMEOUT);

    // In-range -> preserved
    let s_mid = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_secs(10))
        .build();
    assert_eq!(s_mid.setup_timeout(), Duration::from_secs(10));
}

// ---------------------------------------------------------------------------
// 2. Resolves `AuthLimits::auth_timeout (<= 5 s)` Contradiction (Direct & 2-Hop)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_resolves_auth_timeout_contradiction_direct_and_multihop() {
    let auth_limits = AuthLimits {
        auth_timeout: MAX_AUTH_TIMEOUT, // 5 s
        ..AuthLimits::default()
    };

    // Part A: Direct Stream & Datagram with 4 s Authorizer — fails at default 3 s, succeeds at 10 s.
    for (setup_timeout, expect_ok) in [
        (SETUP_TIMEOUT, false),
        (Duration::from_secs(10), true),
    ] {
        // Stream
        {
            let tr = TestRuntime::new();
            let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_setup_timeout(setup_timeout)
                .build();
            let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_auth_limits(auth_limits)
                .with_setup_timeout(setup_timeout)
                .with_authorizer(DelayedAuthorizer::new(
                    tr.clock.clone(),
                    Duration::from_secs(4),
                    Duration::from_secs(60),
                ))
                .build();
            let (carrier, listener, _) = memory_stream_channel(16_384);
            origin.register_stream_carrier("mem", carrier).unwrap();
            let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
            let _g = dest.publish_stream_endpoint("echo", ep).unwrap();
            spawn_stream_listener(&tr, &dest, listener);
            tr.drive_until_idle();

            let (tx, rx) = async_channel::bounded(1);
            let o = Arc::clone(&origin);
            let dst_pk = dest.public_key();
            tr.runtime.spawner.spawn(Box::pin(async move {
                let path = ExplicitPath::direct(1, "mem", b"b".to_vec());
                let res = o.dial_stream_via(dst_pk, "echo", path).await;
                let _ = tx.send(res).await;
            }));
            tr.drive_until_idle();

            if expect_ok {
                tr.advance_and_drive(Duration::from_secs(4));
                let mut st = rx.try_recv().unwrap().unwrap();
                let echoed = tr.spawner.try_block_on(async {
                    st.write_all(b"ok-4s-auth").await?;
                    st.shutdown().await?;
                    let mut out = [0u8; 10];
                    st.read_exact(&mut out).await?;
                    Ok::<_, CoreError>(out)
                });
                assert_eq!(echoed, Some(Ok(*b"ok-4s-auth")));
            } else {
                tr.advance_and_drive(Duration::from_millis(2_999));
                assert!(rx.try_recv().is_err());
                tr.advance_and_drive(Duration::from_millis(1));
                assert_eq!(rx.try_recv().unwrap().unwrap_err(), CoreError::Timeout);
            }
        }

        // Datagram
        {
            let tr = TestRuntime::new();
            let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_setup_timeout(setup_timeout)
                .build();
            let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_auth_limits(auth_limits)
                .with_setup_timeout(setup_timeout)
                .with_authorizer(DelayedAuthorizer::new(
                    tr.clock.clone(),
                    Duration::from_secs(4),
                    Duration::from_secs(60),
                ))
                .build();
            let ch = shared_dg_channel(1_500);
            origin.register_datagram_carrier("mem", ch.carrier).unwrap();
            let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
            let _g = dest.publish_datagram_endpoint("echo", 1_200, ep).unwrap();
            let _ing = dest.attach_datagram(Arc::clone(&ch.b_link)).unwrap();
            tr.drive_until_idle();

            let (tx, rx) = async_channel::bounded(1);
            let o = Arc::clone(&origin);
            let dst_pk = dest.public_key();
            tr.runtime.spawner.spawn(Box::pin(async move {
                let path = ExplicitPath::direct(2, "mem", b"b".to_vec());
                let res = o.dial_datagram_via(dst_pk, "echo", 1_200, path).await;
                let _ = tx.send(res).await;
            }));
            tr.drive_until_idle();

            if expect_ok {
                tr.advance_and_drive(Duration::from_secs(4));
                let dg = rx.try_recv().unwrap().unwrap();
                let echoed = tr.spawner.try_block_on(async {
                    dg.send(PacketBuf::from_payload(b"dg-4s-auth"))?;
                    dg.recv().await
                });
                assert_eq!(echoed.unwrap().unwrap().payload(), b"dg-4s-auth");
            } else {
                tr.advance_and_drive(Duration::from_millis(2_999));
                assert!(rx.try_recv().is_err());
                tr.advance_and_drive(Duration::from_millis(1));
                assert_eq!(rx.try_recv().unwrap().unwrap_err(), CoreError::Timeout);
            }
        }
    }

    // Part B: 2-hop multi-hop path where H0 (3 s), H1 (3 s), and Dest (3 s) sum to 9 s!
    // Succeeds cleanly with setup_timeout = 12 s on BOTH Stream and Datagram!
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(12))
            .build();
        let make_verifier = || {
            confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_auth_limits(auth_limits)
                .with_setup_timeout(Duration::from_secs(12))
                .with_authorizer(DelayedAuthorizer::new(
                    tr.clock.clone(),
                    Duration::from_secs(3),
                    Duration::from_secs(60),
                ))
                .build()
        };
        let h0 = make_verifier();
        let h1 = make_verifier();
        let dest = make_verifier();

        let path = ExplicitPath::direct(10, "to_h0", b"h0".to_vec()).with_hops(vec![
            HopSpec::new(h0.public_key(), "to-h1"),
            HopSpec::new(h1.public_key(), "to-b"),
        ]);

        match plane {
            Plane::Stream => {
                let (c0, l0, _) = memory_stream_channel(16_384);
                let (c1, l1, _) = memory_stream_channel(16_384);
                let (c2, l2, _) = memory_stream_channel(16_384);
                origin.register_stream_carrier("to_h0", c0).unwrap();
                let _t0 = h0
                    .publish_stream_transit("to-h1", static_stream_transit(c1, b"h1".to_vec()))
                    .unwrap();
                let _t1 = h1
                    .publish_stream_transit("to-b", static_stream_transit(c2, b"b".to_vec()))
                    .unwrap();
                let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
                let _ep = dest.publish_stream_endpoint("echo", ep).unwrap();
                spawn_stream_listener(&tr, &h0, l0);
                spawn_stream_listener(&tr, &h1, l1);
                spawn_stream_listener(&tr, &dest, l2);
                tr.drive_until_idle();

                let (tx, rx) = async_channel::bounded(1);
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx.send(o.dial_stream_via(dpk, "echo", path).await).await;
                }));
                tr.drive_until_idle();
                tr.advance_and_drive(Duration::from_secs(3));
                tr.advance_and_drive(Duration::from_secs(3));
                tr.advance_and_drive(Duration::from_secs(3));
                let mut st = rx.try_recv().unwrap().unwrap();
                let res = tr.spawner.try_block_on(async {
                    st.write_all(b"2hop-st").await?;
                    st.shutdown().await?;
                    let mut buf = [0u8; 7];
                    st.read_exact(&mut buf).await?;
                    Ok::<_, CoreError>(buf)
                });
                assert_eq!(res, Some(Ok(*b"2hop-st")));
            }
            Plane::Datagram => {
                let c0 = shared_dg_channel(1_500);
                let c1 = shared_dg_channel(1_500);
                let c2 = shared_dg_channel(1_500);
                origin.register_datagram_carrier("to_h0", c0.carrier).unwrap();
                let _t0 = h0
                    .publish_datagram_transit("to-h1", static_dg_transit(c1.carrier, b"h1".to_vec()))
                    .unwrap();
                let _t1 = h1
                    .publish_datagram_transit("to-b", static_dg_transit(c2.carrier, b"b".to_vec()))
                    .unwrap();
                let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
                let _ep = dest.publish_datagram_endpoint("echo", 1_200, ep).unwrap();
                let _i0 = h0.attach_datagram(Arc::clone(&c0.b_link)).unwrap();
                let _i1 = h1.attach_datagram(Arc::clone(&c1.b_link)).unwrap();
                let _i2 = dest.attach_datagram(Arc::clone(&c2.b_link)).unwrap();
                tr.drive_until_idle();

                let (tx, rx) = async_channel::bounded(1);
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx
                        .send(o.dial_datagram_via(dpk, "echo", 1_200, path).await)
                        .await;
                }));
                tr.drive_until_idle();
                tr.advance_and_drive(Duration::from_secs(3));
                tr.advance_and_drive(Duration::from_secs(3));
                tr.advance_and_drive(Duration::from_secs(3));
                let dg = rx.try_recv().unwrap().unwrap();
                let res = tr.spawner.try_block_on(async {
                    dg.send(PacketBuf::from_payload(b"2hop-dg"))?;
                    dg.recv().await
                });
                assert_eq!(res.unwrap().unwrap().payload(), b"2hop-dg");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Category I Extended (10 s) & Tightened (1 s) Deadlines
// ---------------------------------------------------------------------------

#[test]
fn pr0011_category_i_extended_and_tightened_deadlines() {
    // 3A: PathSource resolution (`resolve_path_bounded`) uses scope.setup_timeout (5 s succeeds at 10 s).
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let path = ExplicitPath::direct(1, "mem", b"b".to_vec());
        let ps = Arc::new(DelayedPathSource {
            clock: tr.clock.clone(),
            delay: Duration::from_secs(5),
            path,
        });
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .with_path_source(ps)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let (tx, rx) = async_channel::bounded::<Result<(), CoreError>>(1);
        let _ep_guard;
        let _ing_guard;
        match plane {
            Plane::Stream => {
                let (c, l, _) = memory_stream_channel(16_384);
                origin.register_stream_carrier("mem", c).unwrap();
                let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
                _ep_guard = dest.publish_stream_endpoint("echo", ep).unwrap();
                _ing_guard = None;
                spawn_stream_listener(&tr, &dest, l);
                tr.drive_until_idle();
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx.send(o.dial_stream(dpk, "echo").await.map(|_| ())).await;
                }));
            }
            Plane::Datagram => {
                let ch = shared_dg_channel(1_500);
                origin.register_datagram_carrier("mem", ch.carrier).unwrap();
                let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
                _ep_guard = dest.publish_datagram_endpoint("echo", 1_200, ep).unwrap();
                _ing_guard = Some(dest.attach_datagram(Arc::clone(&ch.b_link)).unwrap());
                tr.drive_until_idle();
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx
                        .send(o.dial_datagram(dpk, "echo", 1_200).await.map(|_| ()))
                        .await;
                }));
            }
        }
        tr.drive_until_idle();
        tr.advance_and_drive(Duration::from_secs(4));
        assert!(rx.try_recv().is_err(), "must not time out at 3 s default");
        tr.advance_and_drive(Duration::from_secs(1));
        assert_eq!(rx.try_recv().unwrap(), Ok(()));
    }

    // 3B: Cold-start EndpointHandler::open (5 s) + TransitHandler::open (5 s) + AwaitingConfirm (5 s)
    //     on BOTH Stream and Datagram with setup_timeout = 10 s (vs failing at default 3 s).
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);

        match plane {
            Plane::Stream => {
                let (c0, l0, _) = memory_stream_channel(16_384);
                let (c1, l1, _) = memory_stream_channel(16_384);
                origin.register_stream_carrier("to_h0", c0).unwrap();
                let _t0 = hop0
                    .publish_stream_transit(
                        "to-b",
                        Arc::new(DelayedStreamTransit {
                            carrier: c1,
                            locator: b"b".to_vec(),
                            clock: tr.clock.clone(),
                            delay: Duration::from_secs(5),
                            fail_with: None,
                        }),
                    )
                    .unwrap();
                let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::from_secs(5));
                let _g = dest.publish_stream_endpoint("cold", ep).unwrap();
                spawn_stream_listener(&tr, &hop0, l0);
                spawn_stream_listener(&tr, &dest, l1);
                tr.drive_until_idle();

                let (tx, rx) = async_channel::bounded(1);
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx.send(o.dial_stream_staged_via(dpk, "cold", path).await).await;
                }));
                tr.drive_until_idle();
                tr.advance_and_drive(Duration::from_secs(5));
                let staged = rx.try_recv().unwrap().unwrap();

                // Hold AwaitingConfirm for 5 s (> 3 s default, < 10 s configured)!
                tr.advance_and_drive(Duration::from_secs(5));
                let (tx2, rx2) = async_channel::bounded(1);
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx2.send(staged.confirm().await).await;
                }));
                tr.drive_until_idle();
                // Destination cold-start open takes 5 s!
                tr.advance_and_drive(Duration::from_secs(5));
                let mut st = rx2.try_recv().unwrap().unwrap();
                let res = tr.spawner.try_block_on(async {
                    st.write_all(b"cold-ok").await?;
                    st.shutdown().await?;
                    let mut buf = [0u8; 7];
                    st.read_exact(&mut buf).await?;
                    Ok::<_, CoreError>(buf)
                });
                assert_eq!(res, Some(Ok(*b"cold-ok")));
            }
            Plane::Datagram => {
                let c0 = shared_dg_channel(1_500);
                let c1 = shared_dg_channel(1_500);
                origin.register_datagram_carrier("to_h0", c0.carrier).unwrap();
                let _t0 = hop0
                    .publish_datagram_transit(
                        "to-b",
                        Arc::new(DelayedDatagramTransit {
                            carrier: c1.carrier,
                            locator: b"b".to_vec(),
                            clock: tr.clock.clone(),
                            delay: Duration::from_secs(5),
                        }),
                    )
                    .unwrap();
                let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::from_secs(5));
                let _g = dest.publish_datagram_endpoint("cold", 1_200, ep).unwrap();
                let _i0 = hop0.attach_datagram(Arc::clone(&c0.b_link)).unwrap();
                let _i1 = dest.attach_datagram(Arc::clone(&c1.b_link)).unwrap();
                tr.drive_until_idle();

                let (tx, rx) = async_channel::bounded(1);
                let o = Arc::clone(&origin);
                let dpk = dest.public_key();
                tr.runtime.spawner.spawn(Box::pin(async move {
                    let _ = tx
                        .send(o.dial_datagram_staged_via(dpk, "cold", 1_200, path).await)
                        .await;
                }));
                tr.drive_until_idle();
                tr.advance_and_drive(Duration::from_secs(5));
                let staged = rx.try_recv().unwrap().unwrap();

                // Hold AwaitingConfirm for 5 s!
                tr.advance_and_drive(Duration::from_secs(5));
                let dg = tr.spawner.try_block_on(staged.confirm()).unwrap().unwrap();
                // Destination cold-start open takes 5 s!
                tr.advance_and_drive(Duration::from_secs(5));
                let res = tr.spawner.try_block_on(async {
                    dg.send(PacketBuf::from_payload(b"cold-dg"))?;
                    dg.recv().await
                });
                assert_eq!(res.unwrap().unwrap().payload(), b"cold-dg");
            }
        }
    }

    // 3C: Tightened `setup_timeout = 1 s` times out AwaitingConfirm on a Node at exact 1 s
    //     (releasing PendingPermit + NodePendingPermit + PendingSetup), AND expires unconsumed
    //     Datagram CookieRetryCache Binding + OutboundPortHold at exact 1 s (and 10 s when extended).
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(1))
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&dest)).unwrap();

        let (cs, ls, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("st", cs).unwrap();
        let (sep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _sg = dest.publish_stream_endpoint("ep-st", sep).unwrap();
        let node_s = Arc::clone(&node);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = node_s.serve_stream_listener(ls).await;
        }));

        let cdg = shared_dg_channel(1_500);
        origin.register_datagram_carrier("dg", cdg.carrier).unwrap();
        let (dep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _dg_g = dest.publish_datagram_endpoint("ep-dg", 1_200, dep).unwrap();
        let _ing = node.attach_datagram(Arc::clone(&cdg.b_link)).unwrap();
        tr.drive_until_idle();

        let _staged_st = tr
            .spawner
            .try_block_on(origin.dial_stream_staged_via(
                dest.public_key(),
                "ep-st",
                ExplicitPath::direct(1, "st", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let _staged_dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "ep-dg",
                1_200,
                ExplicitPath::direct(2, "dg", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(dest.stats().pending_setups, 2);
        assert_eq!(node.stats().pending_setups, 2);

        tr.advance_and_drive(Duration::from_millis(999));
        assert_eq!(dest.stats().pending_setups, 2);
        assert_eq!(node.stats().pending_setups, 2);

        tr.advance_and_drive(Duration::from_millis(1));
        assert_eq!(dest.stats().pending_setups, 0);
        assert_eq!(node.stats().pending_setups, 0);
        assert!(dest.is_drained());
        assert!(node.is_drained());
    }

    // 3D: Multi-hop Datagram CookieRetryCache + hold_for_cookie_retry scales to 1 s AND 10 s!
    for hold_timeout in [Duration::from_secs(1), Duration::from_secs(10)] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(hold_timeout)
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(hold_timeout)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(hold_timeout)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let a_h0 = shared_dg_channel(1_500);
        let h0_b = shared_dg_channel(1_500);
        origin
            .register_datagram_carrier("to_h0", a_h0.carrier)
            .unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
            .unwrap();
        let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _ep = dest.publish_datagram_endpoint("echo", 1_200, ep).unwrap();
        let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
        let _i1 = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
        tr.drive_until_idle();

        dest.set_under_load(Some(true));
        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "echo", 1_200, path))
            .unwrap()
            .unwrap();
        assert_eq!(dest.stats().mac2_challenges_total, 1);
        drop(dg);
        tr.drive_until_idle();

        // Outbound port h0_b is still held by hold_for_cookie_retry until `hold_timeout`.
        assert_eq!(hop0.stats().active_datagram_ports, 2);
        tr.advance_and_drive(hold_timeout - Duration::from_millis(1));
        assert_eq!(hop0.stats().active_datagram_ports, 2);
        tr.advance_and_drive(Duration::from_millis(1));
        assert_eq!(hop0.stats().active_datagram_ports, 1);
    }
}

// ---------------------------------------------------------------------------
// 4. Unified Post-Confirm Stream Destination Budget (`1 × setup_timeout`, NOT `2 ×`)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_unified_post_confirm_stream_destination_budget() {
    let tr = TestRuntime::new();
    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_secs(10))
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(Duration::from_secs(4))
        .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
        .build();

    // Delay handler.open by 3 s out of the unified 4 s budget!
    let (ep, opens) = StreamEchoEndpoint::new(&tr, Duration::from_secs(3));
    let _g = dest.publish_stream_endpoint("slow-open", ep).unwrap();

    // Build a direct MemoryStreamPair where Destination's writer allows 1 write (`SETUP_OK`)
    // and then stalls forever on the 2nd write (`OPEN_OK`)!
    let pair = MemoryStreamPair::pair(16_384);
    let dest_stream = ScriptedStream::from_memory(
        pair.b,
        WriteScript::StallAfterWrites {
            remaining: Arc::new(AtomicUsize::new(1)),
        },
    );
    dest.accept_stream(dest_stream).unwrap();

    // Single-use carrier handing pair.a to Origin.
    struct OneShotStreamCarrier(Mutex<Option<MemoryStream>>);
    impl StreamCarrier for OneShotStreamCarrier {
        type Stream = BoxedStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
            let s = self.0.lock().unwrap().take().unwrap();
            Ok(BoxedStream::from_stream(s))
        }
    }
    origin
        .register_stream_carrier("oneshot", OneShotStreamCarrier(Mutex::new(Some(pair.a))))
        .unwrap();
    tr.drive_until_idle();

    // Stage handshake completes immediately (`SETUP_OK` is write #1 -> succeeds).
    let staged = tr
        .spawner
        .try_block_on(origin.dial_stream_staged_via(
            dest.public_key(),
            "slow-open",
            ExplicitPath::direct(1, "oneshot", b"x".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(opens.load(Ordering::SeqCst), 0);

    // Start Origin confirmation -> triggers Destination's 3 s handler.open, then stalled OPEN_OK!
    let (tx, _rx) = async_channel::bounded(1);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = tx.send(staged.confirm().await).await;
    }));
    tr.drive_until_idle();
    assert_eq!(opens.load(Ordering::SeqCst), 1);
    assert!(!dest.is_drained());

    // Advance 3 s: handler.open finishes and enters OPEN_OK write (stalled!).
    tr.advance_and_drive(Duration::from_secs(3));
    assert!(!dest.is_drained());

    // At t = 3.999 s (remaining 1 ms of unified 4 s budget): still waiting.
    tr.advance_and_drive(Duration::from_millis(999));
    assert!(!dest.is_drained());

    // At exact t = 4.000 s (1 × setup_timeout, NOT 3 s + 4 s = 7 s!):
    // serve_stream_destination times out and releases SessionPermit!
    tr.advance_and_drive(Duration::from_millis(1));
    assert!(
        dest.is_drained(),
        "post-confirm Stream Destination MUST time out at 1×setup_timeout (4 s), not 7 s"
    );
    assert_eq!(dest.stats().stream.destination.setup_failures, 1);
}

// ---------------------------------------------------------------------------
// 5. `stream/splice.rs` Partial `SETUP_OK` Non-Corruption (Timeout, I/O Err, Shutdown)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_stream_splice_partial_setup_ok_non_corruption() {
    #[derive(Clone, Copy)]
    enum Mode {
        Timeout,
        IoError,
        Shutdown,
    }

    for mode in [Mode::Timeout, Mode::IoError, Mode::Shutdown] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(4))
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(Duration::from_secs(10))
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let (c_h0_b, l_h0_b, _) = memory_stream_channel(16_384);
        let _t0 = hop0
            .publish_stream_transit("to-b", static_stream_transit(c_h0_b, b"b".to_vec()))
            .unwrap();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _ep = dest.publish_stream_endpoint("echo", ep).unwrap();
        spawn_stream_listener(&tr, &dest, l_h0_b);
        tr.drive_until_idle();

        let written_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        let prefix_sent = Arc::new(AtomicBool::new(false));
        let prefix_len = 10usize;
        let fail_err = match mode {
            Mode::IoError => Some(CoreError::CarrierFailure {
                message: "broken pipe".into(),
                transient: false,
            }),
            Mode::Timeout | Mode::Shutdown => None,
        };

        let pair = MemoryStreamPair::pair(16_384);
        let hop_in = ScriptedStream::from_memory(
            pair.b,
            WriteScript::PartialThenFail {
                prefix_len,
                fail_err,
                written_bytes: Arc::clone(&written_bytes),
                prefix_sent: Arc::clone(&prefix_sent),
            },
        );
        hop0.accept_stream(hop_in).unwrap();

        struct OneShotCarrier(Mutex<Option<MemoryStream>>);
        impl StreamCarrier for OneShotCarrier {
            type Stream = BoxedStream;
            fn caps(&self) -> ChannelCaps {
                ChannelCaps::fixed(16_384, true)
            }
            async fn dial_stream(&self, _loc: &[u8]) -> Result<Self::Stream, CoreError> {
                let s = self.0.lock().unwrap().take().unwrap();
                Ok(BoxedStream::from_stream(s))
            }
        }
        origin
            .register_stream_carrier("to_h0", OneShotCarrier(Mutex::new(Some(pair.a))))
            .unwrap();

        let (tx, _rx) = async_channel::bounded(1);
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = tx.send(o.dial_stream_via(dpk, "echo", path).await).await;
        }));
        tr.drive_until_idle();

        assert!(
            prefix_sent.load(Ordering::SeqCst),
            "partial SETUP_OK prefix should have been written to left_w"
        );

        match mode {
            Mode::IoError => {
                // Failed immediately on write #2 -> already drained!
                assert!(hop0.is_drained());
            }
            Mode::Timeout => {
                assert!(!hop0.is_drained());
                tr.advance_and_drive(Duration::from_millis(3_999));
                assert!(!hop0.is_drained());
                tr.advance_and_drive(Duration::from_millis(1));
                assert!(hop0.is_drained());
            }
            Mode::Shutdown => {
                assert!(!hop0.is_drained());
                hop0.begin_shutdown();
                tr.drive_until_idle();
                assert!(
                    hop0.is_drained(),
                    "shutdown during partial SETUP_OK write MUST drain in 0 ms"
                );
            }
        }

        let bytes = written_bytes.lock().unwrap().clone();
        assert_eq!(
            bytes.len(),
            prefix_len,
            "handle_stream_transit MUST NOT append any SETUP_ERR bytes after partial SETUP_OK prefix"
        );
        assert_eq!(bytes[0], outer::SETUP_OK);
        assert_eq!(hop0.stats().stream.transit.setup_failures, 1);
    }
}

// ---------------------------------------------------------------------------
// 6. Non-Shutdown Best-Effort Wire Error Notifications Preserved (50 ms)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_non_shutdown_best_effort_error_notifications_preserved() {
    let tr = TestRuntime::new();

    // 6A: stream/mod.rs admit_endpoint Denied -> Origin receives CoreError::Denied via SETUP_ERR.
    {
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(DenyAllAuth))
            .build();
        let (c, l, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", c).unwrap();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();
        spawn_stream_listener(&tr, &dest, l);
        tr.drive_until_idle();
        let err = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::Denied);
    }

    // 6B: stream/splice.rs Transit handler.open TargetUnreachable -> HopRejected(0, TargetUnreachable).
    {
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let (c0, l0, _) = memory_stream_channel(16_384);
        let (c1, _l1, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("to_h0", c0).unwrap();
        let _t0 = hop0
            .publish_stream_transit(
                "to-b",
                Arc::new(DelayedStreamTransit {
                    carrier: c1,
                    locator: b"b".to_vec(),
                    clock: tr.clock.clone(),
                    delay: Duration::ZERO,
                    fail_with: Some(CoreError::TargetUnreachable),
                }),
            )
            .unwrap();
        spawn_stream_listener(&tr, &hop0, l0);
        tr.drive_until_idle();

        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        let err = tr
            .spawner
            .try_block_on(origin.dial_stream_via(dest.public_key(), "ep", path))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::hop_rejected(0, CoreError::TargetUnreachable));
    }

    // 6C: stream/serve.rs Destination handler.open TargetRefused -> Origin gets TargetRefused.
    {
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let (c, l, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("mem", c).unwrap();
        let _g = dest
            .publish_stream_endpoint("ep", StreamEchoEndpoint::failing(&tr, CoreError::TargetRefused))
            .unwrap();
        spawn_stream_listener(&tr, &dest, l);
        tr.drive_until_idle();

        let err = tr
            .spawner
            .try_block_on(origin.dial_stream_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::TargetRefused);
    }

    // 6D: datagram/serve.rs Destination handler.open TargetRefused -> Origin receives e2e::DG_CLOSE(TargetRefused).
    {
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let ch = shared_dg_channel(1_500);
        origin.register_datagram_carrier("mem", ch.carrier).unwrap();
        let _g = dest
            .publish_datagram_endpoint(
                "ep",
                1_200,
                DatagramEchoEndpoint::failing(&tr, CoreError::TargetRefused),
            )
            .unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&ch.b_link)).unwrap();
        tr.drive_until_idle();

        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(
                dest.public_key(),
                "ep",
                1_200,
                ExplicitPath::direct(1, "mem", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(
            tr.spawner.try_block_on(dg.recv()),
            Some(Err(CoreError::TargetRefused))
        );
    }

    // 6E: datagram/inbound.rs Transit admit_transit Denied -> Origin receives HopRejected(0, Denied).
    {
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(DenyAllAuth))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let c0 = shared_dg_channel(1_500);
        let c1 = shared_dg_channel(1_500);
        origin.register_datagram_carrier("to_h0", c0.carrier).unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(c1.carrier, b"b".to_vec()))
            .unwrap();
        let _i0 = hop0.attach_datagram(Arc::clone(&c0.b_link)).unwrap();
        tr.drive_until_idle();

        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        let err = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "ep", 1_200, path))
            .unwrap()
            .unwrap_err();
        assert_eq!(err, CoreError::hop_rejected(0, CoreError::Denied));
    }

    // 6F: stream/serve.rs Step 3 non-shutdown TrafficGate::Close(Denied) on 1.0 RTT initial ST_DATA
    //     still delivers authenticated hop::ST_CLOSE(Denied) to peer!
    {
        let origin_kp = ScopeKeypair::generate();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_authorizer(Arc::new(TrafficGateAuthorizer {
                ttl: Duration::from_secs(60),
                gate: Arc::new(CloseStreamGate(CoreError::Denied)),
            }))
            .build();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();
        let pair = MemoryStreamPair::pair(16_384);
        dest.accept_stream(pair.b).unwrap();
        tr.drive_until_idle();

        let cookies = HashMap::new();
        let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key());
        let (st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
            local: &origin_kp,
            psk_provider: &origin_psks,
            plane: Plane::Stream,
            origin_local_mtu: 16_384,
            min_mtu: 20,
            upstream_cid: Cid::UNBOUND,
            destination: dest.public_key(),
            endpoint: "ep",
            dest_credential: b"",
            hops: &[],
            cookies: &cookies,
            wall_time_ms: tr.runtime.wall_time_ms(),
        })
        .unwrap();

        let (mut r, mut w) = pair.a.into_halves();
        let got_close = tr.spawner.try_block_on(async {
            w.write_all(&flight).await.unwrap();
            let mut ok_wire = [0u8; 70];
            r.read_exact(&mut ok_wire).await.unwrap();
            let est = st.finish_setup_ok(&ok_wire).unwrap();
            let mut tx = StreamCipher::new(est.session_keys.tx_key());
            let mut rec = Vec::new();
            tx.seal_into(e2e_st::ST_DATA, b"non-empty-1rtt", &mut rec)
                .unwrap();
            let hdr = StHopHeader {
                kind: outer::ST_DATA,
                ttl_or_dist: 0,
                len: u16::try_from(rec.len()).unwrap(),
            };
            w.write_all(&hdr.encode()).await.unwrap();
            w.write_all(&rec).await.unwrap();

            let mut reply_hdr = [0u8; 4];
            r.read_exact(&mut reply_hdr).await.unwrap();
            let parsed = StHopHeader::parse(&reply_hdr).unwrap();
            assert_eq!(parsed.kind, outer::ST_CLOSE);
            let mut body = vec![0u8; usize::from(parsed.len)];
            r.read_exact(&mut body).await.unwrap();
            let mut ctrl = est.terminal_hop_key.control_cipher(true);
            let pt = ctrl.open(outer::ST_CLOSE, &body).unwrap();
            confluence_core::__conformance::decode_wire_error_bytes(&pt).unwrap()
        });
        assert_eq!(got_close, Some(CoreError::Denied));
    }
}

// ---------------------------------------------------------------------------
// 7. Category II Fixed 3 s Isolation (Even When Mounted Scope Uses 15 s)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_category_ii_fixed_3s_isolation() {
    // 7A: STREAM_WRITE_RETRY_BUDGET & FRAG_RETRY_DELAYS unchanged.
    assert_eq!(STREAM_WRITE_RETRY_BUDGET, Duration::from_secs(3));
    assert_eq!(
        FRAG_RETRY_DELAYS,
        [
            Duration::from_millis(150),
            Duration::from_millis(300),
            Duration::from_millis(600),
        ]
    );

    // 7B: Pre-scope inbound Stream `read_setup_fwd` stays fixed at 3 s on BOTH standalone
    //     ScopeInstance::accept_stream AND Node::accept_stream even with setup_timeout = 15 s!
    {
        let tr = TestRuntime::new();
        let standalone = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let mounted = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let node = Node::builder(tr.runtime.clone()).build();
        node.add_scope(Arc::clone(&mounted)).unwrap();

        let silent_standalone = MemoryStreamPair::pair(16_384);
        let silent_node = MemoryStreamPair::pair(16_384);
        standalone.accept_stream(silent_standalone.b).unwrap();
        node.accept_stream(silent_node.b).unwrap();
        tr.drive_until_idle();

        assert_eq!(standalone.stats().pending_setups, 1);
        assert_eq!(node.stats().pending_setups, 1);

        tr.advance_and_drive(Duration::from_millis(2_999));
        assert_eq!(standalone.stats().pending_setups, 1);
        assert_eq!(node.stats().pending_setups, 1);

        // At exact 3.000 s (NOT 15 s!), pre-scope read_setup_fwd times out and releases permits!
        tr.advance_and_drive(Duration::from_millis(1));
        assert_eq!(standalone.stats().pending_setups, 0);
        assert_eq!(node.stats().pending_setups, 0);
        assert!(standalone.is_drained());
        assert!(node.is_drained());

        drop(silent_standalone.a);
        drop(silent_node.a);
    }

    // 7C: FragmentReassembler active & completed entry expiry remains fixed at 3 s (Category II),
    //     even when mounted scopes configure setup_timeout = 15 s.
    {
        let tr = TestRuntime::new();
        let origin = ScopeKeypair::generate();
        let dest = ScopeKeypair::generate();
        let hops_kp: Vec<ScopeKeypair> = (0..5).map(|_| ScopeKeypair::generate()).collect();
        let hops: Vec<HopFlightInput<'_>> = hops_kp
            .iter()
            .map(|k| HopFlightInput {
                peer: k.public_key(),
                target: "hop-long-name-for-fragmentation-cat2",
                credential: &[0x55; 128],
            })
            .collect();
        let cookies = HashMap::new();
        let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin.public_key());
        let (_st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
            local: &origin,
            psk_provider: &origin_psks,
            plane: Plane::Datagram,
            origin_local_mtu: 1_200,
            min_mtu: 1_152,
            upstream_cid: Cid::from_parts(1, 1).unwrap(),
            destination: dest.public_key(),
            endpoint: "svc",
            dest_credential: &[0x66; 128],
            hops: &hops,
            cookies: &cookies,
            wall_time_ms: tr.runtime.wall_time_ms(),
        })
        .unwrap();
        let burst = match FragmentBurst::prepare_with_id(&flight, 1_200, Cid::from_parts(1, 1).unwrap(), 42).unwrap() {
            PreparedFlight::Fragmented(b) => b,
            PreparedFlight::Single(_) => panic!("expected fragmented flight"),
        };

        let mut reasm = FragmentReassembler::new();
        let t0 = tr.clock.now();
        let _ = reasm.feed(burst.frames()[0].payload(), t0, |_, _, _| {
            OpeningVerdict::Verified
        });
        assert_eq!(reasm.active_count(), 1);
        reasm.expire(t0.saturating_add(Duration::from_millis(2_999)));
        assert_eq!(reasm.active_count(), 1);
        reasm.expire(t0.saturating_add(SETUP_TIMEOUT));
        assert_eq!(reasm.active_count(), 0);

        // Completed receipt expiry also fixed at 3 s.
        let mut last_key = None;
        for f in burst.frames() {
            if let confluence_core::__conformance::FeedOutcome::Complete { key, .. } =
                reasm.feed(f.payload(), t0, |_, _, _| OpeningVerdict::Verified)
            {
                last_key = Some(key);
            }
        }
        let key = last_key.unwrap();
        let _ = reasm.acknowledge(key, t0);
        assert_eq!(reasm.completed_count(), 1);
        reasm.expire(t0.saturating_add(Duration::from_millis(2_999)));
        assert_eq!(reasm.completed_count(), 1);
        reasm.expire(t0.saturating_add(SETUP_TIMEOUT));
        assert_eq!(reasm.completed_count(), 0);
    }
}

// ---------------------------------------------------------------------------
// 8. CRITICAL Spec §6.8 Regression: Active Draining Stream Destination `e2e::ST_RENEW`
//    Preserved Across `dest.begin_shutdown()` While Saturated `auth_concurrency` Setups Drain in 0 ms
// ---------------------------------------------------------------------------

#[test]
fn pr0011_active_draining_stream_dest_st_renew_preserved_across_shutdown_with_saturated_auth() {
    let tr = TestRuntime::new();
    let allow_fast = Arc::new(AtomicBool::new(true));
    let active_stalled = Arc::new(AtomicUsize::new(0));
    let renewal_calls = Arc::new(AtomicUsize::new(0));

    let dest_auth = Arc::new(GateAuthorizer {
        clock: tr.clock.clone(),
        allow_fast: Arc::clone(&allow_fast),
        stall_delay: MAX_AUTH_TIMEOUT, // 5 s
        initial_ttl: Duration::from_secs(4),
        renew_ttl: Duration::from_secs(30),
        active_stalled: Arc::clone(&active_stalled),
        renewal_calls: Arc::clone(&renewal_calls),
    });

    let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(MAX_SETUP_TIMEOUT)
        .build();
    let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
        .with_setup_timeout(MAX_SETUP_TIMEOUT)
        .with_auth_limits(AuthLimits {
            auth_concurrency: 2,
            auth_timeout: MAX_AUTH_TIMEOUT, // 5 s
            per_peer_pending: 16,
            max_lease_ttl: Duration::from_secs(60),
        })
        .with_authorizer(dest_auth)
        .build();
    let node = Node::builder(tr.runtime.clone()).build();
    node.add_scope(Arc::clone(&dest)).unwrap();

    let (carrier, listener, _) = memory_stream_channel(16_384);
    origin.register_stream_carrier("mem", carrier).unwrap();

    // Destination endpoint that reads all bytes from Origin until EOF, then records them.
    let received_from_origin = Arc::new(Mutex::new(Vec::<u8>::new()));
    struct SinkEndpoint {
        rt: TestRuntime,
        received: Arc<Mutex<Vec<u8>>>,
    }
    impl StreamEndpointHandler for SinkEndpoint {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            let rt = self.rt.clone();
            let rec = Arc::clone(&self.received);
            Box::pin(async move {
                let pair = MemoryStreamPair::pair(16_384);
                let (mut r, mut w) = pair.b.into_halves();
                rt.runtime.spawner.spawn(Box::pin(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = r.read(&mut buf).await {
                        if n == 0 {
                            let _ = w.shutdown().await;
                            break;
                        }
                        rec.lock().unwrap().extend_from_slice(&buf[..n]);
                    }
                }));
                Ok(BoxedStream::from_stream(pair.a))
            })
        }
    }
    let _g = dest
        .publish_stream_endpoint(
            "sink",
            Arc::new(SinkEndpoint {
                rt: tr.clone(),
                received: Arc::clone(&received_from_origin),
            }),
        )
        .unwrap();

    let node_srv = Arc::clone(&node);
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = node_srv.serve_stream_listener(listener).await;
    }));
    tr.drive_until_idle();

    // Step 1: Establish active Stream session (initial lease TTL = 4 s).
    let mut active_stream = tr
        .spawner
        .try_block_on(origin.dial_stream_via(
            dest.public_key(),
            "sink",
            ExplicitPath::direct(1, "mem", b"b".to_vec()),
        ))
        .unwrap()
        .unwrap();
    tr.drive_until_idle();
    assert_eq!(dest.stats().stream.destination.active_sessions, 1);

    // Step 2: Switch authorizer to stall initial setups for 5 s, and fire 4 concurrent inbound
    // setups: 2 saturate `auth_concurrency = 2`, 2 queue behind the saturated semaphore!
    allow_fast.store(false, Ordering::SeqCst);
    for id in 2..=5u64 {
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o
                .dial_stream_via(dpk, "sink", ExplicitPath::direct(id, "mem", b"b".to_vec()))
                .await;
        }));
    }
    tr.drive_until_idle();
    assert_eq!(
        active_stalled.load(Ordering::SeqCst),
        2,
        "exactly 2 setups should saturate auth_concurrency"
    );
    assert_eq!(
        dest.stats().pending_setups,
        4,
        "all 4 setups (2 active + 2 queued) should hold PendingPermit"
    );
    assert_eq!(node.stats().pending_setups, 4);

    // Step 3: Call `dest.begin_shutdown()` -> 0 ms clock advance!
    dest.begin_shutdown();
    tr.drive_until_idle();

    assert_eq!(
        active_stalled.load(Ordering::SeqCst),
        0,
        "all stalled Authorizer::authorize futures MUST be dropped in 0 ms on begin_shutdown()"
    );
    assert_eq!(
        dest.stats().pending_setups,
        0,
        "all PendingPermits (both active and queued) MUST drain in 0 ms"
    );
    assert_eq!(
        node.stats().pending_setups,
        0,
        "all NodePendingPermits MUST drain in 0 ms"
    );
    assert_eq!(
        dest.stats().stream.destination.active_sessions, 1,
        "cancelled setups must never commit or create sessions; only the existing active session remains"
    );
    assert!(!dest.is_drained(), "active Stream session is still gracefully draining until peer ST_FIN");

    // Origin observes Destination's graceful outbound ST_FIN (read returns 0), while Origin's
    // write half remains open!
    let mut eof_buf = [0u8; 8];
    assert_eq!(
        tr.spawner.try_block_on(active_stream.read(&mut eof_buf)),
        Some(Ok(0))
    );

    // Step 4: Advance past 70–80% renewal window of the 4 s initial lease (~3.4 s) so Origin
    // transmits in-band `e2e::ST_RENEW`! AuthGate::concurrency MUST STILL BE OPEN!
    tr.advance_and_drive(Duration::from_millis(3_500));
    assert!(
        renewal_calls.load(Ordering::SeqCst) >= 1,
        "active gracefully-draining Stream Destination MUST evaluate in-band e2e::ST_RENEW"
    );
    assert!(
        dest.stats().auth_endpoint.renewed >= 1,
        "AuthGate::concurrency must stay open on begin_shutdown so e2e::ST_RENEW succeeds"
    );

    // Advance past the original 4 s lease expiry (to t = 5.5 s) — session MUST remain alive
    // because its lease was renewed to 30 s!
    tr.advance_and_drive(Duration::from_secs(2));
    let write_res = tr.spawner.try_block_on(async {
        active_stream.write_all(b"after-renew-during-drain").await?;
        active_stream.shutdown().await
    });
    assert_eq!(write_res, Some(Ok(())));
    tr.drive_until_idle();

    // Step 5: Once Origin sent ST_FIN, Destination completes graceful drain!
    assert_eq!(
        received_from_origin.lock().unwrap().as_slice(),
        b"after-renew-during-drain"
    );
    assert!(dest.is_drained());
    assert!(node.is_drained());
}

// ---------------------------------------------------------------------------
// 9. 0 ms Shutdown Drain: Verifier `admit_transit` & `admit_endpoint` (Stream & Datagram)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_0ms_shutdown_drain_verifier_admission_stream_and_datagram() {
    let auth_limits = AuthLimits {
        auth_concurrency: 1,
        auth_timeout: MAX_AUTH_TIMEOUT, // 5 s
        per_peer_pending: 8,
        max_lease_ttl: Duration::from_secs(60),
    };

    for plane in [Plane::Stream, Plane::Datagram] {
        for is_transit in [false, true] {
            let tr = TestRuntime::new();
            let delayed_auth =
                DelayedAuthorizer::new(tr.clock.clone(), MAX_AUTH_TIMEOUT, Duration::from_secs(60));
            let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_setup_timeout(MAX_SETUP_TIMEOUT)
                .build();
            let verifier = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_setup_timeout(MAX_SETUP_TIMEOUT)
                .with_auth_limits(auth_limits)
                .with_authorizer(Arc::clone(&delayed_auth) as Arc<dyn Authorizer>)
                .build();
            let node = Node::builder(tr.runtime.clone()).build();
            node.add_scope(Arc::clone(&verifier)).unwrap();
            let dest_pk = if is_transit {
                ScopeKeypair::generate().public_key()
            } else {
                verifier.public_key()
            };

            let _pub_guard;
            let _ing_guard;
            match plane {
                Plane::Stream => {
                    let (c_down, _l_down, _) = memory_stream_channel(16_384);
                    _pub_guard = if is_transit {
                        verifier
                            .publish_stream_transit(
                                "to-b",
                                static_stream_transit(c_down, b"b".to_vec()),
                            )
                            .unwrap()
                    } else {
                        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
                        verifier.publish_stream_endpoint("ep", ep).unwrap()
                    };
                    _ing_guard = None;
                    // Use stalled-writer inbound streams to verify 0 ms drain skips 50 ms SETUP_ERR!
                    let p1 = MemoryStreamPair::pair(16_384);
                    let p2 = MemoryStreamPair::pair(16_384);
                    node.accept_stream(ScriptedStream::from_memory(p1.b, WriteScript::AlwaysStall))
                        .unwrap();
                    node.accept_stream(ScriptedStream::from_memory(p2.b, WriteScript::AlwaysStall))
                        .unwrap();

                    struct QueueCarrier(Mutex<Vec<MemoryStream>>);
                    impl StreamCarrier for QueueCarrier {
                        type Stream = BoxedStream;
                        fn caps(&self) -> ChannelCaps {
                            ChannelCaps::fixed(16_384, true)
                        }
                        async fn dial_stream(
                            &self,
                            _loc: &[u8],
                        ) -> Result<Self::Stream, CoreError> {
                            let s = self.0.lock().unwrap().pop().unwrap();
                            Ok(BoxedStream::from_stream(s))
                        }
                    }
                    origin
                        .register_stream_carrier("mem", QueueCarrier(Mutex::new(vec![p2.a, p1.a])))
                        .unwrap();

                    for id in 1..=2u64 {
                        let o = Arc::clone(&origin);
                        let path = if is_transit {
                            ExplicitPath::direct(id, "mem", b"h".to_vec())
                                .with_hops(vec![HopSpec::new(verifier.public_key(), "to-b")])
                        } else {
                            ExplicitPath::direct(id, "mem", b"b".to_vec())
                        };
                        tr.runtime.spawner.spawn(Box::pin(async move {
                            let _ = o.dial_stream_via(dest_pk, "ep", path).await;
                        }));
                    }
                }
                Plane::Datagram => {
                    let c_down = shared_dg_channel(1_500);
                    _pub_guard = if is_transit {
                        verifier
                            .publish_datagram_transit(
                                "to-b",
                                static_dg_transit(c_down.carrier, b"b".to_vec()),
                            )
                            .unwrap()
                    } else {
                        let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
                        verifier.publish_datagram_endpoint("ep", 1_200, ep).unwrap()
                    };
                    let ch = shared_dg_channel(1_500);
                    let stalled_b =
                        ControllableDgLink::new(Arc::clone(&ch.b_link), Arc::new(AtomicBool::new(true)));
                    origin.register_datagram_carrier("mem", ch.carrier).unwrap();
                    _ing_guard = Some(node.attach_datagram(stalled_b).unwrap());

                    for id in 1..=2u64 {
                        let o = Arc::clone(&origin);
                        let path = if is_transit {
                            ExplicitPath::direct(id, "mem", b"h".to_vec())
                                .with_hops(vec![HopSpec::new(verifier.public_key(), "to-b")])
                        } else {
                            ExplicitPath::direct(id, "mem", b"b".to_vec())
                        };
                        tr.runtime.spawner.spawn(Box::pin(async move {
                            let _ = o.dial_datagram_via(dest_pk, "ep", 1_200, path).await;
                        }));
                    }
                }
            }

            tr.drive_until_idle();
            assert_eq!(delayed_auth.active_initial.load(Ordering::SeqCst), 1);
            assert_eq!(verifier.stats().pending_setups, 2);
            assert_eq!(node.stats().pending_setups, 2);

            // Shutdown with 0 ms clock advance!
            verifier.begin_shutdown();
            tr.drive_until_idle();

            assert_eq!(delayed_auth.active_initial.load(Ordering::SeqCst), 0);
            assert_eq!(verifier.stats().pending_setups, 0);
            assert_eq!(node.stats().pending_setups, 0);
            assert!(verifier.is_drained());
            assert!(node.is_drained());
            assert_eq!(verifier.stats().stream.destination.active_sessions, 0);
            assert_eq!(verifier.stats().datagram.destination.active_sessions, 0);
            assert_eq!(verifier.stats().stream.transit.active_sessions, 0);
            assert_eq!(verifier.stats().datagram.transit.active_sessions, 0);
        }
    }
}

// ---------------------------------------------------------------------------
// 10. 0 ms Shutdown Drain: All Originator Phases (Stream & Datagram)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_0ms_shutdown_drain_originator_phases() {
    // 10A: Stalled CredentialProvider (both Stream and Datagram).
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_auth_limits(AuthLimits {
                auth_timeout: MAX_AUTH_TIMEOUT,
                ..AuthLimits::default()
            })
            .with_credentials(Arc::new(HangingCredentials {
                clock: tr.clock.clone(),
                delay: MAX_AUTH_TIMEOUT,
            }))
            .build();
        let (cs, _, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("st", cs).unwrap();
        let cdg = shared_dg_channel(1_500);
        origin.register_datagram_carrier("dg", cdg.carrier).unwrap();

        let (tx, rx) = async_channel::bounded(1);
        let o = Arc::clone(&origin);
        let peer = ScopeKeypair::generate().public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let err = match plane {
                Plane::Stream => o
                    .dial_stream_via(peer, "ep", ExplicitPath::direct(1, "st", b"b".to_vec()))
                    .await
                    .unwrap_err(),
                Plane::Datagram => o
                    .dial_datagram_via(
                        peer,
                        "ep",
                        1_200,
                        ExplicitPath::direct(1, "dg", b"b".to_vec()),
                    )
                    .await
                    .unwrap_err(),
            };
            let _ = tx.send(err).await;
        }));
        tr.drive_until_idle();
        assert!(!origin.is_drained(), "SessionPermit held during credential fetch");

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(origin.is_drained());
    }

    // 10B: Stalled carrier.dial_stream / carrier.open_link.
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        origin
            .register_stream_carrier("hang", HangingStreamCarrier)
            .unwrap();
        origin
            .register_datagram_carrier("hang", HangingDgCarrier)
            .unwrap();

        let (tx, rx) = async_channel::bounded(1);
        let o = Arc::clone(&origin);
        let peer = ScopeKeypair::generate().public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let err = match plane {
                Plane::Stream => o
                    .dial_stream_via(peer, "ep", ExplicitPath::direct(1, "hang", b"b".to_vec()))
                    .await
                    .unwrap_err(),
                Plane::Datagram => o
                    .dial_datagram_via(
                        peer,
                        "ep",
                        1_200,
                        ExplicitPath::direct(1, "hang", b"b".to_vec()),
                    )
                    .await
                    .unwrap_err(),
            };
            let _ = tx.send(err).await;
        }));
        tr.drive_until_idle();
        assert!(!origin.is_drained());

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(origin.is_drained());
    }

    // 10C: Stalled setup reply wait (read_setup_reply / replies.next_reply).
    for plane in [Plane::Stream, Plane::Datagram] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let (cs, _ls_never_polled, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("silent", cs).unwrap();
        let cdg = shared_dg_channel(1_500);
        origin
            .register_datagram_carrier("silent", cdg.carrier)
            .unwrap();

        let (tx, rx) = async_channel::bounded(1);
        let o = Arc::clone(&origin);
        let peer = ScopeKeypair::generate().public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let err = match plane {
                Plane::Stream => o
                    .dial_stream_via(peer, "ep", ExplicitPath::direct(1, "silent", b"b".to_vec()))
                    .await
                    .unwrap_err(),
                Plane::Datagram => o
                    .dial_datagram_via(
                        peer,
                        "ep",
                        1_200,
                        ExplicitPath::direct(1, "silent", b"b".to_vec()),
                    )
                    .await
                    .unwrap_err(),
            };
            let _ = tx.send(err).await;
        }));
        tr.drive_until_idle();
        assert!(!origin.is_drained());

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(origin.is_drained());
    }

    // 10D: StagedStream::confirm (stalled awaiting OPEN_OK) & StagedDatagram::confirm (stalled link).
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let (cs, ls, _) = memory_stream_channel(16_384);
        origin.register_stream_carrier("st", cs).unwrap();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::from_secs(10));
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();
        spawn_stream_listener(&tr, &dest, ls);
        tr.drive_until_idle();

        let staged = tr
            .spawner
            .try_block_on(origin.dial_stream_staged_via(
                dest.public_key(),
                "ep",
                ExplicitPath::direct(1, "st", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let (tx, rx) = async_channel::bounded(1);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = tx.send(staged.confirm().await.unwrap_err()).await;
        }));
        tr.drive_until_idle();
        assert!(!origin.is_drained());

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(origin.is_drained());
    }
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let pair = MemoryDatagramPair::pair(1_500);
        // Allow SETUP_FWD send (#1), then stall confirm send (#2)!
        let (orig_link, _stalled) = ControllableDgLink::stall_after(Arc::clone(&pair.a), 1);
        origin
            .register_datagram_carrier(
                "dg",
                SharedDgCarrier {
                    link: orig_link,
                    delay: Duration::ZERO,
                    clock: None,
                },
            )
            .unwrap();
        let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_datagram_endpoint("ep", 1_200, ep).unwrap();
        let _ing = dest.attach_datagram(Arc::clone(&pair.b)).unwrap();
        tr.drive_until_idle();

        let staged = tr
            .spawner
            .try_block_on(origin.dial_datagram_staged_via(
                dest.public_key(),
                "ep",
                1_200,
                ExplicitPath::direct(1, "dg", b"b".to_vec()),
            ))
            .unwrap()
            .unwrap();
        let (tx, rx) = async_channel::bounded(1);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = tx.send(staged.confirm().await.unwrap_err()).await;
        }));
        tr.drive_until_idle();
        assert!(!origin.is_drained());

        origin.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(rx.try_recv().unwrap(), CoreError::Closed);
        assert!(origin.is_drained());
    }
}

// ---------------------------------------------------------------------------
// 11. 0 ms Shutdown Drain: Stream Destination & Stream Transit (Including Stalled Writers)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_0ms_shutdown_drain_stream_dest_and_transit_including_stalled_writers() {
    struct OneShotStreamCarrier(Mutex<Option<MemoryStream>>);
    impl StreamCarrier for OneShotStreamCarrier {
        type Stream = BoxedStream;
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(16_384, true)
        }
        async fn dial_stream(&self, _loc: &[u8]) -> Result<Self::Stream, CoreError> {
            let s = self.0.lock().unwrap().take().unwrap();
            Ok(BoxedStream::from_stream(s))
        }
    }

    // 11A: Stream Destination stalled in write_frame(SETUP_OK) with AlwaysStall writer.
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();
        let pair = MemoryStreamPair::pair(16_384);
        dest.accept_stream(ScriptedStream::from_memory(pair.b, WriteScript::AlwaysStall))
            .unwrap();
        origin
            .register_stream_carrier("mem", OneShotStreamCarrier(Mutex::new(Some(pair.a))))
            .unwrap();
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o
                .dial_stream_via(dpk, "ep", ExplicitPath::direct(1, "mem", b"b".to_vec()))
                .await;
        }));
        tr.drive_until_idle();
        assert!(!dest.is_drained());
        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(dest.is_drained(), "stalled write_frame(SETUP_OK) must drain in 0 ms");
    }

    // 11B: Stream Destination stalled in 1.0 RTT initial-ST_DATA TrafficGate::Delay sleep_paced
    //      with a stalled writer -> MUST skip send_best_effort_terminal_close and drain in 0 ms!
    {
        let tr = TestRuntime::new();
        let origin_kp = ScopeKeypair::generate();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(TrafficGateAuthorizer {
                ttl: Duration::from_secs(60),
                gate: Arc::new(DelayStreamGate(Duration::from_secs(10))),
            }))
            .build();
        let (ep, opens) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();

        // Allow 1 write (SETUP_OK), then stall every subsequent write (would block 50 ms terminal close!).
        let pair = MemoryStreamPair::pair(16_384);
        dest.accept_stream(ScriptedStream::from_memory(
            pair.b,
            WriteScript::StallAfterWrites {
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        ))
        .unwrap();
        tr.drive_until_idle();

        let cookies = HashMap::new();
        let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key());
        let (st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
            local: &origin_kp,
            psk_provider: &origin_psks,
            plane: Plane::Stream,
            origin_local_mtu: 16_384,
            min_mtu: 20,
            upstream_cid: Cid::UNBOUND,
            destination: dest.public_key(),
            endpoint: "ep",
            dest_credential: b"",
            hops: &[],
            cookies: &cookies,
            wall_time_ms: tr.runtime.wall_time_ms(),
        })
        .unwrap();

        let (mut r, mut w) = pair.a.into_halves();
        tr.spawner
            .try_block_on(async {
                w.write_all(&flight).await.unwrap();
                let mut ok_wire = [0u8; 70];
                r.read_exact(&mut ok_wire).await.unwrap();
                let est = st.finish_setup_ok(&ok_wire).unwrap();
                let mut tx = StreamCipher::new(est.session_keys.tx_key());
                let mut rec = Vec::new();
                tx.seal_into(e2e_st::ST_DATA, b"delayed-1rtt-payload", &mut rec)
                    .unwrap();
                let hdr = StHopHeader {
                    kind: outer::ST_DATA,
                    ttl_or_dist: 0,
                    len: u16::try_from(rec.len()).unwrap(),
                };
                w.write_all(&hdr.encode()).await.unwrap();
                w.write_all(&rec).await.unwrap();
            })
            .unwrap();
        tr.drive_until_idle();
        assert_eq!(opens.load(Ordering::SeqCst), 0, "still paced in sleep_paced before open()");
        assert!(!dest.is_drained());

        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest.is_drained(),
            "shutdown during 1.0 RTT sleep_paced MUST skip 50 ms terminal close and drain in 0 ms"
        );
        assert_eq!(opens.load(Ordering::SeqCst), 0);
    }

    // 11C: Stream Destination stalled in handler.open AND in OPEN_OK write (both with stalled writers!).
    for stall_in_open in [true, false] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let delay = if stall_in_open {
            Duration::from_secs(10)
        } else {
            Duration::ZERO
        };
        let (ep, _) = StreamEchoEndpoint::new(&tr, delay);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();

        let pair = MemoryStreamPair::pair(16_384);
        // Write #1 is SETUP_OK; write #2 (TARGET_* or OPEN_OK) stalls forever!
        dest.accept_stream(ScriptedStream::from_memory(
            pair.b,
            WriteScript::StallAfterWrites {
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        ))
        .unwrap();
        origin
            .register_stream_carrier("mem", OneShotStreamCarrier(Mutex::new(Some(pair.a))))
            .unwrap();
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o
                .dial_stream_via(dpk, "ep", ExplicitPath::direct(1, "mem", b"b".to_vec()))
                .await;
        }));
        tr.drive_until_idle();
        assert!(!dest.is_drained());

        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest.is_drained(),
            "Stream Destination handler.open / OPEN_OK shutdown must drain in 0 ms even on stalled writer"
        );
    }

    // 11D: Stream Transit stalled in handler.open AND downstream reply wait (both with AlwaysStall left_w).
    for stall_in_open in [true, false] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest_pk = ScopeKeypair::generate().public_key();

        let (c_down, _l_down_silent, _) = memory_stream_channel(16_384);
        let _t0 = hop0
            .publish_stream_transit(
                "to-b",
                Arc::new(DelayedStreamTransit {
                    carrier: c_down,
                    locator: b"b".to_vec(),
                    clock: tr.clock.clone(),
                    delay: if stall_in_open {
                        Duration::from_secs(10)
                    } else {
                        Duration::ZERO
                    },
                    fail_with: None,
                }),
            )
            .unwrap();

        let pair = MemoryStreamPair::pair(16_384);
        hop0.accept_stream(ScriptedStream::from_memory(pair.b, WriteScript::AlwaysStall))
            .unwrap();
        origin
            .register_stream_carrier("to_h0", OneShotStreamCarrier(Mutex::new(Some(pair.a))))
            .unwrap();
        let o = Arc::clone(&origin);
        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o.dial_stream_via(dest_pk, "ep", path).await;
        }));
        tr.drive_until_idle();
        assert!(!hop0.is_drained());

        hop0.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            hop0.is_drained(),
            "Stream Transit shutdown must skip 50 ms SETUP_ERR and drain in 0 ms on stalled left_w"
        );
    }

    // 11E: Stream post-admit `record_and_send_stream_setup_err` (Denied) mid-50ms on stalled writer
    //      cancels immediately on `begin_shutdown()` in 0 ms!
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone()).build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(DenyAllAuth))
            .build();
        let (ep, _) = StreamEchoEndpoint::new(&tr, Duration::ZERO);
        let _g = dest.publish_stream_endpoint("ep", ep).unwrap();
        let pair = MemoryStreamPair::pair(16_384);
        dest.accept_stream(ScriptedStream::from_memory(pair.b, WriteScript::AlwaysStall))
            .unwrap();
        origin
            .register_stream_carrier("mem", OneShotStreamCarrier(Mutex::new(Some(pair.a))))
            .unwrap();
        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o
                .dial_stream_via(dpk, "ep", ExplicitPath::direct(1, "mem", b"b".to_vec()))
                .await;
        }));
        tr.drive_until_idle();
        // Currently blocked mid-50ms inside `record_and_send_stream_setup_err`!
        tr.advance_and_drive(Duration::from_millis(10));
        assert!(!dest.is_drained());

        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest.is_drained(),
            "mid-50ms record_and_send_stream_setup_err must cancel in 0 ms on begin_shutdown()"
        );
    }
}

// ---------------------------------------------------------------------------
// 12. 0 ms Shutdown Drain: Datagram Destination & Datagram Transit (Including Stalled Links
//     and Mid-50ms `SETUP_ERR` / `SETUP_COOKIE` Forward)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_0ms_shutdown_drain_datagram_dest_and_transit_including_stalled_writers() {
    // 12A: Datagram Destination stalled in SETUP_OK send, AwaitingConfirm, and handler.open
    //      with stalled carrier links -> 0 ms drain (synchronous send_now on post-SETUP_OK)!
    for stage in 0..3u8 {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let open_delay = if stage == 2 {
            Duration::from_secs(10)
        } else {
            Duration::ZERO
        };
        let (ep, _) = DatagramEchoEndpoint::new(&tr, open_delay);
        let _g = dest.publish_datagram_endpoint("ep", 1_200, ep).unwrap();

        let pair = MemoryDatagramPair::pair(1_500);
        let dest_link: Arc<dyn DatagramLink> = if stage == 0 {
            // Stall immediately on SETUP_OK!
            ControllableDgLink::new(Arc::clone(&pair.b), Arc::new(AtomicBool::new(true)))
        } else {
            // Allow 1 send (SETUP_OK), then stall every subsequent send (e2e::DG_CLOSE)!
            ControllableDgLink::stall_after(Arc::clone(&pair.b), 1).0
        };
        origin
            .register_datagram_carrier(
                "dg",
                SharedDgCarrier {
                    link: Arc::clone(&pair.a) as Arc<dyn DatagramLink>,
                    delay: Duration::ZERO,
                    clock: None,
                },
            )
            .unwrap();
        let _ing = dest.attach_datagram(dest_link).unwrap();
        tr.drive_until_idle();

        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        let _staged_holder;
        if stage == 1 {
            // Stage only -> leaves Destination parked in AwaitingConfirm!
            _staged_holder = Some(
                tr.spawner
                    .try_block_on(o.dial_datagram_staged_via(
                        dpk,
                        "ep",
                        1_200,
                        ExplicitPath::direct(1, "dg", b"b".to_vec()),
                    ))
                    .unwrap()
                    .unwrap(),
            );
        } else {
            _staged_holder = None;
            tr.runtime.spawner.spawn(Box::pin(async move {
                let path = ExplicitPath::direct(1, "dg", b"b".to_vec());
                let _ = o.dial_datagram_via(dpk, "ep", 1_200, path).await;
            }));
        }
        tr.drive_until_idle();
        assert!(
            !dest.is_drained(),
            "stage {stage} should be active before shutdown: stats={:?}",
            dest.stats()
        );

        dest.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            dest.is_drained(),
            "Datagram Destination stage {stage} MUST drain in 0 ms even on stalled link"
        );
    }

    // 12B: Datagram Transit stalled in handler.open, SetupReplies::send, replies.next_reply,
    //      SETUP_OK send, AND mid-50ms left.send_best_effort on SETUP_ERR & SETUP_COOKIE!
    enum DgTransitCase {
        HandlerOpen,
        SetupRepliesSend,
        RepliesNextReply,
        SetupOkSend,
        Mid50msSetupErr,
        Mid50msSetupCookie,
    }

    for case in [
        DgTransitCase::HandlerOpen,
        DgTransitCase::SetupRepliesSend,
        DgTransitCase::RepliesNextReply,
        DgTransitCase::SetupOkSend,
        DgTransitCase::Mid50msSetupErr,
        DgTransitCase::Mid50msSetupCookie,
    ] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let left_pair = MemoryDatagramPair::pair(1_500);
        // Stall hop0's left link so any SETUP_ERR/SETUP_COOKIE/SETUP_OK write on `left` blocks!
        let hop_left_stalled =
            ControllableDgLink::new(Arc::clone(&left_pair.b), Arc::new(AtomicBool::new(true)));
        origin
            .register_datagram_carrier(
                "to_h0",
                SharedDgCarrier {
                    link: Arc::clone(&left_pair.a) as Arc<dyn DatagramLink>,
                    delay: Duration::ZERO,
                    clock: None,
                },
            )
            .unwrap();
        let _i0 = hop0.attach_datagram(hop_left_stalled).unwrap();

        let right_pair = MemoryDatagramPair::pair(1_500);
        let right_out_link: Arc<dyn DatagramLink> = match case {
            DgTransitCase::SetupRepliesSend => {
                ControllableDgLink::new(Arc::clone(&right_pair.a), Arc::new(AtomicBool::new(true)))
            }
            _ => Arc::clone(&right_pair.a) as Arc<dyn DatagramLink>,
        };
        let open_delay = match case {
            DgTransitCase::HandlerOpen => Duration::from_secs(10),
            _ => Duration::ZERO,
        };
        let _t0 = hop0
            .publish_datagram_transit(
                "to-b",
                Arc::new(DelayedDatagramTransit {
                    carrier: SharedDgCarrier {
                        link: right_out_link,
                        delay: Duration::ZERO,
                        clock: None,
                    },
                    locator: b"b".to_vec(),
                    clock: tr.clock.clone(),
                    delay: open_delay,
                }),
            )
            .unwrap();

        let dest = match case {
            DgTransitCase::Mid50msSetupErr => {
                confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                    .with_authorizer(Arc::new(DenyAllAuth))
                    .build()
            }
            _ => confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
                .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
                .build(),
        };
        let (dep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _dep = dest.publish_datagram_endpoint("ep", 1_200, dep).unwrap();

        let _i1 = match case {
            DgTransitCase::RepliesNextReply => None, // never attach -> silent downstream
            DgTransitCase::Mid50msSetupCookie => {
                dest.set_under_load(Some(true));
                Some(dest.attach_datagram(Arc::clone(&right_pair.b)).unwrap())
            }
            _ => Some(dest.attach_datagram(Arc::clone(&right_pair.b)).unwrap()),
        };
        tr.drive_until_idle();

        let o = Arc::clone(&origin);
        let dpk = dest.public_key();
        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        tr.runtime.spawner.spawn(Box::pin(async move {
            let _ = o.dial_datagram_via(dpk, "ep", 1_200, path).await;
        }));
        tr.drive_until_idle();

        // Advance 10 ms for the mid-50ms send_best_effort cases so we prove shutdown cancels mid-wait!
        if matches!(
            case,
            DgTransitCase::Mid50msSetupErr | DgTransitCase::Mid50msSetupCookie
        ) {
            tr.advance_and_drive(Duration::from_millis(10));
        }
        assert!(!hop0.is_drained(), "hop0 must be active before shutdown");

        hop0.begin_shutdown();
        tr.drive_until_idle();
        assert!(
            hop0.is_drained(),
            "Datagram Transit MUST drain in 0 ms on begin_shutdown() even with stalled left link"
        );
        // For Mid50msSetupCookie, CookieRetryCache + hold_for_cookie_retry MUST also have released
        // the outbound-only port right_pair.a immediately (only inbound left_pair.b remains)!
        if matches!(case, DgTransitCase::Mid50msSetupCookie) {
            assert_eq!(
                hop0.stats().active_datagram_ports, 1,
                "begin_shutdown() MUST immediately release cookie-retry OutboundPortHold"
            );
        }
    }

    // 12C: Post-SETUP_COOKIE hold_for_cookie_retry (15 s) releases outbound port in 0 ms on begin_shutdown().
    {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let a_h0 = shared_dg_channel(1_500);
        let h0_b = shared_dg_channel(1_500);
        origin.register_datagram_carrier("to_h0", a_h0.carrier).unwrap();
        let _t0 = hop0
            .publish_datagram_transit("to-b", static_dg_transit(h0_b.carrier, b"b".to_vec()))
            .unwrap();
        let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _ep = dest.publish_datagram_endpoint("ep", 1_200, ep).unwrap();
        let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
        let _i1 = dest.attach_datagram(Arc::clone(&h0_b.b_link)).unwrap();
        tr.drive_until_idle();

        dest.set_under_load(Some(true));
        let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
            .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
        let dg = tr
            .spawner
            .try_block_on(origin.dial_datagram_via(dest.public_key(), "ep", 1_200, path))
            .unwrap()
            .unwrap();
        drop(dg);
        tr.drive_until_idle();
        assert_eq!(hop0.stats().active_datagram_ports, 2);

        hop0.begin_shutdown();
        tr.drive_until_idle();
        assert_eq!(
            hop0.stats().active_datagram_ports, 1,
            "begin_shutdown() MUST wake wait_signal and retire 15 s held outbound port in 0 ms"
        );
    }
}

// ---------------------------------------------------------------------------
// 13. `ScopeInstance` Drop WITHOUT `begin_shutdown()` Releases `OutboundPortHold` &
//     Underlying `DatagramLink` in 0 ms (Both Unconsumed Cache & Post-Retry Hold-Only Cases)
// ---------------------------------------------------------------------------

#[test]
fn pr0011_scope_instance_drop_without_begin_shutdown_releases_cookie_retry_hold_in_0ms() {
    for consume_retry in [false, true] {
        let tr = TestRuntime::new();
        let origin = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .build();
        let hop0 = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();
        let dest = confluence_core::testing::test_scope_builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_setup_timeout(MAX_SETUP_TIMEOUT)
            .with_authorizer(Arc::new(AllowAll(Duration::from_secs(60))))
            .build();

        let a_h0 = shared_dg_channel(1_500);
        let h0_b_pair = MemoryDatagramPair::pair(1_500);
        let out_link_dropped = Arc::new(AtomicBool::new(false));
        let tracked_out_link =
            ControllableDgLink::with_drop_flag(Arc::clone(&h0_b_pair.a), Arc::clone(&out_link_dropped));

        // Carrier that hands out `tracked_out_link` once and DOES NOT retain an extra Arc after!
        struct OneShotTrackedDgCarrier {
            caps: ChannelCaps,
            link: Mutex<Option<Arc<dyn DatagramLink>>>,
        }
        impl DatagramCarrier for OneShotTrackedDgCarrier {
            type Link = Arc<dyn DatagramLink>;
            fn caps(&self) -> ChannelCaps {
                self.caps.clone()
            }
            async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
                let l = self.link.lock().unwrap().take().unwrap();
                Ok(l)
            }
        }
        let tracked_carrier = OneShotTrackedDgCarrier {
            caps: tracked_out_link.caps(),
            link: Mutex::new(Some(tracked_out_link)),
        };

        origin
            .register_datagram_carrier("to_h0", a_h0.carrier)
            .unwrap();
        let t0_guard = hop0
            .publish_datagram_transit("to-b", static_dg_transit(tracked_carrier, b"b".to_vec()))
            .unwrap();
        let (ep, _) = DatagramEchoEndpoint::new(&tr, Duration::ZERO);
        let _ep = dest.publish_datagram_endpoint("ep", 1_200, ep).unwrap();
        let _i0 = hop0.attach_datagram(Arc::clone(&a_h0.b_link)).unwrap();
        let _i1 = dest.attach_datagram(Arc::clone(&h0_b_pair.b)).unwrap();
        tr.drive_until_idle();

        dest.set_under_load(Some(true));

        if consume_retry {
            // Case B: Origin completes retry (consuming cached Binding), then drops session,
            // leaving ONLY the 15 s `hold_for_cookie_retry` task holding `OutboundPortHold`!
            let path = ExplicitPath::direct(1, "to_h0", b"h0".to_vec())
                .with_hops(vec![HopSpec::new(hop0.public_key(), "to-b")]);
            let dg = tr
                .spawner
                .try_block_on(origin.dial_datagram_via(dest.public_key(), "ep", 1_200, path))
                .unwrap()
                .unwrap();
            assert_eq!(dest.stats().mac2_challenges_total, 1);
            drop(dg);
            tr.drive_until_idle();
        } else {
            // Case A: Craft a single initial SETUP_FWD so hop0 receives SETUP_COOKIE from dest,
            // caches `Binding` in `CookieRetryCache` AND spawns `hold_for_cookie_retry` (15 s),
            // and Origin NEVER retries!
            let origin_kp = ScopeKeypair::generate();
            let origin_psks = confluence_core::testing::TestPairwisePsks::for_scope(origin_kp.public_key());
            let cookies = HashMap::new();
            let (_st, flight) = SetupFlightBuilder::build(&SetupFlightParams {
                local: &origin_kp,
                psk_provider: &origin_psks,
                plane: Plane::Datagram,
                origin_local_mtu: 1_500,
                min_mtu: 1_200,
                upstream_cid: Cid::from_parts(1, 1).unwrap(),
                destination: dest.public_key(),
                endpoint: "ep",
                dest_credential: b"",
                hops: &[HopFlightInput {
                    peer: hop0.public_key(),
                    target: "to-b",
                    credential: b"",
                }],
                cookies: &cookies,
                wall_time_ms: tr.runtime.wall_time_ms(),
            })
            .unwrap();
            a_h0.a_link
                .try_send(PacketBuf::from_payload(&flight))
                .unwrap();
            tr.drive_until_idle();
            assert_eq!(dest.stats().mac2_challenges_total, 1);
            // Receive the forwarded SETUP_COOKIE on a_h0.a_link.
            let reply = tr.spawner.try_block_on(a_h0.a_link.recv()).unwrap().unwrap();
            assert_eq!(reply.payload()[0], outer::SETUP_COOKIE);
        }

        assert_eq!(hop0.stats().active_datagram_ports, 2);
        assert!(
            !out_link_dropped.load(Ordering::SeqCst),
            "outbound DatagramLink must still be held before ScopeInstance drop"
        );

        // Drop `hop0` WITHOUT calling `hop0.begin_shutdown()`!
        drop(t0_guard);
        drop(hop0);
        tr.drive_until_idle();

        assert!(
            out_link_dropped.load(Ordering::SeqCst),
            "consume_retry={consume_retry}: dropping ScopeInstance WITHOUT begin_shutdown() MUST \
             immediately wake wait_signal, drop OutboundPortHold, retire outbound DatagramPort, \
             and drop its underlying DatagramLink in 0 ms!"
        );
    }
}
