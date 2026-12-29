//! NAT-behind passive relay client components: [`PassivePresenceClient`],
//! [`PassiveStreamPool`], [`RelayClientDatagramLink`], [`RelayDatagramListener`], and
//! [`RelayDatagramCarrier`].
//!
//! All timeouts, exponential backoffs, standby replenishments, NAT keepalives, and 70–80% lease
//! renewals execute strictly via Core's injected [`confluence_core::runtime::Clock`] and
//! [`confluence_core::runtime::TaskSpawner`].

use core::fmt;
#[cfg(feature = "datagram")]
use core::task::{Context, Poll, Waker};
use core::time::Duration;
#[cfg(feature = "datagram")]
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[cfg(feature = "datagram")]
use confluence_core::LinkId;
#[cfg(feature = "datagram")]
use confluence_core::PacketBuf;
use confluence_core::auth::{CredentialProvider, CredentialRequest, PresharedKey};
use confluence_core::channel::{ChannelCaps, PadPolicy};
#[cfg(any(feature = "stream", feature = "datagram"))]
use confluence_core::channel::PadFrameKind;
#[cfg(feature = "stream")]
use confluence_core::channel::{
    BoxedStream, IntoStreamHalves, StreamCarrier, StreamListener, StreamRead, StreamReadExt,
    StreamWriteExt,
};
#[cfg(feature = "datagram")]
use confluence_core::channel::{
    DatagramCarrier, DatagramLink, DatagramLinkExt, DatagramListener, TrySendError,
};
use confluence_core::constants::{RENEWAL_JITTER_MAX_PCT, RENEWAL_JITTER_MIN_PCT};
use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::{CoreError, Credential, Plane, PublicKey, TargetRef, ValidatedName};
#[cfg(feature = "stream")]
use confluence_core::{Node, ScopeInstance};
#[cfg(any(feature = "stream", feature = "datagram"))]
use confluence_std_util::opcodes::{EXT_PAD_OPCODE, MAX_EXT_PAD_LEN};
#[cfg(any(feature = "stream", feature = "datagram"))]
use confluence_std_util::pad::ExtPadPolicy;
#[cfg(feature = "stream")]
use confluence_std_util::pad::{ExtPadRxGuard, append_ext_pad_frame};
#[cfg(feature = "datagram")]
use confluence_std_util::pad::{strip_ext_datagram_pad, wrap_ext_datagram_pad_alloc};
#[cfg(feature = "datagram")]
use confluence_std_util::queue::BoundedPacketQueue;
use confluence_std_util::time::{ExponentialBackoff, JitterMode};
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

#[cfg(feature = "stream")]
use crate::config::DEFAULT_TARGET_STANDBY;
use crate::config::{
    DEFAULT_INITIAL_BACKOFF, DEFAULT_MAX_BACKOFF, DEFAULT_REG_TIMEOUT, DEFAULT_STARTUP_TIMEOUT,
    DEFAULT_TRANSIT_PREFIX, RelayLinkStats, RelayStartup,
};
#[cfg(feature = "datagram")]
use crate::config::{DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_MUX_QUEUE_CAP, RelayDgMode};
#[cfg(feature = "datagram")]
use crate::crypto::RelaySessionKeys;
#[cfg(feature = "stream")]
use crate::crypto::verify_stream_activate_mac;
use crate::crypto::{
    RelayKeypair, RelayNoiseInitiator, compute_deregister_mac, compute_mac1,
    is_canonical_public_key,
};
#[cfg(feature = "datagram")]
use crate::crypto::{
    compute_dg_bind_mac, compute_keepalive_mac, compute_mac2, unseal_cookie_challenge,
    verify_dg_bind_mac, verify_keepalive_mac,
};
use crate::error::RelayError;
#[cfg(feature = "stream")]
use crate::sync::{
    BoundedItemQueue, OneShotExtPadStripRead, drain_ext_pad_deadline_or_shutdown,
    read_exact_deadline_or_shutdown, write_all_flush_deadline_or_shutdown,
};
use crate::sync::{
    NotifyFlag, WakeSignal, sleep_or_shutdown, sleep_until_or_shutdown, with_deadline_or_shutdown,
};
#[cfg(feature = "datagram")]
use crate::sync::{OneShotSender, oneshot, race2};
#[cfg(feature = "datagram")]
use crate::wire::{
    RELAY_CHALLENGE, RELAY_DG_BIND, RELAY_DG_FLAG_HAS_MAC2, RELAY_DG_FORWARD,
    RELAY_DG_FORWARD_HEADER_LEN, RELAY_ERR, RELAY_FLAG_DIRECT_DG, RELAY_HELLO, RELAY_KEEPALIVE,
    RELAY_REGISTER, RELAY_REGISTER_OK, encode_dg_bind, encode_keepalive, parse_challenge,
    parse_dg_bind, parse_keepalive, prepend_dg_forward_header, strip_dg_forward_header,
};
#[cfg(feature = "stream")]
use crate::wire::{
    RELAY_FLAG_REPLACE, RELAY_STREAM_ACTIVATE, RELAY_STREAM_ACTIVATE_LEN, RELAY_STREAM_CLAIM,
};
use crate::wire::{
    RELAY_ERR_LEN, RELAY_FLAG_PROBE_ONLY, RELAY_REGISTER_OK_LEN, encode_deregister,
    encode_reg_plaintext,
};

#[cfg(feature = "stream")]
const ACCEPT_QUEUE_CAP: usize = 64;
#[cfg(feature = "datagram")]
const MAX_COOKIE_RETRIES: usize = 2;

// ---------------------------------------------------------------------------
// Shared Client Metrics, Startup Coordinator & Renewal Helper
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ClientMetrics {
    queue_drops: AtomicU64,
    reg_attempts: AtomicU64,
    reg_successes: AtomicU64,
    reg_failures: AtomicU64,
    active_standby_streams: AtomicUsize,
    registered: AtomicBool,
}

impl ClientMetrics {
    fn snapshot(&self) -> RelayLinkStats {
        RelayLinkStats {
            queue_drops: self.queue_drops.load(Ordering::Relaxed),
            reg_attempts: self.reg_attempts.load(Ordering::Relaxed),
            reg_successes: self.reg_successes.load(Ordering::Relaxed),
            reg_failures: self.reg_failures.load(Ordering::Relaxed),
            active_standby_streams: self.active_standby_streams.load(Ordering::Acquire),
            registered: self.registered.load(Ordering::Acquire),
        }
    }
}

struct StartupState {
    ready: bool,
    last_error: Option<RelayError>,
}

struct StartupCoordinator {
    state: Mutex<StartupState>,
    signal: WakeSignal,
}

impl StartupCoordinator {
    fn new() -> Self {
        Self {
            state: Mutex::new(StartupState {
                ready: false,
                last_error: None,
            }),
            signal: WakeSignal::new(),
        }
    }

    fn record_ready(&self) {
        {
            let mut st = self.state.lock();
            st.ready = true;
            st.last_error = None;
        }
        self.signal.notify();
    }

    fn record_error(&self, err: &RelayError) {
        {
            let mut st = self.state.lock();
            if !st.ready
                && !st
                    .last_error
                    .as_ref()
                    .is_some_and(RelayError::is_terminal_policy)
            {
                st.last_error = Some(err.clone());
            }
        }
        self.signal.notify();
    }

    async fn wait_for_startup(
        &self,
        clock: &dyn confluence_core::runtime::Clock,
        timeout: Duration,
        shutdown: &NotifyFlag,
    ) -> Result<(), RelayError> {
        let deadline = clock.now().saturating_add(timeout);
        let mut signal_gen = self.signal.generation();
        loop {
            {
                let st = self.state.lock();
                if st.ready {
                    return Ok(());
                }
                if let Some(ref err) = st.last_error {
                    if err.is_terminal_policy() {
                        return Err(err.clone());
                    }
                }
            }
            if shutdown.is_triggered() {
                return Err(RelayError::Closed);
            }
            match with_deadline_or_shutdown(
                clock,
                deadline,
                shutdown,
                self.signal.wait_since(&mut signal_gen),
            )
            .await
            {
                Ok(()) => {}
                Err(RelayError::Timeout) => {
                    let st = self.state.lock();
                    if st.ready {
                        return Ok(());
                    }
                    return Err(st.last_error.clone().unwrap_or(RelayError::Timeout));
                }
                Err(err) => {
                    let st = self.state.lock();
                    if st.ready {
                        return Ok(());
                    }
                    if let Some(ref last) = st.last_error {
                        if last.is_terminal_policy() {
                            return Err(last.clone());
                        }
                    }
                    return Err(err);
                }
            }
        }
    }
}

fn renewal_delay_for_ttl(ttl_ms: u64) -> Duration {
    let clamped = ttl_ms.max(10);
    let pct = RENEWAL_JITTER_MIN_PCT
        + (u64::from(OsRng.next_u32()) % (RENEWAL_JITTER_MAX_PCT - RENEWAL_JITTER_MIN_PCT + 1));
    let delay_ms = (clamped.saturating_mul(pct) / 100).max(1);
    Duration::from_millis(delay_ms)
}

async fn fetch_credential(
    credentials: &dyn CredentialProvider,
    relay_pk: PublicKey,
    target: &str,
    plane: Plane,
    is_refresh: bool,
    prior: &[u8],
) -> Result<Credential, RelayError> {
    let req = CredentialRequest {
        verifier: relay_pk,
        target: TargetRef::Transit {
            name: target,
            plane,
        },
        destination: relay_pk,
        endpoint: target,
        path_id: 0,
        is_refresh,
        prior,
    };
    credentials.credential(req).await.map_err(RelayError::Core)
}

// ---------------------------------------------------------------------------
// Stream Plane Client (`PassiveStreamPool`, `feature = "stream"`)
// ---------------------------------------------------------------------------

#[cfg(feature = "stream")]
trait ErasedStreamDialer: Send + Sync + 'static {
    fn dial<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}

#[cfg(feature = "stream")]
impl<C: StreamCarrier> ErasedStreamDialer for C {
    fn dial<'a>(&'a self, locator: &'a [u8]) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let st = StreamCarrier::dial_stream(self, locator).await?;
            Ok(BoxedStream::from_stream(st))
        })
    }
}

/// Configuration for [`PassiveStreamPool`].
#[cfg(feature = "stream")]
#[derive(Clone)]
pub struct PassiveStreamPoolConfig {
    /// Carrier locator bytes for the relay server (e.g., `"203.0.113.10:9000"`).
    pub relay_locator: Vec<u8>,
    /// Relay server's X25519 public key.
    pub relay_public_key: PublicKey,
    /// Local client identity keypair proving PoP for `target`.
    pub local_keypair: RelayKeypair,
    /// 256-bit pairwise preshared key shared with `relay_public_key` (`Noise_IKpsk1` v2).
    pub psk: PresharedKey,
    /// Named transit prefix used when requesting registration credentials (default: `"relay/"`).
    pub transit_prefix: String,
    /// Registered target suffix (default: `local_keypair.scope_kid().to_string()`).
    pub target: String,
    /// Seam 3A credential provider supplying relay registration credentials.
    pub credentials: Arc<dyn CredentialProvider>,
    /// Injected Core `Runtime` (`Clock`, `TaskSpawner`, `WallClock`).
    pub runtime: Runtime,
    /// Startup behavior (`Degraded` or `Strict`).
    pub startup: RelayStartup,
    /// When `true`, verify registration/authorization and exit without holding standby slots.
    pub probe_only: bool,
    /// Number of standby streams to maintain (default: `4`).
    pub target_standby: usize,
    /// Deadline for `RelayStartup::Strict` initial registration (default: `10 s`).
    pub startup_timeout: Duration,
    /// Per-attempt registration handshake timeout (default: `3 s`).
    pub reg_timeout: Duration,
    /// Initial exponential backoff on reconnect failures (default: `100 ms`).
    pub initial_backoff: Duration,
    /// Maximum exponential backoff on reconnect failures (default: `10 s`).
    pub max_backoff: Duration,
    /// Optional [`PadPolicy`] enabling `EXT_PAD (0xFE)` trailing padding after outbound
    /// `RELAY_STREAM_CLAIM` frames (default: `None`).
    pub pad_policy: Option<Arc<dyn PadPolicy>>,
}

#[cfg(feature = "stream")]
impl PassiveStreamPoolConfig {
    /// Creates a new [`PassiveStreamPoolConfig`] with default `target` set to
    /// `local_keypair.scope_kid().to_string()`.
    #[must_use]
    pub fn new(
        relay_locator: impl Into<Vec<u8>>,
        relay_public_key: PublicKey,
        local_keypair: RelayKeypair,
        psk: PresharedKey,
        credentials: Arc<dyn CredentialProvider>,
        runtime: Runtime,
    ) -> Self {
        let target = local_keypair.scope_kid().to_string();
        Self {
            relay_locator: relay_locator.into(),
            relay_public_key,
            local_keypair,
            psk,
            transit_prefix: DEFAULT_TRANSIT_PREFIX.to_owned(),
            target,
            credentials,
            runtime,
            startup: RelayStartup::Degraded,
            probe_only: false,
            target_standby: DEFAULT_TARGET_STANDBY,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            reg_timeout: DEFAULT_REG_TIMEOUT,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            pad_policy: None,
        }
    }

    /// Sets [`Self::transit_prefix`].
    #[must_use]
    pub fn with_transit_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.transit_prefix = prefix.into();
        self
    }

    /// Sets [`Self::target`].
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    /// Sets [`Self::startup`].
    #[must_use]
    pub const fn with_startup(mut self, startup: RelayStartup) -> Self {
        self.startup = startup;
        self
    }

    /// Sets [`Self::probe_only`].
    #[must_use]
    pub const fn with_probe_only(mut self, probe_only: bool) -> Self {
        self.probe_only = probe_only;
        self
    }

    /// Sets [`Self::target_standby`].
    #[must_use]
    pub const fn with_target_standby(mut self, target_standby: usize) -> Self {
        self.target_standby = target_standby;
        self
    }

    /// Sets [`Self::startup_timeout`].
    #[must_use]
    pub const fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// Sets [`Self::reg_timeout`].
    #[must_use]
    pub const fn with_reg_timeout(mut self, timeout: Duration) -> Self {
        self.reg_timeout = timeout;
        self
    }

    /// Sets [`Self::initial_backoff`] and [`Self::max_backoff`].
    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Sets [`Self::pad_policy`] enabling opt-in `EXT_PAD (0xFE)` padding on passive relay
    /// stream control frames.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    fn validate(&self) -> Result<(), RelayError> {
        if self.relay_locator.is_empty() {
            return Err(RelayError::InvalidConfig("relay_locator must not be empty"));
        }
        if !is_canonical_public_key(&self.relay_public_key) {
            return Err(RelayError::InvalidConfig(
                "relay_public_key is not canonical",
            ));
        }
        if self.transit_prefix.is_empty() || self.transit_prefix.len() > 128 {
            return Err(RelayError::InvalidConfig(
                "transit_prefix must be 1..=128 bytes",
            ));
        }
        ValidatedName::validate_str(&self.target)
            .map_err(|_| RelayError::InvalidConfig("target must be 1..=255 UTF-8 bytes"))?;
        if !self.probe_only && self.target_standby == 0 {
            return Err(RelayError::InvalidConfig("target_standby must be >= 1"));
        }
        Ok(())
    }
}

#[cfg(feature = "stream")]
impl fmt::Debug for PassiveStreamPoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassiveStreamPoolConfig")
            .field("relay_public_key", &self.relay_public_key)
            .field("local_kid", &self.local_keypair.scope_kid())
            .field("transit_prefix", &self.transit_prefix)
            .field("target", &self.target)
            .field("startup", &self.startup)
            .field("probe_only", &self.probe_only)
            .field("target_standby", &self.target_standby)
            .finish()
    }
}

#[cfg(feature = "stream")]
struct StreamPoolInner {
    dialer: Arc<dyn ErasedStreamDialer>,
    config: PassiveStreamPoolConfig,
    ext_pad: Option<Arc<ExtPadPolicy>>,
    accept_queue: BoundedItemQueue<BoxedStream>,
    last_unreg: Mutex<Option<(u64, Zeroizing<[u8; 32]>)>>,
    metrics: ClientMetrics,
    startup: StartupCoordinator,
    shutdown: NotifyFlag,
}

/// NAT-behind passive standby stream pool implementing Core Seam 1 [`StreamListener`].
///
/// Activated standby streams (whose 17-byte `RELAY_STREAM_ACTIVATE (0x08)` MAC verified under
/// `"confluence-relay-v1-wake"`) are delivered via [`StreamListener::accept`] ready to feed
/// directly into `ScopeInstance::serve_stream_listener` or `Node::accept_stream`.
#[cfg(feature = "stream")]
#[derive(Clone)]
pub struct PassiveStreamPool {
    inner: Arc<StreamPoolInner>,
}

#[cfg(feature = "stream")]
impl PassiveStreamPool {
    /// Starts a [`PassiveStreamPool`] over any Seam 1 [`StreamCarrier`].
    pub async fn start<C: StreamCarrier>(
        carrier: Arc<C>,
        config: PassiveStreamPoolConfig,
    ) -> Result<Self, RelayError> {
        config.validate()?;
        let desired = if config.probe_only {
            1
        } else {
            config.target_standby
        };
        let startup_mode = config.startup;
        let startup_timeout = config.startup_timeout;
        let clock = Arc::clone(&config.runtime.clock);

        let ext_pad = config
            .pad_policy
            .clone()
            .map(|p| Arc::new(ExtPadPolicy::new(p)));
        let inner = Arc::new(StreamPoolInner {
            dialer: carrier,
            config,
            ext_pad,
            accept_queue: BoundedItemQueue::new(ACCEPT_QUEUE_CAP),
            last_unreg: Mutex::new(None),
            metrics: ClientMetrics::default(),
            startup: StartupCoordinator::new(),
            shutdown: NotifyFlag::new(),
        });

        for slot_idx in 0..desired {
            let worker_inner = Arc::clone(&inner);
            inner.config.runtime.spawner.spawn(Box::pin(async move {
                run_stream_standby_worker(worker_inner, slot_idx as u64).await;
            }));
        }

        if startup_mode == RelayStartup::Strict {
            if let Err(err) = inner
                .startup
                .wait_for_startup(clock.as_ref(), startup_timeout, &inner.shutdown)
                .await
            {
                inner.shutdown.trigger();
                inner.accept_queue.close();
                return Err(err);
            }
        }

        Ok(Self { inner })
    }

    /// Returns a lock-free [`RelayLinkStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> RelayLinkStats {
        self.inner.metrics.snapshot()
    }

    /// Serves accepted passive streams directly into `node.accept_stream` until shutdown.
    pub async fn serve_on_node(&self, node: Arc<Node>) -> CoreError {
        node.serve_stream_listener(self.clone()).await
    }

    /// Serves accepted passive streams directly into `scope.accept_stream` until shutdown.
    pub async fn serve_on_scope(&self, scope: Arc<ScopeInstance>) -> CoreError {
        scope.serve_stream_listener(self.clone()).await
    }

    /// Sends an authenticated `RELAY_DEREGISTER (0x06)` (`"confluence-relay-v1-unreg"`)
    /// notification (best-effort) and shuts down the standby pool cleanly.
    pub async fn deregister(&self) -> Result<(), RelayError> {
        let unreg = self.inner.last_unreg.lock().take();
        if let Some((token, unreg_key)) = unreg {
            if !self.inner.shutdown.is_triggered() {
                let clock = self.inner.config.runtime.clock.as_ref();
                let deadline = clock.now().saturating_add(self.inner.config.reg_timeout);
                if let Ok(Ok(stream)) = with_deadline_or_shutdown(
                    clock,
                    deadline,
                    &self.inner.shutdown,
                    self.inner.dialer.dial(&self.inner.config.relay_locator),
                )
                .await
                {
                    let (_read, mut write) = stream.into_halves();
                    let mac = compute_deregister_mac(&unreg_key, token);
                    let frame = encode_deregister(token, &mac);
                    let _ = write_all_flush_deadline_or_shutdown(
                        &mut *write,
                        &frame,
                        clock,
                        deadline,
                        &self.inner.shutdown,
                    )
                    .await;
                    let _ = with_deadline_or_shutdown(
                        clock,
                        deadline,
                        &self.inner.shutdown,
                        write.shutdown(),
                    )
                    .await;
                }
            }
        }
        self.shutdown();
        Ok(())
    }

    /// Shuts down the standby pool and closes the [`StreamListener`] queue.
    pub fn shutdown(&self) {
        self.inner.shutdown.trigger();
        self.inner
            .metrics
            .registered
            .store(false, Ordering::Release);
        self.inner.accept_queue.close();
    }
}

#[cfg(feature = "stream")]
impl StreamListener for PassiveStreamPool {
    type Stream = BoxedStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.inner.accept_queue.recv().await
    }
}

#[cfg(feature = "stream")]
impl fmt::Debug for PassiveStreamPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassiveStreamPool")
            .field("target", &self.inner.config.target)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "stream")]
struct ActiveStandbyCountGuard {
    inner: Arc<StreamPoolInner>,
    counted: bool,
}

#[cfg(feature = "stream")]
impl ActiveStandbyCountGuard {
    fn new(inner: Arc<StreamPoolInner>) -> Self {
        Self {
            inner,
            counted: false,
        }
    }

    fn activate(&mut self) {
        if !self.counted {
            self.counted = true;
            let prev = self
                .inner
                .metrics
                .active_standby_streams
                .fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                self.inner.metrics.registered.store(true, Ordering::Release);
            }
        }
    }

    fn deactivate(&mut self) {
        if self.counted {
            self.counted = false;
            let prev = self
                .inner
                .metrics
                .active_standby_streams
                .fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                self.inner
                    .metrics
                    .registered
                    .store(false, Ordering::Release);
            }
        }
    }
}

#[cfg(feature = "stream")]
impl Drop for ActiveStandbyCountGuard {
    fn drop(&mut self) {
        self.deactivate();
    }
}

#[cfg(feature = "stream")]
async fn run_stream_standby_worker(inner: Arc<StreamPoolInner>, worker_seed: u64) {
    let mut backoff =
        ExponentialBackoff::new(inner.config.initial_backoff, inner.config.max_backoff)
            .with_jitter(JitterMode::Equal, worker_seed.wrapping_add(0x9E37_79B9));
    let mut current_standby: Option<EstablishedStreamStandby> = None;
    let mut count_guard = ActiveStandbyCountGuard::new(Arc::clone(&inner));
    let mut prior_cred = Credential::empty();

    loop {
        if inner.shutdown.is_triggered() {
            return;
        }

        if current_standby.is_none() {
            inner.metrics.reg_attempts.fetch_add(1, Ordering::Relaxed);
            let flags = if inner.config.probe_only {
                RELAY_FLAG_PROBE_ONLY
            } else {
                0u8
            };
            match establish_stream_standby(&inner, flags, false, &[]).await {
                Ok(Some((standby, cred))) => {
                    backoff.reset();
                    prior_cred = cred;
                    inner.metrics.reg_successes.fetch_add(1, Ordering::Relaxed);
                    count_guard.activate();
                    inner.startup.record_ready();
                    current_standby = Some(standby);
                }
                Ok(None) => {
                    // probe_only completed cleanly.
                    inner.metrics.reg_successes.fetch_add(1, Ordering::Relaxed);
                    inner.metrics.registered.store(true, Ordering::Release);
                    inner.startup.record_ready();
                    return;
                }
                Err(err) => {
                    inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                    inner.startup.record_error(&err);
                    if inner.config.startup == RelayStartup::Strict && err.is_terminal_policy() {
                        inner.metrics.registered.store(false, Ordering::Release);
                        inner.shutdown.trigger();
                        inner.accept_queue.close();
                        return;
                    }
                    let delay = backoff.next_delay();
                    if sleep_or_shutdown(inner.config.runtime.clock.as_ref(), delay, &inner.shutdown)
                        .await
                    {
                        return;
                    }
                    continue;
                }
            }
        }

        let Some(ref mut active) = current_standby else {
            continue;
        };

        let clock = inner.config.runtime.clock.as_ref();
        let renew_at = clock
            .now()
            .saturating_add(renewal_delay_for_ttl(active.ttl_ms));

        let mut hdr = [0u8; RELAY_STREAM_ACTIVATE_LEN];
        enum WaitOutcome {
            Shutdown,
            Renew,
            ReadResult(Result<(), RelayError>),
        }

        // Server may have coalesced at most ONE trailing `EXT_PAD (0xFE)` frame right
        // after `RELAY_REGISTER_OK` before `RELAY_STREAM_ACTIVATE (0x08)`.
        let mut pad_guard = ExtPadRxGuard::after_real_frame(MAX_EXT_PAD_LEN);
        let outcome = loop {
            let mut first = [0u8; 1];
            match crate::sync::race2(
                sleep_until_or_shutdown(clock, renew_at, &inner.shutdown),
                active.read.read_exact(&mut first),
            )
            .await
            {
                crate::sync::Either::Left(true) => break WaitOutcome::Shutdown,
                crate::sync::Either::Left(false) => break WaitOutcome::Renew,
                crate::sync::Either::Right(Err(e)) => {
                    break WaitOutcome::ReadResult(Err(RelayError::Core(e)));
                }
                crate::sync::Either::Right(Ok(())) => {}
            }

            if first[0] == EXT_PAD_OPCODE {
                let deadline = clock
                    .now()
                    .saturating_add(inner.config.reg_timeout)
                    .min(renew_at);
                let mut len_buf = [0u8; 2];
                if let Err(err) = read_exact_deadline_or_shutdown(
                    &mut *active.read,
                    &mut len_buf,
                    clock,
                    deadline,
                    &inner.shutdown,
                )
                .await
                {
                    break WaitOutcome::ReadResult(Err(err));
                }
                let pad_len = usize::from(u16::from_be_bytes(len_buf));
                if pad_guard.on_ext_pad(pad_len).is_err() {
                    break WaitOutcome::ReadResult(Err(RelayError::Malformed));
                }
                if let Err(err) = drain_ext_pad_deadline_or_shutdown(
                    &mut *active.read,
                    pad_len,
                    clock,
                    deadline,
                    &inner.shutdown,
                )
                .await
                {
                    break WaitOutcome::ReadResult(Err(err));
                }
                continue;
            }

            if first[0] != RELAY_STREAM_ACTIVATE {
                break WaitOutcome::ReadResult(Err(RelayError::Malformed));
            }

            hdr[0] = first[0];
            let deadline = clock.now().saturating_add(inner.config.reg_timeout);
            match read_exact_deadline_or_shutdown(
                &mut *active.read,
                &mut hdr[1..],
                clock,
                deadline,
                &inner.shutdown,
            )
            .await
            {
                Ok(()) => break WaitOutcome::ReadResult(Ok(())),
                Err(err) => break WaitOutcome::ReadResult(Err(err)),
            }
        };

        match outcome {
            WaitOutcome::Shutdown => {
                return;
            }
            WaitOutcome::Renew => {
                // Make-before-break renewal: establish replacement standby with
                // `RELAY_FLAG_REPLACE` and `is_refresh = true` BEFORE dropping the expiring
                // standby connection so server standby pool never dips to empty during renewal.
                inner.metrics.reg_attempts.fetch_add(1, Ordering::Relaxed);
                match establish_stream_standby(
                    &inner,
                    RELAY_FLAG_REPLACE,
                    true,
                    prior_cred.as_bytes(),
                )
                .await
                {
                    Ok(Some((new_standby, new_cred))) => {
                        backoff.reset();
                        prior_cred = new_cred;
                        inner.metrics.reg_successes.fetch_add(1, Ordering::Relaxed);
                        let old = current_standby.replace(new_standby);
                        drop(old);
                        continue;
                    }
                    Ok(None) => {
                        return;
                    }
                    Err(err) => {
                        inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                        inner.startup.record_error(&err);
                        current_standby = None;
                        count_guard.deactivate();
                        if inner.config.startup == RelayStartup::Strict && err.is_terminal_policy()
                        {
                            inner.metrics.registered.store(false, Ordering::Release);
                            inner.shutdown.trigger();
                            inner.accept_queue.close();
                            return;
                        }
                    }
                }
            }
            WaitOutcome::ReadResult(Ok(())) => {
                count_guard.deactivate();
                if let Some(st) = current_standby.take() {
                    if hdr[0] == RELAY_STREAM_ACTIVATE
                        && verify_stream_activate_mac(
                            &st.wake_key,
                            &st.claim_nonce,
                            inner.config.target.as_bytes(),
                            hdr[1..].try_into().unwrap_or(&[0u8; 16]),
                        )
                    {
                        // Strip at most ONE trailing `EXT_PAD (0xFE)` coalesced after
                        // `RELAY_STREAM_ACTIVATE` before Core reads `SETUP_FWD (0x11)`.
                        let wrapped_read: Box<dyn StreamRead> =
                            Box::new(OneShotExtPadStripRead::new(st.read, false));
                        let activated = BoxedStream::from_parts(
                            st.caps,
                            st.source_tag,
                            wrapped_read,
                            st.write,
                        )
                        .with_pad_policy(st.pad_policy);
                        if inner.accept_queue.try_push(activated).is_err() {
                            inner.metrics.queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    } else {
                        // Forged or corrupted activation marker: reject before Core!
                        inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            WaitOutcome::ReadResult(Err(_)) => {
                current_standby = None;
                count_guard.deactivate();
            }
        }

        let delay = backoff.next_delay();
        if sleep_or_shutdown(inner.config.runtime.clock.as_ref(), delay, &inner.shutdown).await {
            return;
        }
    }
}

#[cfg(feature = "stream")]
struct EstablishedStreamStandby {
    read: Box<dyn confluence_core::channel::StreamRead>,
    write: Box<dyn confluence_core::channel::StreamWrite>,
    caps: ChannelCaps,
    source_tag: [u8; 16],
    pad_policy: Option<Arc<dyn PadPolicy>>,
    wake_key: [u8; 32],
    claim_nonce: [u8; 16],
    ttl_ms: u64,
}

#[cfg(feature = "stream")]
async fn establish_stream_standby(
    inner: &StreamPoolInner,
    flags: u8,
    is_refresh: bool,
    prior: &[u8],
) -> Result<Option<(EstablishedStreamStandby, Credential)>, RelayError> {
    let clock = inner.config.runtime.clock.as_ref();
    let deadline = clock.now().saturating_add(inner.config.reg_timeout);

    let stream = with_deadline_or_shutdown(
        clock,
        deadline,
        &inner.shutdown,
        inner.dialer.dial(&inner.config.relay_locator),
    )
    .await?
    .map_err(RelayError::Core)?;

    let caps = stream.caps();
    let source_tag = stream.source_tag();
    let stream_pad_policy = stream.pad_policy();
    let (mut read, mut write) = stream.into_halves();

    let full_target = format!("{}{}", inner.config.transit_prefix, inner.config.target);
    let cred = with_deadline_or_shutdown(
        clock,
        deadline,
        &inner.shutdown,
        fetch_credential(
            inner.config.credentials.as_ref(),
            inner.config.relay_public_key,
            &full_target,
            Plane::Stream,
            is_refresh,
            prior,
        ),
    )
    .await??;

    let mut claim_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut claim_nonce);
    let pt = encode_reg_plaintext(
        inner.config.runtime.wall_time_ms(),
        Plane::Stream,
        flags,
        &inner.config.target,
        cred.as_bytes(),
        claim_nonce,
    )?;

    let (initiator, msg1) = RelayNoiseInitiator::build_msg1(
        &inner.config.local_keypair,
        &inner.config.relay_public_key,
        &inner.config.psk,
        &pt,
    )?;

    let op = RELAY_STREAM_CLAIM;
    let outer_flags = 0u8;
    let mut mac1_input = Vec::with_capacity(2 + msg1.len());
    mac1_input.push(op);
    mac1_input.push(outer_flags);
    mac1_input.extend_from_slice(&msg1);
    let mac1 = compute_mac1(&inner.config.relay_public_key, &mac1_input);

    let body_len = 1 + msg1.len() + mac1.len();
    let mut frame = Vec::with_capacity(3 + body_len);
    frame.push(op);
    frame.extend_from_slice(&(body_len as u16).to_be_bytes());
    frame.push(outer_flags);
    frame.extend_from_slice(&msg1);
    frame.extend_from_slice(&mac1);
    if let Some(pad_len) = inner
        .ext_pad
        .as_ref()
        .and_then(|ext| ext.next_stream_pad_len(PadFrameKind::Setup, frame.len()))
    {
        append_ext_pad_frame(&mut frame, pad_len).map_err(RelayError::Core)?;
    }

    write_all_flush_deadline_or_shutdown(&mut *write, &frame, clock, deadline, &inner.shutdown)
        .await?;

    let mut first = [0u8; 1];
    read_exact_deadline_or_shutdown(&mut *read, &mut first, clock, deadline, &inner.shutdown)
        .await?;

    let reply_buf = match first[0] {
        op_ok if op_ok == crate::wire::RELAY_REGISTER_OK => {
            let mut buf = vec![0u8; RELAY_REGISTER_OK_LEN];
            buf[0] = op_ok;
            read_exact_deadline_or_shutdown(
                &mut *read,
                &mut buf[1..],
                clock,
                deadline,
                &inner.shutdown,
            )
            .await?;
            buf
        }
        op_err if op_err == crate::wire::RELAY_ERR => {
            let mut buf = vec![0u8; RELAY_ERR_LEN];
            buf[0] = op_err;
            read_exact_deadline_or_shutdown(
                &mut *read,
                &mut buf[1..],
                clock,
                deadline,
                &inner.shutdown,
            )
            .await?;
            buf
        }
        _ => return Err(RelayError::Malformed),
    };

    let (ok_payload, keys) = initiator.open_reply(&reply_buf)?;
    if (flags & RELAY_FLAG_PROBE_ONLY) != 0 {
        let _ = write.shutdown().await;
        return Ok(None);
    }

    *inner.last_unreg.lock() = Some((ok_payload.session_token, Zeroizing::new(*keys.unreg_key)));

    Ok(Some((
        EstablishedStreamStandby {
            read,
            write,
            caps,
            source_tag,
            pad_policy: stream_pad_policy,
            wake_key: *keys.wake_key,
            claim_nonce,
            ttl_ms: ok_payload.lease_ttl_ms,
        },
        cred,
    )))
}

// ---------------------------------------------------------------------------
// Datagram Plane Client (`RelayClientDatagramLink`, `feature = "datagram"`)
// ---------------------------------------------------------------------------

#[cfg(feature = "datagram")]
trait ErasedDatagramOpener: Send + Sync + 'static {
    fn caps(&self) -> ChannelCaps;
    fn open<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
}

#[cfg(feature = "datagram")]
impl<C: DatagramCarrier> ErasedDatagramOpener for C {
    fn caps(&self) -> ChannelCaps {
        DatagramCarrier::caps(self)
    }

    fn open<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let link = DatagramCarrier::open_link(self, locator).await?;
            Ok(Arc::new(link) as Arc<dyn DatagramLink>)
        })
    }
}

/// Configuration for [`RelayClientDatagramLink`].
#[cfg(feature = "datagram")]
#[derive(Clone)]
pub struct RelayClientDatagramConfig {
    /// Carrier locator bytes for the relay server.
    pub relay_locator: Vec<u8>,
    /// Relay server's X25519 public key.
    pub relay_public_key: PublicKey,
    /// Local client identity keypair proving PoP for `target`.
    pub local_keypair: RelayKeypair,
    /// 256-bit pairwise preshared key shared with `relay_public_key` (`Noise_IKpsk1` v2).
    pub psk: PresharedKey,
    /// Named transit prefix used when requesting registration credentials (default: `"relay/"`).
    pub transit_prefix: String,
    /// Registered target suffix (default: `local_keypair.scope_kid().to_string()`).
    pub target: String,
    /// Seam 3A credential provider.
    pub credentials: Arc<dyn CredentialProvider>,
    /// Injected Core `Runtime`.
    pub runtime: Runtime,
    /// Startup mode (`Degraded` or `Strict`).
    pub startup: RelayStartup,
    /// Probe registration without retaining an active datagram binding.
    pub probe_only: bool,
    /// Datagram forwarding framing (`Multiplexed` 5 B vs `DirectZeroOverhead` 0 B).
    pub dg_mode: RelayDgMode,
    /// Deadline for `RelayStartup::Strict` (default: `10 s`).
    pub startup_timeout: Duration,
    /// Per-attempt registration timeout (default: `3 s`).
    pub reg_timeout: Duration,
    /// Interval for sending `RELAY_KEEPALIVE` NAT pinhole heartbeats (default: `20 s`).
    pub keepalive_interval: Duration,
    /// Initial exponential backoff (default: `100 ms`).
    pub initial_backoff: Duration,
    /// Maximum exponential backoff (default: `10 s`).
    pub max_backoff: Duration,
    /// Bounded RX queue capacity (default: `64`).
    pub rx_queue_cap: usize,
    /// Optional [`PadPolicy`] enabling `EXT_PAD (0xFE)` padding on outbound passive relay
    /// datagram control frames (`RELAY_HELLO`, `RELAY_REGISTER`, `RELAY_KEEPALIVE`,
    /// `RELAY_DEREGISTER`, `RELAY_DG_BIND`) clamped strictly to live link MTU (default: `None`).
    pub pad_policy: Option<Arc<dyn PadPolicy>>,
}

#[cfg(feature = "datagram")]
impl RelayClientDatagramConfig {
    /// Creates a new [`RelayClientDatagramConfig`] defaulting `target` to
    /// `local_keypair.scope_kid().to_string()`.
    #[must_use]
    pub fn new(
        relay_locator: impl Into<Vec<u8>>,
        relay_public_key: PublicKey,
        local_keypair: RelayKeypair,
        psk: PresharedKey,
        credentials: Arc<dyn CredentialProvider>,
        runtime: Runtime,
    ) -> Self {
        let target = local_keypair.scope_kid().to_string();
        Self {
            relay_locator: relay_locator.into(),
            relay_public_key,
            local_keypair,
            psk,
            transit_prefix: DEFAULT_TRANSIT_PREFIX.to_owned(),
            target,
            credentials,
            runtime,
            startup: RelayStartup::Degraded,
            probe_only: false,
            dg_mode: RelayDgMode::Multiplexed,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            reg_timeout: DEFAULT_REG_TIMEOUT,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            rx_queue_cap: DEFAULT_MUX_QUEUE_CAP,
            pad_policy: None,
        }
    }

    /// Sets [`Self::transit_prefix`].
    #[must_use]
    pub fn with_transit_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.transit_prefix = prefix.into();
        self
    }

    /// Sets [`Self::target`].
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    /// Sets [`Self::startup`].
    #[must_use]
    pub const fn with_startup(mut self, startup: RelayStartup) -> Self {
        self.startup = startup;
        self
    }

    /// Sets [`Self::probe_only`].
    #[must_use]
    pub const fn with_probe_only(mut self, probe_only: bool) -> Self {
        self.probe_only = probe_only;
        self
    }

    /// Sets [`Self::dg_mode`].
    #[must_use]
    pub const fn with_dg_mode(mut self, mode: RelayDgMode) -> Self {
        self.dg_mode = mode;
        self
    }

    /// Sets [`Self::startup_timeout`].
    #[must_use]
    pub const fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// Sets [`Self::reg_timeout`].
    #[must_use]
    pub const fn with_reg_timeout(mut self, timeout: Duration) -> Self {
        self.reg_timeout = timeout;
        self
    }

    /// Sets [`Self::keepalive_interval`].
    #[must_use]
    pub const fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    /// Sets [`Self::initial_backoff`] and [`Self::max_backoff`].
    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Sets [`Self::pad_policy`] enabling opt-in `EXT_PAD (0xFE)` padding on passive relay
    /// datagram control frames.
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        self.pad_policy = policy;
        self
    }

    fn validate(&self) -> Result<(), RelayError> {
        if self.relay_locator.is_empty() {
            return Err(RelayError::InvalidConfig("relay_locator must not be empty"));
        }
        if !is_canonical_public_key(&self.relay_public_key) {
            return Err(RelayError::InvalidConfig(
                "relay_public_key is not canonical",
            ));
        }
        if self.transit_prefix.is_empty() || self.transit_prefix.len() > 128 {
            return Err(RelayError::InvalidConfig(
                "transit_prefix must be 1..=128 bytes",
            ));
        }
        ValidatedName::validate_str(&self.target)
            .map_err(|_| RelayError::InvalidConfig("target must be 1..=255 UTF-8 bytes"))?;
        if self.rx_queue_cap == 0 {
            return Err(RelayError::InvalidConfig("rx_queue_cap must be >= 1"));
        }
        Ok(())
    }
}

#[cfg(feature = "datagram")]
impl fmt::Debug for RelayClientDatagramConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClientDatagramConfig")
            .field("relay_public_key", &self.relay_public_key)
            .field("local_kid", &self.local_keypair.scope_kid())
            .field("transit_prefix", &self.transit_prefix)
            .field("target", &self.target)
            .field("startup", &self.startup)
            .field("dg_mode", &self.dg_mode)
            .finish()
    }
}

#[cfg(feature = "datagram")]
const MAX_SEND_READY_WAITERS: usize = 64;

#[cfg(feature = "datagram")]
struct ActiveDgBinding {
    session_token: u64,
    binding_id: u32,
    keys: RelaySessionKeys,
    ctrl_seq: u64,
}

#[cfg(feature = "datagram")]
type DgRegReply = Result<(u64, u32, RelaySessionKeys, u64), RelayError>;

#[cfg(feature = "datagram")]
struct PendingDgHandshake {
    initiator: Arc<RelayNoiseInitiator>,
    mac1: [u8; 16],
    reply_tx: Option<OneShotSender<DgRegReply>>,
}

#[cfg(feature = "datagram")]
struct DgClientState {
    inner_link: Option<Arc<dyn DatagramLink>>,
    link_cancel: Option<Arc<NotifyFlag>>,
    binding: Option<ActiveDgBinding>,
    pending_hs: Option<PendingDgHandshake>,
    pending_challenge_tx: Option<OneShotSender<Zeroizing<[u8; 16]>>>,
    pending_bind_ack_tx: Option<(u64, OneShotSender<()>)>,
    prior_cred: Credential,
    send_ready_waiters: VecDeque<Waker>,
}

#[cfg(feature = "datagram")]
impl DgClientState {
    fn register_send_waiter(&mut self, waker: &Waker) {
        for existing in &mut self.send_ready_waiters {
            if existing.will_wake(waker) {
                existing.clone_from(waker);
                return;
            }
        }
        if self.send_ready_waiters.len() >= MAX_SEND_READY_WAITERS {
            self.send_ready_waiters.pop_front();
        }
        self.send_ready_waiters.push_back(waker.clone());
    }

    fn take_send_waiters(&mut self) -> Vec<Waker> {
        self.send_ready_waiters.drain(..).collect()
    }
}

#[cfg(feature = "datagram")]
struct DgLinkInner {
    link_id: LinkId,
    source_tag: [u8; 16],
    opener: Arc<dyn ErasedDatagramOpener>,
    config: RelayClientDatagramConfig,
    ext_pad: Option<Arc<ExtPadPolicy>>,
    rx_queue: BoundedPacketQueue,
    state: Mutex<DgClientState>,
    metrics: ClientMetrics,
    startup: StartupCoordinator,
    rebind_wakeup: WakeSignal,
    shutdown: NotifyFlag,
}

#[cfg(feature = "datagram")]
fn build_dg_control_pkt(
    ext_pad: Option<&ExtPadPolicy>,
    kind: PadFrameKind,
    raw: &[u8],
    max_mtu: u16,
) -> PacketBuf {
    ext_pad
        .and_then(|ext| ext.next_datagram_pad_len(kind, raw.len(), max_mtu))
        .and_then(|pad_len| wrap_ext_datagram_pad_alloc(raw, pad_len, max_mtu).ok())
        .unwrap_or_else(|| PacketBuf::from_payload(raw))
}

#[cfg(feature = "datagram")]
impl DgLinkInner {
    fn trigger_shutdown(&self) {
        self.shutdown.trigger();
        self.metrics.registered.store(false, Ordering::Release);
        self.rx_queue.close_discard();
        let (waiters, cancel) = {
            let mut st = self.state.lock();
            st.pending_hs = None;
            st.pending_challenge_tx = None;
            st.pending_bind_ack_tx = None;
            (st.take_send_waiters(), st.link_cancel.take())
        };
        if let Some(c) = cancel {
            c.trigger();
        }
        self.rebind_wakeup.notify();
        for w in waiters {
            w.wake();
        }
    }
}

/// NAT-behind passive datagram link implementing Core Seam 1 [`DatagramLink`].
///
/// Supports both `5 B` [`RelayDgMode::Multiplexed`] (`RELAY_DG_FORWARD 0x0A` with exact
/// [`TrySendError`] rollback and `MtuTooSmall(m.saturating_sub(5))`) and `0 B`
/// [`RelayDgMode::DirectZeroOverhead`], plus authenticated NAT-rebind updates (`0x09`) and
/// graceful deregistration (`0x06`).
#[cfg(feature = "datagram")]
pub struct RelayClientDatagramLink {
    inner: Arc<DgLinkInner>,
}

#[cfg(feature = "datagram")]
impl RelayClientDatagramLink {
    /// Starts a [`RelayClientDatagramLink`] over any Seam 1 [`DatagramCarrier`].
    pub async fn start<C: DatagramCarrier>(
        carrier: Arc<C>,
        config: RelayClientDatagramConfig,
    ) -> Result<Arc<Self>, RelayError> {
        config.validate()?;
        let source_tag = confluence_std_util::tag::derive_source_tag(
            "confluence-relay-v1-client-tag",
            config.local_keypair.public_key().as_bytes(),
        );
        let startup_mode = config.startup;
        let startup_timeout = config.startup_timeout;
        let clock = Arc::clone(&config.runtime.clock);
        let queue_cap = config.rx_queue_cap;

        let ext_pad = config
            .pad_policy
            .clone()
            .map(|p| Arc::new(ExtPadPolicy::new(p)));
        let inner = Arc::new(DgLinkInner {
            link_id: LinkId::allocate(),
            source_tag,
            opener: carrier,
            config,
            ext_pad,
            rx_queue: BoundedPacketQueue::new(queue_cap),
            state: Mutex::new(DgClientState {
                inner_link: None,
                link_cancel: None,
                binding: None,
                pending_hs: None,
                pending_challenge_tx: None,
                pending_bind_ack_tx: None,
                prior_cred: Credential::empty(),
                send_ready_waiters: VecDeque::new(),
            }),
            metrics: ClientMetrics::default(),
            startup: StartupCoordinator::new(),
            rebind_wakeup: WakeSignal::new(),
            shutdown: NotifyFlag::new(),
        });

        let task_inner = Arc::clone(&inner);
        inner.config.runtime.spawner.spawn(Box::pin(async move {
            run_dg_client_loop(task_inner).await;
        }));

        if startup_mode == RelayStartup::Strict {
            if let Err(err) = inner
                .startup
                .wait_for_startup(clock.as_ref(), startup_timeout, &inner.shutdown)
                .await
            {
                inner.trigger_shutdown();
                return Err(err);
            }
        }

        Ok(Arc::new(Self { inner }))
    }

    /// Returns a lock-free [`RelayLinkStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> RelayLinkStats {
        self.inner.metrics.snapshot()
    }

    /// Returns the currently assigned datagram `binding_id`, if registered.
    #[must_use]
    pub fn binding_id(&self) -> Option<u32> {
        self.inner
            .state
            .lock()
            .binding
            .as_ref()
            .map(|b| b.binding_id)
    }

    /// Performs an authenticated NAT-rebind migration onto `new_inner` by sending
    /// `RELAY_DG_BIND (0x09)` and awaiting server acknowledgment.
    pub async fn rebind_link(&self, new_inner: Arc<dyn DatagramLink>) -> Result<(), RelayError> {
        if self.inner.shutdown.is_triggered() {
            return Err(RelayError::Closed);
        }
        let new_cancel = Arc::new(NotifyFlag::new());
        let (frame, ack_rx, old_cancel, send_waiters) = {
            let mut st = self.inner.state.lock();
            if self.inner.shutdown.is_triggered() {
                return Err(RelayError::Closed);
            }
            let Some(ref mut binding) = st.binding else {
                return Err(RelayError::Closed);
            };
            binding.ctrl_seq = binding.ctrl_seq.saturating_add(1);
            let seq = binding.ctrl_seq;
            let mac = compute_dg_bind_mac(
                &binding.keys.ctrl_key,
                binding.session_token,
                binding.binding_id,
                seq,
                false,
            );
            let frame = encode_dg_bind(binding.session_token, binding.binding_id, seq, &mac);
            let (tx, rx) = oneshot();
            let old_cancel = st.link_cancel.replace(Arc::clone(&new_cancel));
            st.inner_link = Some(Arc::clone(&new_inner));
            st.pending_bind_ack_tx = Some((seq, tx));
            let send_waiters = st.take_send_waiters();
            (frame, rx, old_cancel, send_waiters)
        };

        // Immediately cancel any previous link's RX pump so old tasks & links cannot leak
        // and late packets on the old link cannot mutate client state.
        if let Some(old) = old_cancel {
            old.trigger();
        }
        for w in send_waiters {
            w.wake();
        }

        // Spawn RX pump on the new link.
        let pump_inner = Arc::clone(&self.inner);
        let pump_link = Arc::clone(&new_inner);
        self.inner
            .config
            .runtime
            .spawner
            .spawn(Box::pin(async move {
                run_dg_rx_pump(pump_inner, pump_link, new_cancel).await;
            }));

        let clock = Arc::clone(&self.inner.config.runtime.clock);
        let deadline = clock.now().saturating_add(self.inner.config.reg_timeout);
        let bind_pkt = build_dg_control_pkt(
            self.inner.ext_pad.as_deref(),
            PadFrameKind::HopControl,
            &frame,
            new_inner.caps().mtu(),
        );
        let send_res = with_deadline_or_shutdown(
            clock.as_ref(),
            deadline,
            &self.inner.shutdown,
            new_inner.send(bind_pkt),
        )
        .await;
        let ack_res = match send_res {
            Ok(Ok(())) => match with_deadline_or_shutdown(
                clock.as_ref(),
                deadline,
                &self.inner.shutdown,
                ack_rx.recv(),
            )
            .await
            {
                Ok(Some(())) => Ok(()),
                Ok(None) => Err(RelayError::Closed),
                Err(err) => Err(err),
            },
            Ok(Err(core_err)) => Err(RelayError::Core(core_err)),
            Err(err) => Err(err),
        };

        if let Err(err) = ack_res {
            // Rebind failed or timed out (e.g., server enforced `NatRebindPolicy::RevokeCircuit`):
            // clear the stale binding and immediately wake the registration loop to re-register!
            {
                let mut st = self.inner.state.lock();
                st.pending_bind_ack_tx = None;
                st.binding = None;
            }
            self.inner
                .metrics
                .registered
                .store(false, Ordering::Release);
            self.inner.rebind_wakeup.notify();
            return Err(err);
        }
        Ok(())
    }

    /// Sends an authenticated `RELAY_DEREGISTER (0x06)` (`"confluence-relay-v1-unreg"`)
    /// notification and closes this link cleanly.
    pub async fn deregister(&self) -> Result<(), RelayError> {
        let dereg_info = {
            let mut st = self.inner.state.lock();
            let link = st.inner_link.clone();
            let binding = st.binding.take();
            (link, binding)
        };
        self.inner
            .metrics
            .registered
            .store(false, Ordering::Release);

        if let (Some(link), Some(b)) = dereg_info {
            let mac = compute_deregister_mac(&b.keys.unreg_key, b.session_token);
            let frame = encode_deregister(b.session_token, &mac);
            let dereg_pkt = build_dg_control_pkt(
                self.inner.ext_pad.as_deref(),
                PadFrameKind::HopControl,
                &frame,
                link.caps().mtu(),
            );
            let _ = link.try_send(dereg_pkt);
        }

        self.close();
        Ok(())
    }

    /// Closes this datagram link immediately.
    pub fn close(&self) {
        self.inner.trigger_shutdown();
    }
}

#[cfg(feature = "datagram")]
impl DatagramLink for RelayClientDatagramLink {
    fn caps(&self) -> ChannelCaps {
        let base = {
            let st = self.inner.state.lock();
            st.inner_link
                .as_ref()
                .map_or_else(|| self.inner.opener.caps(), |l| l.caps())
        };
        let overhead = self.inner.config.dg_mode.overhead_bytes();
        if overhead > 0 {
            base.with_overhead(overhead)
        } else {
            base
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.inner.shutdown.is_triggered() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        let link = {
            let mut st = self.inner.state.lock();
            if self.inner.shutdown.is_triggered() {
                return Poll::Ready(Err(CoreError::Closed));
            }
            match (&st.inner_link, &st.binding) {
                (Some(l), Some(_)) => Arc::clone(l),
                _ => {
                    st.register_send_waiter(cx.waker());
                    return Poll::Pending;
                }
            }
        };
        match link.poll_send_ready(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                let mut st = self.inner.state.lock();
                if self.inner.shutdown.is_triggered() {
                    return Poll::Ready(Err(CoreError::Closed));
                }
                let link_changed = st
                    .inner_link
                    .as_ref()
                    .is_none_or(|cur| cur.link_id() != link.link_id());
                if link_changed {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                st.register_send_waiter(cx.waker());
                Poll::Pending
            }
        }
    }

    fn try_send(&self, mut packet: PacketBuf) -> Result<(), TrySendError> {
        if self.inner.shutdown.is_triggered() {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }
        let (link, binding_id) = {
            let st = self.inner.state.lock();
            let Some(ref link) = st.inner_link else {
                return Err(TrySendError::new(CoreError::WouldBlock, packet));
            };
            let bid = st.binding.as_ref().map(|b| b.binding_id);
            (Arc::clone(link), bid)
        };

        match self.inner.config.dg_mode {
            RelayDgMode::Multiplexed => {
                let Some(bid) = binding_id else {
                    return Err(TrySendError::new(CoreError::WouldBlock, packet));
                };
                if prepend_dg_forward_header(&mut packet, bid).is_err() {
                    return Err(TrySendError::new(CoreError::InvalidParameter, packet));
                }
                match link.try_send(packet) {
                    Ok(()) => Ok(()),
                    Err(TrySendError { error, mut packet }) => {
                        let _ = strip_dg_forward_header(&mut packet);
                        let mapped = match error {
                            CoreError::MtuTooSmall(m) => CoreError::MtuTooSmall(
                                m.saturating_sub(RELAY_DG_FORWARD_HEADER_LEN as u16),
                            ),
                            other => other,
                        };
                        Err(TrySendError::new(mapped, packet))
                    }
                }
            }
            RelayDgMode::DirectZeroOverhead => {
                if binding_id.is_none() {
                    return Err(TrySendError::new(CoreError::WouldBlock, packet));
                }
                link.try_send(packet)
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.inner.rx_queue.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.inner.link_id
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.inner
            .state
            .lock()
            .inner_link
            .as_ref()
            .and_then(|l| l.pad_policy())
    }
}

#[cfg(feature = "datagram")]
impl fmt::Debug for RelayClientDatagramLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClientDatagramLink")
            .field("target", &self.inner.config.target)
            .field("dg_mode", &self.inner.config.dg_mode)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// Seam 1 [`DatagramListener`] exposing a registered [`RelayClientDatagramLink`] for
/// `ScopeInstance::serve_datagram_listener` or `Node::serve_datagram_listener`.
#[cfg(feature = "datagram")]
#[derive(Clone)]
pub struct RelayDatagramListener {
    link: Arc<RelayClientDatagramLink>,
    yielded: Arc<AtomicBool>,
}

#[cfg(feature = "datagram")]
impl RelayDatagramListener {
    /// Wraps `link` as a single-link Seam 1 [`DatagramListener`].
    #[must_use]
    pub fn new(link: Arc<RelayClientDatagramLink>) -> Self {
        Self {
            link,
            yielded: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[cfg(feature = "datagram")]
impl DatagramListener for RelayDatagramListener {
    type Link = Arc<RelayClientDatagramLink>;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        if !self.yielded.swap(true, Ordering::AcqRel) {
            if self.link.inner.shutdown.is_triggered() {
                return Err(CoreError::Closed);
            }
            return Ok(Arc::clone(&self.link));
        }
        self.link.inner.shutdown.wait().await;
        Err(CoreError::Closed)
    }
}

/// Seam 1 [`DatagramCarrier`] adapter returning a [`RelayClientDatagramLink`].
#[cfg(feature = "datagram")]
#[derive(Clone)]
pub struct RelayDatagramCarrier {
    link: Arc<RelayClientDatagramLink>,
}

#[cfg(feature = "datagram")]
impl RelayDatagramCarrier {
    /// Wraps `link` as a Seam 1 [`DatagramCarrier`].
    #[must_use]
    pub fn new(link: Arc<RelayClientDatagramLink>) -> Self {
        Self { link }
    }
}

#[cfg(feature = "datagram")]
impl DatagramCarrier for RelayDatagramCarrier {
    type Link = Arc<RelayClientDatagramLink>;

    fn caps(&self) -> ChannelCaps {
        self.link.caps()
    }

    async fn open_link(&self, _locator: &[u8]) -> Result<Self::Link, CoreError> {
        if self.link.inner.shutdown.is_triggered() {
            return Err(CoreError::Closed);
        }
        Ok(Arc::clone(&self.link))
    }
}

#[cfg(feature = "datagram")]
async fn run_dg_client_loop(inner: Arc<DgLinkInner>) {
    let mut backoff =
        ExponentialBackoff::new(inner.config.initial_backoff, inner.config.max_backoff)
            .with_jitter(JitterMode::Equal, 0x517C_C1B7_2722_0A95);

    loop {
        if inner.shutdown.is_triggered() {
            return;
        }

        // Open underlying carrier link if we don't currently hold one.
        let active_link = { inner.state.lock().inner_link.clone() };
        let link = match active_link {
            Some(l) => l,
            None => {
                let clock = inner.config.runtime.clock.as_ref();
                let deadline = clock.now().saturating_add(inner.config.reg_timeout);
                match with_deadline_or_shutdown(
                    clock,
                    deadline,
                    &inner.shutdown,
                    inner.opener.open(&inner.config.relay_locator),
                )
                .await
                {
                    Ok(Ok(l)) => {
                        let new_cancel = Arc::new(NotifyFlag::new());
                        let old_cancel = {
                            let mut st = inner.state.lock();
                            st.inner_link = Some(Arc::clone(&l));
                            st.link_cancel.replace(Arc::clone(&new_cancel))
                        };
                        if let Some(old) = old_cancel {
                            old.trigger();
                        }
                        let pump_inner = Arc::clone(&inner);
                        let pump_link = Arc::clone(&l);
                        inner.config.runtime.spawner.spawn(Box::pin(async move {
                            run_dg_rx_pump(pump_inner, pump_link, new_cancel).await;
                        }));
                        l
                    }
                    Ok(Err(e)) => {
                        let err = RelayError::Core(e);
                        inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                        inner.startup.record_error(&err);
                        let delay = backoff.next_delay();
                        if sleep_or_shutdown(clock, delay, &inner.shutdown).await {
                            return;
                        }
                        continue;
                    }
                    Err(err) => {
                        inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                        inner.startup.record_error(&err);
                        let delay = backoff.next_delay();
                        if sleep_or_shutdown(clock, delay, &inner.shutdown).await {
                            return;
                        }
                        continue;
                    }
                }
            }
        };

        let is_renewal = inner.state.lock().binding.is_some();
        inner.metrics.reg_attempts.fetch_add(1, Ordering::Relaxed);

        let reg_res = perform_dg_registration(&inner, &link, is_renewal).await;
        // Release local Arc to `link` immediately so a subsequent `rebind_link` does not keep
        // the superseded `DatagramLink` alive while this loop sleeps across the lease!
        drop(link);

        match reg_res {
            Ok((session_token, binding_id, keys, lease_ttl_ms)) => {
                backoff.reset();
                inner.metrics.reg_successes.fetch_add(1, Ordering::Relaxed);
                inner.metrics.registered.store(true, Ordering::Release);
                let send_waiters = {
                    let mut st = inner.state.lock();
                    st.binding = Some(ActiveDgBinding {
                        session_token,
                        binding_id,
                        keys,
                        ctrl_seq: 0,
                    });
                    st.take_send_waiters()
                };
                for w in send_waiters {
                    w.wake();
                }
                inner.startup.record_ready();

                if inner.config.probe_only {
                    inner.trigger_shutdown();
                    return;
                }

                // Wait until 70–80% lease renewal deadline while sending keepalives, waking
                // promptly if `rebind_link` fails or the underlying link drops.
                let renew_deadline = inner
                    .config
                    .runtime
                    .clock
                    .now()
                    .saturating_add(renewal_delay_for_ttl(lease_ttl_ms));
                let mut wake_gen = inner.rebind_wakeup.generation();

                loop {
                    if inner.shutdown.is_triggered() {
                        return;
                    }
                    if inner.state.lock().binding.is_none() {
                        break;
                    }
                    let now = inner.config.runtime.clock.now();
                    if now >= renew_deadline {
                        break;
                    }
                    let next_ka = now.saturating_add(inner.config.keepalive_interval);
                    let target = next_ka.min(renew_deadline);
                    match race2(
                        sleep_until_or_shutdown(
                            inner.config.runtime.clock.as_ref(),
                            target,
                            &inner.shutdown,
                        ),
                        inner.rebind_wakeup.wait_since(&mut wake_gen),
                    )
                    .await
                    {
                        crate::sync::Either::Left(true) => return,
                        crate::sync::Either::Left(false) => {
                            if inner.state.lock().binding.is_none() {
                                break;
                            }
                            if inner.config.runtime.clock.now() < renew_deadline {
                                send_dg_keepalive(&inner).await;
                            }
                        }
                        crate::sync::Either::Right(()) => {
                            // Woken by rebind failure or inner-link error; re-check binding.
                        }
                    }
                }
            }
            Err(err) => {
                inner.metrics.reg_failures.fetch_add(1, Ordering::Relaxed);
                inner.startup.record_error(&err);
                if inner.config.startup == RelayStartup::Strict && err.is_terminal_policy() {
                    inner.trigger_shutdown();
                    return;
                }
                let delay = backoff.next_delay();
                if sleep_or_shutdown(inner.config.runtime.clock.as_ref(), delay, &inner.shutdown)
                    .await
                {
                    return;
                }
            }
        }
    }
}

#[cfg(feature = "datagram")]
async fn send_dg_keepalive(inner: &DgLinkInner) {
    let info = {
        let mut st = inner.state.lock();
        let Some(ref link) = st.inner_link else {
            return;
        };
        let link = Arc::clone(link);
        let Some(ref mut binding) = st.binding else {
            return;
        };
        binding.ctrl_seq = binding.ctrl_seq.saturating_add(1);
        let mac = compute_keepalive_mac(
            &binding.keys.ctrl_key,
            binding.session_token,
            binding.ctrl_seq,
            false,
        );
        (
            link,
            encode_keepalive(binding.session_token, binding.ctrl_seq, &mac),
        )
    };
    let ka_pkt = build_dg_control_pkt(
        inner.ext_pad.as_deref(),
        PadFrameKind::HopControl,
        &info.1,
        info.0.caps().mtu(),
    );
    let _ = info.0.try_send(ka_pkt);
}

#[cfg(feature = "datagram")]
struct PendingHsCleanup<'a> {
    inner: &'a DgLinkInner,
}

#[cfg(feature = "datagram")]
impl Drop for PendingHsCleanup<'_> {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock();
        st.pending_hs = None;
        st.pending_challenge_tx = None;
    }
}

#[cfg(feature = "datagram")]
async fn perform_dg_registration(
    inner: &DgLinkInner,
    link: &Arc<dyn DatagramLink>,
    is_renewal: bool,
) -> Result<(u64, u32, RelaySessionKeys, u64), RelayError> {
    let clock = inner.config.runtime.clock.as_ref();
    let deadline = clock.now().saturating_add(inner.config.reg_timeout);

    let prior = {
        let st = inner.state.lock();
        Zeroizing::new(st.prior_cred.as_bytes().to_vec())
    };
    let full_target = format!("{}{}", inner.config.transit_prefix, inner.config.target);
    let cred = with_deadline_or_shutdown(
        clock,
        deadline,
        &inner.shutdown,
        fetch_credential(
            inner.config.credentials.as_ref(),
            inner.config.relay_public_key,
            &full_target,
            Plane::Datagram,
            is_renewal,
            &prior,
        ),
    )
    .await??;

    let mut flags = 0u8;
    if inner.config.probe_only {
        flags |= RELAY_FLAG_PROBE_ONLY;
    }
    if inner.config.dg_mode == RelayDgMode::DirectZeroOverhead {
        flags |= RELAY_FLAG_DIRECT_DG;
    }

    let _cleanup = PendingHsCleanup { inner };
    let mut cookie: Option<Zeroizing<[u8; 16]>> = None;

    for _attempt in 0..=MAX_COOKIE_RETRIES {
        let mut claim_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut claim_nonce);
        let pt = encode_reg_plaintext(
            inner.config.runtime.wall_time_ms(),
            Plane::Datagram,
            flags,
            &inner.config.target,
            cred.as_bytes(),
            claim_nonce,
        )?;
        let (initiator, msg1) = RelayNoiseInitiator::build_msg1(
            &inner.config.local_keypair,
            &inner.config.relay_public_key,
            &inner.config.psk,
            &pt,
        )?;

        let (op, outer_flags) = if cookie.is_some() {
            (RELAY_REGISTER, RELAY_DG_FLAG_HAS_MAC2)
        } else {
            (RELAY_HELLO, 0u8)
        };

        let mut frame = Vec::with_capacity(2 + msg1.len() + 32);
        frame.push(op);
        frame.push(outer_flags);
        frame.extend_from_slice(&msg1);
        let mac1 = compute_mac1(&inner.config.relay_public_key, &frame);
        frame.extend_from_slice(&mac1);
        if let Some(ref c) = cookie {
            let mac2 = compute_mac2(c, &frame);
            frame.extend_from_slice(&mac2);
        }

        let (reply_tx, reply_rx) = oneshot();
        let (chal_tx, chal_rx) = oneshot();
        {
            let mut st = inner.state.lock();
            st.pending_hs = Some(PendingDgHandshake {
                initiator: Arc::new(initiator),
                mac1,
                reply_tx: Some(reply_tx),
            });
            st.pending_challenge_tx = Some(chal_tx);
        }

        let pkt = build_dg_control_pkt(
            inner.ext_pad.as_deref(),
            PadFrameKind::Setup,
            &frame,
            link.caps().mtu(),
        );
        with_deadline_or_shutdown(clock, deadline, &inner.shutdown, link.send(pkt))
            .await?
            .map_err(RelayError::Core)?;

        match with_deadline_or_shutdown(
            clock,
            deadline,
            &inner.shutdown,
            race2(reply_rx.recv(), chal_rx.recv()),
        )
        .await?
        {
            crate::sync::Either::Left(Some(Ok(res))) => {
                inner.state.lock().prior_cred = cred;
                return Ok(res);
            }
            crate::sync::Either::Left(Some(Err(err))) => return Err(err),
            crate::sync::Either::Left(None) => return Err(RelayError::Closed),
            crate::sync::Either::Right(Some(unsealed_cookie)) => {
                cookie = Some(unsealed_cookie);
            }
            crate::sync::Either::Right(None) => return Err(RelayError::Closed),
        }
    }

    Err(RelayError::CookieRequired)
}

#[cfg(feature = "datagram")]
async fn run_dg_rx_pump(
    inner: Arc<DgLinkInner>,
    link: Arc<dyn DatagramLink>,
    cancel: Arc<NotifyFlag>,
) {
    let lid = link.link_id();
    loop {
        if inner.shutdown.is_triggered() || cancel.is_triggered() {
            break;
        }
        // Exit pump if this link was replaced by a newer NAT-rebind link.
        if inner
            .state
            .lock()
            .inner_link
            .as_ref()
            .is_some_and(|cur| cur.link_id() != lid)
        {
            break;
        }

        let recv_res = match race2(
            race2(inner.shutdown.wait(), cancel.wait()),
            link.recv(),
        )
        .await
        {
            crate::sync::Either::Left(_) => break,
            crate::sync::Either::Right(res) => res,
        };

        if inner.shutdown.is_triggered() || cancel.is_triggered() {
            break;
        }

        match recv_res {
            Ok(mut pkt) => {
                if pkt.payload().is_empty() {
                    continue;
                }
                if pkt.payload()[0] == EXT_PAD_OPCODE {
                    if strip_ext_datagram_pad(&mut pkt, MAX_EXT_PAD_LEN).is_err() {
                        continue;
                    }
                    if !matches!(
                        pkt.payload().first().copied(),
                        Some(
                            RELAY_CHALLENGE
                                | RELAY_REGISTER_OK
                                | RELAY_ERR
                                | RELAY_KEEPALIVE
                                | RELAY_DG_BIND
                        )
                    ) {
                        continue;
                    }
                }
                let payload = pkt.payload();
                let b0 = payload[0];
                match b0 {
                    RELAY_CHALLENGE => {
                        if let Ok(ch) = parse_challenge(payload) {
                            // Verify & unseal XChaCha20-Poly1305 cookie BEFORE consuming
                            // `pending_challenge_tx` so spoofed 57-byte packets cannot abort
                            // an in-flight registration.
                            let expected_mac1 = {
                                inner.state.lock().pending_hs.as_ref().map(|h| h.mac1)
                            };
                            if let Some(mac1) = expected_mac1 {
                                if let Ok(cookie) = unseal_cookie_challenge(
                                    &inner.config.relay_public_key,
                                    &mac1,
                                    ch,
                                ) {
                                    let tx = {
                                        let mut st = inner.state.lock();
                                        if st.pending_hs.as_ref().is_some_and(|h| h.mac1 == mac1) {
                                            st.pending_challenge_tx.take()
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(tx) = tx {
                                        let _ = tx.send(cookie);
                                    }
                                }
                            }
                        }
                    }
                    RELAY_REGISTER_OK | RELAY_ERR => {
                        let expected_len = if b0 == RELAY_REGISTER_OK {
                            RELAY_REGISTER_OK_LEN
                        } else {
                            RELAY_ERR_LEN
                        };
                        if payload.len() != expected_len {
                            continue;
                        }
                        // Authenticate Noise Msg 2 BEFORE consuming `pending_hs` so forged
                        // `[0x04]` / `[0x0B]` packets are silently ignored.
                        let hs_arc = {
                            inner
                                .state
                                .lock()
                                .pending_hs
                                .as_ref()
                                .map(|h| Arc::clone(&h.initiator))
                        };
                        if let Some(hs_arc) = hs_arc {
                            if let Some(res) = hs_arc.try_open_reply(payload) {
                                let reply_tx = {
                                    let mut st = inner.state.lock();
                                    if st
                                        .pending_hs
                                        .as_ref()
                                        .is_some_and(|h| Arc::ptr_eq(&h.initiator, &hs_arc))
                                    {
                                        st.pending_challenge_tx = None;
                                        st.pending_hs.take().and_then(|mut h| h.reply_tx.take())
                                    } else {
                                        None
                                    }
                                };
                                if let Some(tx) = reply_tx {
                                    let mapped = res.map(|(ok, keys)| {
                                        (ok.session_token, ok.binding_id, keys, ok.lease_ttl_ms)
                                    });
                                    let _ = tx.send(mapped);
                                }
                            }
                        }
                    }
                    RELAY_KEEPALIVE => {
                        if let Ok((tok, seq, mac)) = parse_keepalive(payload) {
                            let st = inner.state.lock();
                            if let Some(ref b) = st.binding {
                                let _ = (
                                    b.session_token == tok,
                                    verify_keepalive_mac(&b.keys.ctrl_key, tok, seq, true, &mac),
                                );
                            }
                        }
                    }
                    RELAY_DG_BIND => {
                        if let Ok((tok, bid, seq, mac)) = parse_dg_bind(payload) {
                            let ack_tx = {
                                let mut st = inner.state.lock();
                                let valid = st.binding.as_ref().is_some_and(|b| {
                                    b.session_token == tok
                                        && b.binding_id == bid
                                        && verify_dg_bind_mac(
                                            &b.keys.ctrl_key,
                                            tok,
                                            bid,
                                            seq,
                                            true,
                                            &mac,
                                        )
                                });
                                if valid {
                                    if let Some((expected_seq, _)) = st.pending_bind_ack_tx.as_ref()
                                    {
                                        if *expected_seq == seq {
                                            st.pending_bind_ack_tx.take().map(|(_, tx)| tx)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(tx) = ack_tx {
                                let _ = tx.send(());
                            }
                        }
                    }
                    RELAY_DG_FORWARD => {
                        if inner.config.dg_mode == RelayDgMode::Multiplexed {
                            let active_bid =
                                inner.state.lock().binding.as_ref().map(|b| b.binding_id);
                            if let (Some(expected_bid), Ok(got_bid)) =
                                (active_bid, strip_dg_forward_header(&mut pkt))
                            {
                                if got_bid == expected_bid && inner.rx_queue.try_push(pkt).is_err()
                                {
                                    inner.metrics.queue_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    _ if confluence_core::wire::outer::is_core(b0)
                        && inner.config.dg_mode == RelayDgMode::DirectZeroOverhead
                        && inner.rx_queue.try_push(pkt).is_err() =>
                    {
                        inner.metrics.queue_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            Err(_) => {
                // Only clear inner_link/binding if not already replaced by rebind_link.
                let reset = {
                    let mut st = inner.state.lock();
                    if st
                        .inner_link
                        .as_ref()
                        .is_some_and(|cur| cur.link_id() == lid)
                    {
                        st.inner_link = None;
                        st.link_cancel = None;
                        st.binding = None;
                        st.pending_hs = None;
                        st.pending_challenge_tx = None;
                        true
                    } else {
                        false
                    }
                };
                if reset {
                    inner.metrics.registered.store(false, Ordering::Release);
                    inner.rebind_wakeup.notify();
                }
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified `PassivePresenceClient` Facade
// ---------------------------------------------------------------------------

/// Combined configuration for [`PassivePresenceClient`].
#[derive(Clone)]
pub struct PassivePresenceConfig {
    /// Stream standby pool config (enabled when `stream` feature is active).
    #[cfg(feature = "stream")]
    pub stream: Option<PassiveStreamPoolConfig>,
    /// Datagram binding config (enabled when `datagram` feature is active).
    #[cfg(feature = "datagram")]
    pub datagram: Option<RelayClientDatagramConfig>,
}

impl PassivePresenceConfig {
    /// Creates an empty [`PassivePresenceConfig`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "stream")]
            stream: None,
            #[cfg(feature = "datagram")]
            datagram: None,
        }
    }

    /// Configures the Stream standby pool.
    #[cfg(feature = "stream")]
    #[must_use]
    pub fn with_stream(mut self, cfg: PassiveStreamPoolConfig) -> Self {
        self.stream = Some(cfg);
        self
    }

    /// Configures the Datagram relay link.
    #[cfg(feature = "datagram")]
    #[must_use]
    pub fn with_datagram(mut self, cfg: RelayClientDatagramConfig) -> Self {
        self.datagram = Some(cfg);
        self
    }

    /// Applies an optional [`PadPolicy`] enabling `EXT_PAD (0xFE)` padding on passive relay
    /// control frames across all configured planes (`stream` and/or `datagram`).
    #[must_use]
    pub fn with_pad_policy(mut self, policy: Option<Arc<dyn PadPolicy>>) -> Self {
        #[cfg(feature = "stream")]
        if let Some(ref mut cfg) = self.stream {
            cfg.pad_policy = policy.clone();
        }
        #[cfg(feature = "datagram")]
        if let Some(ref mut cfg) = self.datagram {
            cfg.pad_policy = policy.clone();
        }
        #[cfg(not(any(feature = "stream", feature = "datagram")))]
        let _ = policy;
        self
    }
}

impl Default for PassivePresenceConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Unified NAT-behind passive presence client coordinating Stream standby pools and/or
/// Datagram relay links.
pub struct PassivePresenceClient {
    #[cfg(feature = "stream")]
    stream_pool: Option<PassiveStreamPool>,
    #[cfg(feature = "datagram")]
    datagram_link: Option<Arc<RelayClientDatagramLink>>,
}

impl PassivePresenceClient {
    /// Starts passive Stream and Datagram presence workers according to `config`.
    #[cfg(all(feature = "stream", feature = "datagram"))]
    pub async fn start<S: StreamCarrier, D: DatagramCarrier>(
        stream_carrier: Option<Arc<S>>,
        datagram_carrier: Option<Arc<D>>,
        config: PassivePresenceConfig,
    ) -> Result<Self, RelayError> {
        let stream_pool = match (config.stream, stream_carrier) {
            (Some(cfg), Some(c)) => Some(PassiveStreamPool::start(c, cfg).await?),
            (Some(_), None) => {
                return Err(RelayError::InvalidConfig(
                    "stream config provided without stream_carrier",
                ));
            }
            (None, _) => None,
        };

        let datagram_link = match (config.datagram, datagram_carrier) {
            (Some(cfg), Some(c)) => match RelayClientDatagramLink::start(c, cfg).await {
                Ok(link) => Some(link),
                Err(err) => {
                    if let Some(ref pool) = stream_pool {
                        pool.shutdown();
                    }
                    return Err(err);
                }
            },
            (Some(_), None) => {
                if let Some(ref pool) = stream_pool {
                    pool.shutdown();
                }
                return Err(RelayError::InvalidConfig(
                    "datagram config provided without datagram_carrier",
                ));
            }
            (None, _) => None,
        };

        Ok(Self {
            stream_pool,
            datagram_link,
        })
    }

    /// Starts passive Stream presence workers according to `config`.
    #[cfg(all(feature = "stream", not(feature = "datagram")))]
    pub async fn start<S: StreamCarrier>(
        stream_carrier: Option<Arc<S>>,
        config: PassivePresenceConfig,
    ) -> Result<Self, RelayError> {
        let stream_pool = match (config.stream, stream_carrier) {
            (Some(cfg), Some(c)) => Some(PassiveStreamPool::start(c, cfg).await?),
            (Some(_), None) => {
                return Err(RelayError::InvalidConfig(
                    "stream config provided without stream_carrier",
                ));
            }
            (None, _) => None,
        };
        Ok(Self { stream_pool })
    }

    /// Starts passive Datagram presence workers according to `config`.
    #[cfg(all(not(feature = "stream"), feature = "datagram"))]
    pub async fn start<D: DatagramCarrier>(
        datagram_carrier: Option<Arc<D>>,
        config: PassivePresenceConfig,
    ) -> Result<Self, RelayError> {
        let datagram_link = match (config.datagram, datagram_carrier) {
            (Some(cfg), Some(c)) => Some(RelayClientDatagramLink::start(c, cfg).await?),
            (Some(_), None) => {
                return Err(RelayError::InvalidConfig(
                    "datagram config provided without datagram_carrier",
                ));
            }
            (None, _) => None,
        };
        Ok(Self { datagram_link })
    }

    /// Returns a reference to the active [`PassiveStreamPool`] (implementing [`StreamListener`]).
    #[cfg(feature = "stream")]
    #[must_use]
    pub fn stream_listener(&self) -> Option<&PassiveStreamPool> {
        self.stream_pool.as_ref()
    }

    /// Returns a reference to the active [`RelayClientDatagramLink`] (implementing [`DatagramLink`]).
    #[cfg(feature = "datagram")]
    #[must_use]
    pub fn datagram_link(&self) -> Option<&Arc<RelayClientDatagramLink>> {
        self.datagram_link.as_ref()
    }

    /// Wraps the active [`RelayClientDatagramLink`] as a Seam 1 [`RelayDatagramListener`].
    #[cfg(feature = "datagram")]
    #[must_use]
    pub fn datagram_listener(&self) -> Option<RelayDatagramListener> {
        self.datagram_link
            .as_ref()
            .map(|l| RelayDatagramListener::new(Arc::clone(l)))
    }

    /// Returns aggregated client telemetry across active planes.
    #[must_use]
    pub fn stats(&self) -> RelayLinkStats {
        let mut agg = RelayLinkStats::default();
        #[cfg(feature = "stream")]
        if let Some(ref pool) = self.stream_pool {
            let s = pool.stats();
            agg.queue_drops = agg.queue_drops.saturating_add(s.queue_drops);
            agg.reg_attempts = agg.reg_attempts.saturating_add(s.reg_attempts);
            agg.reg_successes = agg.reg_successes.saturating_add(s.reg_successes);
            agg.reg_failures = agg.reg_failures.saturating_add(s.reg_failures);
            agg.active_standby_streams = s.active_standby_streams;
            agg.registered |= s.registered;
        }
        #[cfg(feature = "datagram")]
        if let Some(ref dg) = self.datagram_link {
            let s = dg.stats();
            agg.queue_drops = agg.queue_drops.saturating_add(s.queue_drops);
            agg.reg_attempts = agg.reg_attempts.saturating_add(s.reg_attempts);
            agg.reg_successes = agg.reg_successes.saturating_add(s.reg_successes);
            agg.reg_failures = agg.reg_failures.saturating_add(s.reg_failures);
            agg.registered |= s.registered;
        }
        agg
    }

    /// Gracefully deregisters active stream and datagram presences and shuts down all workers.
    pub async fn deregister(&self) -> Result<(), RelayError> {
        #[cfg(feature = "stream")]
        if let Some(ref pool) = self.stream_pool {
            pool.deregister().await?;
        }
        #[cfg(feature = "datagram")]
        if let Some(ref dg) = self.datagram_link {
            dg.deregister().await?;
        }
        Ok(())
    }

    /// Immediately shuts down all passive client workers.
    pub fn shutdown(&self) {
        #[cfg(feature = "stream")]
        if let Some(ref pool) = self.stream_pool {
            pool.shutdown();
        }
        #[cfg(feature = "datagram")]
        if let Some(ref dg) = self.datagram_link {
            dg.close();
        }
    }
}

/// Wraps a Seam 1 [`StreamCarrier`] with the passive relay `0xFF` extension header
/// ([`crate::wire::RELAY_EXTENSION`]) so clients dial cleanly into a shared
/// [`confluence_std_net::SharedStreamDemuxListener`].
#[cfg(all(feature = "net", feature = "stream"))]
#[must_use]
pub fn client_stream_carrier<C: StreamCarrier>(
    carrier: C,
) -> confluence_std_net::ExtensionStreamCarrier<C> {
    confluence_std_net::ExtensionStreamCarrier::from_id(
        carrier,
        confluence_std_util::opcodes::ExtensionId::from_name(crate::wire::RELAY_EXTENSION),
    )
}

/// Registers a `0xFF` extension-scoped virtual [`confluence_std_net::UdpSubMux`]
/// ([`crate::wire::RELAY_EXTENSION`]) on `mux` so a client sharing one physical UDP socket with
/// direct Core traffic can pass `Arc::new(sub_mux)` into [`RelayClientDatagramLink::start`] or
/// [`PassivePresenceClient::start`].
#[cfg(all(feature = "net", feature = "datagram"))]
pub fn client_udp_sub_mux(
    mux: &confluence_std_net::UdpSocketMux,
) -> Result<confluence_std_net::UdpSubMux, CoreError> {
    mux.register_extension_sub_mux(crate::wire::RELAY_EXTENSION, |_| false)
}
