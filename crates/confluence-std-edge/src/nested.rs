//! 100% runtime-agnostic Core-over-Core nested overlay composition (`NestedOverlayOrigin`,
//! `NestedOverlayEndpoint`, `NestedE2eStream`, `NestedDatagramLink`).
//!
//! Zero `tokio`, zero `socket2`, zero OS dependencies (`#![forbid(unsafe_code)]`).
//!
//! # Buffer-Margin & Multi-Level Nesting Safety
//!
//! Core's `DatagramTx::seal` + hop header requires `14 B` headroom and `16 B` tailroom in place
//! (leaving `50 B` H / `48 B` T on a single inner level, `36 B` H / `32 B` T on 2 levels, etc.).
//! When outer transport wrappers (`NoiseLink`, `PmtuCarrier`, `Relay`) or 3+ nesting levels
//! reduce remaining [`PacketBuf::headroom`] or [`PacketBuf::tailroom`] below safe outer margins,
//! [`NestedDatagramLink`] and [`NestedOverlayEndpoint`] safely re-buffer via
//! [`PacketBuf::from_payload`] before forwarding, preventing `tx.seal` from failing with
//! [`CoreError::InvalidParameter`] and tearing down the outer session.
//!
//! # Outer Physical Wire MTU Floors
//!
//! For inner Datagram Plane (`DATAGRAM_MIN_MTU = 1152 B`) over outer `E2eDatagram`
//! (`DG_OVERHEAD = 30 B`):
//!
//! - **Bare outer `E2eDatagram`:** `>= 1182 B` (`1152 + 30`).
//! - **Outer wrapped (`NoiseLink` `29` + `Pmtu` `1` + `Relay` `5` = `35 B`):** `>= 1217 B`.
//! - **Outer wrapped + inner `NoiseLink` (`+29 B`):** `>= 1246 B`.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use confluence_core::auth::SessionAuth;
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, IntoStreamHalves, LinkId, MtuWatch,
    StreamCarrier, StreamRead, StreamWrite, TrySendError,
};
use confluence_core::constants::{
    DATAGRAM_MIN_MTU, DG_OVERHEAD, HEADROOM_BYTES, STREAM_CHUNK, STREAM_MIN_MTU, TAILROOM_BYTES,
};
use confluence_core::handler::{DatagramEndpointHandler, StreamEndpointHandler};
use confluence_core::runtime::{BoxFuture, TaskSpawner};
use confluence_core::{
    CoreError, E2eDatagram, E2eDatagramLink, E2eStream, E2eStreamRead, E2eStreamWrite, Node,
    PacketBuf, PublicKey, ScopeInstance, WeakNode, WeakScope,
};
use confluence_std_util::queue::{BoundedPacketQueue, ByteRingPipe};
use confluence_std_util::tag::derive_source_tag;

use crate::error::EdgeError;
use crate::policy::{
    AuthWatchGuard, DatagramDialer, NotifyFlag, SharedAuthAbort, SharedPolicyHook, StreamDialer,
    spawn_auth_watcher,
};

/// Domain separator for [`NestedE2eStream::source_tag`].
pub const NESTED_STREAM_SOURCE_TAG_DOMAIN: &str = "confluence-std-nested-stream-source-tag";

/// Domain separator for [`NestedOverlayEndpoint`] inbound inner `DatagramLink::source_tag()`.
pub const NESTED_DATAGRAM_SOURCE_TAG_DOMAIN: &str = "confluence-std-nested-datagram-source-tag";

/// Minimum outer wire MTU (`1182 B`) required to carry an inner Datagram Plane session over a
/// bare outer [`E2eDatagram`] (`DATAGRAM_MIN_MTU (1152) + DG_OVERHEAD (30)`).
pub const BARE_OUTER_DATAGRAM_MTU_FLOOR: u16 = DATAGRAM_MIN_MTU + (DG_OVERHEAD as u16);

/// Default minimum leading headroom (`34 B`) required before zero-copy pass-through into an outer
/// `E2eDatagramLink` (`14 B` outer Core + `13 B` `NoiseLink` + `1 B` `Pmtu` + `5 B` `Relay` = `33 B`).
pub const DEFAULT_NESTED_MIN_HEADROOM: usize = 34;

/// Default minimum trailing tailroom (`32 B`) required before zero-copy pass-through into an outer
/// `E2eDatagramLink` (`16 B` outer Core + `16 B` `NoiseLink`).
pub const DEFAULT_NESTED_MIN_TAILROOM: usize = 32;

const DEFAULT_NESTED_PIPE_CAP: usize = 65_536;
const DEFAULT_NESTED_QUEUE_CAP: usize = 64;

/// Validates that `outer_wire_mtu` satisfies the nested Datagram MTU floor
/// (`1182 B + extra_outer_overhead`).
pub fn validate_outer_datagram_mtu(
    outer_wire_mtu: u16,
    extra_outer_overhead: u16,
) -> Result<(), EdgeError> {
    let required = BARE_OUTER_DATAGRAM_MTU_FLOOR.saturating_add(extra_outer_overhead);
    if outer_wire_mtu < required {
        return Err(EdgeError::MtuFloor {
            required,
            actual: outer_wire_mtu,
        });
    }
    Ok(())
}

/// Validates that an established outer [`E2eDatagram`] has sufficient live MTU (`>= 1182 B`) to
/// transport an inner Core Datagram session (`>= 1152 B` payload).
pub fn check_outer_e2e_datagram_floor(e2e: &E2eDatagram) -> Result<(), EdgeError> {
    if e2e.max_payload() < usize::from(DATAGRAM_MIN_MTU) {
        return Err(EdgeError::MtuFloor {
            required: BARE_OUTER_DATAGRAM_MTU_FLOOR,
            actual: e2e.mtu(),
        });
    }
    Ok(())
}

/// Ensures `pkt` has at least `min_headroom` leading headroom and `min_tailroom` trailing
/// tailroom; when margins are insufficient (e.g., 3+ nesting levels), safely re-buffers via
/// [`PacketBuf::from_payload`] (restoring full `64 B` headroom / `64 B` tailroom) and increments
/// `rebuffered_counter`.
#[inline]
fn ensure_packet_margins(
    pkt: PacketBuf,
    min_headroom: usize,
    min_tailroom: usize,
    rebuffered_counter: &AtomicU64,
) -> PacketBuf {
    if pkt.headroom() >= min_headroom && pkt.tailroom() >= min_tailroom {
        return pkt;
    }
    rebuffered_counter.fetch_add(1, Ordering::Relaxed);
    let sensitive = pkt.is_sensitive();
    let mut fresh = PacketBuf::from_payload(pkt.payload());
    if sensitive {
        fresh.mark_payload_sensitive();
    }
    fresh
}

// ---------------------------------------------------------------------------
// NestedE2eStream (Originator Stream Wrapper with Per-Peer source_tag)
// ---------------------------------------------------------------------------

/// Seam 1 [`IntoStreamHalves`] wrapper around an outer [`E2eStream`] deriving a domain-separated
/// 16-byte `source_tag()` from `e2e.peer()` so inner Stream `MAC2` flood cookies isolate cleanly
/// per outer peer.
pub struct NestedE2eStream {
    inner: E2eStream,
    source_tag: [u8; 16],
}

impl NestedE2eStream {
    /// Wraps an outer [`E2eStream`] with a domain-separated per-peer `source_tag()`.
    #[must_use]
    pub fn new(e2e: E2eStream) -> Self {
        let source_tag = derive_source_tag(NESTED_STREAM_SOURCE_TAG_DOMAIN, e2e.peer().as_bytes());
        Self {
            inner: e2e,
            source_tag,
        }
    }

    /// Returns the authenticated remote outer peer's public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.inner.peer()
    }
}

impl IntoStreamHalves for NestedE2eStream {
    type Read = E2eStreamRead;
    type Write = E2eStreamWrite;

    fn caps(&self) -> ChannelCaps {
        let cap = self.inner.max_write_size().min(u16::MAX as usize) as u16;
        ChannelCaps::fixed(cap.max(1), true)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        self.inner.split()
    }
}

impl StreamRead for NestedE2eStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl StreamWrite for NestedE2eStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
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

impl fmt::Debug for NestedE2eStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestedE2eStream")
            .field("peer", &self.inner.peer())
            .field("caps", &self.caps())
            .field("source_tag", &self.source_tag)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// NestedDatagramLink (Margin-Safe E2eDatagramLink Wrapper)
// ---------------------------------------------------------------------------

/// Seam 1 [`DatagramLink`] wrapper around [`E2eDatagramLink`] with explicit headroom/tailroom
/// margin guards for multi-level (3+) Core-over-Core nesting.
///
/// Whenever an outbound `PacketBuf` arrives with `headroom() < min_headroom` or
/// `tailroom() < min_tailroom` (where `min_headroom <= HEADROOM_BYTES` and
/// `min_tailroom <= TAILROOM_BYTES`), `NestedDatagramLink` re-allocates via
/// `PacketBuf::from_payload(pkt.payload())` so outer `DatagramTx::seal` never fails with
/// `CoreError::InvalidParameter`.
pub struct NestedDatagramLink {
    inner: E2eDatagramLink,
    min_headroom: usize,
    min_tailroom: usize,
    rebuffered_packets: AtomicU64,
}

impl NestedDatagramLink {
    /// Wraps an [`E2eDatagram`] via [`E2eDatagram::into_link`] with default margin thresholds
    /// (`34 B` headroom, `32 B` tailroom).
    #[must_use]
    pub fn from_e2e(e2e: E2eDatagram) -> Self {
        Self::new(e2e.into_link())
    }

    /// Wraps an [`E2eDatagramLink`] with default margin thresholds (`34 B` headroom, `32 B`
    /// tailroom).
    #[must_use]
    pub fn new(inner: E2eDatagramLink) -> Self {
        Self {
            inner,
            min_headroom: DEFAULT_NESTED_MIN_HEADROOM,
            min_tailroom: DEFAULT_NESTED_MIN_TAILROOM,
            rebuffered_packets: AtomicU64::new(0),
        }
    }

    /// Overrides the minimum headroom and tailroom required for zero-copy pass-through
    /// (clamped to Core's `HEADROOM_BYTES = 64` and `TAILROOM_BYTES = 64`).
    #[must_use]
    pub fn with_min_margins(mut self, min_headroom: usize, min_tailroom: usize) -> Self {
        self.min_headroom = min_headroom.min(HEADROOM_BYTES);
        self.min_tailroom = min_tailroom.min(TAILROOM_BYTES);
        self
    }

    /// Returns the number of packets re-buffered via `PacketBuf::from_payload` due to tight
    /// headroom/tailroom margins.
    #[must_use]
    pub fn rebuffered_packets_count(&self) -> u64 {
        self.rebuffered_packets.load(Ordering::Acquire)
    }

    /// Returns the authenticated outer remote peer public key.
    #[must_use]
    pub const fn peer(&self) -> PublicKey {
        self.inner.peer()
    }
}

impl DatagramLink for NestedDatagramLink {
    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn current_mtu(&self) -> u16 {
        self.inner.current_mtu()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.inner.poll_send_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        let safe_pkt = ensure_packet_margins(
            packet,
            self.min_headroom,
            self.min_tailroom,
            &self.rebuffered_packets,
        );
        self.inner.try_send(safe_pkt)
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

impl fmt::Debug for NestedDatagramLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestedDatagramLink")
            .field("peer", &self.inner.peer())
            .field("mtu", &self.current_mtu())
            .field("min_headroom", &self.min_headroom)
            .field("min_tailroom", &self.min_tailroom)
            .field("rebuffered_packets", &self.rebuffered_packets_count())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Originator Carriers (`NestedStreamCarrier`, `NestedDatagramCarrier`, `NestedOverlayOrigin`)
// ---------------------------------------------------------------------------

/// Locator parser helper for nested carriers: `"<hex_peer>:<endpoint>"` or fixed target.
fn parse_nested_locator(locator: &[u8]) -> Result<(PublicKey, &str), CoreError> {
    let s = core::str::from_utf8(locator).map_err(|_| CoreError::InvalidParameter)?;
    let (hex_pk, ep) = s.split_once(':').ok_or(CoreError::InvalidParameter)?;
    if ep.is_empty() {
        return Err(CoreError::InvalidParameter);
    }
    let pk = hex_pk.parse::<PublicKey>()?;
    Ok((pk, ep))
}

/// Formats `(peer, endpoint)` into a locator byte vector understood by [`NestedStreamCarrier`] and
/// [`NestedDatagramCarrier`].
#[must_use]
pub fn format_nested_locator(peer: PublicKey, endpoint: &str) -> Vec<u8> {
    format!("{peer}:{endpoint}").into_bytes()
}

/// Runtime-agnostic Seam 1 [`StreamCarrier`] dialing an outer [`StreamDialer`] and wrapping the
/// resulting [`E2eStream`] in [`NestedE2eStream`].
///
/// Accepts locators formatted as `"<64-hex-peer>:<endpoint>"` (see [`format_nested_locator`]), or
/// uses an explicit fixed `(outer_peer, outer_endpoint)` when constructed via [`Self::fixed`].
pub struct NestedStreamCarrier {
    dialer: Arc<dyn StreamDialer>,
    fixed_target: Option<(PublicKey, String)>,
    advertised_mtu: u16,
}

impl NestedStreamCarrier {
    /// Creates a dynamic `NestedStreamCarrier` parsing `"<peer_hex>:<endpoint>"` locators.
    #[must_use]
    pub fn new(dialer: Arc<dyn StreamDialer>) -> Self {
        Self {
            dialer,
            fixed_target: None,
            advertised_mtu: (STREAM_CHUNK - 19) as u16,
        }
    }

    /// Creates a fixed-target `NestedStreamCarrier` dialing `(outer_peer, outer_endpoint)`
    /// regardless of the passed locator bytes.
    #[must_use]
    pub fn fixed(
        dialer: Arc<dyn StreamDialer>,
        outer_peer: PublicKey,
        outer_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            dialer,
            fixed_target: Some((outer_peer, outer_endpoint.into())),
            advertised_mtu: (STREAM_CHUNK - 19) as u16,
        }
    }

    /// Overrides the advertised channel MTU (clamped `>= STREAM_MIN_MTU`).
    #[must_use]
    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.advertised_mtu = mtu.max(STREAM_MIN_MTU);
        self
    }
}

impl StreamCarrier for NestedStreamCarrier {
    type Stream = NestedE2eStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(self.advertised_mtu, true)
    }

    async fn dial_stream(&self, locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let e2e = match &self.fixed_target {
            Some((peer, ep)) => self.dialer.dial_stream(*peer, ep).await?,
            None => {
                let (peer, ep) = parse_nested_locator(locator)?;
                self.dialer.dial_stream(peer, ep).await?
            }
        };
        Ok(NestedE2eStream::new(e2e))
    }
}

impl fmt::Debug for NestedStreamCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestedStreamCarrier")
            .field("fixed", &self.fixed_target.is_some())
            .field("advertised_mtu", &self.advertised_mtu)
            .finish()
    }
}

/// Runtime-agnostic Seam 1 [`DatagramCarrier`] dialing an outer [`DatagramDialer`] with minimum
/// outer wire floor `>= 1182 B` and returning a margin-safe [`NestedDatagramLink`].
pub struct NestedDatagramCarrier {
    dialer: Arc<dyn DatagramDialer>,
    fixed_target: Option<(PublicKey, String)>,
    min_outer_wire_mtu: u16,
    min_headroom: usize,
    min_tailroom: usize,
}

impl NestedDatagramCarrier {
    /// Creates a dynamic `NestedDatagramCarrier` parsing `"<peer_hex>:<endpoint>"` locators.
    #[must_use]
    pub fn new(dialer: Arc<dyn DatagramDialer>) -> Self {
        Self {
            dialer,
            fixed_target: None,
            min_outer_wire_mtu: BARE_OUTER_DATAGRAM_MTU_FLOOR,
            min_headroom: DEFAULT_NESTED_MIN_HEADROOM,
            min_tailroom: DEFAULT_NESTED_MIN_TAILROOM,
        }
    }

    /// Creates a fixed-target `NestedDatagramCarrier` dialing `(outer_peer, outer_endpoint)`.
    #[must_use]
    pub fn fixed(
        dialer: Arc<dyn DatagramDialer>,
        outer_peer: PublicKey,
        outer_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            dialer,
            fixed_target: Some((outer_peer, outer_endpoint.into())),
            min_outer_wire_mtu: BARE_OUTER_DATAGRAM_MTU_FLOOR,
            min_headroom: DEFAULT_NESTED_MIN_HEADROOM,
            min_tailroom: DEFAULT_NESTED_MIN_TAILROOM,
        }
    }

    /// Sets the minimum outer wire MTU requested on dial (clamped `>= 1182 B`).
    #[must_use]
    pub fn with_min_outer_wire_mtu(mut self, mtu: u16) -> Self {
        self.min_outer_wire_mtu = mtu.max(BARE_OUTER_DATAGRAM_MTU_FLOOR);
        self
    }

    /// Configures the minimum headroom/tailroom margins enforced by produced [`NestedDatagramLink`]s.
    #[must_use]
    pub fn with_min_margins(mut self, min_headroom: usize, min_tailroom: usize) -> Self {
        self.min_headroom = min_headroom.min(HEADROOM_BYTES);
        self.min_tailroom = min_tailroom.min(TAILROOM_BYTES);
        self
    }
}

impl DatagramCarrier for NestedDatagramCarrier {
    type Link = NestedDatagramLink;

    fn caps(&self) -> ChannelCaps {
        let inner_payload_floor = self
            .min_outer_wire_mtu
            .saturating_sub(DG_OVERHEAD as u16)
            .max(DATAGRAM_MIN_MTU);
        ChannelCaps::fixed(inner_payload_floor, false)
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let e2e = match &self.fixed_target {
            Some((peer, ep)) => {
                self.dialer
                    .dial_datagram(*peer, ep, self.min_outer_wire_mtu)
                    .await?
            }
            None => {
                let (peer, ep) = parse_nested_locator(locator)?;
                self.dialer
                    .dial_datagram(peer, ep, self.min_outer_wire_mtu)
                    .await?
            }
        };
        if check_outer_e2e_datagram_floor(&e2e).is_err() {
            let actual = e2e.mtu();
            e2e.close();
            return Err(CoreError::MtuTooSmall(actual));
        }
        Ok(
            NestedDatagramLink::from_e2e(e2e)
                .with_min_margins(self.min_headroom, self.min_tailroom),
        )
    }
}

impl fmt::Debug for NestedDatagramCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestedDatagramCarrier")
            .field("fixed", &self.fixed_target.is_some())
            .field("min_outer_wire_mtu", &self.min_outer_wire_mtu)
            .finish()
    }
}

/// Originator convenience helper factory for Core-over-Core overlay composition.
#[derive(Debug, Clone, Copy)]
pub struct NestedOverlayOrigin;

impl NestedOverlayOrigin {
    /// Wraps an outer [`E2eStream`] in [`NestedE2eStream`] with per-peer `source_tag()`.
    #[must_use]
    pub fn wrap_stream(e2e: E2eStream) -> NestedE2eStream {
        NestedE2eStream::new(e2e)
    }

    /// Wraps an outer [`E2eDatagram`] in [`NestedDatagramLink`] with multi-level margin guards.
    #[must_use]
    pub fn wrap_datagram(e2e: E2eDatagram) -> NestedDatagramLink {
        NestedDatagramLink::from_e2e(e2e)
    }

    /// Validates that `e2e` meets the `>= 1182 B` outer wire MTU floor and wraps it in
    /// [`NestedDatagramLink`].
    pub fn try_wrap_datagram(e2e: E2eDatagram) -> Result<NestedDatagramLink, EdgeError> {
        check_outer_e2e_datagram_floor(&e2e)?;
        Ok(NestedDatagramLink::from_e2e(e2e))
    }
}

// ---------------------------------------------------------------------------
// Destination Seam 4 Bridge (`NestedOverlayEndpoint` & `NestedOverlayAdapter`)
// ---------------------------------------------------------------------------

/// Weak handle to the inner Core ingress target (`Node` or standalone `ScopeInstance`), preventing
/// `Arc` reference cycles when published as an outer endpoint.
#[derive(Clone)]
pub enum NestedIngressTarget {
    /// Feed unwrapped inner streams/datagram links into a multi-scope [`Node`].
    Node(WeakNode),
    /// Feed unwrapped inner streams/datagram links into a standalone [`ScopeInstance`].
    Scope(WeakScope),
}

impl NestedIngressTarget {
    /// Creates an ingress target pointing to `node` (via `WeakNode`).
    #[must_use]
    pub fn node(node: &Arc<Node>) -> Self {
        Self::Node(node.downgrade())
    }

    /// Creates an ingress target pointing to `scope` (via `WeakScope`).
    #[must_use]
    pub fn scope(scope: &Arc<ScopeInstance>) -> Self {
        Self::Scope(scope.downgrade())
    }

    fn accept_stream(&self, stream: impl IntoStreamHalves) -> Result<(), CoreError> {
        match self {
            Self::Node(weak) => weak
                .upgrade()
                .ok_or(CoreError::Closed)?
                .accept_stream(stream),
            Self::Scope(weak) => weak
                .upgrade()
                .ok_or(CoreError::Closed)?
                .accept_stream(stream),
        }
    }

    fn attach_datagram(&self, link: impl DatagramLink) -> Result<(), CoreError> {
        match self {
            Self::Node(weak) => {
                let _ = weak
                    .upgrade()
                    .ok_or(CoreError::Closed)?
                    .attach_datagram(link)?;
                Ok(())
            }
            Self::Scope(weak) => {
                let _ = weak
                    .upgrade()
                    .ok_or(CoreError::Closed)?
                    .attach_datagram(link)?;
                Ok(())
            }
        }
    }
}

impl fmt::Debug for NestedIngressTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node(w) => f.debug_tuple("Node").field(&w).finish(),
            Self::Scope(w) => f.debug_tuple("Scope").field(&w).finish(),
        }
    }
}

/// Configuration for [`NestedOverlayEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedOverlayConfig {
    /// Ring buffer capacity (in bytes per direction) for inner `ByteRingPipe` streams (default `64 KiB`).
    pub stream_pipe_capacity: usize,
    /// Queue capacity (in packets per direction) for paired inner `DatagramLink`s (default `64`).
    pub datagram_queue_capacity: usize,
    /// Minimum headroom margin enforced on packets returned to the outer `Datagram` bridge
    /// (default `34 B`).
    pub min_headroom: usize,
    /// Minimum tailroom margin enforced on packets returned to the outer `Datagram` bridge
    /// (default `32 B`).
    pub min_tailroom: usize,
}

impl Default for NestedOverlayConfig {
    fn default() -> Self {
        Self {
            stream_pipe_capacity: DEFAULT_NESTED_PIPE_CAP,
            datagram_queue_capacity: DEFAULT_NESTED_QUEUE_CAP,
            min_headroom: DEFAULT_NESTED_MIN_HEADROOM,
            min_tailroom: DEFAULT_NESTED_MIN_TAILROOM,
        }
    }
}

impl NestedOverlayConfig {
    /// Sets the `ByteRingPipe` capacity in bytes per direction.
    #[must_use]
    pub fn with_stream_pipe_capacity(mut self, bytes: usize) -> Self {
        self.stream_pipe_capacity = bytes.max(1024);
        self
    }

    /// Sets the paired `DatagramLink` queue capacity in packets per direction.
    #[must_use]
    pub fn with_datagram_queue_capacity(mut self, packets: usize) -> Self {
        self.datagram_queue_capacity = packets.max(1);
        self
    }

    /// Sets the minimum headroom and tailroom margins enforced before forwarding packets into the
    /// outer `E2eDatagram` bridge.
    #[must_use]
    pub fn with_min_margins(mut self, min_headroom: usize, min_tailroom: usize) -> Self {
        self.min_headroom = min_headroom.min(HEADROOM_BYTES);
        self.min_tailroom = min_tailroom.min(TAILROOM_BYTES);
        self
    }
}

/// Destination Seam 4 bridge implementing BOTH [`StreamEndpointHandler`] and
/// [`DatagramEndpointHandler`] to feed unwrapped inner sessions directly into an inner [`Node`] or
/// [`ScopeInstance`].
pub struct NestedOverlayEndpoint {
    target: NestedIngressTarget,
    spawner: Arc<dyn TaskSpawner>,
    config: NestedOverlayConfig,
    policy_hook: Option<SharedPolicyHook>,
    rebuffered_packets: Arc<AtomicU64>,
}

impl NestedOverlayEndpoint {
    /// Creates a `NestedOverlayEndpoint` feeding unwrapped inner sessions into `target`.
    #[must_use]
    pub fn new(
        target: NestedIngressTarget,
        spawner: Arc<dyn TaskSpawner>,
        config: NestedOverlayConfig,
    ) -> Self {
        Self {
            target,
            spawner,
            config,
            policy_hook: None,
            rebuffered_packets: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Attaches a [`SharedPolicyHook`] evaluated on `open()` and reactively on `auth.changed()`.
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }

    /// Attaches an inline closure as a [`crate::policy::SessionPolicyHook`].
    #[must_use]
    pub fn with_policy_fn<F>(self, f: F) -> Self
    where
        F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.with_policy_hook(crate::policy::policy_hook(f))
    }

    /// Returns the total number of packets re-buffered due to tight headroom/tailroom margins.
    #[must_use]
    pub fn rebuffered_packets_count(&self) -> u64 {
        self.rebuffered_packets.load(Ordering::Acquire)
    }
}

impl StreamEndpointHandler for NestedOverlayEndpoint {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            if let Some(ref hook) = self.policy_hook {
                hook.evaluate(&auth)?;
            }

            let source_tag =
                derive_source_tag(NESTED_STREAM_SOURCE_TAG_DOMAIN, auth.peer().as_bytes());
            let caps = ChannelCaps::fixed(STREAM_CHUNK as u16, true);
            let (outer_end, inner_end) = ByteRingPipe::with_config(
                self.config.stream_pipe_capacity,
                caps.clone(),
                caps,
                source_tag,
                source_tag,
            );

            let stream = if let Some(ref hook) = self.policy_hook {
                let abort = SharedAuthAbort::new(Arc::clone(hook));
                let abort_cb = Arc::clone(&abort);
                let guard =
                    spawn_auth_watcher(self.spawner.as_ref(), auth, Arc::clone(hook), move |err| {
                        abort_cb.record_abort(err);
                    });
                let guarded = GuardedPipeStream {
                    inner: outer_end,
                    abort,
                    _guard: guard,
                };
                BoxedStream::from_stream(guarded)
            } else {
                BoxedStream::from_stream(outer_end)
            };

            self.target.accept_stream(inner_end)?;
            Ok(stream)
        })
    }
}

impl DatagramEndpointHandler for NestedOverlayEndpoint {
    fn open(
        &self,
        auth: SessionAuth,
        mut payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let shared_abort = if let Some(ref hook) = self.policy_hook {
                hook.evaluate(&auth)?;
                Some(SharedAuthAbort::new(Arc::clone(hook)))
            } else {
                None
            };

            let initial_mtu = payload_mtu.sample();
            if initial_mtu < DATAGRAM_MIN_MTU {
                return Err(CoreError::MtuTooSmall(initial_mtu));
            }

            let (mtu_tx, link_mtu_watch) = MtuWatch::channel(initial_mtu);
            let caps = ChannelCaps::dynamic(initial_mtu, false, link_mtu_watch);
            let source_tag =
                derive_source_tag(NESTED_DATAGRAM_SOURCE_TAG_DOMAIN, auth.peer().as_bytes());

            let outer_to_inner =
                Arc::new(BoundedPacketQueue::new(self.config.datagram_queue_capacity));
            let inner_to_outer =
                Arc::new(BoundedPacketQueue::new(self.config.datagram_queue_capacity));
            let live_mtu = Arc::new(AtomicU16::new(initial_mtu));
            let closed = Arc::new(AtomicBool::new(false));
            let cancel = Arc::new(NotifyFlag::new());

            let watch_guard = if let Some(ref abort) = shared_abort {
                abort.hook.evaluate(&auth)?;
                let abort_cb = Arc::clone(abort);
                let q1 = Arc::clone(&outer_to_inner);
                let q2 = Arc::clone(&inner_to_outer);
                let fl = Arc::clone(&closed);
                let cn = Arc::clone(&cancel);
                let g = spawn_auth_watcher(
                    self.spawner.as_ref(),
                    auth,
                    Arc::clone(&abort.hook),
                    move |err| {
                        let recorded = abort_cb.record_abort(err);
                        fl.store(true, Ordering::Release);
                        cn.trigger();
                        q1.close_with_error(recorded.clone());
                        q2.close_with_error(recorded);
                    },
                );
                Some(g)
            } else {
                None
            };

            let outer_link = Arc::new(NestedPairLink {
                tx: Arc::clone(&outer_to_inner),
                rx: Arc::clone(&inner_to_outer),
                caps: caps.clone(),
                live_mtu: Arc::clone(&live_mtu),
                closed: Arc::clone(&closed),
                link_id: LinkId::allocate(),
                source_tag: [0u8; 16],
                min_headroom: None,
                min_tailroom: None,
                rebuffered_packets: Arc::clone(&self.rebuffered_packets),
                abort: shared_abort.clone(),
                _watch_guard: watch_guard,
            });

            let inner_link = NestedPairLink {
                tx: Arc::clone(&inner_to_outer),
                rx: Arc::clone(&outer_to_inner),
                caps,
                live_mtu: Arc::clone(&live_mtu),
                closed: Arc::clone(&closed),
                link_id: LinkId::allocate(),
                source_tag,
                min_headroom: Some(self.config.min_headroom),
                min_tailroom: Some(self.config.min_tailroom),
                rebuffered_packets: Arc::clone(&self.rebuffered_packets),
                abort: shared_abort,
                _watch_guard: None,
            };

            // Forward live `payload_mtu: MtuWatch` updates into the inner `DatagramPort`, and close
            // both paired queues immediately on outer teardown onset (`changed() -> None`).
            let mtu_live = Arc::clone(&live_mtu);
            let mtu_closed = Arc::clone(&closed);
            let mtu_cancel = cancel;
            let q1 = outer_to_inner;
            let q2 = inner_to_outer;
            self.spawner.spawn(Box::pin(async move {
                loop {
                    let next = {
                        let mut cancel_fut = pin!(mtu_cancel.wait());
                        let mut changed_fut = pin!(payload_mtu.changed());
                        poll_fn(|cx| {
                            if cancel_fut.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(None);
                            }
                            if let Poll::Ready(val) = changed_fut.as_mut().poll(cx) {
                                return Poll::Ready(Some(val));
                            }
                            Poll::Pending
                        })
                        .await
                    };
                    match next {
                        Some(Some(new_mtu)) => {
                            mtu_live.store(new_mtu, Ordering::Release);
                            mtu_tx.set(new_mtu);
                        }
                        Some(None) | None => {
                            mtu_closed.store(true, Ordering::Release);
                            q1.close();
                            q2.close();
                            return;
                        }
                    }
                }
            }));

            self.target.attach_datagram(inner_link)?;
            Ok(outer_link as Arc<dyn DatagramLink>)
        })
    }
}

impl fmt::Debug for NestedOverlayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestedOverlayEndpoint")
            .field("target", &self.target)
            .field("config", &self.config)
            .field("rebuffered_packets", &self.rebuffered_packets_count())
            .finish()
    }
}

/// Alias for [`NestedOverlayEndpoint`] / [`NestedOverlayOrigin`] facade.
#[derive(Debug, Clone, Copy)]
pub struct NestedOverlayAdapter;

impl NestedOverlayAdapter {
    /// Creates a [`NestedOverlayEndpoint`] feeding unwrapped inner sessions into `target`.
    #[must_use]
    pub fn endpoint(
        target: NestedIngressTarget,
        spawner: Arc<dyn TaskSpawner>,
        config: NestedOverlayConfig,
    ) -> NestedOverlayEndpoint {
        NestedOverlayEndpoint::new(target, spawner, config)
    }

    /// Creates a [`NestedStreamCarrier`] over `dialer`.
    #[must_use]
    pub fn stream_carrier(dialer: Arc<dyn StreamDialer>) -> NestedStreamCarrier {
        NestedStreamCarrier::new(dialer)
    }

    /// Creates a [`NestedDatagramCarrier`] over `dialer`.
    #[must_use]
    pub fn datagram_carrier(dialer: Arc<dyn DatagramDialer>) -> NestedDatagramCarrier {
        NestedDatagramCarrier::new(dialer)
    }
}

// ---------------------------------------------------------------------------
// Internal Paired Pipe/Link Helpers
// ---------------------------------------------------------------------------

struct GuardedPipeStream {
    inner: confluence_std_util::queue::PipeStream,
    abort: Arc<SharedAuthAbort>,
    _guard: AuthWatchGuard,
}

impl IntoStreamHalves for GuardedPipeStream {
    type Read = GuardedPipeRead;
    type Write = GuardedPipeWrite;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        let (r, w) = self.inner.into_halves();
        let guard = Arc::new(self._guard);
        (
            GuardedPipeRead {
                inner: r,
                abort: Arc::clone(&self.abort),
                _guard: Arc::clone(&guard),
            },
            GuardedPipeWrite {
                inner: w,
                abort: self.abort,
                _guard: guard,
            },
        )
    }
}

struct GuardedPipeRead {
    inner: confluence_std_util::queue::PipeRead,
    abort: Arc<SharedAuthAbort>,
    _guard: Arc<AuthWatchGuard>,
}

impl StreamRead for GuardedPipeRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, CoreError>> {
        if let Some(err) = self.abort.current_abort() {
            return Poll::Ready(Err(err));
        }
        if self.abort.notify.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(self.abort.current_abort().unwrap_or(CoreError::Denied)));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

struct GuardedPipeWrite {
    inner: confluence_std_util::queue::PipeWrite,
    abort: Arc<SharedAuthAbort>,
    _guard: Arc<AuthWatchGuard>,
}

impl StreamWrite for GuardedPipeWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, CoreError>> {
        if let Some(err) = self.abort.current_abort() {
            return Poll::Ready(Err(err));
        }
        if self.abort.notify.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(self.abort.current_abort().unwrap_or(CoreError::Denied)));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Some(err) = self.abort.current_abort() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), CoreError>> {
        if let Some(err) = self.abort.current_abort() {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct NestedPairLink {
    tx: Arc<BoundedPacketQueue>,
    rx: Arc<BoundedPacketQueue>,
    caps: ChannelCaps,
    live_mtu: Arc<AtomicU16>,
    closed: Arc<AtomicBool>,
    link_id: LinkId,
    source_tag: [u8; 16],
    min_headroom: Option<usize>,
    min_tailroom: Option<usize>,
    rebuffered_packets: Arc<AtomicU64>,
    abort: Option<Arc<SharedAuthAbort>>,
    _watch_guard: Option<AuthWatchGuard>,
}

impl Drop for NestedPairLink {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.tx.close();
        self.rx.close();
    }
}

impl DatagramLink for NestedPairLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn current_mtu(&self) -> u16 {
        self.live_mtu.load(Ordering::Acquire)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(CoreError::Closed));
        }
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Poll::Ready(Err(err));
            }
            if abort.notify.poll_triggered(cx).is_ready() {
                return Poll::Ready(Err(abort.current_abort().unwrap_or(CoreError::Denied)));
            }
        }
        self.tx.poll_push_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TrySendError::new(CoreError::Closed, packet));
        }
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Err(TrySendError::new(err, packet));
            }
        }
        let mtu = self.current_mtu();
        if packet.len() > usize::from(mtu) {
            return Err(TrySendError::new(CoreError::MtuTooSmall(mtu), packet));
        }
        let safe_pkt = match (self.min_headroom, self.min_tailroom) {
            (Some(min_h), Some(min_t)) => {
                ensure_packet_margins(packet, min_h, min_t, &self.rebuffered_packets)
            }
            _ => packet,
        };
        self.tx.try_push(safe_pkt)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(CoreError::Closed));
        }
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Poll::Ready(Err(err));
            }
            if abort.notify.poll_triggered(cx).is_ready() {
                return Poll::Ready(Err(abort.current_abort().unwrap_or(CoreError::Denied)));
            }
        }
        self.rx.poll_pop(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.source_tag
    }

    fn link_id(&self) -> LinkId {
        self.link_id
    }
}
