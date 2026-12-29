//! Open, non-privileged trait registries for `confluence-std-host` (Layer 4).
//!
//! Zero closed protocol, plugin, or mode enums: every ingress route, carrier, listener starter,
//! policy/routing plugin, endpoint/transit handler, forwarder, telemetry contributor, and admin
//! command is registered openly under arbitrary string names and Core seam traits.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::auth::{Authorizer, CredentialProvider, RevocationReceiver};
use confluence_core::channel::{
    BoxedStream, ChannelCaps, DatagramAdmission, DatagramCarrier, DatagramIngress, DatagramLink,
    StreamCarrier,
};
use confluence_core::handler::{
    DatagramEndpointHandler, DatagramTransitHandler, StreamEndpointHandler, StreamTransitHandler,
};
use confluence_core::path::PathSource;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime, Runtime};
use confluence_core::wire::outer::{
    DG_PADDED, SETUP_FRAG, SETUP_FWD, is_core, is_reserved, is_stream,
};
use confluence_core::{
    CoreError, LinkId, Node, PacketBuf, Plane, PublicKey, PublicationId, PublishGuard,
    ScopeInstance, ScopeKid, TransitRevoker, WeakNode, WeakScope,
};
use confluence_std_util::opcodes::{EXTENSION_ESCAPE, ExtensionId};
use parking_lot::{Mutex, RwLock};

use crate::error::HostError;

// ===========================================================================
// 1. Open Byte-0 Ingress Demux Registry
// ===========================================================================

/// Open async handler invoked when a non-Core byte-0 stream route claims an accepted stream.
///
/// Implementations receive the unconsumed stream (`PeekedStream` or [`BoxedStream`]) with byte 0
/// still unread at the front of the stream, plus the host [`Node`] so encapsulating Seam 1
/// listeners can feed unwrapped inner streams back into [`Node::accept_stream`].
pub trait StreamRouteHandler: Send + Sync + 'static {
    /// Handles a stream matched by this route's byte-0 predicate.
    fn handle(&self, stream: BoxedStream, node: Arc<Node>) -> BoxFuture<'static, ()>;
}

impl<F, Fut> StreamRouteHandler for F
where
    F: Fn(BoxedStream, Arc<Node>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    fn handle(&self, stream: BoxedStream, node: Arc<Node>) -> BoxFuture<'static, ()> {
        Box::pin(self(stream, node))
    }
}

/// Open handler for non-Core datagram packets claiming disjoint byte-0 values (`!is_core(b)`).
pub trait DatagramPacketRouteHandler: Send + Sync + 'static {
    /// Processes one inbound non-Core datagram packet received from `peer_locator`.
    fn handle_packet(&self, packet: PacketBuf, peer_locator: &[u8]) -> BoxFuture<'static, ()>;
}

impl<F, Fut> DatagramPacketRouteHandler for F
where
    F: Fn(PacketBuf, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    fn handle_packet(&self, packet: PacketBuf, peer_locator: &[u8]) -> BoxFuture<'static, ()> {
        Box::pin(self(packet, peer_locator.to_vec()))
    }
}

/// Open handler for encapsulating non-Core datagram sub-muxes (Pattern A).
pub trait DatagramLinkRouteHandler: Send + Sync + 'static {
    /// Stack-only zero-allocation predicate deciding whether an unknown peer may open a link.
    fn opening_predicate(&self, wire: &[u8]) -> bool;

    /// Handles a newly opened non-Core [`DatagramLink`] associated with `node`.
    fn handle_link(&self, link: Arc<dyn DatagramLink>, node: Arc<Node>) -> BoxFuture<'static, ()>;
}

/// Registered non-Core Stream ingress route metadata + handler.
#[derive(Clone)]
pub struct StreamIngressRoute {
    /// Unique route identifier.
    pub id: String,
    /// Lower numbers are evaluated earlier when inspecting candidate routes.
    pub priority: i32,
    /// Matched byte-0 values across `0..=255` (disjoint from `is_stream || is_reserved`).
    pub bytes: Vec<u8>,
    /// Route handler.
    pub handler: Arc<dyn StreamRouteHandler>,
}

/// Kind of non-Core datagram route registered in [`IngressDemuxRegistry`].
#[derive(Clone)]
pub enum DatagramRouteTarget {
    /// Stateless packet-level handler (e.g., raw STUN `0x00..=0x03`, or `0xFF` passive-relay extension).
    Packet(Arc<dyn DatagramPacketRouteHandler>),
    /// Link-level encapsulating Seam 1 sub-mux handler (e.g., `0xFF` `NoiseLink` or `Pmtu` extension).
    Link(Arc<dyn DatagramLinkRouteHandler>),
}

/// Registered non-Core Datagram ingress route metadata + target.
#[derive(Clone)]
pub struct DatagramIngressRoute {
    /// Unique route identifier.
    pub id: String,
    /// Lower numbers are evaluated earlier.
    pub priority: i32,
    /// Matched byte-0 values across `0..=255` (disjoint from `wire::outer::is_core`).
    pub bytes: Vec<u8>,
    /// Target packet or link handler.
    pub target: DatagramRouteTarget,
}

enum ExtRouteEntry {
    All(usize),
    ByOpcode(Box<[Option<usize>; 256]>),
}

struct DemuxState {
    stream_table: [Option<usize>; 256],
    stream_routes: Vec<StreamIngressRoute>,
    ext_stream_table: HashMap<ExtensionId, ExtRouteEntry>,
    ext_stream_routes: Vec<StreamIngressRoute>,
    datagram_table: [Option<usize>; 256],
    datagram_routes: Vec<DatagramIngressRoute>,
    ext_datagram_table: HashMap<ExtensionId, ExtRouteEntry>,
    ext_datagram_routes: Vec<DatagramIngressRoute>,
}

impl Default for DemuxState {
    fn default() -> Self {
        Self {
            stream_table: [None; 256],
            stream_routes: Vec::new(),
            ext_stream_table: HashMap::new(),
            ext_stream_routes: Vec::new(),
            datagram_table: [None; 256],
            datagram_routes: Vec::new(),
            ext_datagram_table: HashMap::new(),
            ext_datagram_routes: Vec::new(),
        }
    }
}

/// Open byte-0 ingress demultiplexer registry enforcing Confluence Core's byte-0 safety rules.
///
/// - **Stream routes:** Rejects any byte `b` where `wire::outer::is_stream(b) || is_reserved(b)`,
///   while explicitly allowing TLS ClientHello (`0x16`) and all unassigned/outer bytes.
/// - **Datagram routes:** Rejects any byte `b` where `wire::outer::is_core(b)`, and gates unknown
///   Core peer creation on `(b0 == SETUP_FWD || b0 == SETUP_FRAG || b0 == DG_PADDED) && precheck(wire)`.
#[derive(Default)]
pub struct IngressDemuxRegistry {
    state: RwLock<DemuxState>,
}

impl fmt::Debug for IngressDemuxRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read();
        f.debug_struct("IngressDemuxRegistry")
            .field("stream_routes", &guard.stream_routes.len())
            .field("datagram_routes", &guard.datagram_routes.len())
            .finish()
    }
}

impl IngressDemuxRegistry {
    /// Creates an empty [`IngressDemuxRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a non-Core Stream byte-0 route matching `predicate`.
    ///
    /// Rejects empty route IDs, duplicate route IDs, empty predicates, any byte satisfying
    /// `wire::outer::is_stream(b) || wire::outer::is_reserved(b)`, or any overlap with an
    /// already-registered route. Explicitly permits TLS ClientHello (`0x16`).
    pub fn register_stream_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        predicate: P,
        handler: Arc<dyn StreamRouteHandler>,
    ) -> Result<(), HostError>
    where
        P: Fn(u8) -> bool,
    {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(HostError::InvalidName {
                kind: "stream_route",
                name: id,
            });
        }

        let mut matched = Vec::new();
        for b in 0u8..=255u8 {
            if predicate(b) {
                if is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE {
                    return Err(HostError::Byte0CoreCollision {
                        plane: "stream",
                        route: id,
                        byte: b,
                    });
                }
                matched.push(b);
            }
        }
        if matched.is_empty() {
            return Err(HostError::EmptyByte0Predicate {
                plane: "stream",
                route: id,
            });
        }

        let mut state = self.state.write();
        if state.stream_routes.iter().any(|r| r.id == id) {
            return Err(HostError::DuplicateName {
                kind: "stream_route",
                name: id,
            });
        }
        for &b in &matched {
            if let Some(idx) = state.stream_table[usize::from(b)] {
                return Err(HostError::Byte0Conflict {
                    plane: "stream",
                    byte: b,
                    existing: state.stream_routes[idx].id.clone(),
                    new: id,
                });
            }
        }

        let idx = state.stream_routes.len();
        state.stream_routes.push(StreamIngressRoute {
            id,
            priority,
            bytes: matched.clone(),
            handler,
        });
        for b in matched {
            state.stream_table[usize::from(b)] = Some(idx);
        }
        Ok(())
    }

    /// Registers a stateless non-Core Datagram byte-0 route matching `predicate`.
    ///
    /// Rejects any byte where `wire::outer::is_core(b)` is `true` or any overlap with an existing
    /// route.
    pub fn register_datagram_packet_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        predicate: P,
        handler: Arc<dyn DatagramPacketRouteHandler>,
    ) -> Result<(), HostError>
    where
        P: Fn(u8) -> bool,
    {
        self.register_datagram_route_inner(
            id,
            priority,
            predicate,
            DatagramRouteTarget::Packet(handler),
        )
    }

    /// Registers an encapsulating non-Core Datagram link route (Pattern A) matching `predicate`.
    pub fn register_datagram_link_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        predicate: P,
        handler: Arc<dyn DatagramLinkRouteHandler>,
    ) -> Result<(), HostError>
    where
        P: Fn(u8) -> bool,
    {
        self.register_datagram_route_inner(
            id,
            priority,
            predicate,
            DatagramRouteTarget::Link(handler),
        )
    }

    fn register_datagram_route_inner<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        predicate: P,
        target: DatagramRouteTarget,
    ) -> Result<(), HostError>
    where
        P: Fn(u8) -> bool,
    {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(HostError::InvalidName {
                kind: "datagram_route",
                name: id,
            });
        }

        let mut matched = Vec::new();
        for b in 0u8..=255u8 {
            if predicate(b) {
                if is_core(b) || b == EXTENSION_ESCAPE {
                    return Err(HostError::Byte0CoreCollision {
                        plane: "datagram",
                        route: id,
                        byte: b,
                    });
                }
                matched.push(b);
            }
        }
        if matched.is_empty() {
            return Err(HostError::EmptyByte0Predicate {
                plane: "datagram",
                route: id,
            });
        }

        let mut state = self.state.write();
        if state.datagram_routes.iter().any(|r| r.id == id) {
            return Err(HostError::DuplicateName {
                kind: "datagram_route",
                name: id,
            });
        }
        for &b in &matched {
            if let Some(idx) = state.datagram_table[usize::from(b)] {
                return Err(HostError::Byte0Conflict {
                    plane: "datagram",
                    byte: b,
                    existing: state.datagram_routes[idx].id.clone(),
                    new: id,
                });
            }
        }

        let idx = state.datagram_routes.len();
        state.datagram_routes.push(DatagramIngressRoute {
            id,
            priority,
            bytes: matched.clone(),
            target,
        });
        for b in matched {
            state.datagram_table[usize::from(b)] = Some(idx);
        }
        Ok(())
    }

    /// Classifies an inbound stream opening byte `b0` (`Some` if claimed by a non-Core route).
    ///
    /// Core Stream `SETUP_FWD` (`0x11`), reserved bytes, and the `0xFF` extension escape always
    /// return `None`.
    #[must_use]
    pub fn classify_stream_byte(&self, b0: u8) -> Option<StreamIngressRoute> {
        if is_stream(b0) || is_reserved(b0) || b0 == EXTENSION_ESCAPE {
            return None;
        }
        let state = self.state.read();
        state.stream_table[usize::from(b0)].map(|idx| state.stream_routes[idx].clone())
    }

    /// Classifies an inbound datagram opening byte `b0` (`Some` if claimed by a non-Core route).
    ///
    /// Core bytes and the `0xFF` extension escape always return `None`.
    #[must_use]
    pub fn classify_datagram_byte(&self, b0: u8) -> Option<DatagramIngressRoute> {
        if is_core(b0) || b0 == EXTENSION_ESCAPE {
            return None;
        }
        let state = self.state.read();
        state.datagram_table[usize::from(b0)].map(|idx| state.datagram_routes[idx].clone())
    }

    /// Registers a `0xFF` extension stream route for `ext_name` matching inner opcodes via
    /// `op_predicate` (`None` matches all opcodes).
    pub fn register_extension_stream_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        ext_name: &str,
        op_predicate: Option<P>,
        handler: Arc<dyn StreamRouteHandler>,
    ) -> Result<ExtensionId, HostError>
    where
        P: Fn(u8) -> bool,
    {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(HostError::InvalidName {
                kind: "ext_stream_route",
                name: id,
            });
        }
        let ext_id = ExtensionId::derive(ext_name)?;
        let mut matched = Vec::new();
        if let Some(ref pred) = op_predicate {
            for op in 0u8..=255u8 {
                if pred(op) {
                    matched.push(op);
                }
            }
            if matched.is_empty() {
                return Err(HostError::EmptyByte0Predicate {
                    plane: "stream",
                    route: id,
                });
            }
        }

        let mut state = self.state.write();
        if state.ext_stream_routes.iter().any(|r| r.id == id) {
            return Err(HostError::DuplicateName {
                kind: "ext_stream_route",
                name: id,
            });
        }
        let idx = state.ext_stream_routes.len();
        if op_predicate.is_none() {
            if state.ext_stream_table.contains_key(&ext_id) {
                return Err(HostError::Byte0Conflict {
                    plane: "stream",
                    byte: EXTENSION_ESCAPE,
                    existing: ext_name.to_string(),
                    new: id,
                });
            }
            state
                .ext_stream_table
                .insert(ext_id, ExtRouteEntry::All(idx));
        } else {
            let entry = state
                .ext_stream_table
                .entry(ext_id)
                .or_insert_with(|| ExtRouteEntry::ByOpcode(Box::new([None; 256])));
            let ExtRouteEntry::ByOpcode(table) = entry else {
                return Err(HostError::Byte0Conflict {
                    plane: "stream",
                    byte: EXTENSION_ESCAPE,
                    existing: ext_name.to_string(),
                    new: id,
                });
            };
            for &op in &matched {
                if let Some(existing_idx) = table[usize::from(op)] {
                    return Err(HostError::Byte0Conflict {
                        plane: "stream",
                        byte: op,
                        existing: state.ext_stream_routes[existing_idx].id.clone(),
                        new: id,
                    });
                }
            }
            for &op in &matched {
                table[usize::from(op)] = Some(idx);
            }
        }

        state.ext_stream_routes.push(StreamIngressRoute {
            id,
            priority,
            bytes: matched,
            handler,
        });
        Ok(ext_id)
    }

    /// Registers a `0xFF` extension datagram packet route for `ext_name`.
    pub fn register_extension_datagram_packet_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        ext_name: &str,
        op_predicate: Option<P>,
        handler: Arc<dyn DatagramPacketRouteHandler>,
    ) -> Result<ExtensionId, HostError>
    where
        P: Fn(u8) -> bool,
    {
        self.register_extension_datagram_inner(
            id,
            priority,
            ext_name,
            op_predicate,
            DatagramRouteTarget::Packet(handler),
        )
    }

    /// Registers a `0xFF` extension datagram link route for `ext_name`.
    pub fn register_extension_datagram_link_route<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        ext_name: &str,
        op_predicate: Option<P>,
        handler: Arc<dyn DatagramLinkRouteHandler>,
    ) -> Result<ExtensionId, HostError>
    where
        P: Fn(u8) -> bool,
    {
        self.register_extension_datagram_inner(
            id,
            priority,
            ext_name,
            op_predicate,
            DatagramRouteTarget::Link(handler),
        )
    }

    fn register_extension_datagram_inner<P>(
        &self,
        id: impl Into<String>,
        priority: i32,
        ext_name: &str,
        op_predicate: Option<P>,
        target: DatagramRouteTarget,
    ) -> Result<ExtensionId, HostError>
    where
        P: Fn(u8) -> bool,
    {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(HostError::InvalidName {
                kind: "ext_datagram_route",
                name: id,
            });
        }
        let ext_id = ExtensionId::derive(ext_name)?;
        let mut matched = Vec::new();
        if let Some(ref pred) = op_predicate {
            for op in 0u8..=255u8 {
                if pred(op) {
                    matched.push(op);
                }
            }
            if matched.is_empty() {
                return Err(HostError::EmptyByte0Predicate {
                    plane: "datagram",
                    route: id,
                });
            }
        }

        let mut state = self.state.write();
        if state.ext_datagram_routes.iter().any(|r| r.id == id) {
            return Err(HostError::DuplicateName {
                kind: "ext_datagram_route",
                name: id,
            });
        }
        let idx = state.ext_datagram_routes.len();
        if op_predicate.is_none() {
            if state.ext_datagram_table.contains_key(&ext_id) {
                return Err(HostError::Byte0Conflict {
                    plane: "datagram",
                    byte: EXTENSION_ESCAPE,
                    existing: ext_name.to_string(),
                    new: id,
                });
            }
            state
                .ext_datagram_table
                .insert(ext_id, ExtRouteEntry::All(idx));
        } else {
            let entry = state
                .ext_datagram_table
                .entry(ext_id)
                .or_insert_with(|| ExtRouteEntry::ByOpcode(Box::new([None; 256])));
            let ExtRouteEntry::ByOpcode(table) = entry else {
                return Err(HostError::Byte0Conflict {
                    plane: "datagram",
                    byte: EXTENSION_ESCAPE,
                    existing: ext_name.to_string(),
                    new: id,
                });
            };
            for &op in &matched {
                if let Some(existing_idx) = table[usize::from(op)] {
                    return Err(HostError::Byte0Conflict {
                        plane: "datagram",
                        byte: op,
                        existing: state.ext_datagram_routes[existing_idx].id.clone(),
                        new: id,
                    });
                }
            }
            for &op in &matched {
                table[usize::from(op)] = Some(idx);
            }
        }

        state.ext_datagram_routes.push(DatagramIngressRoute {
            id,
            priority,
            bytes: matched,
            target,
        });
        Ok(ext_id)
    }

    /// Classifies an inbound `0xFF` extension stream by `(ext_id, ext_op)`.
    #[must_use]
    pub fn classify_extension_stream(
        &self,
        ext_id: ExtensionId,
        ext_op: u8,
    ) -> Option<StreamIngressRoute> {
        let state = self.state.read();
        let idx = match state.ext_stream_table.get(&ext_id) {
            Some(ExtRouteEntry::All(idx)) => Some(*idx),
            Some(ExtRouteEntry::ByOpcode(table)) => table[usize::from(ext_op)],
            None => None,
        }?;
        Some(state.ext_stream_routes[idx].clone())
    }

    /// Classifies an inbound `0xFF` extension datagram by `(ext_id, inner_op)`.
    #[must_use]
    pub fn classify_extension_datagram(
        &self,
        ext_id: ExtensionId,
        ext_op: Option<u8>,
    ) -> Option<DatagramIngressRoute> {
        let state = self.state.read();
        let idx = match state.ext_datagram_table.get(&ext_id) {
            Some(ExtRouteEntry::All(idx)) => Some(*idx),
            Some(ExtRouteEntry::ByOpcode(table)) => ext_op.and_then(|op| table[usize::from(op)]),
            None => None,
        }?;
        Some(state.ext_datagram_routes[idx].clone())
    }

    /// Returns `true` if an unknown UDP peer packet is eligible to create Core state on `node`.
    ///
    /// Accepts unfragmented `SETUP_FWD` (`0x11`), fragment 0 of `SETUP_FRAG` (`0x15`), and
    /// single-level hop-local `DG_PADDED` (`0x21`) wrapping either one when verified by
    /// `node.precheck_datagram_setup`.
    #[must_use]
    pub fn precheck_core_datagram(&self, node: &Node, wire: &[u8]) -> bool {
        let Some(&b0) = wire.first() else {
            return false;
        };
        (b0 == SETUP_FWD || b0 == SETUP_FRAG || b0 == DG_PADDED)
            && node.precheck_datagram_setup(wire)
    }

    /// Snapshots all registered Stream routes sorted by `(priority, id)`.
    #[must_use]
    pub fn stream_routes(&self) -> Vec<StreamIngressRoute> {
        let mut routes = self.state.read().stream_routes.clone();
        routes.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        routes
    }

    /// Snapshots all registered Datagram routes sorted by `(priority, id)`.
    #[must_use]
    pub fn datagram_routes(&self) -> Vec<DatagramIngressRoute> {
        let mut routes = self.state.read().datagram_routes.clone();
        routes.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        routes
    }

    /// Re-verifies byte-0 invariants across both Stream and Datagram tables (zero OS side effects).
    pub fn validate(&self) -> Result<(), HostError> {
        let state = self.state.read();
        for route in &state.stream_routes {
            if route.bytes.is_empty() {
                return Err(HostError::EmptyByte0Predicate {
                    plane: "stream",
                    route: route.id.clone(),
                });
            }
            for &b in &route.bytes {
                if is_stream(b) || is_reserved(b) || b == EXTENSION_ESCAPE {
                    return Err(HostError::Byte0CoreCollision {
                        plane: "stream",
                        route: route.id.clone(),
                        byte: b,
                    });
                }
            }
        }
        for route in &state.datagram_routes {
            if route.bytes.is_empty() {
                return Err(HostError::EmptyByte0Predicate {
                    plane: "datagram",
                    route: route.id.clone(),
                });
            }
            for &b in &route.bytes {
                if is_core(b) || b == EXTENSION_ESCAPE {
                    return Err(HostError::Byte0CoreCollision {
                        plane: "datagram",
                        route: route.id.clone(),
                        byte: b,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Async notification flag used by generic listener/janitor loops with zero `tokio` dependency.
#[derive(Default)]
struct SignalFlag {
    triggered: AtomicBool,
    waiters: Mutex<Vec<core::task::Waker>>,
}

impl SignalFlag {
    fn new() -> Self {
        Self::default()
    }

    fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            let wakers = {
                let mut guard = self.waiters.lock();
                core::mem::take(&mut *guard)
            };
            for w in wakers {
                w.wake();
            }
        }
    }

    fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if self.triggered.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            let mut guard = self.waiters.lock();
            if self.triggered.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            if !guard.iter().any(|w| w.will_wake(cx.waker())) {
                guard.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

fn is_ingress_closed(ingress: &DatagramIngress) -> bool {
    let mut fut = pin!(ingress.closed());
    let mut cx = Context::from_waker(Waker::noop());
    fut.as_mut().poll(&mut cx).is_ready()
}

/// Drives any Seam 1 [`confluence_core::channel::DatagramListener`] on `node` directly via
/// `accept_link()` + `node.attach_datagram(link)`, janitor-tracking [`DatagramIngress`] handles
/// on `runtime.clock` (rather than discarding them via `Node::serve_datagram_listener`).
///
/// Supports two-phase graceful shutdown:
/// - `stop_accepting()` halts admitting new links while keeping active links alive so Core's
///   close frames flush during drain;
/// - `stop()` (or dropping the final [`ListenerHandle`] clone) detaches all remaining
///   [`DatagramIngress`] handles up front without blocking on shared ports carrying active
///   outbound circuits, drops the listener, and exits cleanly.
pub fn spawn_tracked_datagram_listener<L>(
    node: &Arc<Node>,
    listener: L,
    runtime: &Runtime,
    provisional_ttl: Duration,
) -> ListenerHandle
where
    L: confluence_core::channel::DatagramListener,
{
    spawn_tracked_datagram_listener_inner(
        node,
        listener,
        runtime,
        provisional_ttl,
        #[cfg(test)]
        None,
    )
}

fn spawn_tracked_datagram_listener_inner<L>(
    node: &Arc<Node>,
    listener: L,
    runtime: &Runtime,
    provisional_ttl: Duration,
    #[cfg(test)] tracked_count: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> ListenerHandle
where
    L: confluence_core::channel::DatagramListener,
{
    let stop_accepting = Arc::new(SignalFlag::new());
    let stop_all = Arc::new(SignalFlag::new());
    let stopped = Arc::new(SignalFlag::new());

    let weak_node: WeakNode = node.downgrade();
    let clock: Arc<dyn Clock> = Arc::clone(&runtime.clock);
    let task_stop_accepting = Arc::clone(&stop_accepting);
    let task_stop_all = Arc::clone(&stop_all);
    let task_stopped = Arc::clone(&stopped);

    runtime.spawner.spawn(Box::pin(async move {
        struct StopGuard(Arc<SignalFlag>);
        impl Drop for StopGuard {
            fn drop(&mut self) {
                self.0.trigger();
            }
        }
        let _stop_guard = StopGuard(task_stopped);

        struct Entry {
            _link_id: LinkId,
            ingress: DatagramIngress,
            created_at: MonotonicTime,
        }

        let mut tracked: Vec<Entry> = Vec::new();
        let sweep_interval =
            provisional_ttl.clamp(Duration::from_millis(1), Duration::from_millis(25));
        let mut next_sweep = clock.now().saturating_add(sweep_interval);

        let sweep_tracked = |tracked: &mut Vec<Entry>, now: MonotonicTime| {
            let mut idx = 0usize;
            while idx < tracked.len() {
                if is_ingress_closed(&tracked[idx].ingress) {
                    tracked.swap_remove(idx);
                    continue;
                }
                let status = tracked[idx].ingress.admission();
                let expired_provisional = matches!(
                    status,
                    DatagramAdmission::Idle | DatagramAdmission::Rejected
                ) && now.saturating_duration_since(tracked[idx].created_at)
                    >= provisional_ttl;

                if expired_provisional {
                    let entry = tracked.swap_remove(idx);
                    entry.ingress.detach();
                } else {
                    idx += 1;
                }
            }
            #[cfg(test)]
            if let Some(ref counter) = tracked_count {
                counter.store(tracked.len(), Ordering::Release);
            }
        };

        loop {
            if task_stop_all.is_triggered() || weak_node.upgrade().is_none() {
                break;
            }

            let now = clock.now();
            if now >= next_sweep {
                sweep_tracked(&mut tracked, now);
                next_sweep = now.saturating_add(sweep_interval);
            }

            if task_stop_accepting.is_triggered() {
                enum DrainEvent {
                    StopAll,
                    Sweep,
                }

                let evt = {
                    let mut stop_all_fut = pin!(task_stop_all.wait());
                    let mut sleep_fut = pin!(clock.sleep_until(next_sweep));
                    poll_fn(|cx| {
                        if stop_all_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(DrainEvent::StopAll);
                        }
                        if sleep_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(DrainEvent::Sweep);
                        }
                        Poll::Pending
                    })
                    .await
                };

                match evt {
                    DrainEvent::StopAll => break,
                    DrainEvent::Sweep => {
                        if weak_node.upgrade().is_none() {
                            break;
                        }
                        let sweep_now = clock.now();
                        sweep_tracked(&mut tracked, sweep_now);
                        next_sweep = sweep_now.saturating_add(sweep_interval);
                        continue;
                    }
                }
            }

            // Race accept_link against stop_accepting, stop_all, and periodic janitor sweep.
            enum Event<Lk> {
                StopAccept,
                StopAll,
                Sweep,
                Accepted(Result<Lk, CoreError>),
            }

            let evt = {
                let mut accept_fut = pin!(listener.accept_link());
                let mut stop_acc_fut = pin!(task_stop_accepting.wait());
                let mut stop_all_fut = pin!(task_stop_all.wait());
                let mut sleep_fut = pin!(clock.sleep_until(next_sweep));
                poll_fn(|cx| {
                    if stop_all_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Event::StopAll);
                    }
                    if stop_acc_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Event::StopAccept);
                    }
                    if let Poll::Ready(res) = accept_fut.as_mut().poll(cx) {
                        return Poll::Ready(Event::Accepted(res));
                    }
                    if sleep_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Event::Sweep);
                    }
                    Poll::Pending
                })
                .await
            };

            match evt {
                Event::StopAll => break,
                Event::StopAccept => continue,
                Event::Accepted(Ok(link)) => {
                    let link_id = link.link_id();
                    let Some(node) = weak_node.upgrade() else {
                        break;
                    };
                    if let Ok(ingress) = node.attach_datagram(link) {
                        tracked.push(Entry {
                            _link_id: link_id,
                            ingress,
                            created_at: clock.now(),
                        });
                        #[cfg(test)]
                        if let Some(ref counter) = tracked_count {
                            counter.store(tracked.len(), Ordering::Release);
                        }
                    }
                }
                Event::Accepted(Err(_)) => {
                    break;
                }
                Event::Sweep => {
                    if weak_node.upgrade().is_none() {
                        break;
                    }
                    let sweep_now = clock.now();
                    sweep_tracked(&mut tracked, sweep_now);
                    next_sweep = sweep_now.saturating_add(sweep_interval);
                }
            }
        }

        // Detach all remaining inbound attachments up front without blocking on `closed().await`,
        // because shared `DatagramPort`s with active outbound circuits remain alive until those
        // outbound sessions close.
        for entry in tracked {
            entry.ingress.detach();
        }
        #[cfg(test)]
        if let Some(ref counter) = tracked_count {
            counter.store(0, Ordering::Release);
        }
        drop(listener);
    }));

    let sa = Arc::clone(&stop_accepting);
    let sall = Arc::clone(&stop_all);
    let sall2 = Arc::clone(&stop_all);
    let sa2 = Arc::clone(&stop_accepting);
    let st = Arc::clone(&stopped);

    ListenerHandle::from_callbacks(
        move || sa.trigger(),
        move || {
            sa2.trigger();
            sall.trigger();
        },
        move || {
            let st = Arc::clone(&st);
            Box::pin(async move {
                st.wait().await;
            })
        },
        move || sall2.is_triggered(),
    )
}

// ===========================================================================
// 2. Open Object-Safe Carrier & Listener Registry
// ===========================================================================

/// Object-safe erasure trait for Confluence Core's RPITIT [`StreamCarrier`].
pub trait DynStreamCarrier: Send + Sync + 'static {
    /// Returns channel capabilities for streams opened by this carrier.
    fn caps(&self) -> ChannelCaps;

    /// Dials an outbound stream to `locator`, returning a type-erased [`BoxedStream`].
    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}

impl<C: StreamCarrier> DynStreamCarrier for C {
    fn caps(&self) -> ChannelCaps {
        StreamCarrier::caps(self)
    }

    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let stream = StreamCarrier::dial_stream(self, locator).await?;
            Ok(BoxedStream::from_stream(stream))
        })
    }
}

/// Cloneable zero-privilege Seam 1 [`StreamCarrier`] wrapper around `Arc<dyn DynStreamCarrier>`.
///
/// Implements [`StreamCarrier<Stream = BoxedStream>`] directly so `EdgeRegistry` can construct
/// [`confluence_core::StaticTransit<SharedStreamCarrier>`] and
/// [`confluence_core::DynamicTransit<SharedStreamCarrier>`] from named carriers in
/// [`CarrierFactoryRegistry`].
#[derive(Clone)]
pub struct SharedStreamCarrier(pub Arc<dyn DynStreamCarrier>);

impl SharedStreamCarrier {
    /// Wraps any concrete [`StreamCarrier`] inside a [`SharedStreamCarrier`].
    #[must_use]
    pub fn new<C: StreamCarrier>(carrier: C) -> Self {
        Self(Arc::new(carrier))
    }

    /// Wraps an already-erased `Arc<dyn DynStreamCarrier>`.
    #[must_use]
    pub fn from_arc(carrier: Arc<dyn DynStreamCarrier>) -> Self {
        Self(carrier)
    }

    /// Returns the inner trait object handle.
    #[must_use]
    pub fn inner(&self) -> &Arc<dyn DynStreamCarrier> {
        &self.0
    }
}

impl fmt::Debug for SharedStreamCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamCarrier")
            .field("caps", &self.0.caps())
            .finish()
    }
}

impl StreamCarrier for SharedStreamCarrier {
    type Stream = BoxedStream;

    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }

    fn dial_stream<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Stream, CoreError>> + Send + 'a {
        self.0.dial_stream(locator)
    }
}

/// Object-safe erasure trait for Confluence Core's RPITIT [`DatagramCarrier`].
pub trait DynDatagramCarrier: Send + Sync + 'static {
    /// Returns channel capabilities for links opened by this carrier.
    fn caps(&self) -> ChannelCaps;

    /// Opens or retrieves a shared outbound datagram link to `locator`.
    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
}

impl<C: DatagramCarrier> DynDatagramCarrier for C {
    fn caps(&self) -> ChannelCaps {
        DatagramCarrier::caps(self)
    }

    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let link = DatagramCarrier::open_link(self, locator).await?;
            Ok(Arc::new(link) as Arc<dyn DatagramLink>)
        })
    }
}

/// Cloneable zero-privilege Seam 1 [`DatagramCarrier`] wrapper around `Arc<dyn DynDatagramCarrier>`.
///
/// Implements [`DatagramCarrier<Link = Arc<dyn DatagramLink>>`] directly so `EdgeRegistry` can
/// construct [`confluence_core::StaticTransit<SharedDatagramCarrier>`] and
/// [`confluence_core::DynamicTransit<SharedDatagramCarrier>`] from named carriers in
/// [`CarrierFactoryRegistry`].
#[derive(Clone)]
pub struct SharedDatagramCarrier(pub Arc<dyn DynDatagramCarrier>);

impl SharedDatagramCarrier {
    /// Wraps any concrete [`DatagramCarrier`] inside a [`SharedDatagramCarrier`].
    #[must_use]
    pub fn new<C: DatagramCarrier>(carrier: C) -> Self {
        Self(Arc::new(carrier))
    }

    /// Wraps an already-erased `Arc<dyn DynDatagramCarrier>`.
    #[must_use]
    pub fn from_arc(carrier: Arc<dyn DynDatagramCarrier>) -> Self {
        Self(carrier)
    }

    /// Returns the inner trait object handle.
    #[must_use]
    pub fn inner(&self) -> &Arc<dyn DynDatagramCarrier> {
        &self.0
    }
}

impl fmt::Debug for SharedDatagramCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramCarrier")
            .field("caps", &self.0.caps())
            .finish()
    }
}

impl DatagramCarrier for SharedDatagramCarrier {
    type Link = Arc<dyn DatagramLink>;

    fn caps(&self) -> ChannelCaps {
        self.0.caps()
    }

    fn open_link<'a>(
        &'a self,
        locator: &'a [u8],
    ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a {
        self.0.open_link(locator)
    }
}

struct ListenerInner {
    stop_accepting_fn: Box<dyn Fn() + Send + Sync>,
    stop_fn: Box<dyn Fn() + Send + Sync>,
    wait_stopped_fn: Box<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>,
    is_stopped_fn: Box<dyn Fn() -> bool + Send + Sync>,
    stop_invoked: AtomicBool,
}

impl Drop for ListenerInner {
    fn drop(&mut self) {
        if !self.stop_invoked.swap(true, Ordering::AcqRel) {
            (self.stop_fn)();
        }
    }
}

/// Stoppable handle for a running Stream or Datagram listener loop.
///
/// Separates [`Self::stop_accepting`] (keeping active UDP RX/TX pumps and links alive while
/// `Node::begin_shutdown_all()` flushes `ST_FIN`/`DG_CLOSE` frames) from [`Self::stop`] (hard
/// stop after drain or deadline).
///
/// Dropping the final clone of a [`ListenerHandle`] automatically invokes [`Self::stop`] if it has
/// not already been called, preventing leaked background listener tasks and file descriptors.
#[derive(Clone)]
pub struct ListenerHandle {
    inner: Arc<ListenerInner>,
}

impl ListenerHandle {
    /// Builds a [`ListenerHandle`] from explicit lifecycle callbacks.
    #[must_use]
    pub fn from_callbacks<SA, ST, WS, IS>(
        stop_accepting: SA,
        stop: ST,
        wait_stopped: WS,
        is_stopped: IS,
    ) -> Self
    where
        SA: Fn() + Send + Sync + 'static,
        ST: Fn() + Send + Sync + 'static,
        WS: Fn() -> BoxFuture<'static, ()> + Send + Sync + 'static,
        IS: Fn() -> bool + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(ListenerInner {
                stop_accepting_fn: Box::new(stop_accepting),
                stop_fn: Box::new(stop),
                wait_stopped_fn: Box::new(wait_stopped),
                is_stopped_fn: Box::new(is_stopped),
                stop_invoked: AtomicBool::new(false),
            }),
        }
    }

    /// Wraps a `confluence-std-net` [`confluence_std_net::UdpServeHandle`] + [`confluence_std_net::UdpSocketMux`] so [`Self::stop_accepting`]
    /// keeps the UDP RX/TX pump alive during graceful drain before [`Self::stop`] shuts down the mux.
    #[cfg(feature = "net")]
    #[must_use]
    pub fn from_udp_mux(
        mux: confluence_std_net::UdpSocketMux,
        serve: confluence_std_net::UdpServeHandle,
    ) -> Self {
        let serve_acc = serve.clone();
        let serve_stop = serve.clone();
        let mux_stop = mux.clone();
        let serve_wait = serve.clone();
        let mux_wait = mux;
        let stopped_flag = Arc::new(AtomicBool::new(false));
        let flag_stop = Arc::clone(&stopped_flag);
        let flag_query = Arc::clone(&stopped_flag);

        Self::from_callbacks(
            move || serve_acc.stop_accepting(),
            move || {
                flag_stop.store(true, Ordering::Release);
                serve_stop.stop();
                mux_stop.shutdown();
            },
            move || {
                let s = serve_wait.clone();
                let m = mux_wait.clone();
                Box::pin(async move {
                    s.wait_stopped().await;
                    m.wait_stopped().await;
                })
            },
            move || flag_query.load(Ordering::Acquire),
        )
    }

    /// Stops accepting new connections/peers while preserving active data pumps for drain.
    pub fn stop_accepting(&self) {
        (self.inner.stop_accepting_fn)();
    }

    /// Hard-stops the listener and any underlying socket pump.
    pub fn stop(&self) {
        self.inner.stop_invoked.store(true, Ordering::Release);
        (self.inner.stop_fn)();
    }

    /// Waits until the listener loop has completely exited.
    pub async fn wait_stopped(&self) {
        (self.inner.wait_stopped_fn)().await;
    }

    /// Returns `true` once [`Self::stop`] has been requested.
    #[must_use]
    pub fn is_stop_requested(&self) -> bool {
        (self.inner.is_stopped_fn)()
    }
}

impl fmt::Debug for ListenerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerHandle")
            .field("stop_requested", &self.is_stop_requested())
            .finish()
    }
}

/// Open factory constructing a named [`SharedStreamCarrier`] at startup time.
pub trait StreamCarrierFactory: Send + Sync + 'static {
    /// Builds the outbound Stream carrier.
    fn build(&self, runtime: &Runtime) -> Result<SharedStreamCarrier, HostError>;
}

impl<F> StreamCarrierFactory for F
where
    F: Fn(&Runtime) -> Result<SharedStreamCarrier, HostError> + Send + Sync + 'static,
{
    fn build(&self, runtime: &Runtime) -> Result<SharedStreamCarrier, HostError> {
        self(runtime)
    }
}

/// Open factory constructing a named [`SharedDatagramCarrier`] at startup time.
pub trait DatagramCarrierFactory: Send + Sync + 'static {
    /// Builds the outbound Datagram carrier.
    fn build(&self, runtime: &Runtime) -> Result<SharedDatagramCarrier, HostError>;
}

impl<F> DatagramCarrierFactory for F
where
    F: Fn(&Runtime) -> Result<SharedDatagramCarrier, HostError> + Send + Sync + 'static,
{
    fn build(&self, runtime: &Runtime) -> Result<SharedDatagramCarrier, HostError> {
        self(runtime)
    }
}

/// Open factory starting an inbound Stream listener on `node` and returning a [`ListenerHandle`].
pub trait StreamListenerStarter: Send + Sync + 'static {
    /// Starts the inbound Stream listener, returning a stoppable handle.
    fn start(
        &self,
        node: Arc<Node>,
        demux: Arc<IngressDemuxRegistry>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<ListenerHandle, HostError>>;
}

impl<F, Fut> StreamListenerStarter for F
where
    F: Fn(Arc<Node>, Arc<IngressDemuxRegistry>, Runtime) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<ListenerHandle, HostError>> + Send + 'static,
{
    fn start(
        &self,
        node: Arc<Node>,
        demux: Arc<IngressDemuxRegistry>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<ListenerHandle, HostError>> {
        Box::pin(self(node, demux, runtime))
    }
}

/// Open factory starting an inbound Datagram listener on `node` and returning a [`ListenerHandle`].
pub trait DatagramListenerStarter: Send + Sync + 'static {
    /// Starts the inbound Datagram listener, returning a stoppable handle.
    fn start(
        &self,
        node: Arc<Node>,
        demux: Arc<IngressDemuxRegistry>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<ListenerHandle, HostError>>;
}

impl<F, Fut> DatagramListenerStarter for F
where
    F: Fn(Arc<Node>, Arc<IngressDemuxRegistry>, Runtime) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<ListenerHandle, HostError>> + Send + 'static,
{
    fn start(
        &self,
        node: Arc<Node>,
        demux: Arc<IngressDemuxRegistry>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<ListenerHandle, HostError>> {
        Box::pin(self(node, demux, runtime))
    }
}

/// Open registry of named Stream/Datagram carrier factories and listener starters.
#[derive(Default)]
pub struct CarrierFactoryRegistry {
    stream_carriers: RwLock<BTreeMap<String, Arc<dyn StreamCarrierFactory>>>,
    datagram_carriers: RwLock<BTreeMap<String, Arc<dyn DatagramCarrierFactory>>>,
    stream_listeners: RwLock<BTreeMap<String, Arc<dyn StreamListenerStarter>>>,
    datagram_listeners: RwLock<BTreeMap<String, Arc<dyn DatagramListenerStarter>>>,
}

impl fmt::Debug for CarrierFactoryRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierFactoryRegistry")
            .field("stream_carriers", &self.stream_carriers.read().len())
            .field("datagram_carriers", &self.datagram_carriers.read().len())
            .field("stream_listeners", &self.stream_listeners.read().len())
            .field("datagram_listeners", &self.datagram_listeners.read().len())
            .finish()
    }
}

impl CarrierFactoryRegistry {
    /// Creates an empty [`CarrierFactoryRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a concrete [`StreamCarrier`] instance directly under `name`.
    pub fn register_stream_carrier<C: StreamCarrier>(
        &self,
        name: impl Into<String>,
        carrier: C,
    ) -> Result<(), HostError> {
        let shared = SharedStreamCarrier::new(carrier);
        self.register_stream_carrier_factory(name, move |_rt: &Runtime| Ok(shared.clone()))
    }

    /// Registers a closure [`StreamCarrierFactory`] under `name`.
    pub fn register_stream_carrier_factory<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&Runtime) -> Result<SharedStreamCarrier, HostError> + Send + Sync + 'static,
    {
        self.register_stream_carrier_impl(name, factory)
    }

    /// Registers an explicit [`StreamCarrierFactory`] trait implementation under `name`.
    pub fn register_stream_carrier_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: StreamCarrierFactory,
    {
        let name = validate_registry_key("stream_carrier", name.into())?;
        let mut map = self.stream_carriers.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "stream_carrier",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a concrete [`DatagramCarrier`] instance directly under `name`.
    pub fn register_datagram_carrier<C: DatagramCarrier>(
        &self,
        name: impl Into<String>,
        carrier: C,
    ) -> Result<(), HostError> {
        let shared = SharedDatagramCarrier::new(carrier);
        self.register_datagram_carrier_factory(name, move |_rt: &Runtime| Ok(shared.clone()))
    }

    /// Registers a closure [`DatagramCarrierFactory`] under `name`.
    pub fn register_datagram_carrier_factory<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&Runtime) -> Result<SharedDatagramCarrier, HostError> + Send + Sync + 'static,
    {
        self.register_datagram_carrier_impl(name, factory)
    }

    /// Registers an explicit [`DatagramCarrierFactory`] trait implementation under `name`.
    pub fn register_datagram_carrier_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: DatagramCarrierFactory,
    {
        let name = validate_registry_key("datagram_carrier", name.into())?;
        let mut map = self.datagram_carriers.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "datagram_carrier",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`StreamListenerStarter`] under `name`.
    pub fn register_stream_listener<F, Fut>(
        &self,
        name: impl Into<String>,
        starter: F,
    ) -> Result<(), HostError>
    where
        F: Fn(Arc<Node>, Arc<IngressDemuxRegistry>, Runtime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ListenerHandle, HostError>> + Send + 'static,
    {
        self.register_stream_listener_impl(name, starter)
    }

    /// Registers an explicit [`StreamListenerStarter`] trait implementation under `name`.
    pub fn register_stream_listener_impl<S>(
        &self,
        name: impl Into<String>,
        starter: S,
    ) -> Result<(), HostError>
    where
        S: StreamListenerStarter,
    {
        let name = validate_registry_key("stream_listener", name.into())?;
        let mut map = self.stream_listeners.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "stream_listener",
                name,
            });
        }
        map.insert(name, Arc::new(starter));
        Ok(())
    }

    /// Registers a closure [`DatagramListenerStarter`] under `name`.
    pub fn register_datagram_listener<F, Fut>(
        &self,
        name: impl Into<String>,
        starter: F,
    ) -> Result<(), HostError>
    where
        F: Fn(Arc<Node>, Arc<IngressDemuxRegistry>, Runtime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ListenerHandle, HostError>> + Send + 'static,
    {
        self.register_datagram_listener_impl(name, starter)
    }

    /// Registers an explicit [`DatagramListenerStarter`] trait implementation under `name`.
    pub fn register_datagram_listener_impl<S>(
        &self,
        name: impl Into<String>,
        starter: S,
    ) -> Result<(), HostError>
    where
        S: DatagramListenerStarter,
    {
        let name = validate_registry_key("datagram_listener", name.into())?;
        let mut map = self.datagram_listeners.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "datagram_listener",
                name,
            });
        }
        map.insert(name, Arc::new(starter));
        Ok(())
    }

    /// Returns `true` if a Stream carrier factory is registered under `name`.
    #[must_use]
    pub fn has_stream_carrier(&self, name: &str) -> bool {
        self.stream_carriers.read().contains_key(name)
    }

    /// Returns `true` if a Datagram carrier factory is registered under `name`.
    #[must_use]
    pub fn has_datagram_carrier(&self, name: &str) -> bool {
        self.datagram_carriers.read().contains_key(name)
    }

    /// Returns `true` if a Stream listener starter is registered under `name`.
    #[must_use]
    pub fn has_stream_listener(&self, name: &str) -> bool {
        self.stream_listeners.read().contains_key(name)
    }

    /// Returns `true` if a Datagram listener starter is registered under `name`.
    #[must_use]
    pub fn has_datagram_listener(&self, name: &str) -> bool {
        self.datagram_listeners.read().contains_key(name)
    }

    /// Looks up a registered Stream carrier factory.
    #[must_use]
    pub fn stream_carrier_factory(&self, name: &str) -> Option<Arc<dyn StreamCarrierFactory>> {
        self.stream_carriers.read().get(name).cloned()
    }

    /// Looks up a registered Datagram carrier factory.
    #[must_use]
    pub fn datagram_carrier_factory(&self, name: &str) -> Option<Arc<dyn DatagramCarrierFactory>> {
        self.datagram_carriers.read().get(name).cloned()
    }

    /// Looks up a registered Stream listener starter.
    #[must_use]
    pub fn stream_listener(&self, name: &str) -> Option<Arc<dyn StreamListenerStarter>> {
        self.stream_listeners.read().get(name).cloned()
    }

    /// Looks up a registered Datagram listener starter.
    #[must_use]
    pub fn datagram_listener(&self, name: &str) -> Option<Arc<dyn DatagramListenerStarter>> {
        self.datagram_listeners.read().get(name).cloned()
    }
}

// ===========================================================================
// 3. Open Plugin Registry (Policy, Credentials, PathSource, Revocations)
// ===========================================================================

/// Per-scope context passed to every [`PluginRegistry`] factory during host startup.
///
/// Exposes `(PublicKey, ScopeKid, Runtime)` so per-scope authorizers and QoS shapers bind the
/// exact verifier `ScopeKid` and Core `Clock` cleanly at build time.
pub struct ScopeBuildContext {
    /// Logical scope alias in the host plan.
    pub scope_name: String,
    /// Scope's 32-byte X25519 public key.
    pub public_key: PublicKey,
    /// Scope's unlinkable 8-byte `ScopeKid`.
    pub scope_kid: ScopeKid,
    /// Shared host [`Runtime`] (`Arc::ptr_eq` clock identity preserved across Node & Scopes).
    pub runtime: Runtime,
}

/// Open factory producing a per-scope [`Authorizer`].
pub trait AuthorizerFactory: Send + Sync + 'static {
    /// Constructs an [`Authorizer`] bound to `ctx`.
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn Authorizer>, HostError>;
}

impl<F> AuthorizerFactory for F
where
    F: Fn(&ScopeBuildContext) -> Result<Arc<dyn Authorizer>, HostError> + Send + Sync + 'static,
{
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn Authorizer>, HostError> {
        self(ctx)
    }
}

/// Open factory producing a per-scope [`CredentialProvider`].
pub trait CredentialProviderFactory: Send + Sync + 'static {
    /// Constructs a [`CredentialProvider`] bound to `ctx`.
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn CredentialProvider>, HostError>;
}

impl<F> CredentialProviderFactory for F
where
    F: Fn(&ScopeBuildContext) -> Result<Arc<dyn CredentialProvider>, HostError>
        + Send
        + Sync
        + 'static,
{
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn CredentialProvider>, HostError> {
        self(ctx)
    }
}

/// Open factory producing a per-scope [`PathSource`].
pub trait PathSourceFactory: Send + Sync + 'static {
    /// Constructs a [`PathSource`] bound to `ctx`.
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn PathSource>, HostError>;
}

impl<F> PathSourceFactory for F
where
    F: Fn(&ScopeBuildContext) -> Result<Arc<dyn PathSource>, HostError> + Send + Sync + 'static,
{
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Arc<dyn PathSource>, HostError> {
        self(ctx)
    }
}

/// Open factory producing post-build [`RevocationReceiver`] streams wired via
/// [`ScopeInstance::add_revocation_stream`].
pub trait RevocationStreamFactory: Send + Sync + 'static {
    /// Constructs one or more [`RevocationReceiver`] streams for `ctx`.
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Vec<RevocationReceiver>, HostError>;
}

impl<F> RevocationStreamFactory for F
where
    F: Fn(&ScopeBuildContext) -> Result<Vec<RevocationReceiver>, HostError> + Send + Sync + 'static,
{
    fn build(&self, ctx: &ScopeBuildContext) -> Result<Vec<RevocationReceiver>, HostError> {
        self(ctx)
    }
}

/// Open registry of named Seam 2 and Seam 3 plugin factories.
#[derive(Default)]
pub struct PluginRegistry {
    authorizers: RwLock<BTreeMap<String, Arc<dyn AuthorizerFactory>>>,
    credentials: RwLock<BTreeMap<String, Arc<dyn CredentialProviderFactory>>>,
    path_sources: RwLock<BTreeMap<String, Arc<dyn PathSourceFactory>>>,
    revocations: RwLock<BTreeMap<String, Arc<dyn RevocationStreamFactory>>>,
}

impl fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("authorizers", &self.authorizers.read().len())
            .field("credentials", &self.credentials.read().len())
            .field("path_sources", &self.path_sources.read().len())
            .field("revocations", &self.revocations.read().len())
            .finish()
    }
}

impl PluginRegistry {
    /// Creates an empty [`PluginRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a closure [`AuthorizerFactory`] under `name`.
    pub fn register_authorizer<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&ScopeBuildContext) -> Result<Arc<dyn Authorizer>, HostError> + Send + Sync + 'static,
    {
        self.register_authorizer_impl(name, factory)
    }

    /// Registers an explicit [`AuthorizerFactory`] trait implementation under `name`.
    pub fn register_authorizer_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: AuthorizerFactory,
    {
        let name = validate_registry_key("authorizer", name.into())?;
        let mut map = self.authorizers.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "authorizer",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`CredentialProviderFactory`] under `name`.
    pub fn register_credentials<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&ScopeBuildContext) -> Result<Arc<dyn CredentialProvider>, HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_credentials_impl(name, factory)
    }

    /// Registers an explicit [`CredentialProviderFactory`] trait implementation under `name`.
    pub fn register_credentials_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: CredentialProviderFactory,
    {
        let name = validate_registry_key("credential_provider", name.into())?;
        let mut map = self.credentials.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "credential_provider",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`PathSourceFactory`] under `name`.
    pub fn register_path_source<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&ScopeBuildContext) -> Result<Arc<dyn PathSource>, HostError> + Send + Sync + 'static,
    {
        self.register_path_source_impl(name, factory)
    }

    /// Registers an explicit [`PathSourceFactory`] trait implementation under `name`.
    pub fn register_path_source_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: PathSourceFactory,
    {
        let name = validate_registry_key("path_source", name.into())?;
        let mut map = self.path_sources.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "path_source",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`RevocationStreamFactory`] under `name`.
    pub fn register_revocation_stream<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&ScopeBuildContext) -> Result<Vec<RevocationReceiver>, HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_revocation_stream_impl(name, factory)
    }

    /// Registers an explicit [`RevocationStreamFactory`] trait implementation under `name`.
    pub fn register_revocation_stream_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: RevocationStreamFactory,
    {
        let name = validate_registry_key("revocation_stream", name.into())?;
        let mut map = self.revocations.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "revocation_stream",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Returns `true` if an authorizer factory is registered under `name`.
    #[must_use]
    pub fn has_authorizer(&self, name: &str) -> bool {
        self.authorizers.read().contains_key(name)
    }

    /// Returns `true` if a credential provider factory is registered under `name`.
    #[must_use]
    pub fn has_credentials(&self, name: &str) -> bool {
        self.credentials.read().contains_key(name)
    }

    /// Returns `true` if a path source factory is registered under `name`.
    #[must_use]
    pub fn has_path_source(&self, name: &str) -> bool {
        self.path_sources.read().contains_key(name)
    }

    /// Returns `true` if a revocation stream factory is registered under `name`.
    #[must_use]
    pub fn has_revocation_stream(&self, name: &str) -> bool {
        self.revocations.read().contains_key(name)
    }

    /// Looks up a registered authorizer factory.
    #[must_use]
    pub fn authorizer(&self, name: &str) -> Option<Arc<dyn AuthorizerFactory>> {
        self.authorizers.read().get(name).cloned()
    }

    /// Looks up a registered credential provider factory.
    #[must_use]
    pub fn credentials(&self, name: &str) -> Option<Arc<dyn CredentialProviderFactory>> {
        self.credentials.read().get(name).cloned()
    }

    /// Looks up a registered path source factory.
    #[must_use]
    pub fn path_source(&self, name: &str) -> Option<Arc<dyn PathSourceFactory>> {
        self.path_sources.read().get(name).cloned()
    }

    /// Looks up a registered revocation stream factory.
    #[must_use]
    pub fn revocation_stream(&self, name: &str) -> Option<Arc<dyn RevocationStreamFactory>> {
        self.revocations.read().get(name).cloned()
    }
}

// ===========================================================================
// 4. Open Edge Registry & Weak-Safe Publication Inventory
// ===========================================================================

/// Context passed to [`EdgeRegistry`] factories when constructing endpoints, transits, or
/// forwarders for a mounted [`ScopeInstance`].
///
/// Holds [`WeakScope`] and [`WeakNode`] alongside the scope's resolved named carriers so callbacks
/// never create `Arc` reference cycles back to `Node` or `ScopeInstance`.
pub struct EdgeBuildContext {
    /// Logical alias of the owning scope.
    pub scope_name: String,
    /// Weak reference to the owning [`ScopeInstance`] (prevents `Arc` cycles).
    pub scope: WeakScope,
    /// Weak reference to the parent [`Node`] (prevents `Arc` cycles).
    pub node: WeakNode,
    /// Shared host [`Runtime`].
    pub runtime: Runtime,
    /// Stream carriers materialized for this scope (keyed by scope-local carrier name).
    pub stream_carriers: BTreeMap<String, SharedStreamCarrier>,
    /// Datagram carriers materialized for this scope (keyed by scope-local carrier name).
    pub datagram_carriers: BTreeMap<String, SharedDatagramCarrier>,
}

impl EdgeBuildContext {
    /// Looks up a materialized [`SharedStreamCarrier`] by scope-local carrier name.
    #[must_use]
    pub fn stream_carrier(&self, name: &str) -> Option<&SharedStreamCarrier> {
        self.stream_carriers.get(name)
    }

    /// Looks up a materialized [`SharedDatagramCarrier`] by scope-local carrier name.
    #[must_use]
    pub fn datagram_carrier(&self, name: &str) -> Option<&SharedDatagramCarrier> {
        self.datagram_carriers.get(name)
    }
}

/// Open factory producing a Seam 4 [`StreamEndpointHandler`].
pub trait StreamEndpointFactory: Send + Sync + 'static {
    /// Builds the Stream endpoint handler.
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn StreamEndpointHandler>, HostError>;
}

impl<F> StreamEndpointFactory for F
where
    F: Fn(&EdgeBuildContext) -> Result<Arc<dyn StreamEndpointHandler>, HostError>
        + Send
        + Sync
        + 'static,
{
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn StreamEndpointHandler>, HostError> {
        self(ctx)
    }
}

/// Open factory producing a Seam 4 [`DatagramEndpointHandler`] + `min_mtu`.
pub trait DatagramEndpointFactory: Send + Sync + 'static {
    /// Builds `(min_mtu, handler)` for a Datagram endpoint.
    fn build(
        &self,
        ctx: &EdgeBuildContext,
    ) -> Result<(u16, Arc<dyn DatagramEndpointHandler>), HostError>;
}

impl<F> DatagramEndpointFactory for F
where
    F: Fn(&EdgeBuildContext) -> Result<(u16, Arc<dyn DatagramEndpointHandler>), HostError>
        + Send
        + Sync
        + 'static,
{
    fn build(
        &self,
        ctx: &EdgeBuildContext,
    ) -> Result<(u16, Arc<dyn DatagramEndpointHandler>), HostError> {
        self(ctx)
    }
}

/// Open factory producing a Seam 4 [`StreamTransitHandler`].
pub trait StreamTransitFactory: Send + Sync + 'static {
    /// Builds the Stream transit handler.
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn StreamTransitHandler>, HostError>;
}

impl<F> StreamTransitFactory for F
where
    F: Fn(&EdgeBuildContext) -> Result<Arc<dyn StreamTransitHandler>, HostError>
        + Send
        + Sync
        + 'static,
{
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn StreamTransitHandler>, HostError> {
        self(ctx)
    }
}

/// Open factory producing a Seam 4 [`DatagramTransitHandler`].
pub trait DatagramTransitFactory: Send + Sync + 'static {
    /// Builds the Datagram transit handler.
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn DatagramTransitHandler>, HostError>;
}

impl<F> DatagramTransitFactory for F
where
    F: Fn(&EdgeBuildContext) -> Result<Arc<dyn DatagramTransitHandler>, HostError>
        + Send
        + Sync
        + 'static,
{
    fn build(&self, ctx: &EdgeBuildContext) -> Result<Arc<dyn DatagramTransitHandler>, HostError> {
        self(ctx)
    }
}

/// Stoppable handle for a managed originator forwarder or edge listener task.
#[derive(Clone)]
pub struct OriginForwardHandle {
    name: String,
    scope_name: String,
    shutdown_fn: Arc<dyn Fn() + Send + Sync>,
    wait_drained_fn: Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>,
    is_drained_fn: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl OriginForwardHandle {
    /// Constructs an [`OriginForwardHandle`] from explicit lifecycle callbacks.
    #[must_use]
    pub fn from_callbacks<SH, WD, ID>(
        name: impl Into<String>,
        scope_name: impl Into<String>,
        shutdown: SH,
        wait_drained: WD,
        is_drained: ID,
    ) -> Self
    where
        SH: Fn() + Send + Sync + 'static,
        WD: Fn() -> BoxFuture<'static, ()> + Send + Sync + 'static,
        ID: Fn() -> bool + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            scope_name: scope_name.into(),
            shutdown_fn: Arc::new(shutdown),
            wait_drained_fn: Arc::new(wait_drained),
            is_drained_fn: Arc::new(is_drained),
        }
    }

    /// Wraps a `confluence-std-edge` [`confluence_std_edge::BoundForward`] directly as an [`OriginForwardHandle`].
    #[cfg(feature = "edge")]
    #[must_use]
    pub fn from_bound_forward(
        name: impl Into<String>,
        scope_name: impl Into<String>,
        bound: confluence_std_edge::BoundForward,
    ) -> Self {
        let bound = Arc::new(bound);
        let b_shut = Arc::clone(&bound);
        let b_wait = Arc::clone(&bound);
        let b_drained = Arc::clone(&bound);
        Self {
            name: name.into(),
            scope_name: scope_name.into(),
            shutdown_fn: Arc::new(move || {
                b_shut.shutdown();
            }),
            wait_drained_fn: Arc::new(move || {
                let b = Arc::clone(&b_wait);
                Box::pin(async move {
                    b.wait_drained().await;
                })
            }),
            is_drained_fn: Arc::new(move || b_drained.is_drained()),
        }
    }

    /// Logical forwarder name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Owning scope alias.
    #[must_use]
    pub fn scope_name(&self) -> &str {
        &self.scope_name
    }

    /// Signals the forwarder to stop accepting new flows and drain active flows.
    pub fn shutdown(&self) {
        (self.shutdown_fn)();
    }

    /// Awaits forwarder drain completion.
    pub async fn wait_drained(&self) {
        (self.wait_drained_fn)().await;
    }

    /// Returns `true` if the forwarder reports drained state.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        (self.is_drained_fn)()
    }
}

impl fmt::Debug for OriginForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginForwardHandle")
            .field("name", &self.name)
            .field("scope_name", &self.scope_name)
            .field("drained", &self.is_drained())
            .finish()
    }
}

/// Open factory starting a managed originator forwarder against a mounted scope.
pub trait OriginForwardStarter: Send + Sync + 'static {
    /// Starts the forwarder, returning a stoppable [`OriginForwardHandle`].
    ///
    /// Receives `scope` only for startup binding; implementations MUST downgrade to [`WeakScope`]
    /// if storing a handle inside long-lived callbacks.
    fn start(
        &self,
        name: &str,
        scope_name: &str,
        scope: Arc<ScopeInstance>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<OriginForwardHandle, HostError>>;
}

impl<F, Fut> OriginForwardStarter for F
where
    F: Fn(&str, &str, Arc<ScopeInstance>, Runtime) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<OriginForwardHandle, HostError>> + Send + 'static,
{
    fn start(
        &self,
        name: &str,
        scope_name: &str,
        scope: Arc<ScopeInstance>,
        runtime: Runtime,
    ) -> BoxFuture<'static, Result<OriginForwardHandle, HostError>> {
        Box::pin(self(name, scope_name, scope, runtime))
    }
}

/// Open registry of named Seam 4 endpoint, transit, and originator-forwarder factories.
#[derive(Default)]
pub struct EdgeRegistry {
    stream_endpoints: RwLock<BTreeMap<String, Arc<dyn StreamEndpointFactory>>>,
    datagram_endpoints: RwLock<BTreeMap<String, Arc<dyn DatagramEndpointFactory>>>,
    stream_transits: RwLock<BTreeMap<String, Arc<dyn StreamTransitFactory>>>,
    datagram_transits: RwLock<BTreeMap<String, Arc<dyn DatagramTransitFactory>>>,
    forwards: RwLock<BTreeMap<String, Arc<dyn OriginForwardStarter>>>,
}

impl fmt::Debug for EdgeRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeRegistry")
            .field("stream_endpoints", &self.stream_endpoints.read().len())
            .field("datagram_endpoints", &self.datagram_endpoints.read().len())
            .field("stream_transits", &self.stream_transits.read().len())
            .field("datagram_transits", &self.datagram_transits.read().len())
            .field("forwards", &self.forwards.read().len())
            .finish()
    }
}

impl EdgeRegistry {
    /// Creates an empty [`EdgeRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a closure [`StreamEndpointFactory`] under `name`.
    pub fn register_stream_endpoint<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&EdgeBuildContext) -> Result<Arc<dyn StreamEndpointHandler>, HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_stream_endpoint_impl(name, factory)
    }

    /// Registers an explicit [`StreamEndpointFactory`] trait implementation under `name`.
    pub fn register_stream_endpoint_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: StreamEndpointFactory,
    {
        let name = validate_registry_key("stream_endpoint_factory", name.into())?;
        let mut map = self.stream_endpoints.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "stream_endpoint_factory",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`DatagramEndpointFactory`] under `name`.
    pub fn register_datagram_endpoint<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&EdgeBuildContext) -> Result<(u16, Arc<dyn DatagramEndpointHandler>), HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_datagram_endpoint_impl(name, factory)
    }

    /// Registers an explicit [`DatagramEndpointFactory`] trait implementation under `name`.
    pub fn register_datagram_endpoint_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: DatagramEndpointFactory,
    {
        let name = validate_registry_key("datagram_endpoint_factory", name.into())?;
        let mut map = self.datagram_endpoints.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "datagram_endpoint_factory",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`StreamTransitFactory`] under `name`.
    pub fn register_stream_transit<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&EdgeBuildContext) -> Result<Arc<dyn StreamTransitHandler>, HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_stream_transit_impl(name, factory)
    }

    /// Registers an explicit [`StreamTransitFactory`] trait implementation under `name`.
    pub fn register_stream_transit_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: StreamTransitFactory,
    {
        let name = validate_registry_key("stream_transit_factory", name.into())?;
        let mut map = self.stream_transits.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "stream_transit_factory",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`DatagramTransitFactory`] under `name`.
    pub fn register_datagram_transit<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&EdgeBuildContext) -> Result<Arc<dyn DatagramTransitHandler>, HostError>
            + Send
            + Sync
            + 'static,
    {
        self.register_datagram_transit_impl(name, factory)
    }

    /// Registers an explicit [`DatagramTransitFactory`] trait implementation under `name`.
    pub fn register_datagram_transit_impl<F>(
        &self,
        name: impl Into<String>,
        factory: F,
    ) -> Result<(), HostError>
    where
        F: DatagramTransitFactory,
    {
        let name = validate_registry_key("datagram_transit_factory", name.into())?;
        let mut map = self.datagram_transits.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "datagram_transit_factory",
                name,
            });
        }
        map.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Registers a closure [`OriginForwardStarter`] under `name`.
    pub fn register_forward<F, Fut>(
        &self,
        name: impl Into<String>,
        starter: F,
    ) -> Result<(), HostError>
    where
        F: Fn(&str, &str, Arc<ScopeInstance>, Runtime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<OriginForwardHandle, HostError>> + Send + 'static,
    {
        self.register_forward_impl(name, starter)
    }

    /// Registers an explicit [`OriginForwardStarter`] trait implementation under `name`.
    pub fn register_forward_impl<F>(
        &self,
        name: impl Into<String>,
        starter: F,
    ) -> Result<(), HostError>
    where
        F: OriginForwardStarter,
    {
        let name = validate_registry_key("origin_forward", name.into())?;
        let mut map = self.forwards.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "origin_forward",
                name,
            });
        }
        map.insert(name, Arc::new(starter));
        Ok(())
    }

    /// Returns `true` if a Stream endpoint factory is registered under `name`.
    #[must_use]
    pub fn has_stream_endpoint(&self, name: &str) -> bool {
        self.stream_endpoints.read().contains_key(name)
    }

    /// Returns `true` if a Datagram endpoint factory is registered under `name`.
    #[must_use]
    pub fn has_datagram_endpoint(&self, name: &str) -> bool {
        self.datagram_endpoints.read().contains_key(name)
    }

    /// Returns `true` if a Stream transit factory is registered under `name`.
    #[must_use]
    pub fn has_stream_transit(&self, name: &str) -> bool {
        self.stream_transits.read().contains_key(name)
    }

    /// Returns `true` if a Datagram transit factory is registered under `name`.
    #[must_use]
    pub fn has_datagram_transit(&self, name: &str) -> bool {
        self.datagram_transits.read().contains_key(name)
    }

    /// Returns `true` if an originator forwarder starter is registered under `name`.
    #[must_use]
    pub fn has_forward(&self, name: &str) -> bool {
        self.forwards.read().contains_key(name)
    }

    /// Looks up a registered Stream endpoint factory.
    #[must_use]
    pub fn stream_endpoint(&self, name: &str) -> Option<Arc<dyn StreamEndpointFactory>> {
        self.stream_endpoints.read().get(name).cloned()
    }

    /// Looks up a registered Datagram endpoint factory.
    #[must_use]
    pub fn datagram_endpoint(&self, name: &str) -> Option<Arc<dyn DatagramEndpointFactory>> {
        self.datagram_endpoints.read().get(name).cloned()
    }

    /// Looks up a registered Stream transit factory.
    #[must_use]
    pub fn stream_transit(&self, name: &str) -> Option<Arc<dyn StreamTransitFactory>> {
        self.stream_transits.read().get(name).cloned()
    }

    /// Looks up a registered Datagram transit factory.
    #[must_use]
    pub fn datagram_transit(&self, name: &str) -> Option<Arc<dyn DatagramTransitFactory>> {
        self.datagram_transits.read().get(name).cloned()
    }

    /// Looks up a registered originator forwarder starter.
    #[must_use]
    pub fn forward(&self, name: &str) -> Option<Arc<dyn OriginForwardStarter>> {
        self.forwards.read().get(name).cloned()
    }
}

#[cfg(feature = "serde")]
fn serialize_publication_id<S>(id: &PublicationId, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_u64(id.raw())
}

/// Immutable summary of an active Endpoint or Transit publication held in [`PublicationInventory`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct PublicationSummary {
    /// Owning scope alias.
    pub scope_name: String,
    /// Owning scope's 8-byte `ScopeKid`.
    pub scope_kid: ScopeKid,
    /// Published endpoint or transit name/prefix.
    pub target: String,
    /// Plane (`Stream` or `Datagram`).
    pub plane: Plane,
    /// `true` for Transits, `false` for Endpoints.
    pub is_transit: bool,
    /// `true` for prefix-match Transits, `false` for exact-match targets.
    pub is_prefix: bool,
    /// Core-assigned [`PublicationId`].
    #[cfg_attr(feature = "serde", serde(serialize_with = "serialize_publication_id"))]
    pub publication_id: PublicationId,
}

struct PublicationEntry {
    summary: PublicationSummary,
    _guard: PublishGuard,
    revoker: Option<TransitRevoker>,
}

/// Live inventory owning every [`PublishGuard`] and [`TransitRevoker`] produced at startup.
///
/// Dropping a guard (or calling [`Self::clear`] on shutdown/rollback) unpublishes the target and
/// revokes sessions tied to its [`PublicationId`]. Holds zero `Arc<Node>` or `Arc<ScopeInstance>`.
#[derive(Default)]
pub struct PublicationInventory {
    entries: Mutex<Vec<PublicationEntry>>,
}

impl fmt::Debug for PublicationInventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicationInventory")
            .field("count", &self.entries.lock().len())
            .finish()
    }
}

impl PublicationInventory {
    /// Creates an empty [`PublicationInventory`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an active Endpoint publication guard.
    pub fn insert_endpoint(
        &self,
        scope_name: impl Into<String>,
        scope_kid: ScopeKid,
        target: impl Into<String>,
        plane: Plane,
        guard: PublishGuard,
    ) {
        self.push_entry(scope_name, scope_kid, target, plane, false, false, guard);
    }

    /// Records an active Transit publication guard (capturing `guard.revoker()`).
    pub fn insert_transit(
        &self,
        scope_name: impl Into<String>,
        scope_kid: ScopeKid,
        target: impl Into<String>,
        plane: Plane,
        is_prefix: bool,
        guard: PublishGuard,
    ) {
        self.push_entry(scope_name, scope_kid, target, plane, true, is_prefix, guard);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_entry(
        &self,
        scope_name: impl Into<String>,
        scope_kid: ScopeKid,
        target: impl Into<String>,
        plane: Plane,
        is_transit: bool,
        is_prefix: bool,
        guard: PublishGuard,
    ) {
        let publication_id = guard.publication_id();
        let revoker = guard.revoker();
        self.entries.lock().push(PublicationEntry {
            summary: PublicationSummary {
                scope_name: scope_name.into(),
                scope_kid,
                target: target.into(),
                plane,
                is_transit,
                is_prefix,
                publication_id,
            },
            _guard: guard,
            revoker,
        });
    }

    /// Returns summaries of all currently active publications.
    #[must_use]
    pub fn list(&self) -> Vec<PublicationSummary> {
        self.entries
            .lock()
            .iter()
            .map(|e| e.summary.clone())
            .collect()
    }

    /// Returns the number of held [`PublishGuard`]s.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// Returns `true` when no publications are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    /// Unpublishes matching publication(s) by dropping their [`PublishGuard`].
    ///
    /// Returns the number of unpublished guards.
    pub fn unpublish(&self, scope_kid: ScopeKid, target: &str, is_transit: bool) -> usize {
        let mut guard = self.entries.lock();
        let mut removed = Vec::new();
        let mut idx = 0usize;
        while idx < guard.len() {
            let s = &guard[idx].summary;
            if s.scope_kid == scope_kid && s.target == target && s.is_transit == is_transit {
                removed.push(guard.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        drop(guard);
        let count = removed.len();
        drop(removed);
        count
    }

    /// Invokes [`TransitRevoker::revoke_target`] across all matching Transits in `scope_kid`.
    ///
    /// Matches exact transits (`summary.target == target`) and prefix transits where `target` starts
    /// with `summary.target` with a non-empty suffix, passing that suffix to `revoke_target`.
    pub fn revoke_transit_target(
        &self,
        scope_kid: ScopeKid,
        target: &str,
    ) -> Result<usize, HostError> {
        let revokers: Vec<(TransitRevoker, String)> = {
            let guard = self.entries.lock();
            guard
                .iter()
                .filter_map(|e| {
                    if e.summary.scope_kid != scope_kid || !e.summary.is_transit {
                        return None;
                    }
                    let rev = e.revoker.clone()?;
                    if e.summary.is_prefix {
                        let suffix = target.strip_prefix(&e.summary.target)?;
                        if suffix.is_empty() {
                            return None;
                        }
                        Some((rev, suffix.to_owned()))
                    } else if e.summary.target == target {
                        Some((rev, target.to_owned()))
                    } else {
                        None
                    }
                })
                .collect()
        };

        let mut revoked = 0usize;
        for (rev, arg) in revokers {
            rev.revoke_target(&arg)?;
            revoked += 1;
        }
        Ok(revoked)
    }

    /// Drops every held [`PublishGuard`] outside the inventory mutex.
    pub fn clear(&self) {
        let drained: Vec<PublicationEntry> = {
            let mut guard = self.entries.lock();
            core::mem::take(&mut *guard)
        };
        drop(drained);
    }
}

// ===========================================================================
// 5. Open Telemetry & Admin Command Registries
// ===========================================================================

/// Extensible payload emitted by a [`TelemetryContributor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryValue {
    /// Human-readable diagnostic text.
    Text(String),
    /// Flat ordered key/value metrics map (available under `--no-default-features`).
    Map(BTreeMap<String, String>),
    /// Arbitrary JSON value (available when `feature = "serde"` is enabled).
    #[cfg(feature = "serde")]
    Json(serde_json::Value),
}

/// Open trait allowing third-party subsystems to contribute namespaced telemetry snapshots.
pub trait TelemetryContributor: Send + Sync + 'static {
    /// Unique telemetry namespace name.
    fn name(&self) -> &str;

    /// Captures the contributor's current immutable telemetry snapshot.
    fn snapshot(&self) -> TelemetryValue;
}

/// Open registry of [`TelemetryContributor`]s queried by host status/stats/admin endpoints.
#[derive(Default)]
pub struct TelemetryRegistry {
    contributors: RwLock<BTreeMap<String, Arc<dyn TelemetryContributor>>>,
}

impl fmt::Debug for TelemetryRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelemetryRegistry")
            .field("contributors", &self.contributors.read().len())
            .finish()
    }
}

impl TelemetryRegistry {
    /// Creates an empty [`TelemetryRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a [`TelemetryContributor`].
    pub fn register<T: TelemetryContributor>(&self, contributor: T) -> Result<(), HostError> {
        self.register_arc(Arc::new(contributor))
    }

    /// Registers an `Arc<dyn TelemetryContributor>`.
    pub fn register_arc(
        &self,
        contributor: Arc<dyn TelemetryContributor>,
    ) -> Result<(), HostError> {
        let name = validate_registry_key("telemetry_contributor", contributor.name().to_owned())?;
        let mut map = self.contributors.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "telemetry_contributor",
                name,
            });
        }
        map.insert(name, contributor);
        Ok(())
    }

    /// Snapshots all registered contributors in deterministic key order.
    #[must_use]
    pub fn collect(&self) -> BTreeMap<String, TelemetryValue> {
        let guard = self.contributors.read();
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect()
    }
}

/// Weak-reference host control context passed to built-in and custom [`AdminCommandHandler`]s.
///
/// Holds [`WeakNode`] and weak/read-only references so admin handlers never keep the [`Node`]
/// alive past shutdown.
pub struct AdminContext {
    node: WeakNode,
    scope_aliases: RwLock<BTreeMap<String, ScopeKid>>,
    publications: Arc<PublicationInventory>,
    telemetry: Arc<TelemetryRegistry>,
    forwards: Arc<Mutex<Vec<OriginForwardHandle>>>,
    shutdown_trigger: Arc<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for AdminContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminContext")
            .field("scopes", &self.scope_aliases.read().len())
            .field("publications", &self.publications.len())
            .finish()
    }
}

impl AdminContext {
    /// Creates a new [`AdminContext`] backed by `WeakNode`.
    #[must_use]
    pub fn new(
        node: WeakNode,
        scope_aliases: BTreeMap<String, ScopeKid>,
        publications: Arc<PublicationInventory>,
        telemetry: Arc<TelemetryRegistry>,
        forwards: Arc<Mutex<Vec<OriginForwardHandle>>>,
        shutdown_trigger: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            node,
            scope_aliases: RwLock::new(scope_aliases),
            publications,
            telemetry,
            forwards,
            shutdown_trigger,
        }
    }

    /// Upgrades the weak node reference, returning [`HostError::AdminCommand`] with `"node_closed"`
    /// if the host has already dropped its [`Node`].
    pub fn node(&self) -> Result<Arc<Node>, HostError> {
        self.node.upgrade().ok_or_else(|| HostError::AdminCommand {
            code: "node_closed",
            message: "host node is shut down".into(),
        })
    }

    /// Resolves a scope by either its logical plan alias or 16-hex `ScopeKid`.
    pub fn resolve_scope(
        &self,
        scope_ref: &str,
    ) -> Result<(String, Arc<ScopeInstance>), HostError> {
        let node = self.node()?;
        if let Some(&kid) = self.scope_aliases.read().get(scope_ref)
            && let Some(scope) = node.scope(kid)
        {
            return Ok((scope_ref.to_owned(), scope));
        }

        if let Ok(bytes) = crate::keygen::decode_hex_array::<8>(scope_ref) {
            let kid = ScopeKid::from_bytes(bytes);
            if let Some(scope) = node.scope(kid) {
                let alias = self
                    .scope_aliases
                    .read()
                    .iter()
                    .find_map(|(k, &v)| if v == kid { Some(k.clone()) } else { None })
                    .unwrap_or_else(|| crate::keygen::encode_hex(kid.as_bytes()));
                return Ok((alias, scope));
            }
        }

        Err(HostError::AdminCommand {
            code: "unknown_scope",
            message: "unknown scope identifier".into(),
        })
    }

    /// Returns all mounted `(alias, ScopeInstance)` pairs.
    pub fn all_scopes(&self) -> Result<Vec<(String, Arc<ScopeInstance>)>, HostError> {
        let node = self.node()?;
        let aliases = self.scope_aliases.read();
        let mut out = Vec::new();
        for scope in node.scopes() {
            let kid = scope.scope_kid();
            let alias = aliases
                .iter()
                .find_map(|(k, &v)| if v == kid { Some(k.clone()) } else { None })
                .unwrap_or_else(|| crate::keygen::encode_hex(kid.as_bytes()));
            out.push((alias, scope));
        }
        Ok(out)
    }

    /// Borrows the live [`PublicationInventory`].
    #[must_use]
    pub fn publications(&self) -> &Arc<PublicationInventory> {
        &self.publications
    }

    /// Borrows the [`TelemetryRegistry`].
    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryRegistry> {
        &self.telemetry
    }

    /// Snapshots forwarder names and drained states.
    #[must_use]
    pub fn forwarder_statuses(&self) -> Vec<(String, String, bool)> {
        self.forwards
            .lock()
            .iter()
            .map(|f| {
                (
                    f.name().to_owned(),
                    f.scope_name().to_owned(),
                    f.is_drained(),
                )
            })
            .collect()
    }

    /// Signals the host runtime to begin coordinated graceful shutdown.
    pub fn request_shutdown(&self) {
        (self.shutdown_trigger)();
    }

    /// Formats a `stats` response line payload (JSON when `serde` is enabled, structured text otherwise).
    pub fn format_stats_payload(&self) -> Result<String, HostError> {
        let node = self.node()?;
        let node_stats = node.stats();
        let scopes = self.all_scopes()?;
        let extra = self.telemetry.collect();

        #[cfg(feature = "serde")]
        {
            let scope_map: BTreeMap<String, serde_json::Value> = scopes
                .iter()
                .map(|(alias, sc)| {
                    (
                        alias.clone(),
                        serde_json::json!({
                            "scope_kid": crate::keygen::encode_hex(sc.scope_kid().as_bytes()),
                            "public_key": crate::keygen::encode_hex(sc.public_key().as_bytes()),
                            "drained": sc.is_drained(),
                            "stats": sc.stats(),
                        }),
                    )
                })
                .collect();
            let extra_json: BTreeMap<String, serde_json::Value> = extra
                .into_iter()
                .map(|(k, v)| (k, telemetry_to_json(v)))
                .collect();
            let doc = serde_json::json!({
                "node": node_stats,
                "drained": node.is_drained(),
                "scopes": scope_map,
                "publications": self.publications.list(),
                "telemetry": extra_json,
            });
            serde_json::to_string(&doc).map_err(|e| HostError::AdminCommand {
                code: "encode_error",
                message: e.to_string(),
            })
        }

        #[cfg(not(feature = "serde"))]
        {
            let mut out = format!(
                "mounted_scopes={} pending_setups={} accepting={} active_datagram_ports={} drained={}",
                node_stats.mounted_scopes,
                node_stats.pending_setups,
                node_stats.accepting,
                node_stats.active_datagram_ports,
                node.is_drained(),
            );
            for (alias, sc) in scopes {
                let st = sc.stats();
                out.push_str(&format!(
                    " scope[{alias}].accepting={} scope[{alias}].under_load={} scope[{alias}].drained={}",
                    st.accepting,
                    st.under_load,
                    sc.is_drained(),
                ));
            }
            for (k, v) in extra {
                out.push_str(&format!(" telemetry[{k}]={v:?}"));
            }
            Ok(out)
        }
    }

    /// Formats a `health` response payload.
    pub fn format_health_payload(&self) -> Result<String, HostError> {
        let node = self.node()?;
        let stats = node.stats();
        let scopes = self.all_scopes()?;
        let all_accepting = stats.accepting && scopes.iter().all(|(_, s)| s.stats().accepting);
        let status = if all_accepting { "healthy" } else { "draining" };

        #[cfg(feature = "serde")]
        {
            let scope_items: Vec<serde_json::Value> = scopes
                .iter()
                .map(|(alias, s)| {
                    let st = s.stats();
                    serde_json::json!({
                        "alias": alias,
                        "scope_kid": crate::keygen::encode_hex(s.scope_kid().as_bytes()),
                        "accepting": st.accepting,
                        "under_load": st.under_load,
                        "pending_setups": st.pending_setups,
                        "drained": s.is_drained(),
                    })
                })
                .collect();
            let doc = serde_json::json!({
                "status": status,
                "accepting": stats.accepting,
                "drained": node.is_drained(),
                "mounted_scopes": stats.mounted_scopes,
                "scopes": scope_items,
            });
            serde_json::to_string(&doc).map_err(|e| HostError::AdminCommand {
                code: "encode_error",
                message: e.to_string(),
            })
        }

        #[cfg(not(feature = "serde"))]
        {
            Ok(format!(
                "status={status} accepting={} drained={} mounted_scopes={}",
                stats.accepting,
                node.is_drained(),
                stats.mounted_scopes,
            ))
        }
    }

    /// Formats a `status` response payload (node + scopes + publications + forwarders + telemetry).
    pub fn format_status_payload(&self) -> Result<String, HostError> {
        self.format_stats_payload()
    }
}

#[cfg(feature = "serde")]
fn telemetry_to_json(val: TelemetryValue) -> serde_json::Value {
    match val {
        TelemetryValue::Text(s) => serde_json::Value::String(s),
        TelemetryValue::Map(m) => {
            let obj: serde_json::Map<String, serde_json::Value> = m
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect();
            serde_json::Value::Object(obj)
        }
        TelemetryValue::Json(v) => v,
    }
}

/// Open trait for custom local admin command handlers registered in [`AdminRegistry`].
pub trait AdminCommandHandler: Send + Sync + 'static {
    /// Command verb (single whitespace-free ASCII token, e.g., `"custom-ping"`).
    fn name(&self) -> &str;

    /// Executes the command with parsed arguments and [`AdminContext`].
    fn handle<'a>(
        &'a self,
        args: &'a [&'a str],
        ctx: &'a AdminContext,
    ) -> BoxFuture<'a, Result<String, HostError>>;
}

/// Open registry of custom local admin commands evaluated alongside built-in Core commands.
#[derive(Default)]
pub struct AdminRegistry {
    commands: RwLock<BTreeMap<String, Arc<dyn AdminCommandHandler>>>,
}

impl fmt::Debug for AdminRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminRegistry")
            .field("commands", &self.commands.read().len())
            .finish()
    }
}

impl AdminRegistry {
    /// Creates an empty [`AdminRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a custom [`AdminCommandHandler`].
    pub fn register<C: AdminCommandHandler>(&self, handler: C) -> Result<(), HostError> {
        self.register_arc(Arc::new(handler))
    }

    /// Registers an `Arc<dyn AdminCommandHandler>`.
    pub fn register_arc(&self, handler: Arc<dyn AdminCommandHandler>) -> Result<(), HostError> {
        let name = validate_registry_key("admin_command", handler.name().to_owned())?;
        if name.chars().any(char::is_whitespace) {
            return Err(HostError::InvalidName {
                kind: "admin_command",
                name,
            });
        }
        let mut map = self.commands.write();
        if map.contains_key(&name) {
            return Err(HostError::DuplicateName {
                kind: "admin_command",
                name,
            });
        }
        map.insert(name, handler);
        Ok(())
    }

    /// Looks up a registered custom command handler by verb.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn AdminCommandHandler>> {
        self.commands.read().get(name).cloned()
    }

    /// Lists all registered custom command verbs.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.commands.read().keys().cloned().collect()
    }
}

/// Executes a parsed local admin command line against built-in Core commands and `registry`.
///
/// Built-in commands:
/// - `ping`
/// - `stats`
/// - `health`
/// - `status`
/// - `scopes`
/// - `under-load <on|off|auto> [scope]`
/// - `revoke-peer <64_hex_pk> [scope]`
/// - `unrevoke-peer <64_hex_pk> [scope]`
/// - `is-vetoed <64_hex_pk> [scope]`
/// - `revoke-endpoint <scope> <endpoint_name>`
/// - `revoke-transit <scope> <transit_name>`
/// - `shutdown`
pub async fn dispatch_admin_command(
    line: &str,
    ctx: &AdminContext,
    registry: &AdminRegistry,
) -> Result<String, HostError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let Some((&cmd, args)) = parts.split_first() else {
        return Err(HostError::AdminCommand {
            code: "empty_command",
            message: "empty admin command".into(),
        });
    };

    match cmd {
        "ping" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            Ok("pong".into())
        }
        "stats" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            ctx.format_stats_payload()
        }
        "health" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            ctx.format_health_payload()
        }
        "status" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            ctx.format_status_payload()
        }
        "scopes" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            let scopes = ctx.all_scopes()?;
            let mut items = Vec::with_capacity(scopes.len());
            for (alias, sc) in scopes {
                let st = sc.stats();
                items.push(format!(
                    "{alias}:{} accepting={} under_load={}",
                    crate::keygen::encode_hex(sc.scope_kid().as_bytes()),
                    st.accepting,
                    st.under_load
                ));
            }
            Ok(items.join(" "))
        }
        "under-load" => {
            let (mode_str, scope_opt) = match args {
                [m] => (*m, None),
                [m, sc] => (*m, Some(*sc)),
                _ => return Err(invalid_args()),
            };
            let override_load = match mode_str {
                "on" => Some(true),
                "off" => Some(false),
                "auto" => None,
                _ => return Err(invalid_args()),
            };
            if let Some(scope_ref) = scope_opt {
                let (_, scope) = ctx.resolve_scope(scope_ref)?;
                scope.set_under_load(override_load);
            } else {
                for (_, scope) in ctx.all_scopes()? {
                    scope.set_under_load(override_load);
                }
            }
            Ok(format!("under-load={mode_str}"))
        }
        "revoke-peer" => {
            let (pk_hex, scope_opt) = match args {
                [pk] => (*pk, None),
                [pk, sc] => (*pk, Some(*sc)),
                _ => return Err(invalid_args()),
            };
            let pk = parse_public_key_hex(pk_hex)?;
            if let Some(scope_ref) = scope_opt {
                let (_, scope) = ctx.resolve_scope(scope_ref)?;
                scope.revoke_peer(pk);
            } else {
                for (_, scope) in ctx.all_scopes()? {
                    scope.revoke_peer(pk);
                }
            }
            Ok("revoked".into())
        }
        "unrevoke-peer" => {
            let (pk_hex, scope_opt) = match args {
                [pk] => (*pk, None),
                [pk, sc] => (*pk, Some(*sc)),
                _ => return Err(invalid_args()),
            };
            let pk = parse_public_key_hex(pk_hex)?;
            if let Some(scope_ref) = scope_opt {
                let (_, scope) = ctx.resolve_scope(scope_ref)?;
                scope.unrevoke_peer(pk);
            } else {
                for (_, scope) in ctx.all_scopes()? {
                    scope.unrevoke_peer(pk);
                }
            }
            Ok("unrevoked".into())
        }
        "is-vetoed" => {
            let (pk_hex, scope_opt) = match args {
                [pk] => (*pk, None),
                [pk, sc] => (*pk, Some(*sc)),
                _ => return Err(invalid_args()),
            };
            let pk = parse_public_key_hex(pk_hex)?;
            if let Some(scope_ref) = scope_opt {
                let (_, scope) = ctx.resolve_scope(scope_ref)?;
                Ok(scope.is_vetoed(pk).to_string())
            } else {
                let any = ctx.all_scopes()?.into_iter().any(|(_, s)| s.is_vetoed(pk));
                Ok(any.to_string())
            }
        }
        "revoke-endpoint" => {
            let [scope_ref, endpoint] = args else {
                return Err(invalid_args());
            };
            let (_, scope) = ctx.resolve_scope(scope_ref)?;
            scope.revoke_endpoint(endpoint);
            Ok("endpoint_revoked".into())
        }
        "revoke-transit" => {
            let [scope_ref, transit] = args else {
                return Err(invalid_args());
            };
            let (_, scope) = ctx.resolve_scope(scope_ref)?;
            scope.revoke_transit(transit);
            let _ = ctx
                .publications()
                .revoke_transit_target(scope.scope_kid(), transit);
            Ok("transit_revoked".into())
        }
        "shutdown" => {
            if !args.is_empty() {
                return Err(invalid_args());
            }
            ctx.request_shutdown();
            Ok("shutting_down".into())
        }
        other => {
            if let Some(handler) = registry.get(other) {
                handler.handle(args, ctx).await
            } else {
                Err(HostError::AdminCommand {
                    code: "unknown_command",
                    message: "unknown admin command".into(),
                })
            }
        }
    }
}

fn invalid_args() -> HostError {
    HostError::AdminCommand {
        code: "invalid_args",
        message: "invalid command arguments".into(),
    }
}

fn parse_public_key_hex(hex: &str) -> Result<PublicKey, HostError> {
    let bytes =
        crate::keygen::decode_hex_array::<32>(hex).map_err(|_| HostError::AdminCommand {
            code: "invalid_peer_key",
            message: "invalid 64-hex peer public key".into(),
        })?;
    Ok(PublicKey::from_bytes(bytes))
}

fn validate_registry_key(kind: &'static str, name: String) -> Result<String, HostError> {
    if name.trim().is_empty() {
        return Err(HostError::InvalidName { kind, name });
    }
    Ok(name)
}

/// Helper building an `Arc<dyn StreamTransitHandler>` backed by Core's
/// [`confluence_core::StaticTransit<SharedStreamCarrier>`].
#[must_use]
pub fn make_static_stream_transit(
    carrier: SharedStreamCarrier,
    locator: impl Into<Vec<u8>>,
) -> Arc<dyn StreamTransitHandler> {
    Arc::new(confluence_core::StaticTransit::new(
        Arc::new(carrier),
        locator,
    ))
}

/// Helper building an `Arc<dyn StreamTransitHandler>` backed by Core's
/// [`confluence_core::DynamicTransit<SharedStreamCarrier>`].
#[must_use]
pub fn make_dynamic_stream_transit(carrier: SharedStreamCarrier) -> Arc<dyn StreamTransitHandler> {
    Arc::new(confluence_core::DynamicTransit::new(Arc::new(carrier)))
}

/// Helper building an `Arc<dyn DatagramTransitHandler>` backed by Core's
/// [`confluence_core::StaticTransit<SharedDatagramCarrier>`].
#[must_use]
pub fn make_static_datagram_transit(
    carrier: SharedDatagramCarrier,
    locator: impl Into<Vec<u8>>,
) -> Arc<dyn DatagramTransitHandler> {
    Arc::new(confluence_core::StaticTransit::new(
        Arc::new(carrier),
        locator,
    ))
}

/// Helper building an `Arc<dyn DatagramTransitHandler>` backed by Core's
/// [`confluence_core::DynamicTransit<SharedDatagramCarrier>`].
#[must_use]
pub fn make_dynamic_datagram_transit(
    carrier: SharedDatagramCarrier,
) -> Arc<dyn DatagramTransitHandler> {
    Arc::new(confluence_core::DynamicTransit::new(Arc::new(carrier)))
}

/// Convenience helper checking whether `name` is valid for Core [`confluence_core::ValidatedName`].
pub fn validate_core_name(kind: &'static str, name: &str) -> Result<(), HostError> {
    confluence_core::ValidatedName::validate_str(name).map_err(|_| HostError::InvalidName {
        kind,
        name: name.to_owned(),
    })?;
    Ok(())
}

/// Helper tracking a [`HashMap`] of `ScopeKid`s for O(1) uniqueness validation.
pub(crate) fn check_unique_scope_identity(
    seen_pks: &mut HashMap<PublicKey, String>,
    seen_kids: &mut HashMap<ScopeKid, String>,
    alias: &str,
    kp: &confluence_core::ScopeKeypair,
) -> Result<(), HostError> {
    let pk = kp.public_key();
    let kid = kp.scope_kid();
    if let Some(prev) = seen_pks.insert(pk, alias.to_owned()) {
        return Err(HostError::Validation(format!(
            "scope '{alias}' duplicates public key of scope '{prev}'"
        )));
    }
    if let Some(prev) = seen_kids.insert(kid, alias.to_owned()) {
        return Err(HostError::Validation(format!(
            "scope '{alias}' collides ScopeKid with scope '{prev}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use confluence_core::auth::{AuthDenied, AuthRequest, Authorizer, Lease};
    use confluence_core::channel::{DatagramLinkExt, DatagramListener, MtuWatch};
    use confluence_core::constants::DATAGRAM_MIN_MTU;
    use confluence_core::path::ExplicitPath;
    use confluence_core::testing::{
        MemoryDatagramLink, MemoryDatagramPair, TestRuntime, memory_datagram_channel,
    };
    use confluence_core::ScopeKeypair;

    struct AllowAllAuth;
    impl Authorizer for AllowAllAuth {
        fn authorize<'a>(&'a self, _req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
            Box::pin(async { Ok(Lease::new(Duration::from_secs(60))) })
        }
    }

    struct EchoDgEndpoint {
        runtime: Runtime,
    }
    impl DatagramEndpointHandler for EchoDgEndpoint {
        fn open(
            &self,
            _auth: confluence_core::auth::SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async {
                let pair = MemoryDatagramPair::pair(1500);
                let b = Arc::clone(&pair.b);
                self.runtime.spawner.spawn(Box::pin(async move {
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

    struct FixedLinkCarrier {
        link: Arc<MemoryDatagramLink>,
    }
    impl DatagramCarrier for FixedLinkCarrier {
        type Link = Arc<MemoryDatagramLink>;

        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1500, false)
        }

        fn open_link<'a>(
            &'a self,
            _locator: &'a [u8],
        ) -> impl Future<Output = Result<Self::Link, CoreError>> + Send + 'a {
            let link = Arc::clone(&self.link);
            async move { Ok(link) }
        }
    }

    struct ChannelDgListener {
        rx: Mutex<tokio::sync::mpsc::UnboundedReceiver<Arc<MemoryDatagramLink>>>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for ChannelDgListener {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl DatagramListener for ChannelDgListener {
        type Link = Arc<MemoryDatagramLink>;

        async fn accept_link(&self) -> Result<Self::Link, CoreError> {
            poll_fn(|cx| self.rx.lock().poll_recv(cx))
                .await
                .ok_or(CoreError::Closed)
        }
    }

    #[test]
    fn se03_tracked_datagram_listener_shared_port_no_deadlock_on_evict_or_stop() {
        let tr = TestRuntime::new();

        // Destination node hosting an echo datagram endpoint.
        let dest_kp = ScopeKeypair::generate();
        let dest_pk = dest_kp.public_key();
        let dest_node = Node::builder(tr.runtime.clone()).build();
        let dest_scope = confluence_core::testing::test_scope_builder(dest_kp, tr.runtime.clone())
            .with_authorizer(Arc::new(AllowAllAuth))
            .build();
        dest_node.add_scope(Arc::clone(&dest_scope)).unwrap();
        let _dest_guard = dest_scope
            .publish_datagram_endpoint(
                "echo",
                DATAGRAM_MIN_MTU,
                Arc::new(EchoDgEndpoint {
                    runtime: tr.runtime.clone(),
                }),
            )
            .unwrap();

        // Origin/shared node with an outbound circuit on `shared_pair.a`.
        let shared_pair = MemoryDatagramPair::pair(1500);
        let _dest_ingress = dest_node
            .attach_datagram(Arc::clone(&shared_pair.b))
            .unwrap();

        let node = Node::builder(tr.runtime.clone()).build();
        let scope = confluence_core::testing::test_scope_builder(
            ScopeKeypair::generate(),
            tr.runtime.clone(),
        )
        .with_authorizer(Arc::new(AllowAllAuth))
        .build();
        scope
            .register_datagram_carrier(
                "shared",
                FixedLinkCarrier {
                    link: Arc::clone(&shared_pair.a),
                },
            )
            .unwrap();
        node.add_scope(Arc::clone(&scope)).unwrap();

        let path = ExplicitPath::direct(1, "shared", b"dest".to_vec());
        let session = tr
            .spawner
            .try_block_on(scope.dial_datagram_via(dest_pk, "echo", DATAGRAM_MIN_MTU, path))
            .unwrap()
            .unwrap();

        // Verify the outbound session works on `shared_pair.a` (`outbound_refs > 0`).
        tr.spawner
            .try_block_on(session.send_wait(PacketBuf::from_payload(b"before-evict")))
            .unwrap()
            .unwrap();
        let reply = tr.spawner.try_block_on(session.recv()).unwrap().unwrap();
        assert_eq!(reply.payload(), b"before-evict");
        assert_eq!(node.stats().active_datagram_ports, 1);

        // Now attach the exact same `shared_pair.a` (same LinkId!) inbound via
        // `spawn_tracked_datagram_listener`. Because no inbound setup arrives on it, its
        // admission stays `Idle`, while Core keeps the port open for the outbound session.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let listener_dropped = Arc::new(AtomicBool::new(false));
        let tracked_count = Arc::new(AtomicUsize::new(0));
        let listener = ChannelDgListener {
            rx: Mutex::new(rx),
            dropped: Arc::clone(&listener_dropped),
        };
        let handle = spawn_tracked_datagram_listener_inner(
            &node,
            listener,
            &tr.runtime,
            Duration::from_secs(2),
            Some(Arc::clone(&tracked_count)),
        );

        tx.send(Arc::clone(&shared_pair.a)).unwrap();
        tr.drive_until_idle();
        assert_eq!(tracked_count.load(Ordering::Acquire), 1);

        // Advance virtual clock past `provisional_ttl`: eviction must detach inbound ownership
        // WITHOUT blocking the accept loop on `closed().await`.
        tr.advance_and_drive(Duration::from_secs(3));
        assert_eq!(tracked_count.load(Ordering::Acquire), 0);
        assert_eq!(node.stats().active_datagram_ports, 1);

        // Accept loop MUST still be live and accept a brand-new link immediately!
        let peer2 = MemoryDatagramPair::pair(1500);
        tx.send(Arc::clone(&peer2.a)).unwrap();
        tr.drive_until_idle();
        assert_eq!(tracked_count.load(Ordering::Acquire), 1);
        assert_eq!(node.stats().active_datagram_ports, 2);

        // Also re-track the shared port so a shared port with `outbound_refs > 0` is present at
        // shutdown time, then verify `stop()` + `wait_stopped()` completes immediately!
        tx.send(Arc::clone(&shared_pair.a)).unwrap();
        tr.drive_until_idle();
        assert_eq!(tracked_count.load(Ordering::Acquire), 2);

        handle.stop();
        tr.drive_until_idle();
        tr.spawner.try_block_on(handle.wait_stopped()).unwrap();
        assert!(listener_dropped.load(Ordering::Acquire));
        assert_eq!(tracked_count.load(Ordering::Acquire), 0);

        // Active outbound session on the shared port MUST remain completely intact!
        tr.spawner
            .try_block_on(session.send_wait(PacketBuf::from_payload(b"after-stop")))
            .unwrap()
            .unwrap();
        let reply2 = tr.spawner.try_block_on(session.recv()).unwrap().unwrap();
        assert_eq!(reply2.payload(), b"after-stop");
    }

    #[test]
    fn se03_tracked_datagram_listener_prunes_closed_admitted_entries_under_churn() {
        let tr = TestRuntime::new();

        let server_kp = ScopeKeypair::generate();
        let server_pk = server_kp.public_key();
        let server_node = Node::builder(tr.runtime.clone()).build();
        let server_scope =
            confluence_core::testing::test_scope_builder(server_kp, tr.runtime.clone())
                .with_authorizer(Arc::new(AllowAllAuth))
                .build();
        server_node.add_scope(Arc::clone(&server_scope)).unwrap();
        let _guard = server_scope
            .publish_datagram_endpoint(
                "echo",
                DATAGRAM_MIN_MTU,
                Arc::new(EchoDgEndpoint {
                    runtime: tr.runtime.clone(),
                }),
            )
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let listener_dropped = Arc::new(AtomicBool::new(false));
        let tracked_count = Arc::new(AtomicUsize::new(0));
        let handle = spawn_tracked_datagram_listener_inner(
            &server_node,
            ChannelDgListener {
                rx: Mutex::new(rx),
                dropped: Arc::clone(&listener_dropped),
            },
            &tr.runtime,
            Duration::from_secs(30),
            Some(Arc::clone(&tracked_count)),
        );

        // Churn 20 distinct `Admitted` links that establish sessions and then close their
        // underlying link so each `DatagramPort` closes cleanly.
        const CHURN_COUNT: usize = 20;
        for i in 0..CHURN_COUNT {
            let pair = MemoryDatagramPair::pair(1500);
            tx.send(Arc::clone(&pair.b)).unwrap();

            let client_scope = confluence_core::testing::test_scope_builder(
                ScopeKeypair::generate(),
                tr.runtime.clone(),
            )
            .build();
            client_scope
                .register_datagram_carrier(
                    "mem",
                    FixedLinkCarrier {
                        link: Arc::clone(&pair.a),
                    },
                )
                .unwrap();

            let path = ExplicitPath::direct(i as u64 + 1, "mem", b"srv".to_vec());
            let sess = tr
                .spawner
                .try_block_on(client_scope.dial_datagram_via(
                    server_pk,
                    "echo",
                    DATAGRAM_MIN_MTU,
                    path,
                ))
                .unwrap()
                .unwrap();
            tr.spawner
                .try_block_on(sess.send_wait(PacketBuf::from_payload(b"ping")))
                .unwrap()
                .unwrap();
            let echoed = tr.spawner.try_block_on(sess.recv()).unwrap().unwrap();
            assert_eq!(echoed.payload(), b"ping");

            // Close client & break the link so the server's admitted DatagramPort stops.
            drop(sess);
            pair.a_faults.close();
            pair.b_faults.close();
            tr.advance_and_drive(Duration::from_millis(50));
        }

        // Sweep MUST have pruned all closed `Admitted` entries so `tracked` stays empty (O(1))!
        assert_eq!(tracked_count.load(Ordering::Acquire), 0);
        assert_eq!(server_node.stats().active_datagram_ports, 0);

        handle.stop();
        tr.drive_until_idle();
        tr.spawner.try_block_on(handle.wait_stopped()).unwrap();
        assert!(listener_dropped.load(Ordering::Acquire));
    }

    #[test]
    fn se03_listener_handle_drop_stops_background_task_and_drops_listener() {
        let tr = TestRuntime::new();
        let node = Node::builder(tr.runtime.clone()).build();

        // Case 1: Dropping a clone does NOT stop the listener; dropping the final handle DOES.
        let (_tx1, rx1) = tokio::sync::mpsc::unbounded_channel();
        let dropped1 = Arc::new(AtomicBool::new(false));
        let handle = spawn_tracked_datagram_listener(
            &node,
            ChannelDgListener {
                rx: Mutex::new(rx1),
                dropped: Arc::clone(&dropped1),
            },
            &tr.runtime,
            Duration::from_secs(5),
        );
        tr.drive_until_idle();
        assert!(!dropped1.load(Ordering::Acquire));

        let clone = handle.clone();
        drop(clone);
        tr.drive_until_idle();
        assert!(
            !dropped1.load(Ordering::Acquire),
            "dropping a non-final clone must not stop listener"
        );
        assert!(!handle.is_stop_requested());

        // Drop the final handle WITHOUT calling `stop()`.
        drop(handle);
        tr.drive_until_idle();
        assert!(
            dropped1.load(Ordering::Acquire),
            "dropping the final ListenerHandle must stop task and drop listener"
        );

        // Case 2: Dropping `Node` while keeping `ListenerHandle` alive exits on sweep tick.
        let (_tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
        let dropped2 = Arc::new(AtomicBool::new(false));
        let (_carrier, _unused_listener, _mtu) = memory_datagram_channel(1500);
        let handle2 = spawn_tracked_datagram_listener(
            &node,
            ChannelDgListener {
                rx: Mutex::new(rx2),
                dropped: Arc::clone(&dropped2),
            },
            &tr.runtime,
            Duration::from_secs(5),
        );
        tr.drive_until_idle();
        assert!(!dropped2.load(Ordering::Acquire));

        drop(node);
        tr.advance_and_drive(Duration::from_millis(30));
        assert!(
            dropped2.load(Ordering::Acquire),
            "dropping Node must cause sweep loop to exit and drop listener"
        );
        tr.spawner.try_block_on(handle2.wait_stopped()).unwrap();
    }
}
