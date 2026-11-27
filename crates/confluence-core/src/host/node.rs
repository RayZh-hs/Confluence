//! Multi-scope container (`Node`, `WeakNode`, `NodeBuilder`, `NodeLimits`, Spec §8.2).
//!
//! Demultiplexes shared Stream and Datagram listeners across isolated Trust Scopes in $O(1)$
//! by `ScopeKid`, enforces shared `Clock` identity, deduplicates concurrent `DatagramLink`
//! attachments into one `DatagramPort`/`SlabTable`, and atomically adopts/unmounts live ports.

use core::fmt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::constants::{DEFAULT_MAX_DATAGRAM_PORTS, DEFAULT_NODE_MAX_PENDING};
use crate::engine::context::{NodePendingGate, ScopeCore, ScopeResolver};
use crate::engine::datagram::inbound::InboundDatagramDispatcher;
use crate::engine::datagram::port::{DetachTarget, PortMetricOwner, PortRegistry};
use crate::engine::stream::spawn_inbound_stream;
use crate::error::CoreError;
use crate::host::scope::ScopeInstance;
use crate::protocol::setup::precheck_datagram_setup_frame;
use crate::runtime::Runtime;
use crate::seam::channel::{
    BoxedStream, DatagramIngress, DatagramLink, DatagramListener, IntoStreamHalves, StreamListener,
};
use crate::stats::{NodeMetrics, NodeStats};
use crate::types::{LinkId, ScopeKid};

static NEXT_NODE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_node_id() -> u64 {
    loop {
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Clamped admission and datagram port capacity limits for a multi-scope [`Node`] (Spec §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeLimits {
    /// Maximum concurrent node-level pending inbound setups (default `512`, min `1`).
    pub max_pending: usize,
    /// Maximum deduplicated `DatagramPort` links hosted by the node (default `4096`, min `1`).
    pub max_datagram_ports: usize,
}

impl Default for NodeLimits {
    fn default() -> Self {
        Self {
            max_pending: DEFAULT_NODE_MAX_PENDING,
            max_datagram_ports: DEFAULT_MAX_DATAGRAM_PORTS,
        }
    }
}

impl NodeLimits {
    /// Returns a copy of these limits clamped to normative minimum bounds (`>= 1`).
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_pending: self.max_pending.max(1),
            max_datagram_ports: self.max_datagram_ports.max(1),
        }
    }
}

/// Builder configuring a multi-scope [`Node`].
pub struct NodeBuilder {
    runtime: Runtime,
    limits: NodeLimits,
}

impl NodeBuilder {
    /// Creates a new `NodeBuilder` with default [`NodeLimits`].
    #[must_use]
    pub fn new(runtime: Runtime) -> Self {
        Self {
            runtime,
            limits: NodeLimits::default(),
        }
    }

    /// Configures node capacity limits (clamped to `>= 1`).
    #[must_use]
    pub const fn with_limits(mut self, limits: NodeLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Builds the multi-scope [`Node`].
    #[must_use]
    pub fn build(self) -> Arc<Node> {
        let limits = self.limits.clamped();
        let metrics = Arc::new(NodeMetrics::new());
        let pending = NodePendingGate::new(limits.max_pending, Arc::clone(&metrics));
        let scope_cores = Arc::new(RwLock::new(HashMap::<ScopeKid, Arc<ScopeCore>>::new()));
        let resolver = Arc::new(NodeScopeResolver {
            scopes: Arc::clone(&scope_cores),
            metrics: Arc::clone(&metrics),
        });
        let ports = PortRegistry::new(
            limits.max_datagram_ports,
            PortMetricOwner::Node(Arc::clone(&metrics)),
            Arc::clone(&self.runtime.clock),
            Arc::clone(&self.runtime.spawner),
            Arc::clone(&resolver) as Arc<dyn ScopeResolver>,
            InboundDatagramDispatcher::new(),
            Some(Arc::clone(&pending)),
        );

        Arc::new(Node {
            id: allocate_node_id(),
            runtime: self.runtime,
            limits,
            metrics,
            pending,
            membership: Mutex::new(NodeMembership {
                scopes: HashMap::new(),
                shutting_down: false,
            }),
            scope_cores,
            resolver,
            ports,
        })
    }
}

impl fmt::Debug for NodeBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeBuilder")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

struct NodeScopeResolver {
    scopes: Arc<RwLock<HashMap<ScopeKid, Arc<ScopeCore>>>>,
    metrics: Arc<NodeMetrics>,
}

impl ScopeResolver for NodeScopeResolver {
    fn resolve(&self, kid: ScopeKid) -> Option<Arc<ScopeCore>> {
        self.scopes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&kid)
            .cloned()
    }

    fn record_unknown_scope(&self) {
        self.metrics
            .unknown_scope_drops_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_mac1_drop(&self, matched_scope: Option<&ScopeCore>) {
        self.metrics
            .mac1_drops_total
            .fetch_add(1, Ordering::Relaxed);
        if let Some(sc) = matched_scope {
            sc.metrics.mac1_drops_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct NodeMembership {
    scopes: HashMap<ScopeKid, Arc<ScopeInstance>>,
    shutting_down: bool,
}

/// Multi-scope runtime container mounting isolated [`ScopeInstance`]s behind shared listeners.
pub struct Node {
    id: u64,
    runtime: Runtime,
    limits: NodeLimits,
    metrics: Arc<NodeMetrics>,
    pending: Arc<NodePendingGate>,
    /// Lock Level 1: serializes scope mounting/unmounting, shutdown fencing, and port adoption.
    membership: Mutex<NodeMembership>,
    scope_cores: Arc<RwLock<HashMap<ScopeKid, Arc<ScopeCore>>>>,
    resolver: Arc<NodeScopeResolver>,
    ports: Arc<PortRegistry>,
}

/// RAII rollback guard releasing a scope's atomic `NodeId` claim if mounting fails before commit.
struct MountClaimGuard<'a> {
    core: &'a ScopeCore,
    node_id: u64,
    committed: bool,
}

impl<'a> MountClaimGuard<'a> {
    fn acquire(core: &'a ScopeCore, node_id: u64) -> Result<Self, CoreError> {
        core.try_claim_node(node_id)?;
        Ok(Self {
            core,
            node_id,
            committed: false,
        })
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for MountClaimGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.core.release_node(self.node_id);
        }
    }
}

/// Weak non-owning handle to a [`Node`] preventing `Arc` reference cycles.
#[derive(Clone)]
pub struct WeakNode {
    inner: Weak<Node>,
}

impl WeakNode {
    /// Upgrades to a strong `Arc<Node>` if the node is still alive.
    #[must_use]
    pub fn upgrade(&self) -> Option<Arc<Node>> {
        self.inner.upgrade()
    }
}

impl fmt::Debug for WeakNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakNode")
            .field("alive", &(self.inner.strong_count() > 0))
            .finish()
    }
}

impl Node {
    /// Returns a [`NodeBuilder`] initialized with default [`NodeLimits`].
    #[must_use]
    pub fn builder(runtime: Runtime) -> NodeBuilder {
        NodeBuilder::new(runtime)
    }

    /// Creates a non-owning [`WeakNode`] handle to avoid `Arc` reference cycles.
    #[must_use]
    pub fn downgrade(self: &Arc<Self>) -> WeakNode {
        WeakNode {
            inner: Arc::downgrade(self),
        }
    }

    /// Returns the effective clamped [`NodeLimits`].
    #[must_use]
    pub const fn limits(&self) -> NodeLimits {
        self.limits
    }

    /// Mounts `scope` onto this `Node` (Spec §8.2 Rules 1, 2, 4).
    ///
    /// - Enforces exact `Arc::ptr_eq` shared [`crate::runtime::Clock`] identity (`InvalidParameter`).
    /// - Atomically rejects mounts once [`Self::begin_shutdown_all`] has been called (`Closed`).
    /// - Atomically claims single-Node membership at `scope` (`AlreadyPublished` on concurrent mount).
    /// - Rejects duplicate `PublicKey` or duplicate `ScopeKid` (`AlreadyPublished`).
    /// - Atomically validates capacity (`Busy`) and non-conflicting `LinkId`s (`AlreadyPublished`)
    ///   before adopting any live standalone `DatagramPort`s (`node_wide = false`), rolling back
    ///   the membership claim cleanly on any failure.
    pub fn add_scope(&self, scope: Arc<ScopeInstance>) -> Result<(), CoreError> {
        if !Arc::ptr_eq(&self.runtime.clock, &scope.core.runtime.clock) {
            return Err(CoreError::InvalidParameter);
        }

        // Lock Level 1: membership.
        let mut membership = self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if membership.shutting_down {
            return Err(CoreError::Closed);
        }

        let kid = scope.scope_kid();
        let pk = scope.public_key();
        if membership.scopes.contains_key(&kid)
            || membership.scopes.values().any(|s| s.public_key() == pk)
        {
            return Err(CoreError::AlreadyPublished);
        }

        // Atomically claim Node membership at ScopeCore (DG-02); automatically rolls back on error.
        let claim = MountClaimGuard::acquire(&scope.core, self.id)?;

        // Lock Level 1.5 -> Level 2: serialize against concurrent `attach_datagram` / outbound
        // attaches while adopting live standalone ports and switching the scope's `PortSlot` (DG-03).
        scope.ports.mount_onto(self.id, &self.ports, || {
            let mut cores = self
                .scope_cores
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cores.insert(kid, Arc::clone(&scope.core));
        })?;

        claim.commit();
        membership.scopes.insert(kid, scope);
        self.metrics.mounted_scopes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the mounted [`ScopeInstance`] identified by `kid`, if currently mounted on this `Node`.
    #[must_use]
    pub fn scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>> {
        self.membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .scopes
            .get(&kid)
            .cloned()
    }

    /// Returns a point-in-time snapshot of all [`ScopeInstance`]s currently mounted on this `Node`.
    #[must_use]
    pub fn scopes(&self) -> Vec<Arc<ScopeInstance>> {
        self.membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .scopes
            .values()
            .cloned()
            .collect()
    }

    /// Unmounts the scope identified by `kid`, removing it from node demultiplexing and from all
    /// explicit scope lists on attached `DatagramPort`s (Spec §8.2 Rule 4, DG-03, DG-06).
    pub fn remove_scope(&self, kid: ScopeKid) -> Option<Arc<ScopeInstance>> {
        let mut membership = self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scope = membership.scopes.remove(&kid)?;
        {
            let mut cores = self
                .scope_cores
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cores.remove(&kid);
        }
        self.metrics.mounted_scopes.fetch_sub(1, Ordering::Relaxed);
        // Serialize scope detachment, live LinkId handoff, & standalone restore (DG-03/06, R2-DG-02).
        scope.ports.unmount_from(self.id, kid, &self.ports);
        scope.core.release_node(self.id);
        Some(scope)
    }

    /// Admits one inbound pure byte stream, demultiplexing in $O(1)$ by `ScopeKid`.
    pub fn accept_stream<S: IntoStreamHalves>(&self, stream: S) -> Result<(), CoreError> {
        let node_permit = self.pending.try_acquire()?;
        spawn_inbound_stream(
            Arc::clone(&self.resolver) as Arc<dyn ScopeResolver>,
            Arc::clone(&self.runtime.clock),
            Arc::clone(&self.runtime.spawner),
            BoxedStream::from_stream(stream),
            None,
            Some(node_permit),
        );
        Ok(())
    }

    /// Attaches an inbound [`DatagramLink`] node-wide (`node_wide = true`), deduplicating
    /// concurrent attachments of the same [`crate::LinkId`] into one `DatagramPort`/`SlabTable`.
    pub fn attach_datagram<L: DatagramLink>(&self, link: L) -> Result<DatagramIngress, CoreError> {
        if self.pending.is_closed() {
            return Err(CoreError::Closed);
        }
        self.ports.attach_inbound(Arc::new(link), None, true)
    }

    /// Detaches current node-wide inbound ownership (`Node::attach_datagram`) on the
    /// `DatagramPort` identified by `link_id`.
    ///
    /// Returns `true` if `link_id` had active node-wide inbound ownership on a non-closing port
    /// that was cleared, or `false` if no node-wide attachment existed or the port was already
    /// closing (without mutating its recorded close reason).
    ///
    /// Never removes explicit per-scope attachments (`ScopeInstance::attach_datagram`) and never
    /// tears down active circuits sharing `link_id`.
    ///
    /// **Shared-port [`DatagramIngress::closed`] semantics:** If explicit per-scope inbound
    /// owners or active circuits (`outbound_refs > 0`) remain on `link_id`, the port remains
    /// alive and any [`DatagramIngress::closed`] future for `link_id` resolves only once the
    /// underlying `DatagramPort` itself retires (with [`CoreError::Closed`]) or fails (with its
    /// terminal carrier error).
    ///
    /// **Same-tick re-attachment (`CoreError::Busy`):** If no inbound owners and no active
    /// circuits remain, the port retires cleanly with [`CoreError::Closed`]: its
    /// `max_datagram_ports` permit is freed immediately for unrelated [`LinkId`]s and its
    /// 60-second CID quarantine history is preserved, while attempting to re-attach the **exact
    /// same** `link_id`—either inbound via `attach_datagram` or outbound via
    /// [`crate::channel::DatagramCarrier::open_link`] / dialing—before the woken receive pump exits
    /// returns [`CoreError::Busy`]. Once the pump exits (guaranteed once [`DatagramIngress::closed`]
    /// resolves), re-attaching `link_id` succeeds immediately and inherits its quarantine history.
    pub fn detach_datagram(&self, link_id: LinkId) -> bool {
        self.ports
            .detach_inbound(link_id, DetachTarget::NodeWide, None)
    }

    /// Runs a shared inbound Stream listener loop, ignoring per-connection admission errors and
    /// terminating only when `listener.accept()` fails (Spec §8.2 Rule 5).
    pub async fn serve_stream_listener<L: StreamListener>(&self, listener: L) -> CoreError {
        loop {
            match listener.accept().await {
                Ok(stream) => {
                    let _ = self.accept_stream(stream);
                }
                Err(err) => return err,
            }
        }
    }

    /// Runs a shared inbound Datagram listener loop, ignoring per-link admission errors and
    /// terminating only when `listener.accept_link()` fails (Spec §8.2 Rule 5).
    pub async fn serve_datagram_listener<L: DatagramListener>(&self, listener: L) -> CoreError {
        loop {
            match listener.accept_link().await {
                Ok(link) => {
                    let _ = self.attach_datagram(link);
                }
                Err(err) => return err,
            }
        }
    }

    /// Zero-allocation stack-only front-door precheck across all mounted scopes (Spec §8.2 Rule 3).
    ///
    /// Accepts both `SETUP_FWD` (`0x11`) and fragment 0 of `SETUP_FRAG` (`0x15`). Returns `false`
    /// once the node or matching scope closes admission.
    #[must_use]
    pub fn precheck_datagram_setup(&self, wire: &[u8]) -> bool {
        if self.pending.is_closed() {
            return false;
        }
        precheck_datagram_setup_frame(wire, |kid, seg, has_mac2| {
            let Some(scope) = self.resolver.resolve(kid) else {
                return false;
            };
            !scope.pending.is_closed() && scope.cookies.verify_mac1_only(seg, has_mac2)
        })
    }

    /// Closes the shared node ingress gate so `accept_stream` and `attach_datagram` fail with `Closed`.
    ///
    /// Unlike [`Self::begin_shutdown_all`], this closes only shared ingress admission without
    /// shutting down mounted scopes or rejecting subsequent [`Self::add_scope`] calls.
    pub fn close_admission(&self) {
        self.pending.close();
    }

    /// Closes shared node admission ([`Self::close_admission`]), atomically rejects any
    /// concurrent or subsequent [`Self::add_scope`] calls with [`CoreError::Closed`], and invokes
    /// [`ScopeInstance::begin_shutdown`] on every scope currently mounted on this `Node`.
    ///
    /// Unlike [`Self::close_admission`] (which remains unchanged and closes only shared ingress
    /// admission), `begin_shutdown_all` transitions the `Node` into a permanent shutting-down
    /// state so no newly mounted scope can race past shutdown.
    ///
    /// Idempotent and imposes no hard drain timeout (Spec §6.8); callers poll [`Self::is_drained`]
    /// and apply their own outer shutdown deadline if desired.
    pub fn begin_shutdown_all(&self) {
        self.close_admission();
        let scopes: Vec<Arc<ScopeInstance>> = {
            let mut membership = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            membership.shutting_down = true;
            membership.scopes.values().cloned().collect()
        };
        for scope in scopes {
            scope.begin_shutdown();
        }
    }

    /// Returns `true` once all node-level pre-demux pending permits are released AND every
    /// currently mounted [`ScopeInstance`] reports [`ScopeInstance::is_drained`].
    ///
    /// Synchronized via `SeqCst` Dekker ordering against [`Self::close_admission`] /
    /// [`Self::begin_shutdown_all`]: once admission is closed, `is_drained() == true` guarantees
    /// no racing node-level or scope-level permit acquisition can still be in flight.
    ///
    /// **Boundary between [`Self::close_admission`] and [`Self::begin_shutdown_all`]:**
    /// Calling [`Self::close_admission`] closes only shared node ingress (`accept_stream` /
    /// `attach_datagram`); it does **not** shut down mounted scopes and does **not** block
    /// subsequent [`Self::add_scope`] calls (so mounted or newly added scopes may still accept
    /// standalone activity or originate dials). For coordinated whole-node draining where no
    /// mounted or concurrently added scope can escape shutdown, call [`Self::begin_shutdown_all`]
    /// before polling `is_drained()`.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        if self.pending.in_use() != 0 {
            return false;
        }
        let membership = self
            .membership
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        membership.scopes.values().all(|scope| scope.is_drained())
            && self.pending.in_use() == 0
    }

    /// Captures a lock-free atomic telemetry snapshot for this node.
    #[must_use]
    pub fn stats(&self) -> NodeStats {
        self.metrics.snapshot()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // Close node admission, restore all mounted scopes to clean standalone state, shut down
        // all node inbound port ingress (waking/retiring idle pumps), and release Node membership
        // claims so any retained `Arc<ScopeInstance>` can drop cleanly or join a new `Node` (DG-05).
        self.pending.close();

        let scopes: Vec<Arc<ScopeInstance>> = {
            let mut membership = self
                .membership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            membership.shutting_down = true;
            membership.scopes.drain().map(|(_, s)| s).collect()
        };

        {
            let mut cores = self
                .scope_cores
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cores.clear();
        }
        self.metrics.mounted_scopes.store(0, Ordering::Release);

        // Retire all idle inbound ports first, then restore mounted scopes while handing off
        // any still-live (`outbound_refs > 0`) ports and unexpired CID quarantine histories (R2-DG-02/03).
        self.ports.shutdown_ingress();

        for scope in &scopes {
            scope
                .ports
                .unmount_from_dropped_node(self.id, &self.ports);
        }

        for scope in &scopes {
            scope.core.release_node(self.id);
        }

        drop(scopes);
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("limits", &self.limits)
            .field("mounted_scopes", &self.metrics.mounted_scopes.load(Ordering::Relaxed))
            .finish()
    }
}
