//! Coordinated [`HostRuntime`] lifecycle and graceful UDP-alive drain (`shutdown(deadline)`).

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;
#[cfg(all(feature = "admin-local", unix))]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::runtime::Runtime;
use confluence_core::stats::NodeStats;
use confluence_core::{Node, ScopeInstance, ScopeKid};
use parking_lot::Mutex;

#[cfg(all(feature = "admin-local", unix))]
use crate::admin::AdminServerHandle;
#[cfg(all(feature = "admin-local", unix))]
use crate::error::HostError;
use crate::registry::{
    AdminContext, AdminRegistry, ListenerHandle, OriginForwardHandle, PublicationInventory,
    PublicationSummary, TelemetryRegistry, TelemetryValue,
};

/// Polling interval while waiting for Core scopes and forwarders to drain.
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Result of a coordinated [`HostRuntime::shutdown`] drain cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// `true` if [`Node::is_drained`] and all managed forwarders drained before `deadline`.
    pub drained: bool,
    /// Elapsed monotonic duration measured on the host [`Runtime::clock`].
    pub elapsed: Duration,
}

/// Running host instance managing a [`Node`], mounted [`ScopeInstance`]s, listeners,
/// forwarders, publication guards, open telemetry, and an optional local `0600` admin socket.
pub struct HostRuntime {
    node: Arc<Node>,
    runtime: Runtime,
    scope_aliases: BTreeMap<String, ScopeKid>,
    publications: Arc<PublicationInventory>,
    listeners: Mutex<Vec<ListenerHandle>>,
    forwards: Arc<Mutex<Vec<OriginForwardHandle>>>,
    telemetry: Arc<TelemetryRegistry>,
    admin_registry: Arc<AdminRegistry>,
    admin_context: Arc<AdminContext>,
    #[cfg(all(feature = "admin-local", unix))]
    admin_server: Mutex<Option<AdminServerHandle>>,
    shutdown_requested: Arc<AtomicBool>,
    shutdown_report: Mutex<Option<ShutdownReport>>,
}

impl fmt::Debug for HostRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRuntime")
            .field("mounted_scopes", &self.node.scopes().len())
            .field("publications", &self.publications.len())
            .field("listeners", &self.listeners.lock().len())
            .field("forwards", &self.forwards.lock().len())
            .finish()
    }
}

impl HostRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        node: Arc<Node>,
        runtime: Runtime,
        scope_aliases: BTreeMap<String, ScopeKid>,
        publications: Arc<PublicationInventory>,
        listeners: Vec<ListenerHandle>,
        forwards: Arc<Mutex<Vec<OriginForwardHandle>>>,
        telemetry: Arc<TelemetryRegistry>,
        admin_registry: Arc<AdminRegistry>,
        admin_context: Arc<AdminContext>,
        #[cfg(all(feature = "admin-local", unix))] admin_server: Option<AdminServerHandle>,
        shutdown_requested: Arc<AtomicBool>,
    ) -> Self {
        Self {
            node,
            runtime,
            scope_aliases,
            publications,
            listeners: Mutex::new(listeners),
            forwards,
            telemetry,
            admin_registry,
            admin_context,
            #[cfg(all(feature = "admin-local", unix))]
            admin_server: Mutex::new(admin_server),
            shutdown_requested,
            shutdown_report: Mutex::new(None),
        }
    }

    /// Returns the underlying Confluence Core [`Node`].
    #[must_use]
    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// Returns the shared host [`Runtime`].
    #[must_use]
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Looks up a mounted [`ScopeInstance`] by its logical plan alias.
    #[must_use]
    pub fn scope(&self, alias: &str) -> Option<Arc<ScopeInstance>> {
        let kid = *self.scope_aliases.get(alias)?;
        self.node.scope(kid)
    }

    /// Returns the [`ScopeKid`] registered for `alias`.
    #[must_use]
    pub fn scope_kid(&self, alias: &str) -> Option<ScopeKid> {
        self.scope_aliases.get(alias).copied()
    }

    /// Returns the bound local admin Unix socket path, if active.
    #[cfg(all(feature = "admin-local", unix))]
    #[must_use]
    pub fn admin_socket_path(&self) -> Option<std::path::PathBuf> {
        self.admin_server
            .lock()
            .as_ref()
            .map(|s| s.path().to_path_buf())
    }

    /// Snapshots [`NodeStats`].
    #[must_use]
    pub fn node_stats(&self) -> NodeStats {
        self.node.stats()
    }

    /// Lists active Endpoint and Transit publications owned by [`PublicationInventory`].
    #[must_use]
    pub fn publications(&self) -> Vec<PublicationSummary> {
        self.publications.list()
    }

    /// Borrows the [`PublicationInventory`].
    #[must_use]
    pub fn publication_inventory(&self) -> &Arc<PublicationInventory> {
        &self.publications
    }

    /// Collects all registered [`TelemetryRegistry`] contributor snapshots.
    #[must_use]
    pub fn telemetry(&self) -> BTreeMap<String, TelemetryValue> {
        self.telemetry.collect()
    }

    /// Borrows the weak-safe [`AdminContext`] and [`AdminRegistry`].
    #[must_use]
    pub fn admin(&self) -> (&Arc<AdminContext>, &Arc<AdminRegistry>) {
        (&self.admin_context, &self.admin_registry)
    }

    /// Returns `true` if graceful shutdown was triggered (e.g. via `shutdown` admin command or
    /// [`Self::shutdown`]).
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::Acquire)
    }

    /// Unpublishes a target by dropping its [`confluence_core::PublishGuard`].
    pub fn unpublish(&self, alias: &str, target: &str, is_transit: bool) -> usize {
        let Some(kid) = self.scope_kid(alias) else {
            return 0;
        };
        self.publications.unpublish(kid, target, is_transit)
    }

    /// Executes coordinated graceful shutdown within `deadline` (Keep-UDP-Links-Alive-During-Drain):
    ///
    /// 1. Closes the local admin socket (if active) so no new control mutations race drain.
    /// 2. Calls [`Node::begin_shutdown_all`] (cancels pending setups in `0 ms`, triggers `ST_FIN`
    ///    and `DG_CLOSE` close frames while keeping draining Stream Renewal auth open).
    /// 3. Calls [`ListenerHandle::stop_accepting`] on inbound listeners so new connections/peers
    ///    stop **without** killing active UDP RX/TX pumps, letting `ST_FIN` and `DG_CLOSE` flush on
    ///    the wire.
    /// 4. Shuts down managed originator forwarders.
    /// 5. Polls [`Node::is_drained`] and forwarder drain state on `runtime.clock` until drained or
    ///    `deadline` elapses.
    /// 6. Hard-stops listeners (`stop()` + `wait_stopped().await`), waits for forwarders, and drops
    ///    all held [`confluence_core::PublishGuard`]s cleanly.
    pub async fn shutdown(&self, deadline: Duration) -> ShutdownReport {
        if let Some(prev) = *self.shutdown_report.lock() {
            return prev;
        }

        self.shutdown_requested.store(true, Ordering::Release);
        let started_at = self.runtime.clock.now();

        #[cfg(all(feature = "admin-local", unix))]
        {
            let handle = self.admin_server.lock().take();
            if let Some(srv) = handle {
                srv.shutdown().await;
            }
        }

        // Phase 1: Fence node, cancel setups in 0 ms, initiate ST_FIN & DG_CLOSE frames.
        self.node.begin_shutdown_all();

        // Phase 2: Pause new inbound admissions while keeping active UDP pumps alive during drain.
        let listeners: Vec<ListenerHandle> = self.listeners.lock().clone();
        for l in &listeners {
            l.stop_accepting();
        }

        // Phase 3: Stop accepting new local forwarded flows.
        let forwards: Vec<OriginForwardHandle> = self.forwards.lock().clone();
        for f in &forwards {
            f.shutdown();
        }

        // Phase 4: Wait until Node & forwarders drain, or deadline elapses on runtime.clock.
        let hard_deadline = started_at.saturating_add(deadline);
        let drained = loop {
            let node_done = self.node.is_drained();
            let fwd_done = forwards.iter().all(OriginForwardHandle::is_drained);
            if node_done && fwd_done {
                break true;
            }
            let now = self.runtime.clock.now();
            if now >= hard_deadline {
                break false;
            }
            let remaining = hard_deadline.saturating_duration_since(now);
            let step = remaining.min(DRAIN_POLL_INTERVAL);
            self.runtime.clock.sleep(step).await;
        };

        // Phase 5: Now stop listener pumps (including UDP mux RX/TX loops) and drop PublishGuards.
        for l in &listeners {
            l.stop();
        }
        for l in &listeners {
            l.wait_stopped().await;
        }
        if drained {
            for f in &forwards {
                f.wait_drained().await;
            }
        }
        self.publications.clear();

        let elapsed = self
            .runtime
            .clock
            .now()
            .saturating_duration_since(started_at);
        let report = ShutdownReport { drained, elapsed };
        *self.shutdown_report.lock() = Some(report);
        report
    }

    /// Convenience helper sending an admin command to the bound Unix admin socket (when active).
    #[cfg(all(feature = "admin-local", unix))]
    pub async fn send_admin_command(
        &self,
        path: &Path,
        command: &str,
    ) -> Result<String, HostError> {
        crate::admin::send_admin_command(path, command, self.runtime.clock.as_ref()).await
    }
}
