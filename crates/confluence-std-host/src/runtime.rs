//! Coordinated [`HostRuntime`] lifecycle and graceful UDP-alive drain (`shutdown(deadline)`).

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::BTreeMap;
#[cfg(all(feature = "admin-local", unix))]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::runtime::{BoxFuture, Runtime};
use confluence_core::stats::NodeStats;
use confluence_core::{Node, ScopeInstance, ScopeKid};
use confluence_std_util::time::with_clock_deadline;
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

/// Coordination state machine for [`HostRuntime::shutdown`], ensuring concurrent callers
/// share a single Phases 1–5 drain cycle and observe the identical [`ShutdownReport`].
enum ShutdownState {
    Idle,
    InProgress { waiters: Vec<Waker> },
    Done(ShutdownReport),
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

async fn join_all_unit(mut futs: Vec<BoxFuture<'_, ()>>) {
    poll_fn(|cx| {
        let mut idx = 0usize;
        while idx < futs.len() {
            if futs[idx].as_mut().poll(cx).is_ready() {
                drop(futs.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        if futs.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Running host instance managing a [`Node`], mounted [`ScopeInstance`]s, listeners,
/// forwarders, publication guards, open telemetry, and an optional local `0600` admin socket.
///
/// Dropping [`HostRuntime`] without calling [`Self::shutdown`] synchronously initiates
/// [`Node::begin_shutdown_all`], stops all managed listeners and forwarders, closes any active
/// admin socket, and clears held [`confluence_core::PublishGuard`]s so background tasks and the
/// underlying [`Node`] terminate cleanly.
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
    shutdown_state: Mutex<ShutdownState>,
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
            shutdown_state: Mutex::new(ShutdownState::Idle),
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
    /// Concurrent callers share a single execution of Phases 1–5 and receive the exact same
    /// [`ShutdownReport`], preventing a shorter-deadline caller from prematurely stopping UDP
    /// listeners while drain is in progress.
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
    /// 6. Hard-stops listeners (`stop()` + bounded `wait_stopped()`), awaits forwarder drain within
    ///    the remaining `runtime.clock` deadline, and drops all held
    ///    [`confluence_core::PublishGuard`]s cleanly.
    pub async fn shutdown(&self, deadline: Duration) -> ShutdownReport {
        loop {
            enum Role {
                Done(ShutdownReport),
                Leader,
                Wait,
            }

            let role = {
                let mut state = self.shutdown_state.lock();
                match *state {
                    ShutdownState::Done(report) => Role::Done(report),
                    ShutdownState::Idle => {
                        *state = ShutdownState::InProgress {
                            waiters: Vec::new(),
                        };
                        Role::Leader
                    }
                    ShutdownState::InProgress { .. } => Role::Wait,
                }
            };

            match role {
                Role::Done(report) => return report,
                Role::Leader => return self.execute_shutdown_as_leader(deadline).await,
                Role::Wait => {
                    let awaited = poll_fn(|cx| {
                        let mut state = self.shutdown_state.lock();
                        match &mut *state {
                            ShutdownState::Done(report) => Poll::Ready(Some(*report)),
                            ShutdownState::Idle => Poll::Ready(None),
                            ShutdownState::InProgress { waiters } => {
                                if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                                    waiters.push(cx.waker().clone());
                                }
                                Poll::Pending
                            }
                        }
                    })
                    .await;
                    if let Some(report) = awaited {
                        return report;
                    }
                    // Leader was cancelled before finishing; loop to take over or await next leader.
                }
            }
        }
    }

    async fn execute_shutdown_as_leader(&self, deadline: Duration) -> ShutdownReport {
        struct LeaderCancelGuard<'a> {
            state: &'a Mutex<ShutdownState>,
            completed: bool,
        }

        impl Drop for LeaderCancelGuard<'_> {
            fn drop(&mut self) {
                if !self.completed {
                    let waiters = {
                        let mut guard = self.state.lock();
                        match core::mem::replace(&mut *guard, ShutdownState::Idle) {
                            ShutdownState::InProgress { waiters } => waiters,
                            other => {
                                *guard = other;
                                Vec::new()
                            }
                        }
                    };
                    for w in waiters {
                        w.wake();
                    }
                }
            }
        }

        let mut leader_guard = LeaderCancelGuard {
            state: &self.shutdown_state,
            completed: false,
        };

        self.shutdown_requested.store(true, Ordering::Release);
        let started_at = self.runtime.clock.now();
        let hard_deadline = started_at.saturating_add(deadline);
        let mut all_clean = true;

        #[cfg(all(feature = "admin-local", unix))]
        {
            let handle = self.admin_server.lock().take();
            if let Some(srv) = handle
                && with_clock_deadline(self.runtime.clock.as_ref(), hard_deadline, srv.shutdown())
                    .await
                    .is_err()
            {
                all_clean = false;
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
        let phase4_drained = loop {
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
        if !phase4_drained {
            all_clean = false;
        }

        // Phase 5: Now stop listener pumps (including UDP mux RX/TX loops), bound final teardown
        // waits on runtime.clock so shutdown never hangs past deadline, and drop PublishGuards.
        for l in &listeners {
            l.stop();
        }
        if !listeners.is_empty() {
            // Yield once so healthy listener tasks woken by `stop()` can exit cleanly before we
            // test `hard_deadline` (including when `now >= hard_deadline` or `deadline == 0`).
            YieldOnce(false).await;
        }

        let mut pending_waits: Vec<BoxFuture<'_, ()>> = Vec::with_capacity(
            listeners.len() + if phase4_drained { forwards.len() } else { 0 },
        );
        for l in &listeners {
            pending_waits.push(Box::pin(l.wait_stopped()));
        }
        if phase4_drained {
            for f in &forwards {
                pending_waits.push(Box::pin(f.wait_drained()));
            }
        }
        if !pending_waits.is_empty()
            && with_clock_deadline(
                self.runtime.clock.as_ref(),
                hard_deadline,
                join_all_unit(pending_waits),
            )
            .await
            .is_err()
        {
            all_clean = false;
        }

        self.publications.clear();

        let elapsed = self
            .runtime
            .clock
            .now()
            .saturating_duration_since(started_at);
        let report = ShutdownReport {
            drained: all_clean,
            elapsed,
        };

        let waiters = {
            let mut guard = self.shutdown_state.lock();
            match core::mem::replace(&mut *guard, ShutdownState::Done(report)) {
                ShutdownState::InProgress { waiters } => waiters,
                _ => Vec::new(),
            }
        };
        leader_guard.completed = true;
        for w in waiters {
            w.wake();
        }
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

impl Drop for HostRuntime {
    fn drop(&mut self) {
        let already_done = matches!(*self.shutdown_state.lock(), ShutdownState::Done(_));
        self.shutdown_requested.store(true, Ordering::Release);

        #[cfg(all(feature = "admin-local", unix))]
        {
            let srv = self.admin_server.lock().take();
            drop(srv);
        }

        let listeners = {
            let mut guard = self.listeners.lock();
            core::mem::take(&mut *guard)
        };
        let forwards = {
            let mut guard = self.forwards.lock();
            core::mem::take(&mut *guard)
        };

        if !already_done {
            self.node.begin_shutdown_all();
            for l in &listeners {
                l.stop();
            }
            for f in &forwards {
                f.shutdown();
            }
        }

        self.publications.clear();
        drop(listeners);
        drop(forwards);
    }
}
