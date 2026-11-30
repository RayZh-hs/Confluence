//! Decoupled Seam 4 RBAC policy hooks, reactive `SessionAuth` watchers, and runtime-agnostic
//! originator dialer abstractions.
//!
//! All primitives in this module are 100% runtime-agnostic (`#![forbid(unsafe_code)]`, zero
//! `tokio`) and depend strictly on `confluence-core` public seam traits so `confluence-std-edge`
//! composes cleanly with any Seam 2 (`PathSource` / `PathRacer`) or Seam 3 (`Authorizer`)
//! implementation.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use confluence_core::auth::SessionAuth;
use confluence_core::runtime::{BoxFuture, TaskSpawner};
use confluence_core::{CoreError, E2eDatagram, E2eStream, PublicKey, ScopeInstance};
use parking_lot::Mutex;

// ---------------------------------------------------------------------------
// Internal Runtime-Agnostic Cancellation Flag
// ---------------------------------------------------------------------------

/// One-shot runtime-agnostic broadcast notification flag for cancelling background watchers.
pub(crate) struct NotifyFlag {
    triggered: AtomicBool,
    waiters: Mutex<Vec<Waker>>,
}

impl NotifyFlag {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn trigger(&self) {
        if self.triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let to_wake = {
            let mut list = self.waiters.lock();
            core::mem::take(&mut *list)
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    pub(crate) fn poll_triggered(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let mut list = self.waiters.lock();
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        for existing in list.iter_mut() {
            if existing.will_wake(cx.waker()) {
                existing.clone_from(cx.waker());
                return Poll::Pending;
            }
        }
        list.push(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn wait(&self) -> impl Future<Output = ()> + Send + '_ {
        poll_fn(|cx| self.poll_triggered(cx))
    }
}

// ---------------------------------------------------------------------------
// Seam 4 Application RBAC Hook (`SessionPolicyHook`) & Reactive Watcher
// ---------------------------------------------------------------------------

/// Application-layer authorization hook evaluated on Seam 4 `open()` and reactively whenever an
/// in-band lease renewal updates [`SessionAuth`] claims (Zero-Double-Auth App RBAC).
///
/// Implementations can inspect `auth.peer()`, `auth.session_id()`, `auth.target()`, and typed
/// claims via `auth.context::<T>()` or `auth.extensions()`, returning `Err(CoreError::Denied)` or
/// `Err(CoreError::TargetRefused)` to reject or immediately terminate a session.
pub trait SessionPolicyHook: Send + Sync + 'static {
    /// Evaluates the current [`SessionAuth`] snapshot.
    fn evaluate(&self, auth: &SessionAuth) -> Result<(), CoreError>;
}

impl<T: SessionPolicyHook + ?Sized> SessionPolicyHook for Arc<T> {
    fn evaluate(&self, auth: &SessionAuth) -> Result<(), CoreError> {
        (**self).evaluate(auth)
    }
}

/// Shared trait-object alias for [`SessionPolicyHook`].
pub type SharedPolicyHook = Arc<dyn SessionPolicyHook>;

/// Closure adapter implementing [`SessionPolicyHook`] for any
/// `Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static`.
pub struct ClosurePolicyHook<F>(pub F);

impl<F> SessionPolicyHook for ClosurePolicyHook<F>
where
    F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
{
    fn evaluate(&self, auth: &SessionAuth) -> Result<(), CoreError> {
        (self.0)(auth)
    }
}

impl<F> fmt::Debug for ClosurePolicyHook<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClosurePolicyHook").finish_non_exhaustive()
    }
}

/// Wraps an inline closure into a [`SharedPolicyHook`].
#[must_use]
pub fn policy_hook<F>(f: F) -> SharedPolicyHook
where
    F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
{
    Arc::new(ClosurePolicyHook(f))
}

/// RAII guard cancelling a spawned [`spawn_auth_watcher`] task when dropped.
pub struct AuthWatchGuard {
    cancel: Arc<NotifyFlag>,
}

impl AuthWatchGuard {
    /// Signals the background auth watcher task to exit immediately.
    pub fn cancel(&self) {
        self.cancel.trigger();
    }
}

impl Drop for AuthWatchGuard {
    fn drop(&mut self) {
        self.cancel.trigger();
    }
}

impl fmt::Debug for AuthWatchGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthWatchGuard")
            .field("cancelled", &self.cancel.is_triggered())
            .finish()
    }
}

/// Spawns a reactive background watcher on `spawner` monitoring `auth.changed().await`.
///
/// Whenever an in-band lease renewal updates `auth`, `hook.evaluate(&auth)` is re-run; if it
/// fails (e.g., claim downgrade or revocation), `on_abort(err)` is invoked immediately so the
/// owning flow aborts without waiting for the next data packet.
///
/// Exits cleanly without invoking `on_abort` when `auth.changed().await` returns `false` (once
/// Core closes the owning session, letting Core's bridge supervisor drain clean half-close data
/// or abort immediately on fatal/revoked/expired errors) or when cancelled via [`AuthWatchGuard`].
pub fn spawn_auth_watcher<F>(
    spawner: &dyn TaskSpawner,
    mut auth: SessionAuth,
    hook: Arc<dyn SessionPolicyHook>,
    on_abort: F,
) -> AuthWatchGuard
where
    F: FnOnce(CoreError) + Send + 'static,
{
    let cancel = Arc::new(NotifyFlag::new());
    let task_cancel = Arc::clone(&cancel);

    spawner.spawn(Box::pin(async move {
        let mut on_abort = Some(on_abort);
        loop {
            let changed = {
                let mut cancel_fut = pin!(task_cancel.wait());
                let mut change_fut = pin!(auth.changed());
                let outcome = poll_fn(|cx| {
                    if cancel_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    if let Poll::Ready(res) = change_fut.as_mut().poll(cx) {
                        return Poll::Ready(Some(res));
                    }
                    Poll::Pending
                })
                .await;
                match outcome {
                    Some(changed) => changed,
                    None => return,
                }
            };

            if !changed {
                return;
            }

            if let Err(err) = hook.evaluate(&auth) {
                if let Some(cb) = on_abort.take() {
                    cb(err);
                }
                return;
            }
        }
    }));

    AuthWatchGuard { cancel }
}

// ---------------------------------------------------------------------------
// Internal Shared Auth State for Poll-Driven Endpoints
// ---------------------------------------------------------------------------

#[cfg_attr(
    not(any(
        feature = "tcp-forward",
        feature = "udp-forward",
        feature = "tun-l3",
        feature = "nested-overlay"
    )),
    allow(dead_code)
)]
pub(crate) struct SharedAuthAbort {
    pub(crate) hook: SharedPolicyHook,
    aborted: AtomicBool,
    reason: Mutex<Option<CoreError>>,
    pub(crate) notify: NotifyFlag,
}

#[cfg_attr(
    not(any(
        feature = "tcp-forward",
        feature = "udp-forward",
        feature = "tun-l3",
        feature = "nested-overlay"
    )),
    allow(dead_code)
)]
impl SharedAuthAbort {
    pub(crate) fn new(hook: SharedPolicyHook) -> Arc<Self> {
        Arc::new(Self {
            hook,
            aborted: AtomicBool::new(false),
            reason: Mutex::new(None),
            notify: NotifyFlag::new(),
        })
    }

    #[inline]
    pub(crate) fn current_abort(&self) -> Option<CoreError> {
        if !self.aborted.load(Ordering::Acquire) {
            return None;
        }
        Some(self.reason.lock().clone().unwrap_or(CoreError::Denied))
    }

    pub(crate) fn record_abort(&self, err: CoreError) -> CoreError {
        let mut guard = self.reason.lock();
        let recorded = match guard.as_ref() {
            Some(existing) => existing.clone(),
            None => {
                *guard = Some(err.clone());
                err
            }
        };
        self.aborted.store(true, Ordering::Release);
        drop(guard);
        self.notify.trigger();
        recorded
    }
}

// ---------------------------------------------------------------------------
// Runtime-Agnostic Stream & Datagram Dialer Abstractions
// ---------------------------------------------------------------------------

/// Runtime-agnostic outbound [`E2eStream`] dialer (Seam 4 Originator).
///
/// Implemented directly for [`ScopeInstance`] (so `Arc<ScopeInstance>` works out of the box) and
/// via [`stream_dialer`] for custom closures (e.g., `confluence-std-routing::PathRacer`).
pub trait StreamDialer: Send + Sync + 'static {
    /// Dials an established end-to-end encrypted [`E2eStream`] to `(peer, endpoint)`.
    fn dial_stream<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<E2eStream, CoreError>>;
}

impl<T: StreamDialer + ?Sized> StreamDialer for Arc<T> {
    fn dial_stream<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<E2eStream, CoreError>> {
        (**self).dial_stream(peer, endpoint)
    }
}

impl StreamDialer for ScopeInstance {
    fn dial_stream<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<E2eStream, CoreError>> {
        Box::pin(async move { ScopeInstance::dial_stream(self, peer, endpoint).await })
    }
}

/// Runtime-agnostic outbound [`E2eDatagram`] dialer (Seam 4 Originator).
///
/// Implemented directly for [`ScopeInstance`] and via [`datagram_dialer`] for custom closures.
pub trait DatagramDialer: Send + Sync + 'static {
    /// Dials an established end-to-end encrypted [`E2eDatagram`] to `(peer, endpoint)` with at
    /// least `min_mtu` wire path MTU.
    fn dial_datagram<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<E2eDatagram, CoreError>>;
}

impl<T: DatagramDialer + ?Sized> DatagramDialer for Arc<T> {
    fn dial_datagram<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<E2eDatagram, CoreError>> {
        (**self).dial_datagram(peer, endpoint, min_mtu)
    }
}

impl DatagramDialer for ScopeInstance {
    fn dial_datagram<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<E2eDatagram, CoreError>> {
        Box::pin(async move { ScopeInstance::dial_datagram(self, peer, endpoint, min_mtu).await })
    }
}

/// Newtype wrapper around an `Arc<ScopeInstance>` implementing [`StreamDialer`] and
/// [`DatagramDialer`].
#[derive(Clone)]
pub struct ScopeDialer(pub Arc<ScopeInstance>);

impl ScopeDialer {
    /// Wraps `scope` as a shared [`StreamDialer`] / [`DatagramDialer`].
    #[must_use]
    pub const fn new(scope: Arc<ScopeInstance>) -> Self {
        Self(scope)
    }
}

impl StreamDialer for ScopeDialer {
    fn dial_stream<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<E2eStream, CoreError>> {
        self.0.dial_stream(peer, endpoint)
    }
}

impl DatagramDialer for ScopeDialer {
    fn dial_datagram<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<E2eDatagram, CoreError>> {
        self.0.dial_datagram(peer, endpoint, min_mtu)
    }
}

impl fmt::Debug for ScopeDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeDialer")
            .field("scope_kid", &self.0.scope_kid())
            .finish()
    }
}

/// Closure adapter implementing [`StreamDialer`].
pub struct StreamDialerFn<F>(pub F);

impl<F, Fut> StreamDialer for StreamDialerFn<F>
where
    F: Fn(PublicKey, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eStream, CoreError>> + Send + 'static,
{
    fn dial_stream<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<E2eStream, CoreError>> {
        let ep = endpoint.to_owned();
        Box::pin((self.0)(peer, ep))
    }
}

impl<F> fmt::Debug for StreamDialerFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamDialerFn").finish_non_exhaustive()
    }
}

/// Wraps an async closure `(PublicKey, String) -> Future<Output = Result<E2eStream, CoreError>>`
/// into an `Arc<dyn StreamDialer>`.
#[must_use]
pub fn stream_dialer<F, Fut>(f: F) -> Arc<dyn StreamDialer>
where
    F: Fn(PublicKey, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eStream, CoreError>> + Send + 'static,
{
    Arc::new(StreamDialerFn(f))
}

/// Closure adapter implementing [`DatagramDialer`].
pub struct DatagramDialerFn<F>(pub F);

impl<F, Fut> DatagramDialer for DatagramDialerFn<F>
where
    F: Fn(PublicKey, String, u16) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eDatagram, CoreError>> + Send + 'static,
{
    fn dial_datagram<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<E2eDatagram, CoreError>> {
        let ep = endpoint.to_owned();
        Box::pin((self.0)(peer, ep, min_mtu))
    }
}

impl<F> fmt::Debug for DatagramDialerFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramDialerFn").finish_non_exhaustive()
    }
}

/// Wraps an async closure `(PublicKey, String, u16) -> Future<Output = Result<E2eDatagram, CoreError>>`
/// into an `Arc<dyn DatagramDialer>`.
#[must_use]
pub fn datagram_dialer<F, Fut>(f: F) -> Arc<dyn DatagramDialer>
where
    F: Fn(PublicKey, String, u16) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E2eDatagram, CoreError>> + Send + 'static,
{
    Arc::new(DatagramDialerFn(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use confluence_core::ScopeKeypair;
    use confluence_core::auth::AuthExtensions;
    use confluence_core::testing::TestRuntime;

    #[test]
    fn se04_spawn_auth_watcher_does_not_abort_when_auth_channel_closes_cleanly() {
        let tr = TestRuntime::new();
        // Standalone `SessionAuth::new` has no active renewal sender, so `auth.changed().await`
        // resolves immediately to `false` (matching clean session closure).
        let auth = SessionAuth::new(ScopeKeypair::generate().public_key(), AuthExtensions::empty());
        let aborted = Arc::new(AtomicBool::new(false));
        let aborted_cb = Arc::clone(&aborted);

        let _guard = spawn_auth_watcher(
            tr.runtime.spawner.as_ref(),
            auth,
            policy_hook(|_| Ok(())),
            move |_err| {
                aborted_cb.store(true, Ordering::Release);
            },
        );

        tr.spawner.drive_until_idle();
        assert!(
            !aborted.load(Ordering::Acquire),
            "spawn_auth_watcher must exit cleanly without invoking on_abort when SessionAuth::changed() returns false"
        );
    }
}
