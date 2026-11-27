//! Seam 2: Pure single-path routing (`PathSource`) with zero credentials and zero raw downstream addresses.

use std::sync::Arc;

use crate::error::CoreError;
use crate::runtime::BoxFuture;
use crate::types::{Plane, PublicKey};

/// One intermediate named-transit hop along an [`ExplicitPath`].
///
/// Carries only the hop's cryptographic public key and logical transit target name —
/// never credentials or raw downstream network addresses (SSRF-safe by construction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopSpec {
    /// Static public key of intermediate hop `H_i`.
    pub peer: PublicKey,
    /// Logical UTF-8 transit target name published on `H_i` (`1..=255` bytes).
    pub target: String,
}

impl HopSpec {
    /// Creates a new `HopSpec`.
    #[must_use]
    pub fn new(peer: PublicKey, target: impl Into<String>) -> Self {
        Self {
            peer,
            target: target.into(),
        }
    }
}

/// Complete explicit single path supplied to Core for one dial attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitPath {
    /// Caller-assigned path identifier echoed back in [`PathSource::report_outcome`].
    pub id: u64,
    /// Locally registered outbound carrier name used to reach the first hop (or destination).
    pub first_channel: String,
    /// Carrier-specific opaque first-hop locator bytes.
    pub first_locator: Vec<u8>,
    /// Requested minimum wire MTU floor (clamped up to plane minimum during setup).
    pub min_mtu: u16,
    /// Ordered list of intermediate hops (`H_0, ..., H_{N-1}`; empty for direct `A -> B` paths).
    pub hops: Vec<HopSpec>,
}

impl ExplicitPath {
    /// Constructs a direct (`0`-hop) path with default `min_mtu = 0` (clamped to plane floor).
    #[must_use]
    pub fn direct(
        id: u64,
        first_channel: impl Into<String>,
        first_locator: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            id,
            first_channel: first_channel.into(),
            first_locator: first_locator.into(),
            min_mtu: 0,
            hops: Vec::new(),
        }
    }

    /// Sets the requested minimum wire MTU floor on this path.
    #[must_use]
    pub const fn with_min_mtu(mut self, min_mtu: u16) -> Self {
        self.min_mtu = min_mtu;
        self
    }

    /// Sets the ordered intermediate transit hops (`H_0 .. H_{N-1}`).
    #[must_use]
    pub fn with_hops(mut self, hops: Vec<HopSpec>) -> Self {
        self.hops = hops;
        self
    }
}

/// Structured lifecycle and root-cause feedback reported back to [`PathSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathOutcome {
    /// Session confirmed and established with authenticated end-to-end wire MTU `mtu`.
    Established {
        /// Authenticated effective wire MTU across all legs.
        mtu: u16,
    },
    /// Live end-to-end datagram path MTU changed mid-session while staying at or above floor.
    MtuChanged {
        /// Updated effective wire MTU across all legs.
        mtu: u16,
    },
    /// Staging, confirmation, or steady-state session failed abnormally.
    Failed(CoreError),
    /// Session or unconfirmed staged handle closed cleanly.
    Closed,
}

/// Out-of-core pure path selector (Seam 2).
///
/// Supplies one explicit path per dial and receives structured lifecycle outcomes without
/// ever touching credentials or authorization decisions.
///
/// # Combinators & Wrappers
///
/// Core **exclusively** calls [`PathSource::resolve_path_with_min_mtu`] on every non-explicit
/// dial (`dial_stream`, `dial_stream_staged`, `dial_datagram`, `dial_datagram_staged`).
/// Any wrapper, decorator, or combinator delegating to an inner `PathSource` **MUST** override
/// [`PathSource::resolve_path_with_min_mtu`] and forward `min_mtu`; omitting it falls back to
/// the default implementation calling [`PathSource::resolve_path`], silently dropping `min_mtu`
/// even when the inner `PathSource` implements `resolve_path_with_min_mtu`.
pub trait PathSource: Send + Sync + 'static {
    /// Resolves one explicit candidate path to `(peer, endpoint)` on `plane`.
    ///
    /// # Cancellation Safety
    ///
    /// Core bounds path resolution under the scope's configured setup timeout (default
    /// [`crate::constants::SETUP_TIMEOUT`] = `3 s`, configurable in `[1 s, 15 s]` via
    /// [`crate::ScopeBuilder::with_setup_timeout`]) and races it against
    /// [`crate::ScopeInstance::begin_shutdown`], dropping the returned future
    /// immediately if the deadline elapses or the scope shuts down. Implementors MUST ensure
    /// the returned future is cancellation-safe (dropping it mid-flight cleanly cancels or
    /// detaches any in-flight lookup without corrupting internal routing state or leaking permits).
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>>;

    /// Resolves one explicit candidate path to `(peer, endpoint)` on `plane` satisfying
    /// a caller minimum wire MTU floor of `min_mtu` bytes.
    ///
    /// Core invokes this method on every non-explicit dial (`dial_stream`,
    /// `dial_stream_staged`, `dial_datagram`, `dial_datagram_staged`), passing:
    /// - [`crate::constants::STREAM_MIN_MTU`] (`20`) on Stream dials, and
    /// - `caller_min_mtu.max(crate::constants::DATAGRAM_MIN_MTU)` (`>= 1152`) on Datagram dials.
    ///
    /// The default implementation ignores `min_mtu` and delegates to [`Self::resolve_path`],
    /// preserving full source compatibility for leaf implementations that do not filter by MTU.
    ///
    /// # Combinators & Wrappers
    ///
    /// Core **exclusively** invokes `resolve_path_with_min_mtu` (never calling `resolve_path`
    /// directly). Delegating wrappers and combinators MUST override `resolve_path_with_min_mtu`
    /// to forward `min_mtu` to their inner `PathSource`; otherwise `min_mtu` is silently dropped.
    ///
    /// # Cancellation Safety
    ///
    /// Core bounds resolution under the scope's configured setup timeout (default
    /// [`crate::constants::SETUP_TIMEOUT`] = `3 s`, configurable in `[1 s, 15 s]` via
    /// [`crate::ScopeBuilder::with_setup_timeout`]) and races it
    /// against [`crate::ScopeInstance::begin_shutdown`], dropping the returned future immediately
    /// on timeout or shutdown. Implementors MUST ensure the returned future is cancellation-safe.
    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        let _ = min_mtu;
        self.resolve_path(peer, endpoint, plane)
    }

    /// Receives structured outcome notifications for `path_id`.
    fn report_outcome(&self, path_id: u64, outcome: PathOutcome);
}

impl<P: PathSource + ?Sized> PathSource for Arc<P> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path(peer, endpoint, plane)
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        (**self).report_outcome(path_id, outcome)
    }
}

impl PathSource for Box<dyn PathSource> {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path(peer, endpoint, plane)
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        (**self).resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        (**self).report_outcome(path_id, outcome)
    }
}

/// Fail-closed default [`PathSource`] returning [`CoreError::NoPath`] for every resolution.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRoutes;

impl PathSource for NoRoutes {
    fn resolve_path<'a>(
        &'a self,
        _peer: PublicKey,
        _endpoint: &'a str,
        _plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async { Err(CoreError::NoPath) })
    }

    fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::crypto::ScopeKeypair;
    use crate::host::ScopeInstance;
    use crate::testing::TestRuntime;

    struct RecordingMtuPathSource {
        resolve_calls: Mutex<Vec<(PublicKey, String, Plane)>>,
        min_mtu_calls: Mutex<Vec<(PublicKey, String, Plane, u16)>>,
        outcomes: Mutex<Vec<(u64, PathOutcome)>>,
    }

    impl RecordingMtuPathSource {
        fn new() -> Self {
            Self {
                resolve_calls: Mutex::new(Vec::new()),
                min_mtu_calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
            }
        }
    }

    impl PathSource for RecordingMtuPathSource {
        fn resolve_path<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.resolve_calls
                .lock()
                .unwrap()
                .push((peer, endpoint.to_owned(), plane));
            Box::pin(async move { Ok(ExplicitPath::direct(10, "ch", b"loc".to_vec())) })
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.min_mtu_calls
                .lock()
                .unwrap()
                .push((peer, endpoint.to_owned(), plane, min_mtu));
            Box::pin(async move {
                Ok(ExplicitPath::direct(u64::from(min_mtu), "ch", b"loc".to_vec())
                    .with_min_mtu(min_mtu))
            })
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.outcomes.lock().unwrap().push((path_id, outcome));
        }
    }

    struct DelegatingPathSource<P>(P);

    impl<P: PathSource> PathSource for DelegatingPathSource<P> {
        fn resolve_path<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.0.resolve_path(peer, endpoint, plane)
        }

        fn resolve_path_with_min_mtu<'a>(
            &'a self,
            peer: PublicKey,
            endpoint: &'a str,
            plane: Plane,
            min_mtu: u16,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            self.0
                .resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
        }

        fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
            self.0.report_outcome(path_id, outcome);
        }
    }

    struct LegacyOnlyPathSource {
        calls: Mutex<usize>,
    }

    impl PathSource for LegacyOnlyPathSource {
        fn resolve_path<'a>(
            &'a self,
            _peer: PublicKey,
            _endpoint: &'a str,
            _plane: Plane,
        ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
            *self.calls.lock().unwrap() += 1;
            Box::pin(async { Ok(ExplicitPath::direct(77, "legacy", b"loc".to_vec())) })
        }

        fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
    }

    #[test]
    fn path_source_arc_box_dyn_and_combinator_forward_min_mtu_and_outcome() {
        let tr = TestRuntime::new();
        let peer = PublicKey::from_bytes([0x42; 32]);

        // 1. Arc<ConcretePathSource>
        let concrete = Arc::new(RecordingMtuPathSource::new());
        let p1 = tr
            .spawner
            .try_block_on(concrete.resolve_path_with_min_mtu(peer, "ep", Plane::Datagram, 1400))
            .unwrap()
            .unwrap();
        assert_eq!(p1.id, 1400);
        assert_eq!(p1.min_mtu, 1400);
        let p1_plain = tr
            .spawner
            .try_block_on(concrete.resolve_path(peer, "ep", Plane::Stream))
            .unwrap()
            .unwrap();
        assert_eq!(p1_plain.id, 10);
        concrete.report_outcome(1400, PathOutcome::Closed);
        assert_eq!(concrete.min_mtu_calls.lock().unwrap().len(), 1);
        assert_eq!(concrete.min_mtu_calls.lock().unwrap()[0].3, 1400);
        assert_eq!(concrete.resolve_calls.lock().unwrap().len(), 1);
        assert_eq!(
            concrete.outcomes.lock().unwrap().as_slice(),
            &[(1400, PathOutcome::Closed)]
        );

        // 2. Arc<dyn PathSource>
        let dyn_arc: Arc<dyn PathSource> = Arc::clone(&concrete) as Arc<dyn PathSource>;
        let p2 = tr
            .spawner
            .try_block_on(dyn_arc.resolve_path_with_min_mtu(peer, "ep2", Plane::Datagram, 1420))
            .unwrap()
            .unwrap();
        assert_eq!(p2.id, 1420);
        dyn_arc.report_outcome(1420, PathOutcome::Established { mtu: 1420 });

        // 3. Box<dyn PathSource>
        let boxed_inner = Arc::new(RecordingMtuPathSource::new());
        let boxed: Box<dyn PathSource> = Box::new(Arc::clone(&boxed_inner));
        let p3 = tr
            .spawner
            .try_block_on(boxed.resolve_path_with_min_mtu(peer, "ep3", Plane::Datagram, 1440))
            .unwrap()
            .unwrap();
        assert_eq!(p3.id, 1440);
        let _ = tr
            .spawner
            .try_block_on(boxed.resolve_path(peer, "ep3", Plane::Stream))
            .unwrap()
            .unwrap();
        boxed.report_outcome(1440, PathOutcome::Closed);
        assert_eq!(boxed_inner.min_mtu_calls.lock().unwrap()[0].3, 1440);
        assert_eq!(boxed_inner.resolve_calls.lock().unwrap().len(), 1);
        assert_eq!(boxed_inner.outcomes.lock().unwrap().len(), 1);

        // 4. Delegating combinator over Concrete, Arc<Concrete>, Arc<dyn>, and Box<dyn>,
        //    plus wiring into ScopeBuilder::with_path_source.
        let d_conc = DelegatingPathSource(RecordingMtuPathSource::new());
        let pc = tr
            .spawner
            .try_block_on(d_conc.resolve_path_with_min_mtu(peer, "c", Plane::Datagram, 1401))
            .unwrap()
            .unwrap();
        assert_eq!(pc.min_mtu, 1401);

        let d_arc = DelegatingPathSource(Arc::clone(&concrete));
        let pa = tr
            .spawner
            .try_block_on(d_arc.resolve_path_with_min_mtu(peer, "a", Plane::Datagram, 1402))
            .unwrap()
            .unwrap();
        assert_eq!(pa.min_mtu, 1402);

        let d_dyn = DelegatingPathSource(Arc::clone(&dyn_arc));
        let pd = tr
            .spawner
            .try_block_on(d_dyn.resolve_path_with_min_mtu(peer, "d", Plane::Datagram, 1403))
            .unwrap()
            .unwrap();
        assert_eq!(pd.min_mtu, 1403);

        let d_box = DelegatingPathSource(boxed);
        let pb = tr
            .spawner
            .try_block_on(d_box.resolve_path_with_min_mtu(peer, "b", Plane::Datagram, 1404))
            .unwrap()
            .unwrap();
        assert_eq!(pb.min_mtu, 1404);

        // Wire DelegatingPathSource<Box<dyn PathSource>> into ScopeBuilder::with_path_source!
        let scope = ScopeInstance::builder(ScopeKeypair::generate(), tr.runtime.clone())
            .with_path_source(Arc::new(d_box))
            .build();
        // Dial fails at missing carrier "ch", AFTER resolve_path_with_min_mtu forwarded 1450!
        let dial_err = tr
            .spawner
            .try_block_on(scope.dial_datagram(peer, "svc", 1450))
            .unwrap()
            .unwrap_err();
        assert_eq!(dial_err, CoreError::Unpublished);
        assert_eq!(
            boxed_inner.min_mtu_calls.lock().unwrap().last().unwrap().3,
            1450
        );

        // 5. Legacy PathSource (only resolve_path) & NoRoutes default delegation.
        let legacy = LegacyOnlyPathSource {
            calls: Mutex::new(0),
        };
        let leg_path = tr
            .spawner
            .try_block_on(legacy.resolve_path_with_min_mtu(peer, "leg", Plane::Datagram, 1400))
            .unwrap()
            .unwrap();
        assert_eq!(leg_path.id, 77);
        assert_eq!(*legacy.calls.lock().unwrap(), 1);

        assert_eq!(
            tr.spawner
                .try_block_on(NoRoutes.resolve_path(peer, "x", Plane::Stream)),
            Some(Err(CoreError::NoPath))
        );
        assert_eq!(
            tr.spawner.try_block_on(NoRoutes.resolve_path_with_min_mtu(
                peer,
                "x",
                Plane::Datagram,
                1400
            )),
            Some(Err(CoreError::NoPath))
        );
    }
}
