//! Seam 4: Terminal endpoint handlers and named transit forwarders.

use std::sync::Arc;

use crate::error::CoreError;
use crate::runtime::BoxFuture;
use crate::seam::auth::SessionAuth;
use crate::seam::channel::{
    BoxedStream, ChannelCaps, DatagramCarrier, DatagramLink, MtuWatch, StreamCarrier,
};

/// Terminal Stream endpoint handler invoked on Destination `B` strictly after 1.0 RTT confirmation.
pub trait StreamEndpointHandler: Send + Sync + 'static {
    /// Opens the local service stream for an authenticated and confirmed session.
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>>;
}

impl<T: StreamEndpointHandler + ?Sized> StreamEndpointHandler for Arc<T> {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        (**self).open(auth)
    }
}

/// Terminal Datagram endpoint handler invoked on Destination `B` strictly after 1.0 RTT confirmation.
pub trait DatagramEndpointHandler: Send + Sync + 'static {
    /// Opens the local datagram target link for an authenticated and confirmed session,
    /// receiving a live [`MtuWatch`] tracking the session's maximum end-to-end
    /// **application payload** size in bytes (`path_mtu.saturating_sub(DG_OVERHEAD)`).
    ///
    /// - **Initial value (provisional until reconciled):** Initialized to
    ///   `min(forwarded_mtu, inbound_mtu).saturating_sub(DG_OVERHEAD)` (`>= 1122`), where
    ///   `forwarded_mtu` originates from the unauthenticated cleartext `ForwardHeader.max_mtu`
    ///   clamped by local `inbound_mtu`. Immediately upon entering steady state, Originator's
    ///   startup authenticated path-minimum `e2e::DG_MTU` reconciles `payload_mtu` to the true
    ///   authenticated end-to-end bottleneck payload MTU, followed by every subsequent local
    ///   or remote live path-MTU change.
    /// - **Lifecycle:** Core's session worker owns the backing [`crate::channel::MtuSender`]
    ///   exclusively and drops it immediately upon entering teardown (strictly before best-effort
    ///   `DG_CLOSE` network sends), or immediately if `open` returns `Err`, times out, or is
    ///   aborted before entering steady state; `payload_mtu.changed().await` resolves to `None`
    ///   promptly in all termination cases.
    fn open(
        &self,
        auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>>;
}

impl<T: DatagramEndpointHandler + ?Sized> DatagramEndpointHandler for Arc<T> {
    fn open(
        &self,
        auth: SessionAuth,
        payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        (**self).open(auth, payload_mtu)
    }
}

/// Named Stream transit forwarder published on intermediate hop `H`.
pub trait StreamTransitHandler: Send + Sync + 'static {
    /// Returns the outbound carrier's capabilities and live MTU watch.
    fn caps(&self) -> ChannelCaps;

    /// Opens an outbound stream toward the next hop for `target` (the exact name or matched prefix suffix).
    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}

impl<T: StreamTransitHandler + ?Sized> StreamTransitHandler for Arc<T> {
    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        (**self).open(target, auth)
    }
}

/// Named Datagram transit forwarder published on intermediate hop `H`.
///
/// Designed to return shared 1:N neighbor [`DatagramLink`] handles multiplexed by `DatagramPort`.
pub trait DatagramTransitHandler: Send + Sync + 'static {
    /// Returns the outbound carrier's capabilities and live MTU watch.
    fn caps(&self) -> ChannelCaps;

    /// Opens or returns a shared outbound datagram link toward the next hop for `target`.
    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>>;
}

impl<T: DatagramTransitHandler + ?Sized> DatagramTransitHandler for Arc<T> {
    fn caps(&self) -> ChannelCaps {
        (**self).caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        (**self).open(target, auth)
    }
}

/// Built-in transit handler binding a pure carrier to one fixed opaque locator (ignoring `target`).
pub struct StaticTransit<C> {
    carrier: Arc<C>,
    locator: Vec<u8>,
}

impl<C> StaticTransit<C> {
    /// Creates a `StaticTransit` forwarding every admitted circuit to `locator` over `carrier`.
    #[must_use]
    pub fn new(carrier: Arc<C>, locator: impl Into<Vec<u8>>) -> Self {
        Self {
            carrier,
            locator: locator.into(),
        }
    }

    /// Returns the configured fixed locator bytes.
    #[must_use]
    pub fn locator(&self) -> &[u8] {
        &self.locator
    }
}

impl<C: StreamCarrier> StreamTransitHandler for StaticTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open<'a>(
        &'a self,
        _target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let stream = self.carrier.dial_stream(&self.locator).await?;
            Ok(BoxedStream::from_stream(stream))
        })
    }
}

impl<C: DatagramCarrier> DatagramTransitHandler for StaticTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open<'a>(
        &'a self,
        _target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let link = self.carrier.open_link(&self.locator).await?;
            Ok(Arc::new(link) as Arc<dyn DatagramLink>)
        })
    }
}

/// Built-in transit handler forwarding `target.as_bytes()` directly as the carrier locator.
pub struct DynamicTransit<C> {
    carrier: Arc<C>,
}

impl<C> DynamicTransit<C> {
    /// Creates a `DynamicTransit` routing each admitted `target` suffix to `carrier`.
    #[must_use]
    pub fn new(carrier: Arc<C>) -> Self {
        Self { carrier }
    }
}

impl<C: StreamCarrier> StreamTransitHandler for DynamicTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let stream = self.carrier.dial_stream(target.as_bytes()).await?;
            Ok(BoxedStream::from_stream(stream))
        })
    }
}

impl<C: DatagramCarrier> DatagramTransitHandler for DynamicTransit<C> {
    fn caps(&self) -> ChannelCaps {
        self.carrier.caps()
    }

    fn open<'a>(
        &'a self,
        target: &'a str,
        _auth: SessionAuth,
    ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let link = self.carrier.open_link(target.as_bytes()).await?;
            Ok(Arc::new(link) as Arc<dyn DatagramLink>)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::seam::auth::AuthExtensions;
    use crate::testing::{
        MemoryDatagramPair, MemoryStreamPair, TestSpawner, memory_datagram_channel,
        memory_stream_channel,
    };
    use crate::types::PublicKey;

    struct DummyStEp;
    impl StreamEndpointHandler for DummyStEp {
        fn open(&self, _auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
            Box::pin(async { Ok(BoxedStream::from_stream(MemoryStreamPair::pair(4096).a)) })
        }
    }

    struct DummyDgEp;
    impl DatagramEndpointHandler for DummyDgEp {
        fn open(
            &self,
            _auth: SessionAuth,
            _payload_mtu: MtuWatch,
        ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async { Ok(MemoryDatagramPair::pair(1400).a as Arc<dyn DatagramLink>) })
        }
    }

    struct DummyStTr;
    impl StreamTransitHandler for DummyStTr {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(4096, true)
        }
        fn open<'a>(
            &'a self,
            _target: &'a str,
            _auth: SessionAuth,
        ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
            Box::pin(async { Ok(BoxedStream::from_stream(MemoryStreamPair::pair(4096).a)) })
        }
    }

    struct DummyDgTr;
    impl DatagramTransitHandler for DummyDgTr {
        fn caps(&self) -> ChannelCaps {
            ChannelCaps::fixed(1400, false)
        }
        fn open<'a>(
            &'a self,
            _target: &'a str,
            _auth: SessionAuth,
        ) -> BoxFuture<'a, Result<Arc<dyn DatagramLink>, CoreError>> {
            Box::pin(async { Ok(MemoryDatagramPair::pair(1400).a as Arc<dyn DatagramLink>) })
        }
    }

    #[test]
    fn blanket_arc_seam4_handlers_and_static_dynamic_transit_ambiguity_free() {
        let spawner = TestSpawner::new();
        let auth = SessionAuth::new(PublicKey::from_bytes([5u8; 32]), AuthExtensions::empty());

        // StreamEndpointHandler: Arc<Concrete> and Arc<dyn>.
        let se_arc = Arc::new(DummyStEp);
        let se_dyn: Arc<dyn StreamEndpointHandler> =
            Arc::clone(&se_arc) as Arc<dyn StreamEndpointHandler>;
        assert!(spawner.try_block_on(se_arc.open(auth.clone())).unwrap().is_ok());
        assert!(spawner.try_block_on(se_dyn.open(auth.clone())).unwrap().is_ok());

        // DatagramEndpointHandler: Arc<Concrete> and Arc<dyn>.
        let de_arc = Arc::new(DummyDgEp);
        let de_dyn: Arc<dyn DatagramEndpointHandler> =
            Arc::clone(&de_arc) as Arc<dyn DatagramEndpointHandler>;
        assert!(
            spawner
                .try_block_on(de_arc.open(auth.clone(), MtuWatch::fixed(1370)))
                .unwrap()
                .is_ok()
        );
        assert!(
            spawner
                .try_block_on(de_dyn.open(auth.clone(), MtuWatch::fixed(1370)))
                .unwrap()
                .is_ok()
        );

        // StreamTransitHandler: Arc<Concrete> and Arc<dyn>.
        let st_arc = Arc::new(DummyStTr);
        let st_dyn: Arc<dyn StreamTransitHandler> =
            Arc::clone(&st_arc) as Arc<dyn StreamTransitHandler>;
        assert_eq!(st_arc.caps().mtu(), 4096);
        assert_eq!(st_dyn.caps().mtu(), 4096);
        assert!(spawner.try_block_on(st_arc.open("nxt", auth.clone())).unwrap().is_ok());
        assert!(spawner.try_block_on(st_dyn.open("nxt", auth.clone())).unwrap().is_ok());

        // DatagramTransitHandler: Arc<Concrete> and Arc<dyn>.
        let dt_arc = Arc::new(DummyDgTr);
        let dt_dyn: Arc<dyn DatagramTransitHandler> =
            Arc::clone(&dt_arc) as Arc<dyn DatagramTransitHandler>;
        assert_eq!(dt_arc.caps().mtu(), 1400);
        assert_eq!(dt_dyn.caps().mtu(), 1400);
        assert!(spawner.try_block_on(dt_arc.open("nxt", auth.clone())).unwrap().is_ok());
        assert!(spawner.try_block_on(dt_dyn.open("nxt", auth.clone())).unwrap().is_ok());

        // Ambiguity-free StaticTransit & DynamicTransit over Arc<Memory*Carrier> and Arc<StaticTransit<...>>.
        let (mc_st, _ml_st, _) = memory_stream_channel(8192);
        let mc_st = Arc::new(mc_st);
        let static_st = Arc::new(StaticTransit::new(Arc::clone(&mc_st), b"dest".to_vec()));
        let dyn_st = Arc::new(DynamicTransit::new(Arc::clone(&mc_st)));
        assert_eq!(static_st.caps().mtu(), 8192);
        assert_eq!(dyn_st.caps().mtu(), 8192);
        assert!(spawner.try_block_on(static_st.open("x", auth.clone())).unwrap().is_ok());
        assert!(spawner.try_block_on(dyn_st.open("dest", auth.clone())).unwrap().is_ok());

        let (mc_dg, _ml_dg, _) = memory_datagram_channel(1500);
        let mc_dg = Arc::new(mc_dg);
        let static_dg = Arc::new(StaticTransit::new(Arc::clone(&mc_dg), b"dest".to_vec()));
        let dyn_dg = Arc::new(DynamicTransit::new(Arc::clone(&mc_dg)));
        assert_eq!(static_dg.caps().mtu(), 1500);
        assert_eq!(dyn_dg.caps().mtu(), 1500);
        assert!(spawner.try_block_on(static_dg.open("x", auth.clone())).unwrap().is_ok());
        assert!(spawner.try_block_on(dyn_dg.open("dest", auth)).unwrap().is_ok());
    }
}
