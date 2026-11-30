//! Seam 4 Destination endpoint wrapper (`TlsPaddedEndpoint<H: StreamEndpointHandler>`).
//!
//! Enables reverse-direction (`ServerHello + Certificate`) TLS detection, burst chunk
//! splitting, and padding on Destination `B` in both:
//!
//! 1. **Framed fallback mode** ([`TlsPaddedEndpoint::framed`]): Implements
//!    [`StreamEndpointHandler`] directly for symmetric interoperability with
//!    [`crate::FramedTlsPadder`] over standard `confluence-core` `E2eStream`s.
//! 2. **Native `PaddedWriteSink` mode** ([`TlsPaddedEndpoint::native`]): Pairs with
//!    Core PR-0012's `e2e::ST_PAD` (zero Destination deframing required on inbound reads),
//!    flattening outbound `ServerHello + Certificate` bursts via [`StreamEndpointHandler::open`]
//!    or emitting atomic padded writes directly to any [`PaddedWriteSink`] via
//!    [`TlsPaddedEndpoint::bridge_with_sink`].

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;

use confluence_core::CoreError;
use confluence_core::auth::SessionAuth;
use confluence_core::channel::{
    BoxedStream, ChannelCaps, IntoStreamHalves, StreamRead, StreamReadExt, StreamWrite,
    StreamWriteExt,
};
use confluence_core::constants::ST_MAX_BODY;
use confluence_core::handler::StreamEndpointHandler;
use confluence_core::runtime::BoxFuture;

use crate::framed::{EndpointPaddedRead, FramedEndpointWrite};
use crate::policy::{PadderConfig, PadderStats};
use crate::rng::{OsPadRngFactory, PadRngFactory};
use crate::sink::PaddedWriteSink;
use crate::stream::TlsPaddedWrite;

/// Operating mode for [`TlsPaddedEndpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum EndpointMode {
    /// Symmetric 5-byte framed fallback mode pairing with [`crate::FramedTlsPadder`].
    ///
    /// Inbound writes from Originator are deframed (`END_PADDING` -> 0-byte passthrough);
    /// outbound reads from the local backend are TLS-detected, chunk-split, padded, and framed.
    Framed,

    /// Native opcode-level `PaddedWriteSink` (`e2e::ST_PAD`) mode.
    ///
    /// Inbound bytes are raw passthrough (Core already stripped `e2e::ST_PAD`); outbound
    /// `ServerHello + Certificate` bursts are TLS-detected and chunk-split (or emitted via
    /// `PaddedWriteSink::poll_write_padded` when using [`TlsPaddedEndpoint::bridge_with_sink`]).
    Native,
}

/// Seam 4 [`StreamEndpointHandler`] decorator adding reverse-direction (`ServerHello + Cert`)
/// TLS detection, burst chunk-splitting, and padding to any inner endpoint handler `H`.
pub struct TlsPaddedEndpoint<H, F: PadRngFactory = OsPadRngFactory> {
    inner: H,
    mode: EndpointMode,
    config: PadderConfig,
    max_write_size: usize,
    rng_factory: F,
}

impl<H> TlsPaddedEndpoint<H, OsPadRngFactory> {
    /// Creates a `TlsPaddedEndpoint` in **symmetric framed fallback mode**
    /// (interoperating with [`crate::FramedTlsPadder`] over standard `E2eStream`).
    #[must_use]
    pub const fn framed(inner: H, config: PadderConfig) -> Self {
        Self {
            inner,
            mode: EndpointMode::Framed,
            config,
            max_write_size: ST_MAX_BODY,
            rng_factory: OsPadRngFactory,
        }
    }

    /// Creates a `TlsPaddedEndpoint` in **native `PaddedWriteSink` mode**
    /// (for Core PR-0012 `e2e::ST_PAD` sessions with zero wire framing on inbound bytes).
    #[must_use]
    pub const fn native(inner: H, config: PadderConfig) -> Self {
        Self {
            inner,
            mode: EndpointMode::Native,
            config,
            max_write_size: ST_MAX_BODY,
            rng_factory: OsPadRngFactory,
        }
    }
}

impl<H, F: PadRngFactory> TlsPaddedEndpoint<H, F> {
    /// Replaces the per-stream [`PadRngFactory`] (e.g., [`crate::SeededPadRngFactory`]
    /// for deterministic integration tests).
    #[must_use]
    pub fn with_rng_factory<F2: PadRngFactory>(self, rng_factory: F2) -> TlsPaddedEndpoint<H, F2> {
        TlsPaddedEndpoint {
            inner: self.inner,
            mode: self.mode,
            config: self.config,
            max_write_size: self.max_write_size,
            rng_factory,
        }
    }

    /// Overrides the maximum single-record write size budget used for chunking/framing
    /// (defaults to [`ST_MAX_BODY`] = `16_365` B).
    #[must_use]
    pub fn with_max_write_size(mut self, max_write_size: usize) -> Self {
        self.max_write_size = max_write_size.max(1);
        self
    }

    /// Returns the active [`EndpointMode`].
    #[must_use]
    pub const fn mode(&self) -> EndpointMode {
        self.mode
    }

    /// Returns a shared reference to the configured [`PadderConfig`].
    #[must_use]
    pub const fn config(&self) -> &PadderConfig {
        &self.config
    }

    /// Returns a shared reference to the inner [`StreamEndpointHandler`].
    #[must_use]
    pub const fn inner(&self) -> &H {
        &self.inner
    }

    /// Unwraps and returns the inner handler.
    #[must_use]
    pub fn into_inner(self) -> H {
        self.inner
    }
}

impl<H: StreamEndpointHandler, F: PadRngFactory> TlsPaddedEndpoint<H, F> {
    /// Opens the inner endpoint for `auth` and runs a zero-mutex, runtime-agnostic
    /// bidirectional pump bridging `(remote_read, remote_sink)` <-> backend `BoxedStream`.
    ///
    /// - `remote_read -> backend_write`: raw passthrough (Core already stripped Originator's
    ///   `e2e::ST_PAD`) with clean half-close propagation.
    /// - `backend_read -> TlsPaddedWrite<W>`: inspects reverse-direction backend responses
    ///   (e.g., `ServerHello + Certificate`), splits oversized handshake bursts, and emits
    ///   atomic padded writes directly through `remote_sink.poll_write_padded(...)` before
    ///   transitioning permanently to 0-byte passthrough.
    ///
    /// Returns the reverse-direction [`PadderStats`] once both directions finish cleanly.
    pub async fn bridge_with_sink<R, W>(
        &self,
        auth: SessionAuth,
        mut remote_read: R,
        remote_sink: W,
    ) -> Result<PadderStats, CoreError>
    where
        R: StreamRead,
        W: PaddedWriteSink,
    {
        let backend = self.inner.open(auth).await?;
        let (mut backend_read, mut backend_write) = backend.into_halves();
        let rng = self.rng_factory.make_rng();
        let mut padded_sink = TlsPaddedWrite::with_rng(remote_sink, self.config.clone(), rng);

        {
            let mut dir_in = Some(pin!(async {
                copy_stream(&mut remote_read, &mut backend_write).await
            }));
            let mut dir_out = Some(pin!(async {
                copy_stream(&mut backend_read, &mut padded_sink).await
            }));

            poll_fn(|cx| {
                if let Some(fut) = dir_in.as_mut() {
                    if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                        dir_in = None;
                        if let Err(err) = res {
                            dir_out = None;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                if let Some(fut) = dir_out.as_mut() {
                    if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                        dir_out = None;
                        if let Err(err) = res {
                            dir_in = None;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                if dir_in.is_none() && dir_out.is_none() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .await?;
        }

        Ok(padded_sink.stats())
    }
}

async fn copy_stream<R: StreamRead, W: StreamWrite>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), CoreError> {
    let mut buf = vec![0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            writer.flush().await?;
            writer.shutdown().await?;
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
    }
}

impl<H: StreamEndpointHandler, F: PadRngFactory> StreamEndpointHandler for TlsPaddedEndpoint<H, F> {
    fn open(&self, auth: SessionAuth) -> BoxFuture<'_, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            let inner_stream = self.inner.open(auth).await?;
            let caps: ChannelCaps = inner_stream.caps();
            let source_tag = inner_stream.source_tag();
            let (inner_read, inner_write) = inner_stream.into_halves();
            let rng = self.rng_factory.make_rng();

            let (wrapped_read, wrapped_write): (Box<dyn StreamRead>, Box<dyn StreamWrite>) =
                match self.mode {
                    EndpointMode::Framed => (
                        Box::new(EndpointPaddedRead::new(
                            inner_read,
                            self.max_write_size,
                            true,
                            &self.config,
                            rng,
                        )),
                        Box::new(FramedEndpointWrite::new(inner_write)),
                    ),
                    EndpointMode::Native => (
                        Box::new(EndpointPaddedRead::new(
                            inner_read,
                            self.max_write_size,
                            false,
                            &self.config,
                            rng,
                        )),
                        inner_write,
                    ),
                };

            Ok(BoxedStream::from_parts(
                caps,
                source_tag,
                wrapped_read,
                wrapped_write,
            ))
        })
    }
}

impl<H: fmt::Debug, F: PadRngFactory> fmt::Debug for TlsPaddedEndpoint<H, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPaddedEndpoint")
            .field("inner", &self.inner)
            .field("mode", &self.mode)
            .field("config", &self.config)
            .field("max_write_size", &self.max_write_size)
            .finish()
    }
}
