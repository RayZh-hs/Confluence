//! Strictly optional Layer 4 open trait-based host assembly for Confluence
//! (`confluence-std-host`).
//!
//! `confluence-std-host` sits at the top of the `std` dependency DAG with zero reverse dependents
//! in the workspace. Every lower crate (`confluence-core`, `std-util`, `std-tokio`, `std-net`,
//! `std-transport`, `std-policy`, `std-routing`, `std-relay`, `std-edge`) operates completely
//! independently without referencing `confluence-std-host`.
//!
//! # Architecture Highlights
//!
//! - **Zero Closed Enums:** Five open string-keyed trait registries in [`registry`]
//!   ([`IngressDemuxRegistry`], [`CarrierFactoryRegistry`], [`PluginRegistry`], [`EdgeRegistry`],
//!   [`TelemetryRegistry`] / [`AdminRegistry`]) compose arbitrary third-party protocols, carriers,
//!   authorizers, endpoints, transits, and admin commands.
//! - **Object-Safe Carrier Bridges:** [`SharedStreamCarrier`] and [`SharedDatagramCarrier`] erase
//!   Core's RPITIT [`confluence_core::channel::StreamCarrier`]/[`confluence_core::channel::DatagramCarrier`] traits cleanly so Core's
//!   `StaticTransit` / `DynamicTransit` construct directly from named carriers.
//! - **Two-Phase Prepare & Transactional Rollback:** [`HostPlan::prepare`] validates all scopes,
//!   keys, byte-0 predicates, and registry references with zero OS side effects (`--check` safe),
//!   and [`PreparedHost::start`] rolls back every started listener, forwarder, `PublishGuard`, and
//!   mounted scope on partial failure.
//! - **UDP-Alive Graceful Drain:** [`HostRuntime::shutdown`] pauses new admissions while keeping
//!   active UDP RX/TX pumps alive during [`confluence_core::Node::is_drained`] so `ST_FIN` and
//!   `DG_CLOSE` frames flush on the wire.
//! - **Owner-Only `0600` Unix `AdminSocket` (`admin-local`):** Enforces `0600` permissions, kernel
//!   `peer_cred()?.uid() == owner_uid`, `1024 B` max line, and `2 s` monotonic [`confluence_core::runtime::Clock`] timeouts.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

#[cfg(all(feature = "admin-local", unix))]
pub mod admin;
pub mod error;
pub mod keygen;
pub mod plan;
pub mod registry;
pub mod runtime;

pub use error::HostError;
pub use keygen::{GeneratedKeypair, generate_scope_keypair_file, inspect_scope_keypair_file};
pub use plan::{ForwardPlan, HostPlan, PreparedHost, PublicationPlan, ScopePlan};
pub use registry::{
    AdminCommandHandler, AdminContext, AdminRegistry, AuthorizerFactory, CarrierFactoryRegistry,
    CredentialProviderFactory, DatagramCarrierFactory, DatagramEndpointFactory,
    DatagramIngressRoute, DatagramLinkRouteHandler, DatagramListenerStarter,
    DatagramPacketRouteHandler, DatagramRouteTarget, DatagramTransitFactory, DynDatagramCarrier,
    DynStreamCarrier, EdgeBuildContext, EdgeRegistry, IngressDemuxRegistry, ListenerHandle,
    OriginForwardHandle, OriginForwardStarter, PathSourceFactory, PluginRegistry,
    PublicationInventory, PublicationSummary, RevocationStreamFactory, ScopeBuildContext,
    SharedDatagramCarrier, SharedStreamCarrier, StreamCarrierFactory, StreamEndpointFactory,
    StreamIngressRoute, StreamListenerStarter, StreamRouteHandler, StreamTransitFactory,
    TelemetryContributor, TelemetryRegistry, TelemetryValue, dispatch_admin_command,
    make_dynamic_datagram_transit, make_dynamic_stream_transit, make_static_datagram_transit,
    make_static_stream_transit, spawn_tracked_datagram_listener,
};
pub use runtime::{HostRuntime, ShutdownReport};
