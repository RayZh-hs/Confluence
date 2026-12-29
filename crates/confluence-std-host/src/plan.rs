//! Two-phase [`HostPlan::prepare`] (zero OS side effects) and transactional
//! [`PreparedHost::start`] with automatic rollback on partial startup failure.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use confluence_core::auth::{Authorizer, CredentialProvider, IntersectAuthorizer, NoPsk, PskProvider};
use confluence_core::constants::{COOKIE_ROTATION_INTERVAL, DATAGRAM_MIN_MTU, SETUP_TIMEOUT};
use confluence_core::path::PathSource;
use confluence_core::runtime::Runtime;
use confluence_core::{
    AuthLimits, DenyAllAuthorizer, EmptyCredentials, NoRoutes, Node, NodeLimits, Plane, PublicKey,
    ScopeInstance, ScopeKeypair, ScopeKid, ScopeLimits,
};
use parking_lot::Mutex;

use crate::error::HostError;
use crate::registry::{
    AdminContext, AdminRegistry, CarrierFactoryRegistry, EdgeBuildContext, EdgeRegistry,
    IngressDemuxRegistry, ListenerHandle, OriginForwardHandle, PluginRegistry,
    PublicationInventory, ScopeBuildContext, SharedDatagramCarrier, SharedStreamCarrier,
    TelemetryRegistry, check_unique_scope_identity, make_dynamic_datagram_transit,
    make_dynamic_stream_transit, make_static_datagram_transit, make_static_stream_transit,
    validate_core_name,
};
use crate::runtime::HostRuntime;

/// Declarative endpoint or transit publication attached to a [`ScopePlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationPlan {
    /// Stream endpoint built by an [`EdgeRegistry`] [`crate::registry::StreamEndpointFactory`].
    StreamEndpoint {
        /// Published endpoint name (`1..=255` UTF-8 bytes).
        name: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Datagram endpoint built by an [`EdgeRegistry`] [`crate::registry::DatagramEndpointFactory`].
    DatagramEndpoint {
        /// Published endpoint name (`1..=255` UTF-8 bytes).
        name: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Exact Stream transit built by an [`EdgeRegistry`] [`crate::registry::StreamTransitFactory`].
    StreamTransitExact {
        /// Published transit name.
        name: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Prefix Stream transit built by an [`EdgeRegistry`] [`crate::registry::StreamTransitFactory`].
    StreamTransitPrefix {
        /// Published transit prefix.
        prefix: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Exact Datagram transit built by an [`EdgeRegistry`] [`crate::registry::DatagramTransitFactory`].
    DatagramTransitExact {
        /// Published transit name.
        name: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Prefix Datagram transit built by an [`EdgeRegistry`] [`crate::registry::DatagramTransitFactory`].
    DatagramTransitPrefix {
        /// Published transit prefix.
        prefix: String,
        /// Factory key inside [`EdgeRegistry`].
        factory: String,
    },
    /// Built-in [`confluence_core::StaticTransit<SharedStreamCarrier>`] using a scope-local carrier.
    StaticStreamTransit {
        /// Published transit name.
        name: String,
        /// Scope-local Stream carrier name.
        carrier: String,
        /// Fixed downstream locator bytes.
        locator: Vec<u8>,
    },
    /// Built-in [`confluence_core::DynamicTransit<SharedStreamCarrier>`] using a scope-local carrier.
    DynamicStreamTransit {
        /// Published transit name or prefix.
        name: String,
        /// `true` to publish as a prefix transit, `false` for exact transit.
        is_prefix: bool,
        /// Scope-local Stream carrier name.
        carrier: String,
    },
    /// Built-in [`confluence_core::StaticTransit<SharedDatagramCarrier>`] using a scope-local carrier.
    StaticDatagramTransit {
        /// Published transit name.
        name: String,
        /// Scope-local Datagram carrier name.
        carrier: String,
        /// Fixed downstream locator bytes.
        locator: Vec<u8>,
    },
    /// Built-in [`confluence_core::DynamicTransit<SharedDatagramCarrier>`] using a scope-local carrier.
    DynamicDatagramTransit {
        /// Published transit name or prefix.
        name: String,
        /// `true` to publish as a prefix transit, `false` for exact transit.
        is_prefix: bool,
        /// Scope-local Datagram carrier name.
        carrier: String,
    },
}

/// Declarative originator forwarder attachment on a [`ScopePlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardPlan {
    /// Unique forwarder instance name.
    pub name: String,
    /// Starter key registered in [`EdgeRegistry`].
    pub starter: String,
}

/// Declarative Trust Scope specification inside a [`HostPlan`].
pub struct ScopePlan {
    /// Unique logical scope alias.
    pub name: String,
    /// Scope X25519 keypair.
    pub keypair: ScopeKeypair,
    /// Pairwise preshared key provider (`Noise_IKpsk1` v2; defaults to fail-closed `NoPsk`).
    pub psk_provider: Arc<dyn PskProvider>,
    /// Core scope limits.
    pub limits: ScopeLimits,
    /// Core auth limits.
    pub auth_limits: AuthLimits,
    /// Flood-cookie secret rotation interval.
    pub cookie_rotation: Duration,
    /// Category I per-scope setup timeout.
    pub setup_timeout: Duration,
    /// Ordered list of [`PluginRegistry`] authorizer factories (composed via `IntersectAuthorizer`).
    pub authorizers: Vec<String>,
    /// Optional [`PluginRegistry`] credential provider factory.
    pub credentials: Option<String>,
    /// Optional [`PluginRegistry`] path source factory.
    pub path_source: Option<String>,
    /// Post-build [`PluginRegistry`] revocation stream factories wired via `add_revocation_stream`.
    pub revocation_streams: Vec<String>,
    /// Scope-local Stream carriers: `(scope_carrier_name, factory_name)`.
    pub stream_carriers: Vec<(String, String)>,
    /// Scope-local Datagram carriers: `(scope_carrier_name, factory_name)`.
    pub datagram_carriers: Vec<(String, String)>,
    /// Endpoints and Transits to publish on this scope.
    pub publications: Vec<PublicationPlan>,
    /// Originator forwarders bound to this scope.
    pub forwards: Vec<ForwardPlan>,
}

impl ScopePlan {
    /// Creates a new [`ScopePlan`] with conservative Core defaults.
    #[must_use]
    pub fn new(name: impl Into<String>, keypair: ScopeKeypair) -> Self {
        Self {
            name: name.into(),
            keypair,
            psk_provider: Arc::new(NoPsk),
            limits: ScopeLimits::default(),
            auth_limits: AuthLimits::default(),
            cookie_rotation: COOKIE_ROTATION_INTERVAL,
            setup_timeout: SETUP_TIMEOUT,
            authorizers: Vec::new(),
            credentials: None,
            path_source: None,
            revocation_streams: Vec::new(),
            stream_carriers: Vec::new(),
            datagram_carriers: Vec::new(),
            publications: Vec::new(),
            forwards: Vec::new(),
        }
    }

    /// Sets the pairwise [`PskProvider`] for `Noise_IKpsk1` (v2) handshakes.
    #[must_use]
    pub fn with_psk_provider(mut self, psk_provider: Arc<dyn PskProvider>) -> Self {
        self.psk_provider = psk_provider;
        self
    }

    /// Sets [`ScopeLimits`].
    #[must_use]
    pub const fn with_limits(mut self, limits: ScopeLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets [`AuthLimits`].
    #[must_use]
    pub const fn with_auth_limits(mut self, auth_limits: AuthLimits) -> Self {
        self.auth_limits = auth_limits;
        self
    }

    /// Sets flood-cookie rotation interval.
    #[must_use]
    pub const fn with_cookie_rotation(mut self, interval: Duration) -> Self {
        self.cookie_rotation = interval;
        self
    }

    /// Sets Category I setup timeout.
    #[must_use]
    pub const fn with_setup_timeout(mut self, timeout: Duration) -> Self {
        self.setup_timeout = timeout;
        self
    }

    /// Appends an authorizer plugin name (multiple authorizers compose in order via
    /// [`IntersectAuthorizer`]).
    #[must_use]
    pub fn with_authorizer(mut self, plugin_name: impl Into<String>) -> Self {
        self.authorizers.push(plugin_name.into());
        self
    }

    /// Sets the credential provider plugin name.
    #[must_use]
    pub fn with_credentials(mut self, plugin_name: impl Into<String>) -> Self {
        self.credentials = Some(plugin_name.into());
        self
    }

    /// Sets the path source plugin name.
    #[must_use]
    pub fn with_path_source(mut self, plugin_name: impl Into<String>) -> Self {
        self.path_source = Some(plugin_name.into());
        self
    }

    /// Appends a post-build revocation stream plugin name.
    #[must_use]
    pub fn with_revocation_stream(mut self, plugin_name: impl Into<String>) -> Self {
        self.revocation_streams.push(plugin_name.into());
        self
    }

    /// Binds a Stream carrier factory under `scope_carrier_name`.
    #[must_use]
    pub fn with_stream_carrier(
        mut self,
        scope_carrier_name: impl Into<String>,
        factory_name: impl Into<String>,
    ) -> Self {
        self.stream_carriers
            .push((scope_carrier_name.into(), factory_name.into()));
        self
    }

    /// Binds a Datagram carrier factory under `scope_carrier_name`.
    #[must_use]
    pub fn with_datagram_carrier(
        mut self,
        scope_carrier_name: impl Into<String>,
        factory_name: impl Into<String>,
    ) -> Self {
        self.datagram_carriers
            .push((scope_carrier_name.into(), factory_name.into()));
        self
    }

    /// Appends a [`PublicationPlan`].
    #[must_use]
    pub fn with_publication(mut self, pub_plan: PublicationPlan) -> Self {
        self.publications.push(pub_plan);
        self
    }

    /// Appends an originator [`ForwardPlan`].
    #[must_use]
    pub fn with_forward(
        mut self,
        forward_name: impl Into<String>,
        starter_name: impl Into<String>,
    ) -> Self {
        self.forwards.push(ForwardPlan {
            name: forward_name.into(),
            starter: starter_name.into(),
        });
        self
    }
}

/// Complete declarative host composition plan consuming open trait registries.
pub struct HostPlan {
    runtime: Runtime,
    node_limits: NodeLimits,
    scopes: Vec<ScopePlan>,
    stream_listeners: Vec<String>,
    datagram_listeners: Vec<String>,
    admin_socket_path: Option<PathBuf>,
    demux: Arc<IngressDemuxRegistry>,
    carriers: Arc<CarrierFactoryRegistry>,
    plugins: Arc<PluginRegistry>,
    edges: Arc<EdgeRegistry>,
    telemetry: Arc<TelemetryRegistry>,
    admin_registry: Arc<AdminRegistry>,
}

impl HostPlan {
    /// Creates an empty [`HostPlan`] anchored to a single shared [`Runtime`].
    #[must_use]
    pub fn new(runtime: Runtime) -> Self {
        Self {
            runtime,
            node_limits: NodeLimits::default(),
            scopes: Vec::new(),
            stream_listeners: Vec::new(),
            datagram_listeners: Vec::new(),
            admin_socket_path: None,
            demux: Arc::new(IngressDemuxRegistry::new()),
            carriers: Arc::new(CarrierFactoryRegistry::new()),
            plugins: Arc::new(PluginRegistry::new()),
            edges: Arc::new(EdgeRegistry::new()),
            telemetry: Arc::new(TelemetryRegistry::new()),
            admin_registry: Arc::new(AdminRegistry::new()),
        }
    }

    /// Sets [`NodeLimits`].
    #[must_use]
    pub const fn with_node_limits(mut self, limits: NodeLimits) -> Self {
        self.node_limits = limits;
        self
    }

    /// Replaces the open [`IngressDemuxRegistry`].
    #[must_use]
    pub fn with_demux_registry(mut self, demux: Arc<IngressDemuxRegistry>) -> Self {
        self.demux = demux;
        self
    }

    /// Replaces the open [`CarrierFactoryRegistry`].
    #[must_use]
    pub fn with_carrier_registry(mut self, carriers: Arc<CarrierFactoryRegistry>) -> Self {
        self.carriers = carriers;
        self
    }

    /// Replaces the open [`PluginRegistry`].
    #[must_use]
    pub fn with_plugin_registry(mut self, plugins: Arc<PluginRegistry>) -> Self {
        self.plugins = plugins;
        self
    }

    /// Replaces the open [`EdgeRegistry`].
    #[must_use]
    pub fn with_edge_registry(mut self, edges: Arc<EdgeRegistry>) -> Self {
        self.edges = edges;
        self
    }

    /// Replaces the open [`TelemetryRegistry`].
    #[must_use]
    pub fn with_telemetry_registry(mut self, telemetry: Arc<TelemetryRegistry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Replaces the open [`AdminRegistry`].
    #[must_use]
    pub fn with_admin_registry(mut self, admin_registry: Arc<AdminRegistry>) -> Self {
        self.admin_registry = admin_registry;
        self
    }

    /// Borrows [`IngressDemuxRegistry`].
    #[must_use]
    pub fn demux(&self) -> &Arc<IngressDemuxRegistry> {
        &self.demux
    }

    /// Borrows [`CarrierFactoryRegistry`].
    #[must_use]
    pub fn carriers(&self) -> &Arc<CarrierFactoryRegistry> {
        &self.carriers
    }

    /// Borrows [`PluginRegistry`].
    #[must_use]
    pub fn plugins(&self) -> &Arc<PluginRegistry> {
        &self.plugins
    }

    /// Borrows [`EdgeRegistry`].
    #[must_use]
    pub fn edges(&self) -> &Arc<EdgeRegistry> {
        &self.edges
    }

    /// Borrows [`TelemetryRegistry`].
    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryRegistry> {
        &self.telemetry
    }

    /// Borrows [`AdminRegistry`].
    #[must_use]
    pub fn admin_registry(&self) -> &Arc<AdminRegistry> {
        &self.admin_registry
    }

    /// Adds a [`ScopePlan`] to the host plan.
    #[must_use]
    pub fn add_scope(mut self, scope: ScopePlan) -> Self {
        self.scopes.push(scope);
        self
    }

    /// Schedules a named Stream listener starter from [`CarrierFactoryRegistry`].
    #[must_use]
    pub fn add_stream_listener(mut self, starter_name: impl Into<String>) -> Self {
        self.stream_listeners.push(starter_name.into());
        self
    }

    /// Schedules a named Datagram listener starter from [`CarrierFactoryRegistry`].
    #[must_use]
    pub fn add_datagram_listener(mut self, starter_name: impl Into<String>) -> Self {
        self.datagram_listeners.push(starter_name.into());
        self
    }

    /// Configures a local owner-only `0600` Unix admin socket path (`feature = "admin-local"`).
    #[must_use]
    pub fn with_admin_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.admin_socket_path = Some(path.into());
        self
    }

    /// Phase 1 (`--check` safe): validates all scope keys/`ScopeKid`s, registry references,
    /// byte-0 demux predicates, `ValidatedName` bounds, and publication uniqueness with **zero OS
    /// side effects** (zero bound sockets, zero spawned tasks, zero filesystem writes).
    pub fn prepare(self) -> Result<PreparedHost, HostError> {
        self.demux.validate()?;

        if let Some(ref p) = self.admin_socket_path
            && p.as_os_str().is_empty()
        {
            return Err(HostError::Validation(
                "admin_socket_path must not be empty".into(),
            ));
        }

        let mut seen_scope_names = HashSet::new();
        let mut seen_pks: HashMap<PublicKey, String> = HashMap::new();
        let mut seen_kids: HashMap<ScopeKid, String> = HashMap::new();
        let mut seen_forward_names = HashSet::new();

        for scope in &self.scopes {
            if scope.name.trim().is_empty() {
                return Err(HostError::InvalidName {
                    kind: "scope",
                    name: scope.name.clone(),
                });
            }
            if !seen_scope_names.insert(scope.name.clone()) {
                return Err(HostError::DuplicateName {
                    kind: "scope",
                    name: scope.name.clone(),
                });
            }
            check_unique_scope_identity(
                &mut seen_pks,
                &mut seen_kids,
                &scope.name,
                &scope.keypair,
            )?;

            // Validate Seam 2 & Seam 3 plugin references.
            for auth_name in &scope.authorizers {
                if !self.plugins.has_authorizer(auth_name) {
                    return Err(HostError::UnknownReference {
                        kind: "authorizer",
                        name: auth_name.clone(),
                    });
                }
            }
            if let Some(ref cred_name) = scope.credentials
                && !self.plugins.has_credentials(cred_name)
            {
                return Err(HostError::UnknownReference {
                    kind: "credential_provider",
                    name: cred_name.clone(),
                });
            }
            if let Some(ref path_name) = scope.path_source
                && !self.plugins.has_path_source(path_name)
            {
                return Err(HostError::UnknownReference {
                    kind: "path_source",
                    name: path_name.clone(),
                });
            }
            for rev_name in &scope.revocation_streams {
                if !self.plugins.has_revocation_stream(rev_name) {
                    return Err(HostError::UnknownReference {
                        kind: "revocation_stream",
                        name: rev_name.clone(),
                    });
                }
            }

            // Validate carriers for this scope.
            let mut scope_stream_carriers = BTreeSet::new();
            for (local_name, factory_name) in &scope.stream_carriers {
                validate_core_name("stream_carrier", local_name)?;
                if !scope_stream_carriers.insert(local_name.clone()) {
                    return Err(HostError::DuplicateName {
                        kind: "scope_stream_carrier",
                        name: local_name.clone(),
                    });
                }
                if !self.carriers.has_stream_carrier(factory_name) {
                    return Err(HostError::UnknownReference {
                        kind: "stream_carrier_factory",
                        name: factory_name.clone(),
                    });
                }
            }

            let mut scope_dgram_carriers = BTreeSet::new();
            for (local_name, factory_name) in &scope.datagram_carriers {
                validate_core_name("datagram_carrier", local_name)?;
                if !scope_dgram_carriers.insert(local_name.clone()) {
                    return Err(HostError::DuplicateName {
                        kind: "scope_datagram_carrier",
                        name: local_name.clone(),
                    });
                }
                if !self.carriers.has_datagram_carrier(factory_name) {
                    return Err(HostError::UnknownReference {
                        kind: "datagram_carrier_factory",
                        name: factory_name.clone(),
                    });
                }
            }

            // Validate endpoint & transit publications (Core shared endpoint namespace, separate transit tables).
            let mut endpoints = HashSet::new();
            let mut st_exact = HashSet::new();
            let mut st_prefix = HashSet::new();
            let mut dg_exact = HashSet::new();
            let mut dg_prefix = HashSet::new();

            for pub_plan in &scope.publications {
                match pub_plan {
                    PublicationPlan::StreamEndpoint { name, factory } => {
                        validate_core_name("stream_endpoint", name)?;
                        if !endpoints.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "endpoint",
                                name: name.clone(),
                            });
                        }
                        if !self.edges.has_stream_endpoint(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "stream_endpoint_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::DatagramEndpoint { name, factory } => {
                        validate_core_name("datagram_endpoint", name)?;
                        if !endpoints.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "endpoint",
                                name: name.clone(),
                            });
                        }
                        if !self.edges.has_datagram_endpoint(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "datagram_endpoint_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::StreamTransitExact { name, factory } => {
                        validate_core_name("stream_transit", name)?;
                        if !st_exact.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "stream_transit_exact",
                                name: name.clone(),
                            });
                        }
                        if !self.edges.has_stream_transit(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "stream_transit_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::StreamTransitPrefix { prefix, factory } => {
                        validate_core_name("stream_transit_prefix", prefix)?;
                        if !st_prefix.insert(prefix.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "stream_transit_prefix",
                                name: prefix.clone(),
                            });
                        }
                        if !self.edges.has_stream_transit(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "stream_transit_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::DatagramTransitExact { name, factory } => {
                        validate_core_name("datagram_transit", name)?;
                        if !dg_exact.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "datagram_transit_exact",
                                name: name.clone(),
                            });
                        }
                        if !self.edges.has_datagram_transit(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "datagram_transit_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::DatagramTransitPrefix { prefix, factory } => {
                        validate_core_name("datagram_transit_prefix", prefix)?;
                        if !dg_prefix.insert(prefix.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "datagram_transit_prefix",
                                name: prefix.clone(),
                            });
                        }
                        if !self.edges.has_datagram_transit(factory) {
                            return Err(HostError::UnknownReference {
                                kind: "datagram_transit_factory",
                                name: factory.clone(),
                            });
                        }
                    }
                    PublicationPlan::StaticStreamTransit { name, carrier, .. } => {
                        validate_core_name("stream_transit", name)?;
                        if !st_exact.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "stream_transit_exact",
                                name: name.clone(),
                            });
                        }
                        if !scope_stream_carriers.contains(carrier) {
                            return Err(HostError::UnknownReference {
                                kind: "scope_stream_carrier",
                                name: carrier.clone(),
                            });
                        }
                    }
                    PublicationPlan::DynamicStreamTransit {
                        name,
                        is_prefix,
                        carrier,
                    } => {
                        validate_core_name("stream_transit", name)?;
                        let set = if *is_prefix {
                            &mut st_prefix
                        } else {
                            &mut st_exact
                        };
                        if !set.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "stream_transit",
                                name: name.clone(),
                            });
                        }
                        if !scope_stream_carriers.contains(carrier) {
                            return Err(HostError::UnknownReference {
                                kind: "scope_stream_carrier",
                                name: carrier.clone(),
                            });
                        }
                    }
                    PublicationPlan::StaticDatagramTransit { name, carrier, .. } => {
                        validate_core_name("datagram_transit", name)?;
                        if !dg_exact.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "datagram_transit_exact",
                                name: name.clone(),
                            });
                        }
                        if !scope_dgram_carriers.contains(carrier) {
                            return Err(HostError::UnknownReference {
                                kind: "scope_datagram_carrier",
                                name: carrier.clone(),
                            });
                        }
                    }
                    PublicationPlan::DynamicDatagramTransit {
                        name,
                        is_prefix,
                        carrier,
                    } => {
                        validate_core_name("datagram_transit", name)?;
                        let set = if *is_prefix {
                            &mut dg_prefix
                        } else {
                            &mut dg_exact
                        };
                        if !set.insert(name.clone()) {
                            return Err(HostError::DuplicateName {
                                kind: "datagram_transit",
                                name: name.clone(),
                            });
                        }
                        if !scope_dgram_carriers.contains(carrier) {
                            return Err(HostError::UnknownReference {
                                kind: "scope_datagram_carrier",
                                name: carrier.clone(),
                            });
                        }
                    }
                }
            }

            // Validate originator forwarders.
            for fwd in &scope.forwards {
                if fwd.name.trim().is_empty() {
                    return Err(HostError::InvalidName {
                        kind: "origin_forward",
                        name: fwd.name.clone(),
                    });
                }
                if !seen_forward_names.insert(fwd.name.clone()) {
                    return Err(HostError::DuplicateName {
                        kind: "origin_forward",
                        name: fwd.name.clone(),
                    });
                }
                if !self.edges.has_forward(&fwd.starter) {
                    return Err(HostError::UnknownReference {
                        kind: "origin_forward_starter",
                        name: fwd.starter.clone(),
                    });
                }
            }
        }

        let mut seen_stream_listeners = HashSet::new();
        for l_name in &self.stream_listeners {
            if !seen_stream_listeners.insert(l_name.clone()) {
                return Err(HostError::DuplicateName {
                    kind: "stream_listener",
                    name: l_name.clone(),
                });
            }
            if !self.carriers.has_stream_listener(l_name) {
                return Err(HostError::UnknownReference {
                    kind: "stream_listener",
                    name: l_name.clone(),
                });
            }
        }

        let mut seen_dgram_listeners = HashSet::new();
        for l_name in &self.datagram_listeners {
            if !seen_dgram_listeners.insert(l_name.clone()) {
                return Err(HostError::DuplicateName {
                    kind: "datagram_listener",
                    name: l_name.clone(),
                });
            }
            if !self.carriers.has_datagram_listener(l_name) {
                return Err(HostError::UnknownReference {
                    kind: "datagram_listener",
                    name: l_name.clone(),
                });
            }
        }

        Ok(PreparedHost { plan: self })
    }
}

/// Validated, zero-side-effect host deployment plan produced by [`HostPlan::prepare`].
///
/// Inspectable for `--check` dry-run workflows; consumes into a live [`HostRuntime`] via
/// [`PreparedHost::start`].
pub struct PreparedHost {
    plan: HostPlan,
}

impl PreparedHost {
    /// Returns the number of validated Trust Scopes in this plan.
    #[must_use]
    pub fn scope_count(&self) -> usize {
        self.plan.scopes.len()
    }

    /// Returns the logical scope names in deterministic plan order.
    #[must_use]
    pub fn scope_names(&self) -> Vec<&str> {
        self.plan.scopes.iter().map(|s| s.name.as_str()).collect()
    }

    /// Returns the validated public keys and `ScopeKid`s of all planned scopes.
    #[must_use]
    pub fn scope_identities(&self) -> Vec<(&str, PublicKey, ScopeKid)> {
        self.plan
            .scopes
            .iter()
            .map(|s| {
                (
                    s.name.as_str(),
                    s.keypair.public_key(),
                    s.keypair.scope_kid(),
                )
            })
            .collect()
    }

    /// Phase 2: transactionally mounts all scopes, carriers, plugins, endpoints/transits,
    /// listeners, forwarders, and optional `0600` Unix admin socket.
    ///
    /// If **any** step fails, every already-started forwarder, listener, admin socket,
    /// `PublishGuard`, and mounted scope is rolled back cleanly before returning
    /// `Err(HostError::StartupFailed { .. })`.
    pub async fn start(self) -> Result<HostRuntime, HostError> {
        let plan = self.plan;
        let node = Node::builder(plan.runtime.clone())
            .with_limits(plan.node_limits)
            .build();
        let publications = Arc::new(PublicationInventory::new());
        let mut scope_aliases = BTreeMap::new();
        let mut mounted_scopes: Vec<(String, Arc<ScopeInstance>, Vec<ForwardPlan>)> = Vec::new();
        let mut listeners: Vec<ListenerHandle> = Vec::new();
        let forwards_vec = Arc::new(Mutex::new(Vec::<OriginForwardHandle>::new()));
        let shutdown_requested = Arc::new(AtomicBool::new(false));

        // 1. Mount scopes, register carriers, wire revocation streams, and publish edges.
        for scope_plan in plan.scopes {
            let scope_name = scope_plan.name.clone();
            let build_step = format!("scope:{scope_name}");
            let res: Result<Arc<ScopeInstance>, HostError> = (|| {
                let pk = scope_plan.keypair.public_key();
                let kid = scope_plan.keypair.scope_kid();
                let ctx = ScopeBuildContext {
                    scope_name: scope_name.clone(),
                    public_key: pk,
                    scope_kid: kid,
                    runtime: plan.runtime.clone(),
                };

                let authorizer = build_authorizer(&plan.plugins, &scope_plan.authorizers, &ctx)?;
                let credentials: Arc<dyn CredentialProvider> = match &scope_plan.credentials {
                    Some(name) => plan
                        .plugins
                        .credentials(name)
                        .ok_or_else(|| HostError::UnknownReference {
                            kind: "credential_provider",
                            name: name.clone(),
                        })?
                        .build(&ctx)?,
                    None => Arc::new(EmptyCredentials),
                };
                let path_source: Arc<dyn PathSource> = match &scope_plan.path_source {
                    Some(name) => plan
                        .plugins
                        .path_source(name)
                        .ok_or_else(|| HostError::UnknownReference {
                            kind: "path_source",
                            name: name.clone(),
                        })?
                        .build(&ctx)?,
                    None => Arc::new(NoRoutes),
                };

                let scope = ScopeInstance::builder(scope_plan.keypair, plan.runtime.clone())
                    .with_psk_provider(scope_plan.psk_provider)
                    .with_authorizer(authorizer)
                    .with_credentials(credentials)
                    .with_path_source(path_source)
                    .with_limits(scope_plan.limits)
                    .with_auth_limits(scope_plan.auth_limits)
                    .with_cookie_rotation(scope_plan.cookie_rotation)
                    .with_setup_timeout(scope_plan.setup_timeout)
                    .build();

                // Register carriers onto ScopeInstance and capture materialized handles for EdgeBuildContext.
                let mut stream_carriers: BTreeMap<String, SharedStreamCarrier> = BTreeMap::new();
                for (local_name, factory_name) in &scope_plan.stream_carriers {
                    let factory = plan
                        .carriers
                        .stream_carrier_factory(factory_name)
                        .ok_or_else(|| HostError::UnknownReference {
                            kind: "stream_carrier_factory",
                            name: factory_name.clone(),
                        })?;
                    let carrier = factory.build(&plan.runtime)?;
                    scope.register_stream_carrier(local_name, carrier.clone())?;
                    stream_carriers.insert(local_name.clone(), carrier);
                }

                let mut datagram_carriers: BTreeMap<String, SharedDatagramCarrier> =
                    BTreeMap::new();
                for (local_name, factory_name) in &scope_plan.datagram_carriers {
                    let factory = plan
                        .carriers
                        .datagram_carrier_factory(factory_name)
                        .ok_or_else(|| HostError::UnknownReference {
                            kind: "datagram_carrier_factory",
                            name: factory_name.clone(),
                        })?;
                    let carrier = factory.build(&plan.runtime)?;
                    scope.register_datagram_carrier(local_name, carrier.clone())?;
                    datagram_carriers.insert(local_name.clone(), carrier);
                }

                // Wire post-build dynamic revocation streams via ScopeInstance::add_revocation_stream.
                for rev_name in &scope_plan.revocation_streams {
                    let factory = plan.plugins.revocation_stream(rev_name).ok_or_else(|| {
                        HostError::UnknownReference {
                            kind: "revocation_stream",
                            name: rev_name.clone(),
                        }
                    })?;
                    for rx in factory.build(&ctx)? {
                        scope.add_revocation_stream(rx);
                    }
                }

                // Mount onto Node (verifies Clock Arc::ptr_eq).
                node.add_scope(Arc::clone(&scope))
                    .map_err(|err| match err {
                        confluence_core::CoreError::InvalidParameter => HostError::ClockMismatch,
                        other => HostError::Core(other),
                    })?;

                // Publish endpoints and transits with WeakScope / WeakNode in EdgeBuildContext.
                let edge_ctx = EdgeBuildContext {
                    scope_name: scope_name.clone(),
                    scope: scope.downgrade(),
                    node: node.downgrade(),
                    runtime: plan.runtime.clone(),
                    stream_carriers,
                    datagram_carriers,
                };

                for pub_plan in &scope_plan.publications {
                    publish_one(
                        &scope,
                        &scope_name,
                        &plan.edges,
                        &edge_ctx,
                        &publications,
                        pub_plan,
                    )?;
                }

                Ok(scope)
            })();

            match res {
                Ok(scope) => {
                    scope_aliases.insert(scope_name.clone(), scope.scope_kid());
                    mounted_scopes.push((scope_name, scope, scope_plan.forwards));
                }
                Err(err) => {
                    let rollback_errors =
                        rollback_startup(&node, &publications, &mut listeners, &forwards_vec).await;
                    return Err(HostError::StartupFailed {
                        step: build_step,
                        source: Box::new(err),
                        rollback_errors,
                    });
                }
            }
        }

        // 2. Start Stream listeners.
        for starter_name in &plan.stream_listeners {
            let step = format!("stream_listener:{starter_name}");
            let res: Result<ListenerHandle, HostError> = async {
                let starter = plan.carriers.stream_listener(starter_name).ok_or_else(|| {
                    HostError::UnknownReference {
                        kind: "stream_listener",
                        name: starter_name.clone(),
                    }
                })?;
                starter
                    .start(
                        Arc::clone(&node),
                        Arc::clone(&plan.demux),
                        plan.runtime.clone(),
                    )
                    .await
            }
            .await;

            match res {
                Ok(handle) => listeners.push(handle),
                Err(err) => {
                    let rollback_errors =
                        rollback_startup(&node, &publications, &mut listeners, &forwards_vec).await;
                    return Err(HostError::StartupFailed {
                        step,
                        source: Box::new(err),
                        rollback_errors,
                    });
                }
            }
        }

        // 3. Start Datagram listeners.
        for starter_name in &plan.datagram_listeners {
            let step = format!("datagram_listener:{starter_name}");
            let res: Result<ListenerHandle, HostError> = async {
                let starter = plan
                    .carriers
                    .datagram_listener(starter_name)
                    .ok_or_else(|| HostError::UnknownReference {
                        kind: "datagram_listener",
                        name: starter_name.clone(),
                    })?;
                starter
                    .start(
                        Arc::clone(&node),
                        Arc::clone(&plan.demux),
                        plan.runtime.clone(),
                    )
                    .await
            }
            .await;

            match res {
                Ok(handle) => listeners.push(handle),
                Err(err) => {
                    let rollback_errors =
                        rollback_startup(&node, &publications, &mut listeners, &forwards_vec).await;
                    return Err(HostError::StartupFailed {
                        step,
                        source: Box::new(err),
                        rollback_errors,
                    });
                }
            }
        }

        // 4. Start managed originator forwarders.
        for (scope_name, scope, fwd_plans) in &mounted_scopes {
            for fwd in fwd_plans {
                let step = format!("forward:{scope_name}:{}", fwd.name);
                let res: Result<OriginForwardHandle, HostError> = async {
                    let starter = plan.edges.forward(&fwd.starter).ok_or_else(|| {
                        HostError::UnknownReference {
                            kind: "origin_forward_starter",
                            name: fwd.starter.clone(),
                        }
                    })?;
                    starter
                        .start(
                            &fwd.name,
                            scope_name,
                            Arc::clone(scope),
                            plan.runtime.clone(),
                        )
                        .await
                }
                .await;

                match res {
                    Ok(handle) => forwards_vec.lock().push(handle),
                    Err(err) => {
                        let rollback_errors =
                            rollback_startup(&node, &publications, &mut listeners, &forwards_vec)
                                .await;
                        return Err(HostError::StartupFailed {
                            step,
                            source: Box::new(err),
                            rollback_errors,
                        });
                    }
                }
            }
        }

        // 5. Build weak-safe AdminContext and bind 0600 Unix AdminSocket if configured.
        let shut_flag = Arc::clone(&shutdown_requested);
        let weak_node = node.downgrade();
        let admin_context = Arc::new(AdminContext::new(
            weak_node.clone(),
            scope_aliases.clone(),
            Arc::clone(&publications),
            Arc::clone(&plan.telemetry),
            Arc::clone(&forwards_vec),
            Arc::new(move || {
                shut_flag.store(true, std::sync::atomic::Ordering::Release);
                if let Some(n) = weak_node.upgrade() {
                    n.begin_shutdown_all();
                }
            }),
        ));

        #[cfg(all(feature = "admin-local", unix))]
        let admin_server = match plan.admin_socket_path {
            Some(path) => {
                match crate::admin::bind_admin_socket(
                    path,
                    Arc::clone(&admin_context),
                    Arc::clone(&plan.admin_registry),
                    plan.runtime.clone(),
                ) {
                    Ok(srv) => Some(srv),
                    Err(err) => {
                        let rollback_errors =
                            rollback_startup(&node, &publications, &mut listeners, &forwards_vec)
                                .await;
                        return Err(HostError::StartupFailed {
                            step: "admin_socket".into(),
                            source: Box::new(err),
                            rollback_errors,
                        });
                    }
                }
            }
            None => None,
        };

        #[cfg(not(all(feature = "admin-local", unix)))]
        if plan.admin_socket_path.is_some() {
            let rollback_errors =
                rollback_startup(&node, &publications, &mut listeners, &forwards_vec).await;
            return Err(HostError::StartupFailed {
                step: "admin_socket".into(),
                source: Box::new(HostError::Validation(
                    "admin_socket_path configured without 'admin-local' feature on unix".into(),
                )),
                rollback_errors,
            });
        }

        Ok(HostRuntime::new(
            node,
            plan.runtime,
            scope_aliases,
            publications,
            listeners,
            forwards_vec,
            plan.telemetry,
            plan.admin_registry,
            admin_context,
            #[cfg(all(feature = "admin-local", unix))]
            admin_server,
            shutdown_requested,
        ))
    }
}

fn build_authorizer(
    plugins: &PluginRegistry,
    names: &[String],
    ctx: &ScopeBuildContext,
) -> Result<Arc<dyn Authorizer>, HostError> {
    if names.is_empty() {
        return Ok(Arc::new(DenyAllAuthorizer));
    }

    let mut iter = names.iter();
    let first_name = iter
        .next()
        .ok_or_else(|| HostError::Validation("missing authorizer".into()))?;
    let mut acc: Arc<dyn Authorizer> = plugins
        .authorizer(first_name)
        .ok_or_else(|| HostError::UnknownReference {
            kind: "authorizer",
            name: first_name.clone(),
        })?
        .build(ctx)?;

    for next_name in iter {
        let next = plugins
            .authorizer(next_name)
            .ok_or_else(|| HostError::UnknownReference {
                kind: "authorizer",
                name: next_name.clone(),
            })?
            .build(ctx)?;
        acc = Arc::new(IntersectAuthorizer::new(acc, next));
    }
    Ok(acc)
}

fn publish_one(
    scope: &Arc<ScopeInstance>,
    scope_name: &str,
    edges: &EdgeRegistry,
    edge_ctx: &EdgeBuildContext,
    publications: &PublicationInventory,
    pub_plan: &PublicationPlan,
) -> Result<(), HostError> {
    let kid = scope.scope_kid();
    match pub_plan {
        PublicationPlan::StreamEndpoint { name, factory } => {
            let handler = edges
                .stream_endpoint(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "stream_endpoint_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let guard = scope.publish_stream_endpoint(name, handler)?;
            publications.insert_endpoint(scope_name, kid, name, Plane::Stream, guard);
        }
        PublicationPlan::DatagramEndpoint { name, factory } => {
            let (min_mtu, handler) = edges
                .datagram_endpoint(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "datagram_endpoint_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let effective_min = min_mtu.max(DATAGRAM_MIN_MTU);
            let guard = scope.publish_datagram_endpoint(name, effective_min, handler)?;
            publications.insert_endpoint(scope_name, kid, name, Plane::Datagram, guard);
        }
        PublicationPlan::StreamTransitExact { name, factory } => {
            let handler = edges
                .stream_transit(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "stream_transit_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let guard = scope.publish_stream_transit(name, handler)?;
            publications.insert_transit(scope_name, kid, name, Plane::Stream, false, guard);
        }
        PublicationPlan::StreamTransitPrefix { prefix, factory } => {
            let handler = edges
                .stream_transit(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "stream_transit_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let guard = scope.publish_stream_transit_prefix(prefix, handler)?;
            publications.insert_transit(scope_name, kid, prefix, Plane::Stream, true, guard);
        }
        PublicationPlan::DatagramTransitExact { name, factory } => {
            let handler = edges
                .datagram_transit(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "datagram_transit_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let guard = scope.publish_datagram_transit(name, handler)?;
            publications.insert_transit(scope_name, kid, name, Plane::Datagram, false, guard);
        }
        PublicationPlan::DatagramTransitPrefix { prefix, factory } => {
            let handler = edges
                .datagram_transit(factory)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "datagram_transit_factory",
                    name: factory.clone(),
                })?
                .build(edge_ctx)?;
            let guard = scope.publish_datagram_transit_prefix(prefix, handler)?;
            publications.insert_transit(scope_name, kid, prefix, Plane::Datagram, true, guard);
        }
        PublicationPlan::StaticStreamTransit {
            name,
            carrier,
            locator,
        } => {
            let c = edge_ctx
                .stream_carrier(carrier)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "scope_stream_carrier",
                    name: carrier.clone(),
                })?
                .clone();
            let handler = make_static_stream_transit(c, locator.clone());
            let guard = scope.publish_stream_transit(name, handler)?;
            publications.insert_transit(scope_name, kid, name, Plane::Stream, false, guard);
        }
        PublicationPlan::DynamicStreamTransit {
            name,
            is_prefix,
            carrier,
        } => {
            let c = edge_ctx
                .stream_carrier(carrier)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "scope_stream_carrier",
                    name: carrier.clone(),
                })?
                .clone();
            let handler = make_dynamic_stream_transit(c);
            let guard = if *is_prefix {
                scope.publish_stream_transit_prefix(name, handler)?
            } else {
                scope.publish_stream_transit(name, handler)?
            };
            publications.insert_transit(scope_name, kid, name, Plane::Stream, *is_prefix, guard);
        }
        PublicationPlan::StaticDatagramTransit {
            name,
            carrier,
            locator,
        } => {
            let c = edge_ctx
                .datagram_carrier(carrier)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "scope_datagram_carrier",
                    name: carrier.clone(),
                })?
                .clone();
            let handler = make_static_datagram_transit(c, locator.clone());
            let guard = scope.publish_datagram_transit(name, handler)?;
            publications.insert_transit(scope_name, kid, name, Plane::Datagram, false, guard);
        }
        PublicationPlan::DynamicDatagramTransit {
            name,
            is_prefix,
            carrier,
        } => {
            let c = edge_ctx
                .datagram_carrier(carrier)
                .ok_or_else(|| HostError::UnknownReference {
                    kind: "scope_datagram_carrier",
                    name: carrier.clone(),
                })?
                .clone();
            let handler = make_dynamic_datagram_transit(c);
            let guard = if *is_prefix {
                scope.publish_datagram_transit_prefix(name, handler)?
            } else {
                scope.publish_datagram_transit(name, handler)?
            };
            publications.insert_transit(scope_name, kid, name, Plane::Datagram, *is_prefix, guard);
        }
    }
    Ok(())
}

async fn rollback_startup(
    node: &Arc<Node>,
    publications: &PublicationInventory,
    listeners: &mut Vec<ListenerHandle>,
    forwards: &Arc<Mutex<Vec<OriginForwardHandle>>>,
) -> Vec<String> {
    let fwds = {
        let mut g = forwards.lock();
        core::mem::take(&mut *g)
    };
    for f in &fwds {
        f.shutdown();
    }

    for l in listeners.iter() {
        l.stop();
    }

    node.begin_shutdown_all();
    publications.clear();

    for l in listeners.iter() {
        l.wait_stopped().await;
    }
    listeners.clear();

    for f in &fwds {
        f.wait_drained().await;
    }

    let kids: Vec<ScopeKid> = node.scopes().into_iter().map(|s| s.scope_kid()).collect();
    for kid in kids {
        let _ = node.remove_scope(kid);
    }

    Vec::new()
}
