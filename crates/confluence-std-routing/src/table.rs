//! Hot-reloadable static path table (`StaticPathTable`) implementing Seam 2 `PathSource`
//! with `resolve_path_with_min_mtu` candidate filtering.

use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use confluence_core::path::{ExplicitPath, PathOutcome, PathSource};
use confluence_core::runtime::BoxFuture;
use confluence_core::{CoreError, Plane, PublicKey};
use parking_lot::RwLock;

use crate::error::RoutingError;

/// Default maximum number of distinct `(peer, endpoint, plane)` keys in [`StaticPathTable`].
pub const DEFAULT_MAX_STATIC_ROUTES: usize = 16_384;

/// Default maximum number of candidate paths per route key in [`StaticPathTable`].
pub const DEFAULT_MAX_CANDIDATES_PER_ROUTE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RouteKey {
    pub(crate) peer: PublicKey,
    pub(crate) endpoint: Option<String>,
    pub(crate) plane: Plane,
}

/// Ranked candidate route entry inside [`StaticPathTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    /// Explicit path template (`id` is stamped uniquely on each resolution).
    pub path: ExplicitPath,
    /// Optional effective wire MTU ceiling of this candidate (used to filter `min_mtu` requests).
    pub max_mtu: Option<u16>,
}

impl RouteCandidate {
    /// Wraps an [`ExplicitPath`] with no static MTU ceiling (`max_mtu = None`).
    #[must_use]
    pub const fn new(path: ExplicitPath) -> Self {
        Self {
            path,
            max_mtu: None,
        }
    }

    /// Declares the maximum effective wire MTU (`max_mtu`) supported by this candidate path.
    #[must_use]
    pub const fn with_max_mtu(mut self, max_mtu: u16) -> Self {
        self.max_mtu = Some(max_mtu);
        self
    }

    /// Returns `true` if this candidate satisfies a caller wire floor of `min_mtu` bytes.
    #[must_use]
    pub const fn satisfies_min_mtu(&self, min_mtu: u16) -> bool {
        match self.max_mtu {
            Some(ceil) => ceil >= min_mtu,
            None => true,
        }
    }
}

/// Immutable snapshot of static route mappings stored inside [`StaticPathTable`].
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    routes: HashMap<RouteKey, Vec<RouteCandidate>>,
}

impl RouteTable {
    /// Creates an empty [`RouteTable`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: HashMap::new(),
        }
    }

    /// Returns the number of configured route keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Returns `true` if no routes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub(crate) fn lookup_candidates(
        &self,
        peer: PublicKey,
        endpoint: &str,
        plane: Plane,
    ) -> Option<&[RouteCandidate]> {
        let exact_key = RouteKey {
            peer,
            endpoint: Some(endpoint.to_owned()),
            plane,
        };
        if let Some(list) = self.routes.get(&exact_key) {
            return Some(list.as_slice());
        }
        let default_key = RouteKey {
            peer,
            endpoint: None,
            plane,
        };
        self.routes.get(&default_key).map(Vec::as_slice)
    }

    pub(crate) fn entries(
        &self,
    ) -> impl Iterator<Item = (&PublicKey, Option<&str>, Plane, &[RouteCandidate])> {
        self.routes
            .iter()
            .map(|(k, v)| (&k.peer, k.endpoint.as_deref(), k.plane, v.as_slice()))
    }
}

/// Hot-reloadable, thread-safe static [`PathSource`] table keyed by `(PublicKey, Option<String>, Plane)`.
///
/// - Exact `(peer, Some(endpoint), plane)` entries take precedence over `(peer, None, plane)`.
/// - Stamps a monotonically unique non-zero `ExplicitPath::id` on every resolution.
/// - Overrides [`PathSource::resolve_path_with_min_mtu`] to filter out candidates whose configured
///   `max_mtu` is strictly below `min_mtu`, failing cleanly with [`CoreError::NoPath`] if none qualify.
pub struct StaticPathTable {
    table: RwLock<Arc<RouteTable>>,
    next_id: AtomicU64,
    max_routes: usize,
    max_candidates_per_route: usize,
}

impl Default for StaticPathTable {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticPathTable {
    /// Creates an empty `StaticPathTable` with default capacity bounds.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: RwLock::new(Arc::new(RouteTable::new())),
            next_id: AtomicU64::new(1),
            max_routes: DEFAULT_MAX_STATIC_ROUTES,
            max_candidates_per_route: DEFAULT_MAX_CANDIDATES_PER_ROUTE,
        }
    }

    /// Configures the upper bound on stored route keys.
    #[must_use]
    pub fn with_max_routes(mut self, max_routes: usize) -> Self {
        self.max_routes = max_routes.max(1);
        self
    }

    /// Configures the upper bound on candidates stored per route key.
    #[must_use]
    pub fn with_max_candidates_per_route(mut self, max_candidates: usize) -> Self {
        self.max_candidates_per_route = max_candidates.max(1);
        self
    }

    /// Returns a cheap `Arc` snapshot of the current [`RouteTable`].
    #[must_use]
    pub fn snapshot(&self) -> Arc<RouteTable> {
        Arc::clone(&*self.table.read())
    }

    /// Atomically swaps the entire [`RouteTable`] snapshot (hot reload).
    pub fn reload(&self, new_table: RouteTable) -> Result<(), RoutingError> {
        if new_table.len() > self.max_routes {
            return Err(RoutingError::InvalidConfig(
                "static path table route capacity exceeded".into(),
            ));
        }
        for candidates in new_table.routes.values() {
            if candidates.is_empty() || candidates.len() > self.max_candidates_per_route {
                return Err(RoutingError::InvalidConfig(
                    "invalid candidate count in route table".into(),
                ));
            }
        }
        *self.table.write() = Arc::new(new_table);
        Ok(())
    }

    /// Inserts or replaces a single route candidate for `(peer, endpoint, plane)`.
    pub fn add_route(
        &self,
        peer: PublicKey,
        endpoint: Option<String>,
        plane: Plane,
        path: ExplicitPath,
    ) -> Result<(), RoutingError> {
        self.set_candidates(peer, endpoint, plane, vec![RouteCandidate::new(path)])
    }

    /// Inserts or replaces a single route candidate with an explicit wire `max_mtu` ceiling.
    pub fn add_route_with_mtu(
        &self,
        peer: PublicKey,
        endpoint: Option<String>,
        plane: Plane,
        path: ExplicitPath,
        max_mtu: u16,
    ) -> Result<(), RoutingError> {
        self.set_candidates(
            peer,
            endpoint,
            plane,
            vec![RouteCandidate::new(path).with_max_mtu(max_mtu)],
        )
    }

    /// Inserts or replaces a peer-default route `(peer, None, plane)`.
    pub fn add_peer_route(
        &self,
        peer: PublicKey,
        plane: Plane,
        path: ExplicitPath,
    ) -> Result<(), RoutingError> {
        self.add_route(peer, None, plane, path)
    }

    /// Inserts or replaces an endpoint-specific route `(peer, Some(endpoint), plane)`.
    pub fn add_endpoint_route(
        &self,
        peer: PublicKey,
        endpoint: impl Into<String>,
        plane: Plane,
        path: ExplicitPath,
    ) -> Result<(), RoutingError> {
        self.add_route(peer, Some(endpoint.into()), plane, path)
    }

    /// Sets an ordered list of ranked [`RouteCandidate`]s for `(peer, endpoint, plane)`.
    pub fn set_candidates(
        &self,
        peer: PublicKey,
        endpoint: Option<String>,
        plane: Plane,
        candidates: Vec<RouteCandidate>,
    ) -> Result<(), RoutingError> {
        if candidates.is_empty() {
            return Err(RoutingError::InvalidConfig(
                "route must contain at least one candidate".into(),
            ));
        }
        if candidates.len() > self.max_candidates_per_route {
            return Err(RoutingError::InvalidConfig(
                "candidate count exceeds max_candidates_per_route".into(),
            ));
        }
        let key = RouteKey {
            peer,
            endpoint,
            plane,
        };
        let mut guard = self.table.write();
        let mut next = (**guard).clone();
        if !next.routes.contains_key(&key) && next.routes.len() >= self.max_routes {
            return Err(RoutingError::InvalidConfig(
                "static path table route capacity exceeded".into(),
            ));
        }
        next.routes.insert(key, candidates);
        *guard = Arc::new(next);
        Ok(())
    }

    /// Appends one candidate to `(peer, endpoint, plane)` preserving existing candidate order.
    pub fn push_candidate(
        &self,
        peer: PublicKey,
        endpoint: Option<String>,
        plane: Plane,
        candidate: RouteCandidate,
    ) -> Result<(), RoutingError> {
        let key = RouteKey {
            peer,
            endpoint,
            plane,
        };
        let mut guard = self.table.write();
        let mut next = (**guard).clone();
        if !next.routes.contains_key(&key) && next.routes.len() >= self.max_routes {
            return Err(RoutingError::InvalidConfig(
                "static path table route capacity exceeded".into(),
            ));
        }
        let list = next.routes.entry(key).or_default();
        if list.len() >= self.max_candidates_per_route {
            return Err(RoutingError::InvalidConfig(
                "candidate count exceeds max_candidates_per_route".into(),
            ));
        }
        list.push(candidate);
        *guard = Arc::new(next);
        Ok(())
    }

    /// Removes the route for `(peer, endpoint, plane)`, returning any removed candidates.
    pub fn remove_route(
        &self,
        peer: PublicKey,
        endpoint: Option<&str>,
        plane: Plane,
    ) -> Option<Vec<RouteCandidate>> {
        let key = RouteKey {
            peer,
            endpoint: endpoint.map(str::to_owned),
            plane,
        };
        let mut guard = self.table.write();
        let mut next = (**guard).clone();
        let removed = next.routes.remove(&key);
        if removed.is_some() {
            *guard = Arc::new(next);
        }
        removed
    }

    /// Removes all configured routes.
    pub fn clear(&self) {
        *self.table.write() = Arc::new(RouteTable::new());
    }

    /// Returns all ranked candidate [`ExplicitPath`]s matching `(peer, endpoint, plane)` whose
    /// configured `max_mtu` satisfies `min_mtu`, each stamped with a unique monotonic `id`.
    #[must_use]
    pub fn resolve_candidates(
        &self,
        peer: PublicKey,
        endpoint: &str,
        plane: Plane,
        min_mtu: u16,
    ) -> Vec<ExplicitPath> {
        let snapshot = self.snapshot();
        let Some(candidates) = snapshot.lookup_candidates(peer, endpoint, plane) else {
            return Vec::new();
        };
        candidates
            .iter()
            .filter(|c| c.satisfies_min_mtu(min_mtu))
            .map(|c| {
                let mut p = c.path.clone();
                p.id = self.allocate_id();
                p
            })
            .collect()
    }

    /// Returns the number of configured route keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.table.read().len()
    }

    /// Returns `true` if no routes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn allocate_id(&self) -> u64 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

impl PathSource for StaticPathTable {
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        self.resolve_path_with_min_mtu(peer, endpoint, plane, 0)
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async move {
            let snapshot = self.snapshot();
            let candidates = snapshot
                .lookup_candidates(peer, endpoint, plane)
                .ok_or(CoreError::NoPath)?;
            let chosen = candidates
                .iter()
                .find(|c| c.satisfies_min_mtu(min_mtu))
                .ok_or(CoreError::NoPath)?;
            let mut path = chosen.path.clone();
            path.id = self.allocate_id();
            Ok(path)
        })
    }

    fn report_outcome(&self, _path_id: u64, _outcome: PathOutcome) {}
}

impl fmt::Debug for StaticPathTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticPathTable")
            .field("routes", &self.table.read().len())
            .field("max_routes", &self.max_routes)
            .field("max_candidates_per_route", &self.max_candidates_per_route)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Opt-in Serde Configuration Representation
// ---------------------------------------------------------------------------

#[cfg(feature = "serde")]
mod table_serde {
    use core::str::FromStr;

    use confluence_core::path::{ExplicitPath, HopSpec};
    use confluence_core::{Plane, PublicKey};
    use serde::{Deserialize, Serialize};

    use crate::error::RoutingError;

    use super::{RouteCandidate, RouteKey, RouteTable, StaticPathTable};

    /// Serde plane selector (`"stream"` or `"datagram"`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum RoutePlaneConfig {
        /// Stream plane.
        Stream,
        /// Datagram plane.
        Datagram,
    }

    impl From<RoutePlaneConfig> for Plane {
        fn from(value: RoutePlaneConfig) -> Self {
            match value {
                RoutePlaneConfig::Stream => Self::Stream,
                RoutePlaneConfig::Datagram => Self::Datagram,
            }
        }
    }

    impl From<Plane> for RoutePlaneConfig {
        fn from(value: Plane) -> Self {
            match value {
                Plane::Stream => Self::Stream,
                Plane::Datagram => Self::Datagram,
            }
        }
    }

    /// Serializable intermediate transit hop entry.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct HopSpecConfig {
        /// 64-character hex-encoded [`PublicKey`] of intermediate hop `H_i`.
        pub peer: String,
        /// Logical transit target published on `H_i`.
        pub target: String,
    }

    /// Serializable candidate path entry.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteCandidateConfig {
        /// Registered outbound first-hop carrier name.
        pub first_channel: String,
        /// UTF-8 first-hop locator (e.g., `"192.0.2.10:9000"` or `"relay.example:9000"`).
        pub first_locator: String,
        /// Optional requested minimum MTU floor embedded on `ExplicitPath::min_mtu`.
        #[serde(default)]
        pub min_mtu: u16,
        /// Optional configured wire MTU ceiling used to filter `resolve_path_with_min_mtu`.
        #[serde(default)]
        pub max_mtu: Option<u16>,
        /// Ordered intermediate transit hops (`H_0 .. H_{N-1}`).
        #[serde(default)]
        pub hops: Vec<HopSpecConfig>,
    }

    /// Serializable route table entry mapping `(peer, endpoint, plane)` to candidates.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteEntryConfig {
        /// 64-character hex-encoded destination [`PublicKey`].
        pub peer: String,
        /// Optional endpoint name (`None` = peer-wide default).
        #[serde(default)]
        pub endpoint: Option<String>,
        /// Transport plane.
        pub plane: RoutePlaneConfig,
        /// Ordered list of candidate paths.
        pub candidates: Vec<RouteCandidateConfig>,
    }

    /// Serializable collection of static route definitions.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteTableConfig {
        /// Configured route entries.
        #[serde(default)]
        pub routes: Vec<RouteEntryConfig>,
    }

    impl RouteTableConfig {
        /// Converts this declarative config into a validated [`RouteTable`].
        pub fn into_route_table(self) -> Result<RouteTable, RoutingError> {
            let mut table = RouteTable::new();
            for entry in self.routes {
                let peer = PublicKey::from_str(&entry.peer).map_err(|_| {
                    RoutingError::InvalidConfig("invalid destination peer public key".into())
                })?;
                if entry.candidates.is_empty() {
                    return Err(RoutingError::InvalidConfig(
                        "route entry must contain at least one candidate".into(),
                    ));
                }
                let mut candidates = Vec::with_capacity(entry.candidates.len());
                for cand in entry.candidates {
                    let mut hops = Vec::with_capacity(cand.hops.len());
                    for hop in cand.hops {
                        let hop_pk = PublicKey::from_str(&hop.peer).map_err(|_| {
                            RoutingError::InvalidConfig("invalid hop peer public key".into())
                        })?;
                        hops.push(HopSpec::new(hop_pk, hop.target));
                    }
                    let path = ExplicitPath::direct(
                        0,
                        cand.first_channel,
                        cand.first_locator.into_bytes(),
                    )
                    .with_min_mtu(cand.min_mtu)
                    .with_hops(hops);
                    let mut rc = RouteCandidate::new(path);
                    if let Some(max_mtu) = cand.max_mtu {
                        rc = rc.with_max_mtu(max_mtu);
                    }
                    candidates.push(rc);
                }
                table.routes.insert(
                    RouteKey {
                        peer,
                        endpoint: entry.endpoint,
                        plane: entry.plane.into(),
                    },
                    candidates,
                );
            }
            Ok(table)
        }

        /// Builds a [`StaticPathTable`] from this declarative config.
        pub fn into_path_table(self) -> Result<StaticPathTable, RoutingError> {
            let table = self.into_route_table()?;
            let out = StaticPathTable::new();
            out.reload(table)?;
            Ok(out)
        }
    }
}

#[cfg(feature = "serde")]
pub use table_serde::{
    HopSpecConfig, RouteCandidateConfig, RouteEntryConfig, RoutePlaneConfig, RouteTableConfig,
};
