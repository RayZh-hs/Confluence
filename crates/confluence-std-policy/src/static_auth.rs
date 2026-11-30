//! Static/ACL authorization policies, hierarchical static credentials, and single-flight
//! refreshing credentials (`StaticCredentials`, `RefreshingCredentials`, `StaticAuthorizer`,
//! `StaticPolicy`, `AclAuthorizer`, `AclTable`).

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Wake;

use confluence_core::auth::{
    AuthDenied, AuthExtensions, AuthRequest, Authorizer, CredentialProvider, CredentialRequest,
    Lease, Revocation, RevocationReceiver, RevocationSender, revocation_channel,
};
use confluence_core::constants::MAX_WIRE_LEASE_TTL;
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};
use confluence_core::{
    CoreError, Credential, Plane, PublicKey, PublicationId, TargetRef, ValidatedName,
};
use parking_lot::{Mutex, RwLock};
use subtle::ConstantTimeEq;

use crate::TargetKey;
use crate::error::PolicyError;

/// Default lease TTL granted by [`StaticRule`] and [`AclRule`] (`300 s`).
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(300);

/// Default bounded capacity of live [`RevocationSender`] channels (`1024`).
pub const DEFAULT_REVOCATION_CAPACITY: usize = 1024;

/// Default maximum number of rules stored in [`StaticAuthorizer`].
pub const DEFAULT_MAX_STATIC_RULES: usize = 16_384;

/// Default maximum number of credential entries stored in [`StaticCredentials`].
pub const DEFAULT_MAX_STATIC_CREDENTIALS: usize = 16_384;

/// Default maximum number of cached entries (and concurrent flights) in [`RefreshingCredentials`].
pub const DEFAULT_MAX_CACHED_CREDENTIALS: usize = 4_096;

/// Default maximum number of concurrent waiters coalesced onto a single in-flight fetch in
/// [`RefreshingCredentials`].
pub const DEFAULT_MAX_WAITERS_PER_FLIGHT: usize = 256;

/// Default refresh lead margin for [`RefreshingCredentials`] (`30 s`).
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// PeerMatch, TargetMatch & StaticRule
// ---------------------------------------------------------------------------

/// Peer selector for [`StaticRule`] and [`AclRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerMatch {
    /// Matches only the exact remote peer static public key (constant-time comparison).
    Exact(PublicKey),
    /// Matches any authenticated remote peer.
    Any,
}

impl PeerMatch {
    /// Returns `true` if `peer` matches this selector.
    #[must_use]
    pub fn matches(&self, peer: PublicKey) -> bool {
        match self {
            Self::Exact(expected) => expected.ct_eq(&peer),
            Self::Any => true,
        }
    }
}

/// Target selector for [`StaticRule`] and [`AclRule`].
///
/// Always evaluates against the **full** requested target name (`AuthRequest::target`), never a
/// prefix-stripped transit subtarget.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetMatch {
    /// Matches an exact named Endpoint target (optionally restricted to one [`Plane`]).
    Endpoint {
        /// Exact endpoint name (`1..=255` UTF-8 bytes).
        name: String,
        /// Optional plane restriction (`None` matches both planes).
        plane: Option<Plane>,
    },
    /// Matches an exact named Transit target (optionally restricted to one [`Plane`]).
    TransitExact {
        /// Exact transit name (`1..=255` UTF-8 bytes).
        name: String,
        /// Optional plane restriction (`None` matches both planes).
        plane: Option<Plane>,
    },
    /// Matches any Transit target beginning with `prefix` and a non-empty suffix
    /// (`target.starts_with(prefix) && target.len() > prefix.len()`).
    TransitPrefix {
        /// Transit prefix (`1..=255` UTF-8 bytes).
        prefix: String,
        /// Optional plane restriction (`None` matches both planes).
        plane: Option<Plane>,
    },
    /// Matches any Endpoint target on the optional [`Plane`] (`None` matches both planes).
    AnyEndpoint(Option<Plane>),
    /// Matches any Transit target on the optional [`Plane`] (`None` matches both planes).
    AnyTransit(Option<Plane>),
}

impl TargetMatch {
    /// Creates an exact Endpoint matcher.
    #[must_use]
    pub fn endpoint(name: impl Into<String>, plane: Option<Plane>) -> Self {
        Self::Endpoint {
            name: name.into(),
            plane,
        }
    }

    /// Creates an exact Stream Endpoint matcher.
    #[must_use]
    pub fn stream_endpoint(name: impl Into<String>) -> Self {
        Self::Endpoint {
            name: name.into(),
            plane: Some(Plane::Stream),
        }
    }

    /// Creates an exact Datagram Endpoint matcher.
    #[must_use]
    pub fn datagram_endpoint(name: impl Into<String>) -> Self {
        Self::Endpoint {
            name: name.into(),
            plane: Some(Plane::Datagram),
        }
    }

    /// Creates an exact Transit matcher.
    #[must_use]
    pub fn transit_exact(name: impl Into<String>, plane: Option<Plane>) -> Self {
        Self::TransitExact {
            name: name.into(),
            plane,
        }
    }

    /// Creates a prefix Transit matcher.
    #[must_use]
    pub fn transit_prefix(prefix: impl Into<String>, plane: Option<Plane>) -> Self {
        Self::TransitPrefix {
            prefix: prefix.into(),
            plane,
        }
    }

    /// Creates a wildcard Endpoint matcher.
    #[must_use]
    pub const fn any_endpoint(plane: Option<Plane>) -> Self {
        Self::AnyEndpoint(plane)
    }

    /// Creates a wildcard Transit matcher.
    #[must_use]
    pub const fn any_transit(plane: Option<Plane>) -> Self {
        Self::AnyTransit(plane)
    }

    /// Validates any embedded endpoint/transit/prefix name against Core's `1..=255` UTF-8 bound.
    pub fn validate(&self) -> Result<(), PolicyError> {
        match self {
            Self::Endpoint { name, .. } | Self::TransitExact { name, .. } => {
                ValidatedName::validate_str(name).map_err(|_| {
                    PolicyError::InvalidRule("target name must be 1..=255 bytes".into())
                })?;
            }
            Self::TransitPrefix { prefix, .. } => {
                ValidatedName::validate_str(prefix).map_err(|_| {
                    PolicyError::InvalidRule("transit prefix must be 1..=255 bytes".into())
                })?;
            }
            Self::AnyEndpoint(_) | Self::AnyTransit(_) => {}
        }
        Ok(())
    }

    /// Returns `true` if `target` matches this selector.
    #[must_use]
    pub fn matches(&self, target: TargetRef<'_>) -> bool {
        let plane_ok = |filter: Option<Plane>, actual: Plane| filter.is_none_or(|p| p == actual);
        match (self, target) {
            (
                Self::Endpoint {
                    name: expected,
                    plane: filter,
                },
                TargetRef::Endpoint { name, plane },
            ) => plane_ok(*filter, plane) && name == expected,
            (
                Self::TransitExact {
                    name: expected,
                    plane: filter,
                },
                TargetRef::Transit { name, plane },
            ) => plane_ok(*filter, plane) && name == expected,
            (
                Self::TransitPrefix {
                    prefix,
                    plane: filter,
                },
                TargetRef::Transit { name, plane },
            ) => {
                plane_ok(*filter, plane)
                    && name.starts_with(prefix.as_str())
                    && name.len() > prefix.len()
            }
            (Self::AnyEndpoint(filter), TargetRef::Endpoint { plane, .. })
            | (Self::AnyTransit(filter), TargetRef::Transit { plane, .. }) => {
                plane_ok(*filter, plane)
            }
            _ => false,
        }
    }
}

/// Single authorization policy rule evaluated by [`StaticAuthorizer`].
#[derive(Clone)]
pub struct StaticRule {
    /// Peer selector (exact public key or wildcard).
    pub peer: PeerMatch,
    /// Target selector (exact/prefix/wildcard endpoint or transit).
    pub target: TargetMatch,
    /// Optional required credential verified in constant time (`ct_eq`).
    pub required_credential: Option<Credential>,
    /// Lease TTL granted when this rule matches (default: `300 s`).
    pub lease_ttl: Duration,
    /// Typed application claims attached to granted leases.
    pub extensions: AuthExtensions,
}

impl StaticRule {
    /// Creates a rule matching `(peer, target)` with [`DEFAULT_LEASE_TTL`], no credential
    /// requirement, and empty extensions.
    #[must_use]
    pub fn new(peer: PeerMatch, target: TargetMatch) -> Self {
        Self {
            peer,
            target,
            required_credential: None,
            lease_ttl: DEFAULT_LEASE_TTL,
            extensions: AuthExtensions::empty(),
        }
    }

    /// Requires callers to present `credential` (verified in constant time).
    #[must_use]
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.required_credential = Some(credential);
        self
    }

    /// Sets the granted lease TTL.
    #[must_use]
    pub const fn with_lease_ttl(mut self, ttl: Duration) -> Self {
        self.lease_ttl = ttl;
        self
    }

    /// Sets the [`AuthExtensions`] attached to granted leases.
    #[must_use]
    pub fn with_extensions(mut self, extensions: AuthExtensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Inserts a single typed claim `T` into `self.extensions`.
    #[must_use]
    pub fn with_context<T: Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }

    /// Validates rule target names and lease TTL (`1 ms ..= 24 h`).
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.target.validate()?;
        if self.lease_ttl.as_millis() == 0 || self.lease_ttl > MAX_WIRE_LEASE_TTL {
            return Err(PolicyError::InvalidRule(
                "lease_ttl must be >= 1 ms and <= 24 h".into(),
            ));
        }
        Ok(())
    }

    fn matches(&self, req: &AuthRequest<'_>) -> bool {
        if !self.peer.matches(req.peer) || !self.target.matches(req.target) {
            return false;
        }
        match self.required_credential {
            Some(ref expected) => bool::from(req.credential.ct_eq(expected.as_bytes())),
            None => true,
        }
    }
}

impl fmt::Debug for StaticRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticRule")
            .field("peer", &self.peer)
            .field("target", &self.target)
            .field("required_credential", &self.required_credential)
            .field("lease_ttl", &self.lease_ttl)
            .field("extensions", &self.extensions)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// StaticAuthorizer
// ---------------------------------------------------------------------------

struct RuleEntry {
    id: u64,
    rule: StaticRule,
}

/// Fail-closed, thread-safe static policy [`Authorizer`] with constant-time peer/credential
/// verification, dynamic rule mutation, and live [`Revocation`] streaming.
pub struct StaticAuthorizer {
    rules: RwLock<Vec<RuleEntry>>,
    next_rule_id: AtomicU64,
    max_rules: usize,
    revocations: RevocationSender,
}

impl Default for StaticAuthorizer {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticAuthorizer {
    /// Creates an empty, fail-closed `StaticAuthorizer` with default capacities
    /// (`revocation_channel(1024)`).
    #[must_use]
    pub fn new() -> Self {
        let (revocations, _rx) = revocation_channel(DEFAULT_REVOCATION_CAPACITY);
        Self {
            rules: RwLock::new(Vec::new()),
            next_rule_id: AtomicU64::new(1),
            max_rules: DEFAULT_MAX_STATIC_RULES,
            revocations,
        }
    }

    /// Configures the maximum number of rules accepted by [`Self::add_rule`].
    #[must_use]
    pub fn with_max_rules(mut self, max_rules: usize) -> Self {
        self.max_rules = max_rules.max(1);
        self
    }

    /// Configures the bounded broadcast capacity of the live revocation channel.
    #[must_use]
    pub fn with_revocation_capacity(mut self, capacity: usize) -> Self {
        let (revocations, _rx) = revocation_channel(capacity.max(1));
        self.revocations = revocations;
        self
    }

    /// Validates and appends a [`StaticRule`], returning its assigned unique `rule_id`.
    pub fn add_rule(&self, rule: StaticRule) -> Result<u64, PolicyError> {
        rule.validate()?;
        let mut rules = self.rules.write();
        if rules.len() >= self.max_rules {
            return Err(PolicyError::InvalidConfig(
                "static authorizer rule limit exceeded".into(),
            ));
        }
        let id = self.next_rule_id.fetch_add(1, Ordering::Relaxed);
        rules.push(RuleEntry { id, rule });
        Ok(id)
    }

    /// Atomically removes the rule identified by `rule_id` and emits the corresponding live
    /// [`Revocation`] event if a rule was removed.
    pub fn remove_rule(&self, rule_id: u64) -> Option<StaticRule> {
        let removed = {
            let mut rules = self.rules.write();
            let pos = rules.iter().position(|e| e.id == rule_id)?;
            rules.remove(pos).rule
        };
        self.revocations
            .send(revocation_for_rule(&removed.peer, &removed.target));
        Some(removed)
    }

    /// Removes all exact-peer rules for `peer` and emits [`Revocation::Peer`].
    pub fn remove_peer_rules(&self, peer: PublicKey) -> usize {
        let removed = {
            let mut rules = self.rules.write();
            let before = rules.len();
            rules.retain(|e| !matches!(e.rule.peer, PeerMatch::Exact(pk) if pk.ct_eq(&peer)));
            before - rules.len()
        };
        self.revocations.send(Revocation::Peer(peer));
        removed
    }

    /// Removes all rules and emits [`Revocation::All`].
    pub fn clear_rules(&self) {
        self.rules.write().clear();
        self.revocations.send(Revocation::All);
    }

    /// Emits a live [`Revocation::Peer`] signal without modifying rules.
    pub fn revoke_peer(&self, peer: PublicKey) {
        self.revocations.send(Revocation::Peer(peer));
    }

    /// Emits a live [`Revocation::Endpoint`] signal without modifying rules.
    pub fn revoke_endpoint(&self, name: impl Into<String>) {
        self.revocations.send(Revocation::Endpoint(name.into()));
    }

    /// Emits a live [`Revocation::Transit`] signal without modifying rules.
    pub fn revoke_transit(&self, name: impl Into<String>) {
        self.revocations.send(Revocation::Transit(name.into()));
    }

    /// Emits a live [`Revocation::All`] signal without modifying rules.
    pub fn revoke_all(&self) {
        self.revocations.send(Revocation::All);
    }

    /// Returns the number of currently installed rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.read().len()
    }

    /// Returns a reference to the underlying [`RevocationSender`].
    #[must_use]
    pub fn revocation_sender(&self) -> &RevocationSender {
        &self.revocations
    }

    /// Subscribes a new [`RevocationReceiver`] compatible with
    /// [`confluence_core::ScopeInstance::add_revocation_stream`].
    #[must_use]
    pub fn revocation_stream(&self) -> RevocationReceiver {
        self.revocations.subscribe()
    }
}

fn revocation_for_rule(peer: &PeerMatch, target: &TargetMatch) -> Revocation {
    match (peer, target) {
        (PeerMatch::Exact(pk), _) => Revocation::Peer(*pk),
        (PeerMatch::Any, TargetMatch::Endpoint { name, .. }) => Revocation::Endpoint(name.clone()),
        (PeerMatch::Any, TargetMatch::TransitExact { name, .. }) => {
            Revocation::Transit(name.clone())
        }
        (PeerMatch::Any, _) => Revocation::All,
    }
}

impl Authorizer for StaticAuthorizer {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async move {
            let (ttl, extensions) = {
                let rules = self.rules.read();
                let Some(entry) = rules.iter().find(|e| e.rule.matches(&req)) else {
                    return Err(AuthDenied::Denied);
                };
                (entry.rule.lease_ttl, entry.rule.extensions.clone())
            };
            Ok(Lease::new(ttl).with_extensions(extensions))
        })
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        vec![self.revocations.subscribe()]
    }
}

impl fmt::Debug for StaticAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticAuthorizer")
            .field("rule_count", &self.rules.read().len())
            .field("max_rules", &self.max_rules)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// StaticPolicy (Opt-in Serde & Opt-in TOML)
// ---------------------------------------------------------------------------

#[cfg(feature = "serde")]
mod policy_serde {
    use core::fmt;
    use core::str::FromStr;
    use core::time::Duration;

    use confluence_core::constants::CREDENTIAL_MAX;
    use confluence_core::{Credential, Plane, PublicKey};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use crate::error::PolicyError;
    #[cfg(feature = "toml")]
    use crate::error::sanitize_toml_parse_error;

    use super::{DEFAULT_LEASE_TTL, PeerMatch, StaticAuthorizer, StaticRule, TargetMatch};

    /// Zeroized, `Debug`-redacted secret string used inside [`StaticRulePolicy`].
    #[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
    pub struct SecretString(String);

    impl SecretString {
        /// Constructs a `SecretString` from an owned `String`.
        #[must_use]
        pub fn new(value: impl Into<String>) -> Self {
            Self(value.into())
        }

        /// Exposes the underlying secret string slice.
        #[must_use]
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl fmt::Debug for SecretString {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("SecretString([REDACTED])")
        }
    }

    impl Serialize for SecretString {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_str(&self.0)
        }
    }

    impl<'de> Deserialize<'de> for SecretString {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            String::deserialize(deserializer).map(Self)
        }
    }

    /// Lowercase serde plane filter (`"stream"` or `"datagram"`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum PlaneFilter {
        /// Stream plane (`Plane::Stream`).
        Stream,
        /// Datagram plane (`Plane::Datagram`).
        Datagram,
    }

    impl From<PlaneFilter> for Plane {
        fn from(value: PlaneFilter) -> Self {
            match value {
                PlaneFilter::Stream => Self::Stream,
                PlaneFilter::Datagram => Self::Datagram,
            }
        }
    }

    impl From<Plane> for PlaneFilter {
        fn from(value: Plane) -> Self {
            match value {
                Plane::Stream => Self::Stream,
                Plane::Datagram => Self::Datagram,
            }
        }
    }

    /// Target kind discriminator in [`StaticRulePolicy`] entries.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TargetKindConfig {
        /// Exact Endpoint target (`target` required).
        Endpoint,
        /// Exact Transit target (`target` required).
        Transit,
        /// Prefix Transit target (`target` required).
        TransitPrefix,
        /// Wildcard Endpoint target (`target` omitted).
        AnyEndpoint,
        /// Wildcard Transit target (`target` omitted).
        AnyTransit,
    }

    /// Serializable static authorization rule entry inside [`StaticPolicy`].
    ///
    /// Unknown fields are rejected fail-closed (`#[serde(deny_unknown_fields)]`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct StaticRulePolicy {
        /// `"*"` for any peer, or a 64-character hex-encoded [`PublicKey`].
        pub peer: String,
        /// Target match category.
        pub target_kind: TargetKindConfig,
        /// Endpoint name, exact transit name, or transit prefix (omitted for wildcard kinds).
        #[serde(default)]
        pub target: Option<String>,
        /// Optional plane restriction (`"stream"` or `"datagram"`).
        #[serde(default)]
        pub plane: Option<PlaneFilter>,
        /// Optional required credential encoded as lowercase/uppercase hex (`<= 256` hex chars).
        #[serde(default)]
        pub credential_hex: Option<SecretString>,
        /// Optional required credential encoded as raw UTF-8 bytes (`<= 128` bytes).
        #[serde(default)]
        pub credential_utf8: Option<SecretString>,
        /// Optional rule-specific lease TTL override in seconds.
        #[serde(default)]
        pub lease_ttl_secs: Option<u64>,
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn decode_hex_credential(input: &str) -> Result<Credential, PolicyError> {
        let trimmed = input.trim();
        let raw = trimmed.as_bytes();
        if raw.len() % 2 != 0 {
            return Err(PolicyError::InvalidCredential(
                "hex credential must have even length".into(),
            ));
        }
        let byte_len = raw.len() / 2;
        if byte_len > CREDENTIAL_MAX {
            return Err(PolicyError::InvalidCredential(
                "credential exceeds CREDENTIAL_MAX (128 bytes)".into(),
            ));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(byte_len));
        for pair in raw.chunks_exact(2) {
            let hi = hex_nibble(pair[0])
                .ok_or_else(|| PolicyError::InvalidCredential("invalid hex character".into()))?;
            let lo = hex_nibble(pair[1])
                .ok_or_else(|| PolicyError::InvalidCredential("invalid hex character".into()))?;
            bytes.push((hi << 4) | lo);
        }
        Credential::from_slice(&bytes)
            .map_err(|_| PolicyError::InvalidCredential("credential exceeds 128 bytes".into()))
    }

    impl StaticRulePolicy {
        /// Converts this declarative policy entry into a validated runtime [`StaticRule`].
        pub fn into_static_rule(self, default_ttl: Duration) -> Result<StaticRule, PolicyError> {
            let peer = if self.peer.trim() == "*" {
                PeerMatch::Any
            } else {
                let pk = PublicKey::from_str(&self.peer).map_err(|_| {
                    PolicyError::InvalidPublicKey(
                        "expected '*' or 64-character hex public key".into(),
                    )
                })?;
                PeerMatch::Exact(pk)
            };

            let plane = self.plane.map(Plane::from);
            let target = match self.target_kind {
                TargetKindConfig::Endpoint => {
                    let name = self.target.ok_or_else(|| {
                        PolicyError::InvalidRule("endpoint rule requires 'target'".into())
                    })?;
                    TargetMatch::Endpoint { name, plane }
                }
                TargetKindConfig::Transit => {
                    let name = self.target.ok_or_else(|| {
                        PolicyError::InvalidRule("transit rule requires 'target'".into())
                    })?;
                    TargetMatch::TransitExact { name, plane }
                }
                TargetKindConfig::TransitPrefix => {
                    let prefix = self.target.ok_or_else(|| {
                        PolicyError::InvalidRule("transit_prefix rule requires 'target'".into())
                    })?;
                    TargetMatch::TransitPrefix { prefix, plane }
                }
                TargetKindConfig::AnyEndpoint => {
                    if self.target.is_some() {
                        return Err(PolicyError::InvalidRule(
                            "any_endpoint rule must not specify 'target'".into(),
                        ));
                    }
                    TargetMatch::AnyEndpoint(plane)
                }
                TargetKindConfig::AnyTransit => {
                    if self.target.is_some() {
                        return Err(PolicyError::InvalidRule(
                            "any_transit rule must not specify 'target'".into(),
                        ));
                    }
                    TargetMatch::AnyTransit(plane)
                }
            };

            let required_credential = match (self.credential_hex, self.credential_utf8) {
                (Some(_), Some(_)) => {
                    return Err(PolicyError::InvalidRule(
                        "rule cannot specify both credential_hex and credential_utf8".into(),
                    ));
                }
                (Some(hex_str), None) => Some(decode_hex_credential(hex_str.as_str())?),
                (None, Some(utf8_str)) => {
                    let cred =
                        Credential::from_slice(utf8_str.as_str().as_bytes()).map_err(|_| {
                            PolicyError::InvalidCredential(
                                "credential exceeds CREDENTIAL_MAX (128 bytes)".into(),
                            )
                        })?;
                    Some(cred)
                }
                (None, None) => None,
            };

            let lease_ttl = self
                .lease_ttl_secs
                .map(Duration::from_secs)
                .unwrap_or(default_ttl);

            let mut rule = StaticRule::new(peer, target).with_lease_ttl(lease_ttl);
            if let Some(cred) = required_credential {
                rule = rule.with_credential(cred);
            }
            rule.validate()?;
            Ok(rule)
        }
    }

    const fn default_lease_ttl_secs() -> u64 {
        DEFAULT_LEASE_TTL.as_secs()
    }

    /// Declarative Serde representation of a [`StaticAuthorizer`] policy.
    ///
    /// Rejects unknown fields fail-closed. TOML parsing/serialization helpers are enabled when
    /// the `toml` Cargo feature is active.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct StaticPolicy {
        /// Default lease TTL in seconds applied to rules that omit `lease_ttl_secs` (default: `300`).
        #[serde(default = "default_lease_ttl_secs")]
        pub default_lease_ttl_secs: u64,
        /// Ordered list of authorization rules.
        #[serde(default)]
        pub rules: Vec<StaticRulePolicy>,
    }

    impl Default for StaticPolicy {
        fn default() -> Self {
            Self {
                default_lease_ttl_secs: default_lease_ttl_secs(),
                rules: Vec::new(),
            }
        }
    }

    impl StaticPolicy {
        /// Parses a TOML document into a [`StaticPolicy`], sanitizing parse errors so raw TOML
        /// input snippets (which may include secret credentials) are never embedded in errors.
        #[cfg(feature = "toml")]
        pub fn parse_toml(input: &str) -> Result<Self, PolicyError> {
            toml::from_str(input).map_err(|err| sanitize_toml_parse_error(input, &err))
        }

        /// Serializes this [`StaticPolicy`] to a TOML string.
        #[cfg(feature = "toml")]
        pub fn to_toml(&self) -> Result<String, PolicyError> {
            Ok(toml::to_string(self)?)
        }

        /// Builds a [`StaticAuthorizer`] from this policy.
        pub fn into_authorizer(self) -> Result<StaticAuthorizer, PolicyError> {
            let default_ttl = Duration::from_secs(self.default_lease_ttl_secs);
            let auth = StaticAuthorizer::new();
            for entry in self.rules {
                let rule = entry.into_static_rule(default_ttl)?;
                auth.add_rule(rule)?;
            }
            Ok(auth)
        }

        /// Parses a TOML document directly into a validated [`StaticAuthorizer`].
        #[cfg(feature = "toml")]
        pub fn from_toml(input: &str) -> Result<StaticAuthorizer, PolicyError> {
            Self::parse_toml(input)?.into_authorizer()
        }
    }
}

#[cfg(feature = "serde")]
pub use policy_serde::{
    PlaneFilter, SecretString, StaticPolicy, StaticRulePolicy, TargetKindConfig,
};

// ---------------------------------------------------------------------------
// AclTable & AclAuthorizer (Hot-Reloadable RwLock<Arc<AclTable>>)
// ---------------------------------------------------------------------------

/// Decision effect of an [`AclRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AclEffect {
    /// Admit the request with the rule's TTL and extensions.
    Allow,
    /// Explicitly deny the request (short-circuits subsequent rules).
    Deny,
}

/// Single ordered rule in an [`AclTable`].
///
/// Matches against `req.peer`, `req.target` (full unstripped name + plane), optional
/// `req.publication_id`, and optional constant-time `req.credential`.
#[derive(Clone)]
pub struct AclRule {
    /// Rule decision (`Allow` or `Deny`).
    pub effect: AclEffect,
    /// Peer matcher (`Exact(pk)` or `Any`).
    pub peer: PeerMatch,
    /// Target matcher (endpoint, exact transit, prefix transit, or wildcard).
    pub target: TargetMatch,
    /// Optional publication ID constraint matching `AuthRequest::publication_id`.
    pub publication_id: Option<PublicationId>,
    /// Optional required credential verified in constant time (`ct_eq`).
    pub required_credential: Option<Credential>,
    /// Lease TTL granted for `Allow` rules (default: `300 s`).
    pub lease_ttl: Duration,
    /// Typed application claims attached to granted leases.
    pub extensions: AuthExtensions,
}

impl AclRule {
    /// Creates an [`AclEffect::Allow`] rule matching `(peer, target)`.
    #[must_use]
    pub fn allow(peer: PeerMatch, target: TargetMatch) -> Self {
        Self {
            effect: AclEffect::Allow,
            peer,
            target,
            publication_id: None,
            required_credential: None,
            lease_ttl: DEFAULT_LEASE_TTL,
            extensions: AuthExtensions::empty(),
        }
    }

    /// Creates an [`AclEffect::Deny`] rule matching `(peer, target)`.
    #[must_use]
    pub fn deny(peer: PeerMatch, target: TargetMatch) -> Self {
        Self {
            effect: AclEffect::Deny,
            peer,
            target,
            publication_id: None,
            required_credential: None,
            lease_ttl: DEFAULT_LEASE_TTL,
            extensions: AuthExtensions::empty(),
        }
    }

    /// Restricts this rule to a specific [`PublicationId`].
    #[must_use]
    pub const fn with_publication_id(mut self, publication_id: PublicationId) -> Self {
        self.publication_id = Some(publication_id);
        self
    }

    /// Requires callers to present `credential` (verified in constant time).
    #[must_use]
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.required_credential = Some(credential);
        self
    }

    /// Sets the granted lease TTL for `Allow` rules.
    #[must_use]
    pub const fn with_lease_ttl(mut self, ttl: Duration) -> Self {
        self.lease_ttl = ttl;
        self
    }

    /// Sets the [`AuthExtensions`] attached to granted leases.
    #[must_use]
    pub fn with_extensions(mut self, extensions: AuthExtensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Inserts a typed claim `T` into `self.extensions`.
    #[must_use]
    pub fn with_context<T: Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }

    /// Validates rule target names and lease TTL (`1 ms ..= 24 h` for `Allow` rules).
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.target.validate()?;
        if self.effect == AclEffect::Allow
            && (self.lease_ttl.as_millis() == 0 || self.lease_ttl > MAX_WIRE_LEASE_TTL)
        {
            return Err(PolicyError::InvalidRule(
                "lease_ttl must be >= 1 ms and <= 24 h".into(),
            ));
        }
        Ok(())
    }

    fn matches(&self, req: &AuthRequest<'_>) -> bool {
        if !self.peer.matches(req.peer) || !self.target.matches(req.target) {
            return false;
        }
        if let Some(expected_pub) = self.publication_id {
            if req.publication_id != expected_pub {
                return false;
            }
        }
        match self.required_credential {
            Some(ref expected) => bool::from(req.credential.ct_eq(expected.as_bytes())),
            None => true,
        }
    }

    fn policy_equivalent(&self, other: &Self) -> bool {
        self.effect == other.effect
            && self.peer == other.peer
            && self.target == other.target
            && self.publication_id == other.publication_id
            && self.required_credential == other.required_credential
            && self.lease_ttl == other.lease_ttl
    }
}

impl fmt::Debug for AclRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclRule")
            .field("effect", &self.effect)
            .field("peer", &self.peer)
            .field("target", &self.target)
            .field("publication_id", &self.publication_id)
            .field("required_credential", &self.required_credential)
            .field("lease_ttl", &self.lease_ttl)
            .field("extensions", &self.extensions)
            .finish()
    }
}

/// Immutable snapshot of ordered [`AclRule`]s evaluated first-match, fail-closed by [`AclAuthorizer`].
#[derive(Clone, Default)]
pub struct AclTable {
    rules: Vec<AclRule>,
}

impl AclTable {
    /// Creates an empty fail-closed `AclTable`.
    #[must_use]
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Validates and constructs an `AclTable` from ordered `rules` (first-match semantics).
    pub fn new(rules: Vec<AclRule>) -> Result<Self, PolicyError> {
        for rule in &rules {
            rule.validate()?;
        }
        Ok(Self { rules })
    }

    /// Returns the ordered rule slice.
    #[must_use]
    pub fn rules(&self) -> &[AclRule] {
        &self.rules
    }

    /// Evaluates `req` against this table (default-deny if no rule matches).
    pub fn evaluate(&self, req: &AuthRequest<'_>) -> Result<Lease, AuthDenied> {
        for rule in &self.rules {
            if rule.matches(req) {
                return match rule.effect {
                    AclEffect::Allow => {
                        Ok(Lease::new(rule.lease_ttl).with_extensions(rule.extensions.clone()))
                    }
                    AclEffect::Deny => Err(AuthDenied::Denied),
                };
            }
        }
        Err(AuthDenied::Denied)
    }
}

impl fmt::Debug for AclTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclTable")
            .field("rule_count", &self.rules.len())
            .finish()
    }
}

/// Live hot-reloadable ACL [`Authorizer`] backed by `RwLock<Arc<AclTable>>` and
/// `revocation_channel(1024)`.
///
/// Atomic [`AclAuthorizer::reload`] swaps the active table snapshot without rebuilding
/// `ScopeInstance` and automatically emits targeted [`Revocation`] events for removed or
/// tightened rules.
pub struct AclAuthorizer {
    table: RwLock<Arc<AclTable>>,
    revocations: RevocationSender,
}

impl Default for AclAuthorizer {
    fn default() -> Self {
        Self::empty()
    }
}

impl AclAuthorizer {
    /// Creates a new `AclAuthorizer` initialized with `initial` and `revocation_channel(1024)`.
    #[must_use]
    pub fn new(initial: AclTable) -> Self {
        let (revocations, _rx) = revocation_channel(DEFAULT_REVOCATION_CAPACITY);
        Self {
            table: RwLock::new(Arc::new(initial)),
            revocations,
        }
    }

    /// Creates an empty fail-closed `AclAuthorizer`.
    #[must_use]
    pub fn empty() -> Self {
        Self::new(AclTable::empty())
    }

    /// Configures the bounded broadcast capacity of the live revocation channel.
    #[must_use]
    pub fn with_revocation_capacity(mut self, capacity: usize) -> Self {
        let (revocations, _rx) = revocation_channel(capacity.max(1));
        self.revocations = revocations;
        self
    }

    /// Returns a cheap `Arc` snapshot of the current [`AclTable`].
    #[must_use]
    pub fn snapshot(&self) -> Arc<AclTable> {
        Arc::clone(&*self.table.read())
    }

    /// Atomically replaces the active [`AclTable`] and emits targeted [`Revocation`] events for
    /// any newly added `Deny` rules, reordered `Deny` rules that now shadow previously allowed
    /// rules, or removed/narrowed `Allow` rules.
    pub fn reload(&self, new_table: AclTable) {
        let new_arc = Arc::new(new_table);
        let old_arc = {
            let mut guard = self.table.write();
            core::mem::replace(&mut *guard, Arc::clone(&new_arc))
        };
        for ev in compute_reload_revocations(&old_arc, &new_arc) {
            self.revocations.send(ev);
        }
    }

    /// Atomically replaces the active [`AclTable`] and emits caller-specified [`Revocation`]s.
    pub fn reload_with_revocations(
        &self,
        new_table: AclTable,
        events: impl IntoIterator<Item = Revocation>,
    ) {
        let new_arc = Arc::new(new_table);
        *self.table.write() = new_arc;
        for ev in events {
            self.revocations.send(ev);
        }
    }

    /// Emits a live [`Revocation::Peer`] signal.
    pub fn revoke_peer(&self, peer: PublicKey) {
        self.revocations.send(Revocation::Peer(peer));
    }

    /// Emits a live [`Revocation::Endpoint`] signal.
    pub fn revoke_endpoint(&self, name: impl Into<String>) {
        self.revocations.send(Revocation::Endpoint(name.into()));
    }

    /// Emits a live [`Revocation::Transit`] signal.
    pub fn revoke_transit(&self, name: impl Into<String>) {
        self.revocations.send(Revocation::Transit(name.into()));
    }

    /// Emits a live [`Revocation::All`] signal.
    pub fn revoke_all(&self) {
        self.revocations.send(Revocation::All);
    }

    /// Returns a reference to the underlying [`RevocationSender`].
    #[must_use]
    pub fn revocation_sender(&self) -> &RevocationSender {
        &self.revocations
    }

    /// Subscribes a new [`RevocationReceiver`] compatible with
    /// [`confluence_core::ScopeInstance::add_revocation_stream`].
    #[must_use]
    pub fn revocation_stream(&self) -> RevocationReceiver {
        self.revocations.subscribe()
    }
}

fn planes_may_overlap(a: Option<Plane>, b: Option<Plane>) -> bool {
    match (a, b) {
        (Some(pa), Some(pb)) => pa == pb,
        _ => true,
    }
}

fn peer_may_overlap(a: PeerMatch, b: PeerMatch) -> bool {
    match (a, b) {
        (PeerMatch::Exact(pa), PeerMatch::Exact(pb)) => pa == pb,
        _ => true,
    }
}

fn target_may_overlap(a: &TargetMatch, b: &TargetMatch) -> bool {
    match (a, b) {
        (
            TargetMatch::Endpoint {
                name: na,
                plane: pa,
            },
            TargetMatch::Endpoint {
                name: nb,
                plane: pb,
            },
        ) => planes_may_overlap(*pa, *pb) && na == nb,
        (TargetMatch::Endpoint { plane: pa, .. }, TargetMatch::AnyEndpoint(pb))
        | (TargetMatch::AnyEndpoint(pa), TargetMatch::Endpoint { plane: pb, .. })
        | (TargetMatch::AnyEndpoint(pa), TargetMatch::AnyEndpoint(pb)) => {
            planes_may_overlap(*pa, *pb)
        }
        (
            TargetMatch::TransitExact {
                name: na,
                plane: pa,
            },
            TargetMatch::TransitExact {
                name: nb,
                plane: pb,
            },
        ) => planes_may_overlap(*pa, *pb) && na == nb,
        (
            TargetMatch::TransitExact { name, plane: pa },
            TargetMatch::TransitPrefix { prefix, plane: pb },
        )
        | (
            TargetMatch::TransitPrefix { prefix, plane: pa },
            TargetMatch::TransitExact { name, plane: pb },
        ) => {
            planes_may_overlap(*pa, *pb)
                && name.starts_with(prefix.as_str())
                && name.len() > prefix.len()
        }
        (
            TargetMatch::TransitPrefix {
                prefix: pa_pfx,
                plane: pa,
            },
            TargetMatch::TransitPrefix {
                prefix: pb_pfx,
                plane: pb,
            },
        ) => {
            planes_may_overlap(*pa, *pb)
                && (pa_pfx.starts_with(pb_pfx.as_str()) || pb_pfx.starts_with(pa_pfx.as_str()))
        }
        (TargetMatch::AnyTransit(pa), TargetMatch::TransitExact { plane: pb, .. })
        | (TargetMatch::TransitExact { plane: pa, .. }, TargetMatch::AnyTransit(pb))
        | (TargetMatch::AnyTransit(pa), TargetMatch::TransitPrefix { plane: pb, .. })
        | (TargetMatch::TransitPrefix { plane: pa, .. }, TargetMatch::AnyTransit(pb))
        | (TargetMatch::AnyTransit(pa), TargetMatch::AnyTransit(pb)) => {
            planes_may_overlap(*pa, *pb)
        }
        _ => false,
    }
}

fn rules_may_overlap(a: &AclRule, b: &AclRule) -> bool {
    if !peer_may_overlap(a.peer, b.peer) || !target_may_overlap(&a.target, &b.target) {
        return false;
    }
    if let (Some(pa), Some(pb)) = (a.publication_id, b.publication_id) {
        if pa != pb {
            return false;
        }
    }
    if let (Some(ca), Some(cb)) = (&a.required_credential, &b.required_credential) {
        if ca != cb {
            return false;
        }
    }
    true
}

fn compute_reload_revocations(old: &AclTable, new: &AclTable) -> Vec<Revocation> {
    let mut events = Vec::new();
    let mut seen = HashSet::new();

    let mut record = |ev: Revocation| -> bool {
        if matches!(ev, Revocation::All) {
            return true;
        }
        if seen.insert(ev.clone()) {
            events.push(ev);
        }
        false
    };

    // Track Deny rules in `new` that already existed in `old` as `(new_idx, earliest_old_idx)`
    // so we can detect first-match shadowing introduced by reordering a Deny ahead of an Allow.
    let mut existing_denies_in_new = Vec::new();

    // 1. Any newly introduced Deny rule could shadow previously allowed sessions -> emit targeted
    //    revocation (or All for wildcards).
    for (new_idx, new_rule) in new.rules().iter().enumerate() {
        if new_rule.effect != AclEffect::Deny {
            continue;
        }
        if let Some(old_idx) = old.rules().iter().position(|r| r.policy_equivalent(new_rule)) {
            existing_denies_in_new.push((new_idx, old_idx));
        } else if record(revocation_for_rule(&new_rule.peer, &new_rule.target)) {
            return vec![Revocation::All];
        }
    }

    // 2. For every previously allowed rule:
    //    - If it is no longer present (removed or tightened), emit targeted revocation.
    //    - If an equivalent Allow rule remains at earliest index `new_a`, check whether any
    //      existing overlapping Deny rule now precedes `new_a` in `new` without already
    //      preceding this Allow rule in `old`.
    for (old_idx, old_rule) in old.rules().iter().enumerate() {
        if old_rule.effect != AclEffect::Allow {
            continue;
        }
        let Some(new_a) = new
            .rules()
            .iter()
            .position(|r| r.policy_equivalent(old_rule))
        else {
            if record(revocation_for_rule(&old_rule.peer, &old_rule.target)) {
                return vec![Revocation::All];
            }
            continue;
        };

        for &(new_d, old_d) in &existing_denies_in_new {
            if new_d >= new_a {
                break;
            }
            if old_d > old_idx {
                let deny = &new.rules()[new_d];
                if rules_may_overlap(deny, old_rule)
                    && record(revocation_for_rule(&deny.peer, &deny.target))
                {
                    return vec![Revocation::All];
                }
            }
        }
    }

    events
}

impl Authorizer for AclAuthorizer {
    fn authorize<'a>(&'a self, req: AuthRequest<'a>) -> BoxFuture<'a, Result<Lease, AuthDenied>> {
        Box::pin(async move {
            let table = self.snapshot();
            table.evaluate(&req)
        })
    }

    fn revocation_streams(&self) -> Vec<RevocationReceiver> {
        vec![self.revocations.subscribe()]
    }
}

impl fmt::Debug for AclAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclAuthorizer")
            .field("table", &*self.table.read())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// StaticCredentials (Hierarchical Seam 3A CredentialProvider)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CredKey {
    Endpoint {
        verifier: PublicKey,
        name: String,
        plane: Option<Plane>,
    },
    TransitExact {
        verifier: PublicKey,
        name: String,
        plane: Option<Plane>,
    },
    TransitPrefix {
        verifier: PublicKey,
        prefix: String,
        plane: Option<Plane>,
    },
    Default {
        verifier: PublicKey,
        plane: Option<Plane>,
    },
}

struct StaticCredState {
    exact_endpoints: HashMap<(PublicKey, String, Option<Plane>), Credential>,
    exact_transits: HashMap<(PublicKey, String, Option<Plane>), Credential>,
    transit_prefixes: HashMap<(PublicKey, String, Option<Plane>), Credential>,
    defaults: HashMap<(PublicKey, Option<Plane>), Credential>,
}

impl StaticCredState {
    fn new() -> Self {
        Self {
            exact_endpoints: HashMap::new(),
            exact_transits: HashMap::new(),
            transit_prefixes: HashMap::new(),
            defaults: HashMap::new(),
        }
    }

    fn total_len(&self) -> usize {
        self.exact_endpoints.len()
            + self.exact_transits.len()
            + self.transit_prefixes.len()
            + self.defaults.len()
    }

    fn contains(&self, key: &CredKey) -> bool {
        match key {
            CredKey::Endpoint {
                verifier,
                name,
                plane,
            } => self
                .exact_endpoints
                .contains_key(&(*verifier, name.clone(), *plane)),
            CredKey::TransitExact {
                verifier,
                name,
                plane,
            } => self
                .exact_transits
                .contains_key(&(*verifier, name.clone(), *plane)),
            CredKey::TransitPrefix {
                verifier,
                prefix,
                plane,
            } => self
                .transit_prefixes
                .contains_key(&(*verifier, prefix.clone(), *plane)),
            CredKey::Default { verifier, plane } => {
                self.defaults.contains_key(&(*verifier, *plane))
            }
        }
    }

    fn lookup(&self, verifier: PublicKey, target: TargetRef<'_>) -> Option<Credential> {
        let plane = target.plane();
        match target {
            TargetRef::Endpoint { name, .. } => {
                if let Some(c) = self
                    .exact_endpoints
                    .get(&(verifier, name.to_owned(), Some(plane)))
                {
                    return Some(c.clone());
                }
                if let Some(c) = self.exact_endpoints.get(&(verifier, name.to_owned(), None)) {
                    return Some(c.clone());
                }
            }
            TargetRef::Transit { name, .. } => {
                if let Some(c) = self
                    .exact_transits
                    .get(&(verifier, name.to_owned(), Some(plane)))
                {
                    return Some(c.clone());
                }
                if let Some(c) = self.exact_transits.get(&(verifier, name.to_owned(), None)) {
                    return Some(c.clone());
                }

                // Longest matching transit prefix (plane-specific breaks ties over plane-agnostic).
                let mut best: Option<(usize, bool, &Credential)> = None;
                for ((entry_verifier, prefix, entry_plane), cred) in &self.transit_prefixes {
                    if *entry_verifier != verifier {
                        continue;
                    }
                    if !entry_plane.is_none_or(|p| p == plane) {
                        continue;
                    }
                    if name.starts_with(prefix.as_str()) && name.len() > prefix.len() {
                        let is_specific = entry_plane.is_some();
                        let replace = match best {
                            None => true,
                            Some((best_len, best_specific, _)) => {
                                prefix.len() > best_len
                                    || (prefix.len() == best_len && is_specific && !best_specific)
                            }
                        };
                        if replace {
                            best = Some((prefix.len(), is_specific, cred));
                        }
                    }
                }
                if let Some((_, _, cred)) = best {
                    return Some(cred.clone());
                }
            }
        }

        if let Some(c) = self.defaults.get(&(verifier, Some(plane))) {
            return Some(c.clone());
        }
        if let Some(c) = self.defaults.get(&(verifier, None)) {
            return Some(c.clone());
        }

        None
    }
}

/// Hierarchical static [`CredentialProvider`] mapping `(verifier, target)` to [`Credential`]s.
///
/// Lookup precedence:
/// 1. Exact `(verifier, Endpoint/Transit { name, plane })` (plane-specific before plane-agnostic)
/// 2. Longest matching `(verifier, TransitPrefix { prefix, plane })` (transits only)
/// 3. Verifier-wide default `(verifier, Any)`
/// 4. [`Credential::empty()`], or [`CoreError::Unpublished`] when `strict_missing = true`.
pub struct StaticCredentials {
    state: RwLock<StaticCredState>,
    strict_missing: bool,
    max_entries: usize,
}

impl Default for StaticCredentials {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticCredentials {
    /// Creates an empty `StaticCredentials` store returning [`Credential::empty()`] for unknown
    /// targets (`strict_missing = false`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(StaticCredState::new()),
            strict_missing: false,
            max_entries: DEFAULT_MAX_STATIC_CREDENTIALS,
        }
    }

    /// Configures whether missing credentials fail with [`CoreError::Unpublished`] instead of
    /// returning [`Credential::empty()`].
    #[must_use]
    pub const fn with_strict_missing(mut self, strict_missing: bool) -> Self {
        self.strict_missing = strict_missing;
        self
    }

    /// Configures the upper bound on stored credential entries.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    fn insert_checked(&self, key: CredKey, cred: Credential) -> Result<(), PolicyError> {
        let mut st = self.state.write();
        if !st.contains(&key) && st.total_len() >= self.max_entries {
            return Err(PolicyError::InvalidConfig(
                "static credentials entry limit exceeded".into(),
            ));
        }
        match key {
            CredKey::Endpoint {
                verifier,
                name,
                plane,
            } => {
                st.exact_endpoints.insert((verifier, name, plane), cred);
            }
            CredKey::TransitExact {
                verifier,
                name,
                plane,
            } => {
                st.exact_transits.insert((verifier, name, plane), cred);
            }
            CredKey::TransitPrefix {
                verifier,
                prefix,
                plane,
            } => {
                st.transit_prefixes.insert((verifier, prefix, plane), cred);
            }
            CredKey::Default { verifier, plane } => {
                st.defaults.insert((verifier, plane), cred);
            }
        }
        Ok(())
    }

    /// Sets an exact endpoint credential for `(verifier, name, plane)`.
    pub fn set_endpoint(
        &self,
        verifier: PublicKey,
        name: impl Into<String>,
        plane: Option<Plane>,
        credential: Credential,
    ) -> Result<(), PolicyError> {
        let name = name.into();
        ValidatedName::validate_str(&name).map_err(|_| {
            PolicyError::InvalidConfig("endpoint name must be 1..=255 bytes".into())
        })?;
        self.insert_checked(
            CredKey::Endpoint {
                verifier,
                name,
                plane,
            },
            credential,
        )
    }

    /// Sets an exact transit credential for `(verifier, name, plane)`.
    pub fn set_transit(
        &self,
        verifier: PublicKey,
        name: impl Into<String>,
        plane: Option<Plane>,
        credential: Credential,
    ) -> Result<(), PolicyError> {
        let name = name.into();
        ValidatedName::validate_str(&name)
            .map_err(|_| PolicyError::InvalidConfig("transit name must be 1..=255 bytes".into()))?;
        self.insert_checked(
            CredKey::TransitExact {
                verifier,
                name,
                plane,
            },
            credential,
        )
    }

    /// Sets a transit prefix credential for `(verifier, prefix, plane)`.
    pub fn set_transit_prefix(
        &self,
        verifier: PublicKey,
        prefix: impl Into<String>,
        plane: Option<Plane>,
        credential: Credential,
    ) -> Result<(), PolicyError> {
        let prefix = prefix.into();
        ValidatedName::validate_str(&prefix).map_err(|_| {
            PolicyError::InvalidConfig("transit prefix must be 1..=255 bytes".into())
        })?;
        self.insert_checked(
            CredKey::TransitPrefix {
                verifier,
                prefix,
                plane,
            },
            credential,
        )
    }

    /// Sets a verifier-wide default credential (applies to both planes).
    pub fn set_default(
        &self,
        verifier: PublicKey,
        credential: Credential,
    ) -> Result<(), PolicyError> {
        self.insert_checked(
            CredKey::Default {
                verifier,
                plane: None,
            },
            credential,
        )
    }

    /// Sets a plane-specific verifier-wide default credential.
    pub fn set_default_for_plane(
        &self,
        verifier: PublicKey,
        plane: Plane,
        credential: Credential,
    ) -> Result<(), PolicyError> {
        self.insert_checked(
            CredKey::Default {
                verifier,
                plane: Some(plane),
            },
            credential,
        )
    }

    /// Removes all stored credentials for `verifier`.
    pub fn remove_verifier(&self, verifier: PublicKey) {
        let mut st = self.state.write();
        st.exact_endpoints.retain(|(v, _, _), _| *v != verifier);
        st.exact_transits.retain(|(v, _, _), _| *v != verifier);
        st.transit_prefixes.retain(|(v, _, _), _| *v != verifier);
        st.defaults.retain(|(v, _), _| *v != verifier);
    }

    /// Returns the total number of stored credential entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.read().total_len()
    }

    /// Returns `true` if no credentials are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl CredentialProvider for StaticCredentials {
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        Box::pin(async move {
            let found = self.state.read().lookup(req.verifier, req.target);
            match found {
                Some(cred) => Ok(cred),
                None if self.strict_missing => Err(CoreError::Unpublished),
                None => Ok(Credential::empty()),
            }
        })
    }
}

impl fmt::Debug for StaticCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read();
        f.debug_struct("StaticCredentials")
            .field("entries", &st.total_len())
            .field("strict_missing", &self.strict_missing)
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// RefreshingCredentials (Cached Single-Flight Coalescing Seam 3A Provider)
// ---------------------------------------------------------------------------

/// Owned snapshot of a [`CredentialRequest`] passed to a [`RefreshingCredentials`] fetcher.
#[derive(Clone)]
pub struct OwnedCredentialRequest {
    /// Public key of the verifier receiving the credential.
    pub verifier: PublicKey,
    /// Logical target evaluated by `verifier`.
    pub target: TargetKey,
    /// Final destination public key of the connection.
    pub destination: PublicKey,
    /// Final destination endpoint name.
    pub endpoint: String,
    /// Caller-assigned `ExplicitPath::id`.
    pub path_id: u64,
    /// `false` on initial setup, `true` on in-band lease renewal.
    pub is_refresh: bool,
    /// Last acknowledged credential bytes for this verifier (redacted & zeroized).
    pub prior: Credential,
}

impl fmt::Debug for OwnedCredentialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedCredentialRequest")
            .field("verifier", &self.verifier)
            .field("target", &self.target)
            .field("destination", &self.destination)
            .field("endpoint", &self.endpoint)
            .field("path_id", &self.path_id)
            .field("is_refresh", &self.is_refresh)
            .field("prior_len", &self.prior.len())
            .finish()
    }
}

/// Credential paired with its validity TTL returned by a [`RefreshingCredentials`] fetcher.
#[derive(Clone)]
pub struct FetchedCredential {
    /// Opaque credential bytes (`0..=128` bytes).
    pub credential: Credential,
    /// Lifetime from fetch completion on the monotonic [`Clock`].
    pub ttl: Duration,
}

impl FetchedCredential {
    /// Constructs a new `FetchedCredential`.
    #[must_use]
    pub const fn new(credential: Credential, ttl: Duration) -> Self {
        Self { credential, ttl }
    }
}

impl fmt::Debug for FetchedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedCredential")
            .field("credential", &self.credential)
            .field("ttl", &self.ttl)
            .finish()
    }
}

type CacheKey = (PublicKey, TargetKey);

struct CachedEntry {
    credential: Credential,
    expires_at: MonotonicTime,
}

enum FlightPhase {
    Initializing,
    Idle(BoxFuture<'static, Result<FetchedCredential, CoreError>>),
    Polling,
    Done(Result<Credential, CoreError>),
}

struct InFlightInner {
    phase: FlightPhase,
    waiters: HashMap<u64, Option<Waker>>,
    next_waiter_id: u64,
    notified: bool,
}

impl InFlightInner {
    fn set_waker(&mut self, waiter_id: u64, waker: &Waker) {
        if let Some(slot) = self.waiters.get_mut(&waiter_id) {
            match slot {
                Some(existing) if existing.will_wake(waker) => {}
                _ => *slot = Some(waker.clone()),
            }
        }
    }

    fn take_all_wakers(&mut self) -> Vec<Waker> {
        let mut out = Vec::new();
        for slot in self.waiters.values_mut() {
            if let Some(w) = slot.take() {
                out.push(w);
            }
        }
        out
    }
}

struct InFlight {
    inner: Mutex<InFlightInner>,
}

impl InFlight {
    fn new_initializing_with_leader() -> (Arc<Self>, u64) {
        let mut waiters = HashMap::new();
        let leader_id = 0u64;
        waiters.insert(leader_id, None);
        let flight = Arc::new(Self {
            inner: Mutex::new(InFlightInner {
                phase: FlightPhase::Initializing,
                waiters,
                next_waiter_id: 1,
                notified: false,
            }),
        });
        (flight, leader_id)
    }
}

impl Wake for InFlight {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let to_wake = {
            let mut st = self.inner.lock();
            st.notified = true;
            st.take_all_wakers()
        };
        for w in to_wake {
            w.wake();
        }
    }
}

struct RefreshingState {
    cache: HashMap<CacheKey, CachedEntry>,
    in_flight: HashMap<CacheKey, Arc<InFlight>>,
}

impl RefreshingState {
    fn evict_if_full(&mut self, max_entries: usize, now: MonotonicTime) {
        if self.cache.len() < max_entries {
            return;
        }
        self.cache.retain(|_, v| v.expires_at > now);
        if self.cache.len() < max_entries {
            return;
        }
        if let Some(oldest_key) = self
            .cache
            .iter()
            .min_by_key(|(_, v)| v.expires_at)
            .map(|(k, _)| k.clone())
        {
            self.cache.remove(&oldest_key);
        }
    }
}

struct InitGuard<'a> {
    key: &'a CacheKey,
    flight: &'a Arc<InFlight>,
    state: &'a Arc<Mutex<RefreshingState>>,
    armed: bool,
}

impl Drop for InitGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let to_wake = {
            let mut shared = self.state.lock();
            if shared
                .in_flight
                .get(self.key)
                .is_some_and(|f| Arc::ptr_eq(f, self.flight))
            {
                shared.in_flight.remove(self.key);
            }
            let mut st = self.flight.inner.lock();
            if !matches!(st.phase, FlightPhase::Done(_)) {
                st.phase = FlightPhase::Done(Err(CoreError::Closed));
            }
            st.take_all_wakers()
        };
        for w in to_wake {
            w.wake();
        }
    }
}

struct FlightPollGuard<'a> {
    key: &'a CacheKey,
    flight: &'a Arc<InFlight>,
    state: &'a Arc<Mutex<RefreshingState>>,
    fut: Option<BoxFuture<'static, Result<FetchedCredential, CoreError>>>,
    armed: bool,
}

impl Drop for FlightPollGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        drop(self.fut.take());
        let to_wake = {
            let mut shared = self.state.lock();
            if shared
                .in_flight
                .get(self.key)
                .is_some_and(|f| Arc::ptr_eq(f, self.flight))
            {
                shared.in_flight.remove(self.key);
            }
            let mut st = self.flight.inner.lock();
            if !matches!(st.phase, FlightPhase::Done(_)) {
                st.phase = FlightPhase::Done(Err(CoreError::Closed));
            }
            st.take_all_wakers()
        };
        for w in to_wake {
            w.wake();
        }
    }
}

struct FlightFuture {
    key: CacheKey,
    waiter_id: u64,
    flight: Arc<InFlight>,
    state: Arc<Mutex<RefreshingState>>,
    clock: Arc<dyn Clock>,
    max_entries: usize,
}

impl FlightFuture {
    fn finish_and_publish(
        &self,
        fetch_res: Result<FetchedCredential, CoreError>,
    ) -> Result<Credential, CoreError> {
        let (final_res, to_wake) = {
            let mut shared = self.state.lock();
            if shared
                .in_flight
                .get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                shared.in_flight.remove(&self.key);
            }

            let final_res = match fetch_res {
                Ok(fetched) => {
                    let now = self.clock.now();
                    let expires_at = now.saturating_add(fetched.ttl);
                    let cred = fetched.credential;
                    if !fetched.ttl.is_zero() {
                        shared.evict_if_full(self.max_entries, now);
                        shared.cache.insert(
                            self.key.clone(),
                            CachedEntry {
                                credential: cred.clone(),
                                expires_at,
                            },
                        );
                    }
                    Ok(cred)
                }
                Err(err) => Err(err),
            };

            let mut st = self.flight.inner.lock();
            st.phase = FlightPhase::Done(final_res.clone());
            let to_wake = st.take_all_wakers();
            (final_res, to_wake)
        };

        for w in to_wake {
            w.wake();
        }
        final_res
    }
}

impl Future for FlightFuture {
    type Output = Result<Credential, CoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let maybe_fut = {
            let mut st = self.flight.inner.lock();
            match core::mem::replace(&mut st.phase, FlightPhase::Polling) {
                FlightPhase::Done(res) => {
                    st.phase = FlightPhase::Done(res.clone());
                    return Poll::Ready(res);
                }
                FlightPhase::Initializing => {
                    st.phase = FlightPhase::Initializing;
                    st.set_waker(self.waiter_id, cx.waker());
                    return Poll::Pending;
                }
                FlightPhase::Polling => {
                    st.phase = FlightPhase::Polling;
                    st.set_waker(self.waiter_id, cx.waker());
                    return Poll::Pending;
                }
                FlightPhase::Idle(fut) => {
                    st.notified = false;
                    fut
                }
            }
        };

        let mut guard = FlightPollGuard {
            key: &self.key,
            flight: &self.flight,
            state: &self.state,
            fut: Some(maybe_fut),
            armed: true,
        };
        let flight_waker = Waker::from(Arc::clone(&self.flight));
        let mut flight_cx = Context::from_waker(&flight_waker);

        let poll_res = match guard.fut.as_mut() {
            Some(f) => f.as_mut().poll(&mut flight_cx),
            None => Poll::Pending,
        };

        match poll_res {
            Poll::Ready(fetch_res) => {
                guard.armed = false;
                let completed_fut = guard.fut.take();
                drop(completed_fut);
                Poll::Ready(self.finish_and_publish(fetch_res))
            }
            Poll::Pending => {
                guard.armed = false;
                let fut = guard.fut.take();
                let (wake_self, to_wake, drop_fut) = {
                    let mut st = self.flight.inner.lock();
                    match st.phase {
                        FlightPhase::Polling => {
                            if let Some(f) = fut {
                                st.phase = FlightPhase::Idle(f);
                            }
                            if st.notified {
                                st.notified = false;
                                (true, st.take_all_wakers(), None)
                            } else {
                                st.set_waker(self.waiter_id, cx.waker());
                                (false, Vec::new(), None)
                            }
                        }
                        FlightPhase::Done(_) | FlightPhase::Initializing | FlightPhase::Idle(_) => {
                            (false, Vec::new(), fut)
                        }
                    }
                };
                drop(drop_fut);
                if wake_self {
                    cx.waker().wake_by_ref();
                }
                for w in to_wake {
                    w.wake();
                }
                Poll::Pending
            }
        }
    }
}

impl Drop for FlightFuture {
    fn drop(&mut self) {
        let (dropped_fut, to_wake) = {
            let mut shared = self.state.lock();
            let mut st = self.flight.inner.lock();
            st.waiters.remove(&self.waiter_id);

            if st.waiters.is_empty() && !matches!(st.phase, FlightPhase::Done(_)) {
                if shared
                    .in_flight
                    .get(&self.key)
                    .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
                {
                    shared.in_flight.remove(&self.key);
                }
                let prev =
                    core::mem::replace(&mut st.phase, FlightPhase::Done(Err(CoreError::Closed)));
                let fut = match prev {
                    FlightPhase::Idle(f) => Some(f),
                    FlightPhase::Initializing | FlightPhase::Polling | FlightPhase::Done(_) => None,
                };
                (fut, st.take_all_wakers())
            } else if !matches!(st.phase, FlightPhase::Done(_)) {
                (None, st.take_all_wakers())
            } else {
                (None, Vec::new())
            }
        };

        drop(dropped_fut);
        for w in to_wake {
            w.wake();
        }
    }
}

enum AttachResult {
    Cached(Credential),
    Joined(FlightFuture),
    Leader(FlightFuture),
}

/// Caching, single-flight coalescing [`CredentialProvider`] driven by monotonic [`Clock`].
///
/// Caches credentials per `(verifier, TargetKey)`, coalesces concurrent setups or renewals for the
/// same key into a single broker fetch (pure `Mutex` + `Waker` with zero executor dependencies),
/// and forces a refresh whenever `req.is_refresh == true` or remaining lifetime `<= refresh_margin`.
pub struct RefreshingCredentials<F> {
    fetcher: F,
    clock: Arc<dyn Clock>,
    refresh_margin: Duration,
    max_entries: usize,
    max_waiters_per_flight: usize,
    state: Arc<Mutex<RefreshingState>>,
}

impl<F> RefreshingCredentials<F>
where
    F: Fn(OwnedCredentialRequest) -> BoxFuture<'static, Result<FetchedCredential, CoreError>>
        + Send
        + Sync
        + 'static,
{
    /// Creates a new `RefreshingCredentials` provider using `fetcher` and monotonic `clock`.
    #[must_use]
    pub fn new(fetcher: F, clock: Arc<dyn Clock>) -> Self {
        Self {
            fetcher,
            clock,
            refresh_margin: DEFAULT_REFRESH_MARGIN,
            max_entries: DEFAULT_MAX_CACHED_CREDENTIALS,
            max_waiters_per_flight: DEFAULT_MAX_WAITERS_PER_FLIGHT,
            state: Arc::new(Mutex::new(RefreshingState {
                cache: HashMap::new(),
                in_flight: HashMap::new(),
            })),
        }
    }

    /// Configures the proactive refresh lead margin before monotonic expiry (default: `30 s`).
    #[must_use]
    pub const fn with_refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    /// Configures the upper bound on cached entries and concurrent in-flight keys.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Configures the maximum concurrent waiters allowed to coalesce onto a single in-flight fetch.
    #[must_use]
    pub fn with_max_waiters_per_flight(mut self, max_waiters: usize) -> Self {
        self.max_waiters_per_flight = max_waiters.max(1);
        self
    }

    /// Removes any cached credential for `(verifier, target)`.
    pub fn invalidate(&self, verifier: PublicKey, target: &TargetKey) {
        self.state.lock().cache.remove(&(verifier, target.clone()));
    }

    /// Clears all cached credentials.
    pub fn clear_cache(&self) {
        self.state.lock().cache.clear();
    }

    /// Returns the number of currently cached credentials.
    #[must_use]
    pub fn cached_len(&self) -> usize {
        self.state.lock().cache.len()
    }

    fn attach_or_reserve_locked(
        &self,
        shared: &mut RefreshingState,
        cache_key: CacheKey,
    ) -> Result<AttachResult, CoreError> {
        if let Some(existing) = shared.in_flight.get(&cache_key) {
            let flight = Arc::clone(existing);
            let waiter_id = {
                let mut st = flight.inner.lock();
                if let FlightPhase::Done(ref res) = st.phase {
                    return match res.clone() {
                        Ok(cred) => Ok(AttachResult::Cached(cred)),
                        Err(err) => Err(err),
                    };
                }
                if st.waiters.len() >= self.max_waiters_per_flight {
                    return Err(CoreError::Busy);
                }
                let id = st.next_waiter_id;
                st.next_waiter_id = st.next_waiter_id.wrapping_add(1);
                st.waiters.insert(id, None);
                id
            };
            Ok(AttachResult::Joined(FlightFuture {
                key: cache_key,
                waiter_id,
                flight,
                state: Arc::clone(&self.state),
                clock: Arc::clone(&self.clock),
                max_entries: self.max_entries,
            }))
        } else {
            if shared.in_flight.len() >= self.max_entries {
                return Err(CoreError::Busy);
            }
            let (flight, leader_id) = InFlight::new_initializing_with_leader();
            shared
                .in_flight
                .insert(cache_key.clone(), Arc::clone(&flight));
            Ok(AttachResult::Leader(FlightFuture {
                key: cache_key,
                waiter_id: leader_id,
                flight,
                state: Arc::clone(&self.state),
                clock: Arc::clone(&self.clock),
                max_entries: self.max_entries,
            }))
        }
    }
}

impl<F> CredentialProvider for RefreshingCredentials<F>
where
    F: Fn(OwnedCredentialRequest) -> BoxFuture<'static, Result<FetchedCredential, CoreError>>
        + Send
        + Sync
        + 'static,
{
    fn credential<'a>(
        &'a self,
        req: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Credential, CoreError>> {
        let target_key = TargetKey::from(req.target);
        let cache_key = (req.verifier, target_key.clone());
        let prior = match Credential::from_slice(req.prior) {
            Ok(c) => c,
            Err(err) => return Box::pin(async move { Err(err) }),
        };
        let owned_req = OwnedCredentialRequest {
            verifier: req.verifier,
            target: target_key,
            destination: req.destination,
            endpoint: req.endpoint.to_owned(),
            path_id: req.path_id,
            is_refresh: req.is_refresh,
            prior,
        };

        Box::pin(async move {
            let now = self.clock.now();
            let refresh_horizon = now.saturating_add(self.refresh_margin);

            let attach = {
                let mut shared = self.state.lock();

                if !owned_req.is_refresh {
                    if let Some(entry) = shared.cache.get(&cache_key) {
                        if entry.expires_at > refresh_horizon {
                            AttachResult::Cached(entry.credential.clone())
                        } else {
                            self.attach_or_reserve_locked(&mut shared, cache_key)?
                        }
                    } else {
                        self.attach_or_reserve_locked(&mut shared, cache_key)?
                    }
                } else {
                    self.attach_or_reserve_locked(&mut shared, cache_key)?
                }
            };

            let flight_fut = match attach {
                AttachResult::Cached(cred) => return Ok(cred),
                AttachResult::Joined(fut) => fut,
                AttachResult::Leader(fut) => {
                    let mut init_guard = InitGuard {
                        key: &fut.key,
                        flight: &fut.flight,
                        state: &fut.state,
                        armed: true,
                    };
                    let broker_fut = (self.fetcher)(owned_req);
                    init_guard.armed = false;
                    drop(init_guard);

                    let (drop_fut, to_wake) = {
                        let mut st = fut.flight.inner.lock();
                        if matches!(st.phase, FlightPhase::Initializing) {
                            st.phase = FlightPhase::Idle(broker_fut);
                            (None, st.take_all_wakers())
                        } else {
                            (Some(broker_fut), Vec::new())
                        }
                    };
                    drop(drop_fut);
                    for w in to_wake {
                        w.wake();
                    }
                    fut
                }
            };

            flight_fut.await
        })
    }
}

impl<F> fmt::Debug for RefreshingCredentials<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.lock();
        f.debug_struct("RefreshingCredentials")
            .field("cached", &st.cache.len())
            .field("in_flight", &st.in_flight.len())
            .field("refresh_margin", &self.refresh_margin)
            .field("max_entries", &self.max_entries)
            .field("max_waiters_per_flight", &self.max_waiters_per_flight)
            .finish()
    }
}
