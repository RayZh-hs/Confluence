//! Runtime-agnostic Seam 3 policy, capability token, credential, ACL, and QoS plugins for
//! Confluence.
//!
//! `confluence-std-policy` is a Layer 2 outer crate with zero executor or OS-socket dependencies
//! across all Cargo feature combinations:
//!
//! - [`key_store`] — Pluggable [`key_store::KeyStore`] trait, [`key_store::MemoryKeyStore`], and
//!   `0600` Unix [`key_store::FileKeyStore`] over `ScopeKeypair` / `SecretHex` with zero secret
//!   logging.
//! - [`ca`] *(feature `"ca"`)* — 93-byte per-verifier derived symmetric BLAKE3 MAC capability
//!   tokens (`TokenIssuer`, `VerifierKey`, `CaAuthorizer`, `CapabilityClaims`), prefix-transit
//!   length matching, monotonic serial high-watermark CRLs, and live `revocation_channel(1024)`
//!   updates with zero asymmetric signature dependencies.
//! - [`static_auth`] *(feature `"static-auth"`)* — Hierarchical [`static_auth::StaticCredentials`],
//!   single-flight [`static_auth::RefreshingCredentials`], constant-time
//!   [`static_auth::StaticAuthorizer`] (plus opt-in [`static_auth::StaticPolicy`] under `"serde"` /
//!   `"toml"`), and hot-reloadable [`static_auth::AclAuthorizer`].
//! - [`qos`] *(feature `"qos"`)* — Atomic dual-bucket [`qos::RateGate`] driven by Core's `Clock`,
//!   [`qos::ConcurrencyLimiter`] (`SessionSlot`), and [`qos::QosAuthorizer`] cleanly managing
//!   session-scoped `Lease::guards` and epoch-scoped `Lease::lease_guards`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::sync::Arc;

use confluence_core::auth::{Authorizer, IntersectAuthorizer};
use confluence_core::{Plane, TargetRef};

pub mod error;
pub mod key_store;

#[cfg(feature = "ca")]
pub mod ca;

#[cfg(feature = "qos")]
pub mod qos;

#[cfg(feature = "static-auth")]
pub mod static_auth;

pub use error::PolicyError;
pub use key_store::{FileKeyStore, KeyStore, MemoryKeyStore};

/// Owned cache/lookup key identifying a logical Endpoint or Transit target on a specific [`Plane`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TargetKey {
    /// Named Endpoint on `plane`.
    Endpoint {
        /// Endpoint name.
        name: String,
        /// Transport plane.
        plane: Plane,
    },
    /// Named Transit on `plane`.
    Transit {
        /// Transit name.
        name: String,
        /// Transport plane.
        plane: Plane,
    },
}

impl From<TargetRef<'_>> for TargetKey {
    fn from(value: TargetRef<'_>) -> Self {
        match value {
            TargetRef::Endpoint { name, plane } => Self::Endpoint {
                name: name.to_owned(),
                plane,
            },
            TargetRef::Transit { name, plane } => Self::Transit {
                name: name.to_owned(),
                plane,
            },
        }
    }
}

/// Composes a `local` host-sovereign [`Authorizer`] with an `external` [`Authorizer`] via
/// Confluence Core's [`IntersectAuthorizer`], preserving local veto precedence, shorter TTL,
/// fail-closed `TrafficGate` intersection, concatenated `guards` & `lease_guards`, and
/// local-precedence `AuthExtensions`.
#[must_use]
pub fn compose_sovereign(
    local: Arc<dyn Authorizer>,
    external: Arc<dyn Authorizer>,
) -> Arc<IntersectAuthorizer> {
    Arc::new(IntersectAuthorizer::new(local, external))
}
