//! Error types returned by `confluence-std-routing` table and failover builders.

use confluence_core::CoreError;
use thiserror::Error;

/// Unified error type for routing table configuration and path validation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RoutingError {
    /// Invalid configuration value or capacity limit exceeded.
    #[error("invalid routing configuration: {0}")]
    InvalidConfig(String),

    /// Invalid first-hop locator or hop specification.
    #[error("invalid path locator: {0}")]
    InvalidLocator(String),

    /// Underlying `confluence-core` error.
    #[error(transparent)]
    Core(#[from] CoreError),
}
