//! Error types for `confluence-std-transport` configuration and key-loading helpers.

use confluence_core::CoreError;

/// Structured error returned by transport wrapper configuration and key-loading helpers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// Provided hex key string did not decode to a valid 32-byte key.
    #[error("invalid hex key material")]
    InvalidHexKey,
    /// One or more transport configuration parameters were out of range.
    #[error("invalid transport configuration: {0}")]
    InvalidConfig(&'static str),
    /// TLS configuration or server-name construction failed.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    /// Underlying Confluence Core error.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<TransportError> for CoreError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::InvalidHexKey
            | TransportError::InvalidConfig(_)
            | TransportError::TlsConfig(_) => Self::InvalidParameter,
            TransportError::Core(core) => core,
        }
    }
}
