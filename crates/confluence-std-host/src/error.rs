//! Error types for [`crate`] host planning, transactional startup, admin control, and keygen.

use std::io;
use std::path::PathBuf;

use confluence_core::CoreError;
use thiserror::Error;

/// Errors surfaced during host configuration validation, transactional startup, runtime
/// administration, or key generation.
#[derive(Debug, Error)]
pub enum HostError {
    /// Error returned by `confluence-core`.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// Duplicate named item within a host plan or open registry.
    #[error("duplicate {kind} name '{name}'")]
    DuplicateName {
        /// Registry or plan entity category.
        kind: &'static str,
        /// Conflicting identifier.
        name: String,
    },

    /// Reference to an unregistered carrier, plugin, listener, or forwarder factory.
    #[error("unknown {kind} '{name}'")]
    UnknownReference {
        /// Registry or plan entity category.
        kind: &'static str,
        /// Missing identifier.
        name: String,
    },

    /// Invalid identifier or `ValidatedName` constraint violation.
    #[error("invalid {kind} name '{name}'")]
    InvalidName {
        /// Registry or plan entity category.
        kind: &'static str,
        /// Offending identifier.
        name: String,
    },

    /// Non-Core byte-0 ingress route overlaps an existing route.
    #[error("{plane} byte-0 conflict at 0x{byte:02x} between '{existing}' and '{new}'")]
    Byte0Conflict {
        /// `"stream"` or `"datagram"`.
        plane: &'static str,
        /// Conflicting byte-0 value.
        byte: u8,
        /// Route already claiming `byte`.
        existing: String,
        /// Incoming route attempting to claim `byte`.
        new: String,
    },

    /// Non-Core byte-0 ingress route illegally claimed a Core or reserved byte-0 opcode.
    #[error("{plane} byte-0 route '{route}' claimed forbidden Core/reserved opcode 0x{byte:02x}")]
    Byte0CoreCollision {
        /// `"stream"` or `"datagram"`.
        plane: &'static str,
        /// Route identifier.
        route: String,
        /// Forbidden byte-0 value.
        byte: u8,
    },

    /// Non-Core byte-0 ingress predicate matched zero bytes across `0..=255`.
    #[error("{plane} byte-0 route '{route}' matched zero bytes")]
    EmptyByte0Predicate {
        /// `"stream"` or `"datagram"`.
        plane: &'static str,
        /// Route identifier.
        route: String,
    },

    /// General preflight plan validation failure.
    #[error("host plan validation failed: {0}")]
    Validation(String),

    /// Mounted scopes must share the exact `Arc<dyn Clock>` pointer (`Arc::ptr_eq`) with `Node`.
    #[error("scope runtime clock does not match node clock")]
    ClockMismatch,

    /// Transactional startup failure after rolling back all previously started components.
    #[error("startup failed at '{step}': {source}")]
    StartupFailed {
        /// Startup phase or target where failure occurred.
        step: String,
        /// Underlying failure cause.
        #[source]
        source: Box<HostError>,
        /// Any secondary errors observed while rolling back earlier components.
        rollback_errors: Vec<String>,
    },

    /// Filesystem or socket I/O error.
    #[error("I/O error during {context} ({path:?}): {source}")]
    Io {
        /// Human-readable operation context.
        context: &'static str,
        /// Path associated with the I/O failure, if any.
        path: Option<PathBuf>,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Target file already exists and `--force` was not supplied.
    #[error("refusing to overwrite existing file '{0}' without --force")]
    FileExists(PathBuf),

    /// Local admin command parsing or execution failure mapped to `ERR <static_code>`.
    #[error("admin command error ({code}): {message}")]
    AdminCommand {
        /// Static machine-readable error code (`ERR <code>`).
        code: &'static str,
        /// Safe static/diagnostic description.
        message: String,
    },
}

impl HostError {
    /// Returns a static snake_case error code suitable for structured logs and admin replies.
    #[must_use]
    pub const fn static_code(&self) -> &'static str {
        match self {
            Self::Core(err) => err.static_code(),
            Self::DuplicateName { .. } => "duplicate_name",
            Self::UnknownReference { .. } => "unknown_reference",
            Self::InvalidName { .. } => "invalid_name",
            Self::Byte0Conflict { .. } => "byte0_conflict",
            Self::Byte0CoreCollision { .. } => "byte0_core_collision",
            Self::EmptyByte0Predicate { .. } => "empty_byte0_predicate",
            Self::Validation(_) => "validation_error",
            Self::ClockMismatch => "clock_mismatch",
            Self::StartupFailed { .. } => "startup_failed",
            Self::Io { .. } => "io_error",
            Self::FileExists(_) => "file_exists",
            Self::AdminCommand { code, .. } => code,
        }
    }
}
