//! Error types returned by `confluence-std-policy` constructors, parsers, and helpers.

use confluence_core::CoreError;
use thiserror::Error;

/// Unified error type for policy configuration, key storage, TOML parsing, and token codecs.
///
/// Error messages never embed raw credentials, secret keys, or capability token bytes.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// Invalid configuration value or capacity limit exceeded.
    #[error("invalid policy configuration: {0}")]
    InvalidConfig(String),

    /// Invalid authorization policy rule definition.
    #[error("invalid authorization rule: {0}")]
    InvalidRule(String),

    /// Invalid public key encoding.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    /// Invalid credential encoding or length exceeding `CREDENTIAL_MAX` (128 bytes).
    #[error("invalid credential: {0}")]
    InvalidCredential(String),

    /// Invalid capability token wire encoding, flags, lifetime, or cryptographic material.
    #[error("invalid capability token: {0}")]
    InvalidToken(String),

    /// Key storage or secret-hex parsing failure.
    #[error("key store error: {0}")]
    KeyStore(String),

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse a TOML policy document.
    ///
    /// Raw TOML source snippets and parser diagnostics are discarded so formatting or logging
    /// this error (`Display`, `Debug`, or [`std::error::Error::source`]) can never expose embedded
    /// secret credentials.
    #[cfg(feature = "toml")]
    #[error("{}", format_toml_parse_error(.message, .line, .column))]
    TomlParse {
        /// Generic sanitized parse failure description (never embeds raw TOML input).
        message: &'static str,
        /// Optional 1-based line number of the syntax or schema error.
        line: Option<usize>,
        /// Optional 1-based column number (UTF-8 scalar count) of the syntax or schema error.
        column: Option<usize>,
    },

    /// Failed to serialize a TOML policy document.
    #[cfg(feature = "toml")]
    #[error("failed to serialize TOML policy: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    /// Underlying `confluence-core` error.
    #[error(transparent)]
    Core(#[from] CoreError),
}

#[cfg(feature = "toml")]
fn format_toml_parse_error(message: &str, line: &Option<usize>, column: &Option<usize>) -> String {
    match (line, column) {
        (Some(l), Some(c)) => {
            format!("failed to parse TOML policy at line {l}, column {c}: {message}")
        }
        (Some(l), None) => format!("failed to parse TOML policy at line {l}: {message}"),
        _ => format!("failed to parse TOML policy: {message}"),
    }
}

#[cfg(feature = "toml")]
pub(crate) fn sanitize_toml_parse_error(input: &str, err: &toml::de::Error) -> PolicyError {
    let (line, column) = match err.span() {
        Some(span) => byte_offset_to_line_col(input, span.start),
        None => (None, None),
    };
    PolicyError::TomlParse {
        message: "invalid TOML policy syntax or schema",
        line,
        column,
    }
}

#[cfg(feature = "toml")]
fn byte_offset_to_line_col(input: &str, offset: usize) -> (Option<usize>, Option<usize>) {
    let mut safe = offset.min(input.len());
    while safe > 0 && !input.is_char_boundary(safe) {
        safe -= 1;
    }
    let prefix = &input[..safe];
    let mut line = 1usize;
    let mut col = 1usize;
    for ch in prefix.chars() {
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (Some(line), Some(col))
}
