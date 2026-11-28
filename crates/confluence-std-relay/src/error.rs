//! Structured error types and wire error codes for `confluence-std-relay`.

use confluence_core::CoreError;
use confluence_core::auth::AuthDenied;

/// Errors returned by passive relay protocol codecs, server, and client operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// Invalid relay server or client configuration.
    #[error("invalid relay configuration: {0}")]
    InvalidConfig(&'static str),
    /// Cryptographic authentication, MAC, cookie, or Noise verification failure.
    #[error("relay authentication failed")]
    Authentication,
    /// Registration or presence action rejected by policy or PoP ownership check.
    #[error("relay registration denied")]
    Denied,
    /// Target presence is already bound to a distinct `PublicKey`.
    #[error("relay target ownership conflict")]
    OwnershipConflict,
    /// Relay pending table, target table, or standby pool is temporarily at capacity.
    #[error("relay busy")]
    Busy,
    /// Registration, handshake, or strict startup deadline elapsed.
    #[error("relay operation timed out")]
    Timeout,
    /// Target presence or peer registration was revoked.
    #[error("relay registration revoked")]
    Revoked,
    /// Registration lease expired.
    #[error("relay lease expired")]
    Expired,
    /// Relay service, client pool, or underlying channel has closed.
    #[error("relay closed")]
    Closed,
    /// Wire frame violated passive relay framing or length invariants.
    #[error("malformed relay frame")]
    Malformed,
    /// Registration timestamp fell outside the configured wall-clock skew window.
    #[error("relay timestamp outside clock-skew window")]
    ClockSkew,
    /// Registration ephemeral key was replayed or replay cache bucket saturated.
    #[error("relay registration replay detected")]
    Replay,
    /// Relay requires a valid stateless flood cookie before accepting registration.
    #[error("relay flood cookie required")]
    CookieRequired,
    /// Underlying Confluence Core or transport error.
    #[error("transport error: {0}")]
    Core(#[from] CoreError),
}

impl RelayError {
    /// Returns `true` if this error indicates a terminal policy denial where immediate
    /// retry during `RelayStartup::Strict` should fail fast rather than waiting out the timeout.
    #[must_use]
    pub const fn is_terminal_policy(&self) -> bool {
        matches!(self, Self::Denied | Self::Revoked | Self::OwnershipConflict)
    }

    /// Returns a fixed lowercase diagnostic label safe to emit in structured logs.
    #[must_use]
    pub const fn static_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::Authentication => "authentication",
            Self::Denied => "denied",
            Self::OwnershipConflict => "ownership_conflict",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Closed => "closed",
            Self::Malformed => "malformed",
            Self::ClockSkew => "clock_skew",
            Self::Replay => "replay",
            Self::CookieRequired => "cookie_required",
            Self::Core(err) => err.static_code(),
        }
    }
}

impl From<AuthDenied> for RelayError {
    fn from(denied: AuthDenied) -> Self {
        match denied {
            AuthDenied::Denied => Self::Denied,
            AuthDenied::Busy => Self::Busy,
        }
    }
}

impl From<RelayError> for CoreError {
    fn from(err: RelayError) -> Self {
        match err {
            RelayError::InvalidConfig(_) => Self::InvalidParameter,
            RelayError::Authentication => Self::Authentication,
            RelayError::Denied | RelayError::OwnershipConflict => Self::Denied,
            RelayError::Busy => Self::Busy,
            RelayError::Timeout => Self::Timeout,
            RelayError::Revoked => Self::Revoked,
            RelayError::Expired => Self::Expired,
            RelayError::Closed => Self::Closed,
            RelayError::Malformed => Self::Malformed,
            RelayError::ClockSkew => Self::ClockSkew,
            RelayError::Replay => Self::Replay,
            RelayError::CookieRequired => Self::CookieRequired,
            RelayError::Core(inner) => inner,
        }
    }
}

/// Wire error code constants carried inside `RELAY_ERR` (`0x0B`).
pub(crate) mod wire_err {
    use super::RelayError;

    pub const CODE_DENIED: u16 = 2;
    pub const CODE_TIMEOUT: u16 = 5;
    pub const CODE_BUSY: u16 = 6;
    pub const CODE_REVOKED: u16 = 7;
    pub const CODE_EXPIRED: u16 = 8;
    pub const CODE_CLOSED: u16 = 9;
    pub const CODE_INTERNAL: u16 = 10;
    pub const CODE_OWNERSHIP: u16 = 11;
    pub const CODE_CLOCK_SKEW: u16 = 12;
    pub const CODE_REPLAY: u16 = 13;

    #[must_use]
    pub const fn encode(err: &RelayError) -> (u16, u16) {
        match err {
            RelayError::Denied => (CODE_DENIED, 0),
            RelayError::OwnershipConflict => (CODE_OWNERSHIP, 0),
            RelayError::Timeout => (CODE_TIMEOUT, 0),
            RelayError::Busy => (CODE_BUSY, 0),
            RelayError::Revoked => (CODE_REVOKED, 0),
            RelayError::Expired => (CODE_EXPIRED, 0),
            RelayError::Closed => (CODE_CLOSED, 0),
            RelayError::ClockSkew => (CODE_CLOCK_SKEW, 0),
            RelayError::Replay => (CODE_REPLAY, 0),
            _ => (CODE_INTERNAL, 0),
        }
    }

    pub const fn decode(code: u16, _arg: u16) -> Result<RelayError, RelayError> {
        match code {
            CODE_DENIED => Ok(RelayError::Denied),
            CODE_OWNERSHIP => Ok(RelayError::OwnershipConflict),
            CODE_TIMEOUT => Ok(RelayError::Timeout),
            CODE_BUSY => Ok(RelayError::Busy),
            CODE_REVOKED => Ok(RelayError::Revoked),
            CODE_EXPIRED => Ok(RelayError::Expired),
            CODE_CLOSED => Ok(RelayError::Closed),
            CODE_CLOCK_SKEW => Ok(RelayError::ClockSkew),
            CODE_REPLAY => Ok(RelayError::Replay),
            CODE_INTERNAL => Ok(RelayError::Authentication),
            _ => Err(RelayError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_error_roundtrip_and_unknown_code() {
        let cases = [
            RelayError::Denied,
            RelayError::OwnershipConflict,
            RelayError::Timeout,
            RelayError::Busy,
            RelayError::Revoked,
            RelayError::Expired,
            RelayError::Closed,
            RelayError::ClockSkew,
            RelayError::Replay,
        ];
        for err in cases {
            let (code, arg) = wire_err::encode(&err);
            assert_eq!(arg, 0);
            assert_eq!(wire_err::decode(code, 0), Ok(err.clone()));
            assert_eq!(wire_err::decode(code, 0xFFFF), Ok(err));
        }
        assert_eq!(wire_err::decode(999, 0), Err(RelayError::Malformed));
    }
}
