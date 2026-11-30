//! Unified edge error type and exhaustive `CoreError` <-> `std::io::Error` mapping.

use std::io;
use std::net::SocketAddr;

use confluence_core::CoreError;

/// Unified error type returned by `confluence-std-edge` forwarders, proxies, and adapters.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// Failed to bind a local TCP or UDP listener socket.
    #[error("failed to bind local listener on {addr}: {source}")]
    Bind {
        /// Local socket address that failed to bind.
        addr: SocketAddr,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Invalid configuration parameter supplied to an edge adapter.
    #[error("invalid edge configuration: {0}")]
    InvalidConfig(&'static str),
    /// Outer link or session wire MTU is below the minimum required floor.
    #[error("outer wire MTU {actual} B is below required nested/edge floor {required} B")]
    MtuFloor {
        /// Minimum required wire MTU in bytes.
        required: u16,
        /// Observed outer wire MTU in bytes.
        actual: u16,
    },
    /// Malformed or unsupported SOCKS5 wire protocol message.
    #[error("socks5 protocol error: {0}")]
    Socks5(&'static str),
    /// Malformed or unsupported L3 IP packet.
    #[error("invalid L3 IP packet: {0}")]
    InvalidPacket(&'static str),
    /// Underlying OS I/O error.
    #[error("edge I/O error: {0}")]
    Io(#[from] io::Error),
    /// Underlying Confluence Core protocol error.
    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),
}

/// Maps every [`CoreError`] variant exhaustively to a semantic [`io::ErrorKind`] while
/// preserving the original [`CoreError`] inside `std::io::Error::new(kind, err)`.
///
/// Callers can recover the original [`CoreError`] via [`core_error_from_io`],
/// [`io::Error::get_ref`], or [`io::Error::into_inner`], and any nested cause (`HopRejected`,
/// `Credential`) via [`std::error::Error::source`].
#[must_use]
pub fn core_error_to_io(err: CoreError) -> io::Error {
    let kind = match &err {
        CoreError::Timeout => io::ErrorKind::TimedOut,
        CoreError::WouldBlock => io::ErrorKind::WouldBlock,
        CoreError::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        CoreError::Denied
        | CoreError::Revoked
        | CoreError::Expired
        | CoreError::Authentication
        | CoreError::BadMac
        | CoreError::ClockSkew
        | CoreError::Replay => io::ErrorKind::PermissionDenied,
        CoreError::TargetRefused => io::ErrorKind::ConnectionRefused,
        CoreError::TargetUnreachable => io::ErrorKind::HostUnreachable,
        CoreError::Closed => io::ErrorKind::BrokenPipe,
        CoreError::InvalidParameter
        | CoreError::Malformed
        | CoreError::WrongPlane
        | CoreError::MessageTooLarge(_)
        | CoreError::MtuTooSmall(_) => io::ErrorKind::InvalidInput,
        CoreError::AlreadyPublished => io::ErrorKind::AlreadyExists,
        CoreError::Unpublished | CoreError::NoPath => io::ErrorKind::NotFound,
        CoreError::CarrierFailure {
            transient: false, ..
        }
        | CoreError::Carrier(_) => io::ErrorKind::ConnectionReset,
        CoreError::Busy
        | CoreError::CarrierFailure {
            transient: true, ..
        }
        | CoreError::CookieRequired
        | CoreError::HopRejected { .. }
        | CoreError::Credential(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

/// Extracts the embedded [`CoreError`] from an [`io::Error`] produced by [`core_error_to_io`].
#[must_use]
pub fn core_error_from_io(err: &io::Error) -> Option<&CoreError> {
    use std::error::Error as _;
    err.get_ref()
        .and_then(|e| e.downcast_ref::<CoreError>())
        .or_else(|| err.source().and_then(|e| e.downcast_ref::<CoreError>()))
}

/// Returns `true` if `err` represents OS message-too-long (`EMSGSIZE` on POSIX or
/// `WSAEMSGSIZE` = `10040` on Windows).
#[cfg(any(feature = "udp-forward", feature = "socks5"))]
pub(crate) fn is_msg_too_long(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EMSGSIZE: i32 = 90;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const EMSGSIZE: i32 = 40;
    #[cfg(windows)]
    const EMSGSIZE: i32 = 10040;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    )))]
    const EMSGSIZE: i32 = -1;

    EMSGSIZE >= 0 && err.raw_os_error() == Some(EMSGSIZE)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn core_error_to_io_maps_every_variant_and_preserves_source() {
        let cases: &[(CoreError, io::ErrorKind)] = &[
            (CoreError::Timeout, io::ErrorKind::TimedOut),
            (CoreError::WouldBlock, io::ErrorKind::WouldBlock),
            (CoreError::UnexpectedEof, io::ErrorKind::UnexpectedEof),
            (CoreError::Denied, io::ErrorKind::PermissionDenied),
            (CoreError::Revoked, io::ErrorKind::PermissionDenied),
            (CoreError::Expired, io::ErrorKind::PermissionDenied),
            (CoreError::Authentication, io::ErrorKind::PermissionDenied),
            (CoreError::BadMac, io::ErrorKind::PermissionDenied),
            (CoreError::ClockSkew, io::ErrorKind::PermissionDenied),
            (CoreError::Replay, io::ErrorKind::PermissionDenied),
            (CoreError::TargetRefused, io::ErrorKind::ConnectionRefused),
            (CoreError::TargetUnreachable, io::ErrorKind::HostUnreachable),
            (CoreError::Closed, io::ErrorKind::BrokenPipe),
            (CoreError::InvalidParameter, io::ErrorKind::InvalidInput),
            (CoreError::Malformed, io::ErrorKind::InvalidInput),
            (CoreError::WrongPlane, io::ErrorKind::InvalidInput),
            (
                CoreError::MessageTooLarge(1200),
                io::ErrorKind::InvalidInput,
            ),
            (CoreError::MtuTooSmall(1100), io::ErrorKind::InvalidInput),
            (CoreError::AlreadyPublished, io::ErrorKind::AlreadyExists),
            (CoreError::Unpublished, io::ErrorKind::NotFound),
            (CoreError::NoPath, io::ErrorKind::NotFound),
            (CoreError::Busy, io::ErrorKind::Other),
            (CoreError::CookieRequired, io::ErrorKind::Other),
            (
                CoreError::CarrierFailure {
                    message: "tmp".into(),
                    transient: true,
                },
                io::ErrorKind::Other,
            ),
            (
                CoreError::CarrierFailure {
                    message: "perm".into(),
                    transient: false,
                },
                io::ErrorKind::ConnectionReset,
            ),
            (
                CoreError::Carrier("fatal".into()),
                io::ErrorKind::ConnectionReset,
            ),
            (
                CoreError::hop_rejected(0, CoreError::Denied),
                io::ErrorKind::Other,
            ),
            (
                CoreError::credential(CoreError::Timeout),
                io::ErrorKind::Other,
            ),
        ];

        for (core_err, expected_kind) in cases {
            let io_err = core_error_to_io(core_err.clone());
            assert_eq!(
                io_err.kind(),
                *expected_kind,
                "kind mismatch for {core_err:?}"
            );
            assert_eq!(core_error_from_io(&io_err), Some(core_err));

            let owned = io_err
                .into_inner()
                .and_then(|e| e.downcast::<CoreError>().ok())
                .expect("io::Error::into_inner must recover CoreError");
            assert_eq!(owned.as_ref(), core_err);
        }

        // Nested CoreError variants retain their underlying Error::source chain.
        let hop_io = core_error_to_io(CoreError::hop_rejected(0, CoreError::Denied));
        assert!(hop_io.source().is_some());
        let cred_io = core_error_to_io(CoreError::credential(CoreError::Timeout));
        assert!(cred_io.source().is_some());
    }
}
