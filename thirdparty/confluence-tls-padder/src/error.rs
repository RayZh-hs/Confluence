//! Exhaustive [`CoreError`] <-> [`std::io::Error`] mapping for async I/O adapters.

use std::io;

use confluence_core::CoreError;

/// Maps every [`CoreError`] variant exhaustively to a semantic [`io::ErrorKind`] while
/// preserving the original [`CoreError`] inside `io::Error::new(kind, err)`.
///
/// Callers can recover the original [`CoreError`] via [`core_error_from_io`],
/// [`io::Error::get_ref`], or [`io::Error::into_inner`].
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_core_error_and_preserves_inner() {
        let cases = [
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
            (CoreError::MessageTooLarge(1024), io::ErrorKind::InvalidInput),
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
                CoreError::hop_rejected(1, CoreError::Denied),
                io::ErrorKind::Other,
            ),
            (
                CoreError::credential(CoreError::Timeout),
                io::ErrorKind::Other,
            ),
        ];

        for (core_err, expected_kind) in cases {
            let io_err = core_error_to_io(core_err.clone());
            assert_eq!(io_err.kind(), expected_kind);
            assert_eq!(core_error_from_io(&io_err), Some(&core_err));
        }
    }
}
