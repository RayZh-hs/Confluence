//! Isolated OS socket-option plumbing.
//!
//! Only [`sockopts`] is permitted to invoke narrow OS socket FFI calls (`setsockopt`,
//! `getsockopt`, `recvmsg(MSG_ERRQUEUE)`).

#![deny(unsafe_code)]

pub(crate) mod sockopts;
