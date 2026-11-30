//! Read-only normative v1 outer wire demux metadata (Spec §5.1).
//!
//! Exposes strictly the minimal byte-0 demux surface ([`outer`]) needed by shared-socket and
//! shared-listener Seam 1 transports. All wire codecs, parsers, CID routers, E2E opcodes, and
//! post-opening steady-state/control opcodes remain crate-private.

#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod datagram;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod opcodes;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod setup;
#[cfg_attr(feature = "test-support", allow(missing_docs))]
pub(crate) mod stream;

/// Minimal read-only normative v1 byte-0 outer demux classifiers and opening-frame constants
/// (Spec §5.1).
///
/// Exposed strictly for shared-socket and shared-listener demuxers (Seam 1). Post-opening
/// reply/data/hop-control opcodes, encrypted E2E opcodes, hop-control sub-classifiers, frame
/// parsers, and CID routers remain crate-private to preserve channel opacity (Invariant 3).
pub mod outer {
    pub use crate::wire::opcodes::outer::{
        DG_PADDED, SETUP_FRAG, SETUP_FWD, is_core, is_datagram, is_reserved, is_stream,
    };
}

/// Compile-fail visibility proofs ensuring [`outer`] exports strictly the 7 approved items
/// and that internal wire submodules and crate-private opcodes (including `ST_PAD`) remain
/// crate-private.
///
/// ```
/// use confluence_core::wire::outer::{
///     DG_PADDED, SETUP_FRAG, SETUP_FWD, is_core, is_datagram, is_reserved, is_stream,
/// };
///
/// const _: () = {
///     assert!(SETUP_FWD == 0x11);
///     assert!(SETUP_FRAG == 0x15);
///     assert!(DG_PADDED == 0x21);
///     assert!(is_datagram(SETUP_FWD));
///     assert!(is_datagram(SETUP_FRAG));
///     assert!(is_datagram(DG_PADDED));
///     assert!(is_stream(SETUP_FWD));
///     assert!(is_stream(0x31));
///     assert!(!is_stream(SETUP_FRAG));
///     assert!(!is_stream(DG_PADDED));
///     assert!(!is_stream(0x16));
///     assert!(is_datagram(0x16));
///     assert!(is_core(0x16));
///     assert!(!is_reserved(0x21));
///     assert!(!is_reserved(0x31));
///     assert!(is_reserved(0x22));
///     assert!(is_reserved(0x32));
///     assert!(!is_core(0x00));
///     assert!(!is_core(0x40));
/// };
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::ST_PAD;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::SETUP_OK;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::SETUP_ERR;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::SETUP_COOKIE;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::SETUP_FRAG_ACK;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_DATA;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_CLOSE;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_MTU;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_RENEW;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_RENEW_OK;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::DG_MTU_ACK;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::ST_DATA;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::ST_CLOSE;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::ST_RENEW;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::ST_RENEW_OK;
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::is_dg_control(0x23);
/// ```
///
/// ```compile_fail,E0425
/// let _ = confluence_core::wire::outer::is_st_control(0x33);
/// ```
///
/// ```compile_fail,E0603
/// use confluence_core::wire::datagram;
/// ```
///
/// ```compile_fail,E0603
/// use confluence_core::wire::opcodes;
/// ```
///
/// ```compile_fail,E0603
/// use confluence_core::wire::setup;
/// ```
///
/// ```compile_fail,E0603
/// use confluence_core::wire::stream;
/// ```
#[cfg(doctest)]
pub mod visibility_doctests {}
