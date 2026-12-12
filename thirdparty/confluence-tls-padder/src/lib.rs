//! User-side Seam 4 TLS-detecting stream padding engine for Confluence (`confluence-tls-padder`).
//!
//! `confluence-tls-padder` inspects outgoing application bytes on Seam 4, detects whether a
//! stream is carrying TLS (including STARTTLS upgrades), flattens handshake and early
//! post-handshake record sizes, and then switches permanently to **0-byte raw passthrough**.
//!
//! Two transport integration modes are provided:
//!
//! 1. **Opcode-level `PaddedWriteSink` mode** ([`TlsPaddedStream`], [`TlsPaddedRead`],
//!    [`TlsPaddedWrite`]): Emits atomic `(data, pad_len)` writes directly through Core's
//!    `e2e::ST_PAD` (`0x12`) opcode via built-in `PaddedWriteSink` impls for
//!    [`confluence_core::E2eStream`] and [`confluence_core::E2eStreamWrite`]
//!    ([`TlsPaddedStream::from_e2e_native`], [`TlsPaddedWrite::from_e2e_write`]), requiring
//!    **zero Destination-side Seam 4 wrapper** on reads while strictly enforcing the
//!    Single-Write Atomicity Invariant
//!    (`data.len() + pad_len + sink.pad_overhead() <= sink.max_write_size()`).
//! 2. **Standalone symmetric fallback framing mode** ([`FramedTlsPadder`], [`FramedTlsRead`],
//!    [`FramedTlsWrite`], [`TlsPaddedEndpoint::framed`]): Frames opening writes with a 5-byte
//!    `[flags | data_len:u16 BE | pad_len:u16 BE]` header and transitions permanently to
//!    0-byte raw passthrough upon [`FLAG_END_PADDING`] — working immediately over standard
//!    `confluence-core` [`confluence_core::E2eStream`] or any non-Confluence byte stream.
//!
//! # Feature Flags
//!
//! - `default = []`: 100% pure & runtime-agnostic (zero `tokio` dependency); implements Core's
//!   `StreamRead` / `StreamWrite` / `IntoStreamHalves` and `futures_io::{AsyncRead, AsyncWrite}`.
//! - `tokio`: enables `tokio::io::{AsyncRead, AsyncWrite}` adapters preserving `CoreError`
//!   inside `std::io::Error`.
//! - `serde`: enables `serde::{Serialize, Deserialize}` derives on configuration and telemetry types.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod detector;
pub mod endpoint;
pub mod error;
pub mod framed;
pub mod policy;
pub mod rng;
pub mod sink;
pub mod stream;

pub use crate::detector::{
    DetectionState, TLS_CONTENT_ALERT, TLS_CONTENT_APPLICATION_DATA,
    TLS_CONTENT_CHANGE_CIPHER_SPEC, TLS_CONTENT_HANDSHAKE, TLS_MAJOR_VERSION, TLS_MAX_RECORD_LEN,
    TLS_RECORD_HEADER_LEN, TlsContentType, is_tls_handshake_header, is_tls_handshake_prefix,
    parse_tls_record_header,
};
pub use crate::endpoint::{EndpointMode, TlsPaddedEndpoint};
pub use crate::error::{core_error_from_io, core_error_to_io};
pub use crate::framed::{
    FLAG_DATA, FLAG_END_PADDING, FRAMED_HEADER_LEN, FramedTlsPadder, FramedTlsRead, FramedTlsWrite,
};
pub use crate::policy::{
    DEFAULT_FIRST_N_MAX_PAD, DEFAULT_FIRST_N_MIN_PAD, DEFAULT_FIRST_N_WRITES,
    DEFAULT_HANDSHAKE_CHUNK_MAX, DEFAULT_HANDSHAKE_CHUNK_MIN, DEFAULT_HANDSHAKE_SPLIT_THRESHOLD,
    DEFAULT_HANDSHAKE_TARGET_MAX, DEFAULT_HANDSHAKE_TARGET_MIN, DEFAULT_MAX_PAD,
    DEFAULT_MAX_PADDED_WRITES, DEFAULT_MIN_PAD, DEFAULT_POST_HANDSHAKE_APP_WRITES,
    DEFAULT_PROBE_WRITES, PadderConfig, PadderMode, PadderStats, TlsDetectConfig,
};
pub use crate::rng::{OsPadRng, OsPadRngFactory, PadRng, PadRngFactory, SeededPadRng, SeededPadRngFactory};
pub use crate::sink::{PaddedWriteSink, PaddedWriteSinkExt, UnpaddedSink};
pub use crate::stream::{StagedTlsPadder, TlsPaddedRead, TlsPaddedStream, TlsPaddedWrite};
