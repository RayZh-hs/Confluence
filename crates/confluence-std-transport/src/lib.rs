//! Runtime-agnostic Seam 1 transport wrappers, cross-plane adapters, and RFC 8899 DPLPMTUD
//! (`confluence-std-transport`).
//!
//! Every module in this crate enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and
//! **zero** dependency on `tokio`, `socket2`, `mio`, or OS sockets across all Cargo features.
//! All timers, retries, probe loops, and background drivers execute strictly through Core's
//! injected [`confluence_core::runtime::Runtime`] (`Clock` + `TaskSpawner`).
//!
//! # Self-Contained Outer Extensions & Local Wire Opcodes
//!
//! Each transport module owns its own local opcode space (`0x01..`) and exports an extension
//! identifier (`*_EXTENSION`) for collision-free `0xFF` multiplexing via `confluence-std-net`,
//! eliminating any need for a shared global `std` byte-0 range:
//!
//! | Module | Extension Name | Local Opcodes |
//! | --- | --- | --- |
//! | `noise` | [`NOISE_LINK_EXTENSION`] | `NOISE_LINK_HS_INIT` (`0x01`), `NOISE_LINK_HS_RESP` (`0x02`), `NOISE_LINK_DATA` (`0x03`), `NOISE_LINK_REKEY` (`0x04`) |
//! | `dgram_over_stream` | [`DGRAM_OVER_STREAM_EXTENSION`] | `DG_OVER_ST_FRAME` (`0x01`), `STRIPE_BIND` (`0x02`), `DG_OVER_ST_PING_PONG` (`0x03`) |
//! | `mux` | [`MUX_STREAM_EXTENSION`] | `MUX_ST_FRAME` (`0x01`) |
//! | `stream_over_dgram` | [`STREAM_OVER_DGRAM_EXTENSION`] | `ST_OVER_DG_SYN` (`0x01`), `ST_OVER_DG_DATA` (`0x02`), `ST_OVER_DG_ACK` (`0x03`), `ST_OVER_DG_RST` (`0x04`) |
//! | `pmtu` | [`PMTU_EXTENSION`] | `PMTU_DATA` (`0x01`), `PMTU_PROBE` (`0x02`), `PMTU_ACK` (`0x03`) |
//! | `split` | [`SPLIT_STREAM_EXTENSION`] | `SPLIT_BIND` (`0x01`) |
//!
//! # Feature Flags
//!
//! - `default = []`: compiles only [`error::TransportError`] with minimal dependencies.
//! - `noise`: `Noise_IK` hop-by-hop link encryption for Datagram & Stream (`noise`).
//! - `tls`: executor-neutral sans-IO `rustls` TLS 1.3 stream wrapper (`tls`).
//! - `mux`: executor-neutral `yamux` stream multiplexer over `futures-io` (`mux`).
//! - `dgram-over-stream`: single-stream & multi-lane HoL-mitigated `Stream -> Datagram`
//!   adapters (`dgram_over_stream`).
//! - `stream-over-dgram`: cleanroom byte-offset ARQ `Datagram -> Stream` adapter
//!   (`stream_over_dgram`).
//! - `pmtu`: RFC 8899 DPLPMTUD datagram wrapper (`pmtu`).
//! - `split-stream`: 0-RTT asymmetric uplink/downlink Seam 1 stream splitter (`split`).
//! - `full`: enables all seven transport modules.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod error;

#[cfg(any(
    feature = "noise",
    feature = "tls",
    feature = "mux",
    feature = "dgram-over-stream",
    feature = "stream-over-dgram",
    feature = "pmtu",
    feature = "split-stream"
))]
mod sync;

#[cfg(feature = "noise")]
pub mod noise;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "mux")]
pub mod mux;

#[cfg(feature = "dgram-over-stream")]
pub mod dgram_over_stream;

#[cfg(feature = "stream-over-dgram")]
pub mod stream_over_dgram;

#[cfg(feature = "pmtu")]
pub mod pmtu;

#[cfg(feature = "split-stream")]
pub mod split;

// ---------------------------------------------------------------------------
// Curated Crate-Root Re-Exports
// ---------------------------------------------------------------------------

pub use crate::error::TransportError;

#[cfg(feature = "noise")]
pub use crate::noise::{
    LinkKeypair, NOISE_LINK_DATA, NOISE_LINK_DATAGRAM_HEADROOM, NOISE_LINK_DATAGRAM_OVERHEAD,
    NOISE_LINK_DATAGRAM_TAILROOM, NOISE_LINK_EXTENSION, NOISE_LINK_HS_INIT, NOISE_LINK_HS_RESP,
    NOISE_LINK_MAX_STREAM_PLAINTEXT, NOISE_LINK_REKEY, NOISE_LINK_STREAM_OVERHEAD,
    NoiseDatagramLink, NoiseLinkConfig, NoiseLinkDatagramCarrier, NoiseLinkDatagramListener,
    NoiseLinkStreamCarrier, NoiseLinkStreamListener, NoiseOpeningPredicate, NoiseStream,
    NoiseStreamRead, NoiseStreamWrite, PeerKeyPolicy, PeerKeyPredicate,
};

#[cfg(feature = "tls")]
pub use crate::tls::{
    ServerNameFn, ServerNameSelector, TlsConfig, TlsStream, TlsStreamCarrier, TlsStreamListener,
    TlsStreamRead, TlsStreamWrite, tls13_client_config, tls13_server_config,
};

#[cfg(feature = "mux")]
pub use crate::mux::{
    MUX_OVERHEAD, MUX_ST_FRAME, MUX_STREAM_EXTENSION, MuxConfig, MuxStream, MuxStreamCarrier,
    MuxStreamListener, MuxStreamRead, MuxStreamWrite,
};

#[cfg(feature = "dgram-over-stream")]
pub use crate::dgram_over_stream::{
    DG_OVER_ST_FRAME, DG_OVER_ST_PING_PONG, DGRAM_OVER_STREAM_EXTENSION, DgramOverStreamCarrier,
    DgramOverStreamConfig, DgramOverStreamLink, DgramOverStreamListener, STRIPE_BIND,
    STRIPE_PING_PONG, StripedConfig, StripedDatagramLink, StripedStats,
    StripedStreamDatagramCarrier, StripedStreamDatagramListener,
};

#[cfg(feature = "stream-over-dgram")]
pub use crate::stream_over_dgram::{
    SOD_DATA_HEADER_LEN, SOD_FLAG_FIN, ST_OVER_DG_ACK, ST_OVER_DG_DATA, ST_OVER_DG_RST,
    ST_OVER_DG_SYN, STREAM_OVER_DGRAM_EXTENSION, SodConfig, SodOpeningPredicate, SodStats,
    SodStream, SodStreamRead, SodStreamWrite, StreamOverDgramCarrier, StreamOverDgramListener,
};

#[cfg(feature = "pmtu")]
pub use crate::pmtu::{
    PMTU_ACK, PMTU_DATA, PMTU_EXTENSION, PMTU_PROBE, PmtuCarrier, PmtuConfig, PmtuLink,
    PmtuListener, PmtuPhase, PmtuStats, strip_pmtu_data,
};

#[cfg(feature = "split-stream")]
pub use crate::split::{
    DualSplitStreamListener, SPLIT_BIND, SPLIT_BIND_HEADER_LEN, SPLIT_FLAG_HAS_EXT_PAD,
    SPLIT_ROLE_DOWNLINK, SPLIT_ROLE_UPLINK, SPLIT_STREAM_EXTENSION, SplitStream,
    SplitStreamCarrier, SplitStreamConfig, SplitStreamListener, SplitStreamRead, SplitStreamStats,
    SplitStreamStatsSnapshot, SplitStreamWrite,
};
