//! Runtime-agnostic out-of-core blind passive relay protocol, server, and client for Confluence.
//!
//! `confluence-std-relay` strictly enforces **Core Invariant #5**:
//!
//! - **Zero Outbound Dialing:** [`RelayServer`] holds zero `StreamCarrier`s or
//!   `DatagramCarrier`s and never initiates connections to peers.
//! - **Runtime-Agnostic Core:** With `--features stream,datagram` (without `net`), this crate
//!   has **zero** dependency on `tokio`, `socket2`, `mio`, `confluence-std-net`, or
//!   `confluence-std-tokio`.
//! - **Separate Registration Trust:** `RelayServer` requires its own registration
//!   `Authorizer` (failing closed with `DenyAllAuthorizer` by default), verifies `PeerPoP`
//!   ownership via `PublicKey::scope_kid()`, enforces `±30 s` wall-clock freshness + `RelayReplay`,
//!   and emits stateless XChaCha20-Poly1305 `RELAY_CHALLENGE` cookies under load.
//! - **Seam 4 & `TransitRevoker` Wiring:** Exposes presences solely as Seam 4
//!   `StreamTransitHandler` / `DatagramTransitHandler` prefix handlers and triggers
//!   `TransitRevoker::revoke_target` instantaneously upon deregistration, revocation, or expiry.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

#[cfg(any(feature = "stream", feature = "datagram"))]
pub mod client;
pub mod config;
pub mod crypto;
pub mod error;
#[cfg(any(feature = "stream", feature = "datagram"))]
pub mod server;
#[cfg(any(feature = "stream", feature = "datagram"))]
mod sync;
pub mod wire;

// ---------------------------------------------------------------------------
// Curated Crate-Root Re-Exports
// ---------------------------------------------------------------------------

#[cfg(all(feature = "net", feature = "stream"))]
pub use crate::client::client_stream_carrier;
#[cfg(all(feature = "net", feature = "datagram"))]
pub use crate::client::client_udp_sub_mux;
#[cfg(any(feature = "stream", feature = "datagram"))]
pub use crate::client::{PassivePresenceClient, PassivePresenceConfig};
#[cfg(feature = "stream")]
pub use crate::client::{PassiveStreamPool, PassiveStreamPoolConfig};
#[cfg(feature = "datagram")]
pub use crate::client::{
    RelayClientDatagramConfig, RelayClientDatagramLink, RelayDatagramCarrier, RelayDatagramListener,
};
pub use crate::config::{
    DEFAULT_CLOCK_SKEW_MS, DEFAULT_INITIAL_BACKOFF, DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_MAX_BACKOFF, DEFAULT_MAX_LEASE_TTL, DEFAULT_MAX_PENDING_REGS,
    DEFAULT_MAX_STANDBY_PER_TARGET, DEFAULT_MAX_TARGETS, DEFAULT_MUX_QUEUE_CAP,
    DEFAULT_REG_TIMEOUT, DEFAULT_REPLAY_WINDOW_MS, DEFAULT_STARTUP_TIMEOUT, DEFAULT_SWEEP_INTERVAL,
    DEFAULT_TARGET_STANDBY, DEFAULT_TRANSIT_PREFIX, MIN_REPLAY_SAFETY_MARGIN_MS, NatRebindPolicy,
    RelayDgMode, RelayLinkStats, RelayServerConfig, RelayServiceStats, RelayStartup,
};
pub use crate::crypto::{
    OpenedMsg1, PeerPoP, RELAY_CTRL_CONTEXT, RELAY_MAC1_CONTEXT, RELAY_NOISE_PROTOCOL_NAME,
    RELAY_UNREG_CONTEXT, RELAY_WAKE_CONTEXT, RegisterOkPayload, RelayCookieProtector, RelayKeypair,
    RelayNoiseInitiator, RelayNoiseResponder, RelayReplay, RelaySessionKeys,
    is_canonical_public_key,
};
pub use crate::error::RelayError;
#[cfg(feature = "stream")]
pub use crate::server::PassiveStreamTransit;
#[cfg(feature = "datagram")]
pub use crate::server::{PassiveDatagramTransit, RelayMuxLink};
#[cfg(any(feature = "stream", feature = "datagram"))]
pub use crate::server::{RelayPublishGuards, RelayServer, RelayServerBuilder};
pub use crate::wire::{
    RELAY_CHALLENGE, RELAY_CHALLENGE_LEN, RELAY_DEREGISTER, RELAY_DEREGISTER_LEN, RELAY_DG_BIND,
    RELAY_DG_BIND_LEN, RELAY_DG_FORWARD, RELAY_DG_FORWARD_HEADER_LEN, RELAY_ERR, RELAY_ERR_LEN,
    RELAY_EXTENSION, RELAY_FLAG_DIRECT_DG, RELAY_FLAG_PROBE_ONLY, RELAY_FLAG_REPLACE, RELAY_HELLO,
    RELAY_KEEPALIVE, RELAY_KEEPALIVE_LEN, RELAY_REGISTER, RELAY_REGISTER_OK, RELAY_REGISTER_OK_LEN,
    RELAY_RESERVED_END, RELAY_RESERVED_START, RELAY_STREAM_ACTIVATE, RELAY_STREAM_ACTIVATE_LEN,
    RELAY_STREAM_CLAIM, is_relay_opcode, is_relay_stream_reg_opcode, precheck_datagram_reg,
    prepend_dg_forward_header, strip_dg_forward_header,
};
