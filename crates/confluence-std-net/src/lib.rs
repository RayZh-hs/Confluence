//! Native OS TCP/UDP Seam 1 carriers, shared-socket byte-0 demuxers, and strict literal
//! `SocketAddr` locators (`confluence-std-net`).
//!
//! `confluence-std-net` is a Layer 1 unprivileged outer crate implementing `confluence-core`'s
//! Seam 1 channel traits (`StreamCarrier`, `StreamListener`, `IntoStreamHalves`,
//! `DatagramCarrier`, `DatagramListener`, `DatagramLink`) without depending on
//! `confluence-std-tokio` or hardcoding `tokio::time`/`tokio::spawn`: all timers, deadlines,
//! backoffs, and background RX/janitor pumps execute strictly through Core's injected
//! [`confluence_core::runtime::Runtime`] (`Clock` + `TaskSpawner`).
//!
//! # Feature Flags
//!
//! - `default = []`: compiles only [`addr`] (strict literal `SocketAddr` parsing/formatting,
//!   zero `tokio` / `socket2` / `libc` dependencies).
//! - `tcp`: enables [`tcp`] (`TcpConfig`, `TcpCarrier`, `TcpListener`, `TcpStream`,
//!   `PeekedStream`, `SharedStreamDemuxListener`).
//! - `udp`: enables [`udp`] (`UdpConfig`, `UdpMtuMode`, `SourceTagMode`, `UdpIngressLimits`,
//!   `NonCoreDatagramHandler`, `UdpSubMux`, `UdpSocketMux`, `UdpPeerLink`, and explicit
//!   `serve_on_node` / `serve_on_scope` janitor drivers).
//! - `dns`: enables [`addr::dns`] explicit opt-in async `host:port` resolution cleanly
//!   separated from base literal-only carriers.
//! - `full`: enables `["tcp", "udp", "dns"]`.
//!
//! # Unsafe Isolation
//!
//! Crate root declares `#![deny(unsafe_code)]`, and every module in the crate enforces
//! `#![forbid(unsafe_code)]` except the single tightly isolated `src/sys/sockopts.rs` module
//! used strictly for OS socket options that `socket2` does not expose safely (cross-platform
//! Don't-Fragment, Linux `IP_RECVERR` / `IP_MTU` extraction).

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod addr;

#[cfg(any(feature = "tcp", feature = "udp"))]
mod sync;

#[cfg(any(feature = "tcp", feature = "udp"))]
mod sys;

#[cfg(feature = "tcp")]
pub mod tcp;

#[cfg(feature = "udp")]
pub mod udp;

pub use addr::{format_socket_addr_locator, parse_socket_addr_locator};

#[cfg(feature = "tcp")]
pub use tcp::{
    ExtensionClientStream, ExtensionStreamCarrier, PeekedStream, PeekedStreamRead,
    SharedStreamDemuxListener, StreamDemuxConfig, StreamDemuxStats, StreamSubListener, TcpCarrier,
    TcpConfig, TcpListener, TcpStream, TcpStreamRead, TcpStreamWrite,
};

#[cfg(feature = "udp")]
pub use udp::{
    CoreUdpDemux, DEFAULT_IPV4_UDP_BASE_MTU, DEFAULT_IPV6_UDP_BASE_MTU, NAT_KEEPALIVE_EXTENSION,
    NonCoreDatagramHandler, SourceTagMode, UdpConfig, UdpIngressLimits, UdpMtuMode, UdpMuxStats,
    UdpPeerLink, UdpReplySocket, UdpServeHandle, UdpSocketMux, UdpSubMux, default_udp_base_mtu,
    nat_keepalive_frame,
};
