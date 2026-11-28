//! Seam 4 application & edge adapters for Confluence (`confluence-std-edge`).
//!
//! `confluence-std-edge` is a Layer 3 reference crate with zero coupling to
//! `confluence-std-policy`, `confluence-std-routing`, `confluence-std-relay`, or
//! `confluence-std-tokio`. All timers, timeouts, idle evictions, and background workers run
//! strictly on Core's injected [`confluence_core::runtime::Clock`] and
//! [`confluence_core::runtime::TaskSpawner`].
//!
//! # Feature Flags
//!
//! - `default = []`: compiles [`error`], [`policy`], and [`io`] (`futures_io` + Core traits,
//!   zero `tokio`).
//! - `tcp-forward`: enables local TCP port forwarder & destination endpoint
//!   ([`forward::TcpForwardEndpoint`], [`forward::TcpForwardOrigin`], [`forward::serve_local_tcp`]).
//! - `udp-forward`: enables local UDP port forwarder & destination endpoint
//!   ([`forward::UdpForwardEndpoint`], [`forward::UdpForwardOrigin`], [`forward::serve_local_udp`]).
//! - `socks5`: enables local SOCKS5 proxy supporting `CONNECT` and `UDP ASSOCIATE`
//!   ([`socks5::Socks5OriginProxy`], [`socks5::serve_socks5`]).
//! - `tun-l3`: enables 100% runtime-agnostic virtual/pluggable L3 TUN device bridge &
//!   RFC 792 / RFC 4443 ICMP Too-Big synthesis ([`tun`]). *(Binding a real OS TUN device
//!   requires `CAP_NET_ADMIN` / Administrator privileges in the caller's device impl.)*
//! - `nested-overlay`: enables 100% runtime-agnostic Core-over-Core overlay composition
//!   ([`nested`]).
//! - `full`: enables all five edge features.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod error;
pub mod io;
pub mod policy;

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
pub mod forward;

#[cfg(feature = "socks5")]
pub mod socks5;

#[cfg(feature = "tun-l3")]
pub mod tun;

#[cfg(feature = "nested-overlay")]
pub mod nested;

pub use crate::error::{EdgeError, core_error_from_io, core_error_to_io};
pub use crate::io::{E2eStreamIo, E2eStreamReadIo, E2eStreamWriteIo, ReadIo, WriteIo};
pub use crate::policy::{
    AuthWatchGuard, ClosurePolicyHook, DatagramDialer, DatagramDialerFn, ScopeDialer,
    SessionPolicyHook, SharedPolicyHook, StreamDialer, StreamDialerFn, datagram_dialer,
    policy_hook, spawn_auth_watcher, stream_dialer,
};

#[cfg(any(feature = "tcp-forward", feature = "udp-forward", feature = "socks5"))]
pub use crate::forward::{BoundForward, DEFAULT_MAX_FLOWS, ForwardStats};

#[cfg(feature = "tcp-forward")]
pub use crate::forward::{
    DEFAULT_TCP_CONNECT_TIMEOUT, DEFAULT_TCP_DIAL_TIMEOUT, LocalTcpStream, TcpForwardConfig,
    TcpForwardEndpoint, TcpForwardOrigin, serve_local_tcp, serve_local_tcp_with_dialer,
};

#[cfg(feature = "udp-forward")]
pub use crate::forward::{
    DEFAULT_LOCAL_UDP_MTU_V4, DEFAULT_LOCAL_UDP_MTU_V6, DEFAULT_PER_FLOW_QUEUE_CAP,
    DEFAULT_UDP_DIAL_TIMEOUT, DEFAULT_UDP_IDLE_TIMEOUT, DEFAULT_UDP_MAX_DATAGRAM_BYTES,
    DEFAULT_UDP_MAX_PENDING_BYTES_TOTAL, LocalUdpLink, UdpForwardConfig, UdpForwardEndpoint,
    UdpForwardOrigin, serve_local_udp, serve_local_udp_with_dialer,
};

#[cfg(feature = "socks5")]
pub use crate::socks5::{
    Socks5Addr, Socks5Config, Socks5OriginProxy, Socks5Target, StaticTargetMapper, TargetResolver,
    serve_socks5, target_resolver,
};

#[cfg(feature = "tun-l3")]
pub use crate::tun::{
    InMemoryTunDevice, InMemoryTunPeer, TunBridgeHandle, TunDevice, TunDeviceExt, TunL3Adapter,
    TunL3Config, TunL3Endpoint, TunStats, icmpv6_checksum, internet_checksum,
    synthesize_icmp_too_big,
};

#[cfg(feature = "nested-overlay")]
pub use crate::nested::{
    BARE_OUTER_DATAGRAM_MTU_FLOOR, DEFAULT_NESTED_MIN_HEADROOM, DEFAULT_NESTED_MIN_TAILROOM,
    NESTED_DATAGRAM_SOURCE_TAG_DOMAIN, NESTED_STREAM_SOURCE_TAG_DOMAIN, NestedDatagramCarrier,
    NestedDatagramLink, NestedE2eStream, NestedIngressTarget, NestedOverlayAdapter,
    NestedOverlayConfig, NestedOverlayEndpoint, NestedOverlayOrigin, NestedStreamCarrier,
    check_outer_e2e_datagram_floor, validate_outer_datagram_mtu,
};
