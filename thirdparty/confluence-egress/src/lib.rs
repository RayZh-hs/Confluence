//! Third-party Seam 4 dynamic internet egress endpoints, SSRF-safe ACL, pre-warmed `E2eStream`
//! pool, and 0-RTT TLS-padded Linux SOCKS5 gateway for Confluence (`confluence-egress`).
//!
//! Strictly consumes only `confluence-core`'s normal public API (`#![forbid(unsafe_code)]`,
//! zero Core hacks or privilege).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod acl;
pub mod endpoint;
pub mod pool;
pub mod proto;
pub mod socks5;

pub use crate::acl::{EgressAcl, Ipv4Cidr, Ipv6Cidr};
pub use crate::endpoint::{
    DEFAULT_EGRESS_CONNECT_TIMEOUT, DEFAULT_EGRESS_HANDSHAKE_TIMEOUT,
    DEFAULT_EGRESS_MAX_PRE_HEADER_STREAMS, DEFAULT_EGRESS_MAX_STREAMS,
    DEFAULT_EGRESS_MAX_UDP_SESSIONS, DEFAULT_EGRESS_UDP_IDLE_TIMEOUT, EgressConfig,
    EgressDatagramEndpoint, EgressEndpointStats, EgressEndpointStatsSnapshot, EgressStreamEndpoint,
    HealthInfoEndpoint,
};
pub use crate::pool::{
    DEFAULT_POOL_MAX_CONCURRENT_DIALS, DEFAULT_POOL_MAX_IDLE, DEFAULT_POOL_MAX_IDLE_AGE,
    DEFAULT_POOL_SWEEP_INTERVAL, DEFAULT_POOL_TARGET_IDLE, E2eStreamPool, StreamPoolConfig,
    StreamPoolStats, StreamPoolStatsSnapshot,
};
pub use crate::proto::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, EGRESS_PROTO_VERSION, EGRESS_PROTO_VERSION_V2,
    EGRESS_V2_FLAG_EARLY_DATA, EGRESS_V2_FLAG_EXPECT_REPLY, EgressReplyStatus, EgressRequest,
    EgressTarget, MAX_EGRESS_HEADER_LEN, decode_egress_datagram, encode_egress_datagram,
    encode_egress_request_v2, read_egress_reply, read_egress_request, read_egress_request_any,
    write_egress_reply, write_egress_request, write_egress_request_v2_unflushed,
};
pub use crate::socks5::{
    DEFAULT_EARLY_DATA_WAIT, DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
    DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT, DirectServiceRoute, EgressProxyStats,
    EgressProxyStatsSnapshot, Socks5EgressConfig, Socks5EgressHandle, Socks5EgressProxy,
};
