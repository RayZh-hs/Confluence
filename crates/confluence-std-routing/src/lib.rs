//! Runtime-agnostic Seam 2 path selection, MTU-aware failover, Happy Eyeballs staged racing,
//! and DNS resolution for Confluence.
//!
//! `confluence-std-routing` is a Layer 2 outer crate with zero executor, OS-socket, or
//! credential dependencies across all Cargo feature combinations:
//!
//! - [`table`] — Hot-reloadable [`table::StaticPathTable`] implementing `PathSource` with
//!   `resolve_path_with_min_mtu` candidate filtering.
//! - [`failover`] — [`failover::FailoverPathSource`] combinator wrapping any `P: PathSource`,
//!   preserving `min_mtu` end-to-end, applying cross-route per-hop penalties on
//!   `CoreError::HopRejected`, updating live MTU ceilings on `PathOutcome::MtuChanged`, and
//!   running earliest-expiry recovery probes when all candidates are in cooldown.
//! - [`racer`] — Happy Eyeballs [`racer::PathRacer`] over staged Core dials (`head_start`
//!   stagger, `max_parallel = 3`, immediate launch on early `PathFailure`, fail-fast stop on
//!   destination rejections, and dropping losing staged handles before `confirm()`).
//! - [`dns`] — Executor-agnostic [`dns::HostResolver`] trait and [`dns::DnsResolvingPathSource`]
//!   resolving `host:port` first-hop locators at Seam 2.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod dns;
pub mod error;
pub mod failover;
pub mod racer;
pub mod table;

pub use dns::{DnsPolicy, DnsResolvingPathSource, HostResolver};
pub use error::RoutingError;
pub use failover::{CandidateHealth, FailoverConfig, FailoverPathSource, HopHealth};
pub use racer::{DEFAULT_HEAD_START, DEFAULT_MAX_PARALLEL, PathRacer};
pub use table::{RouteCandidate, RouteTable, StaticPathTable};
