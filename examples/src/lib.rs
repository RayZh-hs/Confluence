//! Reference examples (`00-pure-core-minimal` .. `05-nested-overlay`) demonstrating
//! zero-privilege outer-crate composition on top of `confluence-core`.
//!
//! Every example module compiles strictly against the public API of `confluence-core` (zero
//! `test-support` in normal `[dependencies]`, zero private conformance shims).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod direct_no_host;
pub mod multihop_stacked_transport;
pub mod nested_overlay;
pub mod passive_relay_nat;
pub mod policy_qos_routing;
pub mod pure_core_minimal;
