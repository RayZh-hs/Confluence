//! Runtime-agnostic shared plumbing for Confluence `std` reference outer crates.
//!
//! `confluence-std-util` is a Layer 0 utility crate with zero executor, OS-socket, or
//! serialization dependencies across all feature combinations. It provides reusable building
//! blocks shared across multiple `confluence-std-*` crates while never appearing in any
//! cross-crate replacement trait boundary:
//!
//! - [`time`] — `Clock`-driven async deadline/timeout combinators and deterministic
//!   [`time::ExponentialBackoff`] with optional seeded jitter.
//! - [`queue`] — Zero-allocation-wake [`queue::BoundedPacketQueue`] for `PacketBuf` datagrams
//!   and bidirectional [`queue::ByteRingPipe`] implementing Core's Stream traits.
//! - [`pool`] — Bounded [`pool::PacketPool`] sizing buckets from `PacketBuf` public accessors
//!   and rejecting sensitive buffers before recycling.
//! - [`rate`] — Exact integer-nanosecond [`rate::TokenBucket`] (including atomic dual-bucket
//!   [`rate::try_take_pair`]) and [`rate::GcraLimiter`] keyed strictly off `MonotonicTime`.
//! - [`tag`] — Canonical dual-stack IP/address helpers and BLAKE3 domain-separated 16-byte
//!   `source_tag()` derivation.
//! - [`opcodes`] — Coexisting outer wire constants (STUN/ICE, TLS), universal `0xFE` extension
//!   padding constants, and collision-free `0xFF` [`opcodes::ExtensionId`] envelope helpers for
//!   shared-socket/listener demuxers.
//! - [`pad`] — Runtime-agnostic, zero-extra-dependency [`pad::FixedPadPolicy`],
//!   [`pad::DeterministicPadPolicy`], [`pad::AdaptivePadPolicy`], [`pad::ExtPadPolicy`],
//!   [`pad::ExtPadRxGuard`], and `EXT_PAD` (`0xFE`) stream/datagram framing helpers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod opcodes;
pub mod pad;
pub mod pool;
pub mod queue;
pub mod rate;
pub mod tag;
pub mod time;
