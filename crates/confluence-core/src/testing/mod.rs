//! Deterministic testing utilities (`VirtualClock`, `FixedWallClock`, `TestSpawner`,
//! and controllable in-memory Stream/Datagram channels).
//!
//! Available in crate unit/integration tests and when compiled with the `test-support` feature.

pub mod channel;
pub mod clock;

pub use channel::{
    DatagramFaults, MemoryDatagramCarrier, MemoryDatagramLink, MemoryDatagramListener,
    MemoryDatagramPair, MemoryStream, MemoryStreamCarrier, MemoryStreamListener, MemoryStreamPair,
    MemoryStreamRead, MemoryStreamWrite, StreamFaults, memory_datagram_channel,
    memory_stream_channel,
};
pub use clock::{FixedWallClock, TestRuntime, TestSpawner, VirtualClock};

use crate::crypto::PresharedKey;
use crate::seam::auth::PskProvider;
use crate::types::PublicKey;

/// Test-only deterministic pairwise [`PskProvider`] deriving a distinct, symmetric 256-bit
/// [`PresharedKey`] for every unordered pair `{local, peer}` (`PSK(A, B) == PSK(B, A)` and
/// `PSK(A, B) != PSK(A, C)`).
///
/// Compiled strictly under `#[cfg(any(test, feature = "test-support"))]`.
#[derive(Debug, Clone, Copy)]
pub struct TestPairwisePsks {
    local: PublicKey,
    salt: [u8; 32],
}

impl TestPairwisePsks {
    /// Creates a deterministic pairwise PSK provider for `local` using the default test salt.
    #[must_use]
    pub const fn for_scope(local: PublicKey) -> Self {
        Self {
            local,
            salt: [0x5Au8; 32],
        }
    }

    /// Creates a deterministic pairwise PSK provider with a custom domain `salt`.
    #[must_use]
    pub const fn with_salt(local: PublicKey, salt: [u8; 32]) -> Self {
        Self { local, salt }
    }

    /// Computes the symmetric pairwise [`PresharedKey`] shared between `a` and `b`.
    #[must_use]
    pub fn pair_psk(a: PublicKey, b: PublicKey) -> PresharedKey {
        Self::for_scope(a).psk_with(&b)
    }

    /// Computes the symmetric pairwise [`PresharedKey`] shared between `self.local` and `peer`.
    #[must_use]
    pub fn psk_with(&self, peer: &PublicKey) -> PresharedKey {
        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(&self.salt);
        if self.local.as_bytes() <= peer.as_bytes() {
            buf[32..64].copy_from_slice(self.local.as_bytes());
            buf[64..96].copy_from_slice(peer.as_bytes());
        } else {
            buf[32..64].copy_from_slice(peer.as_bytes());
            buf[64..96].copy_from_slice(self.local.as_bytes());
        }
        let mut derived = blake3::derive_key("confluence-test-pairwise-psk", &buf);
        if derived == [0u8; 32] {
            derived[0] = 1;
        }
        PresharedKey::from_bytes(derived).unwrap_or_else(|_| PresharedKey::generate())
    }
}

impl PskProvider for TestPairwisePsks {
    fn psk_for(&self, peer: &PublicKey) -> Option<PresharedKey> {
        Some(self.psk_with(peer))
    }
}

/// Test-only helper constructing a [`crate::ScopeBuilder`] pre-wired with deterministic
/// [`TestPairwisePsks`] for `keypair.public_key()`.
#[must_use]
pub fn test_scope_builder(
    keypair: crate::ScopeKeypair,
    runtime: crate::runtime::Runtime,
) -> crate::ScopeBuilder {
    let pk = keypair.public_key();
    crate::ScopeBuilder::new(keypair, runtime)
        .with_psk_provider(std::sync::Arc::new(TestPairwisePsks::for_scope(pk)))
}
