//! Randomness abstraction for padding sizes, handshake burst chunking, and framed padding bytes.
//!
//! Production callers use [`OsPadRng`] (backed by the OS CSPRNG via `rand_core::OsRng`).
//! Deterministic tests and simulations inject [`SeededPadRng`] (or [`SeededPadRngFactory`]
//! for multi-stream endpoints).

use core::sync::atomic::{AtomicU64, Ordering};

use rand_core::{OsRng, RngCore};

/// Randomness source used by the TLS padder for padding lengths, randomized chunk sizes,
/// and padding payload bytes in framed fallback mode.
pub trait PadRng: Send + Unpin + 'static {
    /// Returns a uniformly distributed random `u64`.
    fn next_u64(&mut self) -> u64;

    /// Fills `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut chunks = dest.chunks_exact_mut(8);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    /// Generates an unbiased uniform random `usize` in the inclusive range `min..=max`.
    ///
    /// If `min >= max`, returns `min` immediately without drawing entropy.
    fn gen_range_inclusive(&mut self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        let span = (max - min) as u64;
        if span == u64::MAX {
            return self.next_u64() as usize;
        }
        let width = span + 1;
        let threshold = (u64::MAX - width + 1) % width;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return min + (v % width) as usize;
            }
        }
    }
}

/// Cryptographically secure OS-backed RNG (`rand_core::OsRng`).
#[derive(Debug, Clone, Copy, Default)]
pub struct OsPadRng;

impl PadRng for OsPadRng {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        OsRng.next_u64()
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        OsRng.fill_bytes(dest);
    }
}

/// Deterministic seeded PRNG (`SplitMix64`) for reproducible unit/integration tests
/// and traffic-shaping simulations.
///
/// **Not cryptographically secure** — use [`OsPadRng`] in production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededPadRng {
    state: u64,
}

impl SeededPadRng {
    /// Creates a new deterministic RNG from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the internal state (useful for test diagnostics).
    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }
}

impl PadRng for SeededPadRng {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        splitmix64(self.state)
    }
}

#[inline]
const fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Thread-safe factory producing an independent [`PadRng`] per accepted stream
/// (used by [`crate::endpoint::TlsPaddedEndpoint`]).
pub trait PadRngFactory: Send + Sync + 'static {
    /// Concrete RNG type produced for each stream.
    type Rng: PadRng;

    /// Constructs a fresh RNG instance for one stream.
    fn make_rng(&self) -> Self::Rng;
}

/// Default [`PadRngFactory`] yielding [`OsPadRng`] for every stream.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsPadRngFactory;

impl PadRngFactory for OsPadRngFactory {
    type Rng = OsPadRng;

    #[inline]
    fn make_rng(&self) -> Self::Rng {
        OsPadRng
    }
}

/// Deterministic [`PadRngFactory`] deriving an independent [`SeededPadRng`] per stream
/// from a base seed and an atomic stream counter.
#[derive(Debug)]
pub struct SeededPadRngFactory {
    base_seed: u64,
    counter: AtomicU64,
}

impl SeededPadRngFactory {
    /// Creates a deterministic factory seeded with `base_seed`.
    #[must_use]
    pub const fn new(base_seed: u64) -> Self {
        Self {
            base_seed,
            counter: AtomicU64::new(0),
        }
    }
}

impl PadRngFactory for SeededPadRngFactory {
    type Rng = SeededPadRng;

    fn make_rng(&self) -> Self::Rng {
        let idx = self.counter.fetch_add(1, Ordering::Relaxed);
        let derived = splitmix64(self.base_seed ^ idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        SeededPadRng::new(derived)
    }
}

impl<F, G> PadRngFactory for F
where
    F: Fn() -> G + Send + Sync + 'static,
    G: PadRng,
{
    type Rng = G;

    fn make_rng(&self) -> Self::Rng {
        (self)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rng_is_deterministic_and_within_bounds() {
        let mut a = SeededPadRng::new(0xDEAD_BEEF);
        let mut b = SeededPadRng::new(0xDEAD_BEEF);

        for _ in 0..128 {
            let va = a.gen_range_inclusive(64, 1200);
            let vb = b.gen_range_inclusive(64, 1200);
            assert_eq!(va, vb);
            assert!((64..=1200).contains(&va));
        }

        // Degenerate bounds never panic and do not advance state.
        let before = a.state();
        assert_eq!(a.gen_range_inclusive(500, 500), 500);
        assert_eq!(a.gen_range_inclusive(500, 100), 500);
        assert_eq!(a.state(), before);
    }

    #[test]
    fn os_rng_generates_in_range_and_fills_bytes() {
        let mut rng = OsPadRng;
        for _ in 0..32 {
            let v = rng.gen_range_inclusive(900, 1400);
            assert!((900..=1400).contains(&v));
        }
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf);
        assert!(buf.iter().any(|&b| b != 0));
    }

    #[test]
    fn seeded_factory_derives_distinct_deterministic_streams() {
        let f1 = SeededPadRngFactory::new(42);
        let f2 = SeededPadRngFactory::new(42);

        let mut r1a = f1.make_rng();
        let mut r1b = f1.make_rng();
        let mut r2a = f2.make_rng();
        let mut r2b = f2.make_rng();

        assert_eq!(r1a.next_u64(), r2a.next_u64());
        assert_eq!(r1b.next_u64(), r2b.next_u64());
        assert_ne!(r1a.next_u64(), r1b.next_u64());
    }
}
