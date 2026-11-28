//! Bounded, bucketed [`PacketBuf`] pool using only `confluence-core`'s public `&self` API.
//!
//! [`PacketPool`] eliminates steady-state heap allocations on high-throughput datagram RX/TX paths
//! while enforcing strict security hygiene:
//!
//! - **Sensitive buffer rejection:** [`PacketPool::recycle`] checks `!pkt.is_sensitive()` before
//!   pooling. Any buffer marked sensitive is dropped immediately (triggering `PacketBuf::drop`
//!   in-place zeroization) rather than re-entering the shared freelist.
//! - **Public capacity formula:** Bucket eligibility is computed strictly from `&PacketBuf` via
//!   [`reusable_capacity`]: `(pkt.headroom() + pkt.len() + pkt.tailroom()).saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)`.
//! - **Clean cursor reset:** Recycled buffers are reset via [`PacketBuf::reset`] before storage so
//!   acquired buffers always expose full `HEADROOM_BYTES`, `TAILROOM_BYTES`, and `len() == 0`.

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use confluence_core::PacketBuf;
use confluence_core::constants::{HEADROOM_BYTES, TAILROOM_BYTES};

/// Default bucket payload capacities (in bytes) covering small control frames, standard/jumbo
/// Ethernet UDP datagrams, 4 KiB buffers, and max `STREAM_CHUNK` (`16 KiB`) frames.
pub const DEFAULT_BUCKET_CAPACITIES: [usize; 4] = [256, 1536, 4096, 16_384];

#[inline]
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Computes the exact reusable [`PacketBuf::spare_payload`] capacity available after
/// [`PacketBuf::reset`] using only Core's public `&self` accessors.
#[must_use]
#[inline]
pub fn reusable_capacity(pkt: &PacketBuf) -> usize {
    pkt.headroom()
        .saturating_add(pkt.len())
        .saturating_add(pkt.tailroom())
        .saturating_sub(HEADROOM_BYTES + TAILROOM_BYTES)
}

/// Lock-free telemetry snapshot exported by [`PacketPool::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketPoolStats {
    /// Acquisitions satisfied from a pooled buffer (zero allocation).
    pub hits: u64,
    /// Acquisitions requiring a fresh [`PacketBuf::with_capacity`] allocation.
    pub misses: u64,
    /// Buffers accepted into a pool bucket after [`PacketBuf::reset`].
    pub recycled: u64,
    /// Sensitive buffers rejected and dropped (never re-pooled).
    pub dropped_sensitive: u64,
    /// Buffers dropped because their reusable capacity exceeded the largest bucket.
    pub dropped_oversized: u64,
    /// Buffers dropped because their reusable capacity was below the smallest bucket.
    pub dropped_undersized: u64,
    /// Buffers dropped because the target bucket was already at `max_per_bucket`.
    pub dropped_full: u64,
}

struct PoolCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    recycled: AtomicU64,
    dropped_sensitive: AtomicU64,
    dropped_oversized: AtomicU64,
    dropped_undersized: AtomicU64,
    dropped_full: AtomicU64,
}

impl PoolCounters {
    const fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            recycled: AtomicU64::new(0),
            dropped_sensitive: AtomicU64::new(0),
            dropped_oversized: AtomicU64::new(0),
            dropped_undersized: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> PacketPoolStats {
        PacketPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            recycled: self.recycled.load(Ordering::Relaxed),
            dropped_sensitive: self.dropped_sensitive.load(Ordering::Relaxed),
            dropped_oversized: self.dropped_oversized.load(Ordering::Relaxed),
            dropped_undersized: self.dropped_undersized.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
        }
    }
}

struct Bucket {
    buffers: Mutex<Vec<PacketBuf>>,
}

/// Bounded, multi-bucket reusable [`PacketBuf`] freelist.
///
/// Each bucket `B_i` holds only buffers whose [`reusable_capacity`] is `>= B_i` (and `<= B_max`),
/// guaranteeing that [`Self::acquire`] for any `min_payload_capacity <= B_i` always yields a clean
/// buffer with `pkt.spare_payload().len() >= min_payload_capacity`, `pkt.len() == 0`,
/// `pkt.headroom() == HEADROOM_BYTES`, and `pkt.tailroom() >= TAILROOM_BYTES`.
pub struct PacketPool {
    capacities: Box<[usize]>,
    buckets: Box<[Bucket]>,
    max_per_bucket: usize,
    counters: PoolCounters,
}

impl PacketPool {
    /// Creates a `PacketPool` using [`DEFAULT_BUCKET_CAPACITIES`] and at most `max_per_bucket`
    /// cached buffers per size class.
    ///
    /// Passing `max_per_bucket == 0` disables caching cleanly (every [`Self::acquire`] allocates
    /// fresh and every [`Self::recycle`] drops immediately).
    #[must_use]
    pub fn new(max_per_bucket: usize) -> Self {
        Self::with_buckets(&DEFAULT_BUCKET_CAPACITIES, max_per_bucket)
    }

    /// Creates a `PacketPool` with a single size class of `payload_capacity` bytes and at most
    /// `max_pooled` cached buffers.
    #[must_use]
    pub fn single_bucket(payload_capacity: usize, max_pooled: usize) -> Self {
        Self::with_buckets(&[payload_capacity], max_pooled)
    }

    /// Creates a `PacketPool` with explicit size-class `bucket_caps` (filtered to `> 0`, sorted
    /// ascending, and deduplicated) and at most `max_per_bucket` cached buffers per bucket.
    #[must_use]
    pub fn with_buckets(bucket_caps: &[usize], max_per_bucket: usize) -> Self {
        let mut caps: Vec<usize> = bucket_caps.iter().copied().filter(|&c| c > 0).collect();
        caps.sort_unstable();
        caps.dedup();

        let buckets: Vec<Bucket> = caps
            .iter()
            .map(|_| Bucket {
                buffers: Mutex::new(Vec::with_capacity(max_per_bucket.min(64))),
            })
            .collect();

        Self {
            capacities: caps.into_boxed_slice(),
            buckets: buckets.into_boxed_slice(),
            max_per_bucket,
            counters: PoolCounters::new(),
        }
    }

    /// Returns the sorted positive bucket payload capacities configured on this pool.
    #[must_use]
    pub fn bucket_capacities(&self) -> &[usize] {
        &self.capacities
    }

    /// Returns the maximum number of buffers retained per bucket.
    #[must_use]
    pub const fn max_per_bucket(&self) -> usize {
        self.max_per_bucket
    }

    /// Returns the total number of buffers currently cached across all buckets.
    #[must_use]
    pub fn pooled_count(&self) -> usize {
        self.buckets
            .iter()
            .map(|b| lock_unpoisoned(&b.buffers).len())
            .sum()
    }

    /// Returns a lock-free [`PacketPoolStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> PacketPoolStats {
        self.counters.snapshot()
    }

    /// Acquires a clean empty [`PacketBuf`] whose [`PacketBuf::spare_payload`] holds at least
    /// `min_payload_capacity` bytes.
    #[must_use]
    pub fn acquire(&self, min_payload_capacity: usize) -> PacketBuf {
        if self.max_per_bucket > 0 {
            if let Some(idx) = self.bucket_for_acquire(min_payload_capacity) {
                let pooled = { lock_unpoisoned(&self.buckets[idx].buffers).pop() };
                if let Some(pkt) = pooled {
                    self.counters.hits.fetch_add(1, Ordering::Relaxed);
                    return pkt;
                }
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return PacketBuf::with_capacity(self.capacities[idx]);
            }
        }
        self.counters.misses.fetch_add(1, Ordering::Relaxed);
        PacketBuf::with_capacity(min_payload_capacity)
    }

    /// Attempts to recycle `pkt` back into an appropriate size-class bucket.
    ///
    /// Returns `true` if `pkt` was retained in the pool, or `false` if it was dropped instead:
    ///
    /// - Sensitive buffers (`pkt.is_sensitive() == true`) are **never** pooled and are dropped
    ///   immediately (auto-zeroizing in place).
    /// - Buffers smaller than the smallest bucket, larger than the largest bucket, or targeting a
    ///   full bucket are dropped outside the bucket lock.
    pub fn recycle(&self, mut pkt: PacketBuf) -> bool {
        if pkt.is_sensitive() {
            self.counters
                .dropped_sensitive
                .fetch_add(1, Ordering::Relaxed);
            drop(pkt);
            return false;
        }

        if self.max_per_bucket == 0 || self.capacities.is_empty() {
            self.counters.dropped_full.fetch_add(1, Ordering::Relaxed);
            drop(pkt);
            return false;
        }

        let cap = reusable_capacity(&pkt);
        let min_bucket = self.capacities[0];
        let max_bucket = self.capacities[self.capacities.len() - 1];

        if cap < min_bucket {
            self.counters
                .dropped_undersized
                .fetch_add(1, Ordering::Relaxed);
            drop(pkt);
            return false;
        }
        if cap > max_bucket {
            self.counters
                .dropped_oversized
                .fetch_add(1, Ordering::Relaxed);
            drop(pkt);
            return false;
        }

        // Choose the largest bucket `B_i <= cap`, preserving the invariant that every buffer in
        // bucket `i` has `reusable_capacity >= B_i`.
        let idx = match self.capacities.binary_search(&cap) {
            Ok(exact) => exact,
            Err(insert_pos) => insert_pos - 1,
        };

        pkt.reset();

        let rejected = {
            let mut list = lock_unpoisoned(&self.buckets[idx].buffers);
            if list.len() < self.max_per_bucket {
                list.push(pkt);
                None
            } else {
                Some(pkt)
            }
        };

        if let Some(pkt) = rejected {
            self.counters.dropped_full.fetch_add(1, Ordering::Relaxed);
            drop(pkt);
            false
        } else {
            self.counters.recycled.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    /// Removes and drops all currently pooled buffers (dropping outside internal bucket locks).
    pub fn clear(&self) {
        for bucket in &self.buckets {
            let drained = {
                let mut list = lock_unpoisoned(&bucket.buffers);
                core::mem::take(&mut *list)
            };
            drop(drained);
        }
    }

    /// Returns the smallest bucket index `i` with `capacities[i] >= min_payload_capacity`.
    fn bucket_for_acquire(&self, min_payload_capacity: usize) -> Option<usize> {
        let pos = self
            .capacities
            .partition_point(|&c| c < min_payload_capacity);
        if pos < self.capacities.len() {
            Some(pos)
        } else {
            None
        }
    }
}

impl fmt::Debug for PacketPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketPool")
            .field("bucket_capacities", &self.capacities)
            .field("max_per_bucket", &self.max_per_bucket)
            .field("pooled_count", &self.pooled_count())
            .field("stats", &self.stats())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reusable_capacity_matches_post_reset_spare_payload_across_cursor_mutations() {
        let mut pkt = PacketBuf::with_capacity(1536);
        assert_eq!(reusable_capacity(&pkt), 1536);

        pkt.spare_payload()[..200].copy_from_slice(&[0xAB; 200]);
        pkt.advance_payload(200).unwrap();
        pkt.prepend_header(&[1u8; 14]).unwrap();
        pkt.append_tag(&[2u8; 16]).unwrap();
        pkt.strip_header(5).unwrap();

        assert_eq!(reusable_capacity(&pkt), 1536);
        pkt.reset();
        assert_eq!(pkt.spare_payload().len(), 1536);
    }

    #[test]
    fn pool_recycles_reuses_and_preserves_allocation_pointer() {
        let pool = PacketPool::new(4);
        assert_eq!(pool.bucket_capacities(), &DEFAULT_BUCKET_CAPACITIES);

        let mut pkt = pool.acquire(1232);
        assert!(pkt.spare_payload().len() >= 1536);
        let orig_ptr = pkt.spare_payload().as_ptr();
        pkt.spare_payload()[..10].copy_from_slice(b"0123456789");
        pkt.advance_payload(10).unwrap();
        pkt.prepend_header(b"HDR").unwrap();

        assert!(pool.recycle(pkt));
        assert_eq!(pool.pooled_count(), 1);

        let mut reused = pool.acquire(1232);
        assert_eq!(reused.len(), 0);
        assert_eq!(reused.headroom(), HEADROOM_BYTES);
        assert_eq!(reused.spare_payload().len(), 1536);
        assert_eq!(
            reused.spare_payload().as_ptr(),
            orig_ptr,
            "pooled buffer must reuse backing allocation without reallocating"
        );
        assert_eq!(pool.pooled_count(), 0);

        let stats = pool.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.recycled, 1);
    }

    #[test]
    fn pool_rejects_sensitive_buffers_and_never_repools_them() {
        let pool = PacketPool::single_bucket(512, 4);
        let mut pkt = pool.acquire(512);
        pkt.spare_payload()[..16].copy_from_slice(b"top-secret-token");
        pkt.advance_payload(16).unwrap();
        pkt.mark_payload_sensitive();
        assert!(pkt.is_sensitive());

        assert!(
            !pool.recycle(pkt),
            "sensitive PacketBuf MUST be rejected before recycling"
        );
        assert_eq!(pool.pooled_count(), 0);
        assert_eq!(pool.stats().dropped_sensitive, 1);
        assert_eq!(pool.stats().recycled, 0);
    }

    #[test]
    fn pool_enforces_bucket_bounds_undersized_oversized_and_capacity_limits() {
        let pool = PacketPool::with_buckets(&[4096, 512, 512, 0, 1536], 2);
        assert_eq!(pool.bucket_capacities(), &[512, 1536, 4096]);

        // Undersized (< 512) rejected.
        assert!(!pool.recycle(PacketBuf::with_capacity(128)));
        assert_eq!(pool.stats().dropped_undersized, 1);

        // Oversized (> 4096) rejected.
        assert!(!pool.recycle(PacketBuf::with_capacity(8192)));
        assert_eq!(pool.stats().dropped_oversized, 1);

        // Intermediate capacity (1500: >= 512, < 1536) lands in the 512 bucket (guaranteeing >= 512).
        assert!(pool.recycle(PacketBuf::with_capacity(1500)));
        let mut got = pool.acquire(512);
        assert_eq!(got.spare_payload().len(), 1500);
        assert_eq!(pool.pooled_count(), 0);

        // Bucket cap enforcement (max_per_bucket = 2).
        assert!(pool.recycle(PacketBuf::with_capacity(512)));
        assert!(pool.recycle(PacketBuf::with_capacity(512)));
        assert!(!pool.recycle(PacketBuf::with_capacity(512)));
        assert_eq!(pool.pooled_count(), 2);
        assert_eq!(pool.stats().dropped_full, 1);

        // Acquiring larger than largest bucket allocates directly without panic.
        let mut huge = pool.acquire(20_000);
        assert_eq!(huge.spare_payload().len(), 20_000);

        pool.clear();
        assert_eq!(pool.pooled_count(), 0);

        // Disabled pool (max_per_bucket == 0).
        let disabled = PacketPool::new(0);
        assert!(!disabled.recycle(PacketBuf::with_capacity(1536)));
        assert_eq!(disabled.pooled_count(), 0);
    }
}
