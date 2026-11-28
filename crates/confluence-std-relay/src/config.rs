//! Configuration, startup policy, datagram framing mode, and telemetry snapshots.

use core::time::Duration;

pub use confluence_core::constants::DEFAULT_MAX_LEASE_TTL;
use confluence_core::constants::{
    COOKIE_ROTATION_INTERVAL, COOKIE_ROTATION_MIN, MAX_AUTH_TIMEOUT, MAX_WIRE_LEASE_TTL,
    MIN_MAX_LEASE_TTL, SETUP_FRESHNESS_WINDOW_MS, SETUP_REPLAY_TTL_SECS,
};

use crate::error::RelayError;

/// Default standby stream target count maintained per client pool (`4`).
pub const DEFAULT_TARGET_STANDBY: usize = 4;

/// Default maximum standby streams permitted per target on the relay server (`16`).
pub const DEFAULT_MAX_STANDBY_PER_TARGET: usize = 16;

/// Default maximum active presence targets per plane (`4096`).
pub const DEFAULT_MAX_TARGETS: usize = 4096;

/// Default maximum concurrent pending registrations (`512`).
pub const DEFAULT_MAX_PENDING_REGS: usize = 512;

/// Default initial client startup timeout (`10 s`).
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default single registration handshake timeout (`3 s`).
pub const DEFAULT_REG_TIMEOUT: Duration = Duration::from_secs(3);

/// Default periodic server lease/idle sweep interval (`5 s`).
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Default NAT keepalive interval on passive datagram clients (`20 s`).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Default initial exponential retry backoff (`100 ms`).
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// Default maximum exponential retry backoff (`10 s`).
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Default wall-clock freshness window in milliseconds (`±30_000 ms`).
pub const DEFAULT_CLOCK_SKEW_MS: u64 = SETUP_FRESHNESS_WINDOW_MS;

/// Default replay retention window in milliseconds (`61_000 ms`).
pub const DEFAULT_REPLAY_WINDOW_MS: u64 = SETUP_REPLAY_TTL_SECS * 1000;

/// Minimum safety margin above `2 * clock_skew_ms` for replay retention (`1000 ms`).
pub const MIN_REPLAY_SAFETY_MARGIN_MS: u64 = 1000;

/// Default bounded RX queue capacity for multiplexed datagram links (`64`).
pub const DEFAULT_MUX_QUEUE_CAP: usize = 64;

/// Default named transit prefix published on the relay host's `ScopeInstance`.
pub const DEFAULT_TRANSIT_PREFIX: &str = "relay/";

/// Startup synchronization behavior for passive relay clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayStartup {
    /// Start immediately in the background; reconnect with exponential backoff if the relay is unreachable.
    #[default]
    Degraded,
    /// Wait up to `startup_timeout` for initial registration (or probe) to succeed before returning.
    Strict,
}

/// Passive datagram relay forwarding framing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayDgMode {
    /// Shared-socket / multi-binding `5 B` `RELAY_DG_FORWARD (0x0A | binding_id:4B)` envelope.
    #[default]
    Multiplexed,
    /// Opt-in `0 B` direct forwarding over a dedicated unshared `DatagramLink`.
    DirectZeroOverhead,
}

impl RelayDgMode {
    /// Returns the per-packet framing overhead in bytes for this datagram mode (`5` or `0`).
    #[must_use]
    pub const fn overhead_bytes(self) -> u16 {
        match self {
            Self::Multiplexed => 5,
            Self::DirectZeroOverhead => 0,
        }
    }
}

/// Server policy when an authenticated `RELAY_DG_BIND (0x09)` arrives from a new source endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatRebindPolicy {
    /// Atomically migrate the binding and return route without disrupting active Core circuits.
    #[default]
    MigrateBinding,
    /// Close the stale binding and immediately invoke `TransitRevoker::revoke_target`.
    RevokeCircuit,
}

/// Configuration for [`crate::RelayServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerConfig {
    /// Maximum registered presence targets per plane (default: `4096`).
    pub max_targets: usize,
    /// Maximum idle standby streams per target (default: `16`).
    pub max_standby_per_target: usize,
    /// Maximum concurrent in-flight registrations (default: `512`).
    pub max_pending_regs: usize,
    /// Maximum lease TTL granted by the relay server (default: `3600 s`).
    pub max_lease_ttl: Duration,
    /// Timeout applied to registration read/write and `Authorizer` calls (default: `3 s`).
    pub reg_timeout: Duration,
    /// Wall-clock freshness window around `WallClock::unix_millis()` (default: `30_000 ms`).
    pub clock_skew_ms: u64,
    /// Ephemeral replay-filter retention window (default: `61_000 ms`).
    pub replay_window_ms: u64,
    /// Interval for rotating the stateless flood-cookie secret (default: `120 s`).
    pub cookie_rotation_interval: Duration,
    /// Interval for sweeping expired registrations and idle standby slots (default: `5 s`).
    pub sweep_interval: Duration,
    /// Bounded RX queue capacity on each `RelayMuxLink` (default: `64`).
    pub mux_queue_cap: usize,
    /// Datagram forwarding mode (`Multiplexed` 5 B vs `DirectZeroOverhead` 0 B).
    pub dg_mode: RelayDgMode,
    /// Action taken on authenticated NAT rebind (`MigrateBinding` vs `RevokeCircuit`).
    pub nat_rebind_policy: NatRebindPolicy,
    /// Named transit prefix exposed to Core (default: `"relay/"`).
    pub transit_prefix: String,
    /// When `true`, registered target suffix MUST match the registering peer's `PublicKey::scope_kid()` hex.
    pub require_scope_kid_target: bool,
    /// Optional override forcing flood-cookie challenges (`Some(true)` = always challenge, `Some(false)` = never).
    pub under_load_override: Option<bool>,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_targets: DEFAULT_MAX_TARGETS,
            max_standby_per_target: DEFAULT_MAX_STANDBY_PER_TARGET,
            max_pending_regs: DEFAULT_MAX_PENDING_REGS,
            max_lease_ttl: DEFAULT_MAX_LEASE_TTL,
            reg_timeout: DEFAULT_REG_TIMEOUT,
            clock_skew_ms: DEFAULT_CLOCK_SKEW_MS,
            replay_window_ms: DEFAULT_REPLAY_WINDOW_MS,
            cookie_rotation_interval: COOKIE_ROTATION_INTERVAL,
            sweep_interval: DEFAULT_SWEEP_INTERVAL,
            mux_queue_cap: DEFAULT_MUX_QUEUE_CAP,
            dg_mode: RelayDgMode::Multiplexed,
            nat_rebind_policy: NatRebindPolicy::MigrateBinding,
            transit_prefix: DEFAULT_TRANSIT_PREFIX.to_owned(),
            require_scope_kid_target: false,
            under_load_override: None,
        }
    }
}

impl RelayServerConfig {
    /// Sets [`Self::max_targets`].
    #[must_use]
    pub const fn with_max_targets(mut self, max_targets: usize) -> Self {
        self.max_targets = max_targets;
        self
    }

    /// Sets [`Self::max_standby_per_target`].
    #[must_use]
    pub const fn with_max_standby_per_target(mut self, max_standby: usize) -> Self {
        self.max_standby_per_target = max_standby;
        self
    }

    /// Sets [`Self::max_pending_regs`].
    #[must_use]
    pub const fn with_max_pending_regs(mut self, max_pending: usize) -> Self {
        self.max_pending_regs = max_pending;
        self
    }

    /// Sets [`Self::max_lease_ttl`].
    #[must_use]
    pub const fn with_max_lease_ttl(mut self, ttl: Duration) -> Self {
        self.max_lease_ttl = ttl;
        self
    }

    /// Sets [`Self::reg_timeout`].
    #[must_use]
    pub const fn with_reg_timeout(mut self, timeout: Duration) -> Self {
        self.reg_timeout = timeout;
        self
    }

    /// Sets [`Self::dg_mode`].
    #[must_use]
    pub const fn with_dg_mode(mut self, mode: RelayDgMode) -> Self {
        self.dg_mode = mode;
        self
    }

    /// Sets [`Self::nat_rebind_policy`].
    #[must_use]
    pub const fn with_nat_rebind_policy(mut self, policy: NatRebindPolicy) -> Self {
        self.nat_rebind_policy = policy;
        self
    }

    /// Sets [`Self::transit_prefix`].
    #[must_use]
    pub fn with_transit_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.transit_prefix = prefix.into();
        self
    }

    /// Sets [`Self::require_scope_kid_target`].
    #[must_use]
    pub const fn with_require_scope_kid_target(mut self, require: bool) -> Self {
        self.require_scope_kid_target = require;
        self
    }

    /// Sets [`Self::under_load_override`].
    #[must_use]
    pub const fn with_under_load_override(mut self, override_load: Option<bool>) -> Self {
        self.under_load_override = override_load;
        self
    }

    /// Validates configuration invariants and returns a clamped copy.
    pub fn validated(mut self) -> Result<Self, RelayError> {
        if self.max_targets == 0 {
            return Err(RelayError::InvalidConfig("max_targets must be >= 1"));
        }
        if self.max_standby_per_target == 0 {
            return Err(RelayError::InvalidConfig(
                "max_standby_per_target must be >= 1",
            ));
        }
        if self.max_pending_regs == 0 {
            return Err(RelayError::InvalidConfig("max_pending_regs must be >= 1"));
        }
        if self.mux_queue_cap == 0 {
            return Err(RelayError::InvalidConfig("mux_queue_cap must be >= 1"));
        }
        if self.transit_prefix.is_empty() || self.transit_prefix.len() > 128 {
            return Err(RelayError::InvalidConfig(
                "transit_prefix must be 1..=128 bytes",
            ));
        }
        let min_replay = self
            .clock_skew_ms
            .saturating_mul(2)
            .saturating_add(MIN_REPLAY_SAFETY_MARGIN_MS);
        if self.replay_window_ms < min_replay {
            return Err(RelayError::InvalidConfig(
                "replay_window_ms must be >= 2 * clock_skew_ms + 1000 ms",
            ));
        }
        self.max_lease_ttl = self
            .max_lease_ttl
            .clamp(MIN_MAX_LEASE_TTL, MAX_WIRE_LEASE_TTL);
        self.reg_timeout = self
            .reg_timeout
            .clamp(Duration::from_millis(10), MAX_AUTH_TIMEOUT);
        if self.cookie_rotation_interval < COOKIE_ROTATION_MIN {
            self.cookie_rotation_interval = COOKIE_ROTATION_MIN;
        }
        if self.sweep_interval < Duration::from_millis(50) {
            self.sweep_interval = Duration::from_millis(50);
        }
        Ok(self)
    }
}

/// Lock-free client-side passive relay link telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayLinkStats {
    /// Outbound/inbound datagrams dropped due to full bounded queues.
    pub queue_drops: u64,
    /// Total registration attempts initiated.
    pub reg_attempts: u64,
    /// Total registrations accepted by the relay server.
    pub reg_successes: u64,
    /// Total registration or activation verification failures.
    pub reg_failures: u64,
    /// Current number of active idle standby streams checked into the relay.
    pub active_standby_streams: usize,
    /// Whether the passive presence currently holds an active registration.
    pub registered: bool,
}

/// Lock-free server-side passive relay telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayServiceStats {
    /// Distinct stream target names with at least one standby slot or active reservation.
    pub active_stream_targets: usize,
    /// Total idle standby streams currently pooled across all targets.
    pub active_standby_streams: usize,
    /// Distinct datagram target names currently bound.
    pub active_datagram_targets: usize,
    /// Total stream registrations accepted.
    pub stream_regs_accepted_total: u64,
    /// Total stream registrations rejected.
    pub stream_regs_rejected_total: u64,
    /// Total datagram registrations accepted.
    pub datagram_regs_accepted_total: u64,
    /// Total datagram registrations rejected.
    pub datagram_regs_rejected_total: u64,
    /// Total stateless `RELAY_CHALLENGE` cookies emitted.
    pub cookie_challenges_total: u64,
    /// Total datagram registrations dropped for missing/invalid `mac2` under load.
    pub cookie_drops_total: u64,
    /// Total standby streams activated via `RELAY_STREAM_ACTIVATE`.
    pub stream_wakes_total: u64,
    /// Total `TransitRevoker::revoke_target` notifications issued.
    pub target_revocations_total: u64,
    /// Total authenticated NAT-rebind updates processed via `RELAY_DG_BIND`.
    pub nat_rebinds_total: u64,
    /// Total packets dropped due to full `RelayMuxLink` queues.
    pub mux_queue_drops_total: u64,
    /// Total registration/deregistration attempts rejected due to PoP ownership conflict.
    pub ownership_conflicts_total: u64,
    /// Total malformed or unmatched packets dropped on relay handlers.
    pub non_core_drops_total: u64,
}
