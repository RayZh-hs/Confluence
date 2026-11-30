//! Padding policies and configuration types (`PadderConfig`, `PadderMode`, `TlsDetectConfig`).

use confluence_core::CoreError;

/// Default number of opening writes probed for a TLS Handshake record header (`1`).
pub const DEFAULT_PROBE_WRITES: usize = 1;

/// Default minimum randomized target size (data + padding) for initial TLS handshake writes (`900 B`).
pub const DEFAULT_HANDSHAKE_TARGET_MIN: usize = 900;

/// Default maximum randomized target size (data + padding) for initial TLS handshake writes (`1400 B`).
pub const DEFAULT_HANDSHAKE_TARGET_MAX: usize = 1400;

/// Default minimum additive padding bytes per padded write (`64 B`).
pub const DEFAULT_MIN_PAD: usize = 64;

/// Default maximum padding bytes per padded write (`1200 B`).
pub const DEFAULT_MAX_PAD: usize = 1200;

/// Default threshold above which TLS handshake bursts are split into randomized chunks (`1400 B`).
pub const DEFAULT_HANDSHAKE_SPLIT_THRESHOLD: usize = 1400;

/// Default minimum randomized chunk size when splitting large TLS handshake bursts (`400 B`).
pub const DEFAULT_HANDSHAKE_CHUNK_MIN: usize = 400;

/// Default maximum randomized chunk size when splitting large TLS handshake bursts (`1100 B`).
pub const DEFAULT_HANDSHAKE_CHUNK_MAX: usize = 1100;

/// Default number of post-handshake `ApplicationData` (`0x17`) writes to pad before
/// switching permanently to 0-byte raw passthrough (`3`).
pub const DEFAULT_POST_HANDSHAKE_APP_WRITES: usize = 3;

/// Default hard cap on total padded writes per stream direction across handshake,
/// `ChangeCipherSpec`, and post-handshake `ApplicationData` combined (`8`).
pub const DEFAULT_MAX_PADDED_WRITES: usize = 8;

/// Default unconditional write count for [`PadderMode::FirstN`] (`8`).
pub const DEFAULT_FIRST_N_WRITES: usize = 8;

/// Default minimum padding for [`PadderMode::FirstN`] (`64 B`).
pub const DEFAULT_FIRST_N_MIN_PAD: usize = 64;

/// Default maximum padding for [`PadderMode::FirstN`] (`256 B`).
pub const DEFAULT_FIRST_N_MAX_PAD: usize = 256;

/// Configuration for TLS-aware detection, handshake padding, burst chunk-splitting,
/// and steady-state passthrough transition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default))]
pub struct TlsDetectConfig {
    /// Number of opening writes to inspect for a TLS Handshake header
    /// (`0x16 0x03 0x00..=0x04`) before switching to 0-byte passthrough.
    ///
    /// Default is `1` (direct TLS). Use `3` or `4` for STARTTLS protocols
    /// (SMTP, IMAP, PostgreSQL, XMPP).
    pub probe_writes: usize,

    /// Lower bound (inclusive) of the randomized target total size (`data + pad`) for
    /// TLS ClientHello / Handshake writes. Default: `900`.
    pub handshake_target_min: usize,

    /// Upper bound (inclusive) of the randomized target total size (`data + pad`) for
    /// TLS ClientHello / Handshake writes. Default: `1400`.
    pub handshake_target_max: usize,

    /// Minimum additive padding bytes applied to each padded write (subject to `max_pad`
    /// and the sink's single-write atomicity ceiling). Default: `64`.
    pub min_pad: usize,

    /// Maximum padding bytes applied to any single padded write (subject to the sink's
    /// single-write atomicity ceiling). Default: `1200`.
    pub max_pad: usize,

    /// Payload size threshold above which an active TLS handshake / early burst write
    /// (such as a `3–4 KB` ServerHello + Certificate) is split into randomized chunks
    /// so handshake size signatures are flattened. Default: `1400`.
    pub handshake_split_threshold: usize,

    /// Minimum randomized chunk size (bytes) when splitting writes exceeding
    /// [`Self::handshake_split_threshold`]. Default: `400`.
    pub handshake_chunk_min: usize,

    /// Maximum randomized chunk size (bytes) when splitting writes exceeding
    /// [`Self::handshake_split_threshold`]. Default: `1100`.
    pub handshake_chunk_max: usize,

    /// Number of post-handshake `ApplicationData` (`0x17`) writes padded before
    /// switching permanently to 0-byte passthrough. Default: `3`.
    pub post_handshake_app_writes: usize,

    /// Hard safety ceiling on the total number of padded writes emitted on one stream
    /// direction before switching permanently to 0-byte passthrough. Default: `8`.
    pub max_padded_writes: usize,
}

impl Default for TlsDetectConfig {
    fn default() -> Self {
        Self {
            probe_writes: DEFAULT_PROBE_WRITES,
            handshake_target_min: DEFAULT_HANDSHAKE_TARGET_MIN,
            handshake_target_max: DEFAULT_HANDSHAKE_TARGET_MAX,
            min_pad: DEFAULT_MIN_PAD,
            max_pad: DEFAULT_MAX_PAD,
            handshake_split_threshold: DEFAULT_HANDSHAKE_SPLIT_THRESHOLD,
            handshake_chunk_min: DEFAULT_HANDSHAKE_CHUNK_MIN,
            handshake_chunk_max: DEFAULT_HANDSHAKE_CHUNK_MAX,
            post_handshake_app_writes: DEFAULT_POST_HANDSHAKE_APP_WRITES,
            max_padded_writes: DEFAULT_MAX_PADDED_WRITES,
        }
    }
}

impl TlsDetectConfig {
    /// Creates a `TlsDetectConfig` configured for STARTTLS protocols that exchange
    /// plaintext greetings before upgrading to TLS.
    #[must_use]
    pub fn starttls(probe_writes: usize) -> Self {
        Self {
            probe_writes: probe_writes.max(1),
            ..Self::default()
        }
    }

    /// Validates all configuration bounds, returning [`CoreError::InvalidParameter`] if
    /// any invariant is violated.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.probe_writes == 0 {
            return Err(CoreError::InvalidParameter);
        }
        if self.min_pad > self.max_pad {
            return Err(CoreError::InvalidParameter);
        }
        if self.handshake_target_min > self.handshake_target_max {
            return Err(CoreError::InvalidParameter);
        }
        if self.handshake_chunk_min == 0 || self.handshake_chunk_min > self.handshake_chunk_max {
            return Err(CoreError::InvalidParameter);
        }
        if self.handshake_split_threshold == 0 {
            return Err(CoreError::InvalidParameter);
        }
        if self.max_padded_writes == 0 {
            return Err(CoreError::InvalidParameter);
        }
        Ok(())
    }

    /// Returns a panic-free sanitized copy with inverted ranges normalized.
    #[must_use]
    pub(crate) fn sanitized(&self) -> Self {
        let min_pad = self.min_pad.min(self.max_pad);
        let max_pad = self.max_pad.max(min_pad);
        let handshake_target_min = self.handshake_target_min.min(self.handshake_target_max);
        let handshake_target_max = self.handshake_target_max.max(handshake_target_min);
        let handshake_chunk_min = self.handshake_chunk_min.max(1);
        let handshake_chunk_max = self.handshake_chunk_max.max(handshake_chunk_min);
        Self {
            probe_writes: self.probe_writes.max(1),
            handshake_target_min,
            handshake_target_max,
            min_pad,
            max_pad,
            handshake_split_threshold: self.handshake_split_threshold.max(1),
            handshake_chunk_min,
            handshake_chunk_max,
            post_handshake_app_writes: self.post_handshake_app_writes,
            max_padded_writes: self.max_padded_writes,
        }
    }
}

/// Padding strategy applied to outgoing writes on a stream direction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PadderMode {
    /// Inspects opening application bytes for TLS (`0x16 0x03 0x00..=0x04`), pads and
    /// flattens the TLS handshake plus early `ApplicationData` writes, and then drops
    /// permanently to 0-byte raw passthrough (and immediately to 0-byte passthrough on
    /// non-TLS streams).
    TlsDetect(TlsDetectConfig),

    /// Unconditionally pads the first `writes` writes regardless of payload bytes with
    /// uniform random padding in `min_pad..=max_pad`, then switches permanently to
    /// 0-byte raw passthrough.
    FirstN {
        /// Number of opening writes to pad (default `8`).
        writes: usize,
        /// Minimum padding bytes per write.
        min_pad: usize,
        /// Maximum padding bytes per write.
        max_pad: usize,
    },

    /// Disables padding completely (immediate 0-byte passthrough).
    Disabled,
}

impl Default for PadderMode {
    fn default() -> Self {
        Self::TlsDetect(TlsDetectConfig::default())
    }
}

impl PadderMode {
    /// Constructs a [`Self::FirstN`] mode with default bounds (`8` writes, `64..=256 B`).
    #[must_use]
    pub const fn first_n_default() -> Self {
        Self::FirstN {
            writes: DEFAULT_FIRST_N_WRITES,
            min_pad: DEFAULT_FIRST_N_MIN_PAD,
            max_pad: DEFAULT_FIRST_N_MAX_PAD,
        }
    }

    /// Validates this padding mode, returning [`CoreError::InvalidParameter`] on invalid bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::TlsDetect(cfg) => cfg.validate(),
            Self::FirstN {
                min_pad, max_pad, ..
            } => {
                if min_pad > max_pad {
                    Err(CoreError::InvalidParameter)
                } else {
                    Ok(())
                }
            }
            Self::Disabled => Ok(()),
        }
    }

    /// Returns a panic-free sanitized copy of this mode.
    #[must_use]
    pub(crate) fn sanitized(&self) -> Self {
        match self {
            Self::TlsDetect(cfg) => Self::TlsDetect(cfg.sanitized()),
            Self::FirstN {
                writes,
                min_pad,
                max_pad,
            } => {
                let lo = (*min_pad).min(*max_pad);
                let hi = (*max_pad).max(lo);
                Self::FirstN {
                    writes: *writes,
                    min_pad: lo,
                    max_pad: hi,
                }
            }
            Self::Disabled => Self::Disabled,
        }
    }
}

/// Top-level configuration for [`crate::TlsPaddedStream`], [`crate::FramedTlsPadder`],
/// and [`crate::TlsPaddedEndpoint`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default))]
pub struct PadderConfig {
    /// Active padding strategy.
    pub mode: PadderMode,
}

impl PadderConfig {
    /// Creates a configuration with the given [`PadderMode`].
    #[must_use]
    pub const fn new(mode: PadderMode) -> Self {
        Self { mode }
    }

    /// Creates a [`PadderMode::TlsDetect`] configuration with default TLS parameters.
    #[must_use]
    pub fn tls_detect() -> Self {
        Self {
            mode: PadderMode::TlsDetect(TlsDetectConfig::default()),
        }
    }

    /// Creates a [`PadderMode::TlsDetect`] configuration tuned for STARTTLS protocols.
    #[must_use]
    pub fn starttls(probe_writes: usize) -> Self {
        Self {
            mode: PadderMode::TlsDetect(TlsDetectConfig::starttls(probe_writes)),
        }
    }

    /// Creates a [`PadderMode::FirstN`] configuration.
    #[must_use]
    pub const fn first_n(writes: usize, min_pad: usize, max_pad: usize) -> Self {
        Self {
            mode: PadderMode::FirstN {
                writes,
                min_pad,
                max_pad,
            },
        }
    }

    /// Creates a [`PadderMode::Disabled`] configuration.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            mode: PadderMode::Disabled,
        }
    }

    /// Validates this configuration.
    pub fn validate(&self) -> Result<(), CoreError> {
        self.mode.validate()
    }
}

/// Per-stream-direction telemetry snapshot reported by the padder engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PadderStats {
    /// Whether TLS (`0x16 0x03 0x00..=0x04`) was detected on this stream direction.
    pub tls_detected: bool,
    /// Whether this stream direction has permanently entered 0-byte raw passthrough.
    pub passthrough: bool,
    /// Number of writes emitted with non-zero padding (`pad_len > 0`).
    pub padded_writes: usize,
    /// Number of opening writes inspected that did not match a TLS Handshake header.
    pub non_tls_probes: usize,
    /// Total application payload bytes written through this padder.
    pub app_bytes: u64,
    /// Total padding bytes emitted through this padder.
    pub pad_bytes: u64,
    /// Number of times a large handshake burst was split into smaller randomized chunks.
    pub burst_splits: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configs_validate_cleanly() {
        assert!(PadderConfig::default().validate().is_ok());
        assert!(PadderConfig::starttls(4).validate().is_ok());
        assert!(PadderConfig::first_n(8, 64, 256).validate().is_ok());
        assert!(PadderConfig::first_n(0, 0, 0).validate().is_ok());
        assert!(PadderConfig::disabled().validate().is_ok());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let cfg = TlsDetectConfig {
            probe_writes: 0,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            min_pad: 500,
            max_pad: 100,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            handshake_target_min: 1500,
            handshake_target_max: 900,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            handshake_chunk_min: 0,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            handshake_chunk_min: 1200,
            handshake_chunk_max: 400,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            handshake_split_threshold: 0,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        let cfg = TlsDetectConfig {
            max_padded_writes: 0,
            ..TlsDetectConfig::default()
        };
        assert_eq!(cfg.validate(), Err(CoreError::InvalidParameter));

        assert_eq!(
            PadderConfig::first_n(4, 200, 100).validate(),
            Err(CoreError::InvalidParameter)
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_round_trip_and_partial_defaults() {
        let cfg = PadderConfig::starttls(4);
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: PadderConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, decoded);

        let partial: TlsDetectConfig = serde_json::from_str(r#"{"probe_writes": 3}"#).unwrap();
        assert_eq!(partial.probe_writes, 3);
        assert_eq!(partial.handshake_target_min, DEFAULT_HANDSHAKE_TARGET_MIN);
        assert_eq!(partial.max_padded_writes, DEFAULT_MAX_PADDED_WRITES);
    }
}
