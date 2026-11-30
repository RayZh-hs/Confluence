//! Runtime-agnostic Seam 2 DNS resolution wrapper (`HostResolver`, `DnsResolvingPathSource`).
//!
//! Resolves symbolic `hostname:port` first-hop locators strictly on the Originator via an
//! injected `R: HostResolver` (with optional SSRF IP policy filters and `Clock`-driven TTL caching),
//! keeping `confluence-std-routing` 100% executor-free across all Cargo features.

use core::fmt;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::Arc;

use confluence_core::path::{ExplicitPath, PathOutcome, PathSource};
use confluence_core::runtime::{BoxFuture, Clock, MonotonicTime};
use confluence_core::{CoreError, Plane, PublicKey};
use parking_lot::Mutex;

/// Default DNS cache TTL in [`DnsResolvingPathSource`] (`60 s`).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default maximum cached hostname entries in [`DnsResolvingPathSource`].
pub const DEFAULT_MAX_DNS_CACHE_ENTRIES: usize = 4_096;

/// Executor-agnostic asynchronous host resolver injected into [`DnsResolvingPathSource`].
pub trait HostResolver: Send + Sync + 'static {
    /// Resolves `(host, port)` into one or more literal [`SocketAddr`]s.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>>;
}

impl<R: HostResolver + ?Sized> HostResolver for Arc<R> {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
        (**self).resolve(host, port)
    }
}

impl HostResolver for Box<dyn HostResolver> {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
        (**self).resolve(host, port)
    }
}

/// Optional SSRF IP-range policy filter applied to resolved first-hop addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct DnsPolicy {
    /// Whether loopback addresses (`127.0.0.0/8`, `::1`) are permitted.
    pub allow_loopback: bool,
    /// Whether RFC1918 / RFC4193 private addresses (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`)
    /// are permitted.
    pub allow_private: bool,
    /// Whether link-local addresses (`169.254/16`, `fe80::/10`) are permitted.
    pub allow_link_local: bool,
    /// Whether unspecified addresses (`0.0.0.0`, `::`) are permitted.
    pub allow_unspecified: bool,
    /// Whether multicast addresses are permitted.
    pub allow_multicast: bool,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            allow_loopback: true,
            allow_private: true,
            allow_link_local: true,
            allow_unspecified: false,
            allow_multicast: false,
        }
    }
}

impl DnsPolicy {
    /// Strict public-internet-only policy rejecting loopback, private, link-local, unspecified,
    /// and multicast IP addresses (including IPv4-mapped IPv6 equivalents).
    #[must_use]
    pub const fn public_only() -> Self {
        Self {
            allow_loopback: false,
            allow_private: false,
            allow_link_local: false,
            allow_unspecified: false,
            allow_multicast: false,
        }
    }

    /// Returns `true` if `addr` is permitted under this policy.
    #[must_use]
    pub fn is_allowed(&self, addr: SocketAddr) -> bool {
        let ip = match addr.ip() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
        };

        if !self.allow_unspecified && ip.is_unspecified() {
            return false;
        }
        if !self.allow_multicast && ip.is_multicast() {
            return false;
        }
        if !self.allow_loopback && ip.is_loopback() {
            return false;
        }

        match ip {
            IpAddr::V4(v4) => {
                if !self.allow_private && v4.is_private() {
                    return false;
                }
                if !self.allow_link_local && v4.is_link_local() {
                    return false;
                }
            }
            IpAddr::V6(v6) => {
                if !self.allow_private && v6.is_unique_local() {
                    return false;
                }
                if !self.allow_link_local && v6.is_unicast_link_local() {
                    return false;
                }
            }
        }
        true
    }
}

struct CachedDnsEntry {
    addrs: Vec<SocketAddr>,
    expires_at: MonotonicTime,
}

/// Seam 2 [`PathSource`] decorator resolving non-literal `host:port` first-hop locators into
/// literal `SocketAddr` bytes via an injected [`HostResolver`].
///
/// - Explicitly overrides [`PathSource::resolve_path_with_min_mtu`] so `min_mtu` is preserved
///   end-to-end.
/// - Passes literal `SocketAddr` locators straight through without invoking `resolver` (still
///   enforcing [`DnsPolicy`]).
/// - Caches resolved addresses on injected `Clock` with zero locks held across `.await` points
///   for full cancellation safety under `scope.setup_timeout()`.
pub struct DnsResolvingPathSource<P, R> {
    inner: P,
    resolver: R,
    clock: Arc<dyn Clock>,
    cache_ttl: Duration,
    max_cache_entries: usize,
    policy: DnsPolicy,
    cache: Mutex<HashMap<(String, u16), CachedDnsEntry>>,
}

impl<P, R> DnsResolvingPathSource<P, R>
where
    P: PathSource,
    R: HostResolver,
{
    /// Creates a `DnsResolvingPathSource` wrapping `inner` with `resolver` and `clock`.
    #[must_use]
    pub fn new(inner: P, resolver: R, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner,
            resolver,
            clock,
            cache_ttl: DEFAULT_DNS_CACHE_TTL,
            max_cache_entries: DEFAULT_MAX_DNS_CACHE_ENTRIES,
            policy: DnsPolicy::default(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Configures the monotonic TTL cache duration (`Duration::ZERO` disables caching).
    #[must_use]
    pub const fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Configures the upper bound on cached hostname entries.
    #[must_use]
    pub fn with_max_cache_entries(mut self, max_entries: usize) -> Self {
        self.max_cache_entries = max_entries.max(1);
        self
    }

    /// Configures the [`DnsPolicy`] SSRF filter applied to literal and resolved addresses.
    #[must_use]
    pub const fn with_policy(mut self, policy: DnsPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Clears all cached DNS resolutions.
    pub fn clear_cache(&self) {
        self.cache.lock().clear();
    }

    /// Returns a reference to the wrapped inner [`PathSource`].
    #[must_use]
    pub const fn inner(&self) -> &P {
        &self.inner
    }

    /// Returns a reference to the injected [`HostResolver`].
    #[must_use]
    pub const fn resolver(&self) -> &R {
        &self.resolver
    }

    async fn resolve_path_locator(
        &self,
        mut path: ExplicitPath,
    ) -> Result<ExplicitPath, CoreError> {
        let raw =
            core::str::from_utf8(&path.first_locator).map_err(|_| CoreError::InvalidParameter)?;

        // Fast path: already a literal `SocketAddr`.
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if !self.policy.is_allowed(addr) {
                return Err(CoreError::TargetUnreachable);
            }
            return Ok(path);
        }

        let (host, port) = parse_host_port(raw)?;

        // Check TTL cache synchronously without holding any mutex across `.await`.
        if !self.cache_ttl.is_zero() {
            let now = self.clock.now();
            let cache_key = (host.to_owned(), port);
            let cached = {
                let mut map = self.cache.lock();
                if let Some(entry) = map.get(&cache_key) {
                    if entry.expires_at > now {
                        entry
                            .addrs
                            .iter()
                            .copied()
                            .find(|addr| self.policy.is_allowed(*addr))
                    } else {
                        map.remove(&cache_key);
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(addr) = cached {
                path.first_locator = addr.to_string().into_bytes();
                return Ok(path);
            }
        }

        // Cache miss: resolve asynchronously via `R: HostResolver`.
        let resolved = self.resolver.resolve(host, port).await?;
        let filtered: Vec<SocketAddr> = resolved
            .into_iter()
            .map(|mut addr| {
                if addr.port() == 0 {
                    addr.set_port(port);
                }
                addr
            })
            .filter(|addr| self.policy.is_allowed(*addr))
            .collect();

        let Some(chosen) = filtered.first().copied() else {
            return Err(CoreError::TargetUnreachable);
        };

        if !self.cache_ttl.is_zero() {
            let now = self.clock.now();
            let expires_at = now.saturating_add(self.cache_ttl);
            let mut map = self.cache.lock();
            if map.len() >= self.max_cache_entries {
                map.retain(|_, v| v.expires_at > now);
                if map.len() >= self.max_cache_entries {
                    if let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, v)| v.expires_at)
                        .map(|(k, _)| k.clone())
                    {
                        map.remove(&oldest);
                    }
                }
            }
            map.insert(
                (host.to_owned(), port),
                CachedDnsEntry {
                    addrs: filtered,
                    expires_at,
                },
            );
        }

        path.first_locator = chosen.to_string().into_bytes();
        Ok(path)
    }

    async fn resolve_with_feedback(&self, path: ExplicitPath) -> Result<ExplicitPath, CoreError> {
        let path_id = path.id;
        let mut guard = PendingPathGuard::new(&self.inner, path_id);
        let res = self.resolve_path_locator(path).await;
        guard.disarm();
        if let Err(ref err) = res {
            self.inner
                .report_outcome(path_id, PathOutcome::Failed(err.clone()));
        }
        res
    }
}

/// RAII cancellation guard ensuring an inner `path_id` is never leaked if a DNS resolution future
/// is dropped mid-await (e.g. under `scope.setup_timeout()`).
struct PendingPathGuard<'a, P: PathSource> {
    inner: &'a P,
    path_id: Option<u64>,
}

impl<'a, P: PathSource> PendingPathGuard<'a, P> {
    const fn new(inner: &'a P, path_id: u64) -> Self {
        Self {
            inner,
            path_id: Some(path_id),
        }
    }

    const fn disarm(&mut self) {
        self.path_id = None;
    }
}

impl<P: PathSource> Drop for PendingPathGuard<'_, P> {
    fn drop(&mut self) {
        if let Some(id) = self.path_id.take() {
            self.inner.report_outcome(id, PathOutcome::Closed);
        }
    }
}

fn parse_host_port(input: &str) -> Result<(&str, u16), CoreError> {
    if input.is_empty() || input.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CoreError::InvalidParameter);
    }
    let (host_part, port_part) = input.rsplit_once(':').ok_or(CoreError::InvalidParameter)?;
    let port = port_part
        .parse::<u16>()
        .map_err(|_| CoreError::InvalidParameter)?;
    let host = if let Some(stripped) = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        stripped
    } else if host_part.contains('[') || host_part.contains(']') {
        return Err(CoreError::InvalidParameter);
    } else {
        host_part
    };
    if host.is_empty() {
        return Err(CoreError::InvalidParameter);
    }
    Ok((host, port))
}

impl<P, R> PathSource for DnsResolvingPathSource<P, R>
where
    P: PathSource,
    R: HostResolver,
{
    fn resolve_path<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async move {
            let path = self.inner.resolve_path(peer, endpoint, plane).await?;
            self.resolve_with_feedback(path).await
        })
    }

    fn resolve_path_with_min_mtu<'a>(
        &'a self,
        peer: PublicKey,
        endpoint: &'a str,
        plane: Plane,
        min_mtu: u16,
    ) -> BoxFuture<'a, Result<ExplicitPath, CoreError>> {
        Box::pin(async move {
            let path = self
                .inner
                .resolve_path_with_min_mtu(peer, endpoint, plane, min_mtu)
                .await?;
            self.resolve_with_feedback(path).await
        })
    }

    fn report_outcome(&self, path_id: u64, outcome: PathOutcome) {
        self.inner.report_outcome(path_id, outcome);
    }
}

impl<P: fmt::Debug, R: fmt::Debug> fmt::Debug for DnsResolvingPathSource<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsResolvingPathSource")
            .field("inner", &self.inner)
            .field("resolver", &self.resolver)
            .field("cache_ttl", &self.cache_ttl)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
