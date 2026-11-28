//! Strict literal [`SocketAddr`] carrier locators and opt-in DNS resolution.
//!
//! Base transport carriers in `confluence-std-net` (`TcpCarrier`, `UdpSocketMux`) strictly parse
//! literal UTF-8 IPv4/IPv6 `ip:port` locators via [`parse_socket_addr_locator`] and **never**
//! perform implicit DNS lookups. This prevents hidden DNS blocking and defends against SSRF or
//! internal-DNS exfiltration even when a base carrier is mounted inside Core's `DynamicTransit`.
//!
//! Every parsed or formatted address is canonicalized through
//! [`confluence_std_util::tag::canonicalize_addr`], collapsing IPv4-mapped IPv6 addresses
//! (`[::ffff:a.b.c.d]:port`) to canonical IPv4 (`a.b.c.d:port`).
//!
//! Applications that explicitly want symbolic `host:port` resolution on the Originator may opt
//! into the `dns` Cargo feature and call [`dns::resolve_host_port`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use confluence_core::CoreError;
use confluence_std_util::tag::canonicalize_addr;

/// Parses a strict literal UTF-8 [`SocketAddr`] from opaque carrier locator bytes and
/// canonicalizes IPv4-mapped IPv6 addresses to IPv4.
///
/// Accepts strictly literal IPv4 (`"192.0.2.10:9000"`) or bracketed IPv6
/// (`"[2001:db8::1]:9000"` / `"[::ffff:192.0.2.10]:9000"`) syntax with zero leading or trailing
/// whitespace.
///
/// # Errors
///
/// Returns [`CoreError::InvalidParameter`] on non-UTF-8 bytes, hostnames (e.g.
/// `"localhost:8080"`), whitespace-padded strings, missing ports, or malformed address syntax.
/// Never performs DNS resolution.
pub fn parse_socket_addr_locator(locator: &[u8]) -> Result<SocketAddr, CoreError> {
    let raw = core::str::from_utf8(locator).map_err(|_| CoreError::InvalidParameter)?;
    let parsed = raw
        .parse::<SocketAddr>()
        .map_err(|_| CoreError::InvalidParameter)?;
    Ok(canonicalize_addr(parsed))
}

/// Formats `addr` into canonical literal UTF-8 carrier locator bytes.
///
/// IPv4-mapped IPv6 addresses (`[::ffff:a.b.c.d]:port`) are canonicalized to IPv4
/// (`a.b.c.d:port`) before formatting so round-trips through [`parse_socket_addr_locator`] are
/// byte-for-byte deterministic.
#[must_use]
pub fn format_socket_addr_locator(addr: SocketAddr) -> Vec<u8> {
    canonicalize_addr(addr).to_string().into_bytes()
}

/// Explicit opt-in async `host:port` DNS resolver (gated behind the `dns` Cargo feature).
///
/// Base carriers never call this module implicitly; callers invoke it explicitly on the
/// Originator side before passing formatted literal [`SocketAddr`] locators to `TcpCarrier` or
/// `UdpSocketMux`.
#[cfg(feature = "dns")]
pub mod dns {
    use core::time::Duration;
    use std::io;
    use std::net::SocketAddr;

    use confluence_core::CoreError;
    use confluence_core::runtime::Clock;
    use confluence_std_util::tag::canonicalize_addr;
    use confluence_std_util::time::with_clock_timeout;

    use super::format_socket_addr_locator;

    fn validate_host_port(host_port: &str) -> Result<(), CoreError> {
        if host_port.is_empty() || host_port.trim() != host_port {
            return Err(CoreError::InvalidParameter);
        }
        // Require a `host:port` separator with a valid numeric u16 port.
        let (host, port_str) = host_port
            .rsplit_once(':')
            .ok_or(CoreError::InvalidParameter)?;
        if host.is_empty() || port_str.is_empty() {
            return Err(CoreError::InvalidParameter);
        }
        if port_str.parse::<u16>().is_err() {
            return Err(CoreError::InvalidParameter);
        }
        // If host contains an unbracketed colon, reject malformed IPv6 syntax early.
        if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
            return Err(CoreError::InvalidParameter);
        }
        Ok(())
    }

    fn map_dns_error(err: &io::Error) -> CoreError {
        match err.kind() {
            io::ErrorKind::InvalidInput => CoreError::InvalidParameter,
            io::ErrorKind::TimedOut => CoreError::Timeout,
            io::ErrorKind::NotFound
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable => CoreError::TargetUnreachable,
            kind => CoreError::CarrierFailure {
                message: format!("dns resolution error: {kind:?}"),
                transient: true,
            },
        }
    }

    /// Resolves a `"host:port"` string asynchronously into canonical deduplicated
    /// [`SocketAddr`] candidates.
    ///
    /// If `host_port` is already a literal [`SocketAddr`], returns it immediately without
    /// querying the OS resolver.
    ///
    /// # Errors
    ///
    /// - [`CoreError::InvalidParameter`] if `host_port` is empty, whitespace-padded, or lacks a
    ///   valid numeric port.
    /// - [`CoreError::TargetUnreachable`] if resolution yields zero addresses or fails lookup.
    /// - [`CoreError::CarrierFailure`] (`transient: true`) on transient OS resolver errors.
    pub async fn resolve_host_port(host_port: &str) -> Result<Vec<SocketAddr>, CoreError> {
        validate_host_port(host_port)?;

        if let Ok(literal) = host_port.parse::<SocketAddr>() {
            return Ok(vec![canonicalize_addr(literal)]);
        }

        let resolved = tokio::net::lookup_host(host_port)
            .await
            .map_err(|err| map_dns_error(&err))?;

        let mut addrs = Vec::new();
        for addr in resolved {
            let canonical = canonicalize_addr(addr);
            if !addrs.contains(&canonical) {
                addrs.push(canonical);
            }
        }

        if addrs.is_empty() {
            return Err(CoreError::TargetUnreachable);
        }

        Ok(addrs)
    }

    /// Resolves `host_port` bounded by `timeout` on Core's injected [`Clock`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Timeout`] if `timeout` elapses on `clock` before resolution finishes,
    /// or propagates any error from [`resolve_host_port`].
    pub async fn resolve_host_port_with_timeout(
        host_port: &str,
        clock: &dyn Clock,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, CoreError> {
        with_clock_timeout(clock, timeout, resolve_host_port(host_port)).await?
    }

    /// Resolves `host_port` and encodes each canonical result as literal locator bytes ready for
    /// `TcpCarrier::dial_stream` or `UdpSocketMux::open_link`.
    pub async fn resolve_host_port_locators(host_port: &str) -> Result<Vec<Vec<u8>>, CoreError> {
        let addrs = resolve_host_port(host_port).await?;
        Ok(addrs.into_iter().map(format_socket_addr_locator).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;

    #[test]
    fn parse_and_format_literal_locators_canonicalize_and_reject_hostnames() {
        let v4: SocketAddr = "192.0.2.10:9000".parse().unwrap();
        assert_eq!(parse_socket_addr_locator(b"192.0.2.10:9000"), Ok(v4));
        assert_eq!(format_socket_addr_locator(v4), b"192.0.2.10:9000");

        // IPv4-mapped IPv6 canonicalizes to IPv4 on both parse and format.
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
            9000,
            0,
            0,
        ));
        assert_eq!(
            parse_socket_addr_locator(b"[::ffff:192.0.2.10]:9000"),
            Ok(v4)
        );
        assert_eq!(format_socket_addr_locator(mapped), b"192.0.2.10:9000");

        // Native IPv6 stays IPv6.
        let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4433, 0, 0));
        assert_eq!(parse_socket_addr_locator(b"[::1]:4433"), Ok(v6));
        assert_eq!(format_socket_addr_locator(v6), b"[::1]:4433");

        // Hostnames, whitespace, missing port, and invalid UTF-8 MUST fail closed (SSRF-safe).
        let invalid: &[&[u8]] = &[
            b"",
            b"localhost:8080",
            b"example.com:443",
            b"127.0.0.1",
            b" 127.0.0.1:8080",
            b"127.0.0.1:8080 ",
            b"127.0.0.1:8080\n",
            b"::1:4433",
            b"127.0.0.1:99999",
            &[0xff, 0xfe, 0x00],
        ];
        for sample in invalid {
            assert_eq!(
                parse_socket_addr_locator(sample),
                Err(CoreError::InvalidParameter),
                "expected InvalidParameter for {sample:?}"
            );
        }

        // Round-trip canonical IPv4 SocketAddrV4.
        let lo4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));
        assert_eq!(
            parse_socket_addr_locator(&format_socket_addr_locator(lo4)),
            Ok(lo4)
        );
    }

    #[cfg(feature = "dns")]
    #[tokio::test]
    async fn opt_in_dns_resolves_literal_and_rejects_malformed() {
        let addrs = dns::resolve_host_port("127.0.0.1:8080").await.unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);

        let mapped = dns::resolve_host_port("[::ffff:127.0.0.1]:8080")
            .await
            .unwrap();
        assert_eq!(
            mapped,
            vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]
        );

        assert_eq!(
            dns::resolve_host_port(" 127.0.0.1:8080").await,
            Err(CoreError::InvalidParameter)
        );
        assert_eq!(
            dns::resolve_host_port("localhost").await,
            Err(CoreError::InvalidParameter)
        );
        assert_eq!(
            dns::resolve_host_port("::1:8080").await,
            Err(CoreError::InvalidParameter)
        );
    }
}
