//! SSRF-safe IP/CIDR egress access control list ([`EgressAcl`]).
//!
//! By default [`EgressAcl::public_internet_only`] blocks loopback, RFC 1918 private networks,
//! CGNAT (`100.64.0.0/10`), link-local, multicast, unspecified, broadcast, documentation,
//! and IPv6 ULA/link-local ranges — matching standard exit-node SSRF protections.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use confluence_std_util::tag::canonicalize_ip;

/// An IPv4 CIDR network block (`network / prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Creates an [`Ipv4Cidr`] from `addr` and `prefix_len` (`0..=32`).
    #[must_use]
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Self {
        let clamped = if prefix_len > 32 { 32 } else { prefix_len };
        let mask = if clamped == 0 {
            0
        } else {
            u32::MAX << (32 - clamped)
        };
        let network = u32::from_be_bytes(addr.octets()) & mask;
        Self {
            network,
            mask,
            prefix_len: clamped,
        }
    }

    /// Returns `true` if `ip` falls inside this CIDR block.
    #[must_use]
    pub const fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    /// Returns the prefix length (`0..=32`).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

/// An IPv6 CIDR network block (`network / prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    /// Creates an [`Ipv6Cidr`] from `addr` and `prefix_len` (`0..=128`).
    #[must_use]
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Self {
        let clamped = if prefix_len > 128 { 128 } else { prefix_len };
        let mask = if clamped == 0 {
            0
        } else {
            u128::MAX << (128 - clamped)
        };
        let network = u128::from_be_bytes(addr.octets()) & mask;
        Self {
            network,
            mask,
            prefix_len: clamped,
        }
    }

    /// Returns `true` if `ip` falls inside this CIDR block.
    #[must_use]
    pub const fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    /// Returns the prefix length (`0..=128`).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

/// Destination IP/port policy evaluated by [`crate::EgressStreamEndpoint`] and
/// [`crate::EgressDatagramEndpoint`] both pre-DNS (for literals) and post-DNS (for every resolved IP).
#[derive(Clone, PartialEq, Eq)]
pub struct EgressAcl {
    block_v4: Vec<Ipv4Cidr>,
    block_v6: Vec<Ipv6Cidr>,
    allow_v4: Vec<Ipv4Cidr>,
    allow_v6: Vec<Ipv6Cidr>,
    block_port_zero: bool,
}

impl Default for EgressAcl {
    fn default() -> Self {
        Self::public_internet_only()
    }
}

impl fmt::Debug for EgressAcl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressAcl")
            .field("block_v4_count", &self.block_v4.len())
            .field("block_v6_count", &self.block_v6.len())
            .field("allow_v4_count", &self.allow_v4.len())
            .field("allow_v6_count", &self.allow_v6.len())
            .field("block_port_zero", &self.block_port_zero)
            .finish()
    }
}

impl EgressAcl {
    /// Creates an ACL that permits public internet destinations and denies all non-global,
    /// loopback, RFC 1918, CGNAT (`100.64.0.0/10`), link-local, multicast, and reserved ranges.
    #[must_use]
    pub fn public_internet_only() -> Self {
        Self {
            block_v4: vec![
                Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8), // 0.0.0.0/8 ("this network")
                Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8), // RFC 1918
                Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10), // RFC 6598 CGNAT
                Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8), // Loopback
                Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16), // Link-local / cloud metadata
                Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12), // RFC 1918
                Ipv4Cidr::new(Ipv4Addr::new(192, 0, 0, 0), 24), // IETF protocol assignments
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16), // RFC 1918
                Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15), // Benchmarking
                Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4), // Multicast
                Ipv4Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4), // Reserved / broadcast
            ],
            block_v6: vec![
                Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 128), // ::/128
                Ipv6Cidr::new(Ipv6Addr::LOCALHOST, 128),   // ::1/128
                Ipv6Cidr::new(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64), // Discard
                Ipv6Cidr::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7), // ULA fc00::/7
                Ipv6Cidr::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // Link-local fe80::/10
                Ipv6Cidr::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),  // Multicast ff00::/8
            ],
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            block_port_zero: true,
        }
    }

    /// Creates a permissive ACL allowing all destinations (except port `0`), intended strictly
    /// for loopback integration testing.
    #[must_use]
    pub fn allow_all_for_testing() -> Self {
        Self {
            block_v4: Vec::new(),
            block_v6: Vec::new(),
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            block_port_zero: true,
        }
    }

    /// Explicitly allows an IPv4 CIDR override even if covered by a block entry.
    #[must_use]
    pub fn with_allow_v4(mut self, cidr: Ipv4Cidr) -> Self {
        self.allow_v4.push(cidr);
        self
    }

    /// Explicitly allows an IPv6 CIDR override even if covered by a block entry.
    #[must_use]
    pub fn with_allow_v6(mut self, cidr: Ipv6Cidr) -> Self {
        self.allow_v6.push(cidr);
        self
    }

    /// Adds an additional blocked IPv4 CIDR.
    #[must_use]
    pub fn with_block_v4(mut self, cidr: Ipv4Cidr) -> Self {
        self.block_v4.push(cidr);
        self
    }

    /// Adds an additional blocked IPv6 CIDR.
    #[must_use]
    pub fn with_block_v6(mut self, cidr: Ipv6Cidr) -> Self {
        self.block_v6.push(cidr);
        self
    }

    /// Checks whether connecting to `(ip, port)` is permitted.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 before matching
    /// so private IPv4 ranges can never bypass the ACL via IPv6 mapping.
    #[must_use]
    pub fn is_allowed(&self, ip: IpAddr, port: u16) -> bool {
        if self.block_port_zero && port == 0 {
            return false;
        }
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                if self.allow_v4.iter().any(|c| c.contains(v4)) {
                    return true;
                }
                !self.block_v4.iter().any(|c| c.contains(v4))
            }
            IpAddr::V6(v6) => {
                if self.allow_v6.iter().any(|c| c.contains(v6)) {
                    return true;
                }
                // Also inspect NAT64 well-known prefix 64:ff9b::/96 embedded IPv4 address.
                let segs = v6.segments();
                if segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0
                {
                    let embedded = Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        (segs[6] & 0xff) as u8,
                        (segs[7] >> 8) as u8,
                        (segs[7] & 0xff) as u8,
                    );
                    if !self.allow_v4.iter().any(|c| c.contains(embedded))
                        && self.block_v4.iter().any(|c| c.contains(embedded))
                    {
                        return false;
                    }
                }
                !self.block_v6.iter().any(|c| c.contains(v6))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_internet_acl_blocks_private_and_mapped_ips() {
        let acl = EgressAcl::public_internet_only();
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), 80));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 22));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)), 80));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80));
        assert!(!acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST), 443));
        assert!(!acl.is_allowed(IpAddr::V6("fd00::1".parse().unwrap()), 22));
        assert!(!acl.is_allowed(IpAddr::V6("fe80::1".parse().unwrap()), 80));
        // IPv4-mapped IPv6 bypass attempt
        assert!(!acl.is_allowed(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), 80));
        assert!(!acl.is_allowed(IpAddr::V6("::ffff:10.0.0.5".parse().unwrap()), 80));
        // NAT64 bypass attempt
        assert!(!acl.is_allowed(IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap()), 80));
        // Port 0 blocked
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0));

        // Public destinations permitted
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        assert!(acl.is_allowed(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 443));
    }
}
