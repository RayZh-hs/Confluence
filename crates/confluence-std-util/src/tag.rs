//! Canonical dual-stack IP/socket-address normalization and 16-byte `source_tag()` helpers.
//!
//! Ensures IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) collapse deterministically to IPv4
//! (`a.b.c.d`) without misclassifying IPv6 loopback (`::1`) or deprecated IPv4-compatible
//! addresses, and provides both raw canonical 16-byte IP octets ([`ip_to_source_tag`]) and
//! BLAKE3 domain-separated 16-byte tags ([`derive_source_tag`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Canonicalizes an [`IpAddr`], converting IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into
/// [`IpAddr::V4`] (`a.b.c.d`) while leaving all other IPv6 addresses (including `::1`) intact.
#[must_use]
#[inline]
pub const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[0] == 0
                && o[1] == 0
                && o[2] == 0
                && o[3] == 0
                && o[4] == 0
                && o[5] == 0
                && o[6] == 0
                && o[7] == 0
                && o[8] == 0
                && o[9] == 0
                && o[10] == 0xff
                && o[11] == 0xff
            {
                IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// Canonicalizes a [`SocketAddr`], converting `SocketAddr::V6(::ffff:a.b.c.d:port)` into
/// `SocketAddr::V4(a.b.c.d:port)` while preserving the port and leaving native IPv6 addresses
/// untouched.
#[must_use]
#[inline]
pub const fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match canonicalize_ip(IpAddr::V6(*v6.ip())) {
            IpAddr::V4(ipv4) => SocketAddr::new(IpAddr::V4(ipv4), v6.port()),
            IpAddr::V6(_) => SocketAddr::V6(v6),
        },
    }
}

/// Encodes an [`IpAddr`] as canonical 16-byte IPv6 / IPv4-mapped IPv6 octets (IP-only, omitting
/// any transport port).
///
/// Both `a.b.c.d` and `::ffff:a.b.c.d` map to the exact same 16-byte representation
/// `[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]`, making this safe for flood-cookie
/// `source_tag()` binding on dual-stack TCP/UDP listeners where ephemeral source ports rotate on
/// cookie retries.
#[must_use]
#[inline]
pub const fn ip_to_source_tag(ip: IpAddr) -> [u8; 16] {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3],
            ]
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Derives a 16-byte domain-separated `source_tag()` using `blake3::derive_key(domain, bytes)`.
#[must_use]
pub fn derive_source_tag(domain: &str, bytes: &[u8]) -> [u8; 16] {
    let full = blake3::derive_key(domain, bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Convenience helper deriving a domain-separated 16-byte IP-only `source_tag()` from the
/// canonical 16-byte representation of `ip`.
#[must_use]
pub fn derive_ip_source_tag(domain: &str, ip: IpAddr) -> [u8; 16] {
    let octets = ip_to_source_tag(ip);
    derive_source_tag(domain, &octets)
}

/// Convenience helper deriving a domain-separated 16-byte `(canonical_ip, port)` `source_tag()`
/// for opt-in per-port UDP flood-cookie isolation behind dense CGNATs.
#[must_use]
pub fn derive_addr_source_tag(domain: &str, addr: SocketAddr) -> [u8; 16] {
    let canonical = canonicalize_addr(addr);
    let mut input = [0u8; 18];
    input[..16].copy_from_slice(&ip_to_source_tag(canonical.ip()));
    input[16..18].copy_from_slice(&canonical.port().to_be_bytes());
    derive_source_tag(domain, &input)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;

    #[test]
    fn canonicalize_ip_collapses_ipv4_mapped_only_and_preserves_native_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
        assert_eq!(canonicalize_ip(v4), v4);
        assert_eq!(canonicalize_ip(mapped), v4);

        // IPv6 loopback (::1) and deprecated IPv4-compatible (::192.0.2.10) MUST NOT collapse!
        let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(canonicalize_ip(lo6), lo6);
        let compat = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xc000, 0x020a));
        assert_eq!(canonicalize_ip(compat), compat);
        let doc6 = IpAddr::V6("2001:db8::1".parse().unwrap());
        assert_eq!(canonicalize_ip(doc6), doc6);
    }

    #[test]
    fn canonicalize_addr_preserves_port_and_normalizes_dual_stack_peers() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9000));
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            9000,
            7,
            3,
        ));
        assert_eq!(canonicalize_addr(v4), v4);
        assert_eq!(canonicalize_addr(mapped), v4);

        let native_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9000, 1, 2));
        assert_eq!(canonicalize_addr(native_v6), native_v6);
    }

    #[test]
    fn ip_to_source_tag_is_canonical_ip_only_and_distinct_across_ips() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped());
        let expected = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 5];

        assert_eq!(ip_to_source_tag(v4), expected);
        assert_eq!(ip_to_source_tag(mapped), expected);

        let v6 = IpAddr::V6("2001:db8::42".parse().unwrap());
        assert_eq!(
            ip_to_source_tag(v6),
            "2001:db8::42".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_ne!(ip_to_source_tag(v4), ip_to_source_tag(v6));
    }

    #[test]
    fn derive_source_tag_is_domain_separated_and_deterministic() {
        let t1 = derive_source_tag("confluence-std-domain-a", b"peer-1");
        let t2 = derive_source_tag("confluence-std-domain-a", b"peer-1");
        let t3 = derive_source_tag("confluence-std-domain-b", b"peer-1");
        let t4 = derive_source_tag("confluence-std-domain-a", b"peer-2");

        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
        assert_ne!(t1, t4);

        // Domain-separated IP & addr helpers canonicalize IPv4-mapped IPv6 identically.
        let a_v4: SocketAddr = "198.51.100.7:4433".parse().unwrap();
        let a_v6: SocketAddr = "[::ffff:198.51.100.7]:4433".parse().unwrap();
        let a_v4_other_port: SocketAddr = "198.51.100.7:5555".parse().unwrap();

        assert_eq!(
            derive_ip_source_tag("confluence-std-tcp-source-tag", a_v4.ip()),
            derive_ip_source_tag("confluence-std-tcp-source-tag", a_v6.ip())
        );
        assert_eq!(
            derive_addr_source_tag("confluence-std-udp-source-tag", a_v4),
            derive_addr_source_tag("confluence-std-udp-source-tag", a_v6)
        );
        assert_ne!(
            derive_addr_source_tag("confluence-std-udp-source-tag", a_v4),
            derive_addr_source_tag("confluence-std-udp-source-tag", a_v4_other_port)
        );
    }
}
