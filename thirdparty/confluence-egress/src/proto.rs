//! Compact Seam 4 egress wire codec (`v1` & `v2`) for dynamic TCP stream and UDP datagram exit nodes.
//!
//! All framing lives strictly inside Confluence Core's E2E-encrypted Stream and Datagram planes
//! (zero exposure to intermediate transit hops).
//!
//! # Stream Framing (`egress/tcp`)
//!
//! - **`v1` (`0x01`)**: Originator sends `[0x01 | atyp:1B | addr | port:2B BE]`. Exit resolves/checks
//!   ACL, connects to the target TCP endpoint, and replies with `[status:1B]`. Upon `status == 0x00`
//!   ([`EgressReplyStatus::Succeeded`]), the stream transitions directly to raw bidirectional
//!   application passthrough.
//! - **`v2` (`0x02`)**: Originator sends `[0x02 | flags:1B | atyp:1B | addr | port:2B BE]`. With
//!   [`EGRESS_V2_FLAG_EARLY_DATA`] (`0x00`), the originator may pipeline application bytes (such as
//!   a TLS ClientHello padded via `confluence-tls-padder` `0x12 e2e::ST_PAD`) immediately without
//!   waiting for a reply; the exit omits the 1-byte reply on success and closes cleanly on error.
//!
//! # Datagram Framing (`egress/udp`)
//!
//! Each E2E datagram carries `[0x01 | atyp:1B | addr | port:2B BE | payload...]`.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use confluence_core::CoreError;
use confluence_core::channel::{StreamRead, StreamReadExt, StreamWrite, StreamWriteExt};

/// Wire protocol version 1 (`0x01`, always emits a 1-byte [`EgressReplyStatus`] reply).
pub const EGRESS_PROTO_VERSION: u8 = 0x01;

/// Wire protocol version 2 (`0x02`, supports 0-RTT early-data pipelining via flags byte).
pub const EGRESS_PROTO_VERSION_V2: u8 = 0x02;

/// `v2` flag: 0-RTT silent-on-OK mode (exit omits the 1-byte reply on success and immediately
/// streams raw target bytes; closes cleanly on ACL denial or connect error).
pub const EGRESS_V2_FLAG_EARLY_DATA: u8 = 0x00;

/// `v2` flag: request explicit 1-byte [`EgressReplyStatus`] reply before streaming data.
pub const EGRESS_V2_FLAG_EXPECT_REPLY: u8 = 0x01;

/// Decoded Seam 4 TCP egress connect request (covering both `v1` and `v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRequest {
    /// Target internet destination.
    pub target: EgressTarget,
    /// Whether the client expects a 1-byte [`EgressReplyStatus`] reply before application data.
    pub expect_reply: bool,
}

/// Address type: 4-byte IPv4 literal.
pub const ATYP_IPV4: u8 = 0x01;
/// Address type: 1-byte length-prefixed UTF-8 hostname (`1..=255`).
pub const ATYP_DOMAIN: u8 = 0x03;
/// Address type: 16-byte IPv6 literal.
pub const ATYP_IPV6: u8 = 0x04;

/// Maximum encoded target header length (`v2`: `1 ver + 1 flags + 1 atyp + 1 len + 255 domain + 2 port = 261 B`; `v1` is `260 B`).
pub const MAX_EGRESS_HEADER_LEN: usize = 261;

/// Target destination address encoded inside the Seam 4 egress header.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EgressTarget {
    /// IPv4 address and TCP/UDP port.
    Ipv4(Ipv4Addr, u16),
    /// IPv6 address and TCP/UDP port.
    Ipv6(Ipv6Addr, u16),
    /// Domain name (resolved remotely at the exit node to prevent DNS leaks) and port.
    Domain(String, u16),
}

impl EgressTarget {
    /// Creates an [`EgressTarget`] from a [`SocketAddr`].
    #[must_use]
    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::Ipv6(*v6.ip(), v6.port()),
        }
    }

    /// Returns the target port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    /// Returns the literal IP address if this target is an IP literal.
    #[must_use]
    pub const fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ipv4(ip, _) => Some(IpAddr::V4(*ip)),
            Self::Ipv6(ip, _) => Some(IpAddr::V6(*ip)),
            Self::Domain(_, _) => None,
        }
    }

    /// Encodes `[ver:1B | atyp:1B | addr | port:2B BE]` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        out.push(EGRESS_PROTO_VERSION);
        self.encode_addr_only_into(out)
    }

    /// Encodes `[atyp:1B | addr | port:2B BE]` (RFC 1928 format) into `out`.
    pub fn encode_addr_only_into(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                if host.is_empty() || host.len() > 255 {
                    return Err(CoreError::InvalidParameter);
                }
                if host
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(CoreError::InvalidParameter);
                }
                let len = u8::try_from(host.len()).map_err(|_| CoreError::InvalidParameter)?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decodes `[ver:1B | atyp:1B | addr | port:2B BE]` from `buf`, returning
    /// `(target, bytes_consumed)`.
    pub fn decode_from_slice(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        if buf.len() < 2 {
            return Err(CoreError::Malformed);
        }
        if buf[0] != EGRESS_PROTO_VERSION {
            return Err(CoreError::Malformed);
        }
        let (target, addr_len) = Self::decode_addr_only_from_slice(&buf[1..])?;
        Ok((target, 1 + addr_len))
    }

    /// Decodes `[atyp:1B | addr | port:2B BE]` from `buf`, returning `(target, bytes_consumed)`.
    pub fn decode_addr_only_from_slice(buf: &[u8]) -> Result<(Self, usize), CoreError> {
        if buf.is_empty() {
            return Err(CoreError::Malformed);
        }
        match buf[0] {
            ATYP_IPV4 => {
                if buf.len() < 1 + 4 + 2 {
                    return Err(CoreError::Malformed);
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ipv4(ip, port), 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 1 + 16 + 2 {
                    return Err(CoreError::Malformed);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Ipv6(Ipv6Addr::from(octets), port), 19))
            }
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    return Err(CoreError::Malformed);
                }
                let len = usize::from(buf[1]);
                if len == 0 || buf.len() < 2 + len + 2 {
                    return Err(CoreError::Malformed);
                }
                let host = core::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| CoreError::Malformed)?
                    .to_owned();
                if host
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(CoreError::Malformed);
                }
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Self::Domain(host, port), 4 + len))
            }
            _ => Err(CoreError::Malformed),
        }
    }
}

impl fmt::Display for EgressTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// 1-byte exit-node reply status aligned with RFC 1928 SOCKS5 reply codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EgressReplyStatus {
    /// Target TCP connection established; stream is now raw bidirectional passthrough.
    Succeeded = 0x00,
    /// General / transient egress failure.
    GeneralFailure = 0x01,
    /// Destination denied by exit-node [`crate::EgressAcl`].
    DeniedByAcl = 0x02,
    /// Destination network unreachable.
    NetworkUnreachable = 0x03,
    /// Host unreachable or DNS resolution failed.
    HostUnreachable = 0x04,
    /// Target actively refused connection (`ECONNREFUSED`).
    ConnectionRefused = 0x05,
    /// Target connect timed out.
    TimedOut = 0x06,
}

impl EgressReplyStatus {
    /// Decodes a wire reply byte into an [`EgressReplyStatus`].
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Succeeded,
            0x02 => Self::DeniedByAcl,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TimedOut,
            _ => Self::GeneralFailure,
        }
    }

    /// Converts this status to the RFC 1928 SOCKS5 `REP` byte.
    #[must_use]
    pub const fn to_socks5_rep(self) -> u8 {
        match self {
            Self::Succeeded => 0x00,
            Self::GeneralFailure => 0x01,
            Self::DeniedByAcl => 0x02,
            Self::NetworkUnreachable => 0x03,
            Self::HostUnreachable => 0x04,
            Self::ConnectionRefused => 0x05,
            Self::TimedOut => 0x06,
        }
    }
}

/// Encodes a `v2` TCP egress connect header `[0x02 | flags | atyp | addr | port]`.
pub fn encode_egress_request_v2(
    target: &EgressTarget,
    expect_reply: bool,
) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::with_capacity(64);
    buf.push(EGRESS_PROTO_VERSION_V2);
    buf.push(if expect_reply {
        EGRESS_V2_FLAG_EXPECT_REPLY
    } else {
        EGRESS_V2_FLAG_EARLY_DATA
    });
    target.encode_addr_only_into(&mut buf)?;
    Ok(buf)
}

/// Writes a `v2` TCP egress connect header onto `writer` without flushing (allowing callers to
/// coalesce early application bytes or flush immediately).
pub async fn write_egress_request_v2_unflushed<W: StreamWrite>(
    writer: &mut W,
    target: &EgressTarget,
    expect_reply: bool,
) -> Result<(), CoreError> {
    let buf = encode_egress_request_v2(target, expect_reply)?;
    writer.write_all(&buf).await
}

/// Writes the Seam 4 `v1` TCP egress connect request onto `writer` and flushes it.
pub async fn write_egress_request<W: StreamWrite>(
    writer: &mut W,
    target: &EgressTarget,
) -> Result<(), CoreError> {
    let mut buf = Vec::with_capacity(64);
    target.encode_into(&mut buf)?;
    writer.write_all(&buf).await?;
    writer.flush().await
}

/// Reads either a `v1` (`0x01`) or `v2` (`0x02`) Seam 4 TCP egress connect request from `reader`.
///
/// Returns `Ok(None)` on clean EOF before byte 0 (for example when a client retires an unused
/// pre-warmed stream cleanly with `ST_FIN`).
pub async fn read_egress_request_any<R: StreamRead>(
    reader: &mut R,
) -> Result<Option<EgressRequest>, CoreError> {
    let mut ver = [0u8; 1];
    let n = reader.read(&mut ver).await?;
    if n == 0 {
        return Ok(None);
    }

    let (expect_reply, atyp) = match ver[0] {
        EGRESS_PROTO_VERSION => {
            let mut atyp_b = [0u8; 1];
            reader.read_exact(&mut atyp_b).await?;
            (true, atyp_b[0])
        }
        EGRESS_PROTO_VERSION_V2 => {
            let mut hdr = [0u8; 2];
            reader.read_exact(&mut hdr).await?;
            let flags = hdr[0];
            if (flags & !EGRESS_V2_FLAG_EXPECT_REPLY) != 0 {
                return Err(CoreError::Malformed);
            }
            ((flags & EGRESS_V2_FLAG_EXPECT_REPLY) != 0, hdr[1])
        }
        _ => return Err(CoreError::Malformed),
    };

    let target = match atyp {
        ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            reader.read_exact(&mut rest).await?;
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            EgressTarget::Ipv4(ip, port)
        }
        ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            reader.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            EgressTarget::Ipv6(Ipv6Addr::from(octets), port)
        }
        ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            reader.read_exact(&mut len_b).await?;
            let len = usize::from(len_b[0]);
            if len == 0 {
                return Err(CoreError::Malformed);
            }
            let mut rest = vec![0u8; len + 2];
            reader.read_exact(&mut rest).await?;
            let host = core::str::from_utf8(&rest[..len])
                .map_err(|_| CoreError::Malformed)?
                .to_owned();
            if host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(CoreError::Malformed);
            }
            let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
            EgressTarget::Domain(host, port)
        }
        _ => return Err(CoreError::Malformed),
    };

    Ok(Some(EgressRequest {
        target,
        expect_reply,
    }))
}

/// Reads the Seam 4 TCP egress connect request from `reader` (accepting `v1` and `v2`).
pub async fn read_egress_request<R: StreamRead>(reader: &mut R) -> Result<EgressTarget, CoreError> {
    read_egress_request_any(reader)
        .await?
        .map(|req| req.target)
        .ok_or(CoreError::UnexpectedEof)
}

/// Writes the 1-byte egress reply status and flushes it.
pub async fn write_egress_reply<W: StreamWrite>(
    writer: &mut W,
    status: EgressReplyStatus,
) -> Result<(), CoreError> {
    let b = [status as u8];
    writer.write_all(&b).await?;
    writer.flush().await
}

/// Reads the 1-byte egress reply status from `reader`.
pub async fn read_egress_reply<R: StreamRead>(
    reader: &mut R,
) -> Result<EgressReplyStatus, CoreError> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).await?;
    Ok(EgressReplyStatus::from_byte(b[0]))
}

/// Encodes a framed egress UDP datagram `[0x01 | atyp | addr | port | payload]`.
pub fn encode_egress_datagram(target: &EgressTarget, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity(32 + payload.len());
    target.encode_into(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a framed egress UDP datagram, returning `(target, payload_slice)`.
pub fn decode_egress_datagram(buf: &[u8]) -> Result<(EgressTarget, &[u8]), CoreError> {
    let (target, consumed) = EgressTarget::decode_from_slice(buf)?;
    Ok((target, &buf[consumed..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_targets_and_datagram() {
        let targets = [
            EgressTarget::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
            EgressTarget::Ipv6("2606:4700:4700::1111".parse().unwrap(), 53),
            EgressTarget::Domain("example.com".to_owned(), 8443),
        ];
        for t in &targets {
            let frame = encode_egress_datagram(t, b"hello-udp").unwrap();
            let (decoded, body) = decode_egress_datagram(&frame).unwrap();
            assert_eq!(&decoded, t);
            assert_eq!(body, b"hello-udp");
        }

        // Max-length domain v2 header must match MAX_EGRESS_HEADER_LEN.
        let max_domain = EgressTarget::Domain("a".repeat(255), 443);
        let v2 = encode_egress_request_v2(&max_domain, false).unwrap();
        assert_eq!(v2.len(), MAX_EGRESS_HEADER_LEN);
        assert_eq!(v2[0], EGRESS_PROTO_VERSION_V2);
        assert_eq!(v2[1], EGRESS_V2_FLAG_EARLY_DATA);
    }
}
