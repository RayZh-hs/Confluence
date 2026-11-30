//! Isolated OS-level TCP/UDP socket option configuration, cross-platform Don't-Fragment (DF)
//! enforcement, Linux `IP_RECVERR` / `IP_MTU` extraction, and OS error classification.
//!
//! This file is the **single allowlisted module** in `confluence-std-net` permitted to contain
//! `#[allow(unsafe_code)]` blocks (strictly for narrow OS socket option syscalls not exposed
//! safely by `socket2`). Every `unsafe` block carries an explicit `// SAFETY:` invariant proof.

use std::io;
use std::net::SocketAddr;

#[cfg(feature = "tcp")]
use core::time::Duration;

#[cfg(feature = "tcp")]
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
#[cfg(all(feature = "udp", not(feature = "tcp")))]
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};

#[cfg(feature = "udp")]
use tokio::net::UdpSocket;
#[cfg(feature = "tcp")]
use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};

#[cfg(all(feature = "udp", windows))]
const WSAEMSGSIZE: i32 = 10040;
#[cfg(all(feature = "udp", windows))]
const WSAEWOULDBLOCK: i32 = 10035;
#[cfg(all(feature = "udp", windows))]
const WSAECONNRESET: i32 = 10054;
#[cfg(all(feature = "udp", windows))]
const WSAENETRESET: i32 = 10052;
#[cfg(all(any(feature = "tcp", feature = "udp"), windows))]
const WSAENOBUFS: i32 = 10055;
#[cfg(all(feature = "tcp", windows))]
const WSAEMFILE: i32 = 10024;
#[cfg(all(feature = "tcp", windows))]
const ERROR_NOT_ENOUGH_MEMORY: i32 = 8;

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
const IPV4_UDP_HEADER_BYTES: u32 = 20 + 8;
#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
const IPV6_UDP_HEADER_BYTES: u32 = 40 + 8;
#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
const MAX_ERRQUEUE_DRAIN_PER_CALL: usize = 16;

// ---------------------------------------------------------------------------
// TCP Socket Helpers (`#[cfg(feature = "tcp")]`, 100% Safe via `socket2`)
// ---------------------------------------------------------------------------

/// Classification of an OS `accept()` failure on a TCP listener.
#[cfg(feature = "tcp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAcceptErrorKind {
    /// Per-peer or signal error that can be retried immediately (`EINTR`, `ECONNABORTED`, etc.).
    ImmediateRetry,
    /// Temporary resource pressure (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`) that should be
    /// retried with bounded `Clock` backoff instead of terminating the listener loop.
    BackoffRetry,
    /// Terminal listener socket error (`EBADF`, `EINVAL`, `ENOTSOCK`, etc.) that must be surfaced.
    Fatal,
}

/// Classifies an OS TCP `accept()` error into immediate retry, backoff retry, or fatal.
#[cfg(feature = "tcp")]
#[must_use]
pub(crate) fn classify_tcp_accept_error(err: &io::Error) -> TcpAcceptErrorKind {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::WouldBlock
    ) {
        return TcpAcceptErrorKind::ImmediateRetry;
    }

    if err.kind() == io::ErrorKind::OutOfMemory {
        return TcpAcceptErrorKind::BackoffRetry;
    }

    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if matches!(
            code,
            libc::EINTR
                | libc::EAGAIN
                | libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EPIPE
                | libc::EPROTO
        ) {
            return TcpAcceptErrorKind::ImmediateRetry;
        }
        if matches!(
            code,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM
        ) {
            return TcpAcceptErrorKind::BackoffRetry;
        }
    }

    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        if matches!(code, WSAEMFILE | WSAENOBUFS | ERROR_NOT_ENOUGH_MEMORY) {
            return TcpAcceptErrorKind::BackoffRetry;
        }
    }

    TcpAcceptErrorKind::Fatal
}

/// Binds a non-blocking [`tokio::net::TcpListener`] with optional explicit `IPV6_V6ONLY`
/// configuration via `socket2`.
#[cfg(feature = "tcp")]
pub(crate) fn bind_tcp_listener(
    addr: SocketAddr,
    only_v6: Option<bool>,
    backlog: i32,
) -> io::Result<TokioTcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;

    #[cfg(unix)]
    sock.set_reuse_address(true)?;

    if addr.is_ipv6() {
        if let Some(v6_only) = only_v6 {
            sock.set_only_v6(v6_only)?;
        }
    }

    sock.bind(&SockAddr::from(addr))?;
    sock.listen(backlog.max(1))?;
    sock.set_nonblocking(true)?;

    let std_listener: std::net::TcpListener = sock.into();
    TokioTcpListener::from_std(std_listener)
}

/// Applies TCP keepalive (`SO_KEEPALIVE` + idle time) to a connected [`tokio::net::TcpStream`].
///
/// Sub-second idle durations (including [`Duration::ZERO`]) are clamped up to `1 s` so kernels
/// encoding `TCP_KEEPIDLE` / `TCP_KEEPALIVE` in positive whole seconds never reject the option
/// with `EINVAL`.
///
/// When `keepalive` is `None`, explicitly clears `SO_KEEPALIVE` so wrapped sockets do not
/// inherit prior keepalive configuration.
#[cfg(feature = "tcp")]
pub(crate) fn configure_tcp_keepalive(
    stream: &TokioTcpStream,
    keepalive: Option<Duration>,
) -> io::Result<()> {
    let sock_ref = SockRef::from(stream);
    match keepalive {
        Some(idle) => {
            let clamped_idle = idle.max(Duration::from_secs(1));
            let params = TcpKeepalive::new().with_time(clamped_idle);
            if let Err(err) = sock_ref.set_tcp_keepalive(&params) {
                if err.kind() != io::ErrorKind::Unsupported {
                    return Err(err);
                }
            }
        }
        None => {
            if let Err(err) = sock_ref.set_keepalive(false) {
                if err.kind() != io::ErrorKind::Unsupported {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// UDP Socket Helpers & Error Classification (`#[cfg(feature = "udp")]`)
// ---------------------------------------------------------------------------

/// Binds a non-blocking [`tokio::net::UdpSocket`] with optional explicit `IPV6_V6ONLY`
/// configuration via `socket2`.
#[cfg(feature = "udp")]
pub(crate) fn bind_udp_socket(addr: SocketAddr, only_v6: Option<bool>) -> io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        if let Some(v6_only) = only_v6 {
            sock.set_only_v6(v6_only)?;
        }
    }
    sock.bind(&SockAddr::from(addr))?;
    sock.set_nonblocking(true)?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Queries `IPV6_V6ONLY` on a bound IPv6 UDP socket via `socket2`.
#[cfg(feature = "udp")]
pub(crate) fn is_only_v6(socket: &UdpSocket) -> io::Result<bool> {
    SockRef::from(socket).only_v6()
}

/// Configures optional `SO_RCVBUF` / `SO_SNDBUF` sizes via `socket2`.
#[cfg(feature = "udp")]
pub(crate) fn configure_udp_buffers(
    socket: &UdpSocket,
    recv_buf: Option<usize>,
    send_buf: Option<usize>,
) -> io::Result<()> {
    let sock_ref = SockRef::from(socket);
    if let Some(sz) = recv_buf {
        sock_ref.set_recv_buffer_size(sz)?;
    }
    if let Some(sz) = send_buf {
        sock_ref.set_send_buffer_size(sz)?;
    }
    Ok(())
}

/// Returns `true` if `err` represents an OS datagram-too-large / path-MTU error
/// (`EMSGSIZE` on Unix or `WSAEMSGSIZE` (`10040`) on Windows).
#[cfg(feature = "udp")]
#[must_use]
pub(crate) fn is_emsgsize(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(WSAEMSGSIZE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Returns `true` if `err` indicates transient TX kernel backpressure (`EAGAIN`, `EWOULDBLOCK`,
/// `ENOBUFS`, or Windows equivalents) that maps to [`confluence_core::CoreError::WouldBlock`].
#[cfg(feature = "udp")]
#[must_use]
pub(crate) fn is_would_block_or_nobufs(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        #[allow(unreachable_patterns)]
        return matches!(code, libc::EAGAIN | libc::EWOULDBLOCK | libc::ENOBUFS);
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        return matches!(code, WSAEWOULDBLOCK | WSAENOBUFS);
    }
    false
}

/// Returns `true` if `err` is a transient per-datagram UDP receive/ICMP error that must NOT
/// terminate a shared unconnected UDP socket (including `WouldBlock`, `Interrupted`,
/// `ECONNREFUSED`, `ECONNRESET`, `EHOSTUNREACH`, `ENETUNREACH`, and Windows `WSAECONNRESET`).
#[cfg(feature = "udp")]
#[must_use]
pub(crate) fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) {
        return true;
    }

    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        #[allow(unreachable_patterns)]
        if matches!(
            code,
            libc::ECONNREFUSED
                | libc::ECONNRESET
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EINTR
                | libc::EAGAIN
                | libc::EWOULDBLOCK
        ) {
            return true;
        }
    }

    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        if matches!(code, WSAECONNRESET | WSAENETRESET) {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// Allowlisted Narrow Unsafe Syscalls (DF, IP_RECVERR, IP_MTU, MSG_ERRQUEUE)
// ---------------------------------------------------------------------------

#[cfg(all(
    feature = "udp",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )
))]
#[allow(unsafe_code)]
fn setsockopt_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option_name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let opt_len = libc::socklen_t::try_from(core::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socklen"))?;
    let opt_ptr: *const libc::c_void = core::ptr::from_ref(&value).cast();

    // SAFETY:
    // - `fd` is a valid, open socket file descriptor borrowed from a live `UdpSocket`.
    // - `opt_ptr` points to the properly aligned, initialized stack `libc::c_int` `value`
    //   which remains valid for the entire duration of the synchronous `setsockopt` call.
    // - `opt_len` equals `size_of::<libc::c_int>()`, matching the pointed-to integer.
    let rc = unsafe { libc::setsockopt(fd, level, option_name, opt_ptr, opt_len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
#[allow(unsafe_code)]
fn getsockopt_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option_name: libc::c_int,
) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut opt_len = libc::socklen_t::try_from(core::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socklen"))?;
    let opt_ptr: *mut libc::c_void = core::ptr::from_mut(&mut value).cast();

    // SAFETY:
    // - `fd` is a valid, open socket file descriptor borrowed from a live `UdpSocket`.
    // - `opt_ptr` points to writable, aligned stack storage for `libc::c_int` of `opt_len` bytes.
    // - `&mut opt_len` is a valid mutable pointer for the duration of the synchronous call.
    let rc = unsafe { libc::getsockopt(fd, level, option_name, opt_ptr, &mut opt_len) };
    if rc == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(feature = "udp", windows))]
mod win_sock {
    use std::io;
    use std::os::windows::io::RawSocket;

    pub(super) const IPPROTO_IP: i32 = 0;
    pub(super) const IPPROTO_IPV6: i32 = 41;
    pub(super) const IP_DONTFRAGMENT: i32 = 14;
    pub(super) const IPV6_DONTFRAGMENT: i32 = 14;
    const SOCKET_ERROR: i32 = -1;

    #[allow(unsafe_code)]
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        #[cfg(test)]
        fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32)
        -> i32;
    }

    #[allow(unsafe_code)]
    pub(super) fn setsockopt_dword(
        raw_socket: RawSocket,
        level: i32,
        option_name: i32,
        value: u32,
    ) -> io::Result<()> {
        let s = usize::try_from(raw_socket)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket handle"))?;
        let opt_len = i32::try_from(core::mem::size_of::<u32>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socklen"))?;
        let opt_ptr: *const u8 = core::ptr::from_ref(&value).cast();

        // SAFETY:
        // - `s` is a valid, open Winsock handle borrowed from a live `UdpSocket`.
        // - `opt_ptr` points to initialized stack `u32` (DWORD) `value`, valid for the entire
        //   duration of the synchronous Winsock `setsockopt` call.
        // - `opt_len` equals `size_of::<u32>()`, matching Winsock's DWORD option ABI.
        let rc = unsafe { setsockopt(s, level, option_name, opt_ptr, opt_len) };
        if rc == SOCKET_ERROR {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    #[allow(unsafe_code)]
    pub(super) fn getsockopt_dword(
        raw_socket: RawSocket,
        level: i32,
        option_name: i32,
    ) -> io::Result<u32> {
        let s = usize::try_from(raw_socket)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket handle"))?;
        let mut value: u32 = 0;
        let mut opt_len = i32::try_from(core::mem::size_of::<u32>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socklen"))?;
        let opt_ptr: *mut u8 = core::ptr::from_mut(&mut value).cast();

        // SAFETY:
        // - `s` is a valid, open Winsock handle borrowed from a live `UdpSocket`.
        // - `opt_ptr` points to writable stack storage of `opt_len` bytes (`size_of::<u32>()`).
        let rc = unsafe { getsockopt(s, level, option_name, opt_ptr, &mut opt_len) };
        if rc == SOCKET_ERROR {
            Err(io::Error::last_os_error())
        } else {
            Ok(value)
        }
    }
}

/// Configures Don't-Fragment (DF) / Path MTU discovery enforcement on a bound UDP socket.
///
/// - **Linux / Android:** sets `IP_MTU_DISCOVER = IP_PMTUDISC_DO` (IPv4 and dual-stack IPv6)
///   and `IPV6_MTU_DISCOVER = IPV6_PMTUDISC_DO` (IPv6).
/// - **macOS / FreeBSD:** sets `IP_DONTFRAG = 1` (IPv4 and dual-stack IPv6) and
///   `IPV6_DONTFRAG = 1` (IPv6).
/// - **Windows:** sets `IP_DONTFRAGMENT = 1` (IPv4 and dual-stack IPv6) and
///   `IPV6_DONTFRAGMENT = 1` (IPv6).
/// - **Other targets:** returns [`io::ErrorKind::Unsupported`].
#[cfg(feature = "udp")]
pub(crate) fn configure_udp_df(socket: &UdpSocket, local_addr: SocketAddr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let fd = socket.as_raw_fd();
        if local_addr.is_ipv4() {
            setsockopt_int(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )?;
        } else {
            setsockopt_int(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DO,
            )?;
            let v6_only = is_only_v6(socket).unwrap_or(true);
            if !v6_only {
                setsockopt_int(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    libc::IP_PMTUDISC_DO,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        use std::os::fd::AsRawFd;

        let fd = socket.as_raw_fd();
        if local_addr.is_ipv4() {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)?;
        } else {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)?;
            let v6_only = is_only_v6(socket).unwrap_or(true);
            if !v6_only {
                setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)?;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;

        let raw = socket.as_raw_socket();
        if local_addr.is_ipv4() {
            win_sock::setsockopt_dword(raw, win_sock::IPPROTO_IP, win_sock::IP_DONTFRAGMENT, 1)?;
        } else {
            win_sock::setsockopt_dword(
                raw,
                win_sock::IPPROTO_IPV6,
                win_sock::IPV6_DONTFRAGMENT,
                1,
            )?;
            let v6_only = is_only_v6(socket).unwrap_or(true);
            if !v6_only {
                win_sock::setsockopt_dword(
                    raw,
                    win_sock::IPPROTO_IP,
                    win_sock::IP_DONTFRAGMENT,
                    1,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        let _ = (socket, local_addr);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP DF socket option unsupported on this platform",
        ))
    }
}

/// Enables kernel extended error queue reporting (`IP_RECVERR` / `IPV6_RECVERR`) on Linux/Android
/// so `EMSGSIZE` ICMP Fragmentation Needed / Packet Too Big reports yield exact kernel PMTU
/// bounds via [`extract_udp_path_mtu`].
#[cfg(feature = "udp")]
pub(crate) fn configure_udp_recverr(socket: &UdpSocket, local_addr: SocketAddr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let fd = socket.as_raw_fd();
        if local_addr.is_ipv4() {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVERR, 1)?;
        } else {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVERR, 1)?;
            let v6_only = is_only_v6(socket).unwrap_or(true);
            if !v6_only {
                setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVERR, 1)?;
            }
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, local_addr);
        Ok(())
    }
}

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
#[allow(unsafe_code)]
fn decode_sockaddr_storage(
    storage: &libc::sockaddr_storage,
    namelen: libc::socklen_t,
) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use confluence_std_util::tag::canonicalize_addr;

    let family = i32::from(storage.ss_family);
    let len = usize::try_from(namelen).ok()?;
    if family == libc::AF_INET {
        if len < core::mem::size_of::<libc::sockaddr_in>() {
            return None;
        }
        // SAFETY: `storage` is initialized by the kernel with `namelen >= size_of::<sockaddr_in>()`
        // and family `AF_INET`; `read_unaligned` handles arbitrary alignment safely.
        let sin = unsafe {
            core::ptr::read_unaligned(core::ptr::from_ref(storage).cast::<libc::sockaddr_in>())
        };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if family == libc::AF_INET6 {
        if len < core::mem::size_of::<libc::sockaddr_in6>() {
            return None;
        }
        // SAFETY: `storage` is initialized by the kernel with `namelen >= size_of::<sockaddr_in6>()`
        // and family `AF_INET6`; `read_unaligned` handles arbitrary alignment safely.
        let sin6 = unsafe {
            core::ptr::read_unaligned(core::ptr::from_ref(storage).cast::<libc::sockaddr_in6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some(canonicalize_addr(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        ))))
    } else {
        None
    }
}

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
fn ip_mtu_to_udp_payload(ip_mtu: u32, is_ipv4: bool) -> Option<u16> {
    let hdr = if is_ipv4 {
        IPV4_UDP_HEADER_BYTES
    } else {
        IPV6_UDP_HEADER_BYTES
    };
    let payload = ip_mtu.checked_sub(hdr)?;
    if payload == 0 {
        return None;
    }
    Some(u16::try_from(payload).unwrap_or(u16::MAX))
}

/// Control-message buffer aligned to `align_of::<libc::cmsghdr>()` so `libc::CMSG_FIRSTHDR` /
/// `libc::CMSG_NXTHDR` never dereference an unaligned `cmsghdr` pointer.
#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
#[repr(C)]
struct CmsgBuf<const N: usize> {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; N],
}

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
impl<const N: usize> CmsgBuf<N> {
    const fn zeroed() -> Self {
        Self {
            _align: [],
            bytes: [0u8; N],
        }
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }

    const fn len(&self) -> usize {
        N
    }
}

#[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
#[allow(unsafe_code)]
fn parse_errqueue_cmsgs(msg: &libc::msghdr, ctrl_buf_len: usize) -> Option<u16> {
    if msg.msg_control.is_null() {
        return None;
    }
    #[allow(clippy::useless_conversion)]
    let raw_controllen = usize::try_from(msg.msg_controllen).unwrap_or(0);
    let ctrl_len = raw_controllen.min(ctrl_buf_len);
    let cmsghdr_size = core::mem::size_of::<libc::cmsghdr>();
    let cmsghdr_align = core::mem::align_of::<libc::cmsghdr>();
    let ctrl_start = msg.msg_control as usize;
    if ctrl_len < cmsghdr_size || (ctrl_start % cmsghdr_align) != 0 {
        return None;
    }
    let ctrl_end = ctrl_start.checked_add(ctrl_len)?;

    // Build a clamped local `msghdr` copy so `CMSG_FIRSTHDR` / `CMSG_NXTHDR` strictly observe
    // `ctrl_len <= ctrl_buf_len` even under `MSG_CTRUNC` or kernel truncation.
    // SAFETY: `libc::msghdr` is a plain C POD struct where all-zero is a valid initial state
    // before setting explicit control buffer pointer and bounded length.
    let mut bounded_msg: libc::msghdr = unsafe { core::mem::zeroed() };
    bounded_msg.msg_control = msg.msg_control;
    #[allow(clippy::useless_conversion)]
    {
        bounded_msg.msg_controllen = ctrl_len.try_into().unwrap_or(0);
    }

    let mut extracted: Option<u16> = None;
    // SAFETY: `bounded_msg.msg_control` is non-null, aligned to `align_of::<libc::cmsghdr>()`,
    // and points to at least `ctrl_len` readable bytes initialized by `recvmsg`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&bounded_msg) };
    while !cmsg.is_null() {
        let cmsg_addr = cmsg as usize;
        if (cmsg_addr % cmsghdr_align) != 0
            || cmsg_addr < ctrl_start
            || cmsg_addr
                .checked_add(cmsghdr_size)
                .is_none_or(|hdr_end| hdr_end > ctrl_end)
        {
            break;
        }

        // SAFETY: `cmsg` is verified aligned to `align_of::<libc::cmsghdr>()` and
        // `[cmsg_addr, cmsg_addr + size_of::<cmsghdr>())` lies strictly within
        // `[ctrl_start, ctrl_end)`.
        let hdr = unsafe { core::ptr::read(cmsg) };
        #[allow(clippy::useless_conversion)]
        let cmsg_len = usize::try_from(hdr.cmsg_len).unwrap_or(0);
        if cmsg_len < cmsghdr_size {
            break;
        }
        let cmsg_end = cmsg_addr.saturating_add(cmsg_len).min(ctrl_end);

        let is_v4_err = hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == libc::IP_RECVERR;
        let is_v6_err = hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == libc::IPV6_RECVERR;
        if is_v4_err || is_v6_err {
            // SAFETY: `cmsg` is a verified aligned `cmsghdr` inside `[ctrl_start, ctrl_end)`.
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let data_addr = data_ptr as usize;
            let ee_size = core::mem::size_of::<libc::sock_extended_err>();
            if data_addr >= cmsg_addr
                && data_addr
                    .checked_add(ee_size)
                    .is_some_and(|ee_end| ee_end <= cmsg_end)
            {
                // SAFETY: `cmsg_end <= ctrl_end` and
                // `data_addr + size_of::<sock_extended_err>() <= cmsg_end` prove all bytes of
                // `sock_extended_err` lie strictly within both the cmsg's `cmsg_len` and
                // `ctrl_buf[..ctrl_len]`; `read_unaligned` avoids alignment assumptions on
                // `CMSG_DATA`.
                let ee =
                    unsafe { core::ptr::read_unaligned(data_ptr.cast::<libc::sock_extended_err>()) };
                if ee.ee_errno == (libc::EMSGSIZE as u32) && ee.ee_info > 0 {
                    if let Some(payload_mtu) = ip_mtu_to_udp_payload(ee.ee_info, is_v4_err) {
                        extracted = Some(match extracted {
                            Some(prev) => prev.min(payload_mtu),
                            None => payload_mtu,
                        });
                    }
                }
            }
        }

        // If this cmsg was truncated past `ctrl_end` (e.g. `MSG_CTRUNC`), no further cmsg can
        // fit within `[ctrl_start, ctrl_end)`.
        if cmsg_len > ctrl_end.saturating_sub(cmsg_addr) {
            break;
        }

        // SAFETY: `bounded_msg` bounds `[ctrl_start, ctrl_end)`, and `cmsg` is aligned and
        // strictly in-bounds with `cmsghdr_size <= cmsg_len <= ctrl_end - cmsg_addr`.
        let next = unsafe { libc::CMSG_NXTHDR(&bounded_msg, cmsg) };
        if !next.is_null() && (next as usize) <= cmsg_addr {
            break;
        }
        cmsg = next;
    }

    extracted
}

/// Drains pending Linux `MSG_ERRQUEUE` entries on `socket` (bounded to avoid livelock) so
/// transient ICMP errors (`ECONNREFUSED`, `EHOSTUNREACH`, etc.) do not keep epoll error
/// notifications asserted.
#[cfg(feature = "udp")]
pub(crate) fn drain_udp_errqueue(socket: &UdpSocket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        #[allow(unsafe_code)]
        fn drain_once(fd: std::os::fd::RawFd) -> bool {
            let mut data_buf = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: data_buf.len(),
            };
            let mut ctrl_buf = CmsgBuf::<256>::zeroed();
            // SAFETY: `libc::msghdr` is a plain C POD struct where all-zero is a valid initial
            // representation before setting explicit buffer pointers and lengths.
            let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
            msg.msg_iov = core::ptr::from_mut(&mut iov);
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl_buf.as_mut_ptr().cast::<libc::c_void>();
            #[allow(clippy::useless_conversion)]
            {
                msg.msg_controllen = ctrl_buf.len().try_into().unwrap_or(0);
            }

            // SAFETY:
            // - `fd` is a valid open UDP socket file descriptor borrowed from a live `UdpSocket`.
            // - `msg` references stack-allocated writable `iov` and `cmsghdr`-aligned `ctrl_buf`
            //   valid for the entire synchronous non-blocking `recvmsg(..., MSG_ERRQUEUE | MSG_DONTWAIT)` call.
            let rc =
                unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
            rc >= 0
        }

        let fd = socket.as_raw_fd();
        for _ in 0..MAX_ERRQUEUE_DRAIN_PER_CALL {
            if !drain_once(fd) {
                break;
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
    }
}

/// Attempts to extract a kernel-reported UDP payload path MTU for `peer_addr` after an
/// `EMSGSIZE` send failure.
///
/// On Linux/Android, drains `MSG_ERRQUEUE` looking for matching `(IPPROTO_IP, IP_RECVERR)` or
/// `(IPPROTO_IPV6, IPV6_RECVERR)` entries with `ee_errno == EMSGSIZE` and `ee_info > 0`, and
/// falls back to `getsockopt(IP_MTU / IPV6_MTU)` (which succeeds on connected UDP sockets).
/// Returns `None` when no kernel PMTU bound is available so callers never collapse steady-state
/// `MtuSender` without kernel evidence.
#[cfg(feature = "udp")]
#[must_use]
pub(crate) fn extract_udp_path_mtu(socket: &UdpSocket, peer_addr: SocketAddr) -> Option<u16> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        use confluence_std_util::tag::canonicalize_addr;

        let canonical_peer = canonicalize_addr(peer_addr);
        let fd = socket.as_raw_fd();
        let mut best_payload_mtu: Option<u16> = None;

        #[allow(unsafe_code)]
        fn pop_errqueue_pmtu(
            fd: std::os::fd::RawFd,
            expected_peer: SocketAddr,
        ) -> Option<Option<u16>> {
            let mut data_buf = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: data_buf.len(),
            };
            let mut ctrl_buf = CmsgBuf::<512>::zeroed();
            // SAFETY: `sockaddr_storage` and `msghdr` are plain C POD structs where zeroing is valid.
            let mut name: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
            let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
            msg.msg_name = core::ptr::from_mut(&mut name).cast::<libc::c_void>();
            msg.msg_namelen =
                libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_storage>())
                    .unwrap_or(0);
            msg.msg_iov = core::ptr::from_mut(&mut iov);
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl_buf.as_mut_ptr().cast::<libc::c_void>();
            #[allow(clippy::useless_conversion)]
            {
                msg.msg_controllen = ctrl_buf.len().try_into().unwrap_or(0);
            }

            // SAFETY:
            // - `fd` is a valid open UDP socket file descriptor borrowed from a live `UdpSocket`.
            // - `msg` points to valid, writable stack buffers (`name`, `iov`, `cmsghdr`-aligned
            //   `ctrl_buf`) sized accurately for the duration of the synchronous non-blocking
            //   `recvmsg` call.
            let rc =
                unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
            if rc < 0 {
                return None;
            }

            // If the kernel populated `msg_name`, ensure it matches `expected_peer` so one peer's
            // ICMP Fragmentation Needed cannot poison a distinct peer's link MTU.
            if msg.msg_namelen > 0 {
                if let Some(src_peer) = decode_sockaddr_storage(&name, msg.msg_namelen) {
                    if src_peer != expected_peer {
                        return Some(None);
                    }
                }
            }

            Some(parse_errqueue_cmsgs(&msg, ctrl_buf.len()))
        }

        for _ in 0..MAX_ERRQUEUE_DRAIN_PER_CALL {
            match pop_errqueue_pmtu(fd, canonical_peer) {
                Some(Some(pmtu)) => {
                    best_payload_mtu = Some(match best_payload_mtu {
                        Some(prev) => prev.min(pmtu),
                        None => pmtu,
                    });
                }
                Some(None) => {}
                None => break,
            }
        }

        if best_payload_mtu.is_some() {
            return best_payload_mtu;
        }

        // Best-effort fallback for connected sockets (`IP_MTU` / `IPV6_MTU`); returns `ENOTCONN`
        // cleanly on unconnected UDP sockets.
        let (level, opt, is_v4) = if canonical_peer.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_MTU, true)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU, false)
        };
        if let Ok(ip_mtu) = getsockopt_int(fd, level, opt) {
            if let Ok(ip_mtu_u32) = u32::try_from(ip_mtu) {
                return ip_mtu_to_udp_payload(ip_mtu_u32, is_v4);
            }
        }

        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, peer_addr);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "udp")]
    #[tokio::test]
    async fn configure_udp_df_and_recverr_apply_os_options() {
        let v4 = bind_udp_socket("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let v4_addr = v4.local_addr().unwrap();
        configure_udp_df(&v4, v4_addr).unwrap();
        configure_udp_recverr(&v4, v4_addr).unwrap();

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let df =
                getsockopt_int(v4.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER).unwrap();
            assert_eq!(df, libc::IP_PMTUDISC_DO);
            let recverr =
                getsockopt_int(v4.as_raw_fd(), libc::IPPROTO_IP, libc::IP_RECVERR).unwrap();
            assert_eq!(recverr, 1);
            // Unconnected socket has no error queue PMTU yet.
            assert_eq!(extract_udp_path_mtu(&v4, v4_addr), None);
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            let opt = win_sock::getsockopt_dword(
                v4.as_raw_socket(),
                win_sock::IPPROTO_IP,
                win_sock::IP_DONTFRAGMENT,
            )
            .unwrap();
            assert_eq!(opt, 1);
        }

        // Dual-stack IPv6 bind (`IPV6_V6ONLY = false`) sets both IPv6 and IPv4 DF options.
        if let Ok(v6) = bind_udp_socket("[::]:0".parse().unwrap(), Some(false)) {
            let v6_addr = v6.local_addr().unwrap();
            assert!(!is_only_v6(&v6).unwrap());
            configure_udp_df(&v6, v6_addr).unwrap();
            configure_udp_recverr(&v6, v6_addr).unwrap();

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let opt6 =
                    getsockopt_int(v6.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
                        .unwrap();
                assert_eq!(opt6, libc::IPV6_PMTUDISC_DO);
                let opt4 = getsockopt_int(v6.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
                    .unwrap();
                assert_eq!(opt4, libc::IP_PMTUDISC_DO);
            }
        }
    }

    #[cfg(feature = "udp")]
    #[test]
    fn emsgsize_and_transient_udp_error_classification() {
        #[cfg(unix)]
        {
            assert!(is_emsgsize(&io::Error::from_raw_os_error(libc::EMSGSIZE)));
            assert!(!is_emsgsize(&io::Error::from_raw_os_error(libc::EAGAIN)));
            assert!(is_would_block_or_nobufs(&io::Error::from_raw_os_error(
                libc::ENOBUFS
            )));
            assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                libc::ECONNREFUSED
            )));
            assert!(!is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                libc::EBADF
            )));
        }
        #[cfg(windows)]
        {
            assert!(is_emsgsize(&io::Error::from_raw_os_error(WSAEMSGSIZE)));
            assert!(is_would_block_or_nobufs(&io::Error::from_raw_os_error(
                WSAENOBUFS
            )));
            assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                WSAECONNRESET
            )));
        }
        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
    }

    #[cfg(feature = "tcp")]
    #[test]
    fn classify_tcp_accept_errors_separates_immediate_backoff_and_fatal() {
        assert_eq!(
            classify_tcp_accept_error(&io::Error::from(io::ErrorKind::ConnectionReset)),
            TcpAcceptErrorKind::ImmediateRetry
        );
        assert_eq!(
            classify_tcp_accept_error(&io::Error::from(io::ErrorKind::ConnectionAborted)),
            TcpAcceptErrorKind::ImmediateRetry
        );
        assert_eq!(
            classify_tcp_accept_error(&io::Error::from(io::ErrorKind::Interrupted)),
            TcpAcceptErrorKind::ImmediateRetry
        );
        assert_eq!(
            classify_tcp_accept_error(&io::Error::from(io::ErrorKind::OutOfMemory)),
            TcpAcceptErrorKind::BackoffRetry
        );

        #[cfg(unix)]
        {
            for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
                assert_eq!(
                    classify_tcp_accept_error(&io::Error::from_raw_os_error(code)),
                    TcpAcceptErrorKind::BackoffRetry
                );
            }
            for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
                assert_eq!(
                    classify_tcp_accept_error(&io::Error::from_raw_os_error(code)),
                    TcpAcceptErrorKind::Fatal
                );
            }
        }
    }

    #[cfg(feature = "tcp")]
    #[tokio::test]
    async fn su_05_configure_tcp_keepalive_clamps_zero_and_subsecond_durations() {
        let listener = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), None, 16).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TokioTcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        // Zero and sub-second keepalive idle durations must clamp up to 1 s and never fail with
        // EINVAL on OS kernels that encode TCP_KEEPIDLE/TCP_KEEPALIVE in positive whole seconds.
        configure_tcp_keepalive(&server, Some(Duration::ZERO)).unwrap();
        configure_tcp_keepalive(&server, Some(Duration::from_millis(250))).unwrap();
        configure_tcp_keepalive(&server, Some(Duration::from_secs(15))).unwrap();
        configure_tcp_keepalive(&server, None).unwrap();
        drop(client);
    }

    #[cfg(all(feature = "udp", any(target_os = "linux", target_os = "android")))]
    #[allow(unsafe_code)]
    #[tokio::test]
    async fn su_01_cmsg_buf_alignment_and_errqueue_parsing_safety() {
        let align = core::mem::align_of::<libc::cmsghdr>();
        assert!(core::mem::align_of::<CmsgBuf<256>>() >= align);
        assert!(core::mem::align_of::<CmsgBuf<512>>() >= align);
        assert_eq!(core::mem::offset_of!(CmsgBuf<256>, bytes), 0);
        assert_eq!(core::mem::offset_of!(CmsgBuf<512>, bytes), 0);

        // Stack-allocate alongside odd-sized variables to catch alignment regressions on stack.
        let _pad1: u8 = 1;
        let mut buf256 = CmsgBuf::<256>::zeroed();
        let _pad2: [u8; 3] = [2, 3, 4];
        let mut buf512 = CmsgBuf::<512>::zeroed();
        assert_eq!((buf256.as_mut_ptr() as usize) % align, 0);
        assert_eq!((buf512.as_mut_ptr() as usize) % align, 0);

        // Build two chained cmsgs in `buf512`: an unrelated first cmsg followed by a valid IPv4
        // `IP_RECVERR` `EMSGSIZE` entry so both `CMSG_FIRSTHDR` and `CMSG_NXTHDR` execute under
        // debug alignment checks.
        let ee_len_u32 = u32::try_from(core::mem::size_of::<libc::sock_extended_err>()).unwrap();
        // SAFETY: `CMSG_SPACE` and `CMSG_LEN` are pure arithmetic ABI macros in `libc`.
        let cmsg1_space = unsafe { libc::CMSG_SPACE(4) } as usize;
        let cmsg1_len = unsafe { libc::CMSG_LEN(4) } as usize;
        let cmsg2_space = unsafe { libc::CMSG_SPACE(ee_len_u32) } as usize;
        let cmsg2_len = unsafe { libc::CMSG_LEN(ee_len_u32) } as usize;
        assert!(cmsg1_space + cmsg2_space <= buf512.len());

        // SAFETY: `libc::msghdr` and `libc::sock_extended_err` are plain C POD structs.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_control = buf512.as_mut_ptr().cast::<libc::c_void>();
        #[allow(clippy::useless_conversion)]
        {
            msg.msg_controllen = (cmsg1_space + cmsg2_space).try_into().unwrap();
        }

        // SAFETY: `buf512` is `cmsghdr`-aligned and sized for both control messages.
        let first = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        assert!(!first.is_null());
        assert_eq!((first as usize) % align, 0);
        unsafe {
            #[allow(clippy::useless_conversion)]
            {
                (*first).cmsg_len = cmsg1_len.try_into().unwrap();
            }
            (*first).cmsg_level = libc::SOL_SOCKET;
            (*first).cmsg_type = libc::SO_ERROR;
        }

        // SAFETY: `first` is initialized inside `msg.msg_control[..msg.msg_controllen]`.
        let second = unsafe { libc::CMSG_NXTHDR(&msg, first) };
        assert!(!second.is_null());
        assert_eq!((second as usize) % align, 0);
        unsafe {
            #[allow(clippy::useless_conversion)]
            {
                (*second).cmsg_len = cmsg2_len.try_into().unwrap();
            }
            (*second).cmsg_level = libc::IPPROTO_IP;
            (*second).cmsg_type = libc::IP_RECVERR;
            let mut ee: libc::sock_extended_err = core::mem::zeroed();
            ee.ee_errno = libc::EMSGSIZE as u32;
            ee.ee_info = 1280;
            core::ptr::write_unaligned(
                libc::CMSG_DATA(second).cast::<libc::sock_extended_err>(),
                ee,
            );
        }

        // Valid chained cmsg yields 1280 - 28 = 1252 UDP payload MTU.
        assert_eq!(parse_errqueue_cmsgs(&msg, buf512.len()), Some(1252));

        // Truncated `msg_controllen` (simulating `MSG_CTRUNC` mid-`sock_extended_err`) must return
        // `None` safely without reading past `msg_controllen`.
        #[allow(clippy::useless_conversion)]
        {
            msg.msg_controllen = (cmsg1_space + cmsg2_len - 4).try_into().unwrap();
        }
        assert_eq!(parse_errqueue_cmsgs(&msg, buf512.len()), None);

        // Truncated `cmsg_len` shorter than `sock_extended_err` must also return `None` safely.
        #[allow(clippy::useless_conversion)]
        {
            msg.msg_controllen = (cmsg1_space + cmsg2_space).try_into().unwrap();
            unsafe {
                (*second).cmsg_len = (core::mem::size_of::<libc::cmsghdr>() + 4)
                    .try_into()
                    .unwrap();
            }
        }
        assert_eq!(parse_errqueue_cmsgs(&msg, buf512.len()), None);

        // Exercise real kernel `MSG_ERRQUEUE` population (`ECONNREFUSED` via loopback closed port)
        // through `extract_udp_path_mtu` and `drain_udp_errqueue` with zero alignment UB.
        let closed_port = {
            let tmp = bind_udp_socket("127.0.0.1:0".parse().unwrap(), None).unwrap();
            tmp.local_addr().unwrap()
        };
        let sock = bind_udp_socket("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let local = sock.local_addr().unwrap();
        configure_udp_df(&sock, local).unwrap();
        configure_udp_recverr(&sock, local).unwrap();
        let _ = sock.try_send_to(b"probe", closed_port);
        tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        // Real `IP_RECVERR` (`ECONNREFUSED`) entry walked safely; not `EMSGSIZE` so returns `None`.
        assert_eq!(extract_udp_path_mtu(&sock, closed_port), None);
        let _ = sock.try_send_to(b"probe2", closed_port);
        tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        drain_udp_errqueue(&sock);
    }
}
