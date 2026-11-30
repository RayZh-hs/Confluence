//! Runtime-agnostic Layer 3 TUN adapter (`TunDevice`, `InMemoryTunDevice`, `TunL3Adapter`) with
//! RFC 792 ICMPv4 Fragmentation Needed & RFC 4443 ICMPv6 Packet Too Big synthesis.
//!
//! This module is 100% safe (`#![forbid(unsafe_code)]`) and 100% runtime-agnostic (zero `tokio`,
//! zero `socket2`, zero OS I/O).
//!
//! # Privilege Note
//!
//! [`TunDevice`] is a pluggable virtual/OS L3 interface abstraction and [`InMemoryTunDevice`] runs
//! completely unprivileged in-process. Binding a real OS kernel TUN interface (e.g., `/dev/net/tun`
//! on Linux or `utun` on macOS) in a custom [`TunDevice`] implementation typically requires
//! `CAP_NET_ADMIN` / root / Administrator privileges.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use confluence_core::auth::SessionAuth;
use confluence_core::channel::{ChannelCaps, DatagramLink, LinkId, MtuWatch, TrySendError};
use confluence_core::handler::DatagramEndpointHandler;
use confluence_core::runtime::{BoxFuture, TaskSpawner};
use confluence_core::{CoreError, E2eDatagram, PacketBuf};
use confluence_std_util::queue::BoundedPacketQueue;

use crate::policy::{NotifyFlag, SharedAuthAbort, SharedPolicyHook, spawn_auth_watcher};

const DEFAULT_TUN_QUEUE_CAP: usize = 64;
const IPV6_MIN_MTU: usize = 1280;

// ---------------------------------------------------------------------------
// TunDevice Trait & InMemoryTunDevice
// ---------------------------------------------------------------------------

/// Runtime-agnostic L3 TUN device interface reading and writing raw IPv4/IPv6 packets.
pub trait TunDevice: Send + Sync + 'static {
    /// Returns the device's current configured MTU in L3 IP bytes.
    fn mtu(&self) -> u16;

    /// Updates the device's configured L3 MTU when live `payload_mtu` changes.
    fn set_mtu(&self, _mtu: u16) {}

    /// Polls for the next outbound L3 IP packet emitted by the local OS/host into the tunnel.
    fn poll_read_packet(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>>;

    /// Polls until the TUN device can accept an inbound L3 IP packet (or synthesized ICMP error).
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>>;

    /// Writes an inbound L3 IP packet (or synthesized ICMP Too-Big message) into the local TUN
    /// device without blocking.
    fn try_write_packet(&self, packet: PacketBuf) -> Result<(), TrySendError>;
}

impl<T: TunDevice + ?Sized> TunDevice for Arc<T> {
    fn mtu(&self) -> u16 {
        (**self).mtu()
    }

    fn set_mtu(&self, mtu: u16) {
        (**self).set_mtu(mtu);
    }

    fn poll_read_packet(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        (**self).poll_read_packet(cx)
    }

    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        (**self).poll_write_ready(cx)
    }

    fn try_write_packet(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        (**self).try_write_packet(packet)
    }
}

/// Async convenience helpers for any [`TunDevice`].
pub trait TunDeviceExt: TunDevice {
    /// Waits for and reads the next outbound L3 IP packet from the TUN device.
    fn read_packet(&self) -> impl Future<Output = Result<PacketBuf, CoreError>> + Send + '_ {
        poll_fn(move |cx| self.poll_read_packet(cx))
    }

    /// Waits for write readiness and delivers `packet` to the TUN device.
    fn write_packet(
        &self,
        mut packet: PacketBuf,
    ) -> impl Future<Output = Result<(), CoreError>> + Send + '_ {
        async move {
            loop {
                poll_fn(|cx| self.poll_write_ready(cx)).await?;
                match self.try_write_packet(packet) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError {
                        error: CoreError::WouldBlock,
                        packet: returned,
                    }) => {
                        packet = returned;
                    }
                    Err(err) => return Err(err.error),
                }
            }
        }
    }
}

impl<T: TunDevice + ?Sized> TunDeviceExt for T {}

/// Unprivileged in-memory [`TunDevice`] backed by bounded [`BoundedPacketQueue`]s.
///
/// Paired with [`InMemoryTunPeer`] for deterministic virtual-time and L3 integration testing.
pub struct InMemoryTunDevice {
    mtu: AtomicU16,
    to_tunnel: Arc<BoundedPacketQueue>,
    from_tunnel: Arc<BoundedPacketQueue>,
}

/// Opposite host-side handle paired with [`InMemoryTunDevice`].
pub struct InMemoryTunPeer {
    device: Arc<InMemoryTunDevice>,
}

impl InMemoryTunDevice {
    /// Creates a paired `(Arc<InMemoryTunDevice>, InMemoryTunPeer)` with initial `mtu` and queue
    /// capacity `queue_cap`.
    #[must_use]
    pub fn pair(mtu: u16, queue_cap: usize) -> (Arc<Self>, InMemoryTunPeer) {
        let cap = queue_cap.max(1);
        let dev = Arc::new(Self {
            mtu: AtomicU16::new(mtu.max(1)),
            to_tunnel: Arc::new(BoundedPacketQueue::new(cap)),
            from_tunnel: Arc::new(BoundedPacketQueue::new(cap)),
        });
        let peer = InMemoryTunPeer {
            device: Arc::clone(&dev),
        };
        (dev, peer)
    }

    /// Closes both queues cleanly.
    pub fn close(&self) {
        self.to_tunnel.close();
        self.from_tunnel.close();
    }
}

impl TunDevice for InMemoryTunDevice {
    fn mtu(&self) -> u16 {
        self.mtu.load(Ordering::Acquire)
    }

    fn set_mtu(&self, mtu: u16) {
        self.mtu.store(mtu.max(1), Ordering::Release);
    }

    fn poll_read_packet(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.to_tunnel.poll_pop(cx)
    }

    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.from_tunnel.poll_push_ready(cx)
    }

    fn try_write_packet(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.from_tunnel.try_push(packet)
    }
}

impl fmt::Debug for InMemoryTunDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryTunDevice")
            .field("mtu", &self.mtu())
            .finish()
    }
}

impl InMemoryTunPeer {
    /// Returns the TUN device's current MTU.
    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.device.mtu()
    }

    /// Injects an outbound L3 IP packet from the simulated host into the TUN device.
    pub async fn inject_outbound(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.device.to_tunnel.push(packet).await
    }

    /// Attempts non-blocking injection of an outbound L3 IP packet.
    pub fn try_inject_outbound(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.device.to_tunnel.try_push(packet)
    }

    /// Receives an inbound L3 IP packet (or synthesized ICMP Too-Big message) delivered by the
    /// adapter to the host.
    pub async fn recv_inbound(&self) -> Result<PacketBuf, CoreError> {
        self.device.from_tunnel.pop().await
    }

    /// Attempts non-blocking receive of an inbound L3 IP packet.
    pub fn try_recv_inbound(&self) -> Result<PacketBuf, CoreError> {
        self.device.from_tunnel.try_pop()
    }

    /// Closes the in-memory TUN device.
    pub fn close(&self) {
        self.device.close();
    }
}

impl fmt::Debug for InMemoryTunPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryTunPeer")
            .field("mtu", &self.device.mtu())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// RFC 792 ICMPv4 Fragmentation Needed & RFC 4443 ICMPv6 Packet Too Big
// ---------------------------------------------------------------------------

/// Computes the standard RFC 1071 Internet ones'-complement checksum over `data`.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 4443 / RFC 8200 ICMPv6 checksum including the IPv6 pseudo-header.
#[must_use]
pub fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], icmpv6_payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in src.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    for pair in dst.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let len_be = (icmpv6_payload.len() as u32).to_be_bytes();
    sum += u32::from(u16::from_be_bytes([len_be[0], len_be[1]]));
    sum += u32::from(u16::from_be_bytes([len_be[2], len_be[3]]));
    sum += 58u32; // Next Header = 58 (ICMPv6)

    let mut chunks = icmpv6_payload.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesizes an RFC 792 / RFC 1191 **ICMPv4 Fragmentation Needed** (`Type 3, Code 4, Next-Hop MTU`)
/// or RFC 4443 **ICMPv6 Packet Too Big** (`Type 2, Code 0, MTU`) packet in response to an
/// oversize DF IP packet exceeding `next_hop_mtu`.
///
/// Returns `None` if `packet` is malformed, IPv4 without the DF bit set, a non-initial IPv4
/// fragment, multicast/broadcast, or already an ICMP error message (preventing ICMP error loops).
#[must_use]
pub fn synthesize_icmp_too_big(
    packet: &[u8],
    next_hop_mtu: u16,
    router_v4: Option<Ipv4Addr>,
    router_v6: Option<Ipv6Addr>,
) -> Option<Vec<u8>> {
    let first = *packet.first()?;
    let version = first >> 4;
    match version {
        4 => synthesize_icmpv4_frag_needed(packet, next_hop_mtu, router_v4),
        6 => synthesize_icmpv6_ptb(packet, next_hop_mtu, router_v6),
        _ => None,
    }
}

fn synthesize_icmpv4_frag_needed(
    packet: &[u8],
    next_hop_mtu: u16,
    router_v4: Option<Ipv4Addr>,
) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    if ihl < 20 || ihl > packet.len() {
        return None;
    }
    // Check DF bit (bit 14 of flags+frag_offset, i.e., 0x40 of byte 6) and fragment offset == 0.
    let df_set = (packet[6] & 0x40) != 0;
    if !df_set {
        return None;
    }
    let frag_offset = u16::from_be_bytes([packet[6] & 0x1F, packet[7]]);
    if frag_offset != 0 {
        return None;
    }

    let proto = packet[9];
    let orig_src = [packet[12], packet[13], packet[14], packet[15]];
    let orig_dst = [packet[16], packet[17], packet[18], packet[19]];

    // RFC 1812 §4.3.2.7: never send ICMP errors to/for multicast, broadcast, reserved
    // (>= 224.0.0.0), or "this network" (0.0.0.0/8) addresses, or in reply to ICMP errors.
    if orig_dst[0] >= 224 || orig_dst[0] == 0 || orig_src[0] >= 224 || orig_src[0] == 0 {
        return None;
    }
    if proto == 1 && packet.len() > ihl {
        let icmp_type = packet[ihl];
        if matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
            return None;
        }
    }

    let quoted_len = packet.len().min(ihl + 8);
    let total_len = 20 + 8 + quoted_len;
    let mut out = vec![0u8; total_len];

    // Outer IPv4 header (20 bytes)
    let src_ip = router_v4.map_or(orig_dst, |ip| ip.octets());
    out[0] = 0x45;
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&0u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&orig_src);
    let ip_cksum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMPv4 Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed & DF Set)
    out[20] = 3;
    out[21] = 4;
    out[22..24].copy_from_slice(&0u16.to_be_bytes());
    out[24..26].copy_from_slice(&0u16.to_be_bytes());
    out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
    out[28..].copy_from_slice(&packet[..quoted_len]);
    let icmp_cksum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());

    Some(out)
}

fn synthesize_icmpv6_ptb(
    packet: &[u8],
    next_hop_mtu: u16,
    router_v6: Option<Ipv6Addr>,
) -> Option<Vec<u8>> {
    if packet.len() < 40 {
        return None;
    }
    let next_hdr = packet[6];
    let mut orig_src = [0u8; 16];
    let mut orig_dst = [0u8; 16];
    orig_src.copy_from_slice(&packet[8..24]);
    orig_dst.copy_from_slice(&packet[24..40]);

    // RFC 4443 §2.4: never send ICMPv6 PTB for multicast destinations/sources or unspecified
    // addresses, or in response to ICMPv6 errors.
    if orig_dst[0] == 0xFF || orig_src[0] == 0xFF || orig_src == [0u8; 16] || orig_dst == [0u8; 16] {
        return None;
    }
    if next_hdr == 58 && packet.len() > 40 && packet[40] < 128 {
        return None;
    }

    let max_quoted = IPV6_MIN_MTU - 40 - 8;
    let quoted_len = packet.len().min(max_quoted);
    let icmp_len = 8 + quoted_len;
    let total_len = 40 + icmp_len;
    let mut out = vec![0u8; total_len];

    let src_ip = router_v6.map_or(orig_dst, |ip| ip.octets());
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    out[6] = 58; // ICMPv6
    out[7] = 64; // Hop Limit
    out[8..24].copy_from_slice(&src_ip);
    out[24..40].copy_from_slice(&orig_src);

    // ICMPv6 Type 2 (Packet Too Big), Code 0
    out[40] = 2;
    out[41] = 0;
    out[42..44].copy_from_slice(&0u16.to_be_bytes());
    out[44..48].copy_from_slice(&u32::from(next_hop_mtu).to_be_bytes());
    out[48..].copy_from_slice(&packet[..quoted_len]);

    let cksum = icmpv6_checksum(&src_ip, &orig_src, &out[40..]);
    out[42..44].copy_from_slice(&cksum.to_be_bytes());

    Some(out)
}

// ---------------------------------------------------------------------------
// TunL3Config, TunStats & TunL3Adapter (Originator + Destination Handler)
// ---------------------------------------------------------------------------

/// Configuration for [`TunL3Adapter`] and [`TunL3Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunL3Config {
    /// Optional local IPv4 source address stamped on synthesized ICMPv4 Fragmentation Needed
    /// packets (defaults to the rejected packet's destination IP when `None`).
    pub router_ipv4: Option<Ipv4Addr>,
    /// Optional local IPv6 source address stamped on synthesized ICMPv6 Packet Too Big packets
    /// (defaults to the rejected packet's destination IP when `None`).
    pub router_ipv6: Option<Ipv6Addr>,
    /// Capacity of the internal TUN-to-Core packet queue (default `64`).
    pub queue_cap: usize,
}

impl Default for TunL3Config {
    fn default() -> Self {
        Self {
            router_ipv4: None,
            router_ipv6: None,
            queue_cap: DEFAULT_TUN_QUEUE_CAP,
        }
    }
}

impl TunL3Config {
    /// Sets the router IPv4 source address used for synthesized ICMPv4 Fragmentation Needed packets.
    #[must_use]
    pub const fn with_router_ipv4(mut self, ip: Ipv4Addr) -> Self {
        self.router_ipv4 = Some(ip);
        self
    }

    /// Sets the router IPv6 source address used for synthesized ICMPv6 Packet Too Big packets.
    #[must_use]
    pub const fn with_router_ipv6(mut self, ip: Ipv6Addr) -> Self {
        self.router_ipv6 = Some(ip);
        self
    }

    /// Sets the internal queue capacity.
    #[must_use]
    pub fn with_queue_cap(mut self, cap: usize) -> Self {
        self.queue_cap = cap.max(1);
        self
    }
}

/// Atomic telemetry snapshot for a [`TunL3Adapter`] bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunStats {
    /// Packets forwarded from TUN -> remote Core peer.
    pub packets_out: u64,
    /// Bytes forwarded from TUN -> remote Core peer.
    pub bytes_out: u64,
    /// Packets received from remote Core peer -> TUN.
    pub packets_in: u64,
    /// Bytes received from remote Core peer -> TUN.
    pub bytes_in: u64,
    /// Oversize packets dropped because they exceeded live `payload_mtu`.
    pub mtu_drops_total: u64,
    /// ICMPv4 Fragmentation Needed / ICMPv6 Packet Too Big messages synthesized back to TUN.
    pub icmp_too_big_sent: u64,
}

#[derive(Default)]
struct TunCounters {
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    mtu_drops_total: AtomicU64,
    icmp_too_big_sent: AtomicU64,
}

impl TunCounters {
    fn snapshot(&self) -> TunStats {
        TunStats {
            packets_out: self.packets_out.load(Ordering::Acquire),
            bytes_out: self.bytes_out.load(Ordering::Acquire),
            packets_in: self.packets_in.load(Ordering::Acquire),
            bytes_in: self.bytes_in.load(Ordering::Acquire),
            mtu_drops_total: self.mtu_drops_total.load(Ordering::Acquire),
            icmp_too_big_sent: self.icmp_too_big_sent.load(Ordering::Acquire),
        }
    }
}

/// Handle to a running Originator [`TunL3Adapter`] bridge.
pub struct TunBridgeHandle {
    cancel: Arc<NotifyFlag>,
    e2e: E2eDatagram,
    counters: Arc<TunCounters>,
    live_payload_mtu: Arc<AtomicU16>,
}

impl TunBridgeHandle {
    /// Returns the live end-to-end application payload MTU currently observed by the bridge.
    #[must_use]
    pub fn live_payload_mtu(&self) -> u16 {
        self.live_payload_mtu.load(Ordering::Acquire)
    }

    /// Captures an immutable telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> TunStats {
        self.counters.snapshot()
    }

    /// Signals the TUN bridge tasks to stop cleanly and closes the underlying [`E2eDatagram`].
    pub fn shutdown(&self) {
        self.cancel.trigger();
        self.e2e.close();
    }
}

impl Drop for TunBridgeHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl fmt::Debug for TunBridgeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunBridgeHandle")
            .field("live_payload_mtu", &self.live_payload_mtu())
            .field("stats", &self.stats())
            .finish()
    }
}

/// Runtime-agnostic L3 TUN adapter supporting both Originator (`E2eDatagram`) and Destination
/// (`DatagramEndpointHandler`) modes.
#[derive(Debug, Clone, Copy)]
pub struct TunL3Adapter;

impl TunL3Adapter {
    /// Starts an Originator L3 TUN bridge pumping packets between `tun` and `e2e`, tracking
    /// `e2e.payload_mtu_watch()` live and synthesizing ICMPv4 Frag Needed / ICMPv6 PTB back to
    /// `tun` whenever an outbound DF packet exceeds `payload_mtu`.
    pub fn start_origin(
        tun: Arc<dyn TunDevice>,
        e2e: E2eDatagram,
        spawner: &dyn TaskSpawner,
        config: TunL3Config,
    ) -> TunBridgeHandle {
        let mut watch = e2e.payload_mtu_watch();
        let initial_mtu = watch.sample().max(1);
        tun.set_mtu(initial_mtu);

        let live_payload_mtu = Arc::new(AtomicU16::new(initial_mtu));
        let counters = Arc::new(TunCounters::default());
        let cancel = Arc::new(NotifyFlag::new());

        // Task 1: Watch live payload_mtu updates & teardown onset.
        let mtu_tun = Arc::clone(&tun);
        let mtu_live = Arc::clone(&live_payload_mtu);
        let mtu_cancel = Arc::clone(&cancel);
        spawner.spawn(Box::pin(async move {
            loop {
                let next = {
                    let mut cancel_fut = pin!(mtu_cancel.wait());
                    let mut changed_fut = pin!(watch.changed());
                    poll_fn(|cx| {
                        if cancel_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(val) = changed_fut.as_mut().poll(cx) {
                            return Poll::Ready(Some(val));
                        }
                        Poll::Pending
                    })
                    .await
                };
                match next {
                    Some(Some(new_mtu)) => {
                        let clamped = new_mtu.max(1);
                        mtu_live.store(clamped, Ordering::Release);
                        mtu_tun.set_mtu(clamped);
                    }
                    Some(None) | None => {
                        mtu_cancel.trigger();
                        return;
                    }
                }
            }
        }));

        // Task 2: TUN -> E2eDatagram outbound IP packets (+ ICMP Too-Big synthesis on oversize).
        let tx_tun = Arc::clone(&tun);
        let tx_e2e = e2e.clone();
        let tx_live = Arc::clone(&live_payload_mtu);
        let tx_counters = Arc::clone(&counters);
        let tx_cancel = Arc::clone(&cancel);
        let router_v4 = config.router_ipv4;
        let router_v6 = config.router_ipv6;
        spawner.spawn(Box::pin(async move {
            loop {
                let pkt = {
                    let mut cancel_fut = pin!(tx_cancel.wait());
                    let mut read_fut = pin!(tx_tun.read_packet());
                    match poll_fn(|cx| {
                        if cancel_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(res) = read_fut.as_mut().poll(cx) {
                            return Poll::Ready(Some(res));
                        }
                        Poll::Pending
                    })
                    .await
                    {
                        Some(Ok(p)) => p,
                        Some(Err(_)) | None => {
                            tx_cancel.trigger();
                            tx_e2e.close();
                            return;
                        }
                    }
                };

                let len = pkt.len();
                let current_max = usize::from(tx_live.load(Ordering::Acquire));
                if len > current_max {
                    tx_counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                    if let Some(icmp) = synthesize_icmp_too_big(
                        pkt.payload(),
                        current_max as u16,
                        router_v4,
                        router_v6,
                    ) {
                        if tx_tun.try_write_packet(PacketBuf::from_vec(icmp)).is_ok() {
                            tx_counters
                                .icmp_too_big_sent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    continue;
                }

                let send_res = {
                    let mut cancel_fut = pin!(tx_cancel.wait());
                    let mut send_fut = pin!(tx_e2e.send_wait(pkt.clone()));
                    match poll_fn(|cx| {
                        if cancel_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(res) = send_fut.as_mut().poll(cx) {
                            return Poll::Ready(Some(res));
                        }
                        Poll::Pending
                    })
                    .await
                    {
                        Some(res) => res,
                        None => return,
                    }
                };

                match send_res {
                    Ok(()) => {
                        tx_counters.packets_out.fetch_add(1, Ordering::Relaxed);
                        tx_counters
                            .bytes_out
                            .fetch_add(len as u64, Ordering::Release);
                    }
                    Err(CoreError::MessageTooLarge(max)) => {
                        let clamped = max.min(u16::MAX as usize).max(1) as u16;
                        tx_live.store(clamped, Ordering::Release);
                        tx_tun.set_mtu(clamped);
                        tx_counters.mtu_drops_total.fetch_add(1, Ordering::Relaxed);
                        if let Some(icmp) =
                            synthesize_icmp_too_big(pkt.payload(), clamped, router_v4, router_v6)
                        {
                            if tx_tun.try_write_packet(PacketBuf::from_vec(icmp)).is_ok() {
                                tx_counters
                                    .icmp_too_big_sent
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(_) => {
                        tx_cancel.trigger();
                        tx_e2e.close();
                        return;
                    }
                }
            }
        }));

        // Task 3: E2eDatagram -> TUN inbound IP packets.
        let rx_tun = tun;
        let rx_e2e = e2e.clone();
        let rx_counters = Arc::clone(&counters);
        let rx_cancel = Arc::clone(&cancel);
        spawner.spawn(Box::pin(async move {
            loop {
                let pkt = {
                    let mut cancel_fut = pin!(rx_cancel.wait());
                    let mut recv_fut = pin!(rx_e2e.recv());
                    match poll_fn(|cx| {
                        if cancel_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(res) = recv_fut.as_mut().poll(cx) {
                            return Poll::Ready(Some(res));
                        }
                        Poll::Pending
                    })
                    .await
                    {
                        Some(Ok(p)) => p,
                        Some(Err(_)) | None => {
                            rx_cancel.trigger();
                            rx_e2e.close();
                            return;
                        }
                    }
                };

                let len = pkt.len();
                let write_res = {
                    let mut cancel_fut = pin!(rx_cancel.wait());
                    let mut write_fut = pin!(rx_tun.write_packet(pkt));
                    poll_fn(|cx| {
                        if cancel_fut.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        if let Poll::Ready(res) = write_fut.as_mut().poll(cx) {
                            return Poll::Ready(Some(res));
                        }
                        Poll::Pending
                    })
                    .await
                };
                match write_res {
                    Some(Ok(())) => {}
                    Some(Err(_)) | None => {
                        rx_cancel.trigger();
                        rx_e2e.close();
                        return;
                    }
                }
                rx_counters.packets_in.fetch_add(1, Ordering::Relaxed);
                rx_counters
                    .bytes_in
                    .fetch_add(len as u64, Ordering::Release);
            }
        }));

        TunBridgeHandle {
            cancel,
            e2e,
            counters,
            live_payload_mtu,
        }
    }

    /// Creates a Seam 4 [`DatagramEndpointHandler`] (`TunL3Endpoint`) bridging confirmed inbound
    /// Datagram sessions to `tun`.
    #[must_use]
    pub fn endpoint(
        tun: Arc<dyn TunDevice>,
        spawner: Arc<dyn TaskSpawner>,
        config: TunL3Config,
    ) -> TunL3Endpoint {
        TunL3Endpoint::new(tun, spawner, config)
    }
}

/// Destination Seam 4 [`DatagramEndpointHandler`] bridging L3 IP packets between a local
/// [`TunDevice`] and Core's [`DatagramLink`] bridge.
///
/// Only a single active session may be attached to the underlying [`TunDevice`] at a time;
/// concurrent [`DatagramEndpointHandler::open`] calls while a session is attached fail closed
/// with [`CoreError::Busy`].
pub struct TunL3Endpoint {
    tun: Arc<dyn TunDevice>,
    spawner: Arc<dyn TaskSpawner>,
    config: TunL3Config,
    policy_hook: Option<SharedPolicyHook>,
    counters: Arc<TunCounters>,
    active: Arc<AtomicBool>,
}

struct ActiveTunGuard {
    active: Arc<AtomicBool>,
}

impl Drop for ActiveTunGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

impl TunL3Endpoint {
    /// Creates a `TunL3Endpoint` over `tun` driven by `spawner`.
    #[must_use]
    pub fn new(
        tun: Arc<dyn TunDevice>,
        spawner: Arc<dyn TaskSpawner>,
        config: TunL3Config,
    ) -> Self {
        Self {
            tun,
            spawner,
            config,
            policy_hook: None,
            counters: Arc::new(TunCounters::default()),
            active: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attaches a [`SharedPolicyHook`] evaluated on `open()` and reactively on `auth.changed()`.
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }

    /// Attaches an inline closure as a [`crate::policy::SessionPolicyHook`].
    #[must_use]
    pub fn with_policy_fn<F>(self, f: F) -> Self
    where
        F: Fn(&SessionAuth) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.with_policy_hook(crate::policy::policy_hook(f))
    }

    /// Captures an immutable telemetry snapshot across sessions handled by this endpoint.
    #[must_use]
    pub fn stats(&self) -> TunStats {
        self.counters.snapshot()
    }
}

impl DatagramEndpointHandler for TunL3Endpoint {
    fn open(
        &self,
        auth: SessionAuth,
        mut payload_mtu: MtuWatch,
    ) -> BoxFuture<'_, Result<Arc<dyn DatagramLink>, CoreError>> {
        Box::pin(async move {
            let shared_abort = if let Some(ref hook) = self.policy_hook {
                hook.evaluate(&auth)?;
                Some(SharedAuthAbort::new(Arc::clone(hook)))
            } else {
                None
            };

            if self
                .active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(CoreError::Busy);
            }
            let active_guard = ActiveTunGuard {
                active: Arc::clone(&self.active),
            };

            let initial_mtu = payload_mtu.sample().max(1);
            self.tun.set_mtu(initial_mtu);
            let (mtu_tx, link_mtu_watch) = MtuWatch::channel(initial_mtu);

            let cancel = Arc::new(NotifyFlag::new());
            let outbound_queue = Arc::new(BoundedPacketQueue::new(self.config.queue_cap));
            let live_mtu = Arc::new(AtomicU16::new(initial_mtu));

            let watch_guard = if let Some(ref abort) = shared_abort {
                abort.hook.evaluate(&auth)?;
                let abort_clone = Arc::clone(abort);
                let abort_queue = Arc::clone(&outbound_queue);
                let abort_cancel = Arc::clone(&cancel);
                let g = spawn_auth_watcher(
                    self.spawner.as_ref(),
                    auth,
                    Arc::clone(&abort.hook),
                    move |err| {
                        let recorded = abort_clone.record_abort(err);
                        abort_queue.close_with_error(recorded);
                        abort_cancel.trigger();
                    },
                );
                Some(g)
            } else {
                None
            };

            let link = Arc::new(TunDatagramLink {
                tun: Arc::clone(&self.tun),
                outbound_queue: Arc::clone(&outbound_queue),
                caps: ChannelCaps::dynamic(initial_mtu, false, link_mtu_watch),
                live_mtu: Arc::clone(&live_mtu),
                closed: AtomicBool::new(false),
                link_id: LinkId::allocate(),
                counters: Arc::clone(&self.counters),
                abort: shared_abort.clone(),
                cancel: Arc::clone(&cancel),
                _watch_guard: watch_guard,
                _active_guard: active_guard,
            });

            // Task 1: Watch `payload_mtu: MtuWatch` for live PMTU drops and teardown onset (`None`).
            let mtu_tun = Arc::clone(&self.tun);
            let mtu_live = Arc::clone(&live_mtu);
            let mtu_cancel = Arc::clone(&cancel);
            let mtu_queue = Arc::clone(&outbound_queue);
            let weak_link = Arc::downgrade(&link);
            self.spawner.spawn(Box::pin(async move {
                loop {
                    let next = {
                        let mut cancel_fut = pin!(mtu_cancel.wait());
                        let mut changed_fut = pin!(payload_mtu.changed());
                        poll_fn(|cx| {
                            if cancel_fut.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(None);
                            }
                            if let Poll::Ready(val) = changed_fut.as_mut().poll(cx) {
                                return Poll::Ready(Some(val));
                            }
                            Poll::Pending
                        })
                        .await
                    };
                    match next {
                        Some(Some(new_mtu)) => {
                            if mtu_cancel.is_triggered() {
                                return;
                            }
                            let clamped = new_mtu.max(1);
                            mtu_live.store(clamped, Ordering::Release);
                            mtu_tun.set_mtu(clamped);
                            mtu_tx.set(clamped);
                        }
                        Some(None) | None => {
                            if let Some(l) = weak_link.upgrade() {
                                l.close();
                            } else {
                                mtu_cancel.trigger();
                                mtu_queue.close();
                            }
                            return;
                        }
                    }
                }
            }));

            // Task 2: Pump outbound packets from TUN -> `outbound_queue` (Core `poll_recv`),
            // synthesizing ICMPv4 Frag Needed / ICMPv6 PTB back to `tun` on oversize DF packets.
            let pump_tun = Arc::clone(&self.tun);
            let pump_queue = outbound_queue;
            let pump_live = live_mtu;
            let pump_counters = Arc::clone(&self.counters);
            let pump_cancel = cancel;
            let pump_abort = shared_abort;
            let router_v4 = self.config.router_ipv4;
            let router_v6 = self.config.router_ipv6;
            self.spawner.spawn(Box::pin(async move {
                loop {
                    let pkt = {
                        let mut cancel_fut = pin!(pump_cancel.wait());
                        let mut read_fut = pin!(pump_tun.read_packet());
                        match poll_fn(|cx| {
                            if cancel_fut.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(None);
                            }
                            if let Some(ref abort) = pump_abort {
                                if abort.current_abort().is_some()
                                    || abort.notify.poll_triggered(cx).is_ready()
                                {
                                    return Poll::Ready(None);
                                }
                            }
                            if let Poll::Ready(res) = read_fut.as_mut().poll(cx) {
                                return Poll::Ready(Some(res));
                            }
                            Poll::Pending
                        })
                        .await
                        {
                            Some(Ok(p)) => p,
                            Some(Err(_)) | None => {
                                pump_queue.close();
                                return;
                            }
                        }
                    };

                    let len = pkt.len();
                    let cur_mtu = pump_live.load(Ordering::Acquire);
                    if len > usize::from(cur_mtu) {
                        pump_counters
                            .mtu_drops_total
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(icmp) =
                            synthesize_icmp_too_big(pkt.payload(), cur_mtu, router_v4, router_v6)
                        {
                            if pump_tun
                                .try_write_packet(PacketBuf::from_vec(icmp))
                                .is_ok()
                            {
                                pump_counters
                                    .icmp_too_big_sent
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }

                    match pump_queue.push(pkt).await {
                        Ok(()) => {
                            pump_counters.packets_out.fetch_add(1, Ordering::Relaxed);
                            pump_counters
                                .bytes_out
                                .fetch_add(len as u64, Ordering::Release);
                        }
                        Err(_) => return,
                    }
                }
            }));

            Ok(link as Arc<dyn DatagramLink>)
        })
    }
}

impl fmt::Debug for TunL3Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunL3Endpoint")
            .field("tun_mtu", &self.tun.mtu())
            .field("has_policy_hook", &self.policy_hook.is_some())
            .field("active", &self.active.load(Ordering::Acquire))
            .finish()
    }
}

struct TunDatagramLink {
    tun: Arc<dyn TunDevice>,
    outbound_queue: Arc<BoundedPacketQueue>,
    caps: ChannelCaps,
    live_mtu: Arc<AtomicU16>,
    closed: AtomicBool,
    link_id: LinkId,
    counters: Arc<TunCounters>,
    abort: Option<Arc<SharedAuthAbort>>,
    cancel: Arc<NotifyFlag>,
    _watch_guard: Option<crate::policy::AuthWatchGuard>,
    _active_guard: ActiveTunGuard,
}

impl TunDatagramLink {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.trigger();
            self.outbound_queue.close();
        }
    }

    fn check_alive(&self, cx: Option<&mut Context<'_>>) -> Result<(), CoreError> {
        if let Some(ref abort) = self.abort {
            if let Some(err) = abort.current_abort() {
                return Err(err);
            }
            if let Some(cx) = cx {
                if abort.notify.poll_triggered(cx).is_ready() {
                    return Err(abort.current_abort().unwrap_or(CoreError::Denied));
                }
            }
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }
        Ok(())
    }
}

impl Drop for TunDatagramLink {
    fn drop(&mut self) {
        self.close();
    }
}

impl DatagramLink for TunDatagramLink {
    fn caps(&self) -> ChannelCaps {
        self.caps.clone()
    }

    fn current_mtu(&self) -> u16 {
        self.live_mtu.load(Ordering::Acquire)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        if let Err(err) = self.check_alive(Some(cx)) {
            return Poll::Ready(Err(err));
        }
        if self.cancel.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        self.tun.poll_write_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        if let Err(err) = self.check_alive(None) {
            return Err(TrySendError::new(err, packet));
        }
        let len = packet.len();
        self.tun.try_write_packet(packet)?;
        self.counters.packets_in.fetch_add(1, Ordering::Relaxed);
        self.counters
            .bytes_in
            .fetch_add(len as u64, Ordering::Release);
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        if let Err(err) = self.check_alive(Some(cx)) {
            return Poll::Ready(Err(err));
        }
        if self.cancel.poll_triggered(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Closed));
        }
        self.outbound_queue.poll_pop(cx)
    }

    fn link_id(&self) -> LinkId {
        self.link_id
    }
}

// ---------------------------------------------------------------------------
// Unit Tests (100% Runtime-Agnostic under TestRuntime)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], payload_len: usize, df: bool) -> Vec<u8> {
        let total_len = 20 + 8 + payload_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        if df {
            pkt[6] = 0x40;
        }
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let cksum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
        // UDP header
        pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        pkt
    }

    fn build_ipv6_udp_packet(src: [u8; 16], dst: [u8; 16], payload_len: usize) -> Vec<u8> {
        let plen = 8 + payload_len;
        let mut pkt = vec![0u8; 40 + plen];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt[6] = 17; // UDP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&1234u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&53u16.to_be_bytes());
        pkt[44..46].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt
    }

    #[test]
    fn synthesize_icmpv4_frag_needed_has_exact_fields_and_checksums() {
        let df_pkt = build_ipv4_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1400, true);
        let non_df_pkt = build_ipv4_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1400, false);

        assert!(synthesize_icmp_too_big(&non_df_pkt, 1172, None, None).is_none());

        let icmp_pkt =
            synthesize_icmp_too_big(&df_pkt, 1172, Some(Ipv4Addr::new(10, 0, 0, 254)), None)
                .expect("DF packet must produce ICMPv4 Fragmentation Needed");

        // 20 B IPv4 + 8 B ICMP + (20 + 8) B quoted prefix = 56 B
        assert_eq!(icmp_pkt.len(), 56);
        assert_eq!(icmp_pkt[0], 0x45);
        assert_eq!(icmp_pkt[9], 1); // ICMP
        assert_eq!(&icmp_pkt[12..16], &[10, 0, 0, 254]);
        assert_eq!(&icmp_pkt[16..20], &[10, 0, 0, 1]);
        assert_eq!(internet_checksum(&icmp_pkt[..20]), 0);

        // ICMP Type 3, Code 4, Next-Hop MTU = 1172
        assert_eq!(icmp_pkt[20], 3);
        assert_eq!(icmp_pkt[21], 4);
        assert_eq!(u16::from_be_bytes([icmp_pkt[26], icmp_pkt[27]]), 1172);
        assert_eq!(&icmp_pkt[28..], &df_pkt[..28]);
        assert_eq!(internet_checksum(&icmp_pkt[20..]), 0);
    }

    #[test]
    fn synthesize_icmpv6_packet_too_big_has_exact_fields_and_pseudo_checksum() {
        let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
        let router = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xfe);

        let v6_pkt = build_ipv6_udp_packet(src, dst, 1400);
        let ptb = synthesize_icmp_too_big(&v6_pkt, 1200, None, Some(router))
            .expect("IPv6 oversize packet must produce ICMPv6 Packet Too Big");

        // Capped to <= 1280 B (IPv6 minimum MTU)
        assert!(ptb.len() <= IPV6_MIN_MTU);
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58); // ICMPv6
        assert_eq!(&ptb[8..24], &router.octets());
        assert_eq!(&ptb[24..40], &src);

        // ICMPv6 Type 2, Code 0, MTU = 1200
        assert_eq!(ptb[40], 2);
        assert_eq!(ptb[41], 0);
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1200
        );

        // Pseudo-header checksum verification: computing checksum over valid packet yields 0!
        assert_eq!(icmpv6_checksum(&router.octets(), &src, &ptb[40..]), 0);
    }

    #[test]
    fn se08_synthesize_icmp_rejects_multicast_broadcast_and_network_zero_addresses() {
        let unicast_v4 = [10, 0, 0, 2];
        let invalid_v4_sources: &[[u8; 4]] = &[
            [224, 0, 0, 1],
            [239, 255, 255, 250],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
            [0, 1, 2, 3],
            [0, 0, 0, 0],
        ];
        for &bad_src in invalid_v4_sources {
            let pkt = build_ipv4_udp_packet(bad_src, unicast_v4, 1400, true);
            assert!(
                synthesize_icmp_too_big(&pkt, 1172, None, None).is_none(),
                "IPv4 orig_src {bad_src:?} must not synthesize ICMPv4 Frag Needed"
            );
        }

        let invalid_v4_dsts: &[[u8; 4]] = &[
            [224, 0, 0, 1],
            [255, 255, 255, 255],
            [0, 1, 2, 3],
            [0, 0, 0, 0],
        ];
        for &bad_dst in invalid_v4_dsts {
            let pkt = build_ipv4_udp_packet([10, 0, 0, 1], bad_dst, 1400, true);
            assert!(
                synthesize_icmp_too_big(&pkt, 1172, None, None).is_none(),
                "IPv4 orig_dst {bad_dst:?} must not synthesize ICMPv4 Frag Needed"
            );
        }

        let unicast_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
        let mcast_v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets();
        let unspec_v6 = Ipv6Addr::UNSPECIFIED.octets();

        for bad_src in [mcast_v6, unspec_v6] {
            let pkt = build_ipv6_udp_packet(bad_src, unicast_v6, 1400);
            assert!(
                synthesize_icmp_too_big(&pkt, 1200, None, None).is_none(),
                "IPv6 orig_src {bad_src:?} must not synthesize ICMPv6 PTB"
            );
        }
        for bad_dst in [mcast_v6, unspec_v6] {
            let pkt = build_ipv6_udp_packet(unicast_v6, bad_dst, 1400);
            assert!(
                synthesize_icmp_too_big(&pkt, 1200, None, None).is_none(),
                "IPv6 orig_dst {bad_dst:?} must not synthesize ICMPv6 PTB"
            );
        }
    }
}
