//! Integration tests verifying `PadPolicy` forwarding and `.with_pad_policy(...)` overrides
//! through stacked Seam 1 vertical decorators and cross-plane adapters:
//! - Stream stack: `MuxStream<NoiseLinkStream<TlsStream<BaseStream>>>`
//! - Datagram stack: `NoiseLinkDatagram<Pmtu<BaseDatagram>>`
//! - Cross-plane adapters: `StreamOverDgram`, `DgramOverStream`, `StripedStreamDatagram`

#![cfg(all(
    feature = "noise",
    feature = "tls",
    feature = "mux",
    feature = "pmtu",
    feature = "stream-over-dgram",
    feature = "dgram-over-stream",
))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::future::poll_fn;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use confluence_core::channel::{
    ChannelCaps, DatagramCarrier, DatagramLink, DatagramListener, IntoStreamHalves, PadFrameKind,
    PadPolicy, StreamCarrier, StreamListener, TrySendError,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::testing::{MemoryDatagramCarrier, MemoryDatagramLink, MemoryDatagramListener, TestRuntime, memory_datagram_channel};
use confluence_core::{CoreError, LinkId, PacketBuf};
use confluence_std_transport::dgram_over_stream::{
    DgramOverStreamCarrier, DgramOverStreamConfig, DgramOverStreamListener, StripedConfig,
    StripedStreamDatagramCarrier, StripedStreamDatagramListener,
};
use confluence_std_transport::mux::{MuxConfig, MuxStreamCarrier, MuxStreamListener};
use confluence_std_transport::noise::{
    LinkKeypair, NoiseLinkConfig, NoiseLinkDatagramCarrier, NoiseLinkDatagramListener,
    NoiseLinkStreamCarrier, NoiseLinkStreamListener, PeerKeyPolicy,
};
use confluence_std_transport::pmtu::{PmtuCarrier, PmtuConfig, PmtuListener};
use confluence_std_transport::stream_over_dgram::{
    SodConfig, StreamOverDgramCarrier, StreamOverDgramListener,
};
use confluence_std_transport::tls::{
    ServerNameSelector, TlsConfig, TlsStreamCarrier, TlsStreamListener, tls13_client_config,
    tls13_server_config,
};
use confluence_std_util::pad::FixedPadPolicy;
use confluence_std_util::queue::{ByteRingPipe, PipeRead, PipeStream, PipeWrite};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

// ---------------------------------------------------------------------------
// Base Stream & Datagram Channels Carrying a Configurable `PadPolicy`
// ---------------------------------------------------------------------------

struct PaddedPipeStream {
    inner: PipeStream,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl IntoStreamHalves for PaddedPipeStream {
    type Read = PipeRead;
    type Write = PipeWrite;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad.clone()
    }

    fn into_halves(self) -> (Self::Read, Self::Write) {
        self.inner.into_halves()
    }
}

struct PipeAcceptQ {
    items: VecDeque<PaddedPipeStream>,
    waker: Option<Waker>,
}

#[derive(Clone)]
struct PaddedStreamCarrier {
    q: Arc<Mutex<PipeAcceptQ>>,
    client_pad: Option<Arc<dyn PadPolicy>>,
    server_pad: Option<Arc<dyn PadPolicy>>,
}

struct PaddedStreamListener {
    q: Arc<Mutex<PipeAcceptQ>>,
}

fn padded_stream_channel(
    client_pad: Option<Arc<dyn PadPolicy>>,
    server_pad: Option<Arc<dyn PadPolicy>>,
) -> (PaddedStreamCarrier, PaddedStreamListener) {
    let q = Arc::new(Mutex::new(PipeAcceptQ {
        items: VecDeque::new(),
        waker: None,
    }));
    (
        PaddedStreamCarrier {
            q: Arc::clone(&q),
            client_pad,
            server_pad,
        },
        PaddedStreamListener { q },
    )
}

impl StreamCarrier for PaddedStreamCarrier {
    type Stream = PaddedPipeStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(STREAM_CHUNK as u16, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let (a, b) = ByteRingPipe::with_config(
            65_536,
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            ChannelCaps::fixed(STREAM_CHUNK as u16, true),
            [0x55; 16],
            [0x55; 16],
        );
        let w = {
            let mut st = self.q.lock().unwrap();
            st.items.push_back(PaddedPipeStream {
                inner: b,
                pad: self.server_pad.clone(),
            });
            st.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
        Ok(PaddedPipeStream {
            inner: a,
            pad: self.client_pad.clone(),
        })
    }
}

impl StreamListener for PaddedStreamListener {
    type Stream = PaddedPipeStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        poll_fn(|cx| {
            let mut st = self.q.lock().unwrap();
            if let Some(item) = st.items.pop_front() {
                return Poll::Ready(Ok(item));
            }
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

struct PaddedDatagramLink {
    inner: Arc<MemoryDatagramLink>,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl DatagramLink for PaddedDatagramLink {
    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), CoreError>> {
        self.inner.poll_send_ready(cx)
    }

    fn try_send(&self, packet: PacketBuf) -> Result<(), TrySendError> {
        self.inner.try_send(packet)
    }

    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<PacketBuf, CoreError>> {
        self.inner.poll_recv(cx)
    }

    fn source_tag(&self) -> [u8; 16] {
        self.inner.source_tag()
    }

    fn link_id(&self) -> LinkId {
        self.inner.link_id()
    }

    fn pad_policy(&self) -> Option<Arc<dyn PadPolicy>> {
        self.pad.clone()
    }
}

struct PaddedDatagramCarrier {
    inner: MemoryDatagramCarrier,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl DatagramCarrier for PaddedDatagramCarrier {
    type Link = PaddedDatagramLink;

    fn caps(&self) -> ChannelCaps {
        self.inner.caps()
    }

    async fn open_link(&self, locator: &[u8]) -> Result<Self::Link, CoreError> {
        let inner = self.inner.open_link(locator).await?;
        Ok(PaddedDatagramLink {
            inner,
            pad: self.pad.clone(),
        })
    }
}

struct PaddedDatagramListener {
    inner: MemoryDatagramListener,
    pad: Option<Arc<dyn PadPolicy>>,
}

impl DatagramListener for PaddedDatagramListener {
    type Link = PaddedDatagramLink;

    async fn accept_link(&self) -> Result<Self::Link, CoreError> {
        let inner = self.inner.accept_link().await?;
        Ok(PaddedDatagramLink {
            inner,
            pad: self.pad.clone(),
        })
    }
}

fn padded_datagram_channel(
    mtu: u16,
    client_pad: Option<Arc<dyn PadPolicy>>,
    server_pad: Option<Arc<dyn PadPolicy>>,
) -> (PaddedDatagramCarrier, PaddedDatagramListener) {
    let (c, l, _) = memory_datagram_channel(mtu);
    (
        PaddedDatagramCarrier {
            inner: c,
            pad: client_pad,
        },
        PaddedDatagramListener {
            inner: l,
            pad: server_pad,
        },
    )
}

fn pad_of(policy: Option<Arc<dyn PadPolicy>>) -> Option<usize> {
    policy.map(|p| p.pad_len(PadFrameKind::Setup, 0, 100))
}

fn generate_tls_configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (
        tls13_client_config(roots).unwrap(),
        tls13_server_config(vec![cert_der], key_der).unwrap(),
    )
}

// ---------------------------------------------------------------------------
// 1. Stacked Stream Decorators: Mux < Noise < TLS < Base
// ---------------------------------------------------------------------------

#[test]
fn stacked_stream_decorators_forward_and_override_pad_policy() {
    let tr = TestRuntime::new();
    let (tls_c_cfg, tls_s_cfg) = generate_tls_configs();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    // Case A: Transparent forwarding all the way through TLS -> Noise -> Mux!
    let base_c_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(29));
    let base_s_pad: Arc<dyn PadPolicy> = Arc::new(FixedPadPolicy::uniform(47));
    let (raw_c, raw_l) = padded_stream_channel(Some(base_c_pad), Some(base_s_pad));

    let tls_c = TlsStreamCarrier::new(
        raw_c,
        Arc::clone(&tls_c_cfg),
        ServerNameSelector::Fixed(ServerName::try_from("localhost").unwrap()),
        TlsConfig::default(),
        tr.runtime.clone(),
    );
    let tls_l = TlsStreamListener::new(
        raw_l,
        Arc::clone(&tls_s_cfg),
        TlsConfig::default(),
        tr.runtime.clone(),
    );

    let noise_c = test_noise_st_carrier(
        tls_c,
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let noise_l = test_noise_st_listener(
        tls_l,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let mux_c = MuxStreamCarrier::new(noise_c, MuxConfig::default(), tr.runtime.clone());
    let mux_l = MuxStreamListener::new(noise_l, MuxConfig::default(), tr.runtime.clone());

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    let mc2 = mux_c.clone();
    let ml2 = mux_l.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(ml2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(mc2.dial_stream(b"stacked").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_stream = c_slot.lock().unwrap().take().unwrap();
    let s_stream = s_slot.lock().unwrap().take().unwrap();
    assert_eq!(pad_of(c_stream.pad_policy()), Some(29));
    assert_eq!(pad_of(s_stream.pad_policy()), Some(47));

    // Case B: Mid-stack override (`TlsStream::with_pad_policy(Some(71))`) propagates through
    // Noise -> Mux, while explicit `with_pad_policy(None)` on server Mux clears it to `None`!
    let (raw_c2, raw_l2) = padded_stream_channel(
        Some(Arc::new(FixedPadPolicy::uniform(13))),
        Some(Arc::new(FixedPadPolicy::uniform(17))),
    );
    let tls_c2 = TlsStreamCarrier::new(
        raw_c2,
        tls_c_cfg,
        ServerNameSelector::Fixed(ServerName::try_from("localhost").unwrap()),
        TlsConfig::default(),
        tr.runtime.clone(),
    )
    .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(71))));
    let tls_l2 = TlsStreamListener::new(raw_l2, tls_s_cfg, TlsConfig::default(), tr.runtime.clone())
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(73))));

    let noise_c2 = test_noise_st_carrier(
        tls_c2,
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let noise_l2 = test_noise_st_listener(
        tls_l2,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let mux_c2 = MuxStreamCarrier::new(noise_c2, MuxConfig::default(), tr.runtime.clone());
    let mux_l2 = MuxStreamListener::new(noise_l2, MuxConfig::default(), tr.runtime.clone())
        .with_pad_policy(None);

    let c_slot2 = Arc::new(Mutex::new(None));
    let s_slot2 = Arc::new(Mutex::new(None));
    let cs2 = Arc::clone(&c_slot2);
    let ss2 = Arc::clone(&s_slot2);
    let mc3 = mux_c2.clone();
    let ml3 = mux_l2.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss2.lock().unwrap() = Some(ml3.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs2.lock().unwrap() = Some(mc3.dial_stream(b"override").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(c_slot2.lock().unwrap().take().unwrap().pad_policy()), Some(71));
    assert_eq!(pad_of(s_slot2.lock().unwrap().take().unwrap().pad_policy()), None);
}

// ---------------------------------------------------------------------------
// 2. Stacked Datagram Decorators: Noise < PMTU < Base
// ---------------------------------------------------------------------------

#[test]
fn stacked_datagram_decorators_forward_and_override_pad_policy() {
    let tr = TestRuntime::new();
    let client_kp = LinkKeypair::generate();
    let server_kp = LinkKeypair::generate();

    // Case A: Transparent forwarding through Pmtu -> NoiseDatagram!
    let (raw_c, raw_l) = padded_datagram_channel(
        1400,
        Some(Arc::new(FixedPadPolicy::uniform(31))),
        Some(Arc::new(FixedPadPolicy::uniform(59))),
    );
    let pmtu_c = PmtuCarrier::new(raw_c, PmtuConfig::default(), tr.runtime.clone());
    let pmtu_l = PmtuListener::new(raw_l, PmtuConfig::default(), tr.runtime.clone());

    let noise_c = test_noise_dg_carrier(
        pmtu_c,
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let noise_l = test_noise_dg_listener(
        pmtu_l,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(noise_l.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(noise_c.open_link(b"dg-stack").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(c_slot.lock().unwrap().take().unwrap().pad_policy()), Some(31));
    assert_eq!(pad_of(s_slot.lock().unwrap().take().unwrap().pad_policy()), Some(59));

    // Case B: Override on Pmtu (`Some(83)`) propagates to Noise, while `Noise::with_pad_policy(None)` clears server!
    let (raw_c2, raw_l2) = padded_datagram_channel(
        1400,
        Some(Arc::new(FixedPadPolicy::uniform(11))),
        Some(Arc::new(FixedPadPolicy::uniform(19))),
    );
    let pmtu_c2 = PmtuCarrier::new(raw_c2, PmtuConfig::default(), tr.runtime.clone())
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(83))));
    let pmtu_l2 = PmtuListener::new(raw_l2, PmtuConfig::default(), tr.runtime.clone());
    let noise_c2 = test_noise_dg_carrier(
        pmtu_c2,
        client_kp.clone(),
        server_kp.public_key(),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    );
    let noise_l2 = test_noise_dg_listener(
        pmtu_l2,
        server_kp.clone(),
        PeerKeyPolicy::AllowedKeys(vec![client_kp.public_key()]),
        NoiseLinkConfig::default(),
        tr.runtime.clone(),
    )
    .with_pad_policy(None);

    let c_slot2 = Arc::new(Mutex::new(None));
    let s_slot2 = Arc::new(Mutex::new(None));
    let cs2 = Arc::clone(&c_slot2);
    let ss2 = Arc::clone(&s_slot2);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss2.lock().unwrap() = Some(noise_l2.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs2.lock().unwrap() = Some(noise_c2.open_link(b"dg-override").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(c_slot2.lock().unwrap().take().unwrap().pad_policy()), Some(83));
    assert_eq!(pad_of(s_slot2.lock().unwrap().take().unwrap().pad_policy()), None);
}

// ---------------------------------------------------------------------------
// 3. Cross-Plane Adapters: StreamOverDgram, DgramOverStream, StripedStreamDatagram
// ---------------------------------------------------------------------------

#[test]
fn cross_plane_adapters_forward_and_override_pad_policy() {
    let tr = TestRuntime::new();

    // 3a. StreamOverDgram forwards inner DatagramLink pad_policy & respects overrides.
    let (dg_c, dg_l) = padded_datagram_channel(
        1400,
        Some(Arc::new(FixedPadPolicy::uniform(41))),
        Some(Arc::new(FixedPadPolicy::uniform(43))),
    );
    let sod_c = StreamOverDgramCarrier::new(dg_c, SodConfig::default(), tr.runtime.clone());
    let sod_l = StreamOverDgramListener::new(dg_l, SodConfig::default(), tr.runtime.clone())
        .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(97))));

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let cs = Arc::clone(&c_slot);
    let ss = Arc::clone(&s_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *ss.lock().unwrap() = Some(sod_l.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *cs.lock().unwrap() = Some(sod_c.dial_stream(b"sod").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(c_slot.lock().unwrap().take().unwrap().pad_policy()), Some(41));
    assert_eq!(pad_of(s_slot.lock().unwrap().take().unwrap().pad_policy()), Some(97));

    // 3b. DgramOverStream (single-lane) forwards inner Stream pad_policy & respects overrides.
    let (st_c, st_l) = padded_stream_channel(
        Some(Arc::new(FixedPadPolicy::uniform(61))),
        Some(Arc::new(FixedPadPolicy::uniform(67))),
    );
    let dos_c = DgramOverStreamCarrier::new(
        st_c,
        DgramOverStreamConfig::default(),
        tr.runtime.clone(),
    )
    .with_pad_policy(Some(Arc::new(FixedPadPolicy::uniform(101))));
    let dos_l = DgramOverStreamListener::new(
        st_l,
        DgramOverStreamConfig::default(),
        tr.runtime.clone(),
    );

    let dc_slot = Arc::new(Mutex::new(None));
    let ds_slot = Arc::new(Mutex::new(None));
    let dcs = Arc::clone(&dc_slot);
    let dss = Arc::clone(&ds_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *dss.lock().unwrap() = Some(dos_l.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *dcs.lock().unwrap() = Some(dos_c.open_link(b"dos").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(dc_slot.lock().unwrap().take().unwrap().pad_policy()), Some(101));
    assert_eq!(pad_of(ds_slot.lock().unwrap().take().unwrap().pad_policy()), Some(67));

    // 3c. StripedStreamDatagram forwards inner Stream pad_policy & respects overrides.
    let (sst_c, sst_l) = padded_stream_channel(
        Some(Arc::new(FixedPadPolicy::uniform(89))),
        Some(Arc::new(FixedPadPolicy::uniform(91))),
    );
    let striped_c = StripedStreamDatagramCarrier::new(
        sst_c,
        StripedConfig {
            lanes: 2,
            ..StripedConfig::default()
        },
        tr.runtime.clone(),
    );
    let striped_l = StripedStreamDatagramListener::new(
        sst_l,
        StripedConfig {
            lanes: 2,
            ..StripedConfig::default()
        },
        tr.runtime.clone(),
    )
    .with_pad_policy(None);

    let sc_slot = Arc::new(Mutex::new(None));
    let ss_slot = Arc::new(Mutex::new(None));
    let scs = Arc::clone(&sc_slot);
    let sss = Arc::clone(&ss_slot);
    tr.runtime.spawner.spawn(Box::pin(async move {
        *sss.lock().unwrap() = Some(striped_l.accept_link().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *scs.lock().unwrap() = Some(striped_c.open_link(b"striped").await.unwrap());
    }));
    tr.drive_until_idle();

    assert_eq!(pad_of(sc_slot.lock().unwrap().take().unwrap().pad_policy()), Some(89));
    assert_eq!(pad_of(ss_slot.lock().unwrap().take().unwrap().pad_policy()), None);
}

#[allow(dead_code)]
fn test_noise_dg_carrier<C: confluence_core::channel::DatagramCarrier>(
    inner: C,
    local_key: LinkKeypair,
    responder_pk: confluence_core::PublicKey,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkDatagramCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    NoiseLinkDatagramCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

#[allow(dead_code)]
fn test_noise_dg_listener<L: confluence_core::channel::DatagramListener>(
    inner: L,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkDatagramListener<L> {
    let psks = std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    NoiseLinkDatagramListener::new(inner, local_key, policy, psks, config, runtime)
}

#[allow(dead_code)]
fn test_noise_st_carrier<C: confluence_core::channel::StreamCarrier>(
    inner: C,
    local_key: LinkKeypair,
    responder_pk: confluence_core::PublicKey,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkStreamCarrier<C> {
    let psk = confluence_core::testing::TestPairwisePsks::pair_psk(local_key.public_key(), responder_pk);
    NoiseLinkStreamCarrier::new(inner, local_key, responder_pk, psk, config, runtime)
}

#[allow(dead_code)]
fn test_noise_st_listener<L: confluence_core::channel::StreamListener>(
    inner: L,
    local_key: LinkKeypair,
    policy: PeerKeyPolicy,
    config: NoiseLinkConfig,
    runtime: confluence_core::runtime::Runtime,
) -> NoiseLinkStreamListener<L> {
    let psks = std::sync::Arc::new(confluence_core::testing::TestPairwisePsks::for_scope(local_key.public_key()));
    NoiseLinkStreamListener::new(inner, local_key, policy, psks, config, runtime)
}
