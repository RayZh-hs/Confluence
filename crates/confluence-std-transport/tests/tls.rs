//! Integration tests for executor-neutral sans-IO `tls` (rustls TLS 1.3):
//! concurrent bidirectional split-half transfer under backpressure (verifying `DualWaker`
//! shared-writer coordination) using dynamically generated self-signed certs via `rcgen`,
//! strictly on `TestRuntime` with zero `tokio`.

#![cfg(feature = "tls")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::time::Duration;
use std::sync::{Arc, Mutex};

use confluence_core::CoreError;
use confluence_core::channel::{
    ChannelCaps, IntoStreamHalves, StreamCarrier, StreamListener, StreamReadExt, StreamWriteExt,
};
use confluence_core::constants::STREAM_CHUNK;
use confluence_core::testing::TestRuntime;
use confluence_std_transport::tls::{
    ServerNameSelector, TlsConfig, TlsStreamCarrier, TlsStreamListener, tls13_client_config,
    tls13_server_config,
};
use confluence_std_util::queue::{ByteRingPipe, PipeStream};
use rustls::ProtocolVersion;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

// ---------------------------------------------------------------------------
// Small-Buffer `ByteRingPipe` Carrier/Listener (forces write backpressure!)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PipeCarrier {
    tx: Arc<Mutex<Vec<PipeStream>>>,
    wake_tx: Arc<async_channel_lite::Sender<PipeStream>>,
    pipe_cap: usize,
}

mod async_channel_lite {
    use core::future::poll_fn;
    use core::task::{Poll, Waker};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use confluence_core::CoreError;

    struct Inner<T> {
        q: VecDeque<T>,
        closed: bool,
        waker: Option<Waker>,
    }

    pub struct Sender<T>(Arc<Mutex<Inner<T>>>);
    pub struct Receiver<T>(Arc<Mutex<Inner<T>>>);

    pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Mutex::new(Inner {
            q: VecDeque::new(),
            closed: false,
            waker: None,
        }));
        (Sender(Arc::clone(&inner)), Receiver(inner))
    }

    impl<T> Sender<T> {
        pub fn send(&self, item: T) -> Result<(), CoreError> {
            let w = {
                let mut st = self.0.lock().unwrap();
                if st.closed {
                    return Err(CoreError::Closed);
                }
                st.q.push_back(item);
                st.waker.take()
            };
            if let Some(w) = w {
                w.wake();
            }
            Ok(())
        }
    }

    impl<T> Receiver<T> {
        pub async fn recv(&self) -> Result<T, CoreError> {
            poll_fn(|cx| {
                let mut st = self.0.lock().unwrap();
                if let Some(item) = st.q.pop_front() {
                    return Poll::Ready(Ok(item));
                }
                if st.closed {
                    return Poll::Ready(Err(CoreError::Closed));
                }
                st.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }
}

struct PipeListener {
    rx: async_channel_lite::Receiver<PipeStream>,
}

fn pipe_channel(pipe_cap: usize) -> (PipeCarrier, PipeListener) {
    let (tx, rx) = async_channel_lite::channel();
    (
        PipeCarrier {
            tx: Arc::new(Mutex::new(Vec::new())),
            wake_tx: Arc::new(tx),
            pipe_cap,
        },
        PipeListener { rx },
    )
}

impl StreamCarrier for PipeCarrier {
    type Stream = PipeStream;

    fn caps(&self) -> ChannelCaps {
        ChannelCaps::fixed(32_768, true)
    }

    async fn dial_stream(&self, _locator: &[u8]) -> Result<Self::Stream, CoreError> {
        let _ = &self.tx;
        let (a, b) = ByteRingPipe::with_config(
            self.pipe_cap,
            ChannelCaps::fixed(32_768, true),
            ChannelCaps::fixed(32_768, true),
            [0xAA; 16],
            [0xBB; 16],
        );
        self.wake_tx.send(b)?;
        Ok(a)
    }
}

impl StreamListener for PipeListener {
    type Stream = PipeStream;

    async fn accept(&self) -> Result<Self::Stream, CoreError> {
        self.rx.recv().await
    }
}

fn generate_self_signed_tls_configs(
    subject_alt_names: Vec<String>,
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names).unwrap();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let client_cfg = tls13_client_config(roots).unwrap();
    let server_cfg = tls13_server_config(vec![cert_der], key_der).unwrap();
    (client_cfg, server_cfg)
}

#[test]
fn tls_concurrent_bidirectional_split_half_transfer_under_backpressure() {
    let tr = TestRuntime::new();
    let (client_cfg, server_cfg) = generate_self_signed_tls_configs(vec!["localhost".into()]);

    // Deliberately tiny 4 KiB pipe to trigger concurrent read/write backpressure & DualWaker!
    let (pipe_c, pipe_l) = pipe_channel(4096);

    let carrier = TlsStreamCarrier::new(
        pipe_c,
        client_cfg,
        ServerNameSelector::Fixed(ServerName::try_from("localhost").unwrap()),
        TlsConfig::default(),
        tr.runtime.clone(),
    );
    let listener =
        TlsStreamListener::new(pipe_l, server_cfg, TlsConfig::default(), tr.runtime.clone());

    // `caps()` MUST clamp to `STREAM_CHUNK` while preserving `reliable_underlay == true`.
    assert_eq!(carrier.caps().mtu(), STREAM_CHUNK as u16);
    assert!(carrier.caps().reliable_underlay());

    let c_slot = Arc::new(Mutex::new(None));
    let s_slot = Arc::new(Mutex::new(None));
    let c_slot2 = Arc::clone(&c_slot);
    let s_slot2 = Arc::clone(&s_slot);
    let c2 = carrier.clone();
    let l2 = listener.clone();

    tr.runtime.spawner.spawn(Box::pin(async move {
        *s_slot2.lock().unwrap() = Some(l2.accept().await.unwrap());
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *c_slot2.lock().unwrap() = Some(c2.dial_stream(b"localhost:4433").await.unwrap());
    }));
    tr.drive_until_idle();

    let c_stream = c_slot.lock().unwrap().take().expect("client TLS connected");
    let s_stream = s_slot.lock().unwrap().take().expect("server TLS accepted");
    assert_eq!(c_stream.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(s_stream.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(c_stream.caps().mtu(), STREAM_CHUNK as u16);
    assert!(c_stream.caps().reliable_underlay());
    assert_eq!(c_stream.source_tag(), [0xAA; 16]);
    assert_eq!(s_stream.source_tag(), [0xBB; 16]);

    // Split both ends and drive all 4 tasks concurrently with 128 KiB per direction!
    let (mut c_rd, mut c_wr) = c_stream.into_halves();
    let (mut s_rd, mut s_wr) = s_stream.into_halves();

    let payload_c2s: Vec<u8> = (0..131_072usize).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let payload_s2c: Vec<u8> = (0..131_072usize)
        .map(|i| ((i * 17 + 5) & 0xFF) as u8)
        .collect();

    let got_s = Arc::new(Mutex::new(Vec::new()));
    let got_c = Arc::new(Mutex::new(Vec::new()));
    let got_s2 = Arc::clone(&got_s);
    let got_c2 = Arc::clone(&got_c);
    let p_c2s = payload_c2s.clone();
    let p_s2c = payload_s2c.clone();

    let done_flags = Arc::new(Mutex::new([false; 4]));
    let df0 = Arc::clone(&done_flags);
    let df1 = Arc::clone(&done_flags);
    let df2 = Arc::clone(&done_flags);
    let df3 = Arc::clone(&done_flags);

    tr.runtime.spawner.spawn(Box::pin(async move {
        for chunk in p_c2s.chunks(3000) {
            c_wr.write_all(chunk).await.unwrap();
        }
        c_wr.shutdown().await.unwrap();
        df0.lock().unwrap()[0] = true;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        for chunk in p_s2c.chunks(2700) {
            s_wr.write_all(chunk).await.unwrap();
        }
        s_wr.shutdown().await.unwrap();
        df1.lock().unwrap()[1] = true;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        let mut buf = [0u8; 4096];
        loop {
            let n = s_rd.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got_s2.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        df2.lock().unwrap()[2] = true;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        let mut buf = [0u8; 4096];
        loop {
            let n = c_rd.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got_c2.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        df3.lock().unwrap()[3] = true;
    }));

    tr.drive_until_idle();

    assert_eq!(*done_flags.lock().unwrap(), [true, true, true, true]);
    assert_eq!(*got_s.lock().unwrap(), payload_c2s);
    assert_eq!(*got_c.lock().unwrap(), payload_s2c);
}

#[test]
fn tls_rejects_untrusted_certificate() {
    let tr = TestRuntime::new();
    let (_good_client_cfg, server_cfg) = generate_self_signed_tls_configs(vec!["localhost".into()]);
    let (other_client_cfg, _other_server_cfg) =
        generate_self_signed_tls_configs(vec!["other.local".into()]);

    let (pipe_c, pipe_l) = pipe_channel(8192);
    let carrier = TlsStreamCarrier::new(
        pipe_c,
        other_client_cfg,
        ServerNameSelector::Fixed(ServerName::try_from("localhost").unwrap()),
        TlsConfig {
            handshake_timeout: Duration::from_secs(2),
            ..TlsConfig::default()
        },
        tr.runtime.clone(),
    );
    let listener =
        TlsStreamListener::new(pipe_l, server_cfg, TlsConfig::default(), tr.runtime.clone());

    let err_slot = Arc::new(Mutex::new(None));
    let err_slot2 = Arc::clone(&err_slot);
    let l2 = listener.clone();
    tr.runtime.spawner.spawn(Box::pin(async move {
        let _ = l2.accept().await;
    }));
    tr.runtime.spawner.spawn(Box::pin(async move {
        *err_slot2.lock().unwrap() =
            Some(carrier.dial_stream(b"localhost:4433").await.unwrap_err());
    }));
    tr.drive_until_idle();

    assert_eq!(
        *err_slot.lock().unwrap(),
        Some(CoreError::Authentication),
        "untrusted server cert must fail TLS handshake with CoreError::Authentication"
    );
}
