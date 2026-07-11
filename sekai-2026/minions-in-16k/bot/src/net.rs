/// Network layer: QUIC connection with 16-byte instance-id prefix shim
///
/// Every UDP datagram sent to the server is prefixed with the 16-byte binary
/// instance-id. Inbound datagrams have the same 16-byte prefix stripped.
/// Implemented via a custom quinn AsyncUdpSocket.

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use anyhow::Result;
use quinn::{
    self,
    udp::{RecvMeta, Transmit, UdpSocketState},
    AsyncUdpSocket, UdpPoller,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use tokio::{io::Interest, net::UdpSocket};

const ALPN: &[u8] = b"minions/0";
pub const PREFIX_LEN: usize = 16;

// ── TLS: accept any cert ──────────────────────────────────────────────────────

#[derive(Debug)]
struct SkipVerify(Arc<rustls::crypto::CryptoProvider>);

impl SkipVerify {
    fn new() -> Arc<Self> {
        Arc::new(Self(Arc::new(rustls::crypto::ring::default_provider())))
    }
}

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── Prefix-shim UDP socket ────────────────────────────────────────────────────

/// Wraps a tokio UdpSocket, prepending `prefix` on send and optionally stripping on recv.
pub struct PrefixSocket {
    inner: UdpSocket,
    state: UdpSocketState,
    prefix: [u8; PREFIX_LEN],
    /// If true, strip PREFIX_LEN bytes from every received datagram.
    /// Set false if the server/router does NOT prepend the prefix in responses.
    pub strip_recv: bool,
}

impl fmt::Debug for PrefixSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixSocket")
            .field("prefix", &hex::encode(self.prefix))
            .finish_non_exhaustive()
    }
}

impl PrefixSocket {
    pub fn new(inner: UdpSocket, prefix: [u8; PREFIX_LEN], strip_recv: bool) -> io::Result<Self> {
        let state = UdpSocketState::new(quinn::udp::UdpSockRef::from(&inner))?;
        Ok(Self {
            inner,
            state,
            prefix,
            strip_recv,
        })
    }
}

impl AsyncUdpSocket for PrefixSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PrefixPoller { sock: self })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // Prepend the 16-byte prefix to the datagram contents
        let mut prefixed = Vec::with_capacity(PREFIX_LEN + transmit.contents.len());
        prefixed.extend_from_slice(&self.prefix);
        prefixed.extend_from_slice(transmit.contents);

        tracing::debug!(
            "try_send: dst={} payload_len={} prefixed_len={}  first_bytes={}",
            transmit.destination,
            transmit.contents.len(),
            prefixed.len(),
            hex::encode(&prefixed[..prefixed.len().min(32)])
        );

        let new_transmit = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &prefixed,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };

        let result = self.inner.try_io(Interest::WRITABLE, || {
            self.state
                .send(quinn::udp::UdpSockRef::from(&self.inner), &new_transmit)
        });
        tracing::debug!("try_send result: {:?}", result.as_ref().map(|_| "ok").map_err(|e| e.to_string()));
        result
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.inner.poll_recv_ready(cx))?;
            if let Ok(n) = self.inner.try_io(Interest::READABLE, || {
                self.state
                    .recv(quinn::udp::UdpSockRef::from(&self.inner), bufs, meta)
            }) {
                // Optionally strip the 16-byte prefix from each received datagram
                if self.strip_recv {
                    for i in 0..n {
                        if meta[i].len >= PREFIX_LEN {
                            let total = meta[i].len;
                            bufs[i].copy_within(PREFIX_LEN..total, 0);
                            meta[i].len -= PREFIX_LEN;
                            // Adjust stride if using GRO
                            if meta[i].stride >= PREFIX_LEN {
                                meta[i].stride -= PREFIX_LEN;
                            }
                        } else {
                            // Datagram too short — drop it by zeroing length
                            meta[i].len = 0;
                            meta[i].stride = 0;
                        }
                    }
                }
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

// ── Poller for PrefixSocket ───────────────────────────────────────────────────

struct PrefixPoller {
    sock: Arc<PrefixSocket>,
}

impl fmt::Debug for PrefixPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for PrefixPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.inner.poll_send_ready(cx)
    }
}

// ── Build QUIC client config ──────────────────────────────────────────────────

pub fn make_client_config() -> Result<quinn::ClientConfig> {
    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(SkipVerify::new())
        .with_no_client_auth();

    tls_config.alpn_protocols = vec![ALPN.to_vec()];

    let quic_client_config =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| anyhow::anyhow!("QuicClientConfig: {e}"))?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client_config));

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(60).try_into()?,
    ));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    client_config.transport_config(Arc::new(transport));

    Ok(client_config)
}

/// Connect to `remote` with the 16-byte `instance_id` prefix shim.
/// `strip_recv`: whether to strip PREFIX_LEN bytes from inbound datagrams.
pub async fn connect(
    remote: &str,
    instance_id: [u8; PREFIX_LEN],
    strip_recv: bool,
) -> Result<quinn::Connection> {
    let remote_addr: SocketAddr = tokio::net::lookup_host(remote)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("could not resolve {remote}"))?;

    let local: SocketAddr = if remote_addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };

    let udp = UdpSocket::bind(local).await?;
    tracing::info!(local = %udp.local_addr()?, remote = %remote_addr, "UDP socket bound");

    let prefix_socket = PrefixSocket::new(udp, instance_id, strip_recv)?;
    let runtime = Arc::new(quinn::TokioRuntime);

    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(prefix_socket),
        runtime,
    )?;
    endpoint.set_default_client_config(make_client_config()?);

    let server_name = remote.split(':').next().unwrap_or("server");

    tracing::info!(remote = %remote, addr = %remote_addr, "connecting");
    let conn = endpoint.connect(remote_addr, server_name)?.await?;
    tracing::info!(
        "QUIC handshake complete; negotiated ALPN: {:?}",
        conn.handshake_data()
            .and_then(|hd| {
                hd.downcast::<quinn::crypto::rustls::HandshakeData>()
                    .ok()
                    .and_then(|hd| hd.protocol.map(|p| String::from_utf8_lossy(&p).to_string()))
            })
    );
    Ok(conn)
}
