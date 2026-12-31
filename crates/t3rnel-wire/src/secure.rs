//! TLS 1.3 under OFP, with a hybrid post-quantum key exchange (X25519MLKEM768).
//!
//! The certificates are thrown away with the process and nobody checks their names. Who is on the other
//! end is proved by the shared-secret HMAC in the OFP handshake, which covers [`Stream::binding`], a value
//! both ends take from this TLS session. A relay that opens one session to each side gets two different
//! values, so its copied handshake fails.

use crate::peer::WireError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

const NAME: &str = "ofp.t3rnel";
const BINDING_LABEL: &[u8] = b"EXPORTER-t3rnel-ofp";

pub(crate) type Reader = ReadHalf<TlsStream<TcpStream>>;
pub(crate) type Writer = WriteHalf<TlsStream<TcpStream>>;

/// One encrypted connection, split for the message loop.
pub(crate) struct Stream {
    pub reader: Reader,
    pub writer: Writer,
    /// Hex of this session's exported keying material.
    pub binding: String,
}

fn tls_error(e: impl std::fmt::Display) -> WireError {
    WireError::HandshakeFailed(format!("TLS: {e}"))
}

/// The two TLS roles a node plays.
pub(crate) struct Tls {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
}

impl Tls {
    pub fn new() -> Result<Self, WireError> {
        let mut provider = aws_lc_rs::default_provider();
        // Both ends are this code, so only the hybrid group is offered: no quiet downgrade.
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        let provider = Arc::new(provider);

        let own = rcgen::generate_simple_self_signed(vec![NAME.to_string()]).map_err(tls_error)?;
        let key = PrivateKeyDer::Pkcs8(own.key_pair.serialize_der().into());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .with_no_client_auth()
            .with_single_cert(vec![own.cert.der().clone()], key)
            .map_err(tls_error)?;
        // Connections are never resumed, and an unread ticket turns a close into a reset.
        server.send_tls13_tickets = 0;

        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyName(provider)))
            .with_no_client_auth();

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server)),
            connector: TlsConnector::from(Arc::new(client)),
        })
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<Stream, WireError> {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from(NAME).map_err(tls_error)?;
        let tls = self.connector.connect(name, tcp).await?;
        let binding = tls
            .get_ref()
            .1
            .export_keying_material([0u8; 32], BINDING_LABEL, None)
            .map_err(tls_error)?;
        Ok(split(TlsStream::Client(tls), binding))
    }

    pub async fn accept(&self, tcp: TcpStream) -> Result<Stream, WireError> {
        let tls = self.acceptor.accept(tcp).await?;
        let binding = tls
            .get_ref()
            .1
            .export_keying_material([0u8; 32], BINDING_LABEL, None)
            .map_err(tls_error)?;
        Ok(split(TlsStream::Server(tls), binding))
    }
}

fn split(tls: TlsStream<TcpStream>, binding: [u8; 32]) -> Stream {
    let (reader, writer) = tokio::io::split(tls);
    Stream {
        reader,
        writer,
        binding: hex::encode(binding),
    }
}

/// Accepts any certificate, but still requires the peer to hold its key.
#[derive(Debug)]
struct AnyName(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyName {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("OFP is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
