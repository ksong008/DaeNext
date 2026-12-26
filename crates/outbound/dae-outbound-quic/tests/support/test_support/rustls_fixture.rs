use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use dae_outbound_core::OutboundError;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

#[derive(Clone)]
pub struct TestTlsIdentity {
    pub certificate: Certificate,
    pub private_key: Arc<KeyPair>,
}

impl TestTlsIdentity {
    pub fn certificate_der(&self) -> Vec<u8> {
        self.certificate.der().to_vec()
    }
}

#[derive(Clone, Copy)]
pub enum TestCertificateValidity {
    Current,
    Expired,
    NotYetValid,
}

pub struct TestTlsCertificateChain {
    pub root_certificate: Certificate,
    pub leaf_identity: TestTlsIdentity,
}

impl TestTlsCertificateChain {
    pub fn root_pem(&self) -> Vec<u8> {
        self.root_certificate.pem().into_bytes()
    }
}

pub fn self_signed_tls_identity(
    server_names: &[impl AsRef<str>],
) -> Result<TestTlsIdentity, OutboundError> {
    let names = server_names
        .iter()
        .map(|name| name.as_ref().to_owned())
        .collect::<Vec<_>>();
    let private_key =
        Arc::new(KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(fixture_error)?);
    let params = CertificateParams::new(names).map_err(fixture_error)?;
    let certificate = params
        .self_signed(private_key.as_ref())
        .map_err(fixture_error)?;
    Ok(TestTlsIdentity {
        certificate,
        private_key,
    })
}

pub fn signed_tls_certificate_chain(
    server_name: &str,
    validity: TestCertificateValidity,
) -> Result<TestTlsCertificateChain, OutboundError> {
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "DaeNext test root");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_key = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(fixture_error)?;
    let root_certificate = root.self_signed(&root_key).map_err(fixture_error)?;
    let issuer = Issuer::new(root, root_key);
    let private_key =
        Arc::new(KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(fixture_error)?);
    let mut leaf = CertificateParams::new(vec![server_name.to_owned()]).map_err(fixture_error)?;
    match validity {
        TestCertificateValidity::Current => {}
        TestCertificateValidity::Expired => leaf.not_after = rcgen::date_time_ymd(2000, 1, 1),
        TestCertificateValidity::NotYetValid => leaf.not_before = rcgen::date_time_ymd(4000, 1, 1),
    }
    let certificate = leaf
        .signed_by(private_key.as_ref(), &issuer)
        .map_err(fixture_error)?;
    Ok(TestTlsCertificateChain {
        root_certificate,
        leaf_identity: TestTlsIdentity {
            certificate,
            private_key,
        },
    })
}

pub fn tls13_server_config(
    identity: &TestTlsIdentity,
    alpn: &[Vec<u8>],
) -> Result<Arc<ServerConfig>, OutboundError> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(fixture_error)?
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.certificate.der().clone()],
        PrivatePkcs8KeyDer::from(identity.private_key.serialize_der()).into(),
    )
    .map_err(fixture_error)?;
    config.alpn_protocols = alpn.to_vec();
    Ok(Arc::new(config))
}

pub fn tls13_client_config(
    identity: &TestTlsIdentity,
    alpn: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, OutboundError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(identity.certificate.der().clone())
        .map_err(fixture_error)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(fixture_error)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.to_vec();
    Ok(Arc::new(config))
}

pub fn connect_tls_stream<S: Read + Write>(
    config: Arc<ClientConfig>,
    server_name: &str,
    stream: S,
) -> Result<StreamOwned<ClientConnection, S>, OutboundError> {
    let name = ServerName::try_from(server_name.to_owned()).map_err(fixture_error)?;
    let conn = ClientConnection::new(config, name).map_err(fixture_error)?;
    let mut stream = StreamOwned::new(conn, stream);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(fixture_error)?;
    Ok(stream)
}

pub fn accept_tls_stream<S: Read + Write>(
    config: Arc<ServerConfig>,
    stream: S,
) -> Result<StreamOwned<ServerConnection, S>, OutboundError> {
    let conn = ServerConnection::new(config).map_err(fixture_error)?;
    let mut stream = StreamOwned::new(conn, stream);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(fixture_error)?;
    Ok(stream)
}

pub fn quic_server_config(
    identity: &TestTlsIdentity,
    alpn: &[Vec<u8>],
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig, OutboundError> {
    let tls = tls13_server_config(identity, alpn)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(fixture_error)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport);
    Ok(config)
}

pub fn quic_server_endpoint(
    config: quinn::ServerConfig,
    address: SocketAddr,
) -> std::io::Result<quinn::Endpoint> {
    quinn::Endpoint::server(config, address)
}

pub fn quic_client_endpoint(address: SocketAddr) -> std::io::Result<quinn::Endpoint> {
    quinn::Endpoint::client(address)
}

type ObserveCertificate = dyn Fn(&[&[u8]], &ServerName<'_>) -> Result<(), Error> + Send + Sync;

pub fn observing_quic_client_config(
    alpn: Vec<u8>,
    transport: Arc<quinn::TransportConfig>,
    observe: impl Fn(&[&[u8]], &ServerName<'_>) -> Result<(), Error> + Send + Sync + 'static,
) -> Result<quinn::ClientConfig, OutboundError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(fixture_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ObservingVerifier {
            observe: Box::new(observe),
            algorithms: provider.signature_verification_algorithms,
        }))
        .with_no_client_auth();
    tls.alpn_protocols.push(alpn);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(fixture_error)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(transport);
    Ok(client)
}

struct ObservingVerifier {
    observe: Box<ObserveCertificate>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for ObservingVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ObservingVerifier")
    }
}

impl ServerCertVerifier for ObservingVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let chain: Vec<_> = std::iter::once(leaf)
            .chain(chain)
            .map(AsRef::as_ref)
            .collect();
        (self.observe)(&chain, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn selected_tls_alpn(alpn: Option<&[u8]>) -> String {
    alpn.map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default()
}

fn fixture_error(error: impl std::fmt::Display) -> OutboundError {
    OutboundError::BadSharedTransport(format!("test TLS fixture: {error}"))
}
