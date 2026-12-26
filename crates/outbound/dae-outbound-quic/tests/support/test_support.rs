use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;

use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use boring::pkey::{PKey, Private};
use boring::rsa::Rsa;
use boring::ssl::{
    AlpnError, SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion,
};
use boring::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use boring::x509::{X509, X509Builder, X509NameBuilder};
use quinn_boring::QuicSslContext;

use dae_outbound_core::error::OutboundError;

#[derive(Clone)]
pub struct TestTlsIdentity {
    pub certificate: X509,
    pub private_key: PKey<Private>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestCertificateValidity {
    Current,
    Expired,
    NotYetValid,
}

#[derive(Clone)]
pub struct TestTlsCertificateChain {
    pub root_certificate: X509,
    pub leaf_identity: TestTlsIdentity,
}

impl TestTlsCertificateChain {
    pub fn root_pem(&self) -> Result<Vec<u8>, OutboundError> {
        self.root_certificate
            .to_pem()
            .map_err(|error| test_tls_error(format!("encode root certificate PEM: {error}")))
    }
}

impl TestTlsIdentity {
    pub fn certificate_der(&self) -> Result<Vec<u8>, OutboundError> {
        self.certificate
            .to_der()
            .map_err(|error| test_tls_error(format!("encode certificate DER: {error}")))
    }
}

pub fn self_signed_tls_identity(
    server_names: &[impl AsRef<str>],
) -> Result<TestTlsIdentity, OutboundError> {
    let common_name = server_names
        .first()
        .map(AsRef::as_ref)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| test_tls_error("test TLS identity requires a server name"))?;
    let private_key = test_key("self-signed")?;
    let mut certificate = certificate_builder(
        common_name,
        &private_key,
        None,
        certificate_validity(TestCertificateValidity::Current)?,
    )
    .map_err(|error| test_tls_error(format!("configure self-signed certificate: {error}")))?;
    let mut alternative_names = SubjectAlternativeName::new();
    for server_name in server_names {
        let server_name = server_name.as_ref();
        if server_name.parse::<IpAddr>().is_ok() {
            alternative_names.ip(server_name);
        } else {
            alternative_names.dns(server_name);
        }
    }
    add_server_extensions(&mut certificate, None, &alternative_names)
        .and_then(|()| certificate.sign(&private_key, MessageDigest::sha256()))
        .map_err(|error| test_tls_error(format!("sign self-signed certificate: {error}")))?;
    Ok(TestTlsIdentity {
        certificate: certificate.build(),
        private_key,
    })
}

pub fn signed_tls_certificate_chain(
    server_name: &str,
    validity: TestCertificateValidity,
) -> Result<TestTlsCertificateChain, OutboundError> {
    if server_name.is_empty() {
        return Err(test_tls_error("test TLS chain requires a server name"));
    }
    signed_tls_certificate_chain_with_leaf_key(server_name, validity, test_key("leaf")?)
}

pub fn signed_tls_certificate_chain_with_leaf_key(
    server_name: &str,
    validity: TestCertificateValidity,
    leaf_key: PKey<Private>,
) -> Result<TestTlsCertificateChain, OutboundError> {
    if server_name.is_empty() {
        return Err(test_tls_error("test TLS chain requires a server name"));
    }
    let root_key = test_key("root")?;
    let root_certificate = test_root(&root_key)
        .map_err(|error| test_tls_error(format!("create test root: {error}")))?;
    let mut leaf = certificate_builder(
        server_name,
        &leaf_key,
        Some(&root_certificate),
        certificate_validity(validity)?,
    )
    .map_err(|error| test_tls_error(format!("configure leaf certificate: {error}")))?;
    add_server_extensions(
        &mut leaf,
        Some(&root_certificate),
        SubjectAlternativeName::new().dns(server_name),
    )
    .and_then(|()| leaf.sign(&root_key, MessageDigest::sha256()))
    .map_err(|error| test_tls_error(format!("sign leaf certificate: {error}")))?;
    Ok(TestTlsCertificateChain {
        root_certificate,
        leaf_identity: TestTlsIdentity {
            certificate: leaf.build(),
            private_key: leaf_key,
        },
    })
}

fn test_key(role: &str) -> Result<PKey<Private>, OutboundError> {
    Rsa::generate(2048)
        .and_then(PKey::from_rsa)
        .map_err(|error| test_tls_error(format!("generate {role} RSA key: {error}")))
}

fn certificate_builder(
    common_name: &str,
    key: &PKey<Private>,
    issuer: Option<&X509>,
    (start, end): (Asn1Time, Asn1Time),
) -> Result<X509Builder, ErrorStack> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", common_name)?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(issuer.map_or(&name, |root| root.subject_name()))?;
    cert.set_pubkey(key)?;
    cert.set_not_before(&start)?;
    cert.set_not_after(&end)?;
    Ok(cert)
}

fn test_root(key: &PKey<Private>) -> Result<X509, ErrorStack> {
    let mut root = certificate_builder(
        "DaeNext BoringSSL test root",
        key,
        None,
        (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(3650)?),
    )?;
    let constraints = BasicConstraints::new().critical().ca().build()?;
    let usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_cert_sign()
        .crl_sign()
        .build()?;
    root.append_extension(&constraints)?;
    root.append_extension(&usage)?;
    let id = SubjectKeyIdentifier::new().build(&root.x509v3_context(None, None))?;
    root.append_extension(&id)?;
    root.sign(key, MessageDigest::sha256())?;
    Ok(root.build())
}

fn add_server_extensions(
    cert: &mut X509Builder,
    issuer: Option<&X509>,
    names: &SubjectAlternativeName,
) -> Result<(), ErrorStack> {
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    let mut usage = KeyUsage::new();
    usage.critical().digital_signature().key_encipherment();
    // Self-signed fixtures also act as trust anchors for loopback clients.
    if issuer.is_none() {
        constraints.ca();
        usage.key_cert_sign().crl_sign();
    }
    cert.append_extension(constraints.build()?.as_ref())?;
    cert.append_extension(usage.build()?.as_ref())?;
    cert.append_extension(ExtendedKeyUsage::new().server_auth().build()?.as_ref())?;
    if let Some(root) = issuer {
        let id = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert.x509v3_context(Some(root), None))?;
        cert.append_extension(&id)?;
    }
    let san = names.build(&cert.x509v3_context(issuer.map(AsRef::as_ref), None))?;
    cert.append_extension(&san)
}

pub fn tls13_acceptor(
    identity: &TestTlsIdentity,
    alpn_protocols: &[Vec<u8>],
) -> Result<SslAcceptor, OutboundError> {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
        .map_err(|error| test_tls_error(format!("create TLS acceptor: {error}")))?;
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .and_then(|()| acceptor.set_max_proto_version(Some(SslVersion::TLS1_3)))
        .and_then(|()| acceptor.set_certificate(&identity.certificate))
        .and_then(|()| acceptor.set_private_key(&identity.private_key))
        .and_then(|()| acceptor.check_private_key())
        .map_err(|error| test_tls_error(format!("configure TLS acceptor: {error}")))?;
    let accepted_alpn = alpn_protocols.to_vec();
    acceptor.set_alpn_select_callback(move |_ssl, client| {
        select_client_alpn(&accepted_alpn, client).ok_or(AlpnError::NOACK)
    });
    Ok(acceptor.build())
}

pub fn tls13_connector(
    identity: &TestTlsIdentity,
    alpn_protocols: &[Vec<u8>],
) -> Result<SslConnector, OutboundError> {
    let mut connector = SslConnector::builder(SslMethod::tls())
        .map_err(|error| test_tls_error(format!("create TLS connector: {error}")))?;
    connector
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .and_then(|()| connector.set_max_proto_version(Some(SslVersion::TLS1_3)))
        .map_err(|error| test_tls_error(format!("configure TLS versions: {error}")))?;
    connector.set_verify(SslVerifyMode::PEER);
    connector
        .cert_store_mut()
        .add_cert(identity.certificate.clone())
        .map_err(|error| test_tls_error(format!("install test trust anchor: {error}")))?;
    connector
        .set_alpn_protos(&alpn_wire(alpn_protocols)?)
        .map_err(|error| test_tls_error(format!("configure client ALPN: {error}")))?;
    Ok(connector.build())
}

pub fn connect_tls_stream<S>(
    connector: &SslConnector,
    server_name: &str,
    stream: S,
) -> Result<SslStream<S>, OutboundError>
where
    S: Read + Write,
{
    connector
        .connect(server_name, stream)
        .map_err(|error| test_tls_error(format!("connect BoringSSL test stream: {error}")))
}

pub fn boring_quic_server_config(
    identity: &TestTlsIdentity,
    alpn_protocols: &[Vec<u8>],
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig, OutboundError> {
    let mut crypto = quinn_boring::ServerConfig::new()
        .map_err(|error| test_tls_error(format!("create BoringSSL QUIC server: {error}")))?;
    crypto
        .set_alpn(alpn_protocols)
        .map_err(|error| test_tls_error(format!("configure QUIC server ALPN: {error}")))?;
    crypto
        .ctx_mut()
        .set_certificate(identity.certificate.clone())
        .and_then(|()| {
            crypto
                .ctx_mut()
                .set_private_key(identity.private_key.clone())
        })
        .and_then(|()| crypto.ctx_mut().check_private_key())
        .map_err(|error| test_tls_error(format!("configure QUIC server identity: {error}")))?;
    let mut config = quinn_boring::helpers::server_config(Arc::new(crypto))
        .map_err(|error| test_tls_error(format!("build QUIC server config: {error}")))?;
    config.transport_config(transport);
    Ok(config)
}

pub fn boring_quic_server_endpoint(
    config: quinn::ServerConfig,
    address: std::net::SocketAddr,
) -> std::io::Result<quinn::Endpoint> {
    quinn_boring::helpers::server_endpoint(config, address)
}

pub fn boring_quic_client_endpoint(
    address: std::net::SocketAddr,
) -> std::io::Result<quinn::Endpoint> {
    quinn_boring::helpers::client_endpoint(address)
}

pub fn selected_tls_alpn(ssl: &boring::ssl::SslRef) -> String {
    ssl.selected_alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned())
        .unwrap_or_default()
}

fn alpn_wire(protocols: &[Vec<u8>]) -> Result<Vec<u8>, OutboundError> {
    let mut wire = Vec::new();
    for protocol in protocols {
        let len = u8::try_from(protocol.len())
            .map_err(|_| test_tls_error("ALPN protocol exceeds 255 bytes"))?;
        if len == 0 {
            return Err(test_tls_error("ALPN protocol cannot be empty"));
        }
        wire.push(len);
        wire.extend_from_slice(protocol);
    }
    Ok(wire)
}

fn select_client_alpn<'a>(accepted: &[Vec<u8>], mut client: &'a [u8]) -> Option<&'a [u8]> {
    while let Some((&len, rest)) = client.split_first() {
        let len = usize::from(len);
        if rest.len() < len {
            return None;
        }
        let (protocol, remaining) = rest.split_at(len);
        if accepted.iter().any(|candidate| candidate == protocol) {
            return Some(protocol);
        }
        client = remaining;
    }
    None
}

fn certificate_validity(
    validity: TestCertificateValidity,
) -> Result<(Asn1Time, Asn1Time), OutboundError> {
    let times = match validity {
        TestCertificateValidity::Current => {
            (Asn1Time::days_from_now(0), Asn1Time::days_from_now(30))
        }
        TestCertificateValidity::Expired => (
            Asn1Time::from_unix(1_262_304_000),
            Asn1Time::from_unix(1_293_840_000),
        ),
        TestCertificateValidity::NotYetValid => (
            Asn1Time::from_unix(4_070_908_800),
            Asn1Time::from_unix(4_102_444_800),
        ),
    };
    Ok((
        times
            .0
            .map_err(|error| test_tls_error(format!("set certificate not-before: {error}")))?,
        times
            .1
            .map_err(|error| test_tls_error(format!("set certificate not-after: {error}")))?,
    ))
}

fn test_tls_error(message: impl Into<String>) -> OutboundError {
    OutboundError::BadSharedTransport(message.into())
}
