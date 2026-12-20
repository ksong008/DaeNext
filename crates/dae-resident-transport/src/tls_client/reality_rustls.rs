use super::*;
use aws_lc_rs::{aead, hkdf, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientHelloAuthentication, ClientHelloProfile, Resumption};
use rustls::crypto::{ActiveKeyExchange, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, NamedGroup, SignatureScheme};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "../../tests/unit/tls_client/reality_rustls/tests.rs"]
mod tests;

pub(super) fn supports(proxy: &ResidentProxyPlan, policy: &ResidentTlsPolicy) -> bool {
    matches!(
        policy.verification,
        ResidentPeerVerificationPolicy::Reality { .. }
    ) && proxy.ech.is_none()
        && (proxy.utls_fingerprint.is_none()
            || rustls_tcp::hello_profile(proxy.utls_fingerprint.as_ref()).is_some())
}

pub(super) async fn open(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let config = configuration(
        policy,
        proxy.reality.as_ref(),
        proxy.utls_fingerprint.as_ref(),
    )?;
    let stream = if proxy.execution_plan().protocol == ResidentProtocolShape::VlessVision
        && proxy.vless_encryption().ok().flatten().is_none()
    {
        AsyncResidentTcpStream::new_vision(tcp, proxy.tls_fragment.clone())
    } else {
        AsyncResidentTcpStream::new(tcp, proxy.tls_fragment.clone())
    };
    connect(policy, config, stream).await
}

pub(super) fn supports_xhttp_endpoint(
    endpoint: &ResidentXhttpEndpointPlan,
    policy: &ResidentTlsPolicy,
) -> bool {
    policy.verification.reality_material().is_some()
        && endpoint.ech.is_none()
        && (endpoint.utls_fingerprint.is_none()
            || rustls_tcp::hello_profile(endpoint.utls_fingerprint.as_ref()).is_some())
}

pub(super) async fn open_xhttp_endpoint(
    endpoint: &ResidentXhttpEndpointPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let config = configuration(
        policy,
        endpoint.reality.as_ref(),
        endpoint.utls_fingerprint.as_ref(),
    )?;
    connect(
        policy,
        config,
        AsyncResidentTcpStream::new(tcp, endpoint.tls_fragment.clone()),
    )
    .await
}

fn configuration(
    policy: &ResidentTlsPolicy,
    reality: Option<&ResidentRealityUnderlayPlan>,
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> Result<rustls::ClientConfig, String> {
    let (public_key, short_id) = policy
        .verification
        .reality_material()
        .ok_or("missing REALITY authentication policy")?;
    if short_id.len() > 8 {
        return Err("REALITY short ID exceeds eight bytes".into());
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::REALITY_X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::REALITY_X25519,
    ];
    let authentication = Arc::new(Authentication {
        public_key: *public_key,
        short_id: short_id.to_vec(),
        pqv: reality.and_then(|value| value.mldsa65_verify.clone()),
        algorithms: provider.signature_verification_algorithms,
        state: Mutex::new(None),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(authentication.clone())
        .with_no_client_auth();
    rustls_tcp::configure_alpn(&mut config, policy)?;
    if let Some(profile) = rustls_tcp::hello_profile(fingerprint) {
        let profile = match profile {
            ClientHelloProfile::ChromeDefault => ClientHelloProfile::Chrome132,
            profile => profile,
        };
        config = rustls_tcp::with_profile(config, profile)?;
    }
    config.resumption = Resumption::disabled();
    config.hello_authentication = Some(authentication);
    Ok(config)
}

async fn connect(
    policy: &ResidentTlsPolicy,
    config: rustls::ClientConfig,
    stream: AsyncResidentTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let name =
        ServerName::try_from(policy.server_name.clone()).map_err(|error| error.to_string())?;
    let tls = time::timeout(
        RESIDENT_CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream),
    )
    .await
    .map_err(|_| "Craftls REALITY handshake timed out".to_owned())?
    .map_err(|error| format!("Craftls REALITY handshake: {error}"))?;
    Ok(AsyncVlessTlsClient { tls: Box::new(tls) })
}

struct Authentication {
    public_key: [u8; 32],
    short_id: Vec<u8>,
    pqv: Option<Mldsa65VerifyKey>,
    algorithms: WebPkiSupportedAlgorithms,
    state: Mutex<Option<Transcript>>,
}

impl fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RealityAuthentication")
    }
}

struct Transcript {
    key: hmac::Key,
    client_hello: Vec<u8>,
    server_hello: Option<Vec<u8>>,
}

fn rejected() -> Error {
    Error::General("REALITY authentication rejected".into())
}

impl ClientHelloAuthentication for Authentication {
    fn authenticate(
        &self,
        exchange: &dyn ActiveKeyExchange,
        hello: &[u8],
    ) -> Result<[u8; 32], Error> {
        if hello.len() < 71 || hello[38] != 32 || hello[39..71] != [0; 32] {
            return Err(rejected());
        }
        let mut state = self.state.lock().map_err(|_| rejected())?;
        if state.is_some() {
            return Err(rejected());
        }
        if !matches!(
            exchange.group(),
            NamedGroup::X25519 | NamedGroup::X25519MLKEM768
        ) {
            return Err(rejected());
        }
        let secret = exchange
            .reality_shared_secret(&self.public_key)?
            .ok_or_else(rejected)?;
        let random = &hello[6..38];
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
        let prk = salt.extract(secret.secret_bytes());
        let mut key = Zeroizing::new([0; 32]);
        prk.expand(&[b"REALITY"], &aead::AES_256_GCM)
            .map_err(|_| rejected())?
            .fill(key.as_mut())
            .map_err(|_| rejected())?;
        let cipher = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref()).map_err(|_| rejected())?,
        );
        let mut session = vec![0; 16];
        session[..3].copy_from_slice(
            &dae_outbound_stream::shared_transport::reality::reality_client_version(),
        );
        let now = u32::try_from(UnixTime::now().as_secs()).map_err(|_| rejected())?;
        session[4..8].copy_from_slice(&now.to_be_bytes());
        session[8..8 + self.short_id.len()].copy_from_slice(&self.short_id);
        let nonce =
            aead::Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| rejected())?;
        cipher
            .seal_in_place_append_tag(nonce, aead::Aad::from(hello), &mut session)
            .map_err(|_| rejected())?;
        let session: [u8; 32] = session.try_into().map_err(|_| rejected())?;
        let mut client_hello = hello.to_vec();
        client_hello[39..71].copy_from_slice(&session);
        *state = Some(Transcript {
            key: hmac::Key::new(hmac::HMAC_SHA512, key.as_ref()),
            client_hello,
            server_hello: None,
        });
        Ok(session)
    }

    fn server_hello(&self, hello: &[u8]) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| rejected())?;
        let state = state.as_mut().ok_or_else(rejected)?;
        if state.server_hello.is_some() {
            return Err(rejected());
        }
        state.server_hello = Some(hello.to_vec());
        Ok(())
    }
}

impl ServerCertVerifier for Authentication {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let RealityCertificate {
            public_key,
            signature,
            pqv_signature,
        } = certificate(leaf.as_ref())?;
        let state = self.state.lock().map_err(|_| rejected())?;
        let state = state.as_ref().ok_or_else(rejected)?;
        hmac::verify(&state.key, public_key, signature).map_err(|_| rejected())?;
        if let Some(pqv) = &self.pqv {
            let mut mac = hmac::Context::with_key(&state.key);
            mac.update(public_key);
            mac.update(&state.client_hello);
            mac.update(state.server_hello.as_deref().ok_or_else(rejected)?);
            if !pqv.verify(mac.sign().as_ref(), pqv_signature.ok_or_else(rejected)?) {
                return Err(rejected());
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(rejected())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn der<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], Error> {
    let [actual, first, rest @ ..] = *input else {
        return Err(rejected());
    };
    if *actual != tag {
        return Err(rejected());
    }
    let (length, header) = if *first < 128 {
        (usize::from(*first), 0)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count || rest[0] == 0
        {
            return Err(rejected());
        }
        let mut length = 0usize;
        for byte in &rest[..count] {
            length = length
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(*byte)))
                .ok_or_else(rejected)?;
        }
        if length < 128 {
            return Err(rejected());
        }
        (length, count)
    };
    let body = rest.get(header..).ok_or_else(rejected)?;
    let content = body.get(..length).ok_or_else(rejected)?;
    *input = &body[length..];
    Ok(content)
}

struct RealityCertificate<'a> {
    public_key: &'a [u8],
    signature: &'a [u8],
    pqv_signature: Option<&'a [u8]>,
}

fn certificate(input: &[u8]) -> Result<RealityCertificate<'_>, Error> {
    const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut input = input;
    let mut certificate = der(&mut input, 0x30)?;
    if !input.is_empty() {
        return Err(rejected());
    }
    let mut tbs = der(&mut certificate, 0x30)?;
    if der(&mut certificate, 0x30)? != ED25519 {
        return Err(rejected());
    }
    let signature = der(&mut certificate, 0x03)?;
    if !certificate.is_empty() || signature.len() != 65 || signature[0] != 0 {
        return Err(rejected());
    }
    if tbs.first() == Some(&0xa0) {
        der(&mut tbs, 0xa0)?;
    }
    der(&mut tbs, 0x02)?;
    if der(&mut tbs, 0x30)? != ED25519 {
        return Err(rejected());
    }
    for _ in 0..3 {
        der(&mut tbs, 0x30)?;
    }
    let mut spki = der(&mut tbs, 0x30)?;
    if der(&mut spki, 0x30)? != ED25519 {
        return Err(rejected());
    }
    let public_key = der(&mut spki, 0x03)?;
    if !spki.is_empty() || public_key.len() != 33 || public_key[0] != 0 {
        return Err(rejected());
    }
    let extension = if !tbs.is_empty() {
        let mut wrapper = der(&mut tbs, 0xa3)?;
        let mut extensions = der(&mut wrapper, 0x30)?;
        if !tbs.is_empty() || !wrapper.is_empty() {
            return Err(rejected());
        }
        if extensions.is_empty() {
            None
        } else {
            let mut first = der(&mut extensions, 0x30)?;
            der(&mut first, 0x06)?;
            if first.first() == Some(&0x01) {
                der(&mut first, 0x01)?;
            }
            let value = der(&mut first, 0x04)?;
            if !first.is_empty() {
                return Err(rejected());
            }
            Some(value)
        }
    } else {
        None
    };
    Ok(RealityCertificate {
        public_key: &public_key[1..],
        signature: &signature[1..],
        pqv_signature: extension,
    })
}
