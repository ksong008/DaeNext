use std::sync::{Arc, Mutex};

use dae_outbound_core::error::OutboundError;
use dae_tls::{SystemCaIdentity, SystemCaSnapshot, system_ca_snapshot};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientHelloProfile, Resumption, WebPkiServerVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::boring_quic::{
    BoringQuicClientHelloProfile, BoringQuicClientPolicy, BoringQuicVerificationPolicy,
};

#[derive(Clone, Default)]
pub struct QuicSessionCache(Arc<Mutex<Option<CachedConfig>>>);

struct CachedConfig {
    policy: BoringQuicClientPolicy,
    ca: Option<SystemCaIdentity>,
    client: quinn::ClientConfig,
}

pub fn new_session_cache() -> QuicSessionCache {
    QuicSessionCache::default()
}

impl QuicSessionCache {
    pub fn clear(&self) -> usize {
        let mut entry = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let removed = usize::from(entry.take().is_some());
        self.0.clear_poison();
        removed
    }
}

pub fn build_client_config(
    policy: &BoringQuicClientPolicy,
    transport: Arc<quinn::TransportConfig>,
    sessions: Option<QuicSessionCache>,
) -> Result<quinn::ClientConfig, OutboundError> {
    build_client_config_with_snapshot(policy, transport, sessions, None)
}

pub fn build_client_config_with_snapshot(
    policy: &BoringQuicClientPolicy,
    transport: Arc<quinn::TransportConfig>,
    sessions: Option<QuicSessionCache>,
    snapshot: Option<Arc<SystemCaSnapshot>>,
) -> Result<quinn::ClientConfig, OutboundError> {
    if policy.client_hello == BoringQuicClientHelloProfile::Chrome152 || policy.zero_rtt {
        return Err(bad_tls("unsupported runtime QUIC TLS policy"));
    }
    if policy.alpn.is_empty()
        || policy
            .alpn
            .iter()
            .any(|value| value.is_empty() || value.len() > 255)
    {
        return Err(bad_tls("invalid runtime QUIC ALPN"));
    }
    let snapshot = matches!(
        policy.verification,
        BoringQuicVerificationPolicy::SystemRoots
            | BoringQuicVerificationPolicy::PinnedLeafSha256 {
                require_webpki: true,
                ..
            }
    )
    .then(|| snapshot.map_or_else(system_ca_snapshot, Ok))
    .transpose()
    .map_err(|error| bad_tls(error.to_string()))?;
    let ca = snapshot.as_deref().map(SystemCaSnapshot::identity);
    let mut client = if let Some(sessions) = sessions {
        let mut entry = sessions
            .0
            .lock()
            .map_err(|_| bad_tls("runtime QUIC TLS cache poisoned"))?;
        if let Some(cached) = &*entry
            && cached.policy == *policy
            && cached.ca.as_ref() == ca
        {
            cached.client.clone()
        } else {
            let client = make_config(policy, snapshot.as_deref(), true)?;
            *entry = Some(CachedConfig {
                policy: policy.clone(),
                ca: ca.cloned(),
                client: client.clone(),
            });
            client
        }
    } else {
        make_config(policy, snapshot.as_deref(), false)?
    };
    client.transport_config(transport);
    Ok(client)
}

fn make_config(
    policy: &BoringQuicClientPolicy,
    snapshot: Option<&SystemCaSnapshot>,
    resume: bool,
) -> Result<quinn::ClientConfig, OutboundError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = snapshot.map(|snapshot| Arc::new(snapshot.rustls_roots().clone()));
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| bad_tls(error.to_string()))?;
    let mut tls = if policy.verification == BoringQuicVerificationPolicy::SystemRoots {
        builder
            .with_root_certificates(roots.ok_or_else(|| bad_tls("missing system roots"))?)
            .with_no_client_auth()
    } else {
        let webpki = roots
            .map(|roots| {
                WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider)).build()
            })
            .transpose()
            .map_err(|error| bad_tls(error.to_string()))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                policy: policy.verification.clone(),
                webpki,
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()
    };
    tls.alpn_protocols.clone_from(&policy.alpn);
    let profile = match policy.client_hello {
        BoringQuicClientHelloProfile::Generic => None,
        BoringQuicClientHelloProfile::Chrome => Some(ClientHelloProfile::ChromeQuic),
        BoringQuicClientHelloProfile::ChromeHybrid => Some(ClientHelloProfile::ChromeHybridQuic),
        BoringQuicClientHelloProfile::Chrome152 => {
            return Err(bad_tls("unsupported Chrome 152 TLS profile"));
        }
    };
    if let Some(profile) = profile {
        tls = tls
            .with_client_hello_profile(profile)
            .map_err(|error| bad_tls(error.to_string()))?;
    }
    if !resume {
        tls.resumption = Resumption::disabled();
    }
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| bad_tls(error.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

#[derive(Debug)]
struct Verifier {
    policy: BoringQuicVerificationPolicy,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let matched = match &self.policy {
            BoringQuicVerificationPolicy::ExplicitInsecure => true,
            BoringQuicVerificationPolicy::PinnedLeafSha256 {
                digest,
                require_webpki,
            } => {
                if *require_webpki {
                    self.webpki
                        .as_ref()
                        .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?
                        .verify_server_cert(leaf, intermediates, name, ocsp, now)?;
                }
                <[u8; 32]>::from(Sha256::digest(leaf.as_ref())) == *digest
            }
            BoringQuicVerificationPolicy::PinnedCertChainSha256(pin) => {
                let chain = std::iter::once(leaf)
                    .chain(intermediates)
                    .map(AsRef::as_ref)
                    .collect::<Vec<_>>();
                crate::juicity::verify_pinned_certchain(&chain, pin).is_ok()
            }
            BoringQuicVerificationPolicy::SystemRoots => false,
        };
        if matched {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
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

fn bad_tls(message: impl std::fmt::Display) -> OutboundError {
    OutboundError::BadSharedTransport(format!("Craftls QUIC TLS: {message}"))
}
