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
    config: ClientConfig,
}

#[derive(Clone)]
struct ClientConfig {
    quinn: quinn::ClientConfig,
    tls: Arc<rustls::ClientConfig>,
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
    let snapshot = snapshot_for_policy(policy, snapshot)?;
    let mut client = build_client_configs(policy, sessions, snapshot.as_deref())?.quinn;
    client.transport_config(transport);
    Ok(client)
}

fn snapshot_for_policy(
    policy: &BoringQuicClientPolicy,
    snapshot: Option<Arc<SystemCaSnapshot>>,
) -> Result<Option<Arc<SystemCaSnapshot>>, OutboundError> {
    matches!(
        policy.verification,
        BoringQuicVerificationPolicy::SystemRoots
            | BoringQuicVerificationPolicy::PinnedLeafSha256 {
                require_webpki: true,
                ..
            }
    )
    .then(|| snapshot.map_or_else(system_ca_snapshot, Ok))
    .transpose()
    .map_err(|error| bad_tls(error.to_string()))
}

fn build_client_configs(
    policy: &BoringQuicClientPolicy,
    sessions: Option<QuicSessionCache>,
    snapshot: Option<&SystemCaSnapshot>,
) -> Result<ClientConfig, OutboundError> {
    if policy.zero_rtt {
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
    let ca = snapshot.map(SystemCaSnapshot::identity);
    let mtc = policy.client_hello == BoringQuicClientHelloProfile::Chrome152
        && snapshot.is_some_and(SystemCaSnapshot::has_mtc_trust);
    if let Some(sessions) = sessions.filter(|_| !mtc) {
        let mut entry = sessions
            .0
            .lock()
            .map_err(|_| bad_tls("runtime QUIC TLS cache poisoned"))?;
        if let Some(cached) = &*entry
            && cached.policy == *policy
            && cached.ca.as_ref() == ca
        {
            Ok(cached.config.clone())
        } else {
            let config = make_config(policy, snapshot, true)?;
            *entry = Some(CachedConfig {
                policy: policy.clone(),
                ca: ca.cloned(),
                config: config.clone(),
            });
            Ok(config)
        }
    } else {
        make_config(policy, snapshot, false)
    }
}

fn make_config(
    policy: &BoringQuicClientPolicy,
    snapshot: Option<&SystemCaSnapshot>,
    resume: bool,
) -> Result<ClientConfig, OutboundError> {
    let tls = Arc::new(make_tls_config(policy, snapshot, resume)?);
    let quinn = wrap_tls(tls.clone())?;
    Ok(ClientConfig { quinn, tls })
}

fn wrap_tls(tls: Arc<rustls::ClientConfig>) -> Result<quinn::ClientConfig, OutboundError> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| bad_tls(error.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

fn make_tls_config(
    policy: &BoringQuicClientPolicy,
    snapshot: Option<&SystemCaSnapshot>,
    resume: bool,
) -> Result<rustls::ClientConfig, OutboundError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = snapshot.map(|snapshot| Arc::new(snapshot.rustls_roots().clone()));
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| bad_tls(error.to_string()))?;
    let chrome_152 = policy.client_hello == BoringQuicClientHelloProfile::Chrome152;
    let mut tls = if chrome_152 && policy.verification == BoringQuicVerificationPolicy::SystemRoots
    {
        let snapshot = snapshot.ok_or_else(|| bad_tls("missing system roots"))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(
                snapshot
                    .chrome_152_rustls_verifier(provider.clone())
                    .map_err(|error| bad_tls(error.to_string()))?,
            )
            .with_no_client_auth()
    } else if policy.verification == BoringQuicVerificationPolicy::SystemRoots {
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
        BoringQuicClientHelloProfile::Chrome152 => Some(ClientHelloProfile::Chrome152Quic),
    };
    if let Some(profile) = profile {
        tls = tls
            .with_client_hello_profile(profile)
            .map_err(|error| bad_tls(error.to_string()))?;
    }
    if chrome_152 {
        tls = dae_tls::with_chrome_ech_grease(tls).map_err(|error| bad_tls(error.to_string()))?;
        if policy.verification == BoringQuicVerificationPolicy::SystemRoots {
            let ids = snapshot
                .unwrap()
                .chrome_152_requested_trust_anchor_ids(UnixTime::now());
            if !ids.is_empty() {
                tls = tls
                    .with_requested_trust_anchor_ids(ids)
                    .map_err(|error| bad_tls(error.to_string()))?;
            }
        }
    }
    if !resume {
        tls.resumption = Resumption::disabled();
    }
    Ok(tls)
}

pub struct QuicTrustAnchorConfig {
    tls: Arc<rustls::ClientConfig>,
    transport: Arc<quinn::TransportConfig>,
    trusted_ids: Arc<[u8]>,
}

impl QuicTrustAnchorConfig {
    pub fn build(
        policy: &BoringQuicClientPolicy,
        transport: Arc<quinn::TransportConfig>,
        sessions: Option<QuicSessionCache>,
        snapshot: Option<Arc<SystemCaSnapshot>>,
    ) -> Result<(quinn::ClientConfig, Option<Self>), OutboundError> {
        let snapshot = snapshot_for_policy(policy, snapshot)?;
        let ClientConfig { mut quinn, tls } =
            build_client_configs(policy, sessions, snapshot.as_deref())?;
        quinn.transport_config(transport.clone());
        let retry = snapshot.as_ref().filter(|snapshot| {
            policy.client_hello == BoringQuicClientHelloProfile::Chrome152
                && policy.verification == BoringQuicVerificationPolicy::SystemRoots
                && !snapshot.chrome_152_trust_anchor_ids().is_empty()
        });
        let retry = retry.map(|snapshot| Self {
            tls,
            transport,
            trusted_ids: Arc::from(snapshot.chrome_152_trust_anchor_ids()),
        });
        Ok((quinn, retry))
    }

    pub fn observe_selection_failure(
        &self,
    ) -> Result<(quinn::ClientConfig, dae_tls::TrustAnchorRetry), OutboundError> {
        let retry = dae_tls::TrustAnchorRetry::new(self.trusted_ids.clone())
            .ok_or_else(|| bad_tls("missing QUIC trust anchors"))?;
        let tls = (*self.tls)
            .clone()
            .with_trust_anchor_observer(Arc::new(retry.clone()));
        Ok((self.client_config(tls)?, retry))
    }

    pub fn retry(&self, id: Vec<u8>) -> Result<quinn::ClientConfig, OutboundError> {
        let mut tls = (*self.tls)
            .clone()
            .with_requested_trust_anchor_ids(id)
            .map_err(|error| bad_tls(error.to_string()))?;
        tls.resumption = Resumption::disabled();
        self.client_config(tls)
    }

    fn client_config(
        &self,
        tls: rustls::ClientConfig,
    ) -> Result<quinn::ClientConfig, OutboundError> {
        let mut config = wrap_tls(Arc::new(tls))?;
        config.transport_config(self.transport.clone());
        Ok(config)
    }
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
