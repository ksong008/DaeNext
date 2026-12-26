use super::*;
use dae_resident_model::ResidentTcpTlsTrust;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::{CertificateError, ConfigBuilder, DistinguishedName, WantsVerifier};
use sha2::{Digest, Sha256};

pub(super) fn client_config(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    provider: Arc<CryptoProvider>,
    policy: &ResidentTlsPolicy,
    roots: Option<&Arc<RootCertStore>>,
    trust_snapshot: Option<&SystemCaSnapshot>,
) -> Result<ClientConfig, String> {
    let node_trust = policy.tcp_tls_trust.as_deref();
    if policy.verification == ResidentPeerVerificationPolicy::ExplicitInsecure
        && node_trust.is_none()
    {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth());
    }
    if policy.verification != ResidentPeerVerificationPolicy::SystemRoots {
        return Err("TCP TLS verification policy is incompatible with this factory".into());
    }

    let custom_roots = node_trust
        .and_then(ResidentTcpTlsTrust::ca_der)
        .map(dae_tls::node_ca_root_store)
        .transpose()
        .map_err(|error| format!("load node TLS CA: {error}"))?
        .map(Arc::new);
    let roots = custom_roots
        .as_ref()
        .or(roots)
        .ok_or("missing TCP TLS trust roots")?;
    let pin = node_trust.and_then(ResidentTcpTlsTrust::leaf_pin);
    if trust_snapshot.is_none() && pin.is_none() {
        return Ok(builder
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth());
    }
    let mut verifier: Arc<dyn ServerCertVerifier> = if let Some(snapshot) = trust_snapshot {
        snapshot
            .chrome_152_rustls_verifier(provider)
            .map_err(|error| format!("configure Craftls trust verifier: {error}"))?
    } else {
        WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), provider)
            .build()
            .map_err(|error| format!("configure TCP TLS verifier: {error}"))?
    };
    if let Some(pin) = pin {
        verifier = Arc::new(PinnedLeafVerifier { verifier, pin });
    }
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[derive(Debug)]
struct PinnedLeafVerifier {
    verifier: Arc<dyn ServerCertVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for PinnedLeafVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        let actual: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if actual != self.pin {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.verifier.root_hint_subjects()
    }
}
