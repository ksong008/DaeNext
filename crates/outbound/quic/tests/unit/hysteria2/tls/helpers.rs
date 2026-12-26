use super::*;

pub(super) fn build_hysteria2_test_client_config(
    identity: &Hysteria2TlsIdentity,
    system_ca: Option<Arc<crate::system_ca::SystemCaSnapshot>>,
) -> Result<quinn::ClientConfig, OutboundError> {
    let transport = Arc::new(hysteria2_transport_config(0, None, Default::default())?);
    let mut policy = crate::runtime_tls::QuicClientPolicy::new([identity
        .application_protocol()
        .wire_value()
        .as_bytes()])?
    .allow_insecure(identity.policy().allow_insecure())
    .zero_rtt(false);
    if let Some(pin) = identity.policy().leaf_certificate_sha256_digest() {
        policy = policy.pinned_leaf_sha256(pin, identity.policy().requires_webpki());
    }
    let config =
        crate::runtime_tls::build_client_config_with_snapshot(&policy, transport, None, system_ca);
    config.map_err(|err| bad_tls(format!("Hysteria2 QUIC TLS test: {err}")))
}
