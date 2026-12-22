use super::*;

pub(super) fn build_hysteria2_test_client_config(
    identity: &Hysteria2TlsIdentity,
    system_ca: Option<Arc<crate::system_ca::SystemCaSnapshot>>,
) -> Result<quinn::ClientConfig, OutboundError> {
    let transport = Arc::new(hysteria2_transport_config(0, None, Default::default())?);
    let policy = hysteria2_client_policy(identity)?;
    match system_ca {
        Some(system_ca) => {
            crate::boring_quic::build_boring_quic_client_config_with_system_ca_snapshot(
                &policy, transport, system_ca,
            )
        }
        None => crate::boring_quic::build_boring_quic_client_config(&policy, transport),
    }
    .map_err(|err| bad_tls(format!("Hysteria2 BoringSSL QUIC TLS test: {err}")))
}
