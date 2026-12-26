use super::*;

pub(in super::super) fn build_xhttp_h3_client_config(
    endpoint: &ResidentXhttpEndpointPlan,
    tls_provider: ResidentXhttpQuicTlsProvider,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Result<quinn::ClientConfig, String> {
    let system_ca = xhttp_h3_system_ca_snapshot(endpoint)?;
    build_xhttp_h3_client_config_with_system_ca(endpoint, tls_provider, system_ca, session_cache)
        .map(|(config, _)| config)
}
