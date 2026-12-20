use super::*;

pub fn build_tuic_server_config(
    server_name: &str,
    alpn: &[String],
) -> Result<quinn::ServerConfig, OutboundError> {
    let identity = crate::test_support::self_signed_tls_identity(&[server_name])
        .map_err(|err| bad_tls(format!("generate TUIC BoringSSL cert: {err}")))?;
    crate::test_support::boring_quic_server_config(
        &identity,
        &alpn_protocols(alpn),
        Arc::new(tuic_transport_config(None)?),
    )
    .map_err(|err| bad_tls(format!("TUIC BoringSSL server QUIC TLS: {err}")))
}

pub fn selected_alpn(connection: &quinn::Connection) -> String {
    crate::boring_quic::selected_connection_alpn(connection)
        .map(|protocol| String::from_utf8_lossy(&protocol).into_owned())
        .unwrap_or_default()
}
