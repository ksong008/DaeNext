use super::*;

pub fn build_hysteria2_server_config(
    server_name: &str,
) -> Result<(quinn::ServerConfig, Vec<u8>), OutboundError> {
    let identity = crate::test_support::self_signed_tls_identity(&[server_name])
        .map_err(|err| bad_tls(format!("generate Hysteria2 BoringSSL cert: {err}")))?;
    let cert_der = identity
        .certificate_der()
        .map_err(|err| bad_tls(format!("encode Hysteria2 BoringSSL cert: {err}")))?;
    let config = crate::test_support::boring_quic_server_config(
        &identity,
        &[DEFAULT_HYSTERIA2_ALPN.as_bytes().to_vec()],
        Arc::new(hysteria2_transport_config(0, None, Default::default())?),
    )
    .map_err(|err| bad_tls(format!("Hysteria2 BoringSSL server QUIC TLS: {err}")))?;
    Ok((config, cert_der))
}

pub fn selected_alpn(connection: &quinn::Connection) -> String {
    crate::boring_quic::selected_connection_alpn(connection)
        .map(|protocol| String::from_utf8_lossy(&protocol).into_owned())
        .unwrap_or_default()
}
