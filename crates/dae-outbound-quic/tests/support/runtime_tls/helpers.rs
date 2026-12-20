pub fn selected_alpn(connection: &quinn::Connection) -> Option<Vec<u8>> {
    if let Some(data) = connection.handshake_data()
        && let Some(rustls) = data.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
    {
        return rustls.protocol.clone();
    }
    None
}
