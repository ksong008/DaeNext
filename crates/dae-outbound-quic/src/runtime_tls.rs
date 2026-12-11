#[cfg(not(feature = "experiment-rustls-h3"))]
pub use crate::boring_quic::{
    BoringQuicSessionCache as QuicSessionCache,
    build_boring_quic_client_config_with_session_cache as build_client_config,
    new_boring_quic_session_cache as new_session_cache,
};

#[cfg(feature = "experiment-rustls-h3")]
mod craftls;

#[cfg(feature = "experiment-rustls-h3")]
pub use craftls::{QuicSessionCache, build_client_config, new_session_cache};

#[cfg(all(test, feature = "experiment-rustls-h3"))]
pub(crate) use craftls::build_client_config_with_snapshot;

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn selected_alpn(connection: &quinn::Connection) -> Option<Vec<u8>> {
    #[cfg(feature = "experiment-rustls-h3")]
    if let Some(data) = connection.handshake_data()
        && let Some(rustls) = data.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
    {
        return rustls.protocol.clone();
    }
    crate::boring_quic::selected_connection_alpn(connection)
}
