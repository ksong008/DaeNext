use std::sync::{Arc, Mutex};

use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use dae_outbound::shared_transport::test_support::self_signed_tls_identity;
use tokio::net::{TcpListener, TcpStream};

use super::*;

fn handshake_message_has_exact_length(message: &[u8], expected_type: u8) -> bool {
    if message.len() < 4 || message[0] != expected_type {
        return false;
    }
    let body_len =
        (usize::from(message[1]) << 16) | (usize::from(message[2]) << 8) | usize::from(message[3]);
    body_len + 4 == message.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_transcript_getter_returns_exact_serialized_hello_messages() {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_curves_list("X25519").unwrap();
    acceptor.set_certificate(&identity.certificate).unwrap();
    acceptor.set_private_key(&identity.private_key).unwrap();
    let acceptor = Arc::new(acceptor.build());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_boring::accept(&acceptor, tcp).await
    });

    let observed = Arc::new(Mutex::new(None));
    let callback_observed = Arc::clone(&observed);
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    connector
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    connector.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        *callback_observed.lock().unwrap() = reality_boring_transcript(ssl);
        Ok(())
    });
    let connector = connector.build();
    let mut config = connector.configure().unwrap();
    config.set_verify_hostname(false);
    let reality = ResidentRealityUnderlayPlan {
        public_key: [42; 32],
        short_id: vec![1, 2, 3, 4],
        spider_x: "/".to_owned(),
        mldsa65_verify: None,
    };
    let verification = ResidentPeerVerificationPolicy::Reality {
        public_key: reality.public_key,
        short_id: reality.short_id.clone(),
    };
    configure_reality_boring_ssl(&mut config, &verification).unwrap();

    let tcp = TcpStream::connect(address).await.unwrap();
    tokio_boring::connect(config, "localhost", tcp)
        .await
        .unwrap();
    server.await.unwrap().unwrap();

    let transcript = observed.lock().unwrap().take().unwrap();
    assert!(handshake_message_has_exact_length(
        &transcript.client_hello,
        1
    ));
    assert!(handshake_message_has_exact_length(
        &transcript.server_hello,
        2
    ));
}
