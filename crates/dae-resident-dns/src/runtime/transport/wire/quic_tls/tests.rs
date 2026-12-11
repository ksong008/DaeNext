use super::*;
use crate::runtime::transport::wire::{read_dns_tcp_message_async, write_dns_tcp_message_async};
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use std::time::Duration;

#[test]
fn dns_quic_cache_isolates_ca_and_alpn_and_recovers_after_clear() {
    let chain =
        signed_tls_certificate_chain("cache.invalid", TestCertificateValidity::Current).unwrap();
    let roots = std::env::temp_dir().join(format!(
        "dae-doq-cache-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..)
    ));
    std::fs::write(&roots, chain.root_pem().unwrap()).unwrap();
    let snapshot = SystemCaSnapshot::load_from_path(roots.clone()).unwrap();
    let cache = new_dns_quic_session_cache();
    cache.client_config("doq", &snapshot).unwrap();
    assert_eq!(cache.0.lock().unwrap().as_ref().unwrap().alpn, "doq");
    cache.client_config("h3", &snapshot).unwrap();
    assert_eq!(cache.0.lock().unwrap().as_ref().unwrap().alpn, "h3");
    assert!(cache.client_config("", &snapshot).is_err());
    assert!(cache.client_config(&"a".repeat(256), &snapshot).is_err());
    let replacement =
        signed_tls_certificate_chain("cache.invalid", TestCertificateValidity::Current).unwrap();
    std::fs::write(&roots, replacement.root_pem().unwrap()).unwrap();
    let replacement = SystemCaSnapshot::load_from_path(roots.clone()).unwrap();
    std::fs::remove_file(roots).unwrap();
    assert_ne!(snapshot.identity(), replacement.identity());
    cache.client_config("h3", &replacement).unwrap();
    assert_eq!(
        &cache.0.lock().unwrap().as_ref().unwrap().ca,
        replacement.identity()
    );
    let poisoned = cache.clone();
    let _ = std::thread::spawn(move || {
        let _guard = poisoned.0.lock().unwrap();
        panic!("inject QUIC cache poison");
    })
    .join();
    assert!(cache.client_config("h3", &replacement).is_err());
    cache.clear();
    assert!(!cache.0.is_poisoned());
    assert!(cache.0.lock().unwrap().is_none());
    cache.client_config("h3", &replacement).unwrap();
}

#[tokio::test]
async fn dns_quic_authenticates_hybrid_only_peer_and_exchanges_doq_messages() {
    const NAME: &str = "doq-fixture.invalid";
    let chain = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let roots = std::env::temp_dir().join(format!(
        "dae-doq-test-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..),
    ));
    std::fs::write(&roots, chain.root_pem().unwrap()).unwrap();
    let snapshot = SystemCaSnapshot::load_from_path(roots.clone());
    std::fs::remove_file(&roots).unwrap();
    let snapshot = snapshot.unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    assert_eq!(provider.kx_groups.len(), 1);
    let leaf = chain.leaf_identity;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.certificate_der().unwrap().into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(
                leaf.private_key.private_key_to_der_pkcs8().unwrap(),
            )
            .into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let address = "127.0.0.1:0".parse().unwrap();
    let server =
        quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(tls)), address).unwrap();
    let owner = new_dns_quic_session_cache();
    let config = owner.client_config("doq", &snapshot).unwrap();
    let mut client = quinn::Endpoint::client(address).unwrap();
    client.set_default_client_config(config);

    let query = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut expected = query;
    expected[2] = 0x81;
    tokio::time::timeout(Duration::from_secs(5), async {
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let data = connection.handshake_data().unwrap();
            let data = data
                .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(data.protocol.as_deref(), Some(b"doq".as_slice()));
            for _ in 0..2 {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let request = read_dns_tcp_message_async(&mut recv).await.unwrap();
                assert_eq!(request, query);
                write_dns_tcp_message_async(&mut send, &expected)
                    .await
                    .unwrap();
                send.finish().unwrap();
                send.stopped().await.unwrap();
            }
        };
        let dial = async {
            let connection = client
                .connect(server.local_addr().unwrap(), NAME)
                .unwrap()
                .await
                .unwrap();
            for _ in 0..2 {
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                write_dns_tcp_message_async(&mut send, &query)
                    .await
                    .unwrap();
                send.finish().unwrap();
                assert_eq!(
                    read_dns_tcp_message_async(&mut recv).await.unwrap(),
                    expected
                );
                assert!(recv.read_chunk(1, true).await.unwrap().is_none());
            }
            connection
        };
        tokio::join!(peer, dial);
    })
    .await
    .unwrap();
    owner.clear();
    assert!(owner.0.lock().unwrap().is_none());
}
