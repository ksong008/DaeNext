use super::*;
use crate::runtime::transport::wire::{read_dns_tcp_message_async, write_dns_tcp_message_async};
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, boring_quic_client_endpoint, boring_quic_server_config,
    boring_quic_server_endpoint, signed_tls_certificate_chain,
};
use std::time::Duration;

use dae_outbound_quic::boring_quic::{
    BoringQuicClientPolicy,
    build_boring_quic_client_config_with_session_cache_and_system_ca_snapshot as build,
    new_boring_quic_session_cache,
};
use dae_tls::SystemCaSnapshot;

#[test]
fn dns_quic_cache_checks_alpn_and_recovers_after_clear() {
    let cache = new_boring_quic_session_cache();
    for valid in ["doq", "h3"] {
        resident_dns_quic_client_config(valid, cache.clone()).unwrap();
    }
    for invalid in ["", &"a".repeat(256)] {
        assert!(resident_dns_quic_client_config(invalid, cache.clone()).is_err());
    }
    cache.clear();
    resident_dns_quic_client_config("doq", cache).unwrap();
}

#[tokio::test]
async fn dns_quic_authenticates_boring_peer_and_exchanges_doq_messages() {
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
    let address = "127.0.0.1:0".parse().unwrap();
    let server = boring_quic_server_endpoint(
        boring_quic_server_config(
            &chain.leaf_identity,
            &[b"doq".to_vec()],
            Arc::new(quinn::TransportConfig::default()),
        )
        .unwrap(),
        address,
    )
    .unwrap();
    let owner = new_boring_quic_session_cache();
    let config = build(
        &BoringQuicClientPolicy::new([b"doq"]).unwrap(),
        Arc::new(quinn::TransportConfig::default()),
        Some(owner.clone()),
        Some(Arc::new(snapshot)),
    )
    .unwrap();
    let mut client = boring_quic_client_endpoint(address).unwrap();
    client.set_default_client_config(config);

    let query = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut expected = query;
    expected[2] = 0x81;
    tokio::time::timeout(Duration::from_secs(5), async {
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            assert_eq!(
                dae_outbound_quic::boring_quic::selected_connection_alpn(&connection).as_deref(),
                Some(b"doq".as_slice())
            );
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
}
