use super::*;
use crate::runtime::routing::parse_dns_upstream;
use crate::runtime::transport::wire::{
    new_dns_quic_session_cache, resident_dns_quic_client_config,
};
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use std::{path::Path, process::Command, time::Duration};

#[test]
fn dns_h3_uses_hybrid_tls_roots_and_preserves_dns_payloads() {
    const FIXTURE: &str = "DAE_TEST_DNS_H3_CA";
    if let Some(path) = std::env::var_os(FIXTURE) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exchange(Path::new(&path)));
        return;
    }
    let path = std::env::temp_dir().join(format!(
        "dae-dns-h3-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..),
    ));
    let name = concat!(
        module_path!(),
        "::dns_h3_uses_hybrid_tls_roots_and_preserves_dns_payloads"
    );
    let (_, name) = name.split_once("::").unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(FIXTURE, &path)
        .env("SSL_CERT_FILE", &path)
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn exchange(ca_path: &Path) {
    const NAME: &str = "doh3-fixture.invalid";
    let chain = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
    let leaf = chain.leaf_identity;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    assert_eq!(provider.kx_groups.len(), 1);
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
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let address = "127.0.0.1:0".parse().unwrap();
    let server =
        quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), address)
            .unwrap();
    let cache = new_dns_quic_session_cache();
    let mut endpoint = quinn::Endpoint::client(address).unwrap();
    endpoint
        .set_default_client_config(resident_dns_quic_client_config("h3", cache.clone()).unwrap());
    let upstream = parse_dns_upstream(
        0,
        "hybrid",
        &format!("h3://{NAME}/dns-query"),
        server.local_addr().unwrap(),
        0,
    )
    .unwrap();
    let query = build_dns_query_packet(0x1234, "hybrid.example", 1).unwrap();
    time::timeout(Duration::from_secs(8), async {
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let data = connection.handshake_data().unwrap();
            let data = data
                .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(data.protocol.as_deref(), Some(b"h3".as_slice()));
            let mut incoming: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
            for _ in 0..2 {
                let resolver = incoming.accept().await.unwrap().unwrap();
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.uri().path(), "/dns-query");
                let encoded = request.uri().query().unwrap().strip_prefix("dns=").unwrap();
                let expected = build_doh_request(NAME, NAME, "/dns-query", &query).unwrap();
                assert_eq!(Some(encoded), expected.dns_query.as_deref());
                let mut response = query.clone();
                response[..2].fill(0);
                response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                stream
                    .send_response(
                        http::Response::builder()
                            .header(http::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                for chunk in response.chunks(7) {
                    stream
                        .send_data(Bytes::copy_from_slice(chunk))
                        .await
                        .unwrap();
                }
                stream.finish().await.unwrap();
            }
            incoming.accept().await.ok();
        };
        let client = async {
            let connection = endpoint
                .connect(server.local_addr().unwrap(), NAME)
                .unwrap()
                .await
                .unwrap();
            let (mut driver, mut client) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .unwrap();
            let task = tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            for _ in 0..2 {
                let response = forward_dns_h3_with_client_async(&upstream, &query, &mut client)
                    .await
                    .unwrap();
                assert_eq!(&response[..2], &query[..2]);
                assert_eq!(&response[2..4], &0x8180_u16.to_be_bytes());
                assert_eq!(&response[4..], &query[4..]);
            }
            connection.close(0u32.into(), b"H3 fixture complete");
            task.abort();
        };
        tokio::join!(peer, client);

        let replacement =
            signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
        std::fs::write(ca_path, replacement.root_pem().unwrap()).unwrap();
        dae_tls::refresh_system_ca_snapshot().unwrap();
        endpoint.set_default_client_config(
            resident_dns_quic_client_config("h3", cache.clone()).unwrap(),
        );
        let reject_peer = async {
            let _ = server.accept().await.unwrap().await;
        };
        let reject_client = async {
            assert!(
                endpoint
                    .connect(server.local_addr().unwrap(), NAME)
                    .unwrap()
                    .await
                    .is_err()
            );
        };
        tokio::join!(reject_peer, reject_client);
    })
    .await
    .unwrap();
    cache.clear();
    endpoint.close(0u32.into(), b"fixture complete");
    server.close(0u32.into(), b"fixture complete");
    endpoint.wait_idle().await;
    server.wait_idle().await;
}
