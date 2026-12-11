use super::*;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use dae_outbound_stream::shared_transport::resolve_utls_client_hello_id;
use rustls::{NamedGroup, pki_types::PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

#[test]
fn verified_resident_tcp_negotiates_x25519_mlkem768() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::verified_resident_tcp_negotiates_x25519_mlkem768"
        ),
        run_hybrid_tcp_exchange,
    );
}

pub(super) fn run_with_system_ca(test_name: &str, run: impl FnOnce(std::path::PathBuf)) {
    const TEST_CHILD: &str = "DAE_TEST_ISOLATED_TCP_CA";
    if let Some(ca_path) = std::env::var_os(TEST_CHILD) {
        run(ca_path.into());
        return;
    }
    let ca_path = std::env::temp_dir().join(format!(
        "dae-test-tcp-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..),
    ));
    let executable = std::env::current_exe().unwrap();
    let test_name = test_name.split_once("::").unwrap().1;
    let output = std::process::Command::new(executable)
        .args(["--exact", test_name, "--nocapture"])
        .env(TEST_CHILD, &ca_path)
        .env("SSL_CERT_FILE", &ca_path)
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    if ca_path.exists() {
        std::fs::remove_file(&ca_path).unwrap();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

fn run_hybrid_tcp_exchange(ca_path: std::path::PathBuf) {
    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
    let identity = chain.leaf_identity;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate_der().unwrap().into()],
            PrivatePkcs8KeyDer::from(identity.private_key.private_key_to_der_pkcs8().unwrap())
                .into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
        &resolve_utls_client_hello_id("chrome").unwrap(),
    );
    proxy.utls_fingerprint = None;
    proxy.server_name = "localhost".into();
    proxy.alpn = vec!["h2".to_owned()];
    proxy.materialize_execution();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            time::timeout(std::time::Duration::from_secs(5), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                let endpoint = ResidentXhttpEndpointPlan::from_proxy(&proxy);
                for xhttp in [false, true] {
                    let peer = async {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let mut tcp = acceptor.accept(tcp).await.unwrap();
                        let mut bytes = [0; 4];
                        tcp.read_exact(&mut bytes).await.unwrap();
                        tcp.write_all(&bytes).await.unwrap();
                        tcp.flush().await.unwrap();
                    };
                    let dial = async {
                        let mut client = if xhttp {
                            open_async_xhttp_endpoint_tls_client_at_candidates(
                                &endpoint,
                                &[addr],
                                0,
                                false,
                            )
                            .await
                        } else {
                            open_async_vless_tls_client_with_flow_at_candidates(
                                &proxy,
                                &[addr],
                                0,
                                false,
                            )
                            .await
                        }
                        .unwrap();
                        assert_eq!(client.negotiated_alpn(), Some(b"h2".as_slice()));
                        let AsyncVlessTlsEngine::Rustls { tls } = &client.engine else {
                            panic!("expected the rustls TCP underlay");
                        };
                        assert_eq!(
                            tls.get_ref()
                                .1
                                .negotiated_key_exchange_group()
                                .unwrap()
                                .name(),
                            NamedGroup::X25519MLKEM768,
                        );
                        client.write_all(b"ping").await.unwrap();
                        client.flush().await.unwrap();
                        let mut bytes = [0; 4];
                        client.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(&bytes, b"ping");
                    };
                    tokio::join!(peer, dial);
                }
            })
            .await
            .unwrap();
        });
}
