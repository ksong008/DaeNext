use super::*;

#[test]
fn explicit_insecure_tls_works_without_roots_and_verified_tls_still_rejects() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::explicit_insecure_tls_works_without_roots_and_verified_tls_still_rejects"
        ),
        run_insecure_exchange,
    );
}

fn run_insecure_exchange(ca_path: std::path::PathBuf) {
    assert!(!ca_path.exists());
    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let identity = chain.leaf_identity;
    let other =
        signed_tls_certificate_chain("another.invalid", TestCertificateValidity::Current).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            time::timeout(std::time::Duration::from_secs(10), async {
                for allow_insecure in [true, false] {
                    if !allow_insecure {
                        std::fs::write(&ca_path, other.root_pem().unwrap()).unwrap();
                    }
                    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                            rustls::crypto::aws_lc_rs::default_provider(),
                        ))
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![identity.certificate_der().unwrap().into()],
                            PrivatePkcs8KeyDer::from(
                                identity.private_key.private_key_to_der_pkcs8().unwrap(),
                            )
                            .into(),
                        )
                        .unwrap();
                        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                        let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
                            &resolve_utls_client_hello_id("firefox_105").unwrap(),
                        );
                        proxy.utls_fingerprint = None;
                        proxy.server_name = "different.invalid".into();
                        proxy.allow_insecure = allow_insecure;
                        proxy.materialize_execution();
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let addr = listener.local_addr().unwrap();
                        let peer = async {
                            let (tcp, _) = listener.accept().await.unwrap();
                            let result = acceptor.accept(tcp).await;
                            if allow_insecure {
                                let mut tls = result.unwrap();
                                let mut body = [0; 4];
                                tls.read_exact(&mut body).await.unwrap();
                                assert_eq!(&body, b"ping");
                                tls.write_all(&body).await.unwrap();
                                tls.flush().await.unwrap();
                            } else {
                                assert!(result.is_err());
                            }
                        };
                        let dial = async {
                            let result = open_async_vless_tls_client_with_flow_at_candidates(
                                &proxy,
                                &[addr],
                                0,
                                false,
                            )
                            .await;
                            if allow_insecure {
                                let mut client = result.expect("explicit insecure handshake");
                                assert!(matches!(
                                    client.engine,
                                    AsyncVlessTlsEngine::Rustls { .. }
                                ));
                                client.write_all(b"ping").await.unwrap();
                                client.flush().await.unwrap();
                                let mut response = [0; 4];
                                client.read_exact(&mut response).await.unwrap();
                                assert_eq!(&response, b"ping");
                                assert!(!ca_path.exists());
                            } else {
                                let error =
                                    result.err().expect("untrusted server must be rejected");
                                assert!(error.contains("invalid peer certificate"), "{error}");
                            }
                        };
                        tokio::join!(peer, dial);
                    }
                }
            })
            .await
            .unwrap();
        });
}
