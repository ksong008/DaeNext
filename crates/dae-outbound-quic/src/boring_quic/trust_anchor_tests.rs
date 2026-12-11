use super::*;
use crate::test_support::{
    TestCertificateValidity, TestTlsIdentity, boring_quic_client_endpoint,
    boring_quic_server_endpoint, signed_tls_certificate_chain,
};

const NAME: &str = "quic-anchor.invalid";
const ID: &[u8] = &[0x32];

fn install_alternate(ctx: &mut boring_v4_compat::ssl::SslContext, identity: &TestTlsIdentity) {
    let der = identity.certificate.to_der().unwrap();
    unsafe {
        let leaf = boring_sys::CRYPTO_BUFFER_new(der.as_ptr(), der.len(), std::ptr::null_mut());
        let credential = boring_sys::SSL_CREDENTIAL_new_x509();
        assert!(!leaf.is_null() && !credential.is_null());
        assert_eq!(
            boring_sys::SSL_CREDENTIAL_set1_cert_chain(credential, &leaf, 1),
            1
        );
        assert_eq!(
            boring_sys::SSL_CREDENTIAL_set1_private_key(credential, identity.private_key.as_ptr()),
            1
        );
        boring_sys::SSL_CREDENTIAL_set_must_match_issuer(credential, 1);
        assert_eq!(
            boring_sys::SSL_CREDENTIAL_set1_trust_anchor_id(credential, ID.as_ptr(), ID.len()),
            1
        );
        assert_eq!(
            boring_sys::SSL_CTX_add1_credential(ctx.as_ptr(), credential),
            1
        );
        boring_sys::SSL_CREDENTIAL_free(credential);
        boring_sys::CRYPTO_BUFFER_free(leaf);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn quic_retries_with_only_the_selected_trusted_anchor() {
    let fallback = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let alternate = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let mut server = quinn_boring::ServerConfig::new().unwrap();
    server.set_alpn(&[b"h3".to_vec()]).unwrap();
    let ctx = server.ctx_mut();
    ctx.set_certificate(fallback.leaf_identity.certificate)
        .unwrap();
    ctx.set_private_key(fallback.leaf_identity.private_key)
        .unwrap();
    install_alternate(ctx, &alternate.leaf_identity);
    let server = boring_quic_server_endpoint(
        quinn_boring::helpers::server_config(Arc::new(server)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let remote = server.local_addr().unwrap();
    let client = boring_quic_client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut crypto = quinn_boring::ClientConfig::new().unwrap();
    crypto.set_alpn(&[b"h3".to_vec()]).unwrap();
    configure_chrome_152(&mut crypto, None).unwrap();
    let wrong_id = [1, 0x21];
    unsafe {
        let store = boring_sys::SSL_CTX_get_cert_store(crypto.ctx().as_ptr());
        assert_eq!(
            boring_sys::X509_STORE_add_cert(store, alternate.root_certificate.as_ptr()),
            1
        );
        assert_eq!(
            boring_sys::SSL_CTX_set1_requested_trust_anchors(
                crypto.ctx().as_ptr(),
                wrong_id.as_ptr(),
                wrong_id.len()
            ),
            1
        );
    }
    let configs = BoringQuicTrustAnchorConfig {
        crypto: Arc::new(crypto),
        transport: Arc::new(quinn::TransportConfig::default()),
        trusted_ids: Arc::from([1, ID[0]]),
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                let (config, observed) = configs.observe_selection_failure();
                assert!(
                    client
                        .connect_with(config, remote, NAME)
                        .unwrap()
                        .await
                        .is_err()
                );
                let id = observed.take_selected().unwrap();
                assert_eq!(id, [1, ID[0]]);
                assert!(observed.take_selected().is_none());
                let connection = client
                    .connect_with(configs.retry(id.clone()), remote, NAME)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(selected_connection_alpn(&connection), Some(b"h3".to_vec()));
                let mut stream = connection.open_uni().await.unwrap();
                stream.write_all(b"verified").await.unwrap();
                stream.finish().unwrap();
                connection.closed().await;
                assert!(
                    client
                        .connect_with(configs.retry(id), remote, "wrong.invalid")
                        .unwrap()
                        .await
                        .is_err()
                );
            },
            async {
                assert!(server.accept().await.unwrap().await.is_err());
                let connection = server.accept().await.unwrap().await.unwrap();
                let mut stream = connection.accept_uni().await.unwrap();
                assert_eq!(stream.read_to_end(32).await.unwrap(), b"verified");
                connection.close(0_u32.into(), b"done");
                assert!(server.accept().await.unwrap().await.is_err());
            }
        );
    })
    .await
    .unwrap();
    client.wait_idle().await;
    server.wait_idle().await;
}

#[cfg(feature = "experiment-rustls-h3")]
#[tokio::test(flavor = "current_thread")]
async fn craftls_quic_redials_with_a_locally_trusted_anchor_after_issuer_failure() {
    use crate::runtime_tls::QuicTrustAnchorConfig;
    use crate::test_support::signed_tls_certificate_chain_with_root_name;

    let fallback = signed_tls_certificate_chain_with_root_name(
        NAME,
        TestCertificateValidity::Current,
        "Untrusted QUIC fallback root",
    )
    .unwrap()
    .leaf_identity;
    let alternate = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let second = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let mut server = quinn_boring::ServerConfig::new().unwrap();
    server.set_alpn(&[b"h3".to_vec()]).unwrap();
    let ctx = server.ctx_mut();
    ctx.set_certificate(fallback.certificate).unwrap();
    ctx.set_private_key(fallback.private_key).unwrap();
    install_alternate(ctx, &alternate.leaf_identity);
    let server = boring_quic_server_endpoint(
        quinn_boring::helpers::server_config(Arc::new(server)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();

    let dir = std::env::temp_dir().join(format!("dae-quic-anchor-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let roots_path = dir.join("roots.pem");
    let manifest_path = dir.join("metadata.json");
    let mut roots = alternate.root_certificate.to_pem().unwrap();
    roots.extend(second.root_certificate.to_pem().unwrap());
    std::fs::write(&roots_path, roots).unwrap();
    let digest = |certificate: &boring_v4_compat::x509::X509| {
        boring_v4_compat::sha::sha256(&certificate.to_der().unwrap())
            .iter()
            .map(|value| format!("{value:02x}"))
            .collect::<String>()
    };
    std::fs::write(
        &manifest_path,
        format!(
            r#"{{"groups":[{{"id":"80.1","members":[{{"id":"50","sha256":"{}"}},{{"id":"51","sha256":"{}"}}]}}]}}"#,
            digest(&alternate.root_certificate),
            digest(&second.root_certificate),
        ),
    )
    .unwrap();
    let ca = SystemCaSnapshot::load_from_path_with_trust_metadata(roots_path, manifest_path);
    std::fs::remove_dir_all(&dir).unwrap();
    let policy = BoringQuicClientPolicy::new([b"h3"])
        .unwrap()
        .client_hello_profile(BoringQuicClientHelloProfile::Chrome152);
    let (_, configs) = QuicTrustAnchorConfig::build(
        &policy,
        Arc::new(quinn::TransportConfig::default()),
        None,
        Some(Arc::new(ca.unwrap())),
    )
    .unwrap();
    let configs = configs.unwrap();
    let remote = server.local_addr().unwrap();
    let client = boring_quic_client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                let (config, observed) = configs.observe_selection_failure().unwrap();
                let error = client
                    .connect_with(config, remote, NAME)
                    .unwrap()
                    .await
                    .unwrap_err();
                let id = observed
                    .take_selected()
                    .unwrap_or_else(|| panic!("no trusted alternate after {error:?}"));
                assert_eq!(id, [1, ID[0]]);
                let connection = client
                    .connect_with(configs.retry(id).unwrap(), remote, NAME)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(
                    crate::runtime_tls::selected_alpn(&connection),
                    Some(b"h3".to_vec())
                );
                let mut stream = connection.open_uni().await.unwrap();
                stream.write_all(b"verified").await.unwrap();
                stream.finish().unwrap();
                connection.closed().await;
            },
            async {
                assert!(server.accept().await.unwrap().await.is_err());
                let connection = server.accept().await.unwrap().await.unwrap();
                let mut stream = connection.accept_uni().await.unwrap();
                assert_eq!(stream.read_to_end(32).await.unwrap(), b"verified");
                connection.close(0_u32.into(), b"done");
            },
        );
    })
    .await
    .unwrap();
    client.wait_idle().await;
    server.wait_idle().await;
}

#[tokio::test(flavor = "current_thread")]
async fn quic_verifies_mtc_and_requires_a_fresh_handshake() {
    use std::fs;

    let temp = std::env::temp_dir().join(format!("dae-quic-mtc-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let ca_path = temp.join("ca.pem");
    fs::write(
        &ca_path,
        include_bytes!("../../../../testdata/utls_clienthello/isrg-root-x2.pem"),
    )
    .unwrap();
    let metadata_path = temp.join("mtc.json");
    fs::write(
        &metadata_path,
        include_bytes!("../../../../testdata/tls_trust/mtc.json"),
    )
    .unwrap();
    let plain = Arc::new(SystemCaSnapshot::load_from_path(ca_path.clone()).unwrap());
    let configured = Arc::new(
        SystemCaSnapshot::load_from_path_with_trust_metadata(ca_path, metadata_path).unwrap(),
    );
    fs::remove_dir_all(&temp).unwrap();

    let mut server = quinn_boring::ServerConfig::new().unwrap();
    server.set_alpn(&[b"h3".to_vec()]).unwrap();
    let cert = boring_v4_compat::x509::X509::from_pem(include_bytes!(
        "../../../../testdata/tls_trust/mtc-leaf.pem"
    ))
    .unwrap();
    let key = boring_v4_compat::pkey::PKey::private_key_from_pem(include_bytes!(
        "../../../../testdata/tls_trust/mtc-test-key.pem"
    ))
    .unwrap();
    server.ctx_mut().set_certificate(cert).unwrap();
    server.ctx_mut().set_private_key(key).unwrap();
    let server = boring_quic_server_endpoint(
        quinn_boring::helpers::server_config(Arc::new(server)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let remote = server.local_addr().unwrap();
    let client = boring_quic_client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let policy = BoringQuicClientPolicy::new([b"h3"])
        .unwrap()
        .client_hello_profile(BoringQuicClientHelloProfile::Chrome152)
        .zero_rtt(true);
    #[cfg(feature = "experiment-rustls-h3")]
    let craftls_cache = crate::runtime_tls::new_session_cache();
    let cache = new_boring_quic_session_cache();
    for craftls in [
        false,
        #[cfg(feature = "experiment-rustls-h3")]
        true,
    ] {
        for (snapshot, host, valid) in [
            (&configured, "a.example", true),
            (&configured, "a.example", true),
            (&configured, "wrong.example", false),
            (&plain, "a.example", false),
        ] {
            let transport = Arc::new(quinn::TransportConfig::default());
            let config = if craftls {
                #[cfg(feature = "experiment-rustls-h3")]
                {
                    crate::runtime_tls::build_client_config_with_snapshot(
                        &policy.clone().zero_rtt(false),
                        transport,
                        Some(craftls_cache.clone()),
                        Some(snapshot.clone()),
                    )
                    .unwrap()
                }
                #[cfg(not(feature = "experiment-rustls-h3"))]
                unreachable!()
            } else {
                build_boring_quic_client_config_with_session_cache_and_system_ca_snapshot(
                    &policy,
                    transport,
                    Some(cache.clone()),
                    Some(snapshot.clone()),
                )
                .unwrap()
            };
            let (client_result, ()) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(
                        async {
                            let connecting = client.connect_with(config, remote, host).unwrap();
                            let connecting = match connecting.into_0rtt() {
                                Ok(_) => panic!("MTC connector unexpectedly enabled 0-RTT"),
                                Err(connecting) => connecting,
                            };
                            let connection = connecting.await;
                            if let Ok(connection) = &connection {
                                assert_eq!(
                                    crate::runtime_tls::selected_alpn(connection),
                                    Some(b"h3".to_vec())
                                );
                                if !craftls {
                                    assert!(
                                        !connection
                                            .handshake_data()
                                            .unwrap()
                                            .downcast::<quinn_boring::HandshakeData>()
                                            .unwrap()
                                            .session_reused
                                    );
                                }
                                let mut stream = connection.open_uni().await.unwrap();
                                stream.write_all(b"verified").await.unwrap();
                                stream.finish().unwrap();
                                connection.closed().await;
                            }
                            connection
                        },
                        async {
                            let connection = server.accept().await.unwrap().await;
                            assert_eq!(connection.is_ok(), valid);
                            if let Ok(connection) = connection {
                                let mut stream = connection.accept_uni().await.unwrap();
                                assert_eq!(stream.read_to_end(32).await.unwrap(), b"verified");
                                connection.close(0_u32.into(), b"done");
                            }
                        },
                    )
                })
                .await
                .unwrap();
            assert_eq!(
                client_result.is_ok(),
                valid,
                "{host}: {:?}",
                client_result.err()
            );
        }
    }
    client.wait_idle().await;
    server.wait_idle().await;
}

#[cfg(feature = "experiment-rustls-h3")]
#[tokio::test(flavor = "current_thread")]
async fn craftls_quic_pins_the_leaf_and_checks_explicit_roots_independently() {
    let chain = signed_tls_certificate_chain(NAME, TestCertificateValidity::Current).unwrap();
    let der = chain.leaf_identity.certificate_der().unwrap();
    let pin = boring_v4_compat::sha::sha256(&der);
    let mut wrong_pin = pin;
    wrong_pin[0] ^= 1;
    let pem = std::env::temp_dir().join(format!("dae-quic-pin-{}.pem", std::process::id()));
    std::fs::write(&pem, chain.root_pem().unwrap()).unwrap();
    let custom = SystemCaSnapshot::load_from_path(pem.clone()).unwrap();
    std::fs::write(
        &pem,
        include_bytes!("../../../../testdata/utls_clienthello/isrg-root-x2.pem"),
    )
    .unwrap();
    let unknown = SystemCaSnapshot::load_from_path(pem.clone()).unwrap();
    std::fs::remove_file(&pem).unwrap();
    let transport = Arc::new(quinn::TransportConfig::default());
    let server = boring_quic_server_endpoint(
        crate::test_support::boring_quic_server_config(
            &chain.leaf_identity,
            &[b"h3".to_vec()],
            transport.clone(),
        )
        .unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let client = boring_quic_client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let remote = server.local_addr().unwrap();
    let custom = Arc::new(custom);
    let unknown = Arc::new(unknown);
    for (roots, digest, require_webpki, accepted) in [
        (&custom, pin, true, true),
        (&custom, wrong_pin, true, false),
        (&unknown, pin, true, false),
        (&unknown, pin, false, true),
    ] {
        let policy = BoringQuicClientPolicy::new([b"h3"])
            .unwrap()
            .pinned_leaf_sha256(digest, require_webpki);
        let config = crate::runtime_tls::build_client_config_with_snapshot(
            &policy,
            transport.clone(),
            None,
            Some(roots.clone()),
        )
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                async {
                    let connection = client.connect_with(config, remote, NAME).unwrap().await;
                    assert_eq!(connection.is_ok(), accepted, "{connection:?}");
                    if let Ok(connection) = connection {
                        assert_eq!(
                            crate::runtime_tls::selected_alpn(&connection),
                            Some(b"h3".to_vec())
                        );
                        let mut stream = connection.open_uni().await.unwrap();
                        stream.write_all(b"verified").await.unwrap();
                        stream.finish().unwrap();
                        connection.closed().await;
                    }
                },
                async {
                    let connection = server.accept().await.unwrap().await;
                    assert_eq!(connection.is_ok(), accepted);
                    if let Ok(connection) = connection {
                        let mut stream = connection.accept_uni().await.unwrap();
                        assert_eq!(stream.read_to_end(32).await.unwrap(), b"verified");
                        connection.close(0_u32.into(), b"done");
                    }
                },
            );
        })
        .await
        .unwrap();
    }
    client.wait_idle().await;
    server.wait_idle().await;
}
