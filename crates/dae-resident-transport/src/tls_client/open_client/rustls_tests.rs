use super::*;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use dae_outbound_stream::shared_transport::resolve_utls_client_hello_id;
use dae_resident_model::ResidentProxyProtocolPlan;
use foreign_types::ForeignTypeRef;
use rustls::{NamedGroup, pki_types::PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

mod insecure_tests;

#[tokio::test(flavor = "current_thread")]
async fn registered_fingerprints_preserve_alpn_and_select_the_expected_tls_engine() {
    use dae_outbound::shared_transport::{
        SUPPORTED_UTLS_FINGERPRINTS, test_support::self_signed_tls_identity,
    };

    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let mut acceptor =
        boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls()).unwrap();
    acceptor.set_certificate(&identity.certificate).unwrap();
    acceptor.set_private_key(&identity.private_key).unwrap();
    acceptor.set_alpn_select_callback(|_, offered| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", offered)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    for fingerprint in SUPPORTED_UTLS_FINGERPRINTS {
        assert_eq!(
            resolve_utls_client_hello_id(fingerprint.name).unwrap(),
            *fingerprint
        );
        let verified = utls_template_boring::capture_tests::test_tls_proxy(fingerprint);
        let policy = ResidentTlsPolicy::from_proxy(&verified);
        assert_eq!(
            rustls_tcp::supports_proxy(&verified, &policy),
            fingerprint.name != "chrome_152"
        );
        for explicit_alpn in [false, true] {
            let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(fingerprint);
            proxy.allow_insecure = true;
            proxy.server_name = "localhost".into();
            if explicit_alpn {
                proxy.alpn = vec!["http/1.1".into()];
            }
            proxy.materialize_execution();
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ssl = Ssl::new(acceptor.context()).unwrap();
                utls_template_boring::configure_alps_h2(&mut ssl, true).unwrap();
                unsafe { boring_sys::SSL_set_server_padding_enabled(ssl.as_ptr(), 1) };
                let mut tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
                    .accept()
                    .await
                    .unwrap();
                let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                let alps = unsafe { boring_sys::SSL_has_application_settings(tls.ssl().as_ptr()) };
                tls.write_all(b"fingerprint").await.unwrap();
                (alpn, alps)
            };
            let client = async {
                let mut tls = open_async_vless_tls_client_with_flow_at_candidates(
                    &proxy,
                    &[address],
                    0,
                    false,
                )
                .await
                .unwrap();
                let rustls = matches!(tls.engine, AsyncVlessTlsEngine::Rustls { .. });
                assert!(rustls, "{}", fingerprint.name);
                let mut body = [0; 11];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"fingerprint");
            };
            let ((alpn, alps), ()) = time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(server, client)
            })
            .await
            .unwrap();
            let expected: &[u8] = if explicit_alpn { b"http/1.1" } else { b"h2" };
            assert_eq!(
                alpn.as_deref(),
                Some(expected),
                "{} (explicit ALPN: {explicit_alpn})",
                fingerprint.name
            );
            let expected_alps =
                !explicit_alpn && matches!(fingerprint.name, "chrome_132" | "chrome_152");
            assert_eq!(alps, i32::from(expected_alps), "{}", fingerprint.name);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn craftls_browser_aliases_send_the_same_client_hello_as_their_named_profiles() {
    for (alias, canonical) in [
        ("chrome", "chrome_auto"),
        ("firefox", "firefox_105"),
        ("safari", "safari_16_0"),
    ] {
        let alias_hello = capture_craftls_client_hello(alias).await;
        let canonical_hello = capture_craftls_client_hello(canonical).await;
        assert_eq!(alias_hello, canonical_hello, "{alias} and {canonical}");
        assert_eq!(alias_hello.alpn.as_deref().unwrap(), ["h2", "http/1.1"]);
        assert_eq!(alias_hello.session_id_len, 32);
        assert_eq!(alias_hello.sni.as_deref(), Some("utls-profiles.invalid"));
        if alias == "chrome" {
            assert_eq!(
                alias_hello.supported_groups.as_deref().unwrap(),
                ["0a0a", "001d", "0017", "0018"]
            );
            assert_eq!(
                alias_hello.key_share_groups.as_deref().unwrap(),
                ["0a0a", "001d"]
            );
        }
    }
    let hybrid = capture_craftls_client_hello("chrome_132").await;
    assert!(hybrid.extension_types.iter().any(|code| code == "fe0d"));
    assert!(hybrid.extension_types.iter().any(|code| code == "44cd"));
    assert!(hybrid.extension_types.iter().any(|code| code == "ff01"));
    assert!(!hybrid.cipher_suites.iter().any(|code| code == "00ff"));
    assert_eq!(
        hybrid.supported_versions.as_deref().unwrap(),
        ["0a0a", "0304", "0303"]
    );
    let newer = capture_craftls_client_hello("chrome_152").await;
    for extension in ["44cd", "fe0d", "12e0"] {
        assert!(newer.extension_types.iter().any(|code| code == extension));
    }
    assert!(!newer.extension_types.iter().any(|code| code == "ca34"));
    assert_eq!(
        &newer.signature_schemes.unwrap()[..4],
        ["0a0a", "0904", "0905", "0906"]
    );
}

async fn capture_craftls_client_hello(
    name: &str,
) -> dae_outbound_stream::shared_transport::UtlsClientHelloProfile {
    use dae_outbound_stream::shared_transport::parse_utls_client_hello_record;

    let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
        &resolve_utls_client_hello_id(name).unwrap(),
    );
    proxy.allow_insecure = true;
    proxy.materialize_execution();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = async {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        tcp.read_exact(&mut header).await.unwrap();
        let mut record = header.to_vec();
        record.resize(
            5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
            0,
        );
        tcp.read_exact(&mut record[5..]).await.unwrap();
        record
    };
    let candidates = [address];
    let client = open_async_vless_tls_client_with_flow_at_candidates(&proxy, &candidates, 0, false);
    let (record, result) = time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert!(
        result.err().unwrap().starts_with("rustls handshake:"),
        "{name}"
    );
    if matches!(name, "chrome_132" | "chrome_152") {
        let grease = utls_template_boring::capture_tests::extension_body(&record, 0xfe0d);
        assert_eq!(grease[0], 0);
        assert_eq!(u16::from_be_bytes([grease[6], grease[7]]), 32);
        let length = u16::from_be_bytes([grease[40], grease[41]]);
        assert_eq!(usize::from(length), grease.len() - 42);
        assert!(matches!(length, 144 | 176 | 208 | 240));
    }
    let mut captured = parse_utls_client_hello_record(&record).unwrap();
    for values in [
        Some(&mut captured.cipher_suites),
        Some(&mut captured.extension_types),
        captured.supported_versions.as_mut(),
        captured.supported_groups.as_mut(),
        captured.key_share_groups.as_mut(),
        captured.signature_schemes.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        for value in values {
            let code = u16::from_str_radix(value, 16).unwrap();
            if code.to_be_bytes()[0] == code.to_be_bytes()[1] && code & 0x0f0f == 0x0a0a {
                *value = "0a0a".into();
            }
        }
    }
    if name.starts_with("chrome") {
        captured.extension_types.sort_unstable();
    }
    captured
}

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

#[test]
fn vision_craftls_handoff_preserves_plaintext_and_raw_record_boundaries() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::vision_craftls_handoff_preserves_plaintext_and_raw_record_boundaries"
        ),
        run_vision_handoff,
    );
}

fn run_vision_handoff(ca_path: std::path::PathBuf) {
    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
    let identity = chain.leaf_identity;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.certificate_der().unwrap().into()],
        PrivatePkcs8KeyDer::from(identity.private_key.private_key_to_der_pkcs8().unwrap()).into(),
    )
    .unwrap();
    let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
        &resolve_utls_client_hello_id("chrome").unwrap(),
    );
    proxy.protocol = "vless";
    proxy.handler = ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    };
    proxy.flow = "xtls-rprx-vision".into();
    proxy.utls_fingerprint = None;
    proxy.server_name = "localhost".into();
    proxy.alpn.clear();
    proxy.materialize_execution();
    let plain = (0..32769).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let raw = [0xff, 0, 0x17, 3, 3, 0, 1, 0x55];
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            time::timeout(std::time::Duration::from_secs(10), async {
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                for read_size in [1, 17, 1024, 16384] {
                    let peer = async {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let mut tls = acceptor.accept(tcp).await.unwrap();
                        let mut ready = [0; 5];
                        tls.read_exact(&mut ready).await.unwrap();
                        assert_eq!(&ready, b"ready");
                        tls.write_all(&plain).await.unwrap();
                        tls.flush().await.unwrap();
                        // Queue raw data immediately after the encrypted records.
                        let tcp = tls.get_mut().0;
                        tcp.write_all(&raw).await.unwrap();
                        let mut reply = [0; 8];
                        tcp.read_exact(&mut reply).await.unwrap();
                        assert_eq!(&reply, b"raw-ping");
                    };
                    let dial = async {
                        let mut client = open_async_vless_tls_client_with_flow_at_candidates(
                            &proxy,
                            &[addr],
                            0,
                            false,
                        )
                        .await
                        .unwrap();
                        assert!(matches!(client.engine, AsyncVlessTlsEngine::Rustls { .. }));
                        client.write_all(b"ready").await.unwrap();
                        client.flush().await.unwrap();
                        client.enable_vision_record_handoff();
                        let mut output = Vec::new();
                        let mut buffer = vec![0; read_size];
                        while output.len() < plain.len() {
                            let count = std::future::poll_fn(|cx| {
                                let mut buf = ReadBuf::new(&mut buffer);
                                match client.poll_plain_read(cx, &mut buf) {
                                    Poll::Ready(result) => {
                                        Poll::Ready(result.map(|()| buf.filled().len()))
                                    }
                                    Poll::Pending => {
                                        if client.take_vision_record_handoff() {
                                            cx.waker().wake_by_ref();
                                        }
                                        Poll::Pending
                                    }
                                }
                            })
                            .await
                            .unwrap();
                            assert!(count > 0);
                            output.extend_from_slice(&buffer[..count]);
                        }
                        assert_eq!(output, plain);
                        // Pending plaintext must be drained before the gate permits raw reads.
                        std::future::poll_fn(|cx| {
                            let mut buf = ReadBuf::new(&mut buffer);
                            assert!(client.poll_plain_read(cx, &mut buf).is_pending());
                            assert!(buf.filled().is_empty());
                            assert!(client.take_vision_record_handoff());
                            Poll::Ready(())
                        })
                        .await;
                        let mut received = Vec::new();
                        while received.len() < raw.len() {
                            let count = std::future::poll_fn(|cx| {
                                let mut buf = ReadBuf::new(&mut buffer);
                                client
                                    .poll_raw_read(cx, &mut buf)
                                    .map(|result| result.map(|()| buf.filled().len()))
                            })
                            .await
                            .unwrap();
                            assert!(count > 0);
                            received.extend_from_slice(&buffer[..count]);
                        }
                        assert_eq!(received, raw);
                        let mut sent = 0;
                        while sent < 8 {
                            sent += std::future::poll_fn(|cx| {
                                client.poll_raw_write(cx, &b"raw-ping"[sent..])
                            })
                            .await
                            .unwrap();
                        }
                        std::future::poll_fn(|cx| client.poll_raw_flush(cx))
                            .await
                            .unwrap();
                    };
                    tokio::join!(peer, dial);
                }
            })
            .await
            .unwrap();
        });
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

#[test]
fn craftls_browser_profiles_complete_legacy_tls12_with_boringssl() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::craftls_browser_profiles_complete_legacy_tls12_with_boringssl"
        ),
        |ca_path| {
            let chain = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current)
                .unwrap();
            std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    for (cipher, suite) in [
                        (
                            "ECDHE-RSA-AES128-SHA",
                            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                        ),
                        (
                            "ECDHE-RSA-AES256-SHA",
                            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                        ),
                        (
                            "AES128-GCM-SHA256",
                            rustls::CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                        ),
                        (
                            "AES256-GCM-SHA384",
                            rustls::CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
                        ),
                        (
                            "AES128-SHA",
                            rustls::CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
                        ),
                        (
                            "AES256-SHA",
                            rustls::CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
                        ),
                    ] {
                        let mut acceptor = boring::ssl::SslAcceptor::mozilla_intermediate_v5(
                            boring::ssl::SslMethod::tls(),
                        )
                        .unwrap();
                        acceptor
                            .set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_2))
                            .unwrap();
                        acceptor
                            .set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_2))
                            .unwrap();
                        acceptor.set_cipher_list(cipher).unwrap();
                        acceptor
                            .set_certificate(&chain.leaf_identity.certificate)
                            .unwrap();
                        acceptor
                            .set_private_key(&chain.leaf_identity.private_key)
                            .unwrap();
                        let acceptor = acceptor.build();
                        for profile in ["firefox_105", "safari_16_0", "chrome_132"] {
                            let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
                                &resolve_utls_client_hello_id(profile).unwrap(),
                            );
                            proxy.server_name = "localhost".into();
                            proxy.materialize_execution();
                            time::timeout(std::time::Duration::from_secs(5), async {
                                let serve = async {
                                    let (tcp, _) = listener.accept().await.unwrap();
                                    let mut tls =
                                        tokio_boring::accept(&acceptor, tcp).await.unwrap();
                                    assert_eq!(tls.ssl().current_cipher().unwrap().name(), cipher);
                                    let mut body = vec![0; 32769];
                                    tls.read_exact(&mut body).await.unwrap();
                                    tls.write_all(&body).await.unwrap();
                                    tls.flush().await.unwrap();
                                };
                                let dial = async {
                                    let mut client =
                                        open_async_vless_tls_client_with_flow_at_candidates(
                                            &proxy,
                                            &[address],
                                            0,
                                            false,
                                        )
                                        .await
                                        .unwrap_or_else(
                                            |error| panic!("{profile} {cipher}: {error}"),
                                        );
                                    let AsyncVlessTlsEngine::Rustls { tls } = &client.engine else {
                                        panic!("expected Craftls for {profile}");
                                    };
                                    assert_eq!(
                                        tls.get_ref().1.negotiated_cipher_suite().unwrap().suite(),
                                        suite
                                    );
                                    let expected =
                                        (0..32769).map(|i| (i % 251) as u8).collect::<Vec<_>>();
                                    client.write_all(&expected).await.unwrap();
                                    client.flush().await.unwrap();
                                    let mut echo = vec![0; expected.len()];
                                    client.read_exact(&mut echo).await.unwrap();
                                    assert_eq!(echo, expected);
                                };
                                tokio::join!(serve, dial);
                            })
                            .await
                            .unwrap();
                        }
                    }
                });
        },
    );
}

#[test]
fn unprofiled_vision_preserves_the_tls13_requirement() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::unprofiled_vision_preserves_the_tls13_requirement"
        ),
        |ca_path| {
            let chain = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current)
                .unwrap();
            std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![chain.leaf_identity.certificate_der().unwrap().into()],
                PrivatePkcs8KeyDer::from(
                    chain
                        .leaf_identity
                        .private_key
                        .private_key_to_der_pkcs8()
                        .unwrap(),
                )
                .into(),
            )
            .unwrap();
            let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
                &resolve_utls_client_hello_id("chrome").unwrap(),
            );
            proxy.utls_fingerprint = None;
            proxy.server_name = "localhost".into();
            let mut vision = proxy.clone();
            vision.handler = ResidentProxyProtocolPlan::VlessVisionTcpTls {
                key: [0; 16],
                encryption: None,
            };
            vision.flow = "xtls-rprx-vision".into();
            proxy.materialize_execution();
            vision.materialize_execution();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let candidates = [listener.local_addr().unwrap()];
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    for (plan, allowed) in [(&proxy, true), (&vision, false), (&proxy, true)] {
                        let peer = async {
                            let (tcp, _) = listener.accept().await.unwrap();
                            acceptor.accept(tcp).await
                        };
                        let client = open_async_vless_tls_client_with_flow_at_candidates(
                            plan,
                            &candidates,
                            0,
                            false,
                        );
                        let (peer, client) =
                            time::timeout(std::time::Duration::from_secs(5), async {
                                tokio::join!(peer, client)
                            })
                            .await
                            .unwrap();
                        if allowed {
                            assert!(peer.is_ok());
                            let client = client.unwrap();
                            let AsyncVlessTlsEngine::Rustls { tls } = client.engine else {
                                panic!("expected Rustls TCP underlay");
                            };
                            assert_eq!(
                                tls.get_ref().1.protocol_version(),
                                Some(rustls::ProtocolVersion::TLSv1_2)
                            );
                        } else {
                            assert!(peer.is_err());
                            match client {
                                Err(error) => assert!(error.contains("ProtocolVersion"), "{error}"),
                                Ok(_) => panic!("unprofiled Vision accepted a TLS 1.2-only peer"),
                            }
                        }
                    }
                });
        },
    );
}

#[test]
fn craftls_tcp_resumption_uses_the_current_trust_snapshot() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::craftls_tcp_resumption_uses_the_current_trust_snapshot"
        ),
        |ca_path| {
            let chain = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current)
                .unwrap();
            let old_root = chain.root_pem().unwrap();
            let new_root =
                include_bytes!("../../../../../testdata/utls_clienthello/isrg-root-x2.pem");
            std::fs::write(&ca_path, &old_root).unwrap();
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![chain.leaf_identity.certificate_der().unwrap().into()],
                PrivatePkcs8KeyDer::from(
                    chain
                        .leaf_identity
                        .private_key
                        .private_key_to_der_pkcs8()
                        .unwrap(),
                )
                .into(),
            )
            .unwrap();
            let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
                &resolve_utls_client_hello_id("chrome").unwrap(),
            );
            proxy.utls_fingerprint = None;
            proxy.server_name = "localhost".into();
            proxy.materialize_execution();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let candidates = [listener.local_addr().unwrap()];
                    for (replacement_root, expected) in [
                        (None, Some(rustls::HandshakeKind::Full)),
                        (None, Some(rustls::HandshakeKind::Resumed)),
                        (Some(new_root.as_slice()), None),
                        (Some(old_root.as_slice()), Some(rustls::HandshakeKind::Full)),
                    ] {
                        if let Some(root) = replacement_root {
                            std::fs::write(&ca_path, root).unwrap();
                            crate::tls_client::retain_resident_tls_config_cache_for_plans([&proxy]);
                        }
                        let peer = async {
                            let (tcp, _) = listener.accept().await.unwrap();
                            let accepted = acceptor.accept(tcp).await;
                            assert_eq!(accepted.is_ok(), expected.is_some());
                            if let Ok(mut tls) = accepted {
                                assert_eq!(tls.get_ref().1.handshake_kind(), expected);
                                tls.write_all(b"body").await.unwrap();
                                tls.flush().await.unwrap();
                            }
                        };
                        let dial = async {
                            let result = open_async_vless_tls_client_with_flow_at_candidates(
                                &proxy,
                                &candidates,
                                0,
                                false,
                            )
                            .await;
                            match (expected, result) {
                                (None, Err(error)) => {
                                    assert!(error.contains("UnknownIssuer"), "{error}")
                                }
                                (Some(kind), Ok(mut client)) => {
                                    let AsyncVlessTlsEngine::Rustls { tls } = &client.engine else {
                                        panic!("expected the Craftls underlay");
                                    };
                                    assert_eq!(tls.get_ref().1.handshake_kind(), Some(kind));
                                    let mut received = [0; 4];
                                    client.read_exact(&mut received).await.unwrap();
                                    assert_eq!(&received, b"body");
                                }
                                _ => panic!("unexpected TLS result for {expected:?}"),
                            }
                        };
                        time::timeout(std::time::Duration::from_secs(5), async {
                            tokio::join!(peer, dial);
                        })
                        .await
                        .unwrap();
                    }
                });
        },
    );
}
