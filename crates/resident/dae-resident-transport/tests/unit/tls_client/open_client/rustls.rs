use super::*;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use dae_outbound_stream::shared_transport::resolve_utls_client_hello_id;
use dae_resident_model::ResidentProxyProtocolPlan;
use rustls::{NamedGroup, pki_types::PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

#[path = "insecure.rs"]
mod insecure_tests;

#[tokio::test(flavor = "current_thread")]
async fn registered_fingerprints_complete_tls_and_preserve_alpn() {
    use dae_outbound::shared_transport::{
        SUPPORTED_UTLS_FINGERPRINTS, test_support::self_signed_tls_identity,
    };

    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let acceptor = dae_outbound::shared_transport::test_support::tls13_server_config(
        &identity,
        &[b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    for fingerprint in SUPPORTED_UTLS_FINGERPRINTS {
        assert_eq!(
            resolve_utls_client_hello_id(fingerprint.name).unwrap(),
            *fingerprint
        );
        for explicit_alpn in [false, true] {
            let mut proxy = test_fixtures::test_tls_proxy(fingerprint);
            proxy.allow_insecure = true;
            proxy.server_name = "localhost".into();
            if explicit_alpn {
                proxy.alpn = vec!["http/1.1".into()];
            }
            proxy.materialize_execution();
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_rustls::TlsAcceptor::from(acceptor.clone())
                    .accept(tcp)
                    .await
                    .unwrap();
                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                tls.write_all(b"fingerprint").await.unwrap();
                alpn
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
                let mut body = [0; 11];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"fingerprint");
            };
            let (alpn, ()) = time::timeout(std::time::Duration::from_secs(5), async {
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
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn craftls_browser_aliases_send_the_same_client_hello_as_their_named_profiles() {
    for (alias, canonical) in [
        ("chrome", "chrome_155"),
        ("chrome_auto", "chrome_155"),
        ("firefox", "firefox_150"),
        ("firefox_auto", "firefox_150"),
        ("safari", "safari_27_2"),
        ("safari_auto", "safari_27_2"),
    ] {
        let alias_hello = capture_craftls_client_hello(alias).await;
        let canonical_hello = capture_craftls_client_hello(canonical).await;
        assert_eq!(alias_hello, canonical_hello, "{alias} and {canonical}");
        assert_eq!(alias_hello.alpn.as_deref().unwrap(), ["h2", "http/1.1"]);
        assert_eq!(alias_hello.session_id_len, 32);
        assert_eq!(alias_hello.sni.as_deref(), Some("utls-profiles.invalid"));
        let shares = alias_hello.key_share_groups.as_deref().unwrap();
        let groups = alias_hello.supported_groups.as_deref().unwrap();
        let has = |id| alias_hello.extension_types.iter().any(|code| code == id);
        assert!(has("0012") && has("001b"));
        assert!(!has("12e0") && !has("ca34"));
        assert_eq!(has("fe0d"), canonical != "safari_27_2");
        assert_eq!(has("44cd"), canonical == "chrome_155");
        match canonical {
            "chrome_155" => {
                assert_eq!(groups, ["0a0a", "11ec", "001d", "0017", "0018"]);
                assert_eq!(shares, ["0a0a", "11ec", "001d"]);
                assert_eq!(
                    &alias_hello.signature_schemes.unwrap()[..4],
                    ["0a0a", "0904", "0905", "0906"]
                );
            }
            "firefox_150" => {
                assert_eq!(groups, ["11ec", "001d", "0017", "0018", "0019"]);
                assert_eq!(shares, ["11ec", "001d", "0017"]);
                assert_eq!(&alias_hello.cipher_suites[..3], ["1301", "1303", "1302"]);
            }
            "safari_27_2" => {
                assert_eq!(groups, ["0a0a", "11ec", "001d", "0017", "0018", "0019"]);
                assert_eq!(shares, ["0a0a", "11ec", "001d"]);
                assert_eq!(
                    &alias_hello.cipher_suites[..4],
                    ["0a0a", "1302", "1303", "1301"]
                );
            }
            _ => unreachable!(),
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
    let proxy = test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id(name).unwrap());
    capture_client_hello(
        proxy,
        "rustls handshake:",
        name.starts_with("chrome"),
        name.starts_with("chrome"),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_tcp_ech_and_reality_advertise_the_expected_cipher_suites() {
    use dae_resident_model::ResidentEchPlan;

    const ECH_CONFIG_LIST: &str =
        "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";
    const TLS_SUITES: &[&str] = &[
        "0a0a", "1301", "1302", "1303", "c02b", "c02f", "c02c", "c030", "cca9", "cca8", "c013",
        "c014", "009c", "009d", "002f", "0035",
    ];
    const TLS13_PATH_SUITES: &[&str] = &[
        "0a0a", "1301", "1302", "1303", "c02b", "c02f", "c02c", "c030", "cca9", "cca8",
    ];
    for name in ["chrome_132", "chrome_152", "chrome_155"] {
        let tls = capture_craftls_client_hello(name).await;
        assert_eq!(tls.cipher_suites, TLS_SUITES, "{name} TLS");
        assert_eq!(
            tls.supported_versions.unwrap(),
            ["0a0a", "0304", "0303"],
            "{name} TLS"
        );

        let mut proxy = test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id(name).unwrap());
        proxy.ech = Some(ResidentEchPlan::new(
            EchConfigList::parse_base64(ECH_CONFIG_LIST).unwrap(),
        ));
        let ech = capture_client_hello(proxy.clone(), "Craftls ECH handshake:", true, false).await;
        assert_eq!(ech.cipher_suites, TLS13_PATH_SUITES, "{name} ECH outer");
        assert_eq!(
            ech.supported_versions.unwrap(),
            ["0a0a", "0304"],
            "{name} ECH outer"
        );
        assert_eq!(ech.sni.as_deref(), Some("ech.com"));
        assert!(ech.extension_types.iter().any(|code| code == "fe0d"));

        let private =
            aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519).unwrap();
        proxy.ech = None;
        proxy.tls = "reality".into();
        proxy.reality = Some(ResidentRealityUnderlayPlan {
            public_key: private
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap(),
            short_id: vec![1, 2, 3, 4],
            spider_x: "/".into(),
            mldsa65_verify: None,
        });
        let reality = capture_client_hello(proxy, "Craftls REALITY handshake", true, false).await;
        assert_eq!(reality.cipher_suites, TLS13_PATH_SUITES, "{name} REALITY");
        assert_eq!(
            reality.supported_versions.unwrap(),
            ["0a0a", "0304"],
            "{name} REALITY"
        );
    }
}

async fn capture_client_hello(
    mut proxy: ResidentProxyPlan,
    expected_error: &str,
    sort_extensions: bool,
    check_ech_grease: bool,
) -> dae_outbound_stream::shared_transport::UtlsClientHelloProfile {
    use dae_outbound_stream::shared_transport::parse_utls_client_hello_record;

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
    let error = result.err().expect("capture peer closes after ClientHello");
    assert!(error.starts_with(expected_error), "{error}");
    let mut captured = parse_utls_client_hello_record(&record).unwrap();
    if check_ech_grease {
        let grease = test_fixtures::extension_body(&record, 0xfe0d);
        assert_eq!(grease[0], 0);
        assert_eq!(u16::from_be_bytes([grease[6], grease[7]]), 32);
        let length = u16::from_be_bytes([grease[40], grease[41]]);
        assert_eq!(usize::from(length), grease.len() - 42);
        assert!(matches!(length, 144 | 176 | 208 | 240));
        // Compare the rest of the hello independently of the randomized ECH payload.
        captured.record_len -= usize::from(length);
        captured.handshake_len -= usize::from(length);
    }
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
    if sort_extensions {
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
    std::fs::write(ca_path, chain.root_pem()).unwrap();
    let identity = chain.leaf_identity;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.certificate_der().into()],
        PrivatePkcs8KeyDer::from(identity.private_key.serialize_der()).into(),
    )
    .unwrap();
    let mut proxy = test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id("chrome").unwrap());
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
    std::fs::write(ca_path, chain.root_pem()).unwrap();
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
            vec![identity.certificate_der().into()],
            PrivatePkcs8KeyDer::from(identity.private_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let mut proxy = test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id("chrome").unwrap());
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
                        let tls = &client.tls;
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
fn unprofiled_vision_preserves_the_tls13_requirement() {
    run_with_system_ca(
        concat!(
            module_path!(),
            "::unprofiled_vision_preserves_the_tls13_requirement"
        ),
        |ca_path| {
            let chain = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current)
                .unwrap();
            std::fs::write(ca_path, chain.root_pem()).unwrap();
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![chain.leaf_identity.certificate_der().into()],
                PrivatePkcs8KeyDer::from(chain.leaf_identity.private_key.serialize_der()).into(),
            )
            .unwrap();
            let mut proxy =
                test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id("chrome").unwrap());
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
                            let tls = client.tls;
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
            let old_root = chain.root_pem();
            let new_root =
                include_bytes!("../../../../../../../testdata/utls_clienthello/isrg-root-x2.pem");
            std::fs::write(&ca_path, &old_root).unwrap();
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![chain.leaf_identity.certificate_der().into()],
                PrivatePkcs8KeyDer::from(chain.leaf_identity.private_key.serialize_der()).into(),
            )
            .unwrap();
            let mut proxy =
                test_fixtures::test_tls_proxy(&resolve_utls_client_hello_id("chrome").unwrap());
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
                                    let tls = &client.tls;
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
