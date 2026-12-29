use super::*;
use ::protocols::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain, tls13_acceptor,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const VLESS: &str = "vless://01010101-0101-4101-8101-010101010101@127.0.0.1:";

fn plan(link: String) -> Result<ResidentProxyPlan, String> {
    let config = ::config::empty_config().unwrap();
    build_proxy_plan(&config, "group".into(), "node".into(), link)
}

#[test]
fn tcp_tls_trust_requires_verified_supported_tls() {
    let pin = "ab".repeat(32);
    for (link, reason) in [
        (
            format!("{VLESS}443?security=tls&daeTlsPinSha256=1"),
            "64 hexadecimal digits",
        ),
        (
            format!("{VLESS}443?security=tls&daeTlsCa=/etc/ssl/certs"),
            "unpadded base64url DER",
        ),
        (
            format!("{VLESS}443?security=tls&daeTlsCa=AA"),
            "DER CA certificate",
        ),
        (
            format!("{VLESS}443?security=tls&daeTlsPinSha256={pin}&daeTlsPinSha256={pin}"),
            "duplicate",
        ),
        (
            format!("{VLESS}443?security=tls&allowInsecure=1&daeTlsPinSha256={pin}"),
            "verified TCP TLS",
        ),
        (
            format!("{VLESS}443?security=none&daeTlsPinSha256={pin}"),
            "verified TCP TLS",
        ),
        (
            format!("{VLESS}443?security=tls&type=xhttp&daeTlsPinSha256={pin}"),
            "outside xHTTP",
        ),
    ] {
        let err = plan(link).unwrap_err();
        assert!(err.contains(reason), "{err}");
    }
}

#[tokio::test]
async fn tcp_tls_trust_from_link_authenticates_chain_name_and_current_leaf_pin() {
    use ::transport::open_async_vless_tls_client_with_flow_at_candidates;
    use stream::canonical_link_without_display_name;

    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let wrong_chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let acceptor = tls13_acceptor(&chain.leaf_identity, &[]).unwrap();
    let ca = URL_SAFE_NO_PAD.encode(chain.root_certificate.to_der().unwrap());
    let wrong_ca = URL_SAFE_NO_PAD.encode(wrong_chain.root_certificate.to_der().unwrap());
    let leaf_pin = format!(
        "{:x}",
        Sha256::digest(chain.leaf_identity.certificate_der().unwrap())
    );
    let wrong_pin = "ff".repeat(32);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let link = |ca: &str, pin: &str, name: &str| {
        canonical_link_without_display_name(&format!(
            "{VLESS}{}?security=tls&sni={name}&daeTlsCa={ca}&daeTlsPinSha256={pin}#rename",
            address.port(),
        ))
    };

    for (ca, pin, name, expected_error) in [
        (&ca, &leaf_pin, "localhost", None),
        (&ca, &wrong_pin, "localhost", Some("leaf pin mismatch")),
        (
            &wrong_ca,
            &leaf_pin,
            "localhost",
            Some("CERTIFICATE_VERIFY_FAILED"),
        ),
        (
            &ca,
            &leaf_pin,
            "wrong.invalid",
            Some("CERTIFICATE_VERIFY_FAILED"),
        ),
        (&ca, &leaf_pin, "localhost", None),
    ] {
        let plan = plan(link(ca, pin, name)).unwrap();
        assert_eq!(
            plan.tcp_tls_trust.as_ref().unwrap().evidence_label(),
            "node-ca-and-leaf-pin"
        );
        let serve = async {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await {
                let _ = tls.write_all(b"verified").await;
                let _ = tls.shutdown().await;
            }
        };
        let dial = async {
            let result =
                open_async_vless_tls_client_with_flow_at_candidates(&plan, &[address], 0, false)
                    .await;
            if let Some(expected) = expected_error {
                let error = result
                    .err()
                    .expect("mismatched trust must fail before application data");
                assert!(error.contains(expected), "{error}");
            } else {
                let mut tls = result.unwrap();
                let mut body = [0; 8];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"verified");
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(serve, dial)
        })
        .await
        .unwrap();
    }
}

fn xhttp_child() -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        node_dns: None,
        graph_id: "resident-graph:xhttp-chain".to_owned(),
        graph_link_hash: "sha256:xhttp-chain".to_owned(),
        redacted_link_source: "vless://<redacted>".to_owned(),
        protocol: "vless",
        group_name: "group".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "node".to_owned(),
        server_host: "child.invalid".to_owned(),
        server_port: 443,
        server_name: "child.invalid".to_owned(),
        alpn: vec!["h2".to_owned()],
        flow: String::new(),
        net: "xhttp".to_owned(),
        stream_host: "child.invalid".to_owned(),
        stream_path: "/xhttp".to_owned(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: Some(ResidentXhttpXmuxPlan::official_default()),
        vless_mux: None,
        vless_hysteria: None,
        tls: "tls".to_owned(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler: ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [1; 16],
            encryption: None,
        },
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    proxy
}

#[test]
fn xhttp_child_is_rejected_by_the_typed_parent_chain_gate() {
    let child = xhttp_child();

    assert!(matches!(
        child.execution_plan().wrapper,
        ResidentStreamWrapperPlan::Xhttp(_)
    ));
    assert!(!resident_chain_child_supported(&child));
}

#[test]
fn tcp_tls_trust_accepts_a_single_ca_and_isolates_pin_and_ca_identity() {
    let a = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let b = signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let der = a.root_certificate.to_der().unwrap();
    let mut trailing = der.clone();
    trailing.push(0);
    for invalid in [
        a.leaf_identity.certificate_der().unwrap().to_vec(),
        trailing,
    ] {
        let encoded = URL_SAFE_NO_PAD.encode(invalid);
        let err = plan(format!("{VLESS}443?security=tls&daeTlsCa={encoded}")).unwrap_err();
        assert!(err.contains("DER CA certificate"));
    }
    let identity = |ca: &[u8], byte: &str| {
        let encoded = URL_SAFE_NO_PAD.encode(ca);
        let pin = byte.repeat(32);
        let node = plan(format!(
            "{VLESS}443?security=tls&daeTlsCa={encoded}&daeTlsPinSha256={pin}"
        ))
        .unwrap();
        node.tcp_tls_trust.as_ref().unwrap().identity()
    };
    assert_ne!(identity(&der, "12"), identity(&der, "34"));
    assert_ne!(
        identity(&der, "12"),
        identity(&b.root_certificate.to_der().unwrap(), "12")
    );
}
