use super::*;
use proxy_model::{
    ResidentEchPlan, ResidentProxyProtocolPlan, ResidentXhttpMode, ResidentXhttpSettingsPlan,
};

const XTLS_RPRX_VISION: &str = "xtls-rprx-vision";
const ECH_CONFIG_LIST: &str =
    "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";

#[test]
fn boring_read_ahead_stays_disabled_for_vless_vision() {
    let mut proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    proxy.flow = XTLS_RPRX_VISION.to_owned();
    proxy.materialize_execution();

    assert!(!boring_read_ahead_enabled(&proxy));
}

#[test]
fn boring_read_ahead_is_enabled_for_trojan_plain_tls() {
    let proxy = test_proxy_plan(ResidentProxyProtocolPlan::TrojanTcpTls {
        password: "secret".to_owned(),
    });

    assert!(boring_read_ahead_enabled(&proxy));
}

#[test]
fn reality_fingerprint_uses_boring_provider() {
    let mut proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    proxy.tls = "reality".to_owned();
    proxy.reality = Some(ResidentRealityUnderlayPlan {
        public_key: [7; 32],
        short_id: vec![1, 2, 3, 4],
        spider_x: "/".to_owned(),
        mldsa65_verify: None,
    });
    proxy.utls_fingerprint = Some(test_fingerprint_plan(
        protocols::shared_transport::UTLS_FAMILY_CHROME,
    ));
    proxy.materialize_execution();

    assert_eq!(
        ResidentTlsProvider::from_proxy(&proxy).unwrap(),
        ResidentTlsProvider::RealityFingerprintBoring
    );
}

#[test]
fn reality_pqv_without_fingerprint_uses_boring_provider() {
    let mut proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    proxy.tls = "reality".to_owned();
    proxy.reality = Some(ResidentRealityUnderlayPlan {
        public_key: [7; 32],
        short_id: vec![1, 2, 3, 4],
        spider_x: "/".to_owned(),
        mldsa65_verify: Some(Mldsa65VerifyKey::from_bytes(vec![9; 1952]).unwrap()),
    });
    proxy.materialize_execution();

    assert_eq!(
        ResidentTlsProvider::from_proxy(&proxy).unwrap(),
        ResidentTlsProvider::RealityFingerprintBoring
    );
}

#[test]
fn xhttp_endpoint_provider_and_config_key_follow_endpoint_fingerprint() {
    let proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    let mut endpoint = ResidentXhttpEndpointPlan::from_proxy(&proxy);
    let default_key = ResidentTlsClientConfigKey::from_xhttp_endpoint(&endpoint, None);
    assert_eq!(
        ResidentTlsProvider::from_xhttp_endpoint(&endpoint).unwrap(),
        ResidentTlsProvider::FingerprintAwareBoring
    );

    endpoint.utls_fingerprint = Some(test_fingerprint_plan(
        protocols::shared_transport::UTLS_FAMILY_CHROME,
    ));
    let boring_key = ResidentTlsClientConfigKey::from_xhttp_endpoint(&endpoint, None);
    assert_eq!(
        ResidentTlsProvider::from_xhttp_endpoint(&endpoint).unwrap(),
        ResidentTlsProvider::FingerprintAwareBoring
    );
    assert_ne!(default_key, boring_key);
    assert!(boring_key.utls_fingerprint.is_some());
}

#[test]
fn ech_selects_boring() {
    let mut proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    proxy.ech = Some(test_ech_plan());

    assert_eq!(
        ResidentTlsProvider::from_proxy(&proxy).unwrap(),
        ResidentTlsProvider::FingerprintAwareBoring
    );
}

#[test]
fn ech_config_identity_partitions_tls_config_keys() {
    let mut first_proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    first_proxy.ech = Some(test_ech_plan());
    let mut second_proxy = first_proxy.clone();
    let mut second_bytes = second_proxy
        .ech
        .as_ref()
        .unwrap()
        .config_list_bytes()
        .to_vec();
    let public_name = second_bytes
        .windows(b"ech.com".len())
        .position(|window| window == b"ech.com")
        .unwrap();
    second_bytes[public_name..public_name + b"alt.com".len()].copy_from_slice(b"alt.com");
    second_proxy.ech = Some(ResidentEchPlan::new(
        protocols::shared_transport::EchConfigList::from_bytes(second_bytes).unwrap(),
    ));

    let first_key = ResidentTlsClientConfigKey::from_proxy(&first_proxy, None);
    let second_key = ResidentTlsClientConfigKey::from_proxy(&second_proxy, None);

    assert_ne!(first_key.ech, second_key.ech);
    assert_ne!(first_key, second_key);
}

fn test_fingerprint_plan(family: &str) -> ResidentUtlsFingerprintPlan {
    ResidentUtlsFingerprintPlan {
        source: "test fp",
        requested: family.to_owned(),
        name: family.to_owned(),
        canonical: family.to_owned(),
        family: family.to_owned(),
        client: family.to_owned(),
        randomized: family == UTLS_FAMILY_RANDOM,
        alpn_policy: protocols::shared_transport::UTLS_ALPN_POLICY_AUTO.to_owned(),
        default_alpn: protocols::shared_transport::UTLS_BROWSER_DEFAULT_ALPN
            .iter()
            .map(|protocol| (*protocol).to_owned())
            .collect(),
    }
}

fn test_ech_plan() -> ResidentEchPlan {
    ResidentEchPlan::new(
        protocols::shared_transport::EchConfigList::parse_base64(ECH_CONFIG_LIST).unwrap(),
    )
}

fn test_proxy_plan(handler: ResidentProxyProtocolPlan) -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        node_dns: None,
        graph_id: "resident-graph:test".to_owned(),
        graph_link_hash: "sha256:test".to_owned(),
        redacted_link_source: "source:<redacted>".to_owned(),
        protocol: "trojan",
        group_name: "proxy".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "test".to_owned(),
        server_host: "127.0.0.1".to_owned(),
        server_port: 443,
        server_name: "example.com".to_owned(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: protocols::shared_transport::GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "tls".to_owned(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler,
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    proxy
}
