use super::*;
use crate::{ResidentProxyProtocolPlan, ResidentXhttpMode, ResidentXhttpSettingsPlan};

#[test]
fn ordinary_tls_factory_keeps_typed_system_root_policy() {
    let proxy = test_proxy_plan(ResidentProxyProtocolPlan::TrojanTcpTls {
        password: "secret".to_owned(),
    });
    let selection = ResidentTlsFactorySelection::from_proxy(&proxy).unwrap();

    assert_eq!(
        selection.provider,
        ResidentTlsProvider::FingerprintAwareBoring
    );
    assert_eq!(selection.policy.server_name, proxy.server_name);
    assert_eq!(selection.policy.alpn, proxy.alpn);
    assert_eq!(
        selection.policy.verification,
        ResidentPeerVerificationPolicy::SystemRoots
    );
    assert_eq!(
        selection.policy.session,
        ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
    );
    assert!(!selection.policy.session.zero_rtt_admitted());
}

#[test]
fn reality_factory_keeps_auth_material_in_typed_policy() {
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
    proxy.materialize_execution();

    let selection = ResidentTlsFactorySelection::from_proxy(&proxy).unwrap();
    assert_eq!(
        selection.provider,
        ResidentTlsProvider::RealityFingerprintBoring
    );
    assert_eq!(
        selection.policy.verification,
        ResidentPeerVerificationPolicy::Reality {
            public_key: [7; 32],
            short_id: vec![1, 2, 3, 4],
        }
    );
    assert_eq!(
        selection.policy.verification.evidence_label(),
        "reality-auth-key"
    );
}

#[test]
fn xhttp_endpoint_policy_preserves_insecure_and_alpn_intent() {
    let mut proxy = test_proxy_plan(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    proxy.allow_insecure = true;
    proxy.alpn = vec!["h2".to_owned()];
    let endpoint = ResidentXhttpEndpointPlan::from_proxy(&proxy);
    let selection = ResidentTlsFactorySelection::from_xhttp_endpoint(&endpoint).unwrap();

    assert_eq!(selection.policy.alpn, vec!["h2"]);
    assert_eq!(
        selection.policy.verification,
        ResidentPeerVerificationPolicy::ExplicitInsecure
    );
    assert_eq!(
        selection.provider,
        ResidentTlsProvider::FingerprintAwareBoring
    );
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
        grpc_mode: dialer::GrpcMode::Gun,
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
