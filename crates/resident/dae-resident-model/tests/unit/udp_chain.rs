use super::*;
use std::sync::Arc;

fn proxy(handler: ResidentProxyProtocolPlan) -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        node_dns: None,
        graph_id: "graph".to_owned(),
        graph_link_hash: "hash".to_owned(),
        redacted_link_source: "source".to_owned(),
        protocol: "test",
        group_name: "group".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "node".to_owned(),
        server_host: String::new(),
        server_port: 0,
        server_name: String::new(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: dae_outbound_core::GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "none".to_owned(),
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

fn chained(mut child: ResidentProxyPlan) -> ResidentProxyPlan {
    child.chain_parent = Some(Arc::new(proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    })));
    child
}

#[test]
fn only_complete_packet_over_stream_child_is_admitted() {
    let vmess = chained(proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
        id: "00000000-0000-0000-0000-000000000001".to_owned(),
        body_security: dae_outbound_core::vmess::VMessBodySecurity::Aes128Gcm,
    }));
    assert_eq!(
        resident_udp_chain_admission(&vmess),
        ResidentUdpChainAdmission::ParentStream
    );

    let mut vmess_http = proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
        id: "00000000-0000-0000-0000-000000000001".to_owned(),
        body_security: dae_outbound_core::vmess::VMessBodySecurity::Aes128Gcm,
    });
    vmess_http.net = "tcp-http-header".to_owned();
    vmess_http.execution = None;
    vmess_http.materialize_execution();
    assert_eq!(
        resident_udp_chain_admission(&chained(vmess_http)),
        ResidentUdpChainAdmission::ParentStream
    );

    let socks = chained(proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    }));
    assert!(matches!(
        resident_udp_chain_admission(&socks),
        ResidentUdpChainAdmission::Unsupported(_)
    ));
}
