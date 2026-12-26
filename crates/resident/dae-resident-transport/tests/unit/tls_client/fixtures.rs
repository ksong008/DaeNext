use super::*;
use dae_outbound_stream::shared_transport::{
    UtlsFingerprint, utls_fingerprint_default_alpn_protocols,
};

const FIXTURE_SERVER_NAME: &str = "utls-profiles.invalid";
use dae_resident_model::{ResidentProxyProtocolPlan, ResidentXhttpMode, ResidentXhttpSettingsPlan};

pub(in crate::tls_client) fn extension_body(record: &[u8], extension: u16) -> &[u8] {
    let mut cursor = &record[43..];
    cursor = &cursor[1 + usize::from(cursor[0])..];
    cursor = &cursor[2 + usize::from(u16::from_be_bytes([cursor[0], cursor[1]]))..];
    cursor = &cursor[1 + usize::from(cursor[0])..];
    let mut extensions = &cursor[2..];
    while !extensions.is_empty() {
        let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
        let size = usize::from(u16::from_be_bytes([extensions[2], extensions[3]]));
        let (body, remaining) = extensions[4..].split_at(size);
        if kind == extension {
            return body;
        }
        extensions = remaining;
    }
    panic!("missing extension {extension:04x}");
}

pub(in crate::tls_client) fn test_tls_proxy(fingerprint: &UtlsFingerprint) -> ResidentProxyPlan {
    let mut proxy = base_proxy(
        fingerprint,
        ResidentProxyProtocolPlan::TrojanTcpTls {
            password: "capture-secret".to_owned(),
        },
    );
    proxy.protocol = "trojan";
    proxy.tls = "tls".to_owned();
    proxy.materialize_execution();
    proxy
}

fn base_proxy(
    fingerprint: &UtlsFingerprint,
    handler: ResidentProxyProtocolPlan,
) -> ResidentProxyPlan {
    ResidentProxyPlan {
        node_dns: None,
        graph_id: "resident-graph:utls-capture".to_owned(),
        graph_link_hash: "sha256:utls-capture".to_owned(),
        redacted_link_source: "capture:<redacted>".to_owned(),
        protocol: "test",
        group_name: "capture".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: format!("capture-{}", fingerprint.name),
        server_host: "127.0.0.1".to_owned(),
        server_port: 0,
        server_name: FIXTURE_SERVER_NAME.to_owned(),
        alpn: utls_fingerprint_default_alpn_protocols(fingerprint)
            .iter()
            .map(|protocol| (*protocol).to_owned())
            .collect(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: dae_outbound::shared_transport::GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: String::new(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: Some(ResidentUtlsFingerprintPlan {
            source: "capture fp",
            requested: fingerprint.name.to_owned(),
            name: fingerprint.name.to_owned(),
            canonical: fingerprint.canonical.to_owned(),
            family: fingerprint.family.to_owned(),
            client: fingerprint.client.to_owned(),
            randomized: fingerprint.randomized,
            alpn_policy: fingerprint.alpn_policy.to_owned(),
            default_alpn: utls_fingerprint_default_alpn_protocols(fingerprint)
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect(),
        }),
        ech: None,
        reality: None,
        handler,
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    }
}
