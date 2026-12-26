use super::*;

const SERVER_NAME: &str = "quic.test";

pub(in super::super) fn endpoint_plan() -> ResidentXhttpEndpointPlan {
    ResidentXhttpEndpointPlan {
        node_dns: None,
        server_host: SERVER_NAME.to_owned(),
        server_port: 443,
        server_name: SERVER_NAME.to_owned(),
        alpn: vec!["h3".to_owned()],
        stream_host: SERVER_NAME.to_owned(),
        stream_path: "/xhttp".to_owned(),
        mode: ResidentXhttpMode::PacketUp,
        settings: ResidentXhttpSettingsPlan::official_default(),
        xmux: None,
        allow_insecure: true,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
    }
}
