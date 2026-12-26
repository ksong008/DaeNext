use super::*;
pub(crate) fn build_trojan_proxy_plan(
    config: &Config,
    group_name: String,
    node_tag: String,
    link: String,
) -> Result<ResidentProxyPlan, String> {
    let parsed =
        TrojanLink::parse(&link).map_err(|err| format!("parse Trojan node {node_tag}: {err}"))?;
    let transport_kind = parsed.transport_kind();
    let websocket = parsed.protocol == "trojan-go" && transport_kind == TrojanTransportType::Ws;
    let httpupgrade =
        parsed.protocol == "trojan-go" && transport_kind == TrojanTransportType::HttpUpgrade;
    let grpc = parsed.protocol == "trojan-go" && transport_kind == TrojanTransportType::Grpc;
    let plain = transport_kind == TrojanTransportType::None
        && (parsed.protocol == "trojan" || parsed.transport_type.eq_ignore_ascii_case("tcp"));
    if !plain && !websocket && !httpupgrade && !grpc {
        return Err(format!(
            "resident dataplane generic TLS/TCP handler admits only plain trojan, trojan-go websocket, trojan-go httpupgrade, and trojan-go grpc endpoints for node {node_tag}; transport={} protocol={}",
            parsed.transport_type, parsed.protocol
        ));
    }
    let inner_shadowsocks = parse_trojan_inner_shadowsocks(&parsed.encryption, &node_tag)?;
    if inner_shadowsocks.is_some() && !websocket {
        return Err(format!(
            "resident dataplane trojan inner Shadowsocks layer admits WebSocket transport only for node {node_tag}; resident shape remains fail-closed for this config"
        ));
    }
    let allow_insecure = parsed
        .allow_insecure
        .unwrap_or(config.global.allow_insecure);
    let parsed_alpn = split_alpn(&parsed.alpn);
    let net = if websocket {
        "websocket"
    } else if httpupgrade {
        "httpupgrade"
    } else if grpc {
        "grpc"
    } else {
        "tcp"
    }
    .to_owned();
    let utls_fingerprint = if plain {
        resident_utls_fingerprint_plan(config, None)?
    } else {
        None
    };
    let stream_host = if websocket || httpupgrade || grpc {
        resident_stream_host(&parsed.host, &parsed.sni)
    } else {
        String::new()
    };
    let stream_path = if grpc {
        resident_grpc_service_name(&parsed.service_name)
    } else if websocket || httpupgrade {
        resident_stream_path(&parsed.path)
    } else {
        String::new()
    };
    let graph = resident_graph_identity(&link);
    let alpn = resident_raw_tls_alpn(parsed_alpn, net.as_str(), utls_fingerprint.as_ref());
    validate_resident_h2_carrier_alpn(&alpn, &net, &node_tag)?;
    Ok(ResidentProxyPlan {
        node_dns: None,
        graph_id: graph.graph_id,
        graph_link_hash: graph.link_hash,
        redacted_link_source: graph.redacted_link_source,
        protocol: "trojan",
        group_name,
        group_policy: String::new(),
        node_tag,
        server_host: parsed.server,
        server_port: parsed.port,
        server_name: parsed.sni,
        alpn,
        flow: String::new(),
        net,
        stream_host,
        stream_path,
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "tls".to_owned(),
        allow_insecure,
        tcp_tls_trust: None,
        tls_fragment: resident_tls_fragment_plan(config)?,
        utls_fingerprint,
        ech: None,
        reality: None,
        handler: if let Some((inner_cipher, inner_password)) = inner_shadowsocks {
            ResidentProxyProtocolPlan::TrojanInnerShadowsocksTcpTls {
                password: parsed.password,
                inner_cipher,
                inner_password,
            }
        } else {
            ResidentProxyProtocolPlan::TrojanTcpTls {
                password: parsed.password,
            }
        },
        execution: None,
        chain_parent: None,
        mark: config.global.so_mark_from_dae,
        mptcp: config.global.mptcp,
    })
}

pub(crate) fn parse_trojan_inner_shadowsocks(
    encryption: &str,
    node_tag: &str,
) -> Result<Option<(String, String)>, String> {
    if encryption.is_empty() {
        return Ok(None);
    }
    let mut fields = encryption.split(';');
    let Some(kind) = fields.next() else {
        return Ok(None);
    };
    if kind != "ss" {
        return Err(format!(
            "resident dataplane trojan inner encryption admits Shadowsocks only for node {node_tag}; got {kind}"
        ));
    }
    let Some(cipher_or_pair) = fields.next() else {
        return Err(format!(
            "resident dataplane trojan inner Shadowsocks encryption requires cipher for node {node_tag}"
        ));
    };
    let (cipher, password) = if let Some((cipher, password)) = cipher_or_pair.split_once(':') {
        (cipher.to_owned(), password.to_owned())
    } else {
        let Some(password) = fields.next() else {
            return Err(format!(
                "resident dataplane trojan inner Shadowsocks encryption requires password for node {node_tag}"
            ));
        };
        (cipher_or_pair.to_owned(), password.to_owned())
    };
    let spec = cipher_spec(&cipher).map_err(|err| {
        format!("admit Trojan inner Shadowsocks cipher for node {node_tag}: {err}")
    })?;
    if password.is_empty() {
        return Err(format!(
            "resident dataplane trojan inner Shadowsocks encryption requires non-empty password for node {node_tag}"
        ));
    }
    Ok(Some((spec.cipher.to_owned(), password)))
}
