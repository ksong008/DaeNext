use super::*;
pub(crate) fn build_socks5_proxy_plan(
    config: &Config,
    group_name: String,
    node_tag: String,
    link: String,
) -> Result<ResidentProxyPlan, String> {
    let parsed = Url::parse(&link).map_err(|err| format!("parse SOCKS node {node_tag}: {err}"))?;
    if !matches!(parsed.scheme(), "socks" | "socks5") {
        return Err(format!(
            "resident dataplane socks5 handler got unsupported scheme {} for node {node_tag}",
            parsed.scheme()
        ));
    }
    let server_host = parsed
        .host_str()
        .ok_or_else(|| format!("parse SOCKS node {node_tag}: missing host"))?
        .to_owned();
    let server_port = parsed.port().unwrap_or(1080);
    let handler = ResidentProxyProtocolPlan::Socks5Tcp {
        username: parsed.username().to_owned(),
        password: parsed.password().unwrap_or_default().to_owned(),
    };
    Ok(build_basic_tcp_proxy_plan(
        config,
        group_name,
        node_tag,
        &link,
        (server_host, server_port),
        handler,
    ))
}

pub(crate) fn build_mieru_proxy_plan(
    config: &Config,
    group_name: String,
    node_tag: String,
    link: String,
) -> Result<ResidentProxyPlan, String> {
    let profile = stream::mieru::MieruProfile::parse(&link)
        .map_err(|error| format!("Mieru node {node_tag}: {error}"))?;
    let endpoint = (profile.host.clone(), profile.port);
    let handler = ResidentProxyProtocolPlan::MieruTcp(Arc::new(profile));
    let mut plan =
        build_basic_tcp_proxy_plan(config, group_name, node_tag, &link, endpoint, handler);
    plan.protocol = "mieru";
    plan.tls = "aead".to_owned();
    Ok(plan)
}

fn build_basic_tcp_proxy_plan(
    config: &Config,
    group_name: String,
    node_tag: String,
    link: &str,
    (server_host, server_port): (String, u16),
    handler: ResidentProxyProtocolPlan,
) -> ResidentProxyPlan {
    let graph = resident_graph_identity(link);
    ResidentProxyPlan {
        node_dns: None,
        graph_id: graph.graph_id,
        graph_link_hash: graph.link_hash,
        redacted_link_source: graph.redacted_link_source,
        protocol: "socks5",
        group_name,
        group_policy: String::new(),
        node_tag,
        server_host,
        server_port,
        server_name: String::new(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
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
        mark: config.global.so_mark_from_dae,
        mptcp: config.global.mptcp,
    }
}

pub(crate) fn build_http_proxy_plan(
    config: &Config,
    group_name: String,
    node_tag: String,
    link: String,
) -> Result<ResidentProxyPlan, String> {
    let parsed = HttpProxyLink::parse(&link)
        .map_err(|err| format!("parse HTTP proxy node {node_tag}: {err}"))?;
    let tls_implementation = parsed.tls_implementation.trim();
    if parsed.protocol == HttpScheme::Https
        && !tls_implementation.eq_ignore_ascii_case("tls")
        && !tls_implementation.eq_ignore_ascii_case("utls")
    {
        return Err(format!(
            "resident dataplane HTTPS proxy handler admits tls or utls tlsImplementation for node {node_tag}"
        ));
    }
    let allow_insecure = parsed.protocol == HttpScheme::Https
        && (parsed
            .allow_insecure
            .unwrap_or(config.global.allow_insecure));
    let utls_fingerprint = match parsed.protocol {
        HttpScheme::Http => None,
        HttpScheme::Https if !parsed.utls_imitate.trim().is_empty() => {
            resolve_optional_resident_utls_fingerprint(
                "HTTPS proxy utlsImitate",
                parsed.utls_imitate.trim(),
            )?
        }
        HttpScheme::Https if tls_implementation.eq_ignore_ascii_case("utls") => {
            resolve_resident_utls_fingerprint(
                "HTTPS proxy tlsImplementation",
                DEFAULT_UTLS_FINGERPRINT,
            )
            .map(Some)?
        }
        HttpScheme::Https => None,
    };
    let tls_fragment = match parsed.protocol {
        HttpScheme::Http => None,
        HttpScheme::Https => resident_tls_fragment_plan(config)?,
    };
    let (tls, server_name, alpn) = match parsed.protocol {
        HttpScheme::Http => ("none".to_owned(), String::new(), Vec::new()),
        HttpScheme::Https => {
            let application_protocol =
                dialer::http_proxy::EffectiveHttpProxyApplicationProtocol::from_configured_alpn(
                    Some(&parsed.alpn),
                )
                .map_err(|err| format!("normalize HTTPS proxy ALPN for node {node_tag}: {err}"))?;
            (
                "tls".to_owned(),
                parsed.effective_sni(),
                vec![application_protocol.alpn().to_owned()],
            )
        }
    };
    let graph = resident_graph_identity(&link);
    Ok(ResidentProxyPlan {
        node_dns: None,
        graph_id: graph.graph_id,
        graph_link_hash: graph.link_hash,
        redacted_link_source: graph.redacted_link_source,
        protocol: "http-proxy",
        group_name,
        group_policy: String::new(),
        node_tag,
        server_host: parsed.server,
        server_port: parsed.port,
        server_name,
        alpn,
        flow: String::new(),
        net: if parsed.transport {
            "http-transport".to_owned()
        } else {
            "tcp".to_owned()
        },
        stream_host: parsed.host.clone(),
        stream_path: parsed.path.clone(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls,
        allow_insecure,
        tcp_tls_trust: None,
        tls_fragment,
        utls_fingerprint,
        ech: None,
        reality: None,
        handler: ResidentProxyProtocolPlan::HttpProxyTcp {
            username: parsed.username,
            password: parsed.password,
            transport: parsed.transport,
            transport_host: parsed.host,
            transport_path: parsed.path,
        },
        execution: None,
        chain_parent: None,
        mark: config.global.so_mark_from_dae,
        mptcp: config.global.mptcp,
    })
}
