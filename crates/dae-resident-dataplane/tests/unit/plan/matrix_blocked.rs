use super::*;

#[test]
pub(super) fn resident_dataplane_plan_keeps_deferred_unsupported_shapes_blocked() {
    let config = resident_tcp_handler_config();
    let primary_host = fixture_host(FixtureEndpoint::Primary);
    let admitted_secure_underlays = vec![
        (
            "https_insecure",
            https_proxy_insecure_fixture_url(&primary_host, fixture_port(1)),
            "insecure-tls",
            expected_resident_tls_provider(),
            true,
        ),
        (
            "https_utls",
            https_proxy_utls_fixture_url(&primary_host, fixture_port(1)),
            "fingerprint-aware-tls",
            expected_resident_tls_provider(),
            false,
        ),
        (
            "anytls_insecure",
            anytls_insecure_fixture_url(&primary_host, fixture_port(1)),
            "insecure-tls",
            expected_resident_tls_provider(),
            true,
        ),
        (
            "trojan_insecure",
            trojan_insecure_fixture_url("trojan-insecure", &primary_host, fixture_port(1)),
            "insecure-tls",
            expected_resident_tls_provider(),
            true,
        ),
        (
            "trojan_type_tcp",
            trojan_tcp_type_fixture_url("trojan-tcp", &primary_host, fixture_port(1)),
            "standard-tls",
            expected_resident_tls_provider(),
            false,
        ),
        (
            "vless_insecure",
            vless_vision_insecure_fixture_url(""),
            "insecure-tls",
            expected_resident_tls_provider(),
            true,
        ),
        (
            "vless_reality",
            vless_reality_fixture_url(),
            "reality",
            expected_resident_reality_provider(),
            false,
        ),
        (
            "vless_reality_insecure",
            vless_reality_insecure_fixture_url(),
            "reality",
            expected_resident_reality_provider(),
            true,
        ),
    ];
    for (tag, link, security_underlay, provider, allow_insecure) in admitted_secure_underlays {
        let proxy = build_resident_proxy_plan_for_node(
            &config,
            "proxy".to_owned(),
            tag.to_owned(),
            link.to_owned(),
        )
        .unwrap();
        let graph = proxy.executable_graph_value();
        assert_eq!(graph["securityUnderlay"], security_underlay, "{tag}");
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["provider"], provider,
            "{tag}"
        );
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
            if tag.starts_with("vless_reality") {
                "reality-auth-key"
            } else if allow_insecure {
                "explicit-insecure"
            } else {
                "system-roots"
            },
            "{tag}"
        );
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["allowInsecure"], allow_insecure,
            "{tag}"
        );
        assert_eq!(proxy.allow_insecure, allow_insecure, "{tag}");
    }

    let trojan_type_tcp = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "trojan_type_tcp_alpn".to_owned(),
        trojan_tcp_type_fixture_url("trojan-tcp", &primary_host, fixture_port(1)),
    )
    .unwrap();
    assert_eq!(
        trojan_type_tcp.alpn,
        vec!["h3".to_owned(), "h2".to_owned(), "http/1.1".to_owned()]
    );
    assert_eq!(
        trojan_type_tcp.executable_graph_value()["runtimeComponents"]["underlayFactory"]["alpn"],
        serde_json::json!(["h3", "h2", "http/1.1"])
    );

    let mux_proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "shared_transport_mux".to_owned(),
        vless_mux_fixture_url(),
    )
    .unwrap();
    assert!(matches!(
        mux_proxy.handler,
        ResidentProxyProtocolPlan::VlessMuxTcpTls { .. }
    ));
    let mux_graph = mux_proxy.executable_graph_value();
    assert_eq!(mux_graph["streamWrapper"], "mux");
    assert_eq!(mux_graph["packetSemantics"], "xudp");
    assert_eq!(
        mux_graph["runtimeComponents"]["streamWrapperFactory"]["provider"],
        "resident-vless-mux-framing"
    );
    assert_eq!(
        mux_graph["runtimeComponents"]["streamWrapperFactory"]["runtimeLimits"]["carrierScope"],
        "generation-owned-multiplexed-stream-connection"
    );
    assert_eq!(
        mux_graph["runtimeComponents"]["streamWrapperFactory"]["runtimeLimits"]["logicalStreamsPerCarrier"],
        "bounded-by-runtime-profile"
    );
    assert_eq!(
        mux_graph["runtimeComponents"]["streamWrapperFactory"]["runtimeLimits"]["crossFlowCarrierReuse"],
        true
    );

    let tls_fragment_config = parse_config(
        r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        tls_fragment: true
        tls_fragment_length: 1-4
        tls_fragment_interval: 1-1
        }
        routing {
        fallback: direct
        }
        "#,
    );
    let tls_fragment_proxy = build_resident_proxy_plan_for_node(
        &tls_fragment_config,
        "proxy".to_owned(),
        "tls_fragment".to_owned(),
        https_proxy_fixture_url(&primary_host, fixture_port(1)),
    )
    .unwrap();
    assert!(tls_fragment_proxy.tls_fragment.is_some());
    let graph = tls_fragment_proxy.executable_graph_value();
    assert_eq!(graph["securityUnderlay"], "tls-fragment");
    assert_eq!(
        graph["runtimeComponents"]["underlayFactory"]["provider"],
        expected_resident_tls_provider()
    );

    let plugin = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "ss_plugin".to_owned(),
        shadowsocks_unsupported_plugin_fixture_url("ss-plugin", &primary_host, fixture_port(1)),
    )
    .unwrap_err();
    assert!(plugin.contains("admits simple-obfs http/tls and v2ray-plugin tls websocket only"));

    let vmess_grpc = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vmess_grpc".to_owned(),
        vmess_fixture_url(
            "vmess-grpc",
            &primary_host,
            fixture_port(2),
            "grpc",
            "",
            "grpc-service",
            "",
        ),
    )
    .unwrap();
    assert_eq!(vmess_grpc.tls, "none");
    assert!(vmess_grpc.alpn.is_empty());
    assert_eq!(
        vmess_grpc.execution_plan().wrapper,
        ResidentStreamWrapperPlan::Grpc
    );
    assert_eq!(
        vmess_grpc.execution_plan().security,
        ResidentSecurityUnderlayPlan::None
    );
    assert!(vmess_grpc.execution_plan().udp.policy_closed());
    assert!(vmess_grpc.requires_h2_carrier_owner());

    let inner_cipher = aead_cipher_specs()
        .first()
        .expect("AEAD cipher table must not be empty")
        .cipher;
    let trojan_inner_encryption = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "trojan_inner_encryption".to_owned(),
        trojan_inner_shadowsocks_fixture_url(inner_cipher),
    )
    .unwrap();
    assert_eq!(trojan_inner_encryption.protocol, "trojan");
    assert_eq!(trojan_inner_encryption.net, "websocket");
    assert!(matches!(
        trojan_inner_encryption.handler,
        ResidentProxyProtocolPlan::TrojanInnerShadowsocksTcpTls { .. }
    ));

    let vmess_tls = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vmess_tls".to_owned(),
        vmess_fixture_url(
            "vmess-tls",
            &primary_host,
            fixture_port(3),
            "tcp",
            "",
            "",
            "tls",
        ),
    )
    .unwrap();
    assert_eq!(vmess_tls.protocol, "vmess");
    assert_eq!(vmess_tls.net, "tcp");
    assert_eq!(vmess_tls.tls, "tls");
    assert_eq!(
        vmess_tls.executable_graph_value()["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
        "system-roots"
    );

    let hy2_no_pin = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "hy2_no_pin".to_owned(),
        hysteria2_fixture_url_with_pin("hy2", &fixture_hop_server(fixture_port(4), ""), ""),
    )
    .unwrap();
    assert!(matches!(
        hy2_no_pin.handler,
        ResidentProxyProtocolPlan::Hysteria2QuicTcp {
            ref tls_identity,
            ..
        } if !tls_identity.policy().allow_insecure()
            && !tls_identity.policy().has_leaf_certificate_pin()
    ));
    assert_eq!(
        hy2_no_pin.executable_graph_value()["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
        "webpki"
    );

    let hy2_hopping = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "hy2_hopping".to_owned(),
        hysteria2_fixture_url_with_pin(
            "hy2",
            &fixture_hop_server(
                fixture_port(4),
                &format!(",{}-{}", fixture_port(5), fixture_port(7)),
            ),
            &fixture_pin_sha256(),
        ),
    )
    .unwrap();
    assert_eq!(hy2_hopping.server_port, fixture_port(4));
    assert!(matches!(
        hy2_hopping.handler,
        ResidentProxyProtocolPlan::Hysteria2QuicTcp {
            ref tls_identity,
            ref port_hop_ports,
            ..
        } if !tls_identity.policy().allow_insecure()
            && tls_identity.policy().has_leaf_certificate_pin()
            && port_hop_ports == &vec![
            fixture_port(4),
            fixture_port(5),
            fixture_port(6),
            fixture_port(7),
        ]
    ));
    assert_eq!(
        hy2_hopping.executable_graph_value()["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
        "webpki-and-pinned-raw-cert-sha256"
    );

    let tuic_verified = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "tuic_verified".to_owned(),
        tuic_fixture_url("tuic", &primary_host, fixture_port(8), false),
    )
    .unwrap();
    assert!(!tuic_verified.allow_insecure);

    let juicity_system_roots = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "juicity_system_roots".to_owned(),
        juicity_fixture_url("juicity", &primary_host, fixture_port(9), false),
    )
    .unwrap();
    assert_eq!(juicity_system_roots.protocol, "juicity");
    assert!(!juicity_system_roots.allow_insecure);
    assert!(matches!(
        juicity_system_roots.handler,
        ResidentProxyProtocolPlan::JuicityQuicTcp {
            allow_insecure: false,
            ref pinned_certchain_sha256,
            ..
        } if pinned_certchain_sha256.is_empty()
    ));
    assert_eq!(
        juicity_system_roots.executable_graph_value()["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
        "system-roots"
    );

    let juicity_pinned = JuicityLink {
        name: String::new(),
        user: fixture_client_id(),
        password: fixture_secret(),
        server: primary_host.clone(),
        port: fixture_port(10),
        sni: fixture_host(FixtureEndpoint::Authority),
        allow_insecure: None,
        congestion_control: String::new(),
        pinned_certchain_sha256: fixture_pin_sha256(),
        protocol: "juicity".to_owned(),
    }
    .export_url();
    let juicity_pinned = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "juicity_pinned".to_owned(),
        juicity_pinned,
    )
    .unwrap();
    assert_eq!(
        juicity_pinned.executable_graph_value()["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
        "pinned-certchain-sha256"
    );
}

#[test]
pub(super) fn resident_dataplane_plan_propagates_global_allow_insecure_to_tls_handlers() {
    let config = parse_config(
        r#"
        global {
        lan_interface: daerust0
        allow_insecure: true
        so_mark_from_dae: 1234
        mptcp: false
        }
        routing {
        fallback: direct
        }
        "#,
    );
    let primary_host = fixture_host(FixtureEndpoint::Primary);
    let links = [
        (
            "trojan_global_insecure",
            trojan_fixture_url("trojan-global-insecure", &primary_host, fixture_port(1)),
        ),
        ("vless_global_insecure", vless_vision_fixture_url("")),
        (
            "vmess_tls_global_insecure",
            vmess_fixture_url(
                "vmess-tls",
                &primary_host,
                fixture_port(3),
                "tcp",
                "",
                "",
                "tls",
            ),
        ),
    ];

    for (tag, link) in links {
        let proxy =
            build_resident_proxy_plan_for_node(&config, "proxy".to_owned(), tag.to_owned(), link)
                .unwrap();
        let graph = proxy.executable_graph_value();
        assert!(proxy.allow_insecure, "{tag}");
        assert_eq!(graph["securityUnderlay"], "insecure-tls", "{tag}");
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["allowInsecure"], true,
            "{tag}"
        );
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["verificationPolicy"],
            "explicit-insecure",
            "{tag}"
        );
    }
}

#[test]
pub(super) fn resident_dataplane_plan_builds_proxy_by_outbound_index() {
    let first_link = vless_vision_fixture_url("");
    let second_link = vless_fixture_url(
        "",
        &fixture_host(FixtureEndpoint::Secondary),
        fixture_authority_port(),
        "tcp",
        "",
        "",
        &fixture_host(FixtureEndpoint::Authority),
        "xtls-rprx-vision",
        "",
    );
    let config_source = r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        dial_mode: domain++
        }
        node {
        first_node: '__FIRST_SOURCE__'
        second_node: '__SECOND_SOURCE__'
        }
        group {
        proxy {
            filter: name(first_node)
            policy: fixed(0)
        }
        secondary {
            filter: name(second_node)
            policy: fixed(0)
        }
        }
        routing {
        domain(suffix: target.fixture.invalid) -> secondary
        fallback: proxy
        }
        "#
    .replace("__FIRST_SOURCE__", &first_link)
    .replace("__SECOND_SOURCE__", &second_link);
    let config = parse_config(&config_source);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    assert!(plan.enabled);
    assert_eq!(plan.tcp_dial_mode, TcpDialMode::DomainPlusPlus);
    let proxy = plan
        .proxies
        .get(&2)
        .unwrap()
        .default_proxy_snapshot()
        .unwrap();
    let secondary = plan
        .proxies
        .get(&3)
        .unwrap()
        .default_proxy_snapshot()
        .unwrap();
    assert_eq!(proxy.plan().group_name, "proxy");
    assert_eq!(proxy.plan().node_tag, "first_node");
    assert_eq!(secondary.plan().group_name, "secondary");
    assert_eq!(secondary.plan().node_tag, "second_node");
}

#[path = "matrix_blocked/chains.rs"]
mod chains;
#[path = "matrix_blocked/vless.rs"]
mod vless;
#[path = "matrix_blocked/xhttp.rs"]
mod xhttp;
