use super::*;

#[test]
fn vless_encryption_official_tcp_shapes_and_udp_wrappers_are_admitted() {
    let config = resident_tcp_handler_config();
    let primary = fixture_host(FixtureEndpoint::Primary);
    let authority = fixture_host(FixtureEndpoint::Authority);

    let plain = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_plain_tcp".to_owned(),
        with_vless_encryption(vless_fixture_url(
            "vless-encryption-plain",
            &primary,
            fixture_authority_port(),
            "tcp",
            "",
            "",
            &authority,
            "",
            "",
        )),
    )
    .unwrap();
    assert!(matches!(
        plain.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessStandard(ResidentStreamPacketTransport::TlsTcp)
    ));

    let vision = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_vision".to_owned(),
        with_vless_encryption(vless_vision_fixture_url("")),
    )
    .unwrap();
    assert!(matches!(
        vision.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessVisionXudp
    ));

    let mut plain_vision_link = VLESSLink::parse(&vless_vision_fixture_url("")).unwrap();
    plain_vision_link.tls = "none".to_owned();
    let plain_vision_link = plain_vision_link.export_url();
    let plain_vision = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_plain_vision".to_owned(),
        with_vless_encryption(plain_vision_link.clone()),
    )
    .unwrap();
    assert_eq!(
        plain_vision.execution_plan().security,
        ResidentSecurityUnderlayPlan::None
    );
    assert_eq!(
        plain_vision.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessVisionXudp
    );
    assert!(
        build_resident_proxy_plan_for_node(
            &config,
            "proxy".to_owned(),
            "vless_plain_vision_without_encryption".to_owned(),
            plain_vision_link,
        )
        .unwrap_err()
        .contains("Vision and mux require Encryption")
    );

    let reality_vision = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_reality_vision".to_owned(),
        with_vless_encryption(vless_reality_fixture_url()),
    )
    .unwrap();
    assert!(matches!(
        reality_vision.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessVisionXudp
    ));

    let mux = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_mux".to_owned(),
        with_vless_encryption(vless_mux_fixture_url()),
    )
    .unwrap();
    assert!(matches!(
        mux.handler,
        ResidentProxyProtocolPlan::VlessMuxTcpTls {
            encryption: Some(_),
            ..
        }
    ));
    assert!(matches!(
        mux.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessMuxXudp
    ));

    let vision_mux = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_vision_mux".to_owned(),
        vless_vision_mux_fixture_url(),
    )
    .unwrap();
    assert!(!vision_mux.requires_vless_mux_owner());
    assert_eq!(
        vision_mux.execution_plan().udp,
        ResidentUdpExecutorFactory::VlessVisionXudp
    );

    let websocket = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_websocket".to_owned(),
        with_vless_encryption(vless_fixture_url(
            "vless-encryption-websocket",
            &primary,
            fixture_authority_port(),
            "websocket",
            &authority,
            "/vless",
            &authority,
            "",
            "",
        )),
    )
    .unwrap();
    assert!(!websocket.execution_plan().udp.policy_closed());

    let httpupgrade = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_httpupgrade".to_owned(),
        with_vless_encryption(vless_fixture_url(
            "vless-encryption-httpupgrade",
            &primary,
            fixture_authority_port(),
            "httpupgrade",
            &authority,
            "/vless",
            &authority,
            "",
            "",
        )),
    )
    .unwrap();
    assert!(!httpupgrade.execution_plan().udp.policy_closed());

    let mut grpc_link = VLESSLink::parse(&vless_fixture_url(
        "vless-encryption-grpc",
        &primary,
        fixture_authority_port(),
        "grpc",
        "",
        "/official/service/tun|multi",
        &authority,
        "",
        "",
    ))
    .unwrap();
    grpc_link.grpc_mode = dae_outbound::shared_transport::GrpcMode::Multi;
    grpc_link.grpc_authority = "vless-grpc-authority.invalid".to_owned();
    let grpc = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_grpc".to_owned(),
        with_vless_encryption(grpc_link.export_url()),
    )
    .unwrap();
    assert!(!grpc.execution_plan().udp.policy_closed());
    assert_eq!(
        grpc.grpc_mode,
        dae_outbound::shared_transport::GrpcMode::Multi
    );
    assert_eq!(grpc.stream_host, "vless-grpc-authority.invalid");
    assert_eq!(
        grpc.executable_graph_value()["streamWrapperEndpoint"]["grpcMode"],
        "multi"
    );

    grpc_link.tls = "none".to_owned();
    let grpc_h2c = grpc_link.export_url();
    let grpc = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_grpc_h2c".to_owned(),
        with_vless_encryption(grpc_h2c.clone()),
    )
    .unwrap();
    assert_eq!(
        grpc.execution_plan().security,
        ResidentSecurityUnderlayPlan::None
    );
    assert!(grpc.requires_h2_carrier_owner());
    assert!(!grpc.execution_plan().udp.policy_closed());
    assert!(
        build_resident_proxy_plan_for_node(
            &config,
            "proxy".to_owned(),
            "vless_grpc_h2c_without_encryption".to_owned(),
            grpc_h2c,
        )
        .unwrap_err()
        .contains("security=none")
    );

    for (tag, mode) in [
        ("stream-one", "stream-one"),
        ("stream-up", "stream-up"),
        ("packet-up", "packet-up"),
    ] {
        let xhttp = build_resident_proxy_plan_for_node(
            &config,
            "proxy".to_owned(),
            format!("vless_encryption_xhttp_{tag}"),
            with_vless_encryption(vless_xhttp_parser_fixture_url(mode, "h2,http/1.1", "")),
        )
        .unwrap();
        assert!(!xhttp.execution_plan().udp.policy_closed(), "{tag}");
    }

    let h2 = VLESSLink::parse(&vless_fixture_url(
        "vless-encryption-h2",
        &primary,
        fixture_authority_port(),
        "h2",
        &authority,
        "/vless",
        &authority,
        "",
        "",
    ))
    .unwrap();
    let h2_error = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_h2".to_owned(),
        with_vless_encryption(h2.export_url()),
    )
    .unwrap_err();
    assert!(h2_error.contains("legacy H2"), "{h2_error}");

    let meek = VLESSLink::parse(&vless_fixture_url(
        "vless-encryption-meek",
        &primary,
        fixture_authority_port(),
        "meek",
        "",
        "https://meek.fixture.invalid/resource",
        &authority,
        "",
        "",
    ))
    .unwrap();
    let meek_error = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_encryption_meek".to_owned(),
        with_vless_encryption(meek.export_url()),
    )
    .unwrap_err();
    assert!(meek_error.contains("Meek"), "{meek_error}");
}

#[test]
fn resident_exact_shape_graph_keeps_vless_meek_udp_policy_closed() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "vless_meek_exact_shape".to_owned(),
        vless_fixture_url(
            "vless-meek",
            &fixture_host(FixtureEndpoint::Primary),
            fixture_authority_port(),
            "meek",
            "",
            "https://meek.fixture.invalid/resource",
            &fixture_host(FixtureEndpoint::Authority),
            "",
            "",
        ),
    )
    .unwrap();

    let graph = proxy.executable_graph_value();
    assert_eq!(graph["streamWrapper"], "meek");
    assert_eq!(graph["packetSemantics"], "protocol-closed");
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["status"],
        "fail-closed"
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["executor"],
        "vless-meek-udp-policy-closed"
    );
}

#[test]
fn resident_exact_shape_graph_keeps_trojan_inner_udp_policy_closed() {
    let config = resident_tcp_handler_config();
    let inner_cipher = aead_cipher_specs()
        .first()
        .expect("at least one fixture cipher")
        .cipher;
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "trojan_inner_exact_shape".to_owned(),
        trojan_inner_shadowsocks_fixture_url(inner_cipher),
    )
    .unwrap();

    let graph = proxy.executable_graph_value();
    assert_eq!(graph["packetSemantics"], "protocol-closed");
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["status"],
        "fail-closed"
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["executor"],
        "inner-encryption-udp-policy-closed"
    );
}

#[test]
fn resident_chain_rejects_http_parent_transport_it_cannot_execute() {
    let config = resident_tcp_handler_config();
    let source = format!(
        "{} -> {}",
        http_transport_fixture_url(&fixture_host(FixtureEndpoint::Primary), fixture_port(1)),
        socks5_fixture_url(&fixture_host(FixtureEndpoint::Secondary), fixture_port(2))
    );
    let error = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "http_transport_parent".to_owned(),
        source,
    )
    .unwrap_err();
    assert!(
        error.contains("plain SOCKS5/HTTP CONNECT parent"),
        "{error}"
    );
}
#[test]
fn resident_dataplane_plan_admits_nested_chain_without_flattening() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "chained_live".to_owned(),
        two_node_chain_fixture_url(),
    )
    .unwrap();
    assert!(proxy.chain_parent.is_some());
    assert_eq!(proxy.server_host, fixture_host(FixtureEndpoint::Secondary));
    let graph = proxy.executable_graph_value();
    assert_eq!(graph["chain"]["mode"], "parent-proxy");
    assert_eq!(graph["chain"]["parentCount"], 1);
    assert_eq!(graph["chain"]["flattened"], false);
    assert_eq!(
        graph["runtimeComponents"]["chainExecutor"]["executor"],
        "resident-parent-connect-chain"
    );

    let deep = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "too_deep".to_owned(),
        too_deep_chain_fixture_url(),
    )
    .unwrap();
    assert_eq!(deep.server_host, fixture_host(FixtureEndpoint::Tertiary));
    let first_parent = deep.chain_parent.as_ref().unwrap();
    assert_eq!(
        first_parent.server_host,
        fixture_host(FixtureEndpoint::Primary)
    );
    let second_parent = first_parent.chain_parent.as_ref().unwrap();
    assert_eq!(
        second_parent.server_host,
        fixture_host(FixtureEndpoint::Secondary)
    );
    let graph = deep.executable_graph_value();
    assert_eq!(graph["chain"]["mode"], "parent-proxy");
    assert_eq!(graph["chain"]["parentCount"], 2);
    assert_eq!(graph["chain"]["flattened"], false);

    let ssr_cipher = shadowsocksr_stream_cipher_specs()
        .first()
        .expect("ShadowsocksR stream cipher table must not be empty")
        .cipher;
    let ssr_chain = format!(
        "{} -> {}",
        socks5_fixture_url(
            &fixture_host(FixtureEndpoint::Primary),
            fixture_port(FixtureEndpoint::Primary.slot())
        ),
        shadowsocksr_http_simple_fixture_url(ssr_cipher)
    );
    let ssr_child = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "ssr_child_chain".to_owned(),
        ssr_chain,
    )
    .unwrap();
    assert_eq!(ssr_child.protocol, "shadowsocksr");
    assert!(ssr_child.chain_parent.is_some());
}
