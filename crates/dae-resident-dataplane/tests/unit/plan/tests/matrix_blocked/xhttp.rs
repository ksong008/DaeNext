use super::*;

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_h2_packet_up() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url("auto", "h2", ""),
    )
    .unwrap();

    assert_eq!(proxy.protocol, "vless");
    assert_eq!(proxy.net, "xhttp");
    assert_eq!(proxy.alpn, vec!["h2".to_owned()]);
    assert_eq!(proxy.stream_host, fixture_host(FixtureEndpoint::Authority));
    assert_eq!(proxy.stream_path, "/resource/?ed=2048");
    let graph = proxy.executable_graph_value();
    assert_eq!(graph["streamWrapper"], "xhttp");
    assert_eq!(
        graph["runtimeComponents"]["streamWrapperFactory"]["provider"],
        "resident-xhttp-h2-packet-up"
    );

    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url("packet-up", "h2,http/1.1", ""),
    )
    .unwrap();
    let graph = proxy.executable_graph_value();
    assert_eq!(proxy.alpn, vec!["h2".to_owned(), "http/1.1".to_owned()]);
    assert_eq!(
        graph["runtimeComponents"]["streamWrapperFactory"]["provider"],
        "resident-xhttp-h2-packet-up"
    );
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_h1_packet_up() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url("packet-up", "http/1.1", ""),
    )
    .unwrap();

    assert_eq!(proxy.protocol, "vless");
    assert_eq!(proxy.net, "xhttp");
    assert_eq!(proxy.alpn, vec!["http/1.1".to_owned()]);
    assert_eq!(proxy.stream_host, fixture_host(FixtureEndpoint::Authority));
    assert_eq!(proxy.stream_path, "/resource/?ed=2048");
    let graph = proxy.executable_graph_value();
    assert_eq!(graph["streamWrapper"], "xhttp");
    assert_eq!(graph["packetSemantics"], "udp-over-stream");
    assert_eq!(
        graph["runtimeComponents"]["streamWrapperFactory"]["provider"],
        "resident-xhttp-h1-packet-up"
    );
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_h3_packet_up() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url("packet-up", "h3", ""),
    )
    .unwrap();

    assert_eq!(proxy.protocol, "vless");
    assert_eq!(proxy.net, "xhttp");
    assert_eq!(proxy.alpn, vec!["h3".to_owned()]);
    assert_eq!(proxy.stream_host, fixture_host(FixtureEndpoint::Authority));
    assert_eq!(proxy.stream_path, "/resource/?ed=2048");
    let graph = proxy.executable_graph_value();
    assert_eq!(graph["streamWrapper"], "xhttp");
    assert_eq!(graph["packetSemantics"], "udp-over-stream");
    assert_eq!(
        graph["runtimeComponents"]["streamWrapperFactory"]["provider"],
        "resident-xhttp-h3-packet-up"
    );
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_download_settings() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.sni.invalid","alpn":["h3"],"allowInsecure":true,"echConfigList":"AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA=="},"xhttpSettings":{"host":"download.host.invalid","path":"/down?ed=4096","mode":"packet-up"}}}"#,
        ),
    )
    .unwrap();

    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(download.server_host, "download.transport.invalid");
    assert_eq!(download.server_port, 18444);
    assert_eq!(download.server_name, "download.sni.invalid");
    assert_eq!(download.alpn, vec!["h3".to_owned()]);
    assert_eq!(download.stream_host, "download.host.invalid");
    assert_eq!(download.stream_path, "/down/?ed=4096");
    assert!(download.allow_insecure);
    assert_eq!(
        download.ech.as_ref().unwrap().config_list_sha256_hex(),
        "9af1ab5180107aaa5ea758daf3435f20e4815af6889436ad6d884ea139b0c74f"
    );
    assert_eq!(
        proxy.executable_graph_value()["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]
            ["download"]["echConfigListSha256"],
        "9af1ab5180107aaa5ea758daf3435f20e4815af6889436ad6d884ea139b0c74f"
    );

    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.sni.invalid","alpn":["http/1.1"],"allowInsecure":false},"xhttpSettings":{"host":"download.host.invalid","path":"/down?ed=4096","mode":"packet-up"}}}"#,
        ),
    )
    .unwrap();
    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(download.alpn, vec!["http/1.1".to_owned()]);
    assert!(!download.allow_insecure);

    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "standard_import".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","xhttpSettings":{"host":"download.xhttp.invalid","path":"/xhttp?ed=4096"},"splithttpSettings":{"host":"download.splithttp.invalid","path":"/splithttp?ed=4096"}}}"#,
        ),
    )
    .unwrap();
    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(download.stream_host, "download.xhttp.invalid");
    assert_eq!(download.stream_path, "/xhttp/?ed=4096");
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_reality_download_settings() {
    let config = resident_tcp_handler_config();
    let primary_public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode([FixtureEndpoint::Primary.slot() as u8; 32]);
    let download_public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode([FixtureEndpoint::Secondary.slot() as u8; 32]);
    let primary_mldsa65_verify =
        Mldsa65VerifyKey::from_bytes(vec![FixtureEndpoint::Primary.slot() as u8; 1952]).unwrap();
    let download_mldsa65_verify =
        Mldsa65VerifyKey::from_bytes(vec![FixtureEndpoint::Secondary.slot() as u8; 1952]).unwrap();
    let download_mldsa65_verify_base64 = download_mldsa65_verify.canonical_base64();
    let link = VLESSLink {
        ps: String::new(),
        add: fixture_host(FixtureEndpoint::Primary),
        port: fixture_authority_port().to_string(),
        id: fixture_client_id(),
        net: "xhttp".to_owned(),
        r#type: "none".to_owned(),
        host: fixture_host(FixtureEndpoint::Authority),
        sni: fixture_host(FixtureEndpoint::Authority),
        path: "/resource?ed=2048".to_owned(),
        xhttp_mode: "packet-up".to_owned(),
        xhttp_extra: format!(
            r#"{{"downloadSettings":{{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"reality","realitySettings":{{"serverName":"download.sni.invalid","alpn":["h2"],"allowInsecure":true,"fingerprint":"chrome","publicKey":"{download_public_key}","shortId":"01020304","spiderX":"/download","mldsa65Verify":"{download_mldsa65_verify_base64}"}},"xhttpSettings":{{"host":"download.host.invalid","path":"/down?ed=4096","mode":"packet-up"}}}}}}"#
        ),
        grpc_mode: dae_outbound::shared_transport::GrpcMode::Gun,
        grpc_authority: String::new(),
        tls: "reality".to_owned(),
        flow: String::new(),
        alpn: "h2".to_owned(),
        allow_insecure: None,
        fingerprint: String::new(),
        public_key: primary_public_key,
        short_id: "05060708".to_owned(),
        spider_x: "/primary".to_owned(),
        ech: None,
        mldsa65_verify: Some(primary_mldsa65_verify.clone()),
        mux: false,
        mux_options: Default::default(),
        hysteria_auth: String::new(),
        encryption: String::new(),
        protocol: "vless".to_owned(),
    }
    .export_url();

    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_reality_download".to_owned(),
        link,
    )
    .unwrap();

    assert_eq!(proxy.tls, "reality");
    assert_eq!(
        proxy
            .reality
            .as_ref()
            .and_then(|reality| reality.mldsa65_verify.as_ref()),
        Some(&primary_mldsa65_verify)
    );
    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(download.server_host, "download.transport.invalid");
    assert_eq!(download.server_name, "download.sni.invalid");
    assert_eq!(download.alpn, vec!["h2".to_owned()]);
    assert_eq!(download.stream_host, "download.host.invalid");
    assert_eq!(download.stream_path, "/down/?ed=4096");
    assert!(download.allow_insecure);
    assert_eq!(
        download.utls_fingerprint.as_ref().unwrap().canonical,
        "chrome_auto"
    );
    let reality = download.reality.as_ref().unwrap();
    assert_eq!(
        reality.public_key,
        [FixtureEndpoint::Secondary.slot() as u8; 32]
    );
    assert_eq!(reality.short_id, vec![1, 2, 3, 4]);
    assert_eq!(reality.spider_x, "/download");
    assert_eq!(
        reality.mldsa65_verify.as_ref(),
        Some(&download_mldsa65_verify)
    );
    let graph = proxy.executable_graph_value();
    assert_eq!(
        graph["runtimeComponents"]["underlayFactory"]["provider"],
        "reality-boringssl"
    );
    assert_eq!(
        graph["runtimeComponents"]["underlayFactory"]["realityPqv"]["keySha256"],
        primary_mldsa65_verify.sha256_hex()
    );
    assert_eq!(
        graph["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]["download"]["realityPqv"]
            ["keySha256"],
        download_mldsa65_verify.sha256_hex()
    );
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_stream_modes_and_xmux() {
    let config = resident_tcp_handler_config();
    let stream_up = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_stream_up".to_owned(),
        vless_xhttp_parser_fixture_url("stream-up", "h2", ""),
    )
    .unwrap();
    assert_eq!(stream_up.xhttp_mode, ResidentXhttpMode::StreamUp);
    let default_xmux = stream_up.xhttp_xmux.as_ref().unwrap();
    assert_eq!(default_xmux.max_concurrency, Some((0, 0)));
    assert_eq!(default_xmux.max_connections, Some((3, 3)));
    assert_eq!(default_xmux.c_max_reuse_times, None);
    assert_eq!(default_xmux.h_max_request_times, Some((600, 900)));
    assert_eq!(default_xmux.h_max_reusable_secs, Some((1800, 3000)));

    let stream_one = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_stream_one".to_owned(),
        vless_xhttp_parser_fixture_url("stream-one", "h2", ""),
    )
    .unwrap();
    assert_eq!(stream_one.xhttp_mode, ResidentXhttpMode::StreamOne);

    let xmux = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_xmux".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"xmux":{"maxConcurrency":{"from":8,"to":0},"cMaxReuseTimes":"9-3","hMaxRequestTimes":"4","hMaxReusableSecs":{"from":5,"to":10},"hKeepAlivePeriod":15}}"#,
        ),
    )
    .unwrap();
    let xmux = xmux.xhttp_xmux.as_ref().unwrap();
    assert_eq!(xmux.max_concurrency, Some((0, 8)));
    assert_eq!(xmux.max_connections, None);
    assert_eq!(xmux.c_max_reuse_times, Some((3, 9)));
    assert_eq!(xmux.h_max_request_times, Some((4, 4)));
    assert_eq!(xmux.h_max_reusable_secs, Some((5, 10)));
    assert_eq!(xmux.h_keep_alive_period, 15);

    let zero_xmux = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_xmux_zero".to_owned(),
        vless_xhttp_parser_fixture_url("packet-up", "h2", r#"{"xmux":{"maxConnections":0}}"#),
    )
    .unwrap();
    let zero_xmux = zero_xmux.xhttp_xmux.as_ref().unwrap();
    assert_eq!(zero_xmux.max_concurrency, Some((0, 0)));
    assert_eq!(zero_xmux.max_connections, Some((3, 3)));
    assert_eq!(zero_xmux.h_max_request_times, Some((600, 900)));
    assert_eq!(zero_xmux.h_max_reusable_secs, Some((1800, 3000)));

    let signed_xmux = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_xmux_signed".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"xmux":{"maxConcurrency":"-1","cMaxReuseTimes":"","hMaxRequestTimes":"-5--3","hMaxReusableSecs":"9-3"}}"#,
        ),
    )
    .unwrap();
    let signed_xmux = signed_xmux.xhttp_xmux.as_ref().unwrap();
    assert_eq!(signed_xmux.max_concurrency, Some((-1, -1)));
    assert_eq!(signed_xmux.c_max_reuse_times, Some((0, 0)));
    assert_eq!(signed_xmux.h_max_request_times, Some((-5, -3)));
    assert_eq!(signed_xmux.h_max_reusable_secs, Some((3, 9)));

    let err = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_xmux_conflict".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"xmux":{"maxConcurrency":8,"maxConnections":2}}"#,
        ),
    )
    .unwrap_err();
    assert!(err.contains("maxConnections together with maxConcurrency"));
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_extended_settings_surface() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_extended".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"headers":{"X-Test":"alpha"},"xPaddingBytes":"100-200","xPaddingObfsMode":true,"xPaddingKey":"pad","xPaddingHeader":"X-Pad","xPaddingPlacement":"header","xPaddingMethod":"tokenish","uplinkHTTPMethod":"POST","sessionIDPlacement":"header","sessionIDKey":"X-Sid","sessionIDTable":"Base62","sessionIDLength":"6","seqPlacement":"query","seqKey":"seq","uplinkDataPlacement":"header","uplinkDataKey":"X-Body","uplinkChunkSize":"128-256","noGRPCHeader":true,"noSSEHeader":true,"scMaxEachPostBytes":"4096","scMinPostsIntervalMs":"40-50","scMaxBufferedPosts":7,"scStreamUpServerSecs":"30-40","serverMaxHeaderBytes":16384,"xmux":{"maxConnections":2}}"#,
        ),
    )
    .unwrap();

    assert_eq!(proxy.xhttp_mode, ResidentXhttpMode::PacketUp);
    assert_eq!(
        proxy
            .xhttp_settings
            .headers
            .get("X-Test")
            .map(String::as_str),
        Some("alpha")
    );
    assert_eq!(proxy.xhttp_settings.x_padding_bytes, Some((100, 200)));
    assert!(proxy.xhttp_settings.x_padding_obfs_mode);
    assert_eq!(proxy.xhttp_settings.x_padding_key, "pad");
    assert_eq!(proxy.xhttp_settings.x_padding_header, "X-Pad");
    assert_eq!(
        proxy.xhttp_settings.x_padding_placement,
        ResidentXhttpPaddingPlacement::Header
    );
    assert_eq!(
        proxy.xhttp_settings.x_padding_method,
        ResidentXhttpPaddingMethod::Tokenish
    );
    assert_eq!(proxy.xhttp_settings.uplink_http_method, "POST");
    assert_eq!(
        proxy.xhttp_settings.session_id_placement,
        ResidentXhttpMetaPlacement::Header
    );
    assert_eq!(proxy.xhttp_settings.session_id_key, "X-Sid");
    assert_eq!(
        proxy.xhttp_settings.session_id_table,
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    );
    assert_eq!(proxy.xhttp_settings.session_id_length, Some((6, 6)));
    assert_eq!(
        proxy.xhttp_settings.seq_placement,
        ResidentXhttpMetaPlacement::Query
    );
    assert_eq!(proxy.xhttp_settings.seq_key, "seq");
    assert_eq!(
        proxy.xhttp_settings.uplink_data_placement,
        ResidentXhttpUplinkDataPlacement::Header
    );
    assert_eq!(proxy.xhttp_settings.uplink_data_key, "X-Body");
    assert_eq!(proxy.xhttp_settings.uplink_chunk_size, Some((128, 256)));
    assert!(proxy.xhttp_settings.no_grpc_header);
    assert!(proxy.xhttp_settings.no_sse_header);
    assert_eq!(
        proxy.xhttp_settings.sc_max_each_post_bytes,
        Some((4096, 4096))
    );
    assert_eq!(
        proxy.xhttp_settings.sc_min_posts_interval_ms,
        Some((40, 50))
    );
    assert_eq!(proxy.xhttp_settings.sc_max_buffered_posts, 7);
    assert_eq!(
        proxy.xhttp_settings.sc_stream_up_server_secs,
        Some((30, 40))
    );
    assert_eq!(proxy.xhttp_settings.server_max_header_bytes, 16384);
    assert_eq!(
        proxy.xhttp_xmux.as_ref().unwrap().max_connections,
        Some((2, 2))
    );

    let graph = proxy.executable_graph_value();
    let evidence =
        &graph["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]["primary"];
    assert_eq!(evidence["headers"]["names"], serde_json::json!(["X-Test"]));
    assert_eq!(evidence["xPadding"]["placement"], "header");
    assert_eq!(evidence["uplink"]["dataPlacement"], "header");
    assert_eq!(evidence["metadata"]["sessionIDPlacement"], "header");
    assert_eq!(evidence["headersPolicy"]["noSSEHeader"], true);
    assert_eq!(evidence["streamOne"]["effectiveScMaxBufferedPosts"], 7);
}

#[test]
fn resident_dataplane_plan_admits_vless_xhttp_download_mode_and_nested_extra_surface() {
    let config = resident_tcp_handler_config();
    let proxy = build_resident_proxy_plan_for_node(
        &config,
        "proxy".to_owned(),
        "xhttp_download_extended".to_owned(),
        vless_xhttp_parser_fixture_url(
            "packet-up",
            "h2",
            r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.sni.invalid","alpn":["h2"]},"xhttpSettings":{"host":"download.host.invalid","path":"/down?ed=4096","mode":"stream-up","extra":{"headers":{"X-Down":"beta"},"xPaddingBytes":"101","noSSEHeader":true,"xmux":{"maxConnections":3}}}}}"#,
        ),
    )
    .unwrap();

    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(download.mode, ResidentXhttpMode::StreamUp);
    assert_eq!(download.stream_host, "download.host.invalid");
    assert_eq!(download.stream_path, "/down/?ed=4096");
    assert_eq!(
        download.settings.headers.get("X-Down").map(String::as_str),
        Some("beta")
    );
    assert_eq!(download.settings.x_padding_bytes, Some((101, 101)));
    assert!(download.settings.no_sse_header);
    assert_eq!(
        download.xmux.as_ref().unwrap().max_connections,
        Some((3, 3))
    );

    let graph = proxy.executable_graph_value();
    let download_evidence =
        &graph["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]["download"];
    assert_eq!(download_evidence["mode"], "stream-up");
    assert_eq!(
        download_evidence["settings"]["headers"]["names"],
        serde_json::json!(["X-Down"])
    );
}

#[test]
fn resident_dataplane_plan_rejects_remaining_invalid_vless_xhttp_shapes() {
    let config = resident_tcp_handler_config();
    for (tag, link, expected) in [
        (
            "xhttp_unknown_extra",
            vless_xhttp_parser_fixture_url("packet-up", "h2", r#"{"definitelyNotOfficial":true}"#),
            "unsupported fields",
        ),
        (
            "xhttp_stream_one_download",
            vless_xhttp_parser_fixture_url(
                "stream-one",
                "h2",
                r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","xhttpSettings":{"host":"download.host.invalid","path":"/down?ed=4096"}}}"#,
            ),
            "stream-one cannot use downloadSettings",
        ),
        (
            "xhttp_unsupported_alpn",
            vless_xhttp_parser_fixture_url("packet-up", "spdy/3.1", ""),
            "rejected ALPN",
        ),
        (
            "xhttp_mixed_zero_positive_max_post",
            vless_xhttp_parser_fixture_url("packet-up", "h2", r#"{"scMaxEachPostBytes":"0-1024"}"#),
            "scMaxEachPostBytes must be greater than 0",
        ),
        (
            "xhttp_negative_buffered_posts",
            vless_xhttp_parser_fixture_url("packet-up", "h2", r#"{"scMaxBufferedPosts":-1}"#),
            "scMaxBufferedPosts rejects negative values",
        ),
    ] {
        let err =
            build_resident_proxy_plan_for_node(&config, "proxy".to_owned(), tag.to_owned(), link)
                .unwrap_err();
        assert!(
            err.contains(expected),
            "{tag} rejected with unexpected error: {err}"
        );
    }
}
