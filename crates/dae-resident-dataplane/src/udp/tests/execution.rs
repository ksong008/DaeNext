use super::*;

#[tokio::test(flavor = "current_thread")]
async fn resident_udp_executor_fails_closed_for_protocol_closed_handler() {
    let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::HttpProxyTcp {
        username: String::new(),
        password: String::new(),
        transport: false,
        transport_host: String::new(),
        transport_path: String::new(),
    });
    proxy.protocol = "http-proxy";
    let original_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 53));
    let mut executor = UdpSessionExecutor::new_proxy_packet(&proxy);
    let binding = udp_test_binding(&proxy);
    let _dns = ResidentDnsDispatcher::asis(proxy.mark);
    let err = executor
        .execute_proxy_packet(&binding, original_dst, &[0xde, 0xad])
        .await
        .unwrap_err();
    executor.shutdown().await;
    assert!(err.contains("unsupported_udp_handler"));
    assert!(err.contains("no UDP relay semantics"));
    assert!(err.contains("without alternate execution"));
    assert!(err.contains("http-connect-udp-protocol-closed"));
    assert!(err.contains("http-proxy"));
}

#[tokio::test(flavor = "current_thread")]
async fn manual_udp_probe_reports_every_typed_policy_closed_shape_without_network_wait() {
    let mut proxies = vec![
        test_udp_proxy(ResidentProxyProtocolPlan::HttpProxyTcp {
            username: String::new(),
            password: String::new(),
            transport: false,
            transport_host: String::new(),
            transport_path: String::new(),
        }),
        test_udp_proxy(ResidentProxyProtocolPlan::ShadowsocksSimpleObfsHttpTcp {
            cipher: String::new(),
            password: String::new(),
            salt_len: 0,
            host: String::new(),
            path: String::new(),
        }),
        test_udp_proxy(ResidentProxyProtocolPlan::ShadowsocksRHttpSimpleTcp {
            cipher: String::new(),
            password: String::new(),
            obfs_host: String::new(),
            obfs_port: 0,
        }),
        test_udp_proxy(ResidentProxyProtocolPlan::TrojanInnerShadowsocksTcpTls {
            password: String::new(),
            inner_cipher: String::new(),
            inner_password: String::new(),
        }),
    ];

    let mut trojan = test_udp_proxy(ResidentProxyProtocolPlan::TrojanTcpTls {
        password: String::new(),
    });
    trojan.net = "unsupported-wrapper".to_owned();
    proxies.push(trojan);

    let mut vless_meek = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    vless_meek.net = "meek".to_owned();
    vless_meek.tls = "tls".to_owned();
    proxies.push(vless_meek);

    let mut vless_unsupported = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    vless_unsupported.net = "websocket".to_owned();
    vless_unsupported.tls = "tls".to_owned();
    vless_unsupported.flow = XTLS_RPRX_VISION.to_owned();
    proxies.push(vless_unsupported);

    let mut vmess_h2 = test_udp_proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
        id: String::new(),
        body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
    });
    vmess_h2.net = "h2".to_owned();
    vmess_h2.tls = "tls".to_owned();
    proxies.push(vmess_h2);

    let mut vmess_unsupported = test_udp_proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
        id: String::new(),
        body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
    });
    vmess_unsupported.net = "grpc".to_owned();
    vmess_unsupported.tls = "none".to_owned();
    proxies.push(vmess_unsupported);

    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
    for mut proxy in proxies {
        proxy.materialize_execution();
        let agreement = proxy.execution_plan().udp.agreement();
        assert!(agreement.policy_closed());
        let graph = proxy.executable_graph_value();
        let components = &graph["runtimeComponents"];
        assert_eq!(
            components["udpExecutionAgreement"]["disposition"],
            agreement.disposition().as_str()
        );
        assert_eq!(components["packetSessionManager"]["status"], "fail-closed");
        assert_eq!(
            components["packetSessionManager"]["executor"],
            agreement.executor_label()
        );
        assert_eq!(components["probeExecutor"]["status"], "admitted");
        assert_eq!(components["probeExecutor"]["udp"]["status"], "fail-closed");
        assert_eq!(
            components["probeExecutor"]["udp"]["unsupportedReason"],
            agreement.unsupported_reason().unwrap()
        );
        let result = probe_resident_proxy_udp_async(
            udp_test_binding(&proxy),
            target,
            b"probe",
            false,
            None,
            None,
            None,
            None,
        )
        .await;
        assert_eq!(result["status"], "protocol-closed");
        assert_eq!(result["ok"], true);
        assert_eq!(result["protocol_closed"], true);
        assert_eq!(result["relay_available"], false);
        assert_eq!(result["negative_path_ready"], true);
        assert_eq!(
            result["agreement_disposition"],
            agreement.disposition().as_str()
        );
        assert_eq!(result["handler"], agreement.executor_label());
        assert_eq!(result["error"], agreement.unsupported_reason().unwrap());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn resident_proxy_udp_bridge_surfaces_executor_errors() {
    let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::HttpProxyTcp {
        username: String::new(),
        password: String::new(),
        transport: false,
        transport_host: String::new(),
        transport_path: String::new(),
    });
    proxy.protocol = "http-proxy";
    let original_dst = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        proxy.server_port.saturating_add(1),
    ));
    let bridge = open_resident_proxy_udp_bridge_async(
        udp_test_binding(&proxy),
        original_dst,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let client =
        tokio::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
    client
        .send_to(&[0xde, 0xad], bridge.local_addr())
        .await
        .unwrap();

    let started = Instant::now();
    let err = loop {
        if let Some(err) = bridge.last_error() {
            break err;
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        time::sleep(RESIDENT_IDLE_SLEEP).await;
    };
    bridge.shutdown().await;

    assert!(err.contains("unsupported_udp_handler"));
    assert!(err.contains("no UDP relay semantics"));
}
