use super::*;

#[test]
fn resident_udp_session_executor_maps_handlers_to_typed_or_fail_closed() {
    let supported = [
        (
            ResidentProxyProtocolPlan::ShadowsocksAeadTcp {
                cipher: String::new(),
                password: String::new(),
                salt_len: 0,
            },
            UdpExecutorShape::ShadowsocksAead,
        ),
        (
            ResidentProxyProtocolPlan::Shadowsocks2022Tcp {
                cipher: String::new(),
                password: String::new(),
                salt_len: 0,
                packet_nonce_len: 0,
            },
            UdpExecutorShape::Shadowsocks2022,
        ),
        (
            ResidentProxyProtocolPlan::Socks5Tcp {
                username: String::new(),
                password: String::new(),
            },
            UdpExecutorShape::Socks5,
        ),
        (
            ResidentProxyProtocolPlan::VlessVisionTcpTls {
                key: [0; 16],
                encryption: None,
            },
            UdpExecutorShape::VlessVision,
        ),
        (
            ResidentProxyProtocolPlan::VlessMuxTcpTls {
                key: [0; 16],
                encryption: None,
            },
            UdpExecutorShape::VlessVision,
        ),
        (
            ResidentProxyProtocolPlan::TrojanTcpTls {
                password: String::new(),
            },
            UdpExecutorShape::Trojan,
        ),
        (
            ResidentProxyProtocolPlan::VmessAeadTcp {
                id: String::new(),
                body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
            },
            UdpExecutorShape::VmessAead,
        ),
        (
            ResidentProxyProtocolPlan::AnyTlsTcpTls {
                auth: String::new(),
            },
            UdpExecutorShape::AnyTls,
        ),
        (
            ResidentProxyProtocolPlan::Hysteria2QuicTcp {
                auth: String::new(),
                tls_identity: dae_outbound::hysteria2::Hysteria2TlsIdentity::from_node_and_global(
                    "fixture.invalid",
                    Some(false),
                    false,
                    "",
                )
                .unwrap(),
                max_tx: 0,
                max_rx: 0,
                congestion: Default::default(),
                obfs: ResidentHysteria2ObfsPlan::none(),
                port_hop_ports: Vec::new(),
                port_hop_interval: Duration::ZERO,
            },
            UdpExecutorShape::Hysteria2,
        ),
        (
            ResidentProxyProtocolPlan::TuicQuicTcp {
                uuid: String::new(),
                password: String::new(),
                alpn: Vec::new(),
                allow_insecure: false,
                congestion: dae_outbound::tuic::TuicCongestionController::Bbr,
                udp_relay_mode: dae_outbound::tuic::TuicUdpRelayMode::Native,
            },
            UdpExecutorShape::Tuic,
        ),
        (
            ResidentProxyProtocolPlan::JuicityQuicTcp {
                uuid: String::new(),
                password: String::new(),
                allow_insecure: false,
                congestion: dae_outbound::juicity::JuicityCongestionController::Bbr,
                pinned_certchain_sha256: String::new(),
            },
            UdpExecutorShape::Juicity,
        ),
    ];
    for (handler, expected) in supported {
        let mut proxy = test_udp_proxy(handler);
        if matches!(
            &proxy.handler,
            ResidentProxyProtocolPlan::VlessVisionTcpTls { .. }
        ) {
            proxy.protocol = "vless";
            proxy.flow = XTLS_RPRX_VISION.to_owned();
            proxy.tls = "tls".to_owned();
        }
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), expected);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    let mut vless_xhttp = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    vless_xhttp.protocol = "vless";
    vless_xhttp.net = "xhttp".to_owned();
    vless_xhttp.tls = "tls".to_owned();
    vless_xhttp.flow = String::new();
    vless_xhttp.materialize_execution();
    let executor = UdpSessionExecutor::new_proxy_packet(&vless_xhttp);
    assert_eq!(
        udp_executor_shape(&executor),
        UdpExecutorShape::VlessXhttpH2
    );
    assert!(executor.agrees_with(vless_xhttp.execution_plan().udp.agreement()));

    vless_xhttp.alpn = vec!["h3".to_owned()];
    vless_xhttp.materialize_execution();
    let executor = UdpSessionExecutor::new_proxy_packet(&vless_xhttp);
    assert_eq!(
        udp_executor_shape(&executor),
        UdpExecutorShape::VlessXhttpH3
    );
    assert!(executor.agrees_with(vless_xhttp.execution_plan().udp.agreement()));

    let mut vless_udp443 = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    vless_udp443.protocol = "vless";
    vless_udp443.net = "tcp".to_owned();
    vless_udp443.tls = "tls".to_owned();
    vless_udp443.flow = "xtls-rprx-vision-udp443".to_owned();
    vless_udp443.materialize_execution();
    let executor = UdpSessionExecutor::new_proxy_packet(&vless_udp443);
    assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::VlessVision);

    for (net, tls) in [
        ("", ""),
        ("tcp", ""),
        ("tcp", "none"),
        ("tcp", "tls"),
        ("tcp", "reality"),
        ("websocket", ""),
        ("websocket", "none"),
        ("websocket", "tls"),
        ("websocket", "reality"),
        ("httpupgrade", ""),
        ("httpupgrade", "none"),
        ("httpupgrade", "tls"),
        ("httpupgrade", "reality"),
        ("grpc", "tls"),
        ("grpc", "reality"),
        ("h2", "tls"),
        ("h2", "reality"),
    ] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        });
        proxy.protocol = "vless";
        proxy.net = net.to_owned();
        proxy.tls = tls.to_owned();
        proxy.flow = String::new();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(
            udp_executor_shape(&executor),
            UdpExecutorShape::VlessStandard
        );
    }

    let fail_closed = [
        ResidentProxyProtocolPlan::ShadowsocksSimpleObfsHttpTcp {
            cipher: String::new(),
            password: String::new(),
            salt_len: 0,
            host: String::new(),
            path: String::new(),
        },
        ResidentProxyProtocolPlan::ShadowsocksSimpleObfsTlsTcp {
            cipher: String::new(),
            password: String::new(),
            salt_len: 0,
            host: String::new(),
        },
        ResidentProxyProtocolPlan::ShadowsocksV2rayPluginTlsWsTcp {
            cipher: String::new(),
            password: String::new(),
            salt_len: 0,
            host: String::new(),
            path: String::new(),
        },
        ResidentProxyProtocolPlan::Shadowsocks2022SimpleObfsHttpTcp {
            cipher: String::new(),
            password: String::new(),
            salt_len: 0,
            host: String::new(),
            path: String::new(),
        },
        ResidentProxyProtocolPlan::ShadowsocksRHttpSimpleTcp {
            cipher: String::new(),
            password: String::new(),
            obfs_host: String::new(),
            obfs_port: 0,
        },
        ResidentProxyProtocolPlan::TrojanInnerShadowsocksTcpTls {
            password: String::new(),
            inner_cipher: String::new(),
            inner_password: String::new(),
        },
        ResidentProxyProtocolPlan::HttpProxyTcp {
            username: String::new(),
            password: String::new(),
            transport: false,
            transport_host: String::new(),
            transport_path: String::new(),
        },
    ];
    for handler in fail_closed {
        let proxy = test_udp_proxy(handler);
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    let vmess_udp_wrappers = [
        ("", ""),
        ("tcp", ""),
        ("tcp", "none"),
        ("tcp", "tls"),
        ("websocket", ""),
        ("websocket", "none"),
        ("websocket", "tls"),
        ("httpupgrade", ""),
        ("httpupgrade", "none"),
        ("httpupgrade", "tls"),
        ("grpc", "tls"),
    ];
    for (net, tls) in vmess_udp_wrappers {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
            id: String::new(),
            body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
        });
        proxy.net = net.to_owned();
        proxy.tls = tls.to_owned();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::VmessAead);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    for (net, tls) in [("grpc", ""), ("grpc", "none"), ("websocket", "reality")] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
            id: String::new(),
            body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
        });
        proxy.net = net.to_owned();
        proxy.tls = tls.to_owned();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    for (net, tls) in [("grpc", ""), ("grpc", "none"), ("h2", ""), ("h2", "none")] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        });
        proxy.net = net.to_owned();
        proxy.tls = tls.to_owned();
        proxy.flow = String::new();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    for net in ["websocket", "httpupgrade", "grpc", "h2", "meek"] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        });
        proxy.net = net.to_owned();
        proxy.tls = "tls".to_owned();
        proxy.flow = "xtls-rprx-vision".to_owned();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
    }

    let mut meek = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    meek.net = "meek".to_owned();
    meek.tls = "tls".to_owned();
    meek.flow = String::new();
    meek.materialize_execution();
    let executor = UdpSessionExecutor::new_proxy_packet(&meek);
    assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
    assert!(executor.agrees_with(meek.execution_plan().udp.agreement()));

    for net in ["websocket", "httpupgrade", "grpc"] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::TrojanTcpTls {
            password: String::new(),
        });
        proxy.net = net.to_owned();
        proxy.materialize_execution();
        let executor = UdpSessionExecutor::new_proxy_packet(&proxy);
        assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::Trojan);
        assert!(executor.agrees_with(proxy.execution_plan().udp.agreement()));
        assert!(!proxy.executor_contract().udp_policy_closed);
    }

    let mut unsupported_trojan = test_udp_proxy(ResidentProxyProtocolPlan::TrojanTcpTls {
        password: String::new(),
    });
    unsupported_trojan.net = "unsupported-wrapper".to_owned();
    unsupported_trojan.materialize_execution();
    let executor = UdpSessionExecutor::new_proxy_packet(&unsupported_trojan);
    assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::FailClosed);
    assert!(executor.agrees_with(unsupported_trojan.execution_plan().udp.agreement()));
    assert!(unsupported_trojan.executor_contract().udp_policy_closed);

    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    let executor = UdpSessionExecutor::new(
        &proxy,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 53)),
    );
    assert_eq!(udp_executor_shape(&executor), UdpExecutorShape::Dns);
}
