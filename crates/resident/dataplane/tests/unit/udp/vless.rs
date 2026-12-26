use super::*;

#[test]
fn resident_vless_standard_udp_uses_udp_over_stream_semantics() {
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 443));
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
        ("xhttp", "tls"),
        ("xhttp", "reality"),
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

        assert_eq!(
            udp_packet_semantics_for_destination(&proxy, target),
            UdpPacketSemantics::UdpOverStream,
            "net={net:?} tls={tls:?}"
        );
        let expected_handler = match (net, tls) {
            ("" | "tcp", "" | "none") => "resident-vless-udp-over-plain-tcp",
            ("" | "tcp", _) => "resident-vless-udp-over-tls",
            ("websocket", "" | "none") => "resident-vless-udp-over-websocket-plain",
            ("websocket", _) => "resident-vless-udp-over-websocket",
            ("httpupgrade", "" | "none") => "resident-vless-udp-over-httpupgrade-plain",
            ("httpupgrade", _) => "resident-vless-udp-over-httpupgrade",
            ("grpc", _) => "resident-vless-udp-over-grpc",
            ("h2", _) => "resident-vless-udp-over-h2",
            ("xhttp", _) => "resident-vless-xhttp-h2-packet",
            _ => unreachable!(),
        };
        assert_eq!(resident_udp_proxy_handler_name(&proxy), expected_handler);
    }

    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [0; 16],
        encryption: None,
    });
    assert_eq!(
        udp_packet_semantics_for_destination(&proxy, target),
        UdpPacketSemantics::UdpOverStream
    );
    assert_eq!(
        udp_packet_semantics_for_destination(
            &proxy,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53))
        ),
        UdpPacketSemantics::Dns
    );
}

#[test]
fn resident_vless_vision_udp_uses_xudp_semantics() {
    for flow in [XTLS_RPRX_VISION, "xtls-rprx-vision-udp443"] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        });
        proxy.protocol = "vless";
        proxy.net = "tcp".to_owned();
        proxy.tls = "tls".to_owned();
        proxy.flow = flow.to_owned();
        proxy.materialize_execution();

        assert_eq!(
            udp_packet_semantics_for_destination(
                &proxy,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 443))
            ),
            UdpPacketSemantics::Xudp,
            "flow={flow:?}"
        );
        assert_eq!(
            resident_udp_proxy_handler_name(&proxy),
            "resident-vless-xudp"
        );
    }
}

#[test]
fn resident_vless_unsupported_udp_shapes_use_protocol_closed_semantics() {
    for (net, tls, flow) in [
        ("grpc", "", ""),
        ("grpc", "none", ""),
        ("h2", "", ""),
        ("h2", "none", ""),
        ("meek", "tls", ""),
        ("websocket", "tls", XTLS_RPRX_VISION),
        ("httpupgrade", "tls", XTLS_RPRX_VISION),
        ("grpc", "tls", XTLS_RPRX_VISION),
        ("h2", "tls", XTLS_RPRX_VISION),
    ] {
        let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        });
        proxy.protocol = "vless";
        proxy.net = net.to_owned();
        proxy.tls = tls.to_owned();
        proxy.flow = flow.to_owned();
        proxy.materialize_execution();

        assert_eq!(
            udp_packet_semantics_for_destination(
                &proxy,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 443))
            ),
            UdpPacketSemantics::ProtocolClosed,
            "net={net:?} tls={tls:?} flow={flow:?}"
        );
        let expected_handler = if net == "meek" && flow.is_empty() {
            "vless-meek-udp-policy-closed"
        } else {
            "vless-transport-udp-policy-closed"
        };
        assert_eq!(resident_udp_proxy_handler_name(&proxy), expected_handler);
    }
}

#[test]
fn resident_vless_standard_udp_frame_prefixes_payload_length() {
    let frame = vless_udp_length_frame(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
    assert_eq!(frame, [0, 4, 0xde, 0xad, 0xbe, 0xef]);
}
