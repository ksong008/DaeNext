use super::*;

#[test]
fn udp_router_selects_proxy_from_routing_tuple_outbound() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(142, 250, 72, 238).into(), 443);

    let selected_default = router
        .select_from_routing_result(original_dst, route_result(2, 0))
        .unwrap();
    let selected_sg = router
        .select_from_routing_result(original_dst, route_result(3, 0))
        .unwrap();

    assert_eq!(selected_proxy_group_name(selected_default), "proxy");
    assert_eq!(selected_proxy_group_name(selected_sg), "sg");
}

#[test]
fn udp_router_blocks_when_kernel_selected_block() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::Block(route) => {
            assert_eq!(route.initial_outbound, OUTBOUND_BLOCK);
            assert_eq!(route.final_outbound, OUTBOUND_BLOCK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("block outbound must not select a proxy"),
        ResidentUdpSelection::Direct(_) => panic!("block outbound must not select direct"),
        ResidentUdpSelection::ResidentDns => {
            panic!("block outbound must not select resident DNS")
        }
    }
}

#[test]
fn udp_router_selects_direct_and_fails_closed_for_unresolved_control_plane_routing() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);

    let direct = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0x1234))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
            assert_eq!(selection.route.final_mark, 0x1234);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let marked_router = test_udp_router_with_matcher_and_so_mark(
        fallback_matcher("user:2", 0),
        TcpDialMode::Ip,
        0x4567,
    );
    let direct = marked_router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_mark, 0x4567);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let direct = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_mark, RESIDENT_CONTROL_PLANE_SO_MARK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let control_plane = select_udp_route_err(
        &router,
        original_dst,
        route_result(OUTBOUND_CONTROL_PLANE_ROUTING, 0),
    );
    assert!(control_plane.contains("no UDP domain/SNI was available"));
}

#[test]
fn udp_router_reroutes_control_plane_with_sniffed_domain() {
    let router = test_udp_router_with_matcher(
        domain_matcher("video.example.com", "user:3", 0x3333),
        TcpDialMode::Ip,
    );
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result_with_domain(
            peer,
            original_dst,
            route_result(OUTBOUND_CONTROL_PLANE_ROUTING, 0),
            "video.example.com",
        )
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert_eq!(selection.proxy.effective_socket_mark(), 0x3333);
        }
        ResidentUdpSelection::Block(_) => panic!("domain reroute must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("domain reroute must select proxy"),
        ResidentUdpSelection::ResidentDns => panic!("domain reroute must select proxy"),
    }
}

#[test]
fn udp_router_domain_plus_plus_reroutes_user_outbound_with_sniffed_domain() {
    let router = test_udp_router_with_matcher(
        domain_matcher("video.example.com", "user:3", 0),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result_with_domain(
            peer,
            original_dst,
            route_result(2, 0),
            "video.example.com",
        )
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            let key = UdpSessionKey::new(&selection.proxy, peer, original_dst);
            assert_eq!(key.original_destination(), original_dst);
        }
        ResidentUdpSelection::Block(_) => panic!("domain++ reroute must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("domain++ reroute must select proxy"),
        ResidentUdpSelection::ResidentDns => panic!("domain++ reroute must select proxy"),
    }
}

#[test]
fn udp_router_overrides_proxy_mark_from_routing_result() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(142, 250, 72, 238).into(), 443);
    let selection = router
        .select_from_routing_result(original_dst, route_result(3, 0x1234_5678))
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert_eq!(selection.proxy.effective_socket_mark(), 0x1234_5678);
        }
        ResidentUdpSelection::Block(_) => panic!("route mark override must keep proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("route mark override must keep proxy route"),
        ResidentUdpSelection::ResidentDns => {
            panic!("route mark override must keep proxy route")
        }
    }
}

#[test]
fn udp_router_keeps_dns_packets_on_resident_dns_path() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let selection = router
        .select_from_routing_result(dns_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::ResidentDns => {}
        ResidentUdpSelection::Proxy(_) => panic!("non-must DNS must not select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("non-must DNS must not select direct"),
        ResidentUdpSelection::Block(_) => panic!("non-must DNS must use resident DNS"),
    }
}

#[test]
fn udp_router_uses_destination_ip_family_for_proxy_group() {
    let router = test_udp_router_with_udp_family_latency_group();
    let v4_udp_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let v6_udp_dst = SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53).into(), 443);

    let v4_selection = router
        .select_from_routing_result(v4_udp_dst, route_result(2, 0))
        .unwrap();
    assert_eq!(selected_proxy_node_tag(v4_selection), "node_a");

    let v6_selection = router
        .select_from_routing_result(v6_udp_dst, route_result(2, 0))
        .unwrap();
    assert_eq!(selected_proxy_node_tag(v6_selection), "node_b");
}

#[test]
fn udp_router_prefers_data_udp_health_for_client_udp() {
    let router = test_udp_router_with_data_udp_health_group();
    let udp_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let selection = router
        .select_from_routing_result(udp_dst, route_result(2, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.node_tag, "node_b");
            assert_eq!(selection.selected_network_type, NetworkType::DATA_UDP4);
        }
        ResidentUdpSelection::Block(_) => panic!("client UDP must not select block"),
        ResidentUdpSelection::Direct(_) => panic!("client UDP must not select direct"),
        ResidentUdpSelection::ResidentDns => panic!("client UDP must not select resident DNS"),
    }
}

#[test]
fn udp_dns_fast_path_applies_to_all_dns() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let normal_dns = router
        .select_from_routing_result(dns_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();
    match normal_dns {
        ResidentUdpSelection::ResidentDns => {
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
        }
        ResidentUdpSelection::Block(_) => panic!("non-must DNS should use resident DNS"),
        ResidentUdpSelection::Proxy(_) => panic!("non-must DNS should use resident DNS"),
        ResidentUdpSelection::Direct(_) => panic!("non-must DNS should use resident DNS"),
    }

    let must_dns = router
        .select_from_routing_result(dns_dst, route_result_must(3, 0, 1))
        .unwrap();
    match must_dns {
        ResidentUdpSelection::Proxy(selection) => {
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
            assert!(selection.force_proxy_packet);
        }
        ResidentUdpSelection::Block(_) => panic!("must DNS proxy route should select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("must DNS proxy route should select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("must DNS proxy route should select proxy")
        }
    }

    let non_dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let non_dns = router
        .select_from_routing_result(non_dns_dst, route_result(3, 0))
        .unwrap();
    match non_dns {
        ResidentUdpSelection::Proxy(selection) => {
            assert!(!resident_udp_dns_fast_path_applies(non_dns_dst));
            assert!(!selection.force_proxy_packet);
        }
        ResidentUdpSelection::Block(_) => panic!("non-DNS proxy route should select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("non-DNS proxy route should select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("non-DNS proxy route should select proxy")
        }
    }
}

#[test]
fn udp_dns_fast_path_route_event_keeps_proxy_fields_without_packet_session() {
    let peer = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53100);
    let original_dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53);
    let proxy = test_udp_proxy_with_group("sg", 0x1234);
    let route = ResidentUdpRouteSelection {
        initial_outbound: 2,
        final_outbound: 3,
        final_mark: proxy.mark,
        userspace_route_executed: false,
        userspace_route_must: false,
    };

    let event = udp_route_chosen_event_without_packet_session(
        peer,
        original_dst,
        &route,
        &proxy,
        "",
        0,
        UDP_ROUTE_REASON_DNS_FAST_PATH,
    );

    assert_eq!(event["event"], UDP_ROUTE_CHOSEN_EVENT);
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_PROXY);
    assert_eq!(event["network"], resident_udp_network_name(original_dst));
    assert_eq!(event["proxy_group"], proxy.group_name);
    assert_eq!(event["group_policy"], proxy.group_policy);
    assert_eq!(event["node_tag"], proxy.node_tag);
    assert_eq!(event["task_queued"], false);
    assert_eq!(event["reason"], UDP_ROUTE_REASON_DNS_FAST_PATH);
    assert!(event.get("packetSession").is_none());
}

#[test]
fn udp_router_keeps_must_dns_proxy_route_for_reusable_session_lanes() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let block = router
        .select_from_routing_result(dns_dst, route_result_must(OUTBOUND_BLOCK, 0, 1))
        .unwrap();
    match block {
        ResidentUdpSelection::Block(route) => {
            assert_eq!(route.initial_outbound, OUTBOUND_BLOCK);
            assert_eq!(route.final_outbound, OUTBOUND_BLOCK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("must block DNS must not use resident DNS"),
        ResidentUdpSelection::Direct(_) => panic!("must block DNS must not use resident DNS"),
        ResidentUdpSelection::ResidentDns => {
            panic!("must block DNS must not use resident DNS")
        }
    }

    let proxy = router
        .select_from_routing_result(dns_dst, route_result_must(3, 0, 1))
        .unwrap();
    match proxy {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert!(selection.force_proxy_packet);
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
        }
        ResidentUdpSelection::Block(_) => panic!("user outbound DNS must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("user outbound DNS must select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("user outbound DNS must select proxy")
        }
    }
}

#[test]
fn udp_route_chosen_event_exposes_route_and_session_fields() {
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let proxy = test_udp_proxy_with_group("sg", 0x1234);
    let route = ResidentUdpRouteSelection {
        initial_outbound: 2,
        final_outbound: 3,
        final_mark: proxy.mark,
        userspace_route_executed: true,
        userspace_route_must: true,
    };

    let event = udp_route_chosen_event(
        peer,
        original_dst,
        &route,
        Some(&proxy),
        None,
        "video.example.com",
        46,
        true,
        "queued packet for resident UDP session",
    );

    assert_eq!(event["event"], "udp_route_chosen");
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_PROXY);
    assert_eq!(event["peer"], peer.to_string());
    assert_eq!(event["original_dst"], original_dst.to_string());
    assert_eq!(event["direct_target"], original_dst.to_string());
    assert_eq!(event["initial_outbound"], 2);
    assert_eq!(event["final_outbound"], 3);
    assert_eq!(event["final_mark"], proxy.mark);
    assert_eq!(event["userspace_route_executed"], true);
    assert_eq!(event["userspace_route_must"], true);
    assert_eq!(event["sniffed_domain"], "video.example.com");
    assert_eq!(event["network"], resident_udp_network_name(original_dst));
    assert_eq!(event["outbound"], proxy.group_name);
    assert_eq!(event["proxy_group"], proxy.group_name);
    assert_eq!(event["group_policy"], proxy.group_policy);
    assert_eq!(event["node_tag"], proxy.node_tag);
    assert_eq!(event["handler"], resident_udp_proxy_handler_name(&proxy));
    assert_eq!(event["task_queued"], true);
    assert_eq!(event["reason"], UDP_ROUTE_REASON_QUEUED);
    assert_eq!(event["dscp"], 46);
    assert_eq!(
        event["packetSession"]["manager"],
        "resident-udp-session-manager"
    );
    assert_eq!(event["packetSession"]["outbound"], proxy.group_name);
    assert_eq!(
        event["packetSession"]["packetSemantics"],
        UdpPacketSemantics::UdpAssociate.as_str()
    );

    let block = ResidentUdpRouteSelection {
        initial_outbound: OUTBOUND_BLOCK,
        final_outbound: OUTBOUND_BLOCK,
        final_mark: 0,
        userspace_route_executed: false,
        userspace_route_must: false,
    };
    let event = udp_route_chosen_event(
        peer,
        original_dst,
        &block,
        None,
        None,
        "",
        0,
        false,
        UDP_ROUTE_REASON_BLOCK,
    );
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_BLOCK);
    assert_eq!(event["outbound"], UDP_ROUTE_KIND_BLOCK);
    assert_eq!(event["task_queued"], false);
    assert!(event.get("packetSession").is_none());

    let v6_peer = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53100);
    let v6_original_dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    let event = udp_route_chosen_event(
        v6_peer,
        v6_original_dst,
        &route,
        Some(&proxy),
        None,
        "video.example.com",
        46,
        true,
        UDP_ROUTE_REASON_QUEUED,
    );
    assert_eq!(event["network"], resident_udp_network_name(v6_original_dst));
    assert_ne!(event["network"], resident_udp_network_name(original_dst));
}
