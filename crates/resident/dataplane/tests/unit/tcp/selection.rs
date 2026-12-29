use super::*;

#[tokio::test]
async fn resident_tcp_selection_allows_builtin_direct_without_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::DomainPlusPlus);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "www.fixture.invalid",
            BpfRoutingResult {
                outbound: OUTBOUND_DIRECT,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection");
    };
    assert_eq!(selection.route.initial_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_mark, 0x1234);
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert!(selection.mptcp);
}

#[tokio::test]
async fn resident_tcp_selection_defaults_zero_mark_to_control_plane_mark() {
    let mut proxies = BTreeMap::new();
    proxies.insert(
        OutboundIndex::USER_DEFINED_MIN.value(),
        ResidentProxyGroupPlan::fixed_single_for_test(dummy_proxy_plan()),
    );
    let router = resident_tcp_router_for_test(
        proxies,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0,
        true,
    )
    .unwrap();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OUTBOUND_DIRECT,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection");
    };
    assert_eq!(
        selection.route.final_mark,
        super::super::super::plan::RESIDENT_CONTROL_PLANE_SO_MARK
    );
}

#[tokio::test]
async fn resident_tcp_selection_reroutes_control_plane_result_to_direct() {
    let router = tcp_router_for_test(
        fallback_matcher("direct", 0x77),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "www.reroute.test",
            BpfRoutingResult {
                outbound: OUTBOUND_CONTROL_PLANE_ROUTING,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection after userspace reroute");
    };
    assert_eq!(
        selection.route.initial_outbound,
        OUTBOUND_CONTROL_PLANE_ROUTING
    );
    assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_mark, 0x77);
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.userspace_route_executed);
}

#[tokio::test]
async fn resident_tcp_selection_returns_block_without_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::Ip);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OUTBOUND_BLOCK,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Block(selection) = selection else {
        panic!("expected block selection");
    };
    assert_eq!(selection.route.final_outbound, OUTBOUND_BLOCK);
    assert_eq!(selection.route.final_mark, 0x1234);
}

#[tokio::test]
async fn resident_tcp_selection_still_rejects_missing_user_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::Ip);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let err = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: 9,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err.contains("no Rust proxy plan is available"));
    assert!(err.contains("unsupported protocol"));
}

#[tokio::test]
async fn resident_tcp_selection_keeps_ip_target_when_domain_plus_plus_has_no_sniffed_domain() {
    let router = tcp_router_for_test(
        fallback_matcher("direct", 0x77),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(91, 108, 56, 177), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                mark: 0x55,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(
        selection.route.initial_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(
        selection.route.final_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert_eq!(selection.route.final_mark, 0x55);
}

#[tokio::test]
async fn resident_tcp_selection_domain_mode_requires_real_domain() {
    let router = tcp_router_for_test(fallback_matcher("direct", 0x77), TcpDialMode::Domain);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(91, 108, 56, 177), 443));
    let initial = BpfRoutingResult {
        outbound: OutboundIndex::USER_DEFINED_MIN.value(),
        mark: 0x55,
        ..BpfRoutingResult::default()
    };

    let selection = router
        .select_from_routing_result(peer, dst, "www.example.com", initial)
        .await
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);

    let selection = router
        .select_from_routing_result_with_domain_real(peer, dst, "www.example.com", initial, true)
        .await
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.route.dial_target, "www.example.com:443");
    assert!(!selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert_eq!(selection.route.final_mark, 0x55);
}

#[tokio::test]
async fn resident_tcp_selection_uses_destination_ip_family_for_proxy_group() {
    let sections = ::config::parser::parse_config(
        r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: 'socks5://127.0.0.1:1080'
        node_b: 'socks5://127.0.0.2:1080'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: min
        }
        }
        routing {
        fallback: proxy
        }
        "#,
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(20), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(200), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP6, Some(300), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP6, Some(50), 4)
        .unwrap();
    let router = resident_tcp_router_for_test(
        plan.proxies.clone(),
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0x1234,
        true,
    )
    .unwrap();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let v4_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let v6_dst = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20),
        443,
        0,
        0,
    ));

    let v4_selection = router
        .select_from_routing_result(
            peer,
            v4_dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Proxy(v4_selection) = v4_selection else {
        panic!("expected IPv4 proxy selection");
    };
    assert_eq!(v4_selection.proxy.node_tag, "node_a");

    let v6_selection = router
        .select_from_routing_result(
            peer,
            v6_dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Proxy(v6_selection) = v6_selection else {
        panic!("expected IPv6 proxy selection");
    };
    assert_eq!(v6_selection.proxy.node_tag, "node_b");
}

#[tokio::test]
async fn resident_tcp_router_and_runtime_summary_share_group_selector_state() {
    let sections = ::config::parser::parse_config(
        r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: 'socks5://127.0.0.1:1080'
        node_b: 'socks5://127.0.0.2:1080'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: min
        }
        }
        routing {
        fallback: proxy
        }
        "#,
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let default_outbound = plan.default_outbound.unwrap();
    let shared_groups = share_resident_proxy_groups(plan.proxies);
    let group = shared_groups.get(&default_outbound).unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(200), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 2)
        .unwrap();
    let router = resident_tcp_router_for_test_shared(
        Arc::clone(&shared_groups),
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0x1234,
        true,
    )
    .unwrap();
    let runtime_groups = shared_groups.values().cloned().collect::<Vec<_>>();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));

    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: default_outbound,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.proxy.node_tag, "node_b");
    let snapshot = super::super::super::resident_group_selector_snapshot_map(&runtime_groups);
    assert_eq!(snapshot["proxy"]["selectedNodeTag"], json!("node_b"));

    group
        .record_check_result("node_a", NetworkType::TCP4, Some(10), 3)
        .unwrap();
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: default_outbound,
                ..BpfRoutingResult::default()
            },
        )
        .await
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.proxy.node_tag, "node_a");
    let snapshot = super::super::super::resident_group_selector_snapshot_map(&runtime_groups);
    assert_eq!(snapshot["proxy"]["selectedNodeTag"], json!("node_a"));
}
