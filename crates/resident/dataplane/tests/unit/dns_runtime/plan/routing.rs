use super::*;

#[test]
fn dns_upstream_router_selects_proxy_group_for_upstream_domain() {
    let config = dns_upstream_routing_config(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy(mark: 7)
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
    );
    let (router, upstream, _) = dns_upstream_router_for_config(&config);
    let selection = select_single_test_dns_upstream_target(
        &config,
        router,
        &upstream,
        test_dns_upstream_target_v4(),
        L4Proto::Udp,
    );
    let ResidentDnsUpstreamSelection::Proxy { binding } = selection else {
        panic!("expected proxied DNS upstream selection");
    };
    assert_eq!(binding.plan().group_name, "proxy");
    assert_eq!(binding.plan().node_tag, "node_a");
    assert_eq!(binding.effective_socket_mark(), 7);
}

#[test]
fn dns_upstream_router_keeps_direct_fallback_direct() {
    let config = dns_upstream_routing_config(&format!(
        r#"
            domain(full: {TEST_UNMATCHED_DNS_HOST}) -> proxy
            fallback: direct
            "#
    ));
    let (router, upstream, _) = dns_upstream_router_for_config(&config);
    let selection = select_single_test_dns_upstream_target(
        &config,
        router,
        &upstream,
        test_dns_upstream_target_v4(),
        L4Proto::Tcp,
    );
    let ResidentDnsUpstreamSelection::Direct { mark } = selection else {
        panic!("expected direct DNS upstream selection");
    };
    assert_eq!(mark, 1234);
}

#[test]
fn dns_upstream_router_rejects_blocked_upstream_target() {
    let config = dns_upstream_routing_config(&format!(
        r#"
            domain(full: {TEST_UNMATCHED_DNS_HOST}) -> proxy
            fallback: block
            "#
    ));
    let (router, upstream, _) = dns_upstream_router_for_config(&config);
    let plan = test_dns_plan_with_router(&config, router);
    let err = transport::select_dns_upstream_targets(
        &plan,
        &upstream,
        vec![test_dns_upstream_target_v4()],
        L4Proto::Udp,
    )
    .unwrap_err();
    assert!(err.contains("routed to block"));
}

#[test]
fn dns_upstream_router_selects_tcp_upstream_with_tcp_health_state() {
    let config = dns_upstream_routing_config_with_group(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
        r#"
            filter: name(node_a, node_b)
            policy: min
            "#,
    );
    let (router, upstream, proxy_groups) = dns_upstream_router_for_config(&config);
    let group = proxy_groups.values().next().unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(200), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_TCP4, Some(1), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_TCP4, None, 4)
        .unwrap();

    let selection = select_single_test_dns_upstream_target(
        &config,
        router,
        &upstream,
        test_dns_upstream_target_v4(),
        L4Proto::Tcp,
    );
    let ResidentDnsUpstreamSelection::Proxy { binding } = selection else {
        panic!("expected proxied DNS upstream selection");
    };
    assert_eq!(binding.plan().node_tag, "node_b");
}

#[test]
fn dns_upstream_router_selects_udp_upstream_with_dns_udp_health_state() {
    let config = dns_upstream_routing_config_with_group(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
        r#"
            filter: name(node_a, node_b)
            policy: min
            "#,
    );
    let (router, upstream, proxy_groups) = dns_upstream_router_for_config(&config);
    let group = proxy_groups.values().next().unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(200), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(20), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_UDP4, Some(200), 4)
        .unwrap();

    let selection = select_single_test_dns_upstream_target(
        &config,
        router,
        &upstream,
        test_dns_upstream_target_v4(),
        L4Proto::Udp,
    );
    let ResidentDnsUpstreamSelection::Proxy { binding } = selection else {
        panic!("expected proxied DNS upstream selection");
    };
    assert_eq!(binding.plan().node_tag, "node_a");
}

#[test]
fn dns_upstream_candidates_select_lower_latency_tcp_path_for_tcp_udp() {
    let config = dns_upstream_routing_config_with_group(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
        r#"
            filter: name(node_a, node_b)
            policy: min
            "#,
    );
    let (router, upstream, proxy_groups) = dns_upstream_router_for_config(&config);
    let group = proxy_groups.values().next().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(200), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 2)
        .unwrap();

    let plan = ResidentDnsPlan::asis(config.global.so_mark_from_dae)
        .with_upstream_routing(Some(Arc::new(router)));
    let candidates = transport::dns_upstream_candidates_for_l4protos(
        &[test_dns_upstream_target_v4()],
        &[L4Proto::Udp, L4Proto::Tcp],
    );
    let (targets, failures) =
        transport::select_dns_upstream_candidates(&plan, &upstream, candidates).unwrap();

    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(targets[0].target, test_dns_upstream_target_v4());
    let ResidentDnsUpstreamSelection::Proxy { binding } = &targets[0].selection else {
        panic!("expected proxied DNS upstream target");
    };
    assert_eq!(binding.plan().node_tag, "node_b");
}

#[test]
fn dns_upstream_candidates_keep_multiple_resolved_targets_generic() {
    let config = dns_upstream_routing_config_with_group(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
        r#"
            filter: name(node_a, node_b)
            policy: min
            "#,
    );
    let (router, upstream, proxy_groups) = dns_upstream_router_for_config(&config);
    let group = proxy_groups.values().next().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(80), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP6, Some(10), 2)
        .unwrap();

    let plan = ResidentDnsPlan::asis(config.global.so_mark_from_dae)
        .with_upstream_routing(Some(Arc::new(router)));
    let candidates = transport::dns_upstream_candidates_for_l4protos(
        &[test_dns_upstream_target_v4(), test_dns_upstream_target_v6()],
        &[L4Proto::Udp, L4Proto::Tcp],
    );
    let (targets, failures) =
        transport::select_dns_upstream_candidates(&plan, &upstream, candidates).unwrap();

    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(targets.len(), 4);
    assert_eq!(targets[0].target, test_dns_upstream_target_v6());
    let ResidentDnsUpstreamSelection::Proxy { binding } = &targets[0].selection else {
        panic!("expected proxied DNS upstream target");
    };
    assert_eq!(binding.plan().node_tag, "node_b");
}

#[test]
fn dns_upstream_targets_prefer_configured_family_without_dropping_fallback() {
    let upstream = parse_dns_upstream(
        0,
        "family-preference",
        "udp://192.0.2.53",
        test_fallback_resolver(),
        0,
    )
    .unwrap();
    let v4 = test_dns_upstream_target_v4();
    let v6 = test_dns_upstream_target_v6();

    let mut plan = ResidentDnsPlan::asis(0);
    plan.ipversion_prefer = Some(DNS_QTYPE_A);
    let (targets, failures) =
        transport::select_dns_upstream_targets(&plan, &upstream, vec![v6, v4], L4Proto::Udp)
            .unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(
        targets
            .iter()
            .map(|target| target.target)
            .collect::<Vec<_>>(),
        vec![v4, v6]
    );

    plan.ipversion_prefer = Some(DNS_QTYPE_AAAA);
    let (targets, failures) =
        transport::select_dns_upstream_targets(&plan, &upstream, vec![v4, v6], L4Proto::Udp)
            .unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(
        targets
            .iter()
            .map(|target| target.target)
            .collect::<Vec<_>>(),
        vec![v6, v4]
    );

    plan.ipversion_prefer = None;
    let (targets, failures) =
        transport::select_dns_upstream_targets(&plan, &upstream, vec![v6, v4], L4Proto::Udp)
            .unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(
        targets
            .iter()
            .map(|target| target.target)
            .collect::<Vec<_>>(),
        vec![v6, v4]
    );
}

#[test]
fn literal_routes_isolate_protocol_target_host_and_generation() {
    let config = dns_upstream_routing_config(&format!(
        "domain(full: {TEST_DNS_UPSTREAM_HOST}) && l4proto(udp) && dport(53) -> direct(mark: 17)\n fallback: block"
    ));
    let (router, mut upstream, _) = dns_upstream_router_for_config(&config);
    let mut addr = test_dns_upstream_target_v4();
    addr.set_port(53);
    upstream.target.literal_addr = Some(addr);
    let select =
        |router: &ResidentDnsUpstreamRouter, upstream: &ResidentDnsUpstream, addr, proto| {
            router.select_candidate(upstream, addr, proto, NetworkType::DNS_UDP4)
        };
    for _ in 0..2 {
        assert!(matches!(
            select(&router, &upstream, addr, L4Proto::Udp)
                .unwrap()
                .selection,
            ResidentDnsUpstreamSelection::Direct { mark: 17 }
        ));
    }
    assert!(select(&router, &upstream, addr, L4Proto::Tcp).is_err());
    let (next, _, _) =
        dns_upstream_router_for_config(&dns_upstream_routing_config("fallback: block"));
    assert!(select(&next, &upstream, addr, L4Proto::Udp).is_err());
    let mut changed = addr;
    changed.set_port(5353);
    upstream.target.literal_addr = Some(changed);
    assert!(select(&router, &upstream, changed, L4Proto::Udp).is_err());
    upstream.target.literal_addr = Some(addr);
    upstream.target.host = TEST_UNMATCHED_DNS_HOST.to_owned();
    assert!(select(&router, &upstream, addr, L4Proto::Udp).is_err());
}

#[test]
fn literal_route_reselects_proxy_after_health_changes() {
    let config = dns_upstream_routing_config_with_group(
        "fallback: proxy(mark: 12)",
        "filter: name(node_a, node_b)\n policy: min",
    );
    let (router, mut upstream, groups) = dns_upstream_router_for_config(&config);
    let target = test_dns_upstream_target_v4();
    upstream.target.literal_addr = Some(target);
    let group = groups.values().next().unwrap();
    for (step, expected) in ["node_a", "node_b"].into_iter().enumerate() {
        for node in ["node_a", "node_b"] {
            group
                .record_check_result(
                    node,
                    NetworkType::DNS_UDP4,
                    (node == expected).then_some(50),
                    step as i64 + 1,
                )
                .unwrap();
        }
        let selected = router
            .select_candidate(&upstream, target, L4Proto::Udp, NetworkType::DNS_UDP4)
            .unwrap();
        let ResidentDnsUpstreamSelection::Proxy { binding } = selected.selection else {
            panic!("expected proxy")
        };
        assert_eq!(binding.plan().node_tag, expected);
        assert_eq!(binding.effective_socket_mark(), 12);
    }
}

#[test]
fn client_rules_disable_destination_reuse_and_hostname_routes_follow_each_ip() {
    let config = dns_upstream_routing_config("sip(192.0.2.9) -> block\nfallback: direct");
    let matcher =
        build_resident_userspace_routing_matcher_with_geodata(&config, &test_geodata()).unwrap();
    assert!(!matcher.matches_destination_only());
    let config = dns_upstream_routing_config("dip(192.0.2.9) -> block\nfallback: direct");
    let matcher =
        build_resident_userspace_routing_matcher_with_geodata(&config, &test_geodata()).unwrap();
    assert!(matcher.matches_destination_only());
    let (router, mut upstream, _) = dns_upstream_router_for_config(&config);
    upstream.target.literal_addr = None;
    for (addr, blocked) in [
        ("192.0.2.8:53", false),
        ("192.0.2.9:53", true),
        ("192.0.2.8:53", false),
    ] {
        let selected = router.select_candidate(
            &upstream,
            addr.parse().unwrap(),
            L4Proto::Udp,
            NetworkType::DNS_UDP4,
        );
        assert_eq!(selected.is_err(), blocked);
    }
}
