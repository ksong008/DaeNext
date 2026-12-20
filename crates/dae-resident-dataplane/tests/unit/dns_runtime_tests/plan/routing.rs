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
