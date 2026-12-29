use super::*;
#[test]
pub(super) fn resident_dataplane_plan_selects_vless_group_node() {
    let source = vless_vision_fixture_url("");
    let config_source = r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        }
        node {
        vless_live: '__SOURCE__'
        }
        group {
        proxy {
            filter: name(vless_live)
            policy: fixed(0)
        }
        }
        routing {
        pname(dae) -> must_direct
        l4proto(tcp) && dport(443) -> proxy
        fallback: direct
        }
        "#
    .replace("__SOURCE__", &source);
    let config = parse_config(&config_source);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let proxy = plan.default_proxy_snapshot().unwrap();
    assert!(plan.enabled);
    assert_eq!(plan.proxies.len(), 1);
    assert_eq!(proxy.group_name, "proxy");
    assert_eq!(proxy.node_tag, "vless_live");
    assert_eq!(proxy.server_host, fixture_host(FixtureEndpoint::Primary));
    assert_eq!(proxy.server_port, fixture_authority_port());
    assert_eq!(proxy.server_name, fixture_host(FixtureEndpoint::Authority));
    assert_eq!(proxy.flow, "xtls-rprx-vision");
    assert_eq!(proxy.alpn, ["h2", "http/1.1"]);
    assert_eq!(proxy.mark, 1234);
}

#[test]
pub(super) fn group_node_selection_keeps_fixed_policy_order() {
    let node_a = socks5_endpoint_fixture_url(FixtureEndpoint::Primary);
    let node_b = socks5_endpoint_fixture_url(FixtureEndpoint::Secondary);
    let config_text = r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: '__NODE_A__'
        node_b: '__NODE_B__'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: fixed(1)
        }
        }
        routing {
        l4proto(tcp) -> proxy
        fallback: direct
        }
        "#
    .replace("__NODE_A__", &node_a)
    .replace("__NODE_B__", &node_b);
    let config = parse_config(&config_text);
    let links = tagged_node_links(&config);
    let selected = select_group_nodes(&config.group[0], &links).unwrap();
    match selected {
        GroupNodeSelection::Selected(nodes) => {
            assert_eq!(nodes.len(), 2);
            assert_eq!(nodes[0].tag, "node_a");
            assert_eq!(nodes[0].link, node_a);
            assert_eq!(nodes[1].tag, "node_b");
            assert_eq!(nodes[1].link, node_b);
        }
        GroupNodeSelection::NoCandidate { .. } => panic!("expected selected node"),
    }
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let proxy = plan.default_proxy_snapshot().unwrap();
    assert_eq!(proxy.node_tag, "node_b");
    assert_eq!(plan.default_proxy_group().unwrap().candidate_count(), 2);
}

#[test]
pub(super) fn group_node_selection_supports_generic_name_filters() {
    let node_a = socks5_endpoint_fixture_url(FixtureEndpoint::Primary);
    let node_b = socks5_endpoint_fixture_url(FixtureEndpoint::Secondary);
    let node_c = socks5_endpoint_fixture_url(FixtureEndpoint::Tertiary);
    let config_text = r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: '__NODE_A__'
        node_b: '__NODE_B__'
        node_c: '__NODE_C__'
        }
        group {
        proxy {
            filter: name(regex: "^node_[ab]$") && !name(node_b)
            policy: random
        }
        }
        routing {
        l4proto(tcp) -> proxy
        fallback: direct
        }
        "#
    .replace("__NODE_A__", &node_a)
    .replace("__NODE_B__", &node_b)
    .replace("__NODE_C__", &node_c);
    let config = parse_config(&config_text);
    let links = tagged_node_links(&config);
    let selected = select_group_nodes(&config.group[0], &links).unwrap();
    match selected {
        GroupNodeSelection::Selected(nodes) => {
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].tag, "node_a");
        }
        GroupNodeSelection::NoCandidate { .. } => panic!("expected selected node"),
    }
}

#[test]
pub(super) fn resident_dataplane_plan_keeps_non_fixed_group_candidates() {
    let node_a = socks5_endpoint_fixture_url(FixtureEndpoint::Primary);
    let node_b = socks5_endpoint_fixture_url(FixtureEndpoint::Secondary);
    let config_text = r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        }
        node {
        node_a: '__NODE_A__'
        node_b: '__NODE_B__'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: random
        }
        }
        routing {
        l4proto(tcp) -> proxy
        fallback: direct
        }
        "#
    .replace("__NODE_A__", &node_a)
    .replace("__NODE_B__", &node_b);
    let config = parse_config(&config_text);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    assert_eq!(group.group_policy, ResidentGroupPolicyPlan::Random);
    assert_eq!(group.candidate_count(), 2);
    assert_eq!(group.admitted_candidate_count(), 2);
    assert!(group.alive_state_wired());
    assert!(group.select_proxy_for_tcp().is_err());
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 1)
        .unwrap();
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");
}

#[test]
pub(super) fn resident_dataplane_plan_wires_min_policy_latency_state() {
    let node_a = socks5_endpoint_fixture_url(FixtureEndpoint::Primary);
    let node_b = socks5_endpoint_fixture_url(FixtureEndpoint::Secondary);
    let config_text = r#"
        global {
        lan_interface: daerust0
        allow_insecure: false
        so_mark_from_dae: 1234
        mptcp: false
        }
        node {
        node_a: '__NODE_A__'
        node_b: '__NODE_B__'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: min_moving_avg
        }
        }
        routing {
        l4proto(tcp) -> proxy
        fallback: direct
        }
        "#
    .replace("__NODE_A__", &node_a)
    .replace("__NODE_B__", &node_b);
    let config = parse_config(&config_text);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    assert_eq!(
        group.group_policy,
        ResidentGroupPolicyPlan::MinMovingAverage
    );
    assert_eq!(group.candidate_count(), 2);
    assert_eq!(group.admitted_candidate_count(), 2);
    assert!(group.alive_state_wired());
    assert!(group.latency_state_wired());
    assert!(group.select_proxy_for_tcp().is_err());
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(30), 1)
        .unwrap();
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_a");
}

#[test]
fn ecs_only_groups_select_independently_and_verify_materialized_ids() {
    use config::ecs::Mode;
    use resolver::ResidentDnsProxySelector;
    let raw = r#"
global {
 lan_interface: daerust0
}
node {
 __daed_node_42: '__NODE_A__'
 second: '__NODE_B__'
}
group {
 proxy {
  filter: name(second)
  policy: fixed(0)
 }
 media {
  filter: name(__daed_node_42)
  policy: fixed(0)
 }
 pool {
  filter: name(second,__daed_node_42)
  policy: random
 }
}
routing {
 fallback: proxy
}
dns {
 bootstrap: '192.0.2.1:53'
 upstream {
  shared: '__DOH__'
 }
 ecs {
  enabled: 'true'
  proxy_probe: '__ECHO__'
  default: 'proxy_group:pool'
 }
 routing {
  request {
   qtype(aaaa) -> route(shared, ecs:'node:42')
   fallback: route(shared, ecs:'proxy_group:media')
  }
 }
}
"#
    .replace(
        "__NODE_A__",
        &socks5_endpoint_fixture_url(FixtureEndpoint::Primary),
    )
    .replace(
        "__NODE_B__",
        &socks5_endpoint_fixture_url(FixtureEndpoint::Secondary),
    );
    let raw = raw
        .replace(
            "__DOH__",
            &tcp_check_fixture_url(
                HttpScheme::Https,
                FixtureEndpoint::Authority,
                "/dns-query",
                None,
            ),
        )
        .replace(
            "__ECHO__",
            &tcp_check_fixture_url(HttpScheme::Https, FixtureEndpoint::Tertiary, "/ip", None),
        );
    let cfg = parse_config(&raw);
    let plan = build_resident_dataplane_plan(&cfg).unwrap();
    assert_eq!(plan.default_proxy_snapshot().unwrap().node_tag, "second");
    let selector = ResidentDnsProxyGroupSelector::shared(share_resident_proxy_groups(plan.proxies));
    plan.dns.validate_ecs_targets(selector.as_ref()).unwrap();
    for target in [Mode::ProxyGroup("media".into()), Mode::Node("42".into())] {
        assert_eq!(
            selector
                .ecs_binding(&target, NetworkType::TCP4)
                .unwrap()
                .plan()
                .node_tag,
            "__daed_node_42"
        );
    }
    assert!(
        selector
            .ecs_binding(&Mode::ProxyGroup("pool".into()), NetworkType::TCP4)
            .is_none()
    );
    assert!(selector.validate_ecs(&Mode::Node("17".into())).is_err());
}
