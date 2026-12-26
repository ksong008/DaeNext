use super::*;

fn fixture(n: usize) -> Config {
    let sections=dae_config::parser::parse_config("global { lan_interface: daerust0 }\ngroup { proxy { policy: random } }\nrouting { fallback: proxy }").unwrap();
    let mut config = dae_config::schema::build_config(&sections).unwrap();
    config.node = (0..n)
        .map(|n| format!("n{n:04}:socks5://127.0.0.1:{}", 10000 + n))
        .collect();
    config
}

fn compare(config: &Config, old: &[Arc<ResidentProxyGroupPlan>], expected: usize) {
    let geodata = ResidentGeodataStore::new(Vec::<PathBuf>::new());
    let t = Instant::now();
    let incremental = prepare(config, &geodata, old);
    let elapsed = t.elapsed();
    let t = Instant::now();
    let full = prepare(config, &geodata, &[]);
    let rebuilt = t.elapsed();
    if let Err(err) = full {
        assert_eq!(incremental.err(), Some(err));
        assert_eq!(expected, usize::MAX);
        return;
    }
    let full = full.unwrap();
    let incremental = incremental.unwrap();
    assert_eq!(
        full.plan.default_outbound,
        incremental.plan.default_outbound
    );
    assert_eq!(full.protocol_owner_specs, incremental.protocol_owner_specs);
    let mut reused = 0;
    for (id, group) in &incremental.plan.proxies {
        let reference = &full.plan.proxies[id];
        assert!(!Arc::ptr_eq(&old[0].selector, &group.selector));
        assert_eq!(reference.candidates.len(), group.candidates.len());
        for (a, b) in group.candidates.iter().zip(&reference.candidates) {
            assert_eq!(a.match_index, b.match_index);
            assert_eq!(a.execution_identity, b.execution_identity);
            assert_eq!(a.link, b.link);
            assert_eq!(a.binding.plan().graph_id, b.binding.plan().graph_id);
            assert_eq!(a.binding.plan().server_port, b.binding.plan().server_port);
            if let Some(prev) = reuse_candidate(&old[0], &a.binding.plan().node_tag, &a.link) {
                assert!(!Arc::ptr_eq(
                    &a.data_udp_observation,
                    &prev.data_udp_observation
                ));
                reused += usize::from(Arc::ptr_eq(
                    prev.binding.shared_plan(),
                    a.binding.shared_plan(),
                ));
            }
        }
    }
    eprintln!(
        "reload reused={reused} incremental_us={} full_us={}",
        elapsed.as_micros(),
        rebuilt.as_micros()
    );
    assert_eq!(reused, expected);
}

#[test]
fn incremental_node_plans_preserve_selection_rejection_and_release() {
    let n = 2000;
    let base = fixture(n);
    let plan = build_resident_dataplane_plan(&base).unwrap();
    let old: Vec<_> = plan.proxies.into_values().map(Arc::new).collect();
    let weak = Arc::downgrade(old[0].candidates[0].binding.shared_plan());
    compare(&base, &old, n);
    let mut changed = base.clone();
    changed.node[0] = changed.node[0].replacen("n0000", "renamed", 1);
    compare(&changed, &old, n - 1);
    changed = base.clone();
    for node in &mut changed.node[..10] {
        *node = node.replace("127.0.0.1", "user:new@127.0.0.1");
    }
    compare(&changed, &old, n - 10);
    changed = base.clone();
    changed.node.remove(0);
    compare(&changed, &old, n - 1);
    for node in &mut changed.node {
        *node = node.replace("127.0.0.1", "127.0.0.2");
    }
    compare(&changed, &old, 0);
    changed.node[0] = "bad:unknown://invalid".to_owned();
    compare(&changed, &old, usize::MAX);
    compare(&base, &old, n);
    drop(old);
    assert!(weak.upgrade().is_none());
}

#[test]
fn removing_or_breaking_chain_parent_rebuilds_only_the_affected_node() {
    let mut config = fixture(2000);
    config.node[0] = "n0000:socks5://127.0.0.1:1080 -> socks5://127.0.0.1:10000".to_owned();
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let old: Vec<_> = plan.proxies.into_values().map(Arc::new).collect();
    compare(&config, &old, 2000);
    config.node[0] = "n0000:socks5://127.0.0.1:10000".to_owned();
    compare(&config, &old, 1999);
    config.node[0] = "n0000:unknown://invalid -> socks5://127.0.0.1:10000".to_owned();
    compare(&config, &old, usize::MAX);
}

fn routed_config(chain: &str, swap: bool) -> Config {
    let (matched, fallback) = if swap {
        ("plain", "via")
    } else {
        ("via", "plain")
    };
    let source = format!(
        r#"
        global {{ lan_interface: daerust0 }}
        node {{
            first: 'socks5://127.0.0.1:1080'
            second: '{chain}'
        }}
        group {{
            plain {{
                filter: name(first)
                policy: fixed(0)
            }}
            via {{
                filter: name(second)
                policy: fixed(0)
            }}
        }}
        routing {{
            domain(suffix: blocked.invalid) -> block
            domain(suffix: direct.invalid) -> direct
            domain(suffix: target.invalid) -> {matched}
            fallback: {fallback}
        }}
    "#
    );
    let sections = dae_config::parser::parse_config(&source).unwrap();
    dae_config::schema::build_config(&sections).unwrap()
}

#[test]
fn reload_matches_full_routing_and_selected_chain_across_rule_changes_and_rollback() {
    use dae_routing::Query;
    let geodata = ResidentGeodataStore::new(Vec::<PathBuf>::new());
    let chain = "socks5://127.0.0.1:11080 -> http://127.0.0.1:12080";
    let base = prepare(&routed_config(chain, false), &geodata, &[]).unwrap();
    let old: Vec<_> = base.plan.proxies.into_values().map(Arc::new).collect();
    for (link, swap, parent) in [
        (chain, false, Some(11080)),
        (chain, true, Some(11080)),
        (
            "socks5://127.0.0.1:11081 -> http://127.0.0.1:12080",
            false,
            Some(11081),
        ),
        ("socks5://127.0.0.1:12080", true, None),
        (chain, false, Some(11080)),
    ] {
        let config = routed_config(link, swap);
        let inc = prepare(&config, &geodata, &old).unwrap();
        let full = prepare(&config, &geodata, &[]).unwrap();
        let via = &inc.plan.proxies[&3];
        assert_eq!(
            Arc::ptr_eq(
                old[1].candidates[0].binding.shared_plan(),
                via.candidates[0].binding.shared_plan()
            ),
            link == chain
        );
        let probes = build_resident_manual_probe_plans(&config);
        let probe = probes[link].as_ref().unwrap();
        assert_eq!(
            probe
                .binding
                .plan()
                .chain_parent
                .as_ref()
                .map(|p| p.server_port),
            parent
        );
        assert_eq!(
            probe.execution_identity,
            via.probe_candidates()[0].execution_identity
        );
        for (domain, expected) in [
            ("x.target.invalid", if swap { 2 } else { 3 }),
            ("unknown.invalid", if swap { 3 } else { 2 }),
            ("direct.invalid", 0),
            ("blocked.invalid", 1),
        ] {
            for (ip, tcp, udp) in [
                ("192.0.2.9", NetworkType::TCP4, NetworkType::DATA_UDP4),
                ("2001:db8::9", NetworkType::TCP6, NetworkType::DATA_UDP6),
            ] {
                let dest = ip.parse().unwrap();
                for (request, network, is_tcp) in [
                    (Query::tcp(dest, 443, domain), tcp, true),
                    (Query::udp(dest, 443, domain), udp, false),
                ] {
                    let matched = inc.routing_matcher.match_query_detail(&request).unwrap();
                    assert_eq!(
                        matched,
                        full.routing_matcher.match_query_detail(&request).unwrap()
                    );
                    assert_eq!(matched.outbound.value(), expected);
                    if expected < 2 {
                        continue;
                    }
                    let select = |p: &ResidentPreparedDataplane| {
                        let group = &p.plan.proxies[&expected];
                        if is_tcp {
                            group.select_proxy_for_tcp_runtime(network, false)
                        } else {
                            group.select_proxy_for_udp_runtime(network, false)
                        }
                    };
                    let selected = select(&inc);
                    let reference = select(&full);
                    match (selected, reference) {
                        (Ok(a), Ok(b)) => {
                            assert_eq!(a.executable_graph_value(), b.executable_graph_value());
                            assert_eq!(a.server_port, if expected == 2 { 1080 } else { 12080 });
                            assert_eq!(
                                a.chain_parent.as_ref().map(|p| p.server_port),
                                if expected == 2 { None } else { parent }
                            );
                        }
                        (Err(a), Err(b)) if !is_tcp && expected == 3 && parent.is_some() => {
                            assert_eq!(a, b)
                        }
                        _ => panic!(
                            "different or unexpected selection for {ip} {domain} {network:?}"
                        ),
                    }
                }
            }
        }
    }
}
