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
