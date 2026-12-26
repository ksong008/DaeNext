use super::*;

fn test_config() -> Config {
    Config {
        global: Default::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: Default::default(),
        dns: Default::default(),
    }
}

#[test]
fn logical_changes_use_generation_swap() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.allow_insecure = true;
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::GenerationSwap
    );
}

#[test]
fn routing_and_bind_changes_require_kernel_rebind() {
    let active = test_config();
    let mut desired = active.clone();
    desired.dns.bind = "127.0.0.1:5353".to_owned();
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::KernelRebind
    );
}

#[test]
fn process_only_changes_are_deferred() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.resident_tcp_runtime_workers = Some(3);
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::ProcessRestart
    );
}

#[test]
fn network_wait_policy_is_reload_gate_owned_not_dataplane_owned() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.disable_waiting_network = true;
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::NoChange
    );
    assert!(process_owned_field_changes(&active, &desired).is_empty());
}

#[test]
fn pprof_port_is_reload_listener_owned_not_dataplane_owned() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.pprof_port = 6060;
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::NoChange
    );
    assert!(process_owned_field_changes(&active, &desired).is_empty());
}

#[test]
fn legacy_udp_endpoint_pool_size_is_a_reload_noop() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.udp_endpoint_pool_size += 1;
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::NoChange
    );
}

#[test]
fn logical_and_process_changes_publish_generation_and_defer_process_policy() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.allow_insecure = true;
    desired.global.resident_tcp_runtime_workers = Some(3);
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::GenerationSwap
    );
    assert_eq!(
        process_owned_field_changes(&active, &desired),
        vec!["resident_tcp_runtime_workers"]
    );
}

#[test]
fn log_policy_change_does_not_publish_a_dataplane_generation() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.log_level = "debug".to_owned();
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::NoChange
    );
}

#[test]
fn geodata_revision_only_rebinds_for_kernel_routing_that_uses_geo_assets() {
    let mut config = test_config();
    let active = RuntimeTransitionIdentity {
        routing_version: 1,
        geodata_input_version: 2,
    };
    let desired = RuntimeTransitionIdentity {
        geodata_input_version: 3,
        ..active
    };
    assert_eq!(
        classify_runtime_transition(&config, Some(active), &config, Some(desired)),
        RuntimeTransitionClass::GenerationSwap
    );
    let sections = dae_config::parser::parse_config(
        "routing { dip(geoip:private) -> direct\n fallback: direct }",
    )
    .unwrap();
    let dae_config::Item::RoutingRule(rule) = &sections[0].items[0] else {
        panic!("expected routing rule");
    };
    config.routing.rules.push(rule.clone());
    assert_eq!(
        classify_runtime_transition(&config, Some(active), &config, Some(desired)),
        RuntimeTransitionClass::KernelRebind
    );
}

#[test]
fn runtime_profile_changes_replace_kernel_maps_but_an_implicit_default_does_not() {
    let active = test_config();
    let mut desired = active.clone();
    assert_eq!(desired.global.resident_runtime_profile(), "auto");
    desired.global.resident_runtime_profile = Some("auto");
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::NoChange
    );
    for name in ["low-memory", "balanced", "high-performance"] {
        desired.global.resident_runtime_profile = Some(name);
        assert_eq!(
            classify_runtime_transition(&active, None, &desired, None),
            RuntimeTransitionClass::KernelRebind
        );
        assert!(process_owned_field_changes(&active, &desired).is_empty());
    }
}

#[test]
fn route_swap_requires_stable_outbound_ids_and_physical_bindings() {
    let sections=dae_config::parser::parse_config(
        "global {}\ngroup { left { policy: fixed(0) } right { policy: fixed(0) } }\nrouting { fallback: left }"
    ).unwrap();
    let active = dae_config::schema::build_config(&sections).unwrap();
    let mut desired = active.clone();
    assert!(routing_swap_compatible(&active, &desired));
    desired.group.swap(0, 1);
    assert!(!routing_swap_compatible(&active, &desired));
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::KernelRebind
    );
    desired.group.remove(0);
    assert!(!routing_swap_compatible(&active, &desired));
    desired = active.clone();
    desired.global.tproxy_port += 1;
    assert!(!routing_swap_compatible(&active, &desired));
}

#[test]
fn process_change_report_and_generation_decision_use_the_same_fields() {
    let active = test_config();
    let mut desired = active.clone();
    desired.global.resident_tcp_runtime_workers = Some(7);
    desired.global.allocator_idle_reclaim_enabled = Some(
        !active
            .global
            .allocator_idle_reclaim_enabled
            .unwrap_or_default(),
    );
    let fields = process_owned_field_changes(&active, &desired);
    assert_eq!(
        fields,
        [
            "resident_tcp_runtime_workers",
            "allocator_idle_reclaim_enabled"
        ]
    );
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::ProcessRestart
    );
    desired.node.push("new-node".into());
    assert_eq!(
        classify_runtime_transition(&active, None, &desired, None),
        RuntimeTransitionClass::GenerationSwap
    );
    assert_eq!(process_owned_field_changes(&active, &desired), fields);
}
