use super::manual_probe::{latency_snapshot_group_latency_ms, latency_snapshot_group_network_type};
use super::*;

#[test]
fn resident_data_runtime_keeps_the_production_stack_safety_floor() {
    assert_eq!(
        resident_data_runtime_worker_stack_bytes(512 * 1024),
        RESIDENT_DATA_RUNTIME_WORKER_STACK_BYTES_MIN
    );
    assert_eq!(
        resident_data_runtime_worker_stack_bytes(4 * 1024 * 1024),
        4 * 1024 * 1024
    );
}

#[test]
fn manual_probe_index_builds_requested_links_lazily_by_execution_identity() {
    let config = Arc::new(group_fixture::parse_test_config(
        r#"
            global {
                lan_interface: daerust0
            }
            routing {
                fallback: direct
            }
            "#,
    ));
    let index = ResidentManualProbeIndex::lazy(config, 7);
    assert_eq!(index.cached_plan_count(), 0);
    let first = "socks5://127.0.0.1:1080#first".to_owned();
    let renamed = "socks5://127.0.0.1:1080#renamed".to_owned();
    assert!(index.plans_for_links(std::slice::from_ref(&first))[&first].is_ok());
    assert_eq!(index.cached_plan_count(), 1);
    assert!(index.plans_for_links(std::slice::from_ref(&renamed))[&renamed].is_ok());
    assert_eq!(index.cached_plan_count(), 1);
}

#[test]
fn resident_runtime_lifecycle_owner_reports_shutdown_evidence() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    metrics.tcp_opened();
    metrics.udp_opened();
    let udp_sessions_active = Arc::new(AtomicUsize::new(1));
    let config = Config {
        global: dae_config::Global::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: dae_config::Routing::default(),
        dns: dae_config::Dns::default(),
    };
    let mut owner = ResidentRuntimeOwner::new(
        PathBuf::from("/tmp/resident-runtime-owner-test.jsonl"),
        Arc::new(Mutex::new(())),
        9,
        metrics,
        Arc::clone(&udp_sessions_active),
        ResidentRuntimeResourceConfig::from_config(&config),
        ResidentUdpPayloadAdmission::new(9, 1024),
    )
    .unwrap();
    owner.spawn_thread("test-worker", "runtime-lifecycle-test", || {});
    let registry = owner.task_registry_value();
    assert_eq!(registry["owner"], "resident-runtime-owner");
    assert_eq!(registry["runtimeHandle"]["owner"], "resident-runtime-owner");
    assert_eq!(registry["runtimeHandle"]["scope"], "manual-latency-probes");
    assert_eq!(registry["runtimeHandle"]["persistent"], false);
    assert!(registry["tuicOwners"].is_null());
    assert!(
        registry["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["name"] != "tuic-owner-registry")
    );

    let evidence = owner.shutdown();
    assert_eq!(evidence["owner"], "resident-runtime-owner");
    assert_eq!(evidence["reloadGeneration"], 9);
    assert_eq!(evidence["task_count_started"], 1);
    assert_eq!(evidence["task_count_joined"], 1);
    assert_eq!(evidence["task_count_timed_out"], 0);
    assert_eq!(evidence["task_count_aborted"], 0);
    assert_eq!(evidence["active_tcp_connections_at_shutdown"], 1);
    assert_eq!(evidence["active_udp_sessions_at_shutdown"], 1);
    assert_eq!(evidence["udp_sessions_active_at_shutdown"], 1);
    assert_eq!(evidence["runtime_handle_owner"], "resident-runtime-owner");
    assert_eq!(evidence["manual_probe_runtime_persistent"], false);
    assert_eq!(evidence["manual_probe_runtime_stopped"], true);
}

#[test]
fn latency_snapshot_group_latency_ignores_failed_placeholder_latency() {
    let snapshot = json!({
        "latencyMs": 10000,
        "alive": false,
        "message": "TLS handshake failed unexpected EOF",
    });
    assert_eq!(latency_snapshot_group_latency_ms(&snapshot), None);
}

#[test]
fn latency_snapshot_group_latency_keeps_alive_latency() {
    let snapshot = json!({
        "latencyMs": 37,
        "alive": true,
        "message": null,
    });
    assert_eq!(latency_snapshot_group_latency_ms(&snapshot), Some(37));
}

#[test]
fn latency_snapshot_group_network_type_reads_snapshot_value() {
    let snapshot = json!({
        "networkType": NetworkType::TCP6.string_without_dns(),
    });
    assert_eq!(
        latency_snapshot_group_network_type(&snapshot),
        Some(NetworkType::TCP6)
    );
}

#[test]
fn latency_snapshot_without_family_does_not_default_to_tcp4() {
    let snapshot = json!({});
    assert_eq!(latency_snapshot_group_network_type(&snapshot), None);
}

fn manual_probe_group(
    config: &Config,
) -> (Arc<plan::ResidentProxyGroupPlan>, ResidentManualProbeHandle) {
    let plan = build_resident_dataplane_plan(config).unwrap();
    let group = Arc::new(plan.default_proxy_group().unwrap().clone());
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(40), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(90), 2)
        .unwrap();
    let handle = ResidentManualProbeHandle {
        groups: vec![Arc::clone(&group)].into(),
        manual_probe_index: Arc::new(ResidentManualProbeIndex::new(
            plan::build_resident_manual_probe_plans(config),
        )),
        reload_generation: 7,
        resource_config: ResidentRuntimeResourceConfig::from_config(config),
        hysteria2_owner_registry: None,
        tuic_owner_registry: None,
        juicity_owner_registry: None,
        anytls_owner_registry: None,
    };
    (group, handle)
}

#[test]
fn manual_latency_snapshots_update_groups_only_when_explicitly_applied() {
    let config = group_fixture::loopback_pair("min");
    let (group, handle) = manual_probe_group(&config);
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_a");

    let node_b_hash = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .link_hash
        .clone();
    let snapshots = [json!({
        "linkHash": node_b_hash.as_str(),
        "latencyMs": 20,
        "alive": true,
        "checkedAtUnix": 3,
        "networkType": NetworkType::TCP4.string_without_dns(),
    })];

    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_a");
    handle.apply_latency_probe_snapshots_to_groups(&snapshots);
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");
}

#[test]
fn manual_family_results_update_exact_dimensions_and_reject_stale_generation() {
    let config = group_fixture::proxy_group("min", "192.0.2.1", Some("192.0.2.2"));
    let (group, handle) = manual_probe_group(&config);
    let candidate = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .clone();
    let snapshot = json!({
        "linkHash": candidate.link_hash.as_str(),
        "reloadGeneration": 7,
        "checkedAtUnix": 3,
        "familyResults": [
            {
                "networkType": "tcp4",
                "networkDimension": "tcp4",
                "healthState": "alive",
                "alive": true,
                "latencyMs": 20,
            },
            {
                "networkType": "tcp6",
                "networkDimension": "tcp6",
                "healthState": "unavailable",
                "alive": false,
                "latencyMs": null,
            }
        ],
    });
    handle.apply_latency_probe_snapshots_to_groups(std::slice::from_ref(&snapshot));
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");
    let tcp6 = group
        .health_state_snapshots()
        .into_iter()
        .find(|state| state.node_tag == "node_b" && state.network_type == NetworkType::TCP6)
        .unwrap();
    assert_eq!(tcp6.health_state, dae_outbound::HealthState::Unavailable);
    assert_eq!(tcp6.latency_ms, None);

    let mut stale = snapshot;
    stale["reloadGeneration"] = json!(6);
    stale["familyResults"][0]["latencyMs"] = json!(1);
    handle.apply_latency_probe_snapshots_to_groups(std::slice::from_ref(&stale));
    let tcp4 = group
        .health_state_snapshots()
        .into_iter()
        .find(|state| state.node_tag == "node_b" && state.network_type == NetworkType::TCP4)
        .unwrap();
    assert_eq!(tcp4.latency_ms, Some(20));
}
