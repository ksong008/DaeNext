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
        global: ::config::Global::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: ::config::Routing::default(),
        dns: ::config::Dns::default(),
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
