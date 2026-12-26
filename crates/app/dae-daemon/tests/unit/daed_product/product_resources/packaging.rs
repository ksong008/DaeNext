use super::*;

#[test]
pub(crate) fn service_contract_declares_daed_db_with_production_blocked() {
    let report = daed_service_contract("test");
    assert_eq!(
        report["primary_state_store"].as_str().unwrap(),
        PRIMARY_STATE_STORE
    );
    assert_eq!(
        report["legacy_import_state_store"].as_str().unwrap(),
        LEGACY_IMPORT_STATE_STORE
    );
    assert!(
        !report["rust_daed_writes_wing_db_by_default"]
            .as_bool()
            .unwrap()
    );
    assert!(
        !report["production_live_host_contract_ready"]
            .as_bool()
            .unwrap()
    );
    assert!(!report["runtime_state_ready"].as_bool().unwrap());
    assert!(
        !report["runtime_state_remaining_work"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
pub(crate) fn product_package_reports_runtime_memory_defaults() {
    let contract = daed_service_contract("test");
    let defaults = &contract["rust_product_runtime_defaults"];
    let cap = &defaults["allocator"]["systemAllocatorArenaCap"];
    assert_eq!(cap["env"], "MALLOC_ARENA_MAX");
    assert_eq!(cap["default"], "2");
    assert_eq!(
        cap["supported"],
        cfg!(all(target_os = "linux", target_env = "gnu"))
    );
    assert_eq!(
        defaults["allocator"]["profile"].as_str().unwrap(),
        allocator_profile()
    );
    assert!(
        defaults["allocator"]["jemallocPolicy"]["default"]
            .as_str()
            .unwrap()
            .contains("percpu_arena:disabled")
    );
    assert!(
        defaults["allocator"]["jemallocPolicy"]["default"]
            .as_str()
            .unwrap()
            .contains("dirty_decay_ms:5000")
    );
    assert!(
        defaults["allocator"]["jemallocPolicy"]["default"]
            .as_str()
            .unwrap()
            .contains("muzzy_decay_ms:5000")
    );
    assert!(
        defaults["allocator"]["jemallocPolicy"]["default"]
            .as_str()
            .unwrap()
            .contains("max_background_threads:1")
    );
    let automatic_arenas = defaults["allocator"]["jemallocPolicy"]["defaultAutomaticArenas"]
        .as_u64()
        .unwrap();
    assert!((1..=JEMALLOC_AUTOMATIC_ARENA_MAX as u64).contains(&automatic_arenas));
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["env"]
            .as_str()
            .unwrap(),
        JEMALLOC_RUNTIME_CONF_ENV
    );
    assert!(
        defaults["allocator"]["jemallocPolicy"]
            .get("compatibilityEnv")
            .is_none()
    );
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["runtimeOverride"],
        json!(cfg!(feature = "allocator-jemalloc"))
    );
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["serviceUnitSetsEnv"],
        json!(false)
    );
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["buildEnv"]
            .as_str()
            .unwrap(),
        JEMALLOC_BUILD_CONF_ENV
    );
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["buildFallbackSource"]
            .as_str()
            .unwrap(),
        JEMALLOC_BUILD_CONF_SOURCE
    );
    assert_eq!(
        defaults["allocator"]["jemallocPolicy"]["defaultSource"]
            .as_str()
            .unwrap(),
        JEMALLOC_RUNTIME_DEFAULT_SOURCE
    );
    let cargo_config = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.cargo/config.toml"),
    )
    .unwrap();
    assert!(cargo_config.contains(JEMALLOC_BUILD_CONF_ENV));
    assert!(cargo_config.contains(JEMALLOC_BUILD_FALLBACK));
    assert!(cargo_config.contains("force = false"));
    assert_eq!(
        defaults["allocator"]["reclaim"]["reloadCompleted"],
        json!(true)
    );
    assert_eq!(
        defaults["allocator"]["reclaim"]["hotPathPeriodicPurge"],
        json!(false)
    );
    assert_eq!(
        defaults["allocator"]["reclaim"]["idleMemoryPressure"]["idleDetection"],
        json!("traffic-rate-plus-busy-leases-and-allocator-state")
    );
    assert_eq!(
        defaults["allocator"]["reclaim"]["idleMemoryPressure"]["sessionCountGate"],
        json!(false)
    );
    assert_eq!(
        defaults["http"]["queue"]["env"].as_str().unwrap(),
        PRODUCT_HTTP_QUEUE_ENV
    );
    assert_eq!(
        defaults["http"]["profile"]["env"].as_str().unwrap(),
        PRODUCT_HTTP_PROFILE_ENV
    );
    assert_eq!(
        defaults["http"]["profile"]["default"].as_str().unwrap(),
        PRODUCT_HTTP_PROFILE_STANDARD
    );
    assert_eq!(
        defaults["http"]["profile"]["lowMemory"]["queueDefault"],
        json!(PRODUCT_HTTP_LOW_MEMORY_QUEUE_DEFAULT)
    );
    assert_eq!(
        defaults["http"]["auth"]["scope"],
        json!("AppState-owned bounded Argon2 worker runtime")
    );
    assert_eq!(defaults["http"]["auth"]["lowMemory"]["workers"], json!(1));
    assert_eq!(defaults["http"]["auth"]["perUsernameLimit"], json!(1));
    assert_eq!(
        defaults["residentDataplane"]["tcpFlow"]["stackBytes"]["env"]
            .as_str()
            .unwrap(),
        "RESIDENT_TCP_FLOW_STACK_BYTES"
    );
    assert_eq!(
        defaults["residentDataplane"]["runtimeProfile"]["default"],
        json!("auto")
    );
    assert_eq!(
        defaults["residentDataplane"]["tcpRuntime"]["profileSource"],
        json!("runtimeProfile")
    );
    assert_eq!(
        defaults["residentDataplane"]["tcpRuntime"]["workers"]["env"],
        json!("RESIDENT_TCP_RUNTIME_WORKERS")
    );
    assert_eq!(
        defaults["residentDataplane"]["tcpRuntime"]["connectionLimit"]["env"],
        json!("RESIDENT_TCP_CONNECTION_LIMIT")
    );
    assert_eq!(
        defaults["residentDataplane"]["udpSessions"]["queueDepth"]["default"],
        json!(128)
    );
    assert!(
        defaults["residentDataplane"]["healthCheck"]["scheduler"]["runtime"]
            ["maximumWorkerThreads"]
            .as_u64()
            .is_some()
    );
    assert!(
        defaults["residentDataplane"]["healthCheck"]["scheduler"]["resuscitationQueueDepth"]
            .as_u64()
            .is_some()
    );
    assert_eq!(
        defaults["residentDataplane"]["healthCheck"]["scheduler"]["selectorState"],
        json!("shared Arc<ResidentProxyGroupPlan>")
    );

    let manifest = product_package_context().package_manifest();
    assert_eq!(
        manifest["runtime"]["defaults"]["http"]["workerStackBytes"]["default"]
            .as_u64()
            .unwrap(),
        PRODUCT_HTTP_WORKER_STACK_BYTES_DEFAULT as u64
    );

    let unit = systemd_unit_text();
    assert!(unit.contains("Description=daed is a integration solution of dae, API and UI."));
    assert!(unit.contains("ExecStart=/usr/bin/daed run -c /etc/daed/"));
    assert!(unit.contains("ExecReload=/usr/bin/daed reload --timeout 60s"));
    assert!(!unit.contains("TimeoutReloadSec="));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("RestartSec=5s"));
    assert!(!unit.contains("Restart=on-abnormal"));
    assert!(!unit.contains("Environment="));
    assert!(!unit.contains("MALLOC_CONF"));
    assert!(!unit.contains("ALLOCATOR_IDLE_RECLAIM"));
    assert!(!unit.contains("RESIDENT_UDP_SESSION_QUEUE_DEPTH"));
    assert!(!unit.contains("ALLOCATOR_IDLE_RECLAIM_REQUIRE_UDP_IDLE"));
    assert!(!unit.contains("ALLOCATOR_IDLE_RECLAIM_REQUIRE_TCP_IDLE"));
    let entrypoint = docker_entrypoint_text();
    assert!(entrypoint.contains("${PRODUCT_LISTEN:-${DAED_LISTEN:-0.0.0.0:2023}}"));

    let defaults_text = defaults.to_string();
    assert!(!defaults_text.contains("\"legacyEnv\""));
    assert!(!defaults_text.contains("legacyPacketStackBytes"));
    assert!(!defaults_text.contains("RESIDENT_UDP_PACKET_STACK_BYTES"));
    assert!(!defaults_text.contains("DAE_"));
    assert!(!defaults_text.contains("DAED_"));
}

#[test]
pub(crate) fn product_http_low_memory_profile_only_changes_unconfigured_defaults() {
    let standard = ProductHttpWorkerConfig::from_config_with_profile(
        None,
        ProductHttpProfile::Standard,
        "test",
    );
    assert_eq!(standard.profile.name(), PRODUCT_HTTP_PROFILE_STANDARD);
    assert!(
        (PRODUCT_HTTP_WORKER_DEFAULT_MIN..=PRODUCT_HTTP_WORKER_DEFAULT_MAX)
            .contains(&standard.worker_count)
    );
    assert_eq!(standard.queue_capacity, PRODUCT_HTTP_QUEUE_DEFAULT);
    assert_eq!(
        standard.worker_stack_bytes,
        PRODUCT_HTTP_WORKER_STACK_BYTES_DEFAULT
    );
    assert_eq!(standard.worker_count_source, "default");

    let low_memory = ProductHttpWorkerConfig::from_config_with_profile(
        None,
        ProductHttpProfile::LowMemory,
        "test",
    );
    assert_eq!(low_memory.profile.name(), PRODUCT_HTTP_PROFILE_LOW_MEMORY);
    assert!(
        (PRODUCT_HTTP_LOW_MEMORY_WORKER_DEFAULT_MIN..=PRODUCT_HTTP_LOW_MEMORY_WORKER_DEFAULT_MAX)
            .contains(&low_memory.worker_count)
    );
    assert!(low_memory.worker_count <= standard.worker_count);
    assert_eq!(
        low_memory.queue_capacity,
        PRODUCT_HTTP_LOW_MEMORY_QUEUE_DEFAULT
    );
    assert_eq!(
        low_memory.worker_stack_bytes,
        PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT
    );
    assert_eq!(low_memory.worker_count_source, "default");

    let sections = parse_config(
        "global { http_workers:'9' http_queue:'512' http_worker_stack_bytes:'1048576' }\n\
         routing { fallback: direct }\n",
    )
    .unwrap();
    let config = build_config(&sections).unwrap();
    let configured = ProductHttpWorkerConfig::from_config_with_profile(
        Some(&config),
        ProductHttpProfile::LowMemory,
        "test",
    );
    assert_eq!(configured.worker_count, 9);
    assert_eq!(configured.queue_capacity, 512);
    assert_eq!(configured.worker_stack_bytes, 1_048_576);
    assert_eq!(configured.worker_count_source, "config");

    let env_configured = ProductHttpWorkerConfig::from_config_with_profile_and_env(
        Some(&config),
        ProductHttpProfile::LowMemory,
        "test",
        &|name| match name {
            PRODUCT_HTTP_WORKERS_ENV => Some("3".to_owned()),
            PRODUCT_HTTP_QUEUE_ENV => Some("64".to_owned()),
            PRODUCT_HTTP_WORKER_STACK_BYTES_ENV => Some("786432".to_owned()),
            _ => None,
        },
    );
    assert_eq!(env_configured.worker_count, 3);
    assert_eq!(env_configured.queue_capacity, 64);
    assert_eq!(env_configured.worker_stack_bytes, 786_432);
    assert_eq!(env_configured.worker_count_source, "env");
}
