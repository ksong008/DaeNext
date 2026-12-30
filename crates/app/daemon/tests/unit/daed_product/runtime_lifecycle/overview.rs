use super::*;

#[test]
pub(crate) fn runtime_interface_recovery_ignores_fake_runtime() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.runtime = Some(ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at: "2026-06-23T01:00:00.000Z".to_owned(),
            tproxy_port: 12345,
        }));
    }

    assert!(resident_interface_recovery_request(manager.inner()).is_none());
}

#[test]
pub(crate) fn runtime_started_at_survives_reload_but_resets_for_new_start() {
    let initial_started_at = "2026-06-15T01:00:00.000Z".to_owned();
    let reload_transition_at = "2026-06-15T02:00:00.000Z".to_owned();
    let restart_transition_at = "2026-06-15T03:00:00.000Z".to_owned();

    assert_eq!(
        runtime_started_at_after_success(
            true,
            Some(initial_started_at.clone()),
            reload_transition_at
        ),
        initial_started_at
    );
    assert_eq!(
        runtime_started_at_after_success(false, None, restart_transition_at.clone()),
        restart_transition_at
    );
}

#[test]
pub(crate) fn startup_runtime_evidence_logs_report_interfaces_generically() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();
    set_metadata(&state, "runtime_log_level", "info").unwrap();
    let program_with_backend = "program_ingress";
    let interface_with_backend = "if_test0";
    let program_without_backend = "program_no_backend";
    let interface_without_backend = "if_missing0";
    let report = json!({
        "residentStartupEvidence": {
            "bpfLoader": {
                "objectSource": "rust-aya-loader",
                "defaultObjectSource": "rust-aya-loader",
                "kernelEbpfProgramRewrite": true
            },
            "loadedEbpf": {
                "programCount": 1,
                "mapCount": 2
            },
            "bindings": [{
                "programName": program_with_backend,
                "interface": interface_with_backend,
                "backend": "tcx",
                "role": "ingress",
                "direction": "ingress",
                "priority": 1,
                "handle": 2
            }, {
                "programName": program_without_backend,
                "interface": interface_without_backend,
                "role": "egress",
                "direction": "egress",
                "priority": 3,
                "handle": 4
            }],
            "routingMatchSets": [{
                "interface": "if_test0",
                "len": 3,
                "maxEntries": 1024,
                "mapId": 4,
                "mapName": "routing_map"
            }]
        }
    });

    append_startup_runtime_evidence_logs_for_config(&dir, &state, &report).unwrap();

    let logs = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{logs}");
    assert_eq!(items[0]["fields"]["event"], "bpf_loaded");
    assert_eq!(items[0]["fields"]["binding_count"], "2");
    assert_eq!(items[0]["fields"]["object_source"], "rust-aya-loader");
    assert_eq!(items[0]["fields"]["kernel_ebpf_program_rewrite"], "true");
    set_metadata(&state, "runtime_log_level", "debug").unwrap();
    append_startup_runtime_evidence_logs_for_config(&dir, &state, &report).unwrap();
    let all = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    assert_eq!(items[1]["fields"]["event"], "bpf_memory_hint");
    assert_eq!(items[1]["level"], "debug");
    assert_eq!(items[2]["message"], json!("Loaded eBPF programs and maps"));
    assert_eq!(items[2]["fields"]["program_count"], json!("1"));
    assert_eq!(
        items[3]["message"],
        json!(format!(
            "Bind {program_with_backend} via Rust/Aya tcx on {interface_with_backend}"
        ))
    );
    assert_eq!(items[3]["fields"]["role"], json!("ingress"));
    assert_eq!(
        items[4]["message"],
        json!(format!(
            "Bind {program_without_backend} via Rust/Aya on {interface_without_backend}"
        ))
    );
    assert_eq!(items[4]["fields"]["role"], json!("egress"));
    assert_eq!(items[5]["message"], json!("Routing match set len: 3/1024"));
    assert_eq!(items[5]["fields"]["interface"], json!("if_test0"));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_overview_reports_process_metrics_and_stream_retry_delta() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let app = AppState {
        config_dir: dir.clone(),
        state,
        web_root: dir.clone(),
        api_only: true,
        control_socket: dir.join("control.sock"),
        shutdown: Arc::new(ProductShutdown::default()),
        runtime: Arc::new(ProductRuntimeManager::new()),
        runtime_sampler: None,
        latency_jobs: Arc::new(LatencyJobManager::default()),
        http_metrics: Arc::new(ProductHttpMetrics::default()),
        ui_runtime: product_ui_runtime(),
        auth_runtime: product_test_auth_runtime(),
        geodata_paths: Arc::new(geodata::ProductGeodataPaths::for_directory(dir.clone())),
        geodata_updates: Arc::new(geodata::ProductGeodataUpdateCoordinator::default()),
        geodata_status_cache: Arc::new(Mutex::new(GeodataStatusCache::default())),
        geodata_update_runtime: None,
        control_runtime: product_test_control_runtime(),
    };
    let request = HttpRequest {
        method: "GET".to_owned(),
        path: "/api/events/runtime".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let overview = runtime_overview_report(&app, &request);
    assert!(
        overview["rssBytes"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert!(
        overview["anonymousRssBytes"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert_eq!(overview["rssAnonBytes"], overview["anonymousRssBytes"]);
    assert!(overview["fileRssBytes"].as_str().is_some());
    assert_eq!(overview["rssFileBytes"], overview["fileRssBytes"]);
    assert!(overview["vmDataBytes"].as_str().is_some());
    if allocator_stats_snapshot().is_some() {
        assert!(
            overview["heapLiveBytes"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert_eq!(overview["heapMetricSource"], json!("allocator-stats"));
        assert_eq!(overview["allocatorStats"]["available"], json!(true));
        assert_eq!(overview["allocatorDerived"]["available"], json!(true));
        assert!(
            overview["allocatorDerived"]["bytes"]["residentMinusActive"]
                .as_str()
                .is_some()
        );
    } else {
        assert_eq!(overview["heapLiveBytes"], Value::Null);
        assert_eq!(overview["heapMetricSource"], json!("unavailable"));
        assert_eq!(overview["allocatorStats"]["available"], json!(false));
        assert_eq!(overview["allocatorDerived"]["available"], json!(false));
    }
    assert!(overview.get("heapAllocBytes").is_none());
    assert!(overview.get("heapAllocBytesSource").is_none());
    assert_eq!(
        overview["heapCompatBytesSource"],
        json!("compat-alias-rss-anon-not-live-heap")
    );
    assert_eq!(overview["allocatorProfile"], json!(allocator_profile()));
    assert!(overview["allocatorReclaim"]["total"].as_u64().is_some());
    assert_eq!(
        overview["allocatorIdleReclaim"]["policy"]["idleDetection"],
        json!("traffic-rate-plus-busy-leases-and-allocator-state")
    );
    assert_eq!(
        overview["allocatorIdleReclaim"]["policy"]["sessionCountGate"],
        json!(false)
    );
    assert!(overview["cgroupMemory"]["available"].as_bool().is_some());
    if overview["cgroupMemory"]["available"] == json!(true) {
        assert!(
            overview["cgroupMemory"]["currentBytes"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
    }
    assert_eq!(
        overview["resourcePools"]["udpEndpoint"]["defaultMaxEntries"],
        json!(DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES)
    );
    assert!(overview["goroutines"].as_u64().unwrap() > 0);
    assert!(overview["cpuUsagePercent"].as_f64().unwrap() >= 0.0);

    let mut telemetry_request = request.clone();
    telemetry_request
        .query
        .insert("view".to_owned(), vec!["telemetry".to_owned()]);
    let telemetry = runtime_overview_report(&app, &telemetry_request);
    assert_eq!(
        telemetry["runtime"]["running"],
        overview["runtime"]["running"]
    );
    assert!(telemetry["samples"].is_array());
    let pool = &overview["relayBufferPool"];
    assert!(pool["idleBytes"].is_u64());
    assert!(pool["trimmedBytes"].is_u64());
    assert!((0.0..=1.0).contains(&pool["reuseRatio"].as_f64().unwrap()));
    for field in [
        "runtimeRevision",
        "totalResourceLedger",
        "productUi",
        "relayBufferPool",
    ] {
        assert!(overview.get(field).is_some());
        assert!(telemetry.get(field).is_none());
    }

    let delta = runtime_overview_delta_report(&app);
    // Unavailable data must clear any prior DNS values on the client.
    assert_eq!(telemetry.get("dnsCache"), Some(&Value::Null));
    assert_eq!(delta.get("dnsCache"), Some(&Value::Null));
    assert!(delta["uploadRate"].as_str().is_some());
    assert!(delta["rssBytes"].as_str().is_some());
    if allocator_stats_snapshot().is_some() {
        assert!(delta["heapLiveBytes"].as_str().is_some());
    } else {
        assert_eq!(delta["heapLiveBytes"], Value::Null);
    }
    assert!(delta.get("heapAllocBytes").is_none());
    assert!(delta["goroutines"].as_u64().is_some());
    assert!(delta.get("allocatorStats").is_none());
    assert!(delta.get("allocatorDerived").is_none());
    assert!(delta.get("allocatorReclaim").is_none());
    assert!(delta.get("allocatorIdleReclaim").is_none());
    assert!(delta["cgroupMemory"]["available"].as_bool().is_some());
    assert_eq!(delta["samples"].as_array().map(Vec::len), Some(1));
    assert!(delta["sequence"].as_u64().is_some());
    assert!(delta.get("relayBufferPool").is_none());
    assert!(delta["reloadCount"].is_u64());
    assert!(delta.get("resourcePools").is_none());
    assert!(delta.get("runtime").is_none());

    let response = api_runtime_events(&app, &request);
    let body = String::from_utf8(response.body).unwrap();
    assert!(body.contains("retry: 3000"));
    assert!(body.contains("event: runtime.overview\n"));
    assert!(body.contains("event: runtime.group-selection\n"));
    assert!(body.contains("event: runtime.overview.delta\n"));
    assert!(body.contains("\"heapLiveBytes\""));
    assert!(!body.contains("\"heapAllocBytes\""));
    assert!(body.contains("\"anonymousRssBytes\""));
    assert!(body.contains("\"rssAnonBytes\""));
    assert!(body.contains("\"fileRssBytes\""));
    assert!(body.contains("\"rssFileBytes\""));
    assert!(body.contains("\"heapCompatBytes\""));
    assert!(body.contains("\"heapCompatBytesSource\""));
    assert!(body.contains("\"allocatorProfile\""));
    assert!(body.contains("\"cgroupMemory\""));
    assert!(body.contains("\"resourcePools\""));
    assert!(body.contains("\"goroutines\""));
    assert!(body.contains("\"cpuUsagePercent\""));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_reclaim_tracks_single_completed_reload_reason() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let before = allocator_reclaim_snapshot_json();
    let before_total = before["total"].as_u64().unwrap_or(0);
    let before_reload_completed = before["reasons"]["reload_completed"].as_u64().unwrap_or(0);
    let before_reload_failed = before["reasons"]["reload_failed_after_cleanup"]
        .as_u64()
        .unwrap_or(0);
    let before_geodata_update = before["reasons"]["geodata_update"].as_u64().unwrap_or(0);

    let reclaim = allocator_reclaim(AllocatorReclaimReason::ReloadCompleted);
    let failed_reclaim = allocator_reclaim(AllocatorReclaimReason::ReloadFailedAfterCleanup);
    let geodata_reclaim = allocator_reclaim(AllocatorReclaimReason::GeodataUpdate);
    let after = allocator_reclaim_snapshot_json();

    assert_eq!(reclaim["reason"], json!("reload_completed"));
    assert_eq!(
        failed_reclaim["reason"],
        json!("reload_failed_after_cleanup")
    );
    assert_eq!(geodata_reclaim["reason"], json!("geodata_update"));
    assert_eq!(reclaim["profile"], json!(allocator_profile()));
    #[cfg(feature = "allocator-jemalloc")]
    {
        assert_eq!(reclaim["status"], json!("pass"), "{reclaim}");
        assert_eq!(
            reclaim["detail"]["threadCacheFlush"]["status"],
            json!("pass"),
            "{reclaim}"
        );
        assert_eq!(
            reclaim["detail"]["arenaPurgeScope"],
            json!("all-initialized-arenas"),
            "{reclaim}"
        );
        assert!(
            reclaim["detail"]["arenasAttempted"].as_u64().unwrap_or(0) > 0,
            "{reclaim}"
        );
        assert_eq!(reclaim["detail"]["failures"], json!([]), "{reclaim}");
    }
    assert!(after["total"].as_u64().unwrap_or(0) > before_total);
    assert!(after["reasons"]["reload_completed"].as_u64().unwrap_or(0) > before_reload_completed);
    assert!(
        after["reasons"]["reload_failed_after_cleanup"]
            .as_u64()
            .unwrap_or(0)
            > before_reload_failed
    );
    assert!(after["reasons"]["geodata_update"].as_u64().unwrap_or(0) > before_geodata_update);
}
