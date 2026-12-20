use super::*;
use dae_datapath::DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES;
#[test]
pub(crate) fn runtime_reload_dry_preview_writes_unified_reload_logs() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing {}', 1, 1);
        "#,
    )
    .unwrap();
    drop(conn);
    initialize_log_store(&dir, &state).unwrap();
    let app = AppState {
        config_dir: dir.clone(),
        state: state.clone(),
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
    set_metadata(&state, "runtime_log_level", "info").unwrap();
    let mut request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/runtime/reload".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"dry":true}"#.to_vec(),
    };

    for body in [r#"{"dry":"true"}"#, r#"{"dry":"#, "null"] {
        request.body = body.as_bytes().to_vec();
        assert_eq!(api_runtime_reload(&app, &request).status, 400);
        assert!(!app.runtime.is_running());
    }
    request.body = br#"{"dry":true}"#.to_vec();
    let response = api_runtime_reload(&app, &request);
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let logs = list_logs_value(&dir, &state, Some("all"), Some("[Reload]"), 500).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{logs}");
    assert_eq!(items[0]["message"], json!("[Reload] Preview finished"));
    assert_eq!(items[0]["fields"]["source"], json!("api"));
    assert_eq!(items[0]["fields"]["dry"], json!("true"));
    assert_eq!(items[0]["fields"]["applied"], json!("false"));
    assert!(items[0]["fields"]["elapsed"].as_str().is_some());

    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE dns SET dns = ?1, version = 2 WHERE id = 1",
        ["dns { routing { request { fallback: missing_upstream } } }"],
    )
    .unwrap();
    let response = api_runtime_reload(&app, &request);
    assert_eq!(response.status, 400);
    assert!(String::from_utf8_lossy(&response.body).contains("references unknown upstream"));
    let error = validate_product_config_path(&dir, true).unwrap_err();
    assert!(error.contains("references unknown upstream"), "{error}");
    assert!(running_runtime_state(&conn).unwrap().is_none());
    assert!(!app.runtime.is_running());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn authenticated_http_runtime_reload_releases_the_http_worker() {
    let dir = std::env::temp_dir().join(format!(
        "daed-product-runtime-reload-http-test-{}",
        fastrand::u64(..)
    ));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing {}', 1, 1);
        "#,
    )
    .unwrap();
    drop(conn);
    initialize_log_store(&dir, &state).unwrap();
    let token = create_user(&state, "admin", "abc12345").unwrap();
    let app = Arc::new(AppState {
        config_dir: dir.clone(),
        state: state.clone(),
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
    });
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let body = br#"{"dry":true}"#;
    write!(
        client,
        "POST /api/runtime/reload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    client.write_all(body).unwrap();
    client.flush().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    app.http_metrics.opened();

    let started = Instant::now();
    let result = handle_stream(
        server,
        Arc::clone(&app),
        Arc::clone(&app.http_metrics),
        None,
    )
    .unwrap();
    assert!(matches!(result, ProductHttpConnectionResult::Detached));
    assert!(started.elapsed() < Duration::from_secs(1));

    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\"dry\":true"), "{response}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while app.http_metrics.snapshot()["activeConnections"] != json!(0) && Instant::now() < deadline
    {
        thread::yield_now();
    }
    assert_eq!(app.http_metrics.snapshot()["activeConnections"], json!(0));
    app.control_runtime.shutdown().unwrap();
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn materialize_runtime_requires_explicit_selected_resources() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 0, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 0, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing {}', 0, 1);
        "#,
    )
    .unwrap();
    assert_eq!(selected_id(&conn, SectionKind::Config).unwrap(), None);
    drop(conn);

    let err = materialize_runtime(&state, None, true).unwrap_err();
    assert!(err.to_string().contains("no selected configs resource"));

    let conn = open_state_connection(&state).unwrap();
    conn.execute("UPDATE configs SET selected = 1 WHERE id = 1", [])
        .unwrap();
    drop(conn);
    let err = materialize_runtime(&state, None, true).unwrap_err();
    assert!(err.to_string().contains("no selected dns resource"));

    let conn = open_state_connection(&state).unwrap();
    conn.execute("UPDATE dns SET selected = 1 WHERE id = 1", [])
        .unwrap();
    drop(conn);
    let err = materialize_runtime(&state, None, true).unwrap_err();
    assert!(err.to_string().contains("no selected routings resource"));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn product_runtime_start_rejects_missing_lan_before_resident_start() {
    let sections = parse_config(
        r#"
global {
  log_level: info
}
routing {
  fallback: direct
}
"#,
    )
    .unwrap();
    let config = build_config(&sections).unwrap();
    let err = start_product_runtime_instance(&config, "test", &[]).unwrap_err();

    assert!(err.contains("rejected before current runtime swap"));
    assert!(err.contains("global.lan_interface"));
    assert!(err.contains("must specify"));
}

#[test]
pub(crate) fn resident_dataplane_admission_detail_prefers_structured_error() {
    let state = json!({
        "residentDataplane": {
            "enabled": true,
            "status": "fail",
            "error": "resident dataplane plan is enabled without a default proxy group plan"
        }
    });

    assert_eq!(
        resident_dataplane_admission_detail(&state),
        "resident dataplane plan is enabled without a default proxy group plan"
    );
}

#[test]
pub(crate) fn runtime_prepare_failure_preserves_active_runtime_without_cleanup_reclaim() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.runtime = Some(ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at: "2026-07-06T01:00:00.000Z".to_owned(),
            tproxy_port: 12345,
        }));
        inner.runtime_started_at = Some("2026-07-06T01:00:00.000Z".to_owned());
    }
    let sections = parse_config(
        r#"
global {
  log_level: info
}
routing {
  fallback: direct
}
"#,
    )
    .unwrap();
    let config = build_config(&sections).unwrap();
    let before = allocator_reclaim_snapshot_json()["reasons"]["reload_failed_after_cleanup"]
        .as_u64()
        .unwrap_or(0);

    let err = manager
        .reload_with_config_content(config, None, "test", &[])
        .unwrap_err();
    let after = allocator_reclaim_snapshot_json()["reasons"]["reload_failed_after_cleanup"]
        .as_u64()
        .unwrap_or(0);

    assert!(err.contains("global.lan_interface"), "{err}");
    assert_eq!(after, before);
    let summary = manager.summary();
    assert_eq!(summary["state"], json!("running"));
    assert_eq!(summary["cleanup"]["state"], json!("idle"));
}

#[test]
pub(crate) fn process_status_metrics_splits_rss_and_keeps_heap_compat_alias() {
    let status = "\
Name:\tdaed\n\
VmRSS:\t  200000 kB\n\
RssAnon:\t  150000 kB\n\
RssFile:\t  50000 kB\n\
VmData:\t  260000 kB\n\
Threads:\t38\n";
    let metrics = process_status_metrics_from_str(status);
    assert_eq!(metrics.rss_bytes, 200000 * 1024);
    assert_eq!(metrics.anonymous_rss_bytes, 150000 * 1024);
    assert_eq!(metrics.file_rss_bytes, 50000 * 1024);
    assert_eq!(metrics.vm_data_bytes, 260000 * 1024);
    assert_eq!(metrics.heap_alloc_bytes_compat(), 150000 * 1024);
    assert_eq!(metrics.thread_count, 38);

    let fallback = process_status_metrics_from_str("VmData:\t42 kB\n");
    assert_eq!(fallback.anonymous_rss_bytes, 42 * 1024);
    assert_eq!(fallback.vm_data_bytes, 42 * 1024);
    assert_eq!(fallback.heap_alloc_bytes_compat(), 42 * 1024);
}

#[test]
pub(crate) fn runtime_process_stop_preserves_persisted_running_state() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
            "INSERT INTO systems(running, running_config_version, running_dns_version, running_routing_version, running_group_version_sum, running_group_ids)
             VALUES(1, 0, 0, 0, 0, '')",
            [],
        )
        .unwrap();
    set_metadata(&state, "runtime_running", "true").unwrap();

    mark_runtime_process_stopped(&state).unwrap();

    assert!(should_restore_runtime_on_start(&state).unwrap());
    assert_eq!(
        get_metadata(&state, "runtime_running").unwrap().as_deref(),
        Some("false")
    );
    mark_system_stopped(&state).unwrap();
    assert!(!should_restore_runtime_on_start(&state).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn startup_restore_failure_keeps_server_recoverable() {
    let dir = std::env::temp_dir().join(format!(
        "daed-product-startup-restore-failure-{}",
        fastrand::u64(..)
    ));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO systems(running, running_config_version, running_dns_version, running_routing_version, running_group_version_sum, running_group_ids)
         VALUES(1, 0, 0, 0, 0, '')",
        [],
    )
    .unwrap();
    drop(conn);

    record_startup_runtime_restore_failure(&dir, &state, "group proxy has no matched nodes");

    assert!(should_restore_runtime_on_start(&state).unwrap());
    assert_eq!(
        get_metadata(&state, "runtime_running").unwrap().as_deref(),
        Some("false")
    );
    assert_eq!(
        get_metadata(&state, "runtime_transition_phase")
            .unwrap()
            .as_deref(),
        Some("waiting-for-host")
    );
    let logs = list_logs_value(&dir, &state, Some("error"), None, 10).unwrap();
    assert!(logs["items"].as_array().unwrap().iter().any(|entry| {
        entry["message"]
            .as_str()
            .unwrap_or_default()
            .contains("waiting for host readiness")
    }));

    fs::remove_dir_all(dir).unwrap();
}

#[path = "runtime_lifecycle/materialization.rs"]
mod materialization;
#[path = "runtime_lifecycle/overview.rs"]
mod overview;
#[path = "runtime_lifecycle/shutdown.rs"]
mod shutdown;
