use super::*;

#[test]
pub(crate) fn logs_filter_level_all_case_insensitive_query_and_sse_event_name() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    set_metadata(&state, "runtime_log_level", "info").unwrap();
    let conn = open_state_connection(&state).unwrap();
    let log_entries_table: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'log_entries'",
            [],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    assert!(log_entries_table.is_none());

    append_log_for_config(&dir, &state, "info", "Runtime started").unwrap();
    let mut fields = BTreeMap::new();
    fields.insert("subscription".to_owned(), "daily".to_owned());
    append_log_fields_for_config(&dir, &state, "warning", "Policy changed", fields).unwrap();
    append_log_for_config(&dir, &state, "error", "Dial failed").unwrap();

    let log_file = product_log_file(&dir);
    assert!(log_file.exists());
    assert!(fs::read_to_string(&log_file).unwrap().contains("\"id\":1"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(product_log_dir(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(&log_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let all = list_logs_value(&dir, &state, Some("all"), Some("RUNTIME"), 500).unwrap();
    assert_eq!(all["items"].as_array().unwrap().len(), 1);
    assert_eq!(all["items"][0]["level"], json!("info"));

    let warn = list_logs_value(&dir, &state, Some("warning"), None, 500).unwrap();
    assert_eq!(warn["items"].as_array().unwrap().len(), 1);
    assert_eq!(warn["items"][0]["level"], json!("warn"));
    assert_eq!(warn["items"][0]["fields"]["subscription"], json!("daily"));

    let field = list_logs_value(&dir, &state, Some("all"), Some("DAILY"), 500).unwrap();
    assert_eq!(field["items"].as_array().unwrap().len(), 1);
    assert!(list_logs_value(&dir, &state, Some("not-a-level"), Some("runtime"), 500).is_err());
    let limit_zero = list_logs_value(&dir, &state, Some("all"), None, 0).unwrap();
    assert_eq!(limit_zero["items"].as_array().unwrap().len(), 3);
    let limit_one = list_logs_value(&dir, &state, Some("all"), None, 1).unwrap();
    assert_eq!(limit_one["items"].as_array().unwrap().len(), 1);
    assert_eq!(limit_one["items"][0]["message"], json!("Dial failed"));

    let mut query = HashMap::new();
    query.insert("level".to_owned(), vec!["all".to_owned()]);
    query.insert("q".to_owned(), vec!["dial".to_owned()]);
    let request = HttpRequest {
        method: "GET".to_owned(),
        path: "/api/events/logs".to_owned(),
        query,
        headers: HashMap::new(),
        body: Vec::new(),
    };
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
    for (raw_query, expected_len, expected_level) in [
        ("", 3, None),
        ("level=", 3, None),
        ("level=all", 3, None),
        ("level=ALL", 3, None),
        ("level=info", 1, Some("info")),
        ("level=INFO", 1, Some("info")),
        ("level=warn", 1, Some("warn")),
        ("level=warning", 1, Some("warn")),
        ("level=error", 1, Some("error")),
        ("level=debug", 0, None),
        ("level=trace", 0, None),
        ("level=fatal", 0, None),
        ("level=panic", 0, None),
        ("level=all&limit=0", 3, None),
        ("level=all&limit=1", 1, Some("error")),
    ] {
        let raw_path = if raw_query.is_empty() {
            "/api/logs".to_owned()
        } else {
            format!("/api/logs?{raw_query}")
        };
        let (path, query) = split_path_query(&raw_path);
        let response = api_logs(
            &app,
            &HttpRequest {
                method: "GET".to_owned(),
                path,
                query,
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(response.status, 200, "{raw_query}");
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let items = value["items"].as_array().unwrap();
        assert_eq!(items.len(), expected_len, "{raw_query}: {value}");
        if let Some(expected_level) = expected_level {
            assert_eq!(items[0]["level"], json!(expected_level), "{raw_query}");
        }
    }
    let response = api_log_events(&app, &request);
    let body = String::from_utf8(response.body).unwrap();
    assert!(body.contains("retry: 3000"));
    assert!(!body.contains("event: log.entry"));
    assert!(!body.contains("Dial failed"));

    for raw_query in ["level=all&after_id=2", "level=all&afterId=2", "after_id="] {
        let (path, query) = split_path_query(&format!("/api/events/logs?{raw_query}"));
        let response = api_log_events(
            &app,
            &HttpRequest {
                method: "GET".to_owned(),
                path,
                query,
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(response.status, 200, "{raw_query}");
    }

    let (path, query) = split_path_query("/api/events/logs?level=all&after_id=not-a-number");
    let invalid_after_id = api_log_events(
        &app,
        &HttpRequest {
            method: "GET".to_owned(),
            path,
            query,
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(invalid_after_id.status, 400);

    for raw_query in ["level=any", "level=*", "level=invalid", "level=err"] {
        let (path, query) = split_path_query(&format!("/api/logs?{raw_query}"));
        let invalid = api_logs(
            &app,
            &HttpRequest {
                method: "GET".to_owned(),
                path,
                query,
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(invalid.status, 400, "{raw_query}");
    }

    let request = HttpRequest {
        method: "PATCH".to_owned(),
        path: "/api/runtime/log-level".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"level":"debug"}"#.to_vec(),
    };
    let response = api_set_runtime_log_level(&app, &request);
    assert_eq!(response.status, 200);
    let after_debug_reset = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(after_debug_reset["items"].as_array().unwrap().len(), 0);
    append_log_for_config(&dir, &state, "debug", "debug runtime detail").unwrap();
    let debug = list_logs_value(&dir, &state, Some("debug"), None, 500).unwrap();
    assert_eq!(debug["items"].as_array().unwrap().len(), 1);
    assert_eq!(debug["items"][0]["id"], json!(1));
    assert_eq!(debug["items"][0]["level"], json!("debug"));
    assert_eq!(debug["items"][0]["message"], json!("debug runtime detail"));

    append_log_for_config(&dir, &state, "info", "info before stricter level").unwrap();
    append_log_for_config(&dir, &state, "error", "error before stricter level").unwrap();
    let request = HttpRequest {
        method: "PATCH".to_owned(),
        path: "/api/runtime/log-level".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"level":"error"}"#.to_vec(),
    };
    let response = api_set_runtime_log_level(&app, &request);
    assert_eq!(response.status, 200);
    let after_level_change = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let after_level_items = after_level_change["items"].as_array().unwrap();
    assert_eq!(after_level_items.len(), 0, "{after_level_change}");
    append_log_for_config(&dir, &state, "error", "error after stricter level").unwrap();
    let after_stricter_write = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(after_stricter_write["items"].as_array().unwrap().len(), 1);
    assert_eq!(after_stricter_write["items"][0]["id"], json!(1));
    assert_eq!(
        after_stricter_write["items"][0]["message"],
        json!("error after stricter level")
    );

    let request = HttpRequest {
        method: "PATCH".to_owned(),
        path: "/api/runtime/log-level".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"level":"debug"}"#.to_vec(),
    };
    let response = api_set_runtime_log_level(&app, &request);
    assert_eq!(response.status, 200);
    append_log_for_config(&dir, &state, "info", "info before config level").unwrap();
    append_log_for_config(&dir, &state, "warn", "warn before config level").unwrap();
    append_log_for_config(&dir, &state, "error", "error before config level").unwrap();
    let config_content = test_config_with_node(
        "config_level_node",
        "http://127.0.0.1:9/node-under-test#config-level",
        "egress",
    )
    .replace("global {}", "global { log_level: error }");
    let config = build_runtime_config_from_content(&config_content).unwrap();
    set_runtime_log_level_from_config(&state, &config).unwrap();
    refresh_log_policy_and_reset_logs(&dir, &state, Some(&app.runtime)).unwrap();
    assert_eq!(current_runtime_log_level(&state).unwrap(), "error");
    let after_config_level = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let config_items = after_config_level["items"].as_array().unwrap();
    assert_eq!(config_items.len(), 0, "{after_config_level}");
    append_log_for_config(&dir, &state, "info", "filtered after config level").unwrap();
    append_log_for_config(&dir, &state, "error", "error after config level").unwrap();
    let after_config_write = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(after_config_write["items"].as_array().unwrap().len(), 1);
    assert_eq!(after_config_write["items"][0]["id"], json!(1));
    assert_eq!(
        after_config_write["items"][0]["message"],
        json!("error after config level")
    );

    let cleared = api_clear_logs(&app);
    assert_eq!(cleared.status, 200);
    let empty = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(empty["items"].as_array().unwrap().len(), 0);

    set_metadata(&state, "runtime_log_level", "fatal").unwrap();
    append_log_for_config(&dir, &state, "info", "filtered after clear").unwrap();
    append_lifecycle_log_for_config(&dir, &state, "info", "[Startup] lifecycle after clear")
        .unwrap();
    append_log_for_config(&dir, &state, "fatal", "fatal after clear").unwrap();
    let after_clear = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(after_clear["items"].as_array().unwrap().len(), 2);
    assert_eq!(after_clear["items"][0]["id"], json!(1));
    assert_eq!(
        after_clear["items"][0]["message"],
        json!("[Startup] lifecycle after clear")
    );
    assert_eq!(
        after_clear["items"][0]["fields"]["lifecycle"],
        json!("startup")
    );
    assert_eq!(after_clear["items"][1]["id"], json!(2));
    assert_eq!(
        after_clear["items"][1]["message"],
        json!("fatal after clear")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn product_log_level_contract_matches_logrus_compatibility() {
    for (input, expected) in [
        ("panic", Some("panic")),
        ("fatal", Some("fatal")),
        ("error", Some("error")),
        ("warn", Some("warn")),
        ("warning", Some("warn")),
        ("info", Some("info")),
        ("debug", Some("debug")),
        ("trace", Some("trace")),
        ("TRACE", Some("trace")),
        ("err", None),
    ] {
        assert_eq!(
            normalize_log_level_name(input).as_deref(),
            expected,
            "{input}"
        );
    }

    assert!(log_level_enabled("panic", "error"));
    assert!(log_level_enabled("fatal", "error"));
    assert!(log_level_enabled("error", "error"));
    assert!(!log_level_enabled("warn", "error"));
    assert!(log_level_enabled("debug", "debug"));
    assert!(!log_level_enabled("trace", "debug"));
    assert!(log_level_enabled("trace", "trace"));
}
