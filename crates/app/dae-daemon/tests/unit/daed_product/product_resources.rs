use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::net::IpAddr;
#[test]
pub(crate) fn storage_paths_match_runtime_contract() {
    let mut storage = "{}".to_owned();
    let paths = vec!["ui.sidebar".to_owned()];
    let values = vec!["open".to_owned()];
    assert_eq!(set_json_storage(&mut storage, &paths, &values).unwrap(), 1);
    assert_eq!(
        query_json_storage(&storage, &paths),
        vec!["open".to_owned()]
    );
    assert_eq!(remove_json_storage(&mut storage, &paths).unwrap(), 1);
    assert_eq!(query_json_storage(&storage, &paths), vec![String::new()]);
}

#[cfg(unix)]
#[test]
pub(crate) fn state_schema_initialization_sets_private_file_and_dir_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();

    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o640
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
pub(crate) fn state_schema_open_repairs_existing_wide_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o666)).unwrap();

    let conn = open_state_connection(&state).unwrap();
    drop(conn);

    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o640
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn state_connections_wait_briefly_for_sqlite_busy_locks() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();

    let conn = open_state_connection(&state).unwrap();
    let busy_timeout_ms: i64 = conn
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy_timeout_ms, STATE_DB_BUSY_TIMEOUT.as_millis() as i64);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn current_state_schema_checks_do_not_enter_a_write_transaction() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let mut writer = open_state_connection(&state).unwrap();
    let tx = writer
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    tx.execute(
        "INSERT INTO configs(name, global, selected, version) VALUES('writer', 'global {}', 0, 0)",
        [],
    )
    .unwrap();

    let (sender, receiver) = mpsc::sync_channel(1);
    let state_for_thread = state.clone();
    let handle = thread::spawn(move || {
        let _ = sender.send(ensure_state_schema(&state_for_thread));
    });
    receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("current schema check should not wait for the writer")
        .unwrap();
    tx.rollback().unwrap();
    handle.join().unwrap();

    let conn = open_state_connection(&state).unwrap();
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn section_summary_lists_keep_only_lightweight_fields() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO configs(id, name, global, selected, version)
         VALUES(1, 'default', 'global { tproxy_port: 12345 }', 1, 7)",
        [],
    )
    .unwrap();
    drop(conn);

    let value = list_section_summaries_value(&state, SectionKind::Config).unwrap();
    let item = &value["items"][0];
    assert_eq!(item["id"], json!(1));
    assert_eq!(item["name"], json!("default"));
    assert_eq!(item["selected"], json!(true));
    assert_eq!(item["version"], json!(7));
    assert_eq!(item["parseStatus"], json!("ok"));
    assert!(item.get("global").is_none(), "{item}");
    assert!(item.get("parsedGlobal").is_none(), "{item}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn section_delete_rejects_running_resources_and_allows_selected_drafts() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO configs(id, name, global, selected, version)
         VALUES(1, 'selected-draft', 'global { tproxy_port: 12345 }', 1, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO configs(id, name, global, selected, version)
         VALUES(2, 'draft', 'global { tproxy_port: 12346 }', 0, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO configs(id, name, global, selected, version)
         VALUES(3, 'running', 'global { tproxy_port: 12347 }', 0, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO systems(running, running_config_id, running_config_version)
         VALUES(1, 3, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    let selected_draft = delete_section(&state, SectionKind::Config, 1);
    assert_eq!(selected_draft.status, 200);
    let running = delete_section(&state, SectionKind::Config, 3);
    assert_eq!(running.status, 400);
    let unselected = delete_section(&state, SectionKind::Config, 2);
    assert_eq!(unselected.status, 200);

    let conn = open_state_connection(&state).unwrap();
    let deleted: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM configs WHERE id IN (1, 2)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(deleted, 0);
    let running_remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM configs WHERE id = 3", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(running_remaining, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn group_delete_rejects_running_groups_and_allows_others() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'running', 'random', 1);
            INSERT INTO groups(id, name, policy, version)
                VALUES(2, 'draft', 'random', 1);
            INSERT INTO systems(running, running_group_ids, running_group_version_sum)
                VALUES(1, '1', 2);
        "#,
    )
    .unwrap();
    drop(conn);

    let running = delete_group(&state, 1);
    assert_eq!(running.status, 400);
    let draft = delete_group(&state, 2);
    assert_eq!(draft.status, 200);

    let conn = open_state_connection(&state).unwrap();
    let running_remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM groups WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(running_remaining, 1);
    let draft_remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM groups WHERE id = 2", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(draft_remaining, 0);
    fs::remove_dir_all(dir).unwrap();
}

fn product_test_app(dir: &Path, state: &Path) -> AppState {
    AppState {
        config_dir: dir.to_owned(),
        state: state.to_owned(),
        web_root: dir.to_owned(),
        api_only: true,
        control_socket: dir.join("control.sock"),
        shutdown: Arc::new(ProductShutdown::default()),
        runtime: Arc::new(ProductRuntimeManager::new()),
        runtime_sampler: None,
        latency_jobs: Arc::new(LatencyJobManager::default()),
        http_metrics: Arc::new(ProductHttpMetrics::default()),
        ui_runtime: product_ui_runtime(),
        auth_runtime: product_test_auth_runtime(),
        geodata_paths: Arc::new(geodata::ProductGeodataPaths::for_directory(dir.to_owned())),
        geodata_updates: Arc::new(geodata::ProductGeodataUpdateCoordinator::default()),
        geodata_status_cache: Arc::new(Mutex::new(GeodataStatusCache::default())),
        geodata_update_runtime: None,
        control_runtime: product_test_control_runtime(),
    }
}

fn token_request(
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    query_token: Option<&str>,
) -> HttpRequest {
    let mut headers = HashMap::new();
    if let Some(token) = bearer_token {
        headers.insert("authorization".to_owned(), format!("Bearer {token}"));
    }
    let mut query = HashMap::new();
    if let Some(token) = query_token {
        query.insert("access_token".to_owned(), vec![token.to_owned()]);
    }
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query,
        headers,
        body: Vec::new(),
    }
}

fn signed_test_token(user: &UserRecord, alg: &str, payload: Value) -> String {
    let header = json!({"alg": alg, "typ": "JWT"}).to_string();
    let encoded_header = URL_SAFE_NO_PAD.encode(header.as_bytes());
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let signing_input = format!("{encoded_header}.{encoded_payload}");
    let signature = dae_product_control::identity::hmac_sha256(
        user.jwt_secret().as_bytes(),
        signing_input.as_bytes(),
    );
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[test]
pub(crate) fn parsed_global_reads_dae_text_and_json_storage_shapes() {
    let text = r#"
global {
  tproxy_port:"12345"
  tproxy_port_protect:"true"
  so_mark_from_dae:"7"
  lan_interface:"enp1s0"
  wan_interface:"auto,enp1s0"
  tcp_check_url:"http://localhost,127.0.0.1"
  udp_check_dns:"localhost:53"
  dial_mode:"domain++"
  fallback_resolver:"127.0.0.1:53"
  auto_config_kernel_parameter:"true"
  bandwidth_max_tx:"200 mbps"
}
"#;
    let parsed = normalize_global_value(Some(text));
    assert_eq!(parsed["tproxyPort"], json!(12345));
    assert_eq!(parsed["tproxyPortProtect"], json!(true));
    assert_eq!(parsed["soMarkFromDae"], json!(7));
    assert_eq!(parsed["lanInterface"], json!(["enp1s0"]));
    assert_eq!(parsed["wanInterface"], json!(["auto", "enp1s0"]));
    assert_eq!(
        parsed["tcpCheckUrl"],
        json!(["http://localhost", "127.0.0.1"])
    );
    assert_eq!(parsed["dialMode"], json!("domain++"));
    assert_eq!(parsed["fallbackResolver"], json!("127.0.0.1:53"));
    assert_eq!(parsed["autoConfigKernelParameter"], json!(true));
    assert_eq!(parsed["bandwidthMaxTx"], json!("200 mbps"));

    let parsed = normalize_global_value(Some(
        r#"{"tproxyPort":12345,"wanInterface":["auto"],"dialMode":"domain"}"#,
    ));
    assert_eq!(parsed["tproxyPort"], json!(12345));
    assert_eq!(parsed["wanInterface"], json!(["auto"]));
    assert_eq!(parsed["dialMode"], json!("domain"));
}

#[test]
pub(crate) fn parsed_global_uses_config_parser_for_compact_and_quoted_delimiters() {
    let text = r#"
# comment before global should not change section detection
global { log_level:'debug' tproxy_port:'12345' tcp_check_url:'https://example.com/{probe}:443,127.0.0.1' wan_interface:'auto,eth0' }
"#;
    let parsed = normalize_global_result(Some(text));
    assert_eq!(parsed.parse_status, "ok");
    assert_eq!(parsed.parse_error, None);
    assert_eq!(parsed.value["logLevel"], json!("debug"));
    assert_eq!(parsed.value["tproxyPort"], json!(12345));
    assert_eq!(
        parsed.value["tcpCheckUrl"],
        json!(["https://example.com/{probe}:443", "127.0.0.1"])
    );
    assert_eq!(parsed.value["wanInterface"], json!(["auto", "eth0"]));
}

#[test]
pub(crate) fn parsed_global_records_fallback_when_config_parser_fails() {
    let parsed = normalize_global_result(Some(
        "global { tcp_check_url:'https://example.com/{probe}:443'",
    ));
    assert_eq!(parsed.parse_status, "fallback");
    assert!(
        parsed
            .parse_error
            .as_deref()
            .is_some_and(|error| error.contains("global")),
        "{:?}",
        parsed.parse_error
    );
}

#[test]
pub(crate) fn parsed_global_request_renders_dae_global_text_for_webui_fields() {
    let parsed_global = json!({
        "logLevel": "debug",
        "tproxyPort": 12345,
        "tproxyPortProtect": false,
        "pprofPort": 0,
        "soMarkFromDae": 7,
        "allowInsecure": false,
        "checkInterval": "10s",
        "checkTolerance": "500ms",
        "sniffingTimeout": "250ms",
        "lanInterface": ["br-lan"],
        "wanInterface": ["auto", "eth0"],
        "udpCheckDns": ["localhost:8053", "127.0.0.1"],
        "tcpCheckUrl": ["http://localhost/generate_204", "127.0.0.1"],
        "dialMode": "domain++",
        "tcpCheckHttpMethod": "GET",
        "disableWaitingNetwork": true,
        "autoConfigKernelParameter": true,
        "tlsImplementation": "tls",
        "utlsImitate": "chrome_auto",
        "fallbackResolver": "127.0.0.1:53",
        "mptcp": true,
        "enableLocalTcpFastRedirect": true,
        "bandwidthMaxTx": "200 mbps",
        "bandwidthMaxRx": "1 gbps",
        "residentUdpSessionLimit": 128,
        "residentUdpSessionQueueDepth": 64,
        "residentTcpFlowStackBytes": 1048576,
        "residentTcpRuntimeWorkers": 3,
        "residentTcpConnectionLimit": 768,
        "residentEventQueueDepth": 8192,
        "residentManualProbeConcurrency": 12,
        "residentHealthCheckConcurrency": 4,
        "httpQueue": 512,
        "httpWorkers": 6,
        "httpWorkerStackBytes": 1048576,
        "allocatorIdleReclaimEnabled": true,
        "allocatorIdleReclaimSampleInterval": "2m",
        "allocatorIdleReclaimMinInterval": "10m",
        "allocatorIdleReclaimLowTrafficDuration": "5m",
        "allocatorIdleReclaimPressureThresholdBytes": 67108864,
        "allocatorIdleReclaimMaxTrafficRateBytesPerSecond": 65536
    });
    let rendered = render_global_config_text(&parsed_global);
    assert!(rendered.starts_with("global {\n"));
    assert!(rendered.contains("tcp_check_http_method:'GET'"));
    assert!(rendered.contains("tproxy_port_protect:'false'"));
    assert!(rendered.contains("wan_interface:'auto,eth0'"));
    assert!(rendered.contains("enable_local_tcp_fast_redirect:'true'"));
    assert!(rendered.contains("resident_udp_session_limit:'128'"));
    assert!(rendered.contains("resident_tcp_runtime_workers:'3'"));
    assert!(rendered.contains("resident_tcp_connection_limit:'768'"));
    assert!(rendered.contains("resident_health_check_concurrency:'4'"));
    assert!(rendered.contains("http_queue:'512'"));
    assert!(rendered.contains("allocator_idle_reclaim_sample_interval:'2m'"));
    assert!(!rendered.trim_start().starts_with('{'));

    let sections = parse_config(&format!("{rendered}\nrouting {{ fallback: direct }}\n")).unwrap();
    let config = build_config(&sections).unwrap();
    assert_eq!(config.global.tcp_check_http_method, "GET");
    assert_eq!(
        config.global.tcp_check_url[0],
        "http://localhost/generate_204"
    );
    assert_eq!(config.global.tcp_check_url[1], "127.0.0.1");
    assert_eq!(config.global.tproxy_port, 12345);
    assert!(!config.global.tproxy_port_protect);
    assert!(config.global.disable_waiting_network);
    assert!(config.global.enable_local_tcp_fast_redirect);
    assert_eq!(config.global.resident_udp_session_limit, Some(128));
    assert_eq!(config.global.resident_tcp_runtime_workers, Some(3));
    assert_eq!(config.global.resident_tcp_connection_limit, Some(768));
    assert_eq!(config.global.resident_health_check_concurrency, Some(4));
    assert_eq!(config.global.http_queue, Some(512));
    assert_eq!(
        config
            .global
            .allocator_idle_reclaim_sample_interval
            .map(|duration| duration.to_string()),
        Some("2m0s".to_owned())
    );

    let body = json!({
        "global": "global { tcp_check_http_method:'HEAD' }",
        "parsedGlobal": parsed_global,
    });
    let stored = section_request_value(SectionKind::Config, &body);
    assert!(stored.contains("tcp_check_http_method:'GET'"));
    assert!(!stored.contains("tcp_check_http_method:'HEAD'"));
}

#[test]
fn materialized_global_text_converts_legacy_json_storage() {
    let raw = r#"{"tcpCheckHttpMethod":"GET","tcpCheckUrl":["http://localhost","127.0.0.1"],"wanInterface":["auto"],"tproxyPort":12345}"#;
    let rendered = display_global_config_text(raw);
    assert!(rendered.starts_with("global {\n"));
    assert!(rendered.contains("tcp_check_http_method:'GET'"));
    assert!(rendered.contains("tcp_check_url:'http://localhost,127.0.0.1'"));
    assert!(!rendered.contains("allow_insecure:'false'"));
}

#[test]
fn runtime_traffic_carry_preserves_totals_when_live_metrics_reset() {
    let carry = RuntimeTrafficCarry::default().absorb_counters(ResidentTrafficCounters {
        upload_total: 500,
        download_total: 700,
        active_tcp_connections: 0,
        active_udp_sessions: 0,
        ..ResidentTrafficCounters::default()
    });
    let mut summary = json!({
        "residentDataplane": {
            "metrics": {
                "uploadTotal": 25,
                "downloadTotal": "50",
                "activeTcpConnections": 3,
                "activeUdpSessions": 2,
            }
        }
    });

    carry.apply_to_runtime_summary(&mut summary);

    let metrics = &summary["residentDataplane"]["metrics"];
    assert_eq!(metrics["uploadTotal"], json!(525));
    assert_eq!(metrics["downloadTotal"], json!(750));
    assert_eq!(metrics["activeTcpConnections"], json!(3));
    assert_eq!(metrics["activeUdpSessions"], json!(2));

    let stats = resident_runtime_traffic_stats(&summary, 60, 10);
    assert_eq!(stats.upload_total, 525);
    assert_eq!(stats.download_total, 750);
}

#[test]
fn runtime_traffic_carry_zero_leaves_live_metrics_unchanged() {
    let mut metrics = json!({
        "uploadTotal": 25,
        "downloadTotal": 50,
    });

    RuntimeTrafficCarry::default().apply_to_metrics(&mut metrics);

    assert_eq!(metrics["uploadTotal"], json!(25));
    assert_eq!(metrics["downloadTotal"], json!(50));
}

#[test]
fn runtime_traffic_stats_ignore_legacy_event_file_without_live_metrics() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let event_file = dir.join("events.jsonl");
    let now = unix_now();
    fs::write(
            &event_file,
            format!(
                "{{\"event\":\"tcp_connection_finished\",\"timestampUnix\":{now},\"bytes_client_to_proxy\":100,\"bytes_proxy_to_client\":200}}\n{{\"event\":\"udp_packet_finished\",\"timestampUnix\":{now},\"request_len\":30,\"response_len\":40}}\n"
            ),
        )
        .unwrap();
    let runtime = json!({
        "residentDataplane": {
            "event_file": path_string(&event_file)
        }
    });
    let stats = resident_runtime_traffic_stats(&runtime, 60, 10);
    assert_eq!(stats.upload_total, 0);
    assert_eq!(stats.download_total, 0);
    assert_eq!(stats.active_connections, 0);
    assert_eq!(stats.udp_sessions, 0);
    assert!(stats.samples.is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn runtime_traffic_stats_prefer_live_resident_metrics() {
    let first_at = Instant::now();
    let (first, reset) = runtime_traffic_observation(
        ResidentTrafficCounters {
            upload_total: 100,
            download_total: 200,
            active_tcp_connections: 3,
            active_udp_sessions: 2,
            ..ResidentTrafficCounters::default()
        },
        1,
        100,
        first_at,
        None,
    );
    assert!(!reset);
    assert_eq!(first.upload_total, 100);
    assert_eq!(first.download_total, 200);
    assert_eq!(first.active_connections, 3);
    assert_eq!(first.udp_sessions, 2);

    let (second, reset) = runtime_traffic_observation(
        ResidentTrafficCounters {
            upload_total: 300,
            download_total: 500,
            active_tcp_connections: 1,
            active_udp_sessions: 0,
            ..ResidentTrafficCounters::default()
        },
        1,
        101,
        first_at + Duration::from_secs(1),
        Some(RuntimeTrafficTotalSample {
            epoch: 1,
            upload_total: first.upload_total,
            download_total: first.download_total,
            observed_at: first_at,
        }),
    );
    assert!(!reset);
    assert_eq!(second.upload_rate, 200);
    assert_eq!(second.download_rate, 300);
    assert_eq!(second.active_connections, 1);
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_overview_reads_fixed_sampler_state_without_legacy_zero_claims() {
    let dir = std::env::temp_dir().join(format!(
        "daed-product-runtime-sampler-overview-{}",
        fastrand::u64(..)
    ));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let mut app = product_test_app(&dir, &state);
    app.runtime_sampler = Some(ProductRuntimeSampler::start(Arc::downgrade(&app.runtime)).unwrap());

    let narrow = runtime_overview_report(
        &app,
        &HttpRequest {
            method: "GET".to_owned(),
            path: "/api/runtime/overview".to_owned(),
            query: HashMap::from([
                ("windowSec".to_owned(), vec!["60".to_owned()]),
                ("maxPoints".to_owned(), vec!["1".to_owned()]),
            ]),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    let broad = runtime_overview_report(
        &app,
        &HttpRequest {
            method: "GET".to_owned(),
            path: "/api/runtime/overview".to_owned(),
            query: HashMap::from([
                ("windowSec".to_owned(), vec!["3600".to_owned()]),
                ("maxPoints".to_owned(), vec!["1000".to_owned()]),
            ]),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );

    assert_eq!(narrow["runtimeSampleCount"], broad["runtimeSampleCount"]);
    assert_eq!(narrow["udpTaskQueues"], Value::Null);
    assert_eq!(narrow["udpTaskDropTotal"], Value::Null);
    assert_eq!(narrow["packetSnifferSessions"], Value::Null);
    assert_eq!(narrow["runtimeSampler"]["intervalMillis"], json!(1_000));
    assert_eq!(narrow["runtimeSampler"]["historyLength"], json!(0));
    assert_eq!(narrow["trafficAvailable"], json!(false));
    assert_eq!(narrow["trafficSampleStatus"], json!("runtime-stopped"));

    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[path = "product_resources/auth.rs"]
mod auth;
#[path = "product_resources/packaging.rs"]
mod packaging;
