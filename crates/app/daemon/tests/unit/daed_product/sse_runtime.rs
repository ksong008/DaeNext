use super::*;

#[cfg(target_os = "linux")]
static SSE_RUNTIME_THREAD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn sse_admission_is_bounded_globally_and_per_user() {
    let config = ProductSseRuntimeConfig::for_test();
    let admission = Arc::new(ProductSseAdmission::new(config));
    let first = admission.acquire(1).unwrap();
    let second = admission.acquire(1).unwrap();
    assert_eq!(
        admission.acquire(1).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let third = admission.acquire(2).unwrap();
    let fourth = admission.acquire(2).unwrap();
    assert_eq!(
        admission.acquire(3).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop((first, second, third, fourth));
    assert!(admission.acquire(3).is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn multiple_sse_connections_share_one_runtime_thread() {
    let _thread_guard = SSE_RUNTIME_THREAD_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = std::env::temp_dir().join(format!("daed-product-sse-runtime-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let app = Arc::new(test_app(&dir));
    let metrics = Arc::clone(&app.http_metrics);
    let baseline_threads = named_thread_count("daed-sse-rt");
    let runtime = ProductSseRuntime::start_with_config(
        ProductSseRuntimeConfig::for_test(),
        Arc::downgrade(&app),
        Arc::clone(&metrics),
    )
    .unwrap();
    assert_eq!(named_thread_count("daed-sse-rt"), baseline_threads);

    let mut clients = Vec::new();
    for user_id in [1_i64, 1, 2, 2] {
        let (server, mut client) = connected_streams();
        metrics.opened();
        runtime
            .submit(
                user_id,
                ProductSseStreamKind::Runtime,
                server,
                runtime_request(),
                Arc::clone(&metrics),
                &app.ui_runtime,
            )
            .unwrap();
        wait_until(Duration::from_secs(1), || {
            named_thread_count("daed-sse-rt") == baseline_threads + 1
        });
        read_until(&mut client, "event: runtime.overview");
        clients.push(client);
    }

    assert_eq!(named_thread_count("daed-sse-rt"), baseline_threads + 1);
    assert_eq!(metrics.snapshot()["activeSseConnections"], json!(4));
    let frame = Arc::downgrade(&runtime.overview_full_cache.latest().unwrap().group.bytes);
    drop(clients);
    wait_until(Duration::from_secs(3), || {
        metrics.snapshot()["activeSseConnections"] == json!(0)
            && runtime.overview.receiver_count() == 0
            && runtime.overview_full_cache.latest().is_none()
    });
    assert!(frame.upgrade().is_none());
    let (server, mut client) = connected_streams();
    metrics.opened();
    runtime
        .submit(
            1,
            ProductSseStreamKind::Runtime,
            server,
            runtime_request(),
            Arc::clone(&metrics),
            &app.ui_runtime,
        )
        .unwrap();
    read_until(&mut client, "event: runtime.group-selection");
    drop(client);
    drop(runtime);
    wait_until(Duration::from_secs(1), || {
        named_thread_count("daed-sse-rt") == baseline_threads
    });
    assert_eq!(
        metrics.snapshot()["sseRuntime"]["runtimeJoinedTotal"],
        json!(1)
    );
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_shutdown_closes_active_streams_and_releases_metrics() {
    let _thread_guard = SSE_RUNTIME_THREAD_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = std::env::temp_dir().join(format!(
        "daed-product-sse-runtime-shutdown-{}",
        fastrand::u64(..)
    ));
    fs::create_dir_all(&dir).unwrap();
    let app = Arc::new(test_app(&dir));
    let metrics = Arc::clone(&app.http_metrics);
    let baseline_threads = named_thread_count("daed-sse-rt");
    let runtime = ProductSseRuntime::start_with_config(
        ProductSseRuntimeConfig::for_test(),
        Arc::downgrade(&app),
        Arc::clone(&metrics),
    )
    .unwrap();

    let mut clients = Vec::new();
    for user_id in [1_i64, 1, 2, 2] {
        let (server, client) = connected_streams();
        metrics.opened();
        runtime
            .submit(
                user_id,
                ProductSseStreamKind::Runtime,
                server,
                runtime_request(),
                Arc::clone(&metrics),
                &app.ui_runtime,
            )
            .unwrap();
        clients.push(client);
    }
    wait_until(Duration::from_secs(2), || {
        metrics.snapshot()["activeSseConnections"] == json!(4)
    });

    drop(runtime);
    wait_until(Duration::from_secs(1), || {
        named_thread_count("daed-sse-rt") == baseline_threads
    });
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["activeConnections"], json!(0));
    assert_eq!(snapshot["activeSseConnections"], json!(0));
    assert_eq!(snapshot["sseRuntime"]["queueDepth"], json!(0));
    assert_eq!(snapshot["sseRuntime"]["completedTotal"], json!(4));
    assert_eq!(snapshot["sseRuntime"]["runtimeJoinedTotal"], json!(1));

    drop(clients);
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn overview_cache_keeps_telemetry_and_diagnostics_distinct() {
    let dir = std::env::temp_dir().join(format!("daed-sse-overview-{}", fastrand::u64(..)));
    let app = test_app(&dir);
    let cache = ProductRuntimeOverviewFullCache::default();
    let full = runtime_request();
    let mut telemetry = full.clone();
    telemetry
        .query
        .insert("view".to_owned(), vec!["telemetry".to_owned()]);
    let compact = cache.serialized(&app, &telemetry).unwrap();
    let detailed = cache.serialized(&app, &full).unwrap();
    assert!(detailed.len() > compact.len());
    assert!(
        serde_json::from_slice::<Value>(&detailed)
            .unwrap()
            .get("runtimeRevision")
            .is_some()
    );
    assert!(Arc::ptr_eq(
        &compact,
        &cache.serialized(&app, &telemetry).unwrap()
    ));
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

fn test_app(dir: &Path) -> AppState {
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    AppState {
        config_dir: dir.to_path_buf(),
        state,
        web_root: dir.join("web"),
        api_only: true,
        control_socket: dir.join("control.sock"),
        shutdown: Arc::new(ProductShutdown::default()),
        runtime: Arc::new(ProductRuntimeManager::new()),
        runtime_sampler: None,
        latency_jobs: Arc::new(LatencyJobManager::default()),
        http_metrics: Arc::new(ProductHttpMetrics::default()),
        ui_runtime: product_ui_runtime(),
        auth_runtime: product_test_auth_runtime(),
        geodata_paths: Arc::new(geodata::ProductGeodataPaths::for_directory(
            dir.to_path_buf(),
        )),
        geodata_updates: Arc::new(geodata::ProductGeodataUpdateCoordinator::default()),
        geodata_status_cache: Arc::new(Mutex::new(GeodataStatusCache::default())),
        geodata_update_runtime: None,
        control_runtime: product_test_control_runtime(),
    }
}

fn connected_streams() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    (server, client)
}

fn runtime_request() -> HttpRequest {
    HttpRequest {
        method: "GET".to_owned(),
        path: "/api/events/runtime".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    }
}

fn read_until(stream: &mut TcpStream, needle: &str) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut response = String::new();
    let mut buffer = [0_u8; 4096];
    while !response.contains(needle) {
        let read = stream.read(&mut buffer).unwrap();
        assert!(read > 0);
        response.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
}

fn named_thread_count(name: &str) -> usize {
    fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_to_string(entry.path().join("comm")).ok())
        .filter(|thread_name| thread_name.trim() == name)
        .count()
}

fn wait_until(timeout: Duration, predicate: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(predicate(), "condition did not become true before timeout");
}

#[test]
fn lagged_runtime_resync_skips_stale_deltas_and_sends_shared_group() {
    use tokio::io::AsyncReadExt;
    let dir = std::env::temp_dir().join(format!("daed-sse-lag-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let app = test_app(&dir);
    let request = runtime_request();
    let cache = ProductRuntimeOverviewFullCache::default();
    let (feed, mut subscriber) = runtime_overview_feed();
    for sequence in 1..=10 {
        let tick = cache.sample(&app, sequence).unwrap();
        assert_eq!(feed.send(tick).ok(), Some(1));
    }
    assert!(matches!(
        subscriber.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))
    ));
    let (server, client) = connected_streams();
    server.set_nonblocking(true).unwrap();
    client.set_nonblocking(true).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut server = tokio::net::TcpStream::from_std(server).unwrap();
            let mut client = tokio::net::TcpStream::from_std(client).unwrap();
            streams::resync_runtime(&mut server, &app, &request, &mut subscriber, &cache)
                .await
                .unwrap();
            drop(server);
            let mut data = String::new();
            client.read_to_string(&mut data).await.unwrap();
            assert_eq!(data.matches("event: runtime.overview\n").count(), 1);
            assert_eq!(data.matches("event: runtime.group-selection\n").count(), 1);
            assert!(subscriber.is_empty());
            let next = cache.sample(&app, 11).unwrap();
            assert_eq!(feed.send(next).ok(), Some(1));
            assert_eq!(subscriber.try_recv().unwrap().sequence, 11);
        });
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn log_contract_filtered_cursor_and_clear_generation() {
    let dir = std::env::temp_dir().join(format!("daed-sse-contract-{}", fastrand::u64(..)));
    let app = Arc::new(test_app(&dir));
    let state = &app.state;
    save_exit_summary(state, "shutdown", "cleanup_incomplete", Some("op-7".into())).unwrap();
    set_metadata(state, "unrelated", "keep").unwrap();
    initialize_log_store(&dir, state).unwrap();
    let writer = start_product_log_runtime_for_test(&dir, state).unwrap();
    let read = || list_logs_value(&dir, state, None, Some("category=dns"), 500).unwrap();
    let empty = read();
    assert_eq!(empty["latestId"], 0);
    assert_eq!(empty["generation"], "1");
    assert_eq!(empty["lastExitSummary"]["opId"], "op-7");
    for i in 1..=5000 {
        let category = if i == 41 || i == 82 { "dns" } else { "tcp" };
        writer
            .append(
                "error".into(),
                "case",
                BTreeMap::from([("category".into(), category.into())]),
                true,
            )
            .unwrap();
    }
    let snap = read();
    assert_eq!(snap["visibleCount"], 5000);
    assert_eq!(snap["latestId"], 5000);
    assert_eq!(snap["earliestId"], 1);
    assert_eq!(snap["items"].as_array().unwrap().len(), 2);
    let runtime = ProductSseRuntime::start_with_config(
        ProductSseRuntimeConfig::for_test(),
        Arc::downgrade(&app),
        Arc::clone(&app.http_metrics),
    )
    .unwrap();
    let subscribe = |cat: &str| {
        let (server, client) = connected_streams();
        let mut request = runtime_request();
        (request.path, request.query) = split_path_query(&format!(
            "/api/events/logs?after_id=0&generation=1&category={cat}"
        ));
        app.http_metrics.opened();
        runtime
            .submit(
                1,
                ProductSseStreamKind::Logs,
                server,
                request,
                Arc::clone(&app.http_metrics),
                &app.ui_runtime,
            )
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(6)))
            .unwrap();
        client
    };
    let collect = |client: &mut TcpStream, needle: &str| {
        let mut data = String::new();
        let mut buf = [0; 4096];
        while !data.contains(needle) {
            let n = client.read(&mut buf).unwrap();
            assert!(
                n > 0 && data.len() < 64000,
                "stream ended at {} waiting for {}",
                data.len(),
                needle
            );
            data.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        data
    };
    let mut client = subscribe("dns");
    let data = collect(&mut client, r#""afterId":5000"#);
    assert_eq!(data.matches("event: log.entry").count(), 2);
    assert!(data.find(r#""id":41,"#).unwrap() < data.find(r#""id":82,"#).unwrap());
    let mut unmatched = subscribe("health");
    let skipped = collect(&mut unmatched, r#""afterId":5000"#);
    assert!(!skipped.contains("event: log.entry"));
    assert_eq!(api_clear_logs(&app).status, 200);
    let reset = collect(&mut client, "event: log.reset");
    assert!(reset.contains("log.reset"));
    let cleared = read();
    assert_eq!(cleared["generation"], "2");
    assert_eq!(cleared["latestId"], 0);
    assert_eq!(cleared["visibleCount"], 0);
    assert_eq!(cleared["lastExitSummary"], Value::Null);
    assert_eq!(get_metadata(state, "last_exit_summary").unwrap(), None);
    assert_eq!(
        get_metadata(state, "unrelated").unwrap().as_deref(),
        Some("keep")
    );
    drop((client, unmatched, runtime, writer));
    initialize_log_store(&dir, state).unwrap();
    assert_eq!(read()["generation"], "3");
    assert_eq!(read()["lastExitSummary"], Value::Null);
    drop(app);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn log_cursor_waits_for_clear_and_propagates_permanent_errors() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut calls = 0;
    let next = rt
        .block_on(super::streams::read_bounds(|| {
            calls += 1;
            if calls == 1 {
                Err(std::io::ErrorKind::WouldBlock.into())
            } else {
                Ok(42)
            }
        }))
        .unwrap();
    assert_eq!((calls, next), (2, 42));
    let err = rt
        .block_on(super::streams::read_bounds::<()>(|| {
            Err(std::io::ErrorKind::InvalidData.into())
        }))
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
