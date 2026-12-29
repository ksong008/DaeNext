use super::*;

pub(super) fn writer_fixture(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "daed-product-log-writer-{label}-{}",
        fastrand::u64(..)
    ));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();
    set_metadata(&state, "runtime_log_level", "error").unwrap();
    (dir, state)
}

#[test]
fn writer_serializes_concurrent_ids_without_corrupting_lines() {
    const THREADS: u64 = 8;
    const APPENDS_PER_THREAD: u64 = 100;

    let (dir, state) = writer_fixture("concurrent");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    let mut threads = Vec::new();
    for thread_id in 0..THREADS {
        let runtime = Arc::clone(&runtime);
        threads.push(thread::spawn(move || {
            for entry in 0..APPENDS_PER_THREAD {
                runtime
                    .append(
                        "error".to_owned(),
                        &format!("thread-{thread_id}-entry-{entry}"),
                        BTreeMap::new(),
                        true,
                    )
                    .unwrap();
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    let logs = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), (THREADS * APPENDS_PER_THREAD) as usize);
    assert_eq!(items.first().unwrap()["id"], json!(1));
    assert_eq!(
        items.last().unwrap()["id"],
        json!(THREADS * APPENDS_PER_THREAD)
    );
    assert_eq!(runtime.snapshot()["queueDepth"], json!(0));
    assert_eq!(runtime.snapshot()["failedTotal"], json!(0));

    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_prunes_only_after_the_actual_entry_limit_is_crossed() {
    const MAX_ENTRIES: u64 = MIN_LOG_MAX_ENTRIES as u64;

    let (dir, state) = writer_fixture("prune-threshold");
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE log_settings SET max_entries = ?1 WHERE id = 1",
        params![MAX_ENTRIES as i64],
    )
    .unwrap();
    drop(conn);
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();

    for id in 1..=MAX_ENTRIES {
        runtime
            .append(
                "error".to_owned(),
                &format!("threshold-{id}"),
                BTreeMap::new(),
                true,
            )
            .unwrap();
    }
    assert_eq!(runtime.snapshot()["pruneTotal"], json!(0));
    runtime
        .append("error".to_owned(), "cross-threshold", BTreeMap::new(), true)
        .unwrap();
    assert_eq!(runtime.snapshot()["pruneTotal"], json!(1));

    let logs = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), MAX_ENTRIES as usize);
    assert_eq!(items.first().unwrap()["id"], json!(2));
    assert_eq!(items.last().unwrap()["id"], json!(MAX_ENTRIES + 1));

    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_segments_keep_exact_recent_entries_and_cursor() {
    const TOTAL: u64 = 1_800;
    const KEEP: u64 = MIN_LOG_MAX_ENTRIES as u64;

    let (dir, state) = writer_fixture("segments-recent");
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE log_settings SET max_entries = ?1 WHERE id = 1",
        params![KEEP as i64],
    )
    .unwrap();
    drop(conn);
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    for id in 1..=TOTAL {
        runtime
            .append(
                "error".to_owned(),
                &format!("segment-{id}-{}", "x".repeat(220)),
                BTreeMap::new(),
                true,
            )
            .unwrap();
    }
    assert!(!product_log_segments_shared(&dir).unwrap().is_empty());
    let items = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let items = items["items"].as_array().unwrap();
    assert_eq!(items.len(), KEEP as usize);
    assert_eq!(items.first().unwrap()["id"], json!(TOTAL - KEEP + 1));
    assert_eq!(items.last().unwrap()["id"], json!(TOTAL));
    assert_eq!(count_log_file_entries(&dir).unwrap(), KEEP as i64);

    let mut cursor = ProductLogScanCursor::start();
    let mut seen = Vec::new();
    loop {
        let batch = read_log_entry_batch_from_cursor(&dir, cursor, 0, 64).unwrap();
        seen.extend(batch.entries.into_iter().map(|entry| entry.id));
        cursor = batch.state.cursor;
        if batch.reached_eof {
            break;
        }
    }
    assert_eq!(seen, ((TOTAL - KEEP + 1)..=TOTAL).collect::<Vec<_>>());
    drop(runtime);
    let _reopened =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    assert_eq!(count_log_file_entries(&dir).unwrap(), KEEP as i64);
    assert_eq!(read_last_log_id(&product_log_file(&dir)).unwrap(), TOTAL);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_does_not_resurrect_pruned_entries_after_limit_increase_and_reopen() {
    let (dir, state) = writer_fixture("segments-no-resurrection");
    let mut policy = ProductLogPolicy::load(&state).unwrap();
    policy.max_entries = MIN_LOG_MAX_ENTRIES;
    let mut writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    for id in 1..=600 {
        writer
            .append(ProductLogAppendRequest {
                level: "error".to_owned(),
                message: format!("entry-{id}"),
                fields: BTreeMap::new(),
                respect_runtime_log_level: true,
            })
            .unwrap();
    }
    drop(writer);

    policy.max_entries = 1_000;
    let writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    let logs = list_logs_value(&dir, &state, Some("all"), None, 1_000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 500);
    assert_eq!(items.first().unwrap()["id"], json!(101));
    assert_eq!(items.last().unwrap()["id"], json!(600));
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_preserving_clear_does_not_restore_pruned_lifecycle_entries() {
    let (dir, state) = writer_fixture("segments-lifecycle-visibility");
    let mut policy = ProductLogPolicy::load(&state).unwrap();
    policy.max_entries = MIN_LOG_MAX_ENTRIES;
    let mut writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    for id in 1..=600 {
        writer
            .append(ProductLogAppendRequest {
                level: "error".to_owned(),
                message: if id <= 100 {
                    format!("[Startup] pruned-{id}")
                } else {
                    format!("ordinary-{id}")
                },
                fields: BTreeMap::new(),
                respect_runtime_log_level: true,
            })
            .unwrap();
    }
    assert_eq!(count_log_file_entries(&dir).unwrap(), 500);
    writer.clear_preserving_lifecycle().unwrap();
    let logs = list_logs_value(&dir, &state, Some("all"), None, 1_000).unwrap();
    assert!(logs["items"].as_array().unwrap().is_empty());
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_adopts_legacy_single_file_and_preserves_ids_across_rotation() {
    let (dir, state) = writer_fixture("legacy-migration");
    let mut legacy = fs::File::create(product_log_file(&dir)).unwrap();
    for id in 1..=600 {
        legacy
            .write_all(&encode_log_entry_line(id, "error", "legacy", BTreeMap::new()).unwrap())
            .unwrap();
    }
    drop(legacy);
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    runtime
        .append("error".to_owned(), "new-format", BTreeMap::new(), true)
        .unwrap();
    assert!(!product_log_segments_shared(&dir).unwrap().is_empty());
    let logs = list_logs_value(&dir, &state, Some("all"), None, 2000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 601);
    assert!(
        items
            .iter()
            .map(|item| item["id"].as_u64().unwrap())
            .eq(1..=601)
    );
    runtime.apply_limits(500, MIN_LOG_MAX_BYTES).unwrap();
    drop(runtime);
    let writer =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    assert_eq!(count_log_file_entries(&dir).unwrap(), 500);
    assert_eq!(read_last_log_id(&product_log_file(&dir)).unwrap(), 601);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_queries_and_clear_remain_coherent_during_concurrent_appends() {
    let (dir, state) = writer_fixture("concurrent-clear-query");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    let worker_runtime = Arc::clone(&runtime);
    let worker = thread::spawn(move || {
        for i in 0..1800 {
            if i == 600 || i == 1200 {
                worker_runtime.clear().unwrap();
            }
            worker_runtime
                .append(
                    "error".to_owned(),
                    &format!("entry-{i}"),
                    BTreeMap::new(),
                    true,
                )
                .unwrap();
        }
    });
    let mut reads = 0;
    while !worker.is_finished() || reads < 10 {
        let logs = list_logs_value(&dir, &state, Some("all"), None, 2000).unwrap();
        let ids: Vec<_> = logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_u64().unwrap())
            .collect();
        assert!(ids.windows(2).all(|pair| pair[1] == pair[0] + 1));
        reads += 1;
        thread::yield_now();
    }
    worker.join().unwrap();
    assert_eq!(count_log_file_entries(&dir).unwrap(), 600);
    assert_eq!(runtime.snapshot()["failedTotal"], json!(0));
    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_removes_orphan_compaction_files_on_reopen() {
    let (dir, state) = writer_fixture("orphan-compact");
    let orphan = product_log_dir(&dir)
        .join("segment-00000000000000000001-00000000000000000010.jsonl.compact.tmp");
    fs::write(&orphan, b"incomplete").unwrap();
    let writer =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    assert!(!orphan.exists());
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_discards_old_segments_after_external_replacement() {
    let (dir, state) = writer_fixture("segments-replacement");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    for id in 1..=600 {
        runtime
            .append(
                "error".to_owned(),
                &format!("before-{id}"),
                BTreeMap::new(),
                true,
            )
            .unwrap();
    }
    assert!(!product_log_segments_shared(&dir).unwrap().is_empty());
    let path = product_log_file(&dir);
    fs::write(
        &path,
        "{\"id\":900,\"ts\":\"2026-10-08T00:00:00Z\",\"level\":\"error\",\"message\":\"external\"}\n",
    )
    .unwrap();
    runtime
        .append("error".to_owned(), "after", BTreeMap::new(), true)
        .unwrap();
    assert!(product_log_segments_shared(&dir).unwrap().is_empty());
    let items = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = items["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], json!(900));
    assert_eq!(items[1]["id"], json!(901));
    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_policy_refresh_filters_without_per_entry_database_reads() {
    let (dir, state) = writer_fixture("policy-refresh");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    runtime
        .append("error".to_owned(), "before-refresh", BTreeMap::new(), true)
        .unwrap();

    set_metadata(&state, "runtime_log_level", "fatal").unwrap();
    refresh_resident_event_log_policy(&dir, &state).unwrap();
    runtime
        .append(
            "error".to_owned(),
            "filtered-after-refresh",
            BTreeMap::new(),
            true,
        )
        .unwrap();
    runtime
        .append(
            "fatal".to_owned(),
            "retained-after-refresh",
            BTreeMap::new(),
            true,
        )
        .unwrap();

    let logs = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["message"], json!("before-refresh"));
    assert_eq!(items[1]["message"], json!("retained-after-refresh"));
    assert_eq!(runtime.snapshot()["filteredTotal"], json!(1));

    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_reopens_the_path_after_external_replacement() {
    let (dir, state) = writer_fixture("external-replace");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    runtime
        .append(
            "error".to_owned(),
            "before-external-replace",
            BTreeMap::new(),
            true,
        )
        .unwrap();

    let path = product_log_file(&dir);
    fs::write(
        &path,
        "{\"id\":40,\"ts\":\"2026-07-12T00:00:00Z\",\"level\":\"error\",\"message\":\"external\",\"fields\":{}}\n",
    )
    .unwrap();
    runtime
        .append(
            "error".to_owned(),
            "after-external-replace",
            BTreeMap::new(),
            true,
        )
        .unwrap();

    let logs = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], json!(40));
    assert_eq!(items[1]["id"], json!(41));
    assert_eq!(items[1]["message"], json!("after-external-replace"));

    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_notifies_followers_after_append_and_clear() {
    let (dir, state) = writer_fixture("notifications");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    let mut updates = runtime.subscribe();
    assert!(!updates.has_changed().unwrap());

    runtime
        .append("error".to_owned(), "notify-append", BTreeMap::new(), true)
        .unwrap();
    // Appends acknowledge each request before notifying the batch subscribers.
    wait_until(Duration::from_secs(1), || updates.has_changed().unwrap());
    updates.borrow_and_update();
    runtime.clear().unwrap();
    assert!(updates.has_changed().unwrap());

    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn writer_runtime_uses_one_joined_thread() {
    let (dir, state) = writer_fixture("thread-lifecycle");
    let baseline = named_log_writer_threads();
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    wait_until(Duration::from_secs(1), || {
        named_log_writer_threads() == baseline + 1
    });
    drop(runtime);
    wait_until(Duration::from_secs(1), || {
        named_log_writer_threads() == baseline
    });
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
fn named_log_writer_threads() -> usize {
    fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_to_string(entry.path().join("comm")).ok())
        .filter(|name| name.trim() == "daed-log-writer")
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

pub(crate) fn start_product_log_runtime_for_test(
    config_dir: &Path,
    state: &Path,
) -> io::Result<Arc<ProductLogRuntime>> {
    ProductLogRuntime::start_with_config(config_dir, state, ProductLogRuntimeConfig::for_test())
}

impl ProductLogRuntimeConfig {
    pub(in super::super) fn for_test() -> Self {
        Self {
            queue_capacity: 8,
            worker_stack_bytes: 512 * 1024,
            submit_timeout: Duration::from_secs(1),
            completion_timeout: Duration::from_secs(2),
            shutdown_timeout: Duration::from_secs(1),
        }
    }
}

#[path = "writer_runtime/clear_recovery.rs"]
mod recovery;

#[test]
fn critical_resident_event_waits_for_product_capacity_and_is_written_once() {
    let (dir, state) = writer_fixture("critical-admission");
    let config = ProductLogRuntimeConfig {
        queue_capacity: 1,
        submit_timeout: Duration::from_secs(4),
        ..ProductLogRuntimeConfig::for_test()
    };
    let runtime = ProductLogRuntime::start_with_config(&dir, &state, config).unwrap();
    let store = product_log_store(&dir).unwrap();
    let blocked = store.lock().unwrap();
    let enqueue = |msg| runtime.append_detached("error".to_owned(), msg, BTreeMap::new(), true);
    enqueue("first").unwrap();
    wait_until(Duration::from_secs(1), || {
        runtime.snapshot()["queueDepth"] == 0
    });
    enqueue("second").unwrap();
    assert_eq!(
        enqueue("backpressure").unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    thread::scope(|scope| {
        let pending = scope.spawn(|| {
            dispatch_resident_event_product_log(
                &dir,
                &state,
                &json!({"event":"resident_fatal_error"}),
                true,
            )
        });
        wait_until(Duration::from_secs(1), || {
            runtime.snapshot()["queueDepth"] == 2
        });
        assert!(!pending.is_finished());
        drop(blocked);
        pending.join().unwrap().unwrap();
    });
    let logs = list_logs_value(&dir, &state, Some("all"), None, 100).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[2]["message"],
        "resident dataplane resident fatal error"
    );
    assert_eq!(runtime.snapshot()["rejectedTotal"], 1);
    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn log_contract_bounded_windows_and_level_barrier() {
    let (dir, state) = writer_fixture("windows");
    set_metadata(&state, "runtime_log_level", "warn").unwrap();
    let rt = start_product_log_runtime_for_test(&dir, &state).unwrap();
    let send = |id: u64| {
        rt.append(
            "warn".into(),
            "overloaded",
            BTreeMap::from([
                ("event".into(), "dns_bind_overloaded".into()),
                ("category".into(), "dns".into()),
                ("stage".into(), "admit".into()),
                ("target_id".into(), id.to_string()),
                ("_aggregate".into(), "true".into()),
                ("qname".into(), format!("{}.test", fastrand::u64(..))),
            ]),
            true,
        )
        .unwrap()
    };
    let read = || list_logs_value(&dir, &state, None, None, 500).unwrap();
    for _ in 0..1000 {
        send(0);
    }
    assert_eq!(read()["visibleCount"], 1);
    assert_eq!(rt.snapshot()["aggregatedTotal"], 999);
    let commands = rt.snapshot()["submittedTotal"].clone();
    change_log_level(&dir, &state, "warn").unwrap();
    assert_eq!(rt.snapshot()["submittedTotal"], commands);
    change_log_level(&dir, &state, "error").unwrap();
    let closed = read();
    assert_eq!(closed["visibleCount"], 2);
    assert_eq!(closed["items"][1]["fields"]["count"], "1000");
    assert_eq!(closed["items"][1]["fields"]["additional"], "999");
    assert!(closed["items"][1]["fields"].get("qname").is_none());
    change_log_level(&dir, &state, "warn").unwrap();
    for i in 1..=65 {
        send(i);
    }
    assert_eq!(read()["visibleCount"], 67);
    send(65);
    rt.clear().unwrap();
    change_log_level(&dir, &state, "error").unwrap();
    assert_eq!(read()["visibleCount"], 0);
    drop(rt);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn log_contract_deadlines_are_fixed_and_idle_slots_expire() {
    let (dir, state) = writer_fixture("deadline");
    let mut writer =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    let mut windows = aggregate::Windows::default();
    let metrics = ProductLogRuntimeMetrics::default();
    let (updates, _) = tokio::sync::watch::channel(0);
    let start = Instant::now();
    for i in [0, 59] {
        windows
            .accept(
                ProductLogAppendRequest {
                    level: "error".into(),
                    message: "case".into(),
                    fields: BTreeMap::from([
                        ("event".into(), "case".into()),
                        ("category".into(), "dns".into()),
                    ]),
                    respect_runtime_log_level: true,
                },
                start + Duration::from_secs(i),
                &mut writer,
                &metrics,
                &updates,
            )
            .unwrap();
    }
    assert_eq!(windows.deadline(), Some(start + Duration::from_secs(60)));
    windows
        .settle(
            start + Duration::from_secs(60),
            false,
            &mut writer,
            &metrics,
            &updates,
        )
        .unwrap();
    assert_eq!(windows.deadline(), None);
    assert_eq!(metrics.snapshot()["appendedTotal"], 2);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}
