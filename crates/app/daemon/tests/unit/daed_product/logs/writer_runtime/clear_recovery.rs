use super::*;

#[test]
fn writer_recovers_interrupted_lifecycle_clear_without_duplicates() {
    let (dir, state) = writer_fixture("clear-interrupted");
    let policy = ProductLogPolicy::load(&state).unwrap();
    let mut writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    for id in 1..=600 {
        writer
            .append(ProductLogAppendRequest {
                level: "error".to_owned(),
                message: if id == 1 || id == 600 {
                    format!("[Startup] keep-{id}")
                } else {
                    format!("ordinary-{id}")
                },
                fields: BTreeMap::new(),
                respect_runtime_log_level: true,
            })
            .unwrap();
    }
    assert!(!product_log_segments_shared(&dir).unwrap().is_empty());
    LOG_CLEAR_INTERRUPT_AFTER_RENAME.set(true);
    assert!(writer.clear_preserving_lifecycle().is_err());
    drop(writer);
    let reopened = ProductLogWriter::open(dir.clone(), policy).unwrap();
    let logs = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let ids: Vec<_> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![1, 600]);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_recovers_interrupted_full_clear_before_next_append() {
    let (dir, state) = writer_fixture("full-clear-interrupted");
    let policy = ProductLogPolicy::load(&state).unwrap();
    let mut writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    for _ in 0..600 {
        writer
            .append(ProductLogAppendRequest {
                level: "error".to_owned(),
                message: "before-clear".to_owned(),
                fields: BTreeMap::new(),
                respect_runtime_log_level: true,
            })
            .unwrap();
    }
    LOG_CLEAR_INTERRUPT_AFTER_RENAME.set(true);
    assert!(writer.clear().is_err());
    writer
        .append(ProductLogAppendRequest {
            level: "error".to_owned(),
            message: "after-clear".to_owned(),
            fields: BTreeMap::new(),
            respect_runtime_log_level: true,
        })
        .unwrap();
    let logs = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!(1));
    assert_eq!(items[0]["message"], json!("after-clear"));
    assert!(product_log_segments_shared(&dir).unwrap().is_empty());
    assert!(
        !product_log_file(&dir)
            .with_extension("jsonl.clear.ready")
            .exists()
    );
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_recovers_prepared_clear_and_torn_visibility_tail_idempotently() {
    let (dir, state) = writer_fixture("prepared-clear");
    let policy = ProductLogPolicy::load(&state).unwrap();
    let mut writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    writer
        .append(ProductLogAppendRequest {
            level: "error".to_owned(),
            message: "old".to_owned(),
            fields: BTreeMap::new(),
            respect_runtime_log_level: true,
        })
        .unwrap();
    drop(writer);
    let ready = product_log_file(&dir).with_extension("jsonl.clear.ready");
    fs::write(
        &ready,
        encode_log_entry_line(8, "error", "[Startup] prepared", BTreeMap::new()).unwrap(),
    )
    .unwrap();
    let writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    assert_eq!(read_last_log_id(&product_log_file(&dir)).unwrap(), 8);
    assert_eq!(count_log_file_entries(&dir).unwrap(), 1);
    drop(writer);
    let journal = product_log_visibility_file(&dir);
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap()
        .write_all(&[7; 9])
        .unwrap();
    let writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    assert_eq!(count_log_file_entries(&dir).unwrap(), 1);
    assert_eq!(
        fs::metadata(journal).unwrap().len() % PRODUCT_LOG_VISIBILITY_RECORD_BYTES,
        0
    );
    assert!(!ready.exists());
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_segments_obey_physical_byte_budget() {
    let (dir, state) = writer_fixture("segments-bytes");
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE log_settings SET max_bytes = ?1 WHERE id = 1",
        params![MIN_LOG_MAX_BYTES],
    )
    .unwrap();
    drop(conn);
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    let payload = "x".repeat(10_000);
    for id in 1..=800 {
        runtime
            .append(
                "error".to_owned(),
                &format!("{id}-{payload}"),
                BTreeMap::new(),
                true,
            )
            .unwrap();
    }
    let disk_bytes: u64 = product_log_files(&dir)
        .unwrap()
        .iter()
        .map(|path| fs::metadata(path).unwrap().len())
        .sum();
    assert!(disk_bytes <= MIN_LOG_MAX_BYTES as u64, "{disk_bytes}");
    let items = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    let items = items["items"].as_array().unwrap();
    assert!(items.len() < 800);
    assert_eq!(items.last().unwrap()["id"], json!(800));
    assert_eq!(
        items.first().unwrap()["id"],
        json!(801 - items.len() as u64)
    );
    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_segments_keep_visibility_separate_for_each_config() {
    let (first_dir, first_state) = writer_fixture("segments-first-config");
    let (second_dir, second_state) = writer_fixture("segments-second-config");
    for (dir, state) in [(&first_dir, &first_state), (&second_dir, &second_state)] {
        let conn = open_state_connection(state).unwrap();
        conn.execute(
            "UPDATE log_settings SET max_entries = ?1 WHERE id = 1",
            params![MIN_LOG_MAX_ENTRIES],
        )
        .unwrap();
        let runtime = start_product_log_runtime_for_test(dir, state).unwrap();
        for id in 1..=600 {
            runtime
                .append(
                    "error".to_owned(),
                    &format!("entry-{id}"),
                    BTreeMap::new(),
                    true,
                )
                .unwrap();
        }
        drop(runtime);
    }
    for (dir, state) in [(&first_dir, &first_state), (&second_dir, &second_state)] {
        let result = list_logs_value(dir, state, Some("all"), None, 2_000).unwrap();
        let items = result["items"].as_array().unwrap();
        assert_eq!(items.len(), MIN_LOG_MAX_ENTRIES as usize);
        assert_eq!(items.first().unwrap()["id"], json!(101));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn writer_recovers_from_incomplete_invalid_tail() {
    let (dir, state) = writer_fixture("invalid-tail");
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
    runtime
        .append("error".to_owned(), "before", BTreeMap::new(), true)
        .unwrap();
    drop(runtime);
    {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(product_log_file(&dir))
            .unwrap();
        file.write_all(b"{\"id\":2,\"message\":\xff").unwrap();
    }
    let mut writer =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    writer
        .append(ProductLogAppendRequest {
            level: "error".to_owned(),
            message: "after".to_owned(),
            fields: BTreeMap::new(),
            respect_runtime_log_level: true,
        })
        .unwrap();
    let result = list_logs_value(&dir, &state, Some("all"), None, 100).unwrap();
    let items = result["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], json!(1));
    assert_eq!(items[1]["id"], json!(2));
    assert_eq!(items[1]["message"], json!("after"));
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_preserves_sealed_history_after_partial_append_failure() {
    let (dir, state) = writer_fixture("partial-append-failure");
    let mut writer =
        ProductLogWriter::open(dir.clone(), ProductLogPolicy::load(&state).unwrap()).unwrap();
    let request = |message: String| ProductLogAppendRequest {
        level: "error".to_owned(),
        message,
        fields: BTreeMap::new(),
        respect_runtime_log_level: true,
    };
    for id in 1..=600 {
        writer.append(request(format!("before-{id}"))).unwrap();
    }
    assert!(!product_log_segments_shared(&dir).unwrap().is_empty());
    LOG_APPEND_PARTIAL_FAILURE.with(|fail| fail.set(true));
    assert_eq!(
        writer
            .append(request("failed".to_owned()))
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::ENOSPC)
    );
    writer.append(request("after".to_owned())).unwrap();
    let logs = list_logs_value(&dir, &state, Some("all"), None, 2000).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        601,
        "failed append must not discard sealed history"
    );
    assert_eq!(items[0]["id"], json!(1));
    assert_eq!(items[600]["id"], json!(601));
    assert_eq!(items[600]["message"], json!("after"));
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_recovers_visibility_short_write_before_acknowledging_later_appends() {
    let (dir, state) = writer_fixture("visibility-short-write");
    let mut policy = ProductLogPolicy::load(&state).unwrap();
    policy.max_entries = MIN_LOG_MAX_ENTRIES;
    let mut writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    let request = || ProductLogAppendRequest {
        level: "error".to_owned(),
        message: "entry".to_owned(),
        fields: BTreeMap::new(),
        respect_runtime_log_level: true,
    };
    for _ in 0..MIN_LOG_MAX_ENTRIES {
        writer.append(request()).unwrap();
    }
    LOG_VISIBILITY_PARTIAL_FAILURE.set(true);
    assert_eq!(
        writer.append(request()).err().unwrap().raw_os_error(),
        Some(libc::ENOSPC)
    );
    writer.append(request()).unwrap();
    let visible_before = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    assert_eq!(
        visible_before["items"].as_array().unwrap().len(),
        MIN_LOG_MAX_ENTRIES as usize
    );
    drop(writer);
    policy.max_entries *= 2;
    let writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    let visible_after = list_logs_value(&dir, &state, Some("all"), None, 2_000).unwrap();
    assert_eq!(
        visible_after["items"], visible_before["items"],
        "acknowledged appends must not resurrect cropped records after a metadata short write"
    );
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_recovers_repeated_visibility_compaction_failure_with_bounded_journal() {
    let (dir, state) = writer_fixture("visibility-compaction-failure");
    let mut policy = ProductLogPolicy::load(&state).unwrap();
    policy.max_entries = MIN_LOG_MAX_ENTRIES;
    let mut writer = ProductLogWriter::open(dir.clone(), policy.clone()).unwrap();
    let request = || ProductLogAppendRequest {
        level: "error".to_owned(),
        message: "entry".to_owned(),
        fields: BTreeMap::new(),
        respect_runtime_log_level: true,
    };
    for _ in 0..MIN_LOG_MAX_ENTRIES as u64
        + PRODUCT_LOG_VISIBILITY_JOURNAL_MAX_BYTES / PRODUCT_LOG_VISIBILITY_RECORD_BYTES
        - 1
    {
        writer.append(request()).unwrap();
    }
    let journal = product_log_visibility_file(&dir);
    let blocked_compaction = journal.with_extension("bin.tmp");
    fs::create_dir(&blocked_compaction).unwrap();
    for _ in 0..3 {
        assert!(writer.append(request()).is_err());
    }
    drop(writer);
    fs::remove_dir(blocked_compaction).unwrap();
    let mut writer = ProductLogWriter::open(dir.clone(), policy).unwrap();
    writer.append(request()).unwrap();
    assert!(fs::metadata(journal).unwrap().len() <= PRODUCT_LOG_VISIBILITY_JOURNAL_MAX_BYTES);
    assert_eq!(count_log_file_entries(&dir).unwrap(), MIN_LOG_MAX_ENTRIES);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn log_readers_do_not_skip_the_active_segment_during_rotation() {
    for use_cursor in [false, true] {
        let (dir, state) = writer_fixture("reader-rotation");
        let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();
        for id in 1..=512 {
            runtime
                .append(
                    "error".to_owned(),
                    &format!("before-{id}"),
                    BTreeMap::new(),
                    true,
                )
                .unwrap();
        }
        let (start, started) = mpsc::channel();
        let (done, completed) = mpsc::channel();
        let worker_runtime = Arc::clone(&runtime);
        let worker = thread::spawn(move || {
            started.recv().unwrap();
            worker_runtime
                .append("error".to_owned(), "after-rotation", BTreeMap::new(), true)
                .unwrap();
            let _ = done.send(());
        });
        LOG_READER_AFTER_ENUMERATION.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                start.send(()).unwrap();
                completed
                    .recv_timeout(Duration::from_secs(2))
                    .expect("a reader must not block rotation while parsing");
            }));
        });
        let ids: Vec<u64> = if use_cursor {
            let batch =
                read_log_entry_batch_from_cursor(&dir, ProductLogScanCursor::start(), 0, 2000)
                    .unwrap();
            assert_eq!(batch.entries.len(), 512);
            let next = read_log_entry_batch_from_cursor(
                &dir,
                batch.state.cursor,
                batch.state.max_seen_id,
                2000,
            )
            .unwrap();
            assert_eq!(next.entries.len(), 1);
            assert_eq!(next.entries[0].id, 513);
            batch.entries.into_iter().map(|entry| entry.id).collect()
        } else {
            list_logs_value(&dir, &state, Some("all"), None, 2000).unwrap()["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["id"].as_u64().unwrap())
                .collect()
        };
        worker.join().unwrap();
        assert!(
            (512..=513).contains(&ids.len()),
            "reader lost the rotated segment: {ids:?}"
        );
        assert!(ids.iter().copied().eq(1..=ids.len() as u64));
        drop(runtime);
        fs::remove_dir_all(dir).unwrap();
    }
}
