use super::*;

fn socket_addr(socket: &str) -> std::net::SocketAddr {
    socket.parse().unwrap()
}

fn expected_transport_network(transport: &str, socket: &str) -> String {
    resident_socket_network_name(transport, socket_addr(socket))
}

fn mapped_ipv4_socket_addr(octets: [u8; 4], port: u16) -> std::net::SocketAddr {
    let mut mapped = [0_u8; 16];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..16].copy_from_slice(&octets);
    std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::from(mapped)), port)
}

fn assert_log_field_from_json(fields: &Value, key: &str, value: &Value) {
    assert_eq!(fields[key], json!(product_log_field_value(value)), "{key}");
}

#[test]
pub(crate) fn log_scan_cursor_does_not_skip_ids_after_prune_rename() {
    let dir = std::env::temp_dir().join(format!(
        "daed-product-log-prune-cursor-{}",
        fastrand::u64(..)
    ));
    fs::create_dir_all(product_log_dir(&dir)).unwrap();
    let path = product_log_file(&dir);
    let mut initial = String::new();
    for id in 1..=510_u64 {
        initial.push_str(&format!(
            "{{\"id\":{id},\"ts\":\"2026-07-12T00:00:00Z\",\"level\":\"info\",\"message\":\"entry-{id:04}\",\"fields\":{{}}}}\n"
        ));
    }
    fs::write(&path, initial).unwrap();
    let cursor = ProductLogScanCursor::at_end(&dir).unwrap();
    let mut appended = fs::OpenOptions::new().append(true).open(&path).unwrap();
    for id in 511..=700_u64 {
        writeln!(
            appended,
            "{{\"id\":{id},\"ts\":\"2026-07-12T00:00:00Z\",\"level\":\"info\",\"message\":\"entry-{id:04}\",\"fields\":{{}}}}"
        )
        .unwrap();
    }
    appended.flush().unwrap();
    prune_log_file_with_settings(&path, 500, MIN_LOG_MAX_BYTES).unwrap();

    let mut ids = Vec::new();
    let scan = scan_log_entries_from_cursor(&dir, cursor, 510, |entry| {
        ids.push(log_entry_value(entry)["id"].as_u64().unwrap());
        Ok(())
    })
    .unwrap();

    assert!(scan.reset);
    assert_eq!(ids, (511..=700_u64).collect::<Vec<_>>());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn log_scan_batch_limits_scanned_lines_before_after_id() {
    const TOTAL_LINES: u64 = 1_024;
    const BATCH_LINES: usize = 32;

    let dir = std::env::temp_dir().join(format!(
        "daed-product-log-bounded-scan-{}",
        fastrand::u64(..)
    ));
    fs::create_dir_all(product_log_dir(&dir)).unwrap();
    let path = product_log_file(&dir);
    let mut contents = String::new();
    for id in 1..=TOTAL_LINES {
        contents.push_str(&format!(
            "{{\"id\":{id},\"ts\":\"2026-07-12T00:00:00Z\",\"level\":\"info\",\"message\":\"entry-{id:04}\",\"fields\":{{}}}}\n"
        ));
    }
    fs::write(path, contents).unwrap();

    let mut cursor = ProductLogScanCursor::start();
    let mut batches = 0_usize;
    loop {
        let batch = read_log_entry_batch_from_cursor(
            &dir,
            cursor,
            TOTAL_LINES.saturating_add(1),
            BATCH_LINES,
        )
        .unwrap();
        batches = batches.saturating_add(1);
        assert!(batch.entries.is_empty());
        cursor = batch.state.cursor;
        if batch.reached_eof {
            break;
        }
        assert!(batches <= TOTAL_LINES as usize / BATCH_LINES);
    }

    assert_eq!(batches, TOTAL_LINES as usize / BATCH_LINES + 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn product_json_log_timestamp_uses_local_offset_shape() {
    assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_product_log_timestamp_with_offset(2026, 7, 7, 10, 35, 12, 8 * 3_600),
        "2026-07-07T10:35:12+08:00"
    );
    assert_eq!(
        format_product_log_timestamp_with_offset(2026, 1, 2, 3, 4, 5, -(5 * 3_600 + 30 * 60)),
        "2026-01-02T03:04:05-05:30"
    );

    #[cfg(target_family = "unix")]
    {
        let line =
            encode_log_entry_json_line(1, "info", "local timestamp", &BTreeMap::new()).unwrap();
        let entry: Value = serde_json::from_slice(&line).unwrap();
        let ts = entry["ts"].as_str().unwrap();
        assert_eq!(ts.len(), "2026-07-07T10:35:12+08:00".len(), "{ts}");
        assert_eq!(&ts[4..5], "-", "{ts}");
        assert_eq!(&ts[7..8], "-", "{ts}");
        assert_eq!(&ts[10..11], "T", "{ts}");
        assert_eq!(&ts[13..14], ":", "{ts}");
        assert_eq!(&ts[16..17], ":", "{ts}");
        assert!(matches!(&ts[19..20], "+" | "-"), "{ts}");
        assert_eq!(&ts[22..23], ":", "{ts}");
        assert!(!ts.ends_with('Z'), "{ts}");
    }
}

#[test]
pub(crate) fn runtime_log_level_defaults_to_error() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();

    assert_eq!(current_runtime_log_level(&state).unwrap(), "error");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn product_log_writer_avoids_per_entry_db_open_and_chmod_work() {
    const APPENDS: u64 = 300;

    let dir = std::env::temp_dir().join(format!(
        "daed-product-log-io-baseline-{}",
        fastrand::u64(..)
    ));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();
    set_metadata(&state, "runtime_log_level", "error").unwrap();
    let _observation = observe_product_log_io(&dir, &state);
    let runtime = start_product_log_runtime_for_test(&dir, &state).unwrap();

    for id in 0..APPENDS {
        append_log_for_config(&dir, &state, "error", &format!("baseline-{id}")).unwrap();
    }

    let snapshot = product_log_io_test_snapshot();
    assert_eq!(snapshot.runtime_level_reads, 1);
    assert_eq!(snapshot.settings_reads, 1);
    assert_eq!(snapshot.append_opens, 1);
    assert_eq!(snapshot.file_permission_writes, 0);
    assert_eq!(snapshot.dir_permission_writes, 0);
    assert_eq!(snapshot.prune_rewrites, 0);
    assert_eq!(runtime.snapshot()["appendedTotal"], json!(APPENDS));
    assert_eq!(runtime.snapshot()["queueDepth"], json!(0));
    drop(runtime);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn resident_product_log_level_policy_is_explicit_by_event_class() {
    assert!(resident_event_hidden_from_product_log("tcp_worker_started"));
    assert!(resident_event_hidden_from_product_log("tcp_worker_stopped"));
    assert!(resident_event_hidden_from_product_log(
        "udp_session_manager_started"
    ));
    assert!(resident_event_hidden_from_product_log(
        "udp_session_manager_stopped"
    ));
    assert!(resident_event_hidden_from_product_log(
        "resident_health_checker_started"
    ));
    assert!(resident_event_hidden_from_product_log(
        "resident_health_scheduler_started"
    ));
    assert!(resident_event_hidden_from_product_log(
        "resident_health_scheduler_stopped"
    ));

    for event_name in [
        "tcp_listener_readiness_failed",
        "udp_socket_nonblocking_failed",
        "udp_session_manager_async_fd_failed",
    ] {
        assert_eq!(
            resident_event_product_log_level(event_name, &json!({"event": event_name})),
            "error",
            "{event_name}"
        );
    }

    for event_name in [
        "tcp_connection_failed",
        "tcp_accept_failed",
        "udp_packet_skipped",
        "udp_packet_dropped",
        "udp_exchange_failed",
        "dns_bind_query_failed",
        "resident_health_scheduler_task_failed",
    ] {
        assert_eq!(
            resident_event_product_log_level(event_name, &json!({"event": event_name})),
            "warn",
            "{event_name}"
        );
    }

    assert_eq!(
        resident_event_product_log_level(
            "tcp_connection_finished",
            &json!({"event": "tcp_connection_finished", "proxy_group": "egress_group"})
        ),
        "info"
    );
    assert_eq!(
        resident_event_product_log_level(
            "tcp_connection_finished",
            &json!({"event": "tcp_connection_finished"})
        ),
        "info"
    );
    assert_eq!(
        resident_event_product_log_level(
            "udp_packet_finished",
            &json!({"event": "udp_packet_finished"})
        ),
        "trace"
    );
    assert_eq!(
        resident_event_product_log_level(
            "udp_session_stopped",
            &json!({"event": "udp_session_stopped"})
        ),
        "info"
    );
    assert_eq!(
        resident_event_product_log_level(
            "dns_bind_listener_started",
            &json!({"event": "dns_bind_listener_started"})
        ),
        "info"
    );
    assert_eq!(
        resident_event_product_log_level(
            "resident_fatal_error",
            &json!({"event": "resident_fatal_error"})
        ),
        "error"
    );
    assert_eq!(
        resident_event_product_log_level(
            "resident_panic_error",
            &json!({"event": "resident_panic_error"})
        ),
        "error"
    );
}

#[test]
pub(crate) fn resident_trace_events_respect_runtime_trace_threshold() {
    const TCP_ROUTE_CHOSEN: &str = "tcp_route_chosen";
    const TCP_ROUTE_OUTBOUND: &str = "trace_outbound";
    const TCP_ROUTE_DIAL_TARGET: &str = "example.com:443";
    const TCP_ROUTE_ORIGINAL_DST: &str = "198.51.100.7:443";

    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();

    for event_name in [
        "tcp_route_chosen",
        "udp_route_chosen",
        "dns_path_chosen",
        "udp_packet_finished",
    ] {
        assert_eq!(
            dataplane::facade::EventSpec::resolve(event_name, Default::default())
                .unwrap()
                .level,
            "trace"
        );
        assert_eq!(
            resident_event_product_log_level(event_name, &json!({"event": event_name})),
            "trace",
            "{event_name}"
        );
    }

    let tcp_route_network = expected_transport_network("tcp", TCP_ROUTE_ORIGINAL_DST);
    let tcp_route_event = json!({
        "event": TCP_ROUTE_CHOSEN,
        "network": tcp_route_network,
        "outbound": TCP_ROUTE_OUTBOUND,
        "dial_target": TCP_ROUTE_DIAL_TARGET,
        "original_dst": TCP_ROUTE_ORIGINAL_DST
    });

    set_metadata(&state, "runtime_log_level", "debug").unwrap();
    dispatch_resident_event_product_log(&dir, &state, &tcp_route_event, false).unwrap();
    let debug_all = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    assert_eq!(debug_all["items"].as_array().unwrap().len(), 0);

    set_metadata(&state, "runtime_log_level", "trace").unwrap();
    dispatch_resident_event_product_log(&dir, &state, &tcp_route_event, false).unwrap();
    let trace = list_logs_value(&dir, &state, Some("trace"), None, 500).unwrap();
    let trace_items = trace["items"].as_array().unwrap();
    assert_eq!(trace_items.len(), 1, "{trace}");
    assert_eq!(trace_items[0]["level"], json!("trace"));
    assert_eq!(
        trace_items[0]["message"],
        json!("resident dataplane tcp route chosen")
    );
    assert_log_field_from_json(
        &trace_items[0]["fields"],
        "event",
        &tcp_route_event["event"],
    );
    assert_log_field_from_json(
        &trace_items[0]["fields"],
        "network",
        &tcp_route_event["network"],
    );
    assert_log_field_from_json(
        &trace_items[0]["fields"],
        "outbound",
        &tcp_route_event["outbound"],
    );

    for level in ["debug", "info", "error"] {
        let filtered = list_logs_value(&dir, &state, Some(level), None, 500).unwrap();
        assert_eq!(filtered["items"].as_array().unwrap().len(), 0, "{level}");
    }

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn log_store_initialization_repairs_existing_jsonl_permissions() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    fs::create_dir_all(product_log_dir(&dir)).unwrap();
    let log_file = product_log_file(&dir);
    fs::write(
        &log_file,
        "{\"id\":1,\"ts\":\"2026-06-03T00:00:00Z\",\"level\":\"info\",\"message\":\"existing\"}\n\
         {\"id\":2,\"ts\":\"2026-06-03T00:00:01Z\",\"level\":\"info\",\"message\":\"[Startup] Finished\"}\n\
         {\"id\":3,\"ts\":\"2026-06-03T00:00:02Z\",\"level\":\"info\",\"message\":\"[Reload] Finished\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&log_file, fs::Permissions::from_mode(0o644)).unwrap();
    }

    initialize_log_store(&dir, &state).unwrap();

    let retained = fs::read_to_string(&log_file).unwrap();
    assert!(!retained.contains("\"message\":\"existing\""), "{retained}");
    assert!(
        retained.contains("\"message\":\"[Startup] Finished\""),
        "{retained}"
    );
    assert!(
        retained.contains("\"message\":\"[Reload] Finished\""),
        "{retained}"
    );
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
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_cycle_log_reset_preserves_startup_and_reload_logs() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    initialize_log_store(&dir, &state).unwrap();
    set_metadata(&state, "runtime_log_level", "error").unwrap();
    append_log_for_config(&dir, &state, "error", "ordinary runtime log").unwrap();
    append_lifecycle_log_for_config(&dir, &state, "info", "[Startup] Finished").unwrap();
    append_lifecycle_log_for_config(&dir, &state, "info", "[Reload] Finished").unwrap();

    refresh_log_policy_and_reset_runtime_cycle_logs(&dir, &state, None).unwrap();

    let logs = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = logs["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{logs}");
    assert_eq!(items[0]["message"], json!("[Startup] Finished"));
    assert_eq!(items[0]["fields"]["lifecycle"], json!("startup"));
    assert_eq!(items[1]["message"], json!("[Reload] Finished"));
    assert_eq!(items[1]["fields"]["lifecycle"], json!("reload"));
    fs::remove_dir_all(dir).unwrap();
}

#[path = "logs/events.rs"]
mod events;
#[path = "logs/filtering.rs"]
mod filtering;
