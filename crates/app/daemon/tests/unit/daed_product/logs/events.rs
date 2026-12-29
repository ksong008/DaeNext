use super::*;

#[test]
pub(crate) fn resident_events_are_bridged_to_product_logs_with_runtime_level_filter() {
    const FLOW_DIAL_TARGET: &str = "flow-dial-target";
    const FLOW_FAILED_SOURCE: &str = "flow-failed-source";
    const FLOW_FAILED_TARGET: &str = "flow-failed-target";
    const FLOW_FAILED_ERROR: &str = "sample failure";
    const FLOW_ACCEPT_ERROR: &str = "accept failure";
    const FLOW_OUTBOUND: &str = "flow-outbound";
    const FLOW_POLICY: &str = "fixed";
    const FLOW_DIALER: &str = "flow-dialer";
    const FLOW_PID: u32 = 1;
    const FLOW_DSCP: u8 = 2;
    const FLOW_PROCESS: &str = "flow-process";
    const FLOW_MAC: &str = "flow-mac";
    let flow_source_addr = mapped_ipv4_socket_addr([192, 0, 2, 10], 49480);
    let flow_source = flow_source_addr.to_string();
    let flow_source_display = resident_socket_addr_display(flow_source_addr);
    let flow_destination_addr = mapped_ipv4_socket_addr([198, 51, 100, 50], 5222);
    let flow_destination = flow_destination_addr.to_string();
    let flow_destination_display = resident_socket_addr_display(flow_destination_addr);
    let udp_flow_source_addr = mapped_ipv4_socket_addr([192, 0, 2, 20], 61306);
    let udp_flow_source = udp_flow_source_addr.to_string();
    let udp_flow_source_display = resident_socket_addr_display(udp_flow_source_addr);
    let udp_flow_destination_addr = mapped_ipv4_socket_addr([203, 0, 113, 209], 443);
    let udp_flow_destination = udp_flow_destination_addr.to_string();
    let udp_flow_destination_display = resident_socket_addr_display(udp_flow_destination_addr);
    let tcp_event_network = expected_transport_network("tcp", "[2001:db8::1]:443");
    let udp_event_network = expected_transport_network("udp", "[2001:db8::2]:443");
    let tcp_execution_descriptor = json!({
        "schemaVersion": 1,
        "executor": "tcp-relay",
        "capability": "stream-transport",
        "network": "tcp",
        "securityUnderlay": "boringssl",
        "protocolFraming": "vless",
        "transportUnderlay": "tcp",
        "graphId": "resident-graph:tcp-sample"
    });
    let udp_execution_descriptor = json!({
        "schemaVersion": 1,
        "executor": "packet-relay",
        "capability": "packet-transport",
        "network": "udp",
        "packetSemantics": "xudp",
        "securityUnderlay": "boringssl",
        "protocolFraming": "vless",
        "transportUnderlay": "tcp",
        "graphId": "resident-graph:udp-sample"
    });

    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    set_metadata(&state, "runtime_log_level", "info").unwrap();
    initialize_log_store(&dir, &state).unwrap();

    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({"event": "tcp_worker_started", "proxy_count": 2, "dial_mode": "tls"}),
        true,
    )
    .unwrap();
    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({
            "event": "tcp_connection_finished",
            "peer": "ignored-flow-source",
            "bytes_client_to_proxy": 128
        }),
        false,
    )
    .unwrap();
    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({
            "event": "tcp_connection_failed",
            "peer": FLOW_FAILED_SOURCE,
            "dial_target": FLOW_FAILED_TARGET,
            "error": FLOW_FAILED_ERROR
        }),
        false,
    )
    .unwrap();
    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({"event": "tcp_accept_failed", "error": FLOW_ACCEPT_ERROR}),
        false,
    )
    .unwrap();

    let all = list_logs_value(&dir, &state, Some("all"), None, 500).unwrap();
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{all}");
    assert_eq!(items[0]["fields"]["bytes_client_to_proxy"], "128");
    let items = &items[1..];
    assert_eq!(
        items[0]["message"],
        json!(format!(
            "{FLOW_FAILED_SOURCE} <-> {FLOW_FAILED_TARGET} failed"
        ))
    );
    assert_eq!(items[0]["level"], json!("warn"));
    assert_eq!(items[0]["fields"]["error"], json!("[redacted]"));
    assert!(items[0]["fields"].get("network").is_none());
    assert_eq!(items[0]["fields"]["event"], "tcp_connection_failed");
    assert_eq!(
        items[1]["message"],
        json!("resident dataplane tcp accept failed")
    );
    assert_eq!(items[1]["level"], json!("warn"));
    assert_eq!(items[1]["fields"]["error"], json!("[redacted]"));

    set_metadata(&state, "runtime_log_level", "trace").unwrap();
    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({
            "event": "tcp_connection_finished",
            "peer": &flow_source,
            "original_dst": &flow_destination,
            "dial_target": FLOW_DIAL_TARGET,
            "sniffed_domain": "",
            "network": tcp_event_network,
            "bytes_client_to_proxy": 256,
            "node_tag": FLOW_DIALER,
            "proxy_group": FLOW_OUTBOUND,
            "group_policy": FLOW_POLICY,
            "pid": FLOW_PID,
            "dscp": FLOW_DSCP,
            "pname": FLOW_PROCESS,
            "mac": FLOW_MAC,
            "executionDescriptor": tcp_execution_descriptor.clone(),
            "legacyExecution": "async-proxy-tls"
        }),
        false,
    )
    .unwrap();
    dispatch_resident_event_product_log(
        &dir,
        &state,
        &json!({
            "event": "udp_packet_finished",
            "peer": &udp_flow_source,
            "original_dst": &udp_flow_destination,
            "network": udp_event_network,
            "request_len": 64,
            "response_len": 128,
            "executionDescriptor": udp_execution_descriptor.clone(),
            "legacyExecution": "vless-xudp"
        }),
        false,
    )
    .unwrap();
    let info = list_logs_value(&dir, &state, Some("info"), None, 500).unwrap();
    let info_items = info["items"].as_array().unwrap();
    let tcp = info_items.last().unwrap();
    assert_eq!(
        tcp["message"],
        json!(format!("{flow_source_display} <-> {FLOW_DIAL_TARGET}"))
    );
    assert_eq!(tcp["fields"]["event"], "tcp_connection_finished");
    assert_eq!(
        tcp["fields"]["network"],
        json!(expected_transport_network("tcp", &flow_destination))
    );
    assert_eq!(tcp["fields"]["outbound"], json!(FLOW_OUTBOUND));
    assert_eq!(tcp["fields"]["policy"], json!(FLOW_POLICY));
    assert_eq!(tcp["fields"]["dialer"], json!(FLOW_DIALER));
    assert_eq!(tcp["fields"]["ip"], json!(flow_destination_display));
    assert_eq!(tcp["fields"]["sniffed"], json!(""));
    assert_eq!(tcp["fields"]["pid"], json!(FLOW_PID.to_string()));
    assert_eq!(tcp["fields"]["dscp"], json!(FLOW_DSCP.to_string()));
    assert_eq!(tcp["fields"]["pname"], json!(FLOW_PROCESS));
    assert_eq!(tcp["fields"]["mac"], json!(FLOW_MAC));
    for key in [
        "executor",
        "capability",
        "securityUnderlay",
        "protocolFraming",
        "transportUnderlay",
    ] {
        assert_log_field_from_json(&tcp["fields"], key, &tcp_execution_descriptor[key]);
    }
    assert!(tcp["fields"].get("graphId").is_none());
    assert!(tcp["fields"].get("legacyExecution").is_none());

    let mut legacy_fields = BTreeMap::new();
    legacy_fields.insert("event".to_owned(), "tcp_connection_finished".to_owned());
    legacy_fields.insert("peer".to_owned(), "legacy-flow-source".to_owned());
    append_log_fields_for_config(
        &dir,
        &state,
        "debug",
        "resident dataplane tcp connection finished",
        legacy_fields,
    )
    .unwrap();
    let debug = list_logs_value(&dir, &state, Some("all"), None, 2).unwrap();
    let items = debug["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{debug}");
    assert_eq!(
        items[0]["message"],
        json!(format!(
            "{udp_flow_source_display} <-> {udp_flow_destination_display}"
        ))
    );
    assert_eq!(
        items[0]["fields"]["network"],
        json!(expected_transport_network("udp", &udp_flow_destination))
    );
    assert_eq!(
        items[0]["fields"]["ip"],
        json!(udp_flow_destination_display)
    );
    for key in ["executor", "capability", "packetSemantics"] {
        assert_log_field_from_json(&items[0]["fields"], key, &udp_execution_descriptor[key]);
    }
    assert!(items[0]["fields"].get("graphId").is_none());
    assert_eq!(items[0]["fields"]["request_len"], "64");
    assert_eq!(items[0]["level"], "trace");
    assert_eq!(
        items[1]["message"],
        json!("resident dataplane tcp connection finished")
    );

    clear_resident_event_product_log_sink();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn resident_product_log_fields_hide_internal_graph_ids() {
    let source_octets = [192, 0, 2, 30];
    let source_addr = mapped_ipv4_socket_addr(source_octets, 61306);
    let source_display = source_addr.to_string();
    let normalized_source_display = resident_socket_addr_display(source_addr);
    let packet_session = json!({
        "schemaVersion": 1,
        "manager": "resident-udp-session-manager",
        "graphId": "resident-graph:internal",
        "graphIdentityHash": "sha256:internal",
        "graphLinkHash": "sha256:internal-link",
        "outbound": "egress_group",
        "packetSemantics": "xudp",
        "sourceDisplay": &source_display
    });
    let fields = resident_event_product_log_fields(
        "udp_session_stopped",
        &json!({
            "event": "udp_session_stopped",
            "graphId": "resident-graph:internal",
            "packetSession": packet_session
        }),
    );

    assert!(!fields.contains_key("graphId"));
    let sanitized_packet_session: Value = serde_json::from_str(fields["packetSession"].as_str())
        .unwrap_or_else(|err| panic!("packetSession should be serialized JSON: {err}"));
    assert!(sanitized_packet_session.get("graphId").is_none());
    assert!(sanitized_packet_session.get("graphIdentityHash").is_none());
    assert!(sanitized_packet_session.get("graphLinkHash").is_none());
    assert_eq!(
        sanitized_packet_session["outbound"],
        json!(product_log_field_value(&packet_session["outbound"]))
    );
    assert_eq!(
        sanitized_packet_session["packetSemantics"],
        json!(product_log_field_value(&packet_session["packetSemantics"]))
    );
    assert_eq!(
        sanitized_packet_session["sourceDisplay"],
        json!(normalized_source_display)
    );
}
#[test]
fn vision_flow_logs_preserve_command_and_actual_raw_io_evidence() {
    let mut event = json!({
        "event": "tcp_connection_finished",
        "vision_unpadding_blocks": 3,
        "vision_direct_command_seen": true,
        "vision_end_command_seen": false,
        "vision_raw_uplink_bytes": 42,
        "vision_raw_downlink_bytes": 64
    });
    let fields = resident_event_product_log_fields("tcp_connection_finished", &event);
    assert_eq!(fields["vision_direct_command_seen"], "true");
    assert_eq!(fields["vision_end_command_seen"], "false");
    assert_eq!(fields["vision_raw_uplink_bytes"], "42");
    assert_eq!(fields["vision_raw_downlink_bytes"], "64");
    event["vision_unpadding_blocks"] = json!(0);
    let fields = resident_event_product_log_fields("tcp_connection_finished", &event);
    assert!(!fields.keys().any(|key| key.starts_with("vision_")));
}

// Explicit acceptance fixture, independent of the product registry at runtime.
// Exercise the final projection and policy filter, including the legacy JSON
// path, without coalescing rows or relying on a background writer.
#[test]
fn log_contract_capture_matrix() {
    let expected = [
        ("health_transition", "warn", false),
        ("probe_detail", "debug", false),
        ("tcp_listener_nonblocking_failed", "error", false),
        ("tcp_async_listener_adopt_failed", "error", false),
        ("tcp_listener_readiness_failed", "error", false),
        ("tcp_admission_failed", "error", false),
        ("tcp_flow_commit_failed", "warn", false),
        ("tcp_accept_failed", "warn", false),
        ("tcp_route_chosen", "trace", false),
        ("tcp_connection_finished", "info", false),
        ("tcp_connection_blocked", "info", false),
        ("tcp_connection_failed", "warn", false),
        ("tcp_worker_started", "debug", true),
        ("tcp_worker_stopped", "debug", true),
        ("udp_socket_nonblocking_failed", "error", false),
        ("udp_session_manager_async_fd_failed", "error", false),
        ("udp_recvmmsg_fallback", "debug", false),
        ("udp_receive_failed", "warn", false),
        ("udp_packet_skipped", "warn", false),
        ("udp_packet_dropped", "warn", false),
        ("udp_route_chosen", "trace", false),
        ("udp_session_started", "debug", false),
        ("udp_session_stopped", "info", false),
        ("udp_packet_finished", "trace", false),
        ("udp_reply_failed", "warn", false),
        ("udp_exchange_failed", "warn", false),
        ("udp_session_manager_started", "debug", true),
        ("udp_session_manager_stopped", "debug", true),
        ("udp_dns_packet_finished", "trace", false),
        ("dns_bind_listener_start_failed", "error", false),
        ("dns_bind_listener_started", "info", false),
        ("dns_bind_listener_stopped", "info", false),
        ("dns_bind_listener_task_failed", "warn", false),
        ("dns_bind_runtime_stopped", "debug", false),
        ("dns_bind_admission_wait", "debug", false),
        ("dns_bind_accept_failed", "warn", false),
        ("dns_bind_receive_failed", "warn", false),
        ("dns_bind_overloaded", "warn", false),
        ("dns_bind_dispatch_unavailable", "warn", false),
        ("dns_bind_query_finished", "debug", false),
        ("dns_bind_response_send_failed", "warn", false),
        ("dns_bind_query_failed", "warn", false),
        ("dns_path_chosen", "trace", false),
        ("dns_resources_stopped", "debug", false),
        ("resident_health_scheduler_task_failed", "warn", false),
        ("resident_health_scheduler_started", "debug", true),
        ("resident_health_scheduler_stopped", "debug", true),
        ("resident_health_checker_started", "debug", true),
        ("retired_resource_tasks_joined", "warn", false),
        ("udp_admission_failed", "warn", false),
        ("udp_reply_dropped", "warn", false),
        ("dns_reply_dropped", "warn", false),
    ];
    let dir = std::env::temp_dir().join(format!("daed-log-matrix-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    initialize_log_store(&dir, &state).unwrap();
    let levels = ["error", "warn", "info", "debug", "trace"];
    for (rank, level) in levels.into_iter().enumerate() {
        set_metadata(&state, "runtime_log_level", level).unwrap();
        let mut visible = Vec::new();
        for (code, target, hidden) in expected {
            let event = json!({"event": code});
            assert_eq!(
                resident_event_product_log_level(code, &event),
                target,
                "{code}"
            );
            assert_eq!(
                resident_event_hidden_from_product_log(code),
                hidden,
                "{code}"
            );
            dispatch_resident_event_product_log(&dir, &state, &event, false).unwrap();
            if !hidden && levels[..=rank].contains(&target) {
                visible.push((code, target));
            }
        }
        let page = list_logs_value(&dir, &state, None, None, 500).unwrap();
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), visible.len(), "capture {level}");
        for (row, (code, target)) in rows.iter().zip(visible) {
            assert_eq!(row["fields"]["event"], code);
            assert_eq!(row["level"], target);
            assert!(row["fields"]["category"].is_string() && row["fields"]["stage"].is_string());
        }
        clear_log_file(&dir).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}
