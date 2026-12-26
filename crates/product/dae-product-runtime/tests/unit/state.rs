use super::*;

#[test]
fn cleanup_preserves_udp_diagnostics_without_blocking_a_clean_restart() {
    let report = json!({
        "status": "partial",
        "loaded_map_cleaned": true,
        "cleanup_steps": [{
            "name": "resident", "status": "timed_out",
            "active_udp_sessions_at_shutdown": 7,
            "active_udp_connections_at_shutdown": 2,
            "unrelated": "skip"
        }]
    });
    let error = cleanup_report_error(Some(&report)).unwrap();
    assert!(error.contains(r#""active_udp_sessions_at_shutdown":7"#));
    assert!(error.contains(r#""active_udp_connections_at_shutdown":2"#));
    assert!(!error.contains("unrelated"));
    assert!(cleanup_start_blocker_from_report(Some(&report)).is_none());
    assert!(cleanup_start_blocker_from_report(Some(&json!({}))).is_some());
    assert!(cleanup_report_error(Some(&json!({"status": "pass"}))).is_none());
}

#[test]
fn runtime_state_is_backend_agnostic() {
    let state = ProductRuntimeState::<u8>::default();
    assert!(state.runtime.is_none());
    assert_eq!(state.reload_count, 0);
    assert_eq!(state.cleanup.summary()["state"], "idle");
}

#[test]
fn cleanup_state_keeps_a_failed_start_blocker() {
    let mut cleanup = RuntimeCleanupState::default();
    cleanup.begin(3, "reload-replace");
    cleanup.finish(Some(json!({
        "status": "fail",
        "loaded_map_cleaned": false,
        "leftovers_after_cleanup": ["dae0"],
    })));
    assert_eq!(cleanup.summary()["state"], "failed");
    assert!(cleanup.last_start_blocker.is_some());
}
