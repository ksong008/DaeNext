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

#[test]
fn owner_detail_and_restart_eligibility_are_separate() {
    let report = json!({"resource_release":{"tuicOwners":false,"hysteria2Owners":true,"juicityOwners":false},
        "tuic_owners":{"activeOwners":1,"ignored":123}});
    let details = release_details::owner_failures(&report);
    assert_eq!(details["tuic"], json!({"activeOwners":1}));
    assert_eq!(details["juicity"]["snapshotMissing"], true);
    assert!(!details.contains_key("hysteria2"));
    let mut report = json!({"status":"fail","loaded_map_cleaned":true,"cleanup_steps":[{
        "name":"resident","status":"fail","resource_release":{"tuicOwners":false},"tuic_owners":{"activeOwners":1}}]});
    assert!(
        cleanup_report_error(Some(&report))
            .unwrap()
            .contains("activeOwners")
    );
    assert!(cleanup_start_blocker_from_report(Some(&report)).is_none());
    report["cleanup_command_timed_out"] = json!(true);
    assert!(cleanup_start_blocker_from_report(Some(&report)).is_some());
}

#[test]
fn stale_apply_cannot_mutate_committed_state_or_erase_a_failure() {
    let mut state = ProductRuntimeState::<()>::default();
    let old = state.begin_apply_generation();
    let new = state.begin_apply_generation();
    assert!(!state.set_apply_generation_phase(&old, "stopped"));
    assert!(state.finish_apply_generation(&new, "failed", Some(("lost", "failed")), true));
    assert!(!state.finish_apply_generation(&old, "committed", None, false));
    assert!(state.active_generation.is_none());
    assert_eq!(state.last_error.as_deref(), Some("lost"));
    assert!(state.apply.reconciliation_required());
    let recovered = state.begin_apply_generation();
    assert!(state.finish_apply_generation(&recovered, "committed", None, false));
    assert_eq!(state.active_generation, Some(recovered));
    assert!(state.last_error.is_none());
    assert!(!state.apply.reconciliation_required());
}
