use super::*;

#[test]
fn concurrent_cleanup_preserves_pending_and_failure_evidence_without_per_generation_keys() {
    let inventory = ResidentRuntimeCleanupInventory::default();
    let first = inventory.concurrent_reporter("dns");
    let second = inventory.concurrent_reporter("dns");
    first.finish(&json!({"status":"pass"}));
    assert_eq!(inventory.snapshot()["owners"]["dns"]["active"], 1);
    assert_eq!(inventory.snapshot()["status"], "fail");
    drop(second);
    for _ in 0..32 {
        inventory
            .concurrent_reporter("dns")
            .finish(&json!({"status":"pass"}));
    }
    let report = inventory.snapshot();
    assert_eq!(report["owners"].as_object().unwrap().len(), 1);
    assert_eq!(report["owners"]["dns"]["active"], 0);
    assert_eq!(report["owners"]["dns"]["completedTotal"], 34);
    assert_eq!(report["owners"]["dns"]["failedTotal"], 1);
    assert_eq!(report["status"], "fail");
}

#[test]
fn pending_and_dropped_reporters_fail_the_inventory() {
    let inventory = ResidentRuntimeCleanupInventory::default();
    let reporter = inventory.reporter("udp");
    assert_eq!(inventory.snapshot()["status"], "fail");
    drop(reporter);
    assert_eq!(inventory.snapshot()["status"], "fail");
    assert_eq!(
        inventory.snapshot()["owners"]["udp"]["error"],
        "runtime owner exited before publishing cleanup report"
    );
}

#[test]
fn completed_reporter_publishes_a_passing_owner_report() {
    let inventory = ResidentRuntimeCleanupInventory::default();
    inventory
        .reporter("udp")
        .finish(json!({"status": "pass", "sessions": 0}));
    assert_eq!(inventory.snapshot()["status"], "pass");
}

#[test]
fn forced_owner_cleanup_is_safe_but_not_graceful() {
    let inventory = ResidentRuntimeCleanupInventory::default();
    inventory.reporter("udp").finish(json!({
        "status": "pass",
        "safetyStatus": "pass",
        "graceful": false,
        "completionMode": "forced-bounded",
    }));

    let snapshot = inventory.snapshot();
    assert_eq!(snapshot["status"], "pass");
    assert_eq!(snapshot["safetyStatus"], "pass");
    assert_eq!(snapshot["graceful"], false);
    assert_eq!(snapshot["completionMode"], "forced-bounded");
}

#[test]
fn concurrent_outcomes_and_unknown_modes_cannot_be_overridden_by_diagnostics() {
    let inventory = ResidentRuntimeCleanupInventory::default();
    inventory
        .reporter("udp")
        .finish_with_mode(CleanupMode::Forced, json!({"graceful":true}));
    inventory
        .concurrent_reporter("dns")
        .finish(&json!({"status":"pass"}));
    let (mode, report) = inventory.snapshot_with_mode();
    assert_eq!(mode, CleanupMode::Forced);
    assert_eq!(report["owners"]["udp"]["graceful"], false);
    inventory
        .concurrent_reporter("dns")
        .finish(&json!({"status":"pass","completionMode":"unknown"}));
    assert_eq!(inventory.snapshot_with_mode().0, CleanupMode::Incomplete);
    assert_eq!(inventory.snapshot()["owners"]["dns"]["failedTotal"], 1);
}
