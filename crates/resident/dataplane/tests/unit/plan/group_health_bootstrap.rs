use super::*;

#[test]
fn bootstrap_transitions_from_pending_to_first_alive_without_waiting_for_completion() {
    let bootstrap = ResidentGroupHealthBootstrap::new(2);
    bootstrap.begin();
    bootstrap.observe(0, HealthState::Dead);
    assert_eq!(bootstrap.snapshot_json()["state"], json!("pending"));
    bootstrap.observe(1, HealthState::Alive);
    assert_eq!(bootstrap.snapshot_json()["state"], json!("has-alive"));
    assert_eq!(bootstrap.snapshot_json()["aliveCandidates"], json!(1));
    bootstrap.complete(false);
    assert_eq!(bootstrap.snapshot_json()["completed"], json!(true));
}

#[test]
fn bootstrap_reports_completed_no_alive_and_cancelled() {
    let bootstrap = ResidentGroupHealthBootstrap::new(1);
    bootstrap.begin();
    bootstrap.observe(0, HealthState::Dead);
    bootstrap.complete(false);
    assert_eq!(
        bootstrap.snapshot_json()["state"],
        json!("completed-no-alive")
    );

    bootstrap.begin();
    bootstrap.complete(true);
    assert_eq!(bootstrap.snapshot_json()["state"], json!("cancelled"));
}

#[test]
fn bootstrap_begin_does_not_report_a_seed_as_a_current_probe_result() {
    let bootstrap = ResidentGroupHealthBootstrap::new(1);
    bootstrap.observe(0, HealthState::Alive);
    assert_eq!(bootstrap.snapshot_json()["state"], json!("not-started"));

    bootstrap.begin();
    let snapshot = bootstrap.snapshot_json();
    assert_eq!(snapshot["state"], json!("pending"));
    assert_eq!(snapshot["observedCandidates"], json!(0));
    assert_eq!(snapshot["aliveCandidates"], json!(0));
    assert_eq!(snapshot["firstAliveElapsedMillis"], Value::Null);
}
