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

#[tokio::test]
async fn initial_wait_is_family_specific_bounded_and_only_for_the_first_round() {
    let gate = ResidentGroupHealthBootstrap::new(2);
    gate.begin();
    let wait = gate.initial_wait(NetworkType::TCP4, true).unwrap();
    gate.observe_tcp(0, NetworkType::TCP6, HealthState::Alive);
    assert!(gate.initial_wait(NetworkType::TCP4, false).is_none());
    assert!(gate.tcp_initializing(NetworkType::TCP4, true));
    gate.observe_tcp(0, NetworkType::TCP4, HealthState::Dead);
    gate.observe_tcp(0, NetworkType::TCP4, HealthState::Dead);
    assert!(gate.tcp_initializing(NetworkType::TCP4, true));
    gate.observe_tcp(1, NetworkType::TCP4, HealthState::Dead);
    tokio::time::timeout(Duration::from_millis(100), wait)
        .await
        .unwrap();
    assert!(gate.initial_wait(NetworkType::TCP4, true).is_none());
    gate.complete(false);
    assert!(gate.initial_wait(NetworkType::TCP4, false).is_none());
    gate.begin();
    let waiting = gate.initial_wait(NetworkType::TCP6, true).unwrap();
    gate.complete(true);
    tokio::time::timeout(Duration::from_millis(100), waiting)
        .await
        .unwrap();
}

#[tokio::test]
async fn initial_wait_releases_when_first_family_is_ready() {
    let gate = ResidentGroupHealthBootstrap::new(2);
    gate.begin();
    let future = gate.initial_wait(NetworkType::TCP4, true).unwrap();
    let publish = async {
        tokio::task::yield_now().await;
        gate.observe_tcp(1, NetworkType::TCP4, HealthState::Alive);
    };
    let (result, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(100), future),
        publish
    );
    result.unwrap();
    assert!(gate.initial_wait(NetworkType::TCP4, true).is_none());
    assert!(gate.initial_wait(NetworkType::TCP6, true).is_some());
}

#[tokio::test]
async fn excess_waiters_fail_fast_and_timeout_releases_admission() {
    let gate = ResidentGroupHealthBootstrap::new(1);
    let slots = tokio::sync::Semaphore::new(2);
    gate.begin();
    let wait =
        || gate.initial_wait_with_limit(NetworkType::TCP4, true, &slots, Duration::from_millis(25));
    let a = wait().unwrap();
    let b = wait().unwrap();
    assert!(wait().is_none());
    drop(b);
    assert_eq!(slots.available_permits(), 1);
    tokio::time::timeout(Duration::from_millis(500), a)
        .await
        .unwrap();
    assert_eq!(slots.available_permits(), 2);
    gate.complete(false);
    assert!(wait().is_none());
}
