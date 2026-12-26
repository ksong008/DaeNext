use super::*;

#[test]
fn moving_average_uses_the_first_sample_then_applies_ema() {
    assert_eq!(update_moving_average(0, 80), 80);
    assert_eq!(update_moving_average(80, 40), 60);
    assert_eq!(update_moving_average(i64::MAX, i64::MAX), i64::MAX);
}

#[test]
fn restored_and_live_health_samples_share_moving_average_semantics() {
    let network = NetworkType::TCP4;
    let mut restored = Dialer::new("restored", "fixture");
    restored.restore_health_snapshot(
        network,
        DialerHealthSnapshot {
            latency_ms: Some(80),
            alive: true,
            checked_at_unix: 1,
            health_state: HealthState::Alive,
            last_success_at_unix: 1,
            last_failure_at_unix: 0,
            last_unknown_at_unix: 0,
        },
    );
    let mut live = Dialer::new("live", "fixture");
    live.record_check_result(network, Some(80), 1);

    assert_eq!(restored.collection(network).unwrap().moving_average_ms, 80);
    assert_eq!(live.collection(network).unwrap().moving_average_ms, 80);
}
