use super::*;

fn balanced_profile() -> ResidentDnsTcpUdpHedgeProfile {
    ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced)
        .tcp_udp_hedge()
}

#[test]
fn tcp_udp_hedge_uses_profile_initial_delay_until_learning_is_bounded() {
    let registry = ResidentDnsTcpUdpHedgeRegistry::default();
    let profile = balanced_profile();

    assert_eq!(registry.delay(7, profile), Duration::from_millis(400));
    for _ in 0..profile.learning_samples() {
        registry.record_udp_success(7, Duration::from_millis(10), profile);
    }
    assert_eq!(registry.delay(7, profile), Duration::from_millis(300));
}

#[test]
fn tcp_udp_hedge_tracks_the_upper_normal_latency_without_exceeding_profile_bounds() {
    let registry = ResidentDnsTcpUdpHedgeRegistry::default();
    let profile = balanced_profile();

    for sample_millis in [320, 350, 380, 410].into_iter().cycle().take(32) {
        registry.record_udp_success(11, Duration::from_millis(sample_millis), profile);
    }
    let delay = registry.delay(11, profile);
    assert!(delay >= Duration::from_millis(350), "{delay:?}");
    assert!(delay <= profile.maximum_delay(), "{delay:?}");
}

#[test]
fn tcp_udp_hedge_does_not_train_on_retry_scale_successes() {
    let registry = ResidentDnsTcpUdpHedgeRegistry::default();
    let profile = balanced_profile();

    for _ in 0..profile.learning_samples() {
        registry.record_udp_success(19, Duration::from_millis(350), profile);
    }
    registry.record_udp_success(19, Duration::from_secs(2), profile);
    registry.record_udp_success(19, Duration::from_secs(2), profile);
    assert_eq!(registry.delay(19, profile), Duration::ZERO);
    assert_eq!(registry.delay(19, profile), profile.minimum_delay());
    assert!(registry.delay(19, profile) >= Duration::from_millis(350));
}
