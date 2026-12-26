use super::*;

#[test]
fn cleanup_classes_and_forced_components_are_counted_independently() {
    let metrics = ProxiedDoh3CleanupMetrics::default();
    metrics.record(ProxiedDoh3CleanupMetricObservation {
        endpoint_forced_drop: false,
        driver_aborted: false,
        bridge_aborted: false,
        failed: false,
    });
    metrics.record(ProxiedDoh3CleanupMetricObservation {
        endpoint_forced_drop: true,
        driver_aborted: true,
        bridge_aborted: true,
        failed: false,
    });
    metrics.record(ProxiedDoh3CleanupMetricObservation {
        endpoint_forced_drop: false,
        driver_aborted: true,
        bridge_aborted: false,
        failed: true,
    });

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["completedTotal"], 3);
    assert_eq!(snapshot["completionClasses"]["graceful"], 1);
    assert_eq!(snapshot["completionClasses"]["forced"], 1);
    assert_eq!(snapshot["completionClasses"]["failed"], 1);
    assert_eq!(snapshot["forcedComponents"]["endpointDrop"], 1);
    assert_eq!(snapshot["forcedComponents"]["driverAbort"], 2);
    assert_eq!(snapshot["forcedComponents"]["bridgeAbort"], 1);
}

#[test]
fn cleanup_classes_are_queryable_from_the_runtime_snapshot() {
    let metrics = ResidentDataplaneMetrics::default();
    metrics.record_proxied_doh3_cleanup(ProxiedDoh3CleanupMetricObservation::new(
        true, true, false, false,
    ));

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["proxiedDoh3Cleanup"]["completedTotal"], 1);
    assert_eq!(
        snapshot["proxiedDoh3Cleanup"]["completionClasses"]["forced"],
        1
    );
    assert_eq!(
        snapshot["proxiedDoh3Cleanup"]["forcedComponents"]["endpointDrop"],
        1
    );
    assert_eq!(
        snapshot["proxiedDoh3Cleanup"]["forcedComponents"]["driverAbort"],
        1
    );
}
