use super::*;

#[test]
fn tcp_connection_guard_closes_on_drop() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    {
        let _guard = ResidentTcpConnectionGuard::new(Arc::clone(&metrics));
        assert_eq!(metrics.active_tcp_connections.load(Ordering::Relaxed), 1);
    }
    assert_eq!(metrics.active_tcp_connections.load(Ordering::Relaxed), 0);
}

#[test]
fn udp_activity_guard_closes_on_drop() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    {
        let _guard = ResidentUdpActivityGuard::new(Arc::clone(&metrics));
        assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 1);
    }
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
}

#[test]
fn udp_response_validation_metrics_keep_drops_and_compatibility_visible() {
    let metrics = ResidentDataplaneMetrics::default();
    metrics.udp_response_validated();
    metrics.udp_response_compatibility_unverified();
    metrics.udp_response_dropped(512);
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["udpResponseValidated"], 1);
    assert_eq!(snapshot["udpResponseCompatibilityUnverified"], 1);
    assert_eq!(snapshot["udpResponseDropped"], 1);
    assert_eq!(snapshot["udpResponseDroppedBytes"], 512);
}

#[test]
fn unavailable_udp_generation_pins_are_visible_without_dynamic_labels() {
    let metrics = ResidentDataplaneMetrics::default();
    metrics.udp_generation_pin_unavailable();
    metrics.udp_generation_pin_unavailable();

    assert_eq!(metrics.snapshot()["udpGenerationPinUnavailable"], 2);
}

#[test]
fn ss2022_replay_metrics_aggregate_sessions_and_release_current_state() {
    let metrics = ResidentDataplaneMetrics::default();
    let first = Ss2022UdpReplayMetricsSnapshot {
        active_windows: 2,
        retained_sessions: 2,
        estimated_bytes: 1200,
        high_water_retained_sessions: 2,
        high_water_estimated_bytes: 1200,
        replay_rejections: 1,
        ..Ss2022UdpReplayMetricsSnapshot::default()
    };
    let second = Ss2022UdpReplayMetricsSnapshot {
        active_windows: 1,
        quarantined_sessions: 1,
        retained_sessions: 2,
        estimated_bytes: 800,
        high_water_retained_sessions: 2,
        high_water_estimated_bytes: 1200,
        replay_rejections: 2,
        lru_evictions: 1,
        ..Ss2022UdpReplayMetricsSnapshot::default()
    };
    metrics.observe_ss2022_replay(Ss2022UdpReplayMetricsSnapshot::default(), first);
    metrics.observe_ss2022_replay(first, second);
    let live = metrics.snapshot();
    assert_eq!(live["ss2022Replay"]["activeWindowsCurrent"], 1);
    assert_eq!(live["ss2022Replay"]["quarantinedSessionsCurrent"], 1);
    assert_eq!(live["ss2022Replay"]["retainedSessionsCurrent"], 2);
    assert_eq!(live["ss2022Replay"]["retainedSessionsMaximum"], 2);
    assert_eq!(live["ss2022Replay"]["estimatedBytesCurrent"], 800);
    assert_eq!(live["ss2022Replay"]["estimatedBytesMaximum"], 1200);
    assert_eq!(live["ss2022Replay"]["replayRejections"], 2);
    assert_eq!(live["ss2022Replay"]["lruEvictions"], 1);

    metrics.observe_ss2022_replay(second, Ss2022UdpReplayMetricsSnapshot::default());
    let closed = metrics.snapshot();
    assert_eq!(closed["ss2022Replay"]["activeWindowsCurrent"], 0);
    assert_eq!(closed["ss2022Replay"]["quarantinedSessionsCurrent"], 0);
    assert_eq!(closed["ss2022Replay"]["retainedSessionsCurrent"], 0);
    assert_eq!(closed["ss2022Replay"]["estimatedBytesCurrent"], 0);
    assert_eq!(closed["ss2022Replay"]["retainedSessionsMaximum"], 2);
    assert_eq!(closed["ss2022Replay"]["replayRejections"], 2);
}
