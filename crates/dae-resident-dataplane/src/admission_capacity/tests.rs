use super::*;

#[test]
fn tcp_and_udp_use_disjoint_headroom_and_zero_stops_admission() {
    assert_eq!(admission_ceiling(3, Some(80), None, 4, 12), Some(18));
    assert_eq!(
        admission_ceiling(2, Some(80), Some((800, 10)), 2, 4),
        Some(12)
    );
    assert_eq!(admission_ceiling(3, Some(0), None, 4, 12), Some(0));
    assert_eq!(admission_ceiling(2, None, None, 2, 4), None);
    assert_eq!(
        admission_ceiling(2, Some(80), Some((80, 10)), 2, 4),
        Some(4)
    );
}

#[test]
fn unused_headroom_is_available_to_the_busy_protocol() {
    assert_eq!(tcp_headroom_share(0, 9000, false, false), 1);
    assert_eq!(tcp_headroom_share(9000, 0, false, false), 12);
    assert_eq!(tcp_headroom_share(1000, 1000, false, false), 8);
    assert_eq!(tcp_headroom_share(9000, 0, false, true), 8);
    assert_eq!(tcp_headroom_share(0, 9000, true, false), 8);
    assert_eq!(tcp_headroom_share(9000, 9000, true, true), 8);
    assert_eq!(tcp_headroom_share(1, 9, false, false), 2);
    assert_eq!(tcp_headroom_share(9, 1, false, false), 12);
    assert_eq!(tcp_headroom_share(0, 0, false, false), 8);
    for tcp_share in 1..HEADROOM_SHARES {
        let tcp = admission_ceiling(0, Some(160), None, 4, tcp_share).unwrap();
        let udp = admission_ceiling(
            0,
            Some(160),
            Some((1600, 10)),
            2,
            HEADROOM_SHARES - tcp_share,
        )
        .unwrap();
        assert!(tcp * 4 + udp * 2 <= 160);
        assert!(udp * 10 <= 1600);
    }
}

#[test]
fn unavailable_sample_restores_fallback_limits() {
    let tcp = ResidentTcpAdmission::new(
        4,
        std::sync::Arc::new(crate::ResidentDataplaneMetrics::default()),
    );
    let udp = ResidentUdpSessionAdmission::new(None);
    udp.set_resource_budget(2 * dae_resident_core::UDP_SESSION_RESERVATION_BYTES);
    tcp.set_policy(4, true);
    tcp.refresh_automatic_limit(Some(100), true, TcpAdmissionMemoryPressure::Clear);
    udp.set_automatic_limit(Some(100), true);
    ResidentAdmissionSample::unavailable().apply(&tcp, &udp, false);
    assert_eq!(tcp.snapshot()["limit"], 4);
    assert_eq!(udp.snapshot()["effectiveLimit"], 2);
    assert_eq!(udp.snapshot()["sampleComplete"], false);
}
