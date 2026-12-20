use super::*;

#[test]
fn carry_applies_only_to_monotonic_totals() {
    let counters = RuntimeTrafficCounters {
        upload_total: 25,
        download_total: 50,
        packet_total: 75,
        request_total: 100,
        queue_depth: 4,
        inflight_work: 5,
        udp_inflight_work: 0,
        active_tcp_connections: 3,
        active_udp_sessions: 2,
    };
    let carried = RuntimeTrafficCarry {
        upload_total: 500,
        download_total: 700,
        packet_total: 900,
        request_total: 1_100,
    }
    .apply_to_counters(counters);

    assert_eq!(carried.upload_total, 525);
    assert_eq!(carried.download_total, 750);
    assert_eq!(carried.packet_total, 975);
    assert_eq!(carried.request_total, 1_200);
    assert_eq!(carried.queue_depth, 4);
    assert_eq!(carried.inflight_work, 5);
    assert_eq!(carried.active_tcp_connections, 3);
    assert_eq!(carried.active_udp_sessions, 2);
}

#[test]
fn carry_saturates_without_changing_active_gauges() {
    let counters = RuntimeTrafficCounters {
        upload_total: u64::MAX - 1,
        download_total: u64::MAX,
        packet_total: u64::MAX - 2,
        request_total: u64::MAX - 3,
        queue_depth: 4,
        inflight_work: 5,
        udp_inflight_work: 0,
        active_tcp_connections: 7,
        active_udp_sessions: 8,
    };
    let carried = RuntimeTrafficCarry {
        upload_total: 2,
        download_total: 1,
        packet_total: 4,
        request_total: 6,
    }
    .apply_to_counters(counters);

    assert_eq!(carried.upload_total, u64::MAX);
    assert_eq!(carried.download_total, u64::MAX);
    assert_eq!(carried.packet_total, u64::MAX);
    assert_eq!(carried.request_total, u64::MAX);
    assert_eq!(carried.active_tcp_connections, 7);
    assert_eq!(carried.active_udp_sessions, 8);
}
