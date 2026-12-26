use super::*;

fn background_traffic(now: Instant) -> AllocatorIdleTrafficRate {
    AllocatorIdleTrafficRate {
        bytes_per_second: 120 * 1024,
        packets_per_second: 0,
        requests_per_second: 1,
        queue_depth: 0,
        queue_growing: false,
        inflight_work: 32,
        udp_inflight_work: 0,
        inflight_growing: false,
        active_count_growing: false,
        window: CHECK_INTERVAL,
        window_started_at: now,
    }
}

#[test]
fn native_heap_can_check_during_bounded_background_traffic() {
    let now = Instant::now();
    let mut native = NativeHeapReclaim::default();
    let traffic = background_traffic(now);
    assert!(native.begin_check(now, traffic));
    assert!(!native.begin_check(now + Duration::from_secs(1), traffic));
    assert!(native.begin_check(now + CHECK_INTERVAL, traffic));
}

#[test]
fn native_heap_waits_for_fresh_stable_activity() {
    let now = Instant::now();
    let mut native = NativeHeapReclaim::default();
    let traffic = background_traffic(now);
    for ineligible in [
        AllocatorIdleTrafficRate {
            bytes_per_second: MAX_TRAFFIC_BYTES_PER_SECOND + 1,
            ..traffic
        },
        AllocatorIdleTrafficRate {
            queue_depth: 1,
            ..traffic
        },
        AllocatorIdleTrafficRate {
            inflight_growing: true,
            ..traffic
        },
        AllocatorIdleTrafficRate {
            window: Duration::from_millis(10),
            ..traffic
        },
    ] {
        assert!(!native.begin_check(now, ineligible));
    }
    assert!(native.begin_check(now, traffic));
}
