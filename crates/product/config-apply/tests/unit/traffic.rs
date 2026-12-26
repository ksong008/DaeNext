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

#[test]
fn selected_traffic_points_preserve_order_cutoffs_and_integer_rounding() {
    for times in [
        &[][..],
        &[1],
        &[9, 4, 8, 7, 8, 1],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
    ] {
        let history: VecDeque<_> = times
            .iter()
            .enumerate()
            .map(|(i, &timestamp)| RuntimeTrafficRateSample {
                timestamp,
                upload_rate: i as u64,
                download_rate: u64::MAX - i as u64,
            })
            .collect();
        for window in [0, 1, 3, 9, u64::MAX] {
            let matching: Vec<_> = history
                .iter()
                .copied()
                .filter(|s| s.timestamp >= 9u64.saturating_sub(window))
                .collect();
            for limit in [0, 1, 2, 3, 4, 9, usize::MAX] {
                let selected = RuntimeTrafficWindow::select(&history, 9, window, limit);
                let n = limit.max(1).min(matching.len());
                let expected: Vec<_> = (0..n)
                    .map(|i| {
                        matching[if n == 1 {
                            matching.len() - 1
                        } else {
                            i * (matching.len() - 1) / (n - 1)
                        }]
                    })
                    .collect();
                assert_eq!(selected.as_slice(), expected);
                if limit <= 1 {
                    assert!(matches!(selected, RuntimeTrafficWindow::Latest(_)));
                }
                for (point, value) in expected.iter().zip(selected.into_samples()) {
                    assert_eq!(
                        value,
                        json!({"timestamp":product_iso8601_utc(point.timestamp),
                        "uploadRate":point.upload_rate.to_string(),"downloadRate":point.download_rate.to_string()})
                    );
                }
            }
        }
    }
}
