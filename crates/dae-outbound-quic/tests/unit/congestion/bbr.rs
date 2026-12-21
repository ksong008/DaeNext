use super::*;

fn probing(rate_bytes_per_ms: u64, rtt: Duration) -> Bbr {
    let mut bbr = Bbr::new(1452);
    let now = Instant::now();
    let later = now + Duration::from_millis(1);
    bbr.on_sent(now, 1000, 1);
    bbr.max_bandwidth.on_ack(now, 1000, false);
    bbr.on_sent(later, rate_bytes_per_ms, 2);
    bbr.max_bandwidth.on_ack(later, rate_bytes_per_ms, false);
    bbr.max_bandwidth.end_acks();
    bbr.is_at_full_bandwidth = true;
    bbr.min_rtt = rtt;
    bbr.enter_probe_bandwidth_mode(later);
    bbr
}

#[test]
fn download_to_upload_recovers_gradually_without_ack_height() {
    for rtt_ns in [0, 999, 1_000, 11_000, 23_000] {
        let mut bbr = probing(226_000, Duration::from_nanos(rtt_ns));
        bbr.cwnd = 4900;
        bbr.calculate_cwnd(1452);
        assert_eq!(bbr.window(), 4900 + 1452);
        bbr.calculate_cwnd(100_000);
        assert_eq!(bbr.window(), 64 * 1452);
        bbr.on_mtu_update(1200);
        bbr.calculate_cwnd(0);
        assert_eq!(bbr.window(), 64 * 1200);
    }
}

#[test]
fn allowance_scales_with_rate_and_preserves_long_rtt_bdp() {
    let mut slow = probing(4_000, Duration::from_micros(15));
    slow.calculate_cwnd(0);
    assert_eq!(slow.window(), 4 * 1452);
    let mut fast = probing(200_000, Duration::from_micros(15));
    fast.ack_aggregation
        .max_ack_height
        .update_max(10, 200_000_000);
    fast.calculate_cwnd(1_000_000);
    assert_eq!(fast.window(), 6_000 + 300_000);

    for micros in [1_000, 50_000, 180_000] {
        let mut wan = probing(125_000, Duration::from_micros(micros));
        wan.ack_aggregation.max_ack_height.update_max(1, 500_000);
        wan.calculate_cwnd(100_000_000);
        assert_eq!(wan.window(), 250 * micros + 500_000);
    }
}

#[test]
fn recovery_probe_rtt_and_no_estimate_preserve_quinn_limits() {
    let stock = quinn::congestion::Bbr::new(Arc::default(), 1200);
    let mut bbr = Bbr::new(1200);
    assert_eq!(bbr.initial_window(), stock.initial_window());
    assert_eq!(bbr.window(), stock.window());
    assert_eq!(bbr.probe_window(240_000, 900), 240_900);
    bbr = probing(250_000, Duration::from_micros(10));
    bbr.on_congestion_event(Instant::now(), Instant::now(), false, 1452);
    bbr.update_recovery_state(false);
    bbr.calculate_recovery_window(1452, 1452, 6000);
    bbr.calculate_cwnd(100_000);
    assert_eq!(bbr.window(), 7452);
    assert_eq!(bbr.metrics().congestion_window, bbr.window());
    bbr.mode = Mode::ProbeRtt;
    bbr.calculate_cwnd(100_000);
    assert_eq!(bbr.window(), 4 * 1452);
    assert_eq!(bbr.clone_box().window(), bbr.window());
}

#[test]
fn ack_height_expires_and_app_limited_samples_do_not_raise_rate() {
    let mut bbr = probing(125_000, Duration::from_micros(10));
    let later = Instant::now() + Duration::from_millis(5);
    bbr.on_sent(later, 50_000_000, 3);
    bbr.max_bandwidth.on_ack(later, 50_000_000, true);
    assert_eq!(bbr.max_bandwidth.get_estimate(), 125_000_000);
    let height = &mut bbr.ack_aggregation.max_ack_height;
    height.update_max(1, 1_000_000);
    height.update_max(10, 100);
    assert_eq!(height.get(), 1_000_000);
    height.update_max(13, 100);
    assert_eq!(height.get(), 100);
}

#[test]
fn startup_matches_quinn_before_bandwidth_or_ack_height_are_available() {
    let mut bbr = Bbr::new(1200);
    let mut stock = quinn::congestion::Bbr::new(Arc::default(), 1200);
    let now = Instant::now();
    for mtu in [1200, 1452, 1300] {
        bbr.on_mtu_update(mtu);
        stock.on_mtu_update(mtu);
        bbr.on_end_acks(now, 0, true, None);
        stock.on_end_acks(now, 0, true, None);
        assert_eq!(bbr.window(), stock.window());
    }
    bbr.calculate_cwnd(300_000);
    assert_eq!(bbr.window(), stock.initial_window() + 300_000);
    bbr.calculate_cwnd(1452);
    assert_eq!(bbr.window(), stock.initial_window() + 301_452);
}
