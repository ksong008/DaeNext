use super::*;

#[test]
fn short_paths_need_sustained_delivery_after_congestion() {
    let mut state = BatchWindow::default();
    let now = Instant::now();
    let sample = |s: &mut BatchWindow, ms, eligible| {
        s.observe(now + Duration::from_millis(ms), 60_000, 1200, eligible)
    };
    assert_eq!(sample(&mut state, 0, true), 0);
    assert_eq!(sample(&mut state, 2, true), 0);
    state.short_path = true;
    assert_eq!(sample(&mut state, 3, true), 0);
    assert_eq!(sample(&mut state, 4, true), 0);
    assert_eq!(sample(&mut state, 5, true), 64 * 1200);
    assert_eq!(sample(&mut state, 6, false), 0);
    state.congestion = Some(now + Duration::from_millis(7));
    assert_eq!(sample(&mut state, 8, true), 0);
    assert_eq!(sample(&mut state, 256, true), 0);
    assert_eq!(sample(&mut state, 257, true), 0);
    assert_eq!(sample(&mut state, 259, true), 60_000);
    assert_eq!(sample(&mut state, 400, true), 0);
}

#[test]
fn controller_keeps_recovery_and_probe_rtt_in_charge() {
    use super::super::{Bbr, BbrConfig, Controller, Mode, RecoveryState};
    use std::sync::Arc;

    let now = Instant::now();
    let mut config = BbrConfig::default();
    assert!(!config.short_path_batching);
    config.short_path_batching(true);
    let mut bbr = Bbr::new(Arc::new(config), 1200);
    bbr.mode = Mode::ProbeBw;
    bbr.cwnd = 4800;
    bbr.is_at_full_bandwidth = true;
    bbr.min_rtt = Duration::from_micros(50);
    bbr.batch.short_path = true;
    let tick = Duration::from_millis(1);
    bbr.max_bandwidth.on_sent(now, 1200);
    bbr.max_bandwidth.on_ack(now, now, 1200, 0, false);
    bbr.max_bandwidth.on_sent(now + tick, 1200);
    bbr.max_bandwidth.on_ack(now + tick, now, 1200, 0, false);
    assert_eq!(bbr.get_target_cwnd(2.0), 4800);
    bbr.calculate_cwnd(now, 30000, 0, false);
    bbr.calculate_cwnd(now + 2 * tick, 30000, 0, false);
    assert_eq!(bbr.window(), 30000);
    bbr.mode = Mode::ProbeRtt;
    bbr.calculate_cwnd(now + 3 * tick, 30000, 0, false);
    assert_eq!(bbr.window(), 4800);
    bbr.mode = Mode::ProbeBw;
    bbr.recovery_state = RecoveryState::Conservation;
    bbr.recovery_window = 4800;
    bbr.calculate_cwnd(now + 4 * tick, 30000, 0, false);
    assert_eq!(bbr.window(), 4800);
    bbr.recovery_state = RecoveryState::NotInRecovery;
    bbr.on_congestion_event(now + 5 * tick, now, false, 0);
    for i in 6..10 {
        bbr.calculate_cwnd(now + i * tick, 30000, 0, false);
        assert_eq!(bbr.window(), 4800);
    }
}
