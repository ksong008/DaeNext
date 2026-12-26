use super::*;
const RTT: Duration = Duration::from_millis(50);

#[test]
fn same_send_time_has_distinct_tokens_and_loss_timeout_settles_once() {
    let t = Instant::now();
    let mut cc = Bbr2::new(1200);
    let a = cc.track_packet(t, 0, 1200);
    let b = cc.track_packet(t, 1200, 1200);
    let c = cc.track_packet(t, 2400, 1200);
    assert_eq!([a, b, c], [1, 2, 3]);
    cc.packet_outcome(b, 1200, PacketOutcome::Acked);
    cc.packet_outcome(a, 1200, PacketOutcome::Discarded);
    cc.finish_feedback(t + RTT, 1200, false, RTT);
    assert_eq!(cc.window(), 241200);
    cc.packet_outcome(c, 1200, PacketOutcome::Lost);
    cc.on_congestion_event(t + RTT, t, false, 1200);
    cc.finish_feedback(t + RTT * 2, 0, false, RTT);
    assert!(cc.acked.is_empty() && cc.lost.is_empty() && cc.removed == 0);
    assert_eq!(cc.window(), 241200);
}

#[test]
fn mtu_persistent_loss_and_rebinding_retire_old_samples() {
    let t = Instant::now();
    let mut cc = Bbr2::new(1200);
    let a = cc.track_packet(t, 0, 1200);
    cc.on_mtu_update(1400);
    cc.on_congestion_event(t + RTT, t, true, 1200);
    cc.finish_feedback(t + RTT, 1200, false, RTT);
    assert_eq!(cc.window(), 5600);
    cc.packet_outcome(a, 1200, PacketOutcome::Acked);
    assert_eq!(cc.removed, 0);
    assert!(cc.track_packet(t + RTT, 0, 1400) > a);
    let mut fresh = cc.clone_for_path(t + RTT, 1300);
    assert_eq!(fresh.window(), 240000);
    assert_eq!(fresh.track_packet(t + RTT, 0, 1300), 1);
    assert_eq!(cc.clone_box().window(), 5600);
}

#[test]
fn ecn_backoff_is_limited_to_once_per_rtt() {
    let t = Instant::now();
    let mut cc = Bbr2::new(1200);
    for (delta, expected) in [(0, 168000), (49, 168000), (50, 117600)] {
        let now = t + Duration::from_millis(delta);
        cc.on_congestion_event(now, t, false, 0);
        cc.finish_feedback(now, 0, false, RTT);
        assert_eq!(cc.window(), expected);
        assert!(cc.metrics().pacing_rate.is_none());
    }
}
