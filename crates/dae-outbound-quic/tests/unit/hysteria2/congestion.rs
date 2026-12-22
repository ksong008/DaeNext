use super::*;

#[test]
fn brutal_window_tracks_target_rate_and_bounded_loss_compensation() {
    let now = Instant::now();
    let mut controller = BrutalController::new(now, 1_200);
    controller.smoothed_rtt = Duration::from_millis(100);
    assert_eq!(controller.window(1_000_000), 200_000);

    controller.samples[0] = BrutalSample {
        second: 0,
        acknowledgements: 40,
        losses: 10,
    };
    controller.update_ack_rate(now, false);
    assert_eq!(controller.acknowledgement_rate, BRUTAL_MINIMUM_ACK_RATE);
    assert_eq!(controller.compensated_rate(1_000_000), 1_250_000);
    assert_eq!(controller.window(1_000_000), 250_000);

    controller.update_ack_rate(now, true);
    assert_eq!(controller.acknowledgement_rate, 1.0);
    assert_eq!(controller.window(1_000_000), 200_000);
}

#[test]
fn authentication_switches_bbr_feedback_to_brutal_and_reno_never_tracks() {
    let now = Instant::now();
    let runtime =
        Arc::new(Hysteria2CongestionRuntime::new(Default::default(), 2_000_000, 0).unwrap());
    let mut cc = runtime.clone().build(now, 1200);
    let id = cc.track_packet(now, 0, 1200);
    assert_ne!(id, 0);
    assert_eq!(cc.window(), 240000);
    assert!(cc.pacing_rate_bytes_per_second().is_none());
    runtime.apply_server_response(false, 1_000_000);
    assert_eq!(cc.track_packet(now, 1200, 1200), 0);
    cc.packet_outcome(id, 1200, PacketOutcome::Acked);
    cc.finish_feedback(now, 0, false, Duration::from_millis(20));
    assert_eq!(cc.window(), BRUTAL_INITIAL_WINDOW_BYTES);
    assert_eq!(cc.metrics().pacing_rate, Some(8_000_000));
    assert_eq!(cc.pacing_rate_bytes_per_second().unwrap().get(), 1_000_000);
    runtime.apply_server_response(true, 0);
    assert_eq!(cc.window(), 240000);
    assert!(cc.pacing_rate_bytes_per_second().is_none());
    assert_ne!(cc.track_packet(now, 0, 1200), 0);
    let config = Hysteria2CongestionConfig {
        controller: Hysteria2CongestionController::Reno,
        ..Default::default()
    };
    let mut reno =
        Arc::new(Hysteria2CongestionRuntime::new(config, 0, 0).unwrap()).build(now, 1200);
    assert_eq!(reno.track_packet(now, 0, 1200), 0);
}

#[test]
fn brutal_keeps_room_for_acks_on_a_sub_mtu_bdp_path() {
    let mut controller = BrutalController::new(Instant::now(), 1200);
    controller.smoothed_rtt = Duration::from_micros(50);
    assert_eq!(controller.window(125_000), 4800);
    controller.mtu = 1400;
    assert_eq!(controller.window(125_000), 5600);
}
