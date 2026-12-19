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
