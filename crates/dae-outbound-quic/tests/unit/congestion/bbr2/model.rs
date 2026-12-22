use super::mode::{Cycle, CyclePhase};
use super::*;
fn drive(mode: Mode, t: Instant, flight: usize, rtt: Option<Duration>, params: &Params) -> Mode {
    let mut ev = BBRv2CongestionEvent::new(t, 4800, flight, false);
    ev.bytes_in_flight = flight;
    ev.sample_min_rtt = rtt;
    mode.on_congestion_event(flight, t, &[], &[], &mut ev, 4800, params)
}
#[test]
fn probe_floor_can_arm_timer() {
    let p = DEFAULT_PARAMS;
    let t = Instant::now();
    let m = BBRv2NetworkModel::new(&p, Duration::from_millis(20));
    let mode = Mode::probe_rtt(m, Cycle::default());
    let mode = drive(mode, t, 4801, None, &p);
    let mode = drive(mode, t + Duration::from_millis(300), 4800, None, &p);
    assert!(matches!(mode, Mode::ProbeRTT(_)));
    let mode = drive(mode, t + Duration::from_millis(501), 4800, None, &p);
    assert!(matches!(mode, Mode::ProbeBW(_)));
}
#[test]
fn expired_up_requires_a_fresh_sample() {
    let p = DEFAULT_PARAMS;
    let m = BBRv2NetworkModel::new(&p, Duration::from_millis(20));
    let t = m.min_rtt_timestamp() + p.probe_rtt_period + Duration::from_secs(1);
    let cycle = Cycle {
        phase: CyclePhase::Up,
        probe_up_bytes: Some(12000),
        ..Default::default()
    };
    let mode = drive(Mode::probe_bw(m, cycle), t, 0, None, &p);
    assert!(matches!(&mode, Mode::ProbeBW(m) if m.cycle.phase == CyclePhase::Up));
    let mode = drive(
        mode,
        t + Duration::from_millis(1),
        0,
        Some(Duration::from_millis(22)),
        &p,
    );
    assert!(matches!(mode, Mode::ProbeRTT(_)));
}
#[test]
fn reordered_same_instant_and_loss_only() {
    let mut v = super::super::new_model(240000, 1200);
    let now = Instant::now();
    for id in 1..=4 {
        v.on_packet_sent(now, (id as usize - 1) * 1200, id, 1200, true);
    }
    let t = now + Duration::from_millis(50);
    v.on_congestion_event(4800, t, &[Acked { pkt_num: 2 }, Acked { pkt_num: 4 }], &[]);
    v.on_congestion_event(
        2400,
        t + Duration::from_millis(1),
        &[],
        &[Lost {
            packet_number: 3,
            bytes_lost: 1200,
        }],
    );
    v.on_congestion_event(
        1200,
        t + Duration::from_millis(2),
        &[Acked { pkt_num: 1 }],
        &[],
    );
    assert_eq!(v.mode.network_model().total_bytes_acked(), 3600);
    assert_eq!(v.mode.network_model().total_bytes_lost(), 1200);
}

#[test]
fn batch_target_is_limited_by_delivery_mtu_and_rtt() {
    let short = Duration::from_micros(999);
    assert_eq!(batch_floor(short, 0, 1200), 0);
    assert_eq!(batch_floor(short, 40_000_000, 1200), 20_000);
    assert_eq!(batch_floor(short, u64::MAX, 1400), 64 * 1400);
    assert_eq!(batch_floor(Duration::from_millis(1), u64::MAX, 1200), 0);
}

#[test]
fn probe_growth_requires_acks_and_respects_inflight_hi() {
    let t = Instant::now();
    let mut cc = super::super::new_model(4800, 1200);
    cc.on_packet_sent(t, 0, 1, 1200, true);
    cc.on_congestion_event(
        1200,
        t + Duration::from_micros(20),
        &[Acked { pkt_num: 1 }],
        &[],
    );
    let mut net = cc.mode.network_model().clone();
    net.set_full_bandwidth_reached();
    net.set_inflight_hi(7200);
    let cycle = Cycle {
        phase: CyclePhase::Down,
        ..Default::default()
    };
    cc.mode = Mode::probe_bw(net, cycle);
    cc.cwnd = 4800;
    cc.update_congestion_window(0);
    assert_eq!(cc.cwnd, 4800);
    cc.update_congestion_window(1200);
    assert_eq!(cc.cwnd, 6000);
    cc.update_congestion_window(12000);
    assert_eq!(cc.cwnd, 7200);
}

#[test]
fn delivery_peak_and_batch_floor_decay_after_a_slower_probe_cycle() {
    let params = DEFAULT_PARAMS;
    let mut net = BBRv2NetworkModel::new(&params, Duration::from_millis(20));
    let start = Instant::now();
    let sample = |net: &mut BBRv2NetworkModel, id: u64, micros| {
        let sent = start + Duration::from_millis(id);
        net.on_packet_sent(sent, 0, id, 1200, true);
        let mut event =
            BBRv2CongestionEvent::new(sent + Duration::from_micros(micros), 240_000, 1200, true);
        net.on_congestion_event_start(&[Acked { pkt_num: id }], &[], &mut event, &params);
        net.on_congestion_event_finish(&event);
    };
    let target = |net: &BBRv2NetworkModel| {
        let rate = net.bandwidth_estimate().to_bytes_per_second();
        (rate, batch_floor(net.min_rtt(), rate, 1200))
    };

    // A 1200-byte delivery takes 64 us at 150 Mbps and 320 us at 30 Mbps.
    sample(&mut net, 1, 64);
    assert_eq!(target(&net), (18_750_000, 9375));
    net.advance_max_bandwidth_filter();
    // With no valid samples a cycle must not erase the last estimate.
    net.advance_max_bandwidth_filter();
    assert_eq!(target(&net), (18_750_000, 9375));
    sample(&mut net, 2, 320);
    assert_eq!(target(&net), (18_750_000, 9375));
    net.advance_max_bandwidth_filter();
    assert_eq!(target(&net), (3_750_000, 1875));
}
