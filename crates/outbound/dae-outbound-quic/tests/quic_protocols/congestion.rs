use Hysteria2EffectiveCongestionController::{Bbr, Brutal};
use Hysteria2ServerBandwidthResponse::{Auto, Known, Unlimited};
use dae_outbound_quic::{QuicCongestionController, hysteria2::congestion::*};

#[test]
fn bandwidth_parser_accepts_dae_units_and_raw_bytes_per_second() {
    assert_eq!(parse_hysteria2_bandwidth("0").unwrap(), 0);
    assert_eq!(parse_hysteria2_bandwidth("25000000").unwrap(), 25_000_000);
    assert_eq!(parse_hysteria2_bandwidth("200 mbps").unwrap(), 25_000_000);
    assert_eq!(parse_hysteria2_bandwidth("1 gbps").unwrap(), 125_000_000);
    assert!(parse_hysteria2_bandwidth("1.5 gbps").is_err());
    assert!(parse_hysteria2_bandwidth("10 unknown").is_err());
}

#[test]
fn server_response_negotiates_auto_zero_and_known_bandwidth() {
    let runtime =
        Hysteria2CongestionRuntime::new(Hysteria2CongestionConfig::default(), 100_000, 200_000)
            .unwrap();
    assert_eq!(runtime.requested_rx(), 200_000);

    for (auto, bandwidth, response, tx, controller) in [
        (false, 60_000, Known, 60_000, Brutal),
        (false, 0, Unlimited, 100_000, Brutal),
        (true, 80_000, Auto, 0, Bbr),
    ] {
        runtime.apply_server_response(auto, bandwidth);
        let negotiated = runtime.negotiation();
        assert_eq!(negotiated.server_response, response);
        assert_eq!(negotiated.effective_tx, tx);
        assert_eq!(negotiated.controller, controller);
    }
}

#[test]
fn max_rx_only_and_max_tx_only_remain_distinct() {
    let max_rx_only =
        Hysteria2CongestionRuntime::new(Hysteria2CongestionConfig::default(), 0, 200_000).unwrap();
    max_rx_only.apply_server_response(false, 50_000);
    assert_eq!(max_rx_only.requested_rx(), 200_000);
    assert_eq!(max_rx_only.negotiation().effective_tx, 0);
    assert_eq!(max_rx_only.negotiation().controller, Bbr);

    let max_tx_only = Hysteria2CongestionRuntime::new(
        Hysteria2CongestionConfig {
            controller: Hysteria2CongestionController::Reno,
            ..Hysteria2CongestionConfig::default()
        },
        100_000,
        0,
    )
    .unwrap();
    max_tx_only.apply_server_response(false, 0);
    assert_eq!(max_tx_only.requested_rx(), 0);
    assert_eq!(max_tx_only.negotiation().effective_tx, 100_000);
    assert_eq!(max_tx_only.negotiation().controller, Brutal);
}

#[test]
fn unsupported_quinn_bbr_profiles_fail_before_transport_construction() {
    let error = Hysteria2CongestionRuntime::new(
        Hysteria2CongestionConfig {
            bbr_profile: Hysteria2BbrProfile::Aggressive,
            ..Hysteria2CongestionConfig::default()
        },
        0,
        0,
    )
    .unwrap_err();
    assert!(error.to_string().contains("only the standard BBR profile"));
}

#[test]
fn config_values_normalize_to_canonical_controller_names() {
    for (input, expected, canonical) in [
        ("", QuicCongestionController::Bbr, "bbr"),
        ("BBR", QuicCongestionController::Bbr, "bbr"),
        ("cubic", QuicCongestionController::Cubic, "cubic"),
        ("new-reno", QuicCongestionController::NewReno, "new_reno"),
        ("reno", QuicCongestionController::NewReno, "new_reno"),
    ] {
        let parsed = QuicCongestionController::from_config(input).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.as_str(), canonical);
    }
    assert!(QuicCongestionController::from_config("brutal").is_err());
}
