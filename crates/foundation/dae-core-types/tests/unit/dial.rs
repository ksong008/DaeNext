use super::*;

#[test]
fn dial_modes_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/dial_mode_policy.json").unwrap();
    let accepted = fixture["dial_modes"]["accepted"].as_array().unwrap();

    for value in accepted {
        let text = value.as_str().unwrap();
        assert_eq!(text.parse::<DialMode>().unwrap().to_string(), text);
    }

    for value in fixture["dial_modes"]["rejected_examples"]
        .as_array()
        .unwrap()
    {
        let text = value.as_str().unwrap();
        let err = text.parse::<DialMode>().unwrap_err();
        assert_eq!(err.to_string(), format!("unsupported dial mode: {text}"));
    }
}

#[test]
fn selection_policy_and_defaults_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/dial_mode_policy.json").unwrap();
    let policies = [
        DialerSelectionPolicy::Random,
        DialerSelectionPolicy::Fixed,
        DialerSelectionPolicy::MinAverage10Latencies,
        DialerSelectionPolicy::MinMovingAverageLatencies,
        DialerSelectionPolicy::MinLastLatency,
    ];

    let got: Vec<_> = policies.iter().map(ToString::to_string).collect();
    let want: Vec<_> = fixture["dialer_selection_policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect();

    assert_eq!(got, want);
    assert_eq!(
        UDP_CHECK_LOOKUP_HOST,
        fixture["defaults"]["udp_check_lookup_host"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        DEFAULT_DIAL_TIMEOUT_STR,
        fixture["defaults"]["default_dial_timeout"]
            .as_str()
            .unwrap()
    );
    assert_eq!(DEFAULT_DIAL_TIMEOUT, Duration::from_secs(8));
}
