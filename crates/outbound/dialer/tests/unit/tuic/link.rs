use super::*;

#[test]
fn underlay_contract_rejects_oversized_magic_network() {
    let network = "x".repeat(u8::MAX as usize + 1);
    assert!(matches!(
        underlay_contract(&network, 0, false),
        Err(OutboundError::BadTuic(message)) if message.contains("network too long")
    ));
}

#[test]
fn udp_relay_mode_admits_official_modes_and_normalized_default() {
    assert_eq!(
        TuicUdpRelayMode::from_config("").unwrap(),
        TuicUdpRelayMode::Native
    );
    assert_eq!(
        TuicUdpRelayMode::from_config(" NATIVE ").unwrap(),
        TuicUdpRelayMode::Native
    );
    assert_eq!(TuicUdpRelayMode::Native.as_str(), "native");
    assert_eq!(
        TuicUdpRelayMode::from_config(" QUIC ").unwrap(),
        TuicUdpRelayMode::Quic
    );
    assert_eq!(TuicUdpRelayMode::Quic.as_str(), "quic");
}

#[test]
fn udp_relay_mode_redacts_unknown_values() {
    let unknown = "private-relay-token";
    let unknown_error = TuicUdpRelayMode::from_config(unknown)
        .unwrap_err()
        .to_string();
    assert!(unknown_error.contains("unsupported UDP relay mode"));
    assert!(!unknown_error.contains(unknown));
}

#[test]
fn export_url_roundtrips_special_characters_in_userinfo_and_name() {
    let link = TuicLink {
        name: "node #1 / 100%".to_owned(),
        user: "user".to_owned(),
        password: "p@ss:w%rd&+?=#".to_owned(),
        server: "example.com".to_owned(),
        port: 443,
        sni: "sni.example.com".to_owned(),
        allow_insecure: Some(true),
        disable_sni: false,
        congestion_control: "bbr".to_owned(),
        alpn: vec!["h3".to_owned(), "h2".to_owned()],
        udp_relay_mode: "native".to_owned(),
        protocol: "tuic".to_owned(),
    };
    let exported = link.export_url();
    assert!(exported.contains("p%40ss%3Aw%25rd"));
    assert!(exported.contains("%23"));
    let parsed = TuicLink::parse(&exported).unwrap();
    assert_eq!(parsed, link);
}
