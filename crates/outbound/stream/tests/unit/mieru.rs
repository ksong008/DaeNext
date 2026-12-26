use super::*;

#[test]
fn parses_simple_share_link_and_hides_credentials_in_debug_output() {
    let profile = MieruProfile::parse(
        "mierus://u%40example:p%3Ass@[2001:db8::1]?profile=default&port=30775&protocol=TCP&multiplexing=MULTIPLEXING_OFF",
    )
    .unwrap();
    assert_eq!(profile.host, "2001:db8::1");
    assert_eq!(profile.port, 30775);
    assert_eq!(profile.address(), "[2001:db8::1]:30775");
    assert_eq!(profile.username, "u@example");
    assert_eq!(
        profile.secret.as_ref(),
        Sha256::digest(b"p:ss\0u@example").as_slice()
    );
    let debug = format!("{profile:?}");
    assert!(!debug.contains("u@example"));
    assert!(!debug.contains("p:ss"));
}

#[test]
fn validates_official_stream_profile_mtu_without_changing_credentials() {
    let link = "mierus://u:p@proxy.example?handshake-mode=HANDSHAKE_STANDARD&mtu=1400&multiplexing=MULTIPLEXING_OFF&port=30775&profile=default&protocol=TCP";
    let original = MieruProfile::parse(&link.replace("mtu=1400&", "")).unwrap();
    for value in ["0", "1280", "1400", "1500"] {
        let parsed = MieruProfile::parse(&link.replace("1400", value)).unwrap();
        assert_eq!(parsed.secret.as_ref(), original.secret.as_ref());
        assert_eq!(parsed.address(), original.address());
    }
    for value in ["", "-1", "1279", "1501", "1400&mtu=0", "14e2", "bogus"] {
        assert!(
            MieruProfile::parse(&link.replace("1400", value))
                .unwrap_err()
                .contains("mtu")
        );
    }
}

#[test]
fn rejects_unsupported_carrier_options() {
    let base = "mierus://u:p@proxy.example?profile=default&port=30775&protocol=TCP";
    for option in [
        "&port=30776",
        "&multiplexing=MULTIPLEXING_HIGH",
        "&handshake-mode=unknown",
        "&traffic-pattern=encoded",
    ] {
        assert!(MieruProfile::parse(&format!("{base}{option}")).is_err());
    }
    assert!(MieruProfile::parse(&base.replace("protocol=TCP", "protocol=UDP")).is_err());
    assert!(MieruProfile::parse("mieru://full-config").is_err());
}
