use super::*;

#[test]
fn case_utls_fingerprint_map_covers_native_client_hello_ids() {
    assert_eq!(
        shared_transport::utls_fingerprint_names(),
        [
            "firefox",
            "firefox_auto",
            "firefox_150",
            "firefox_105",
            "chrome",
            "chrome_auto",
            "chrome_155",
            "chrome_132",
            "chrome_152",
            "safari",
            "safari_auto",
            "safari_27_2",
            "safari_16_0"
        ]
    );
}

#[test]
fn case_utls_fingerprint_aliases_match_native_boundaries() {
    for (family, version) in [
        ("chrome", "chrome_155"),
        ("firefox", "firefox_150"),
        ("safari", "safari_27_2"),
    ] {
        let auto = format!("{family}_auto");
        for name in [family, &auto, version] {
            let fingerprint = shared_transport::resolve_utls_client_hello_id(name).unwrap();
            assert_eq!(fingerprint.family, family);
            assert_eq!(fingerprint.canonical, version);
            assert_eq!(fingerprint.auto_alias, name == family);
            assert_eq!(
                fingerprint.alpn_policy,
                if name == version { "fixed" } else { "auto" }
            );
        }
    }
    for name in [
        "Chrome",
        "chrome_102",
        "ios",
        "edge",
        "qq",
        "360",
        "randomized",
        "android_11_okhttp",
    ] {
        let error = shared_transport::resolve_utls_client_hello_id(name).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("unknown uTLS Client Hello ID: {name}"))
        );
    }
}

#[test]
fn case_utls_wire_stack_remains_deferred() {
    const { assert!(shared_transport::U_TLS_WIRE_STACK_DEFERRED) };
}
