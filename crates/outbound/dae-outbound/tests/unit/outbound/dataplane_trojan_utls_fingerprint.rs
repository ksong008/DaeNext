use super::*;

#[test]
fn case_utls_fingerprint_map_covers_native_client_hello_ids() {
    assert_eq!(shared_transport::supported_utls_fingerprint_count(), 50);
    let names = shared_transport::utls_fingerprint_names();
    for expected in [
        "random",
        "randomized",
        "randomizedalpn",
        "randomizednoalpn",
        "firefox",
        "firefox_auto",
        "firefox_105",
        "firefox_150",
        "chrome",
        "chrome_155",
        "chrome_auto",
        "chrome_102",
        "chrome_132",
        "chrome_152",
        "ios",
        "ios_14",
        "android_11_okhttp",
        "edge",
        "edge_106",
        "safari",
        "safari_16_0",
        "safari_27_2",
        "360",
        "360_11_0",
        "qq",
        "qq_11_1",
    ] {
        assert!(names.contains(&expected), "missing {expected}");
    }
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
    let randomized = shared_transport::resolve_utls_client_hello_id("randomized").unwrap();
    assert_eq!(randomized.canonical, "random");
    assert!(randomized.randomized);

    let no_alpn = shared_transport::resolve_utls_client_hello_id("randomizednoalpn").unwrap();
    assert_eq!(
        no_alpn.alpn_policy,
        shared_transport::UTLS_ALPN_POLICY_RANDOMIZED_NO_ALPN
    );
    assert!(shared_transport::utls_fingerprint_default_alpn_protocols(&no_alpn).is_empty());

    let err = shared_transport::resolve_utls_client_hello_id("Chrome").unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown uTLS Client Hello ID: Chrome")
    );
}

#[test]
fn case_utls_wire_stack_remains_deferred() {
    const { assert!(shared_transport::U_TLS_WIRE_STACK_DEFERRED) };
}
