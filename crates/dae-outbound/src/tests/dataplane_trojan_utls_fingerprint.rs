use super::*;

#[test]
fn case_utls_fingerprint_map_covers_native_client_hello_ids() {
    assert_eq!(
        shared_transport::utls_fingerprint_names(),
        [
            "firefox",
            "firefox_105",
            "chrome",
            "chrome_auto",
            "chrome_132",
            "chrome_152",
            "safari",
            "safari_16_0"
        ]
    );
}

#[test]
fn case_utls_fingerprint_aliases_match_native_boundaries() {
    let chrome = shared_transport::resolve_utls_client_hello_id("chrome").unwrap();
    assert_eq!(chrome.canonical, "chrome_auto");
    assert_eq!(chrome.family, "chrome");
    assert!(chrome.auto_alias);

    for (name, canonical) in [("firefox", "firefox_105"), ("safari", "safari_16_0")] {
        let fingerprint = shared_transport::resolve_utls_client_hello_id(name).unwrap();
        assert_eq!(fingerprint.canonical, canonical);
        assert!(fingerprint.auto_alias);
    }
    for name in [
        "Chrome",
        "chrome_102",
        "firefox_auto",
        "safari_auto",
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
