use super::*;

#[tokio::test(flavor = "current_thread")]
async fn boring_template_clienthello_matches_runtime_templates() {
    for fingerprint in exact_runtime_fingerprints() {
        let template = resolve_utls_runtime_template(&fingerprint).unwrap();
        let captured = capture_boring_client_hello(test_tls_proxy(&fingerprint))
            .await
            .unwrap_or_else(|err| panic!("capture {} ordinary TLS: {err}", fingerprint.name));
        let fixture = fixture_profile(fingerprint.name);
        assert_profile_matches_template(fingerprint.name, &captured, template);
        assert_profile_matches_fixture(fingerprint.name, &captured, &fixture);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn reality_boring_template_clienthello_matches_runtime_templates_before_session_mutation() {
    for fingerprint in exact_runtime_fingerprints()
        .into_iter()
        .filter(|fingerprint| {
            resolve_utls_runtime_template(fingerprint)
                .is_some_and(|template| !template.key_share_groups.is_empty())
        })
    {
        let template = resolve_utls_runtime_template(&fingerprint).unwrap();
        let captured = capture_boring_client_hello(test_reality_proxy(&fingerprint))
            .await
            .unwrap_or_else(|err| panic!("capture {} Reality TLS: {err}", fingerprint.name));
        let fixture = fixture_profile(fingerprint.name);
        assert_profile_matches_template(fingerprint.name, &captured, template);
        assert_profile_matches_fixture_except_session_id(fingerprint.name, &captured, &fixture);
        assert_eq!(
            captured.session_id_len, 32,
            "{} Reality session id",
            fingerprint.name
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn reality_default_clienthello_advertises_hybrid_before_authentication_share() {
    for name in ["chrome", "chrome_auto"] {
        let fingerprint = resolve_utls_client_hello_id(name).unwrap();
        let captured = capture_boring_client_hello(test_reality_proxy(&fingerprint))
            .await
            .unwrap();
        // Xray's current admission rule is independent of minClientVer and
        // requires MLKEM before the X25519 share used for REALITY auth.
        let shares = normalized_optional_u16_values(&captured.key_share_groups)
            .into_iter()
            .filter(|&group| group != 0x0a0a)
            .collect::<Vec<_>>();
        assert_eq!(shares, [0x11ec, 0x001d]);
        let supported = normalized_optional_u16_values(&captured.supported_groups);
        assert!(supported.contains(&0x11ec));
        assert!(supported.contains(&0x001d));
        assert_eq!(captured.session_id_len, 32);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_132_clienthello_matches_wreq_tls_parameters() {
    let fingerprint = resolve_utls_client_hello_id(CHROME_132_FINGERPRINT).unwrap();
    let mut proxy = test_tls_proxy(&fingerprint);
    let record = capture_client_hello_record(proxy.clone()).await.unwrap();
    let captured = parse_utls_client_hello_record(&record).unwrap();
    assert_eq!(captured.session_id_len, 32);
    assert_eq!(
        normalized_optional_u16_values(&captured.supported_groups),
        [0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018]
    );
    assert_eq!(
        normalized_optional_u16_values(&captured.key_share_groups),
        [0x0a0a, 0x11ec, 0x001d]
    );
    assert_eq!(
        normalized_optional_u16_values(&captured.signature_schemes),
        [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
        ]
    );
    let suites = normalized_u16_values(&captured.cipher_suites);
    assert_eq!(suites[0], 0x0a0a);
    assert!(matches!(
        suites[1..4],
        [0x1301, 0x1302, 0x1303] | [0x1303, 0x1301, 0x1302]
    ));
    assert_eq!(
        &suites[4..],
        &[
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
            0x0035
        ]
    );
    assert_eq!(captured.alpn.as_deref().unwrap(), ["h2", "http/1.1"]);
    let extensions = normalized_u16_values(&captured.extension_types);
    for extension in [0x0005, 0x0012, 0x001b, 0x44cd, 0xfe0d] {
        assert!(extensions.contains(&extension), "missing {extension:04x}");
    }
    assert!(!extensions.contains(&0x4469));
    assert_eq!(extension_body(&record, 0x44cd), [0, 3, 2, b'h', b'2']);
    assert_eq!(extension_body(&record, 0x001b), [2, 0, 2]);
    let ech = extension_body(&record, 0xfe0d);
    assert_eq!(ech[0], 0, "outer ECH ClientHello");
    let encapsulated_key_len = u16::from_be_bytes([ech[6], ech[7]]) as usize;
    assert_eq!(encapsulated_key_len, 32);
    let payload = &ech[8 + encapsulated_key_len..];
    assert_eq!(
        u16::from_be_bytes([payload[0], payload[1]]) as usize,
        payload.len() - 2
    );
    assert!(payload.len() > 18);
    assert_eq!(extensions.first(), Some(&0x0a0a));
    assert_eq!(extensions.last(), Some(&0x0a0a));

    proxy.alpn = vec!["http/1.1".to_owned()];
    proxy.materialize_execution();
    let captured = capture_boring_client_hello(proxy).await.unwrap();
    assert_eq!(captured.alpn.as_deref().unwrap(), ["http/1.1"]);
    let extensions = normalized_u16_values(&captured.extension_types);
    assert!(!extensions.contains(&0x44cd));
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_152_advertises_new_extensions_and_only_trusted_anchor_ids() {
    let fingerprint = resolve_utls_client_hello_id(CHROME_152_FINGERPRINT).unwrap();
    let mut proxy = test_tls_proxy(&fingerprint);
    let ca_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/utls_clienthello/isrg-root-x2.pem");
    let ca = SystemCaSnapshot::load_from_path(ca_path).unwrap();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    ca.install_boring_builder(&mut builder);
    configure_boring_fingerprint(&mut builder, proxy.utls_fingerprint.as_ref().unwrap()).unwrap();
    configure_utls_template_boring_context(
        &mut builder,
        proxy.utls_fingerprint.as_ref().unwrap(),
        Some(&ca),
    )
    .unwrap();
    let policy = ResidentTlsPolicy::from_proxy(&proxy);
    builder
        .set_alpn_protos(&boring_alpn_wire(&proxy, &policy).unwrap())
        .unwrap();
    let connector = Arc::new(ResidentBoringTlsContextEntry::build(builder, "Chrome 152").unwrap());
    let record = capture_client_hello_with_connector(proxy.clone(), Some(connector))
        .await
        .unwrap();
    let captured = parse_utls_client_hello_record(&record).unwrap();
    assert_eq!(
        normalized_optional_u16_values(&captured.signature_schemes),
        [
            0x0a0a, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
            0x0601,
        ]
    );
    assert_eq!(
        normalized_optional_u16_values(&captured.key_share_groups),
        [0x0a0a, 0x11ec, 0x001d]
    );
    assert_eq!(extension_body(&record, 0x12e0), [0, 0]);
    assert_eq!(
        extension_body(&record, 0xca34),
        [0, 6, 5, 0x82, 0xdf, 0x13, 0x02, 0x06] // ISRG Root X2
    );
    assert_eq!(extension_body(&record, 0x44cd), [0, 3, 2, b'h', b'2']);
    assert_eq!(extension_body(&record, 0x001b), [2, 0, 2]);
    assert_eq!(extension_body(&record, 0xfe0d)[0], 0);

    proxy.allow_insecure = true;
    proxy.materialize_execution();
    let insecure = capture_boring_client_hello(proxy).await.unwrap();
    assert!(!normalized_u16_values(&insecure.extension_types).contains(&0xca34));
    let reality = capture_boring_client_hello(test_reality_proxy(&fingerprint))
        .await
        .unwrap();
    assert!(!normalized_u16_values(&reality.extension_types).contains(&0xca34));
    assert!(normalized_optional_u16_values(&reality.signature_schemes).contains(&0x0807));
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_132_reality_keeps_hybrid_and_authentication_key_shares() {
    let fingerprint = resolve_utls_client_hello_id(CHROME_132_FINGERPRINT).unwrap();
    let captured = capture_boring_client_hello(test_reality_proxy(&fingerprint))
        .await
        .unwrap();
    assert_eq!(
        normalized_optional_u16_values(&captured.key_share_groups),
        [0x0a0a, 0x11ec, 0x001d]
    );
    assert_eq!(captured.session_id_len, 32);
    let extensions = normalized_u16_values(&captured.extension_types);
    assert!(extensions.contains(&0x44cd));
    assert!(extensions.contains(&0xfe0d));
}

#[tokio::test(flavor = "current_thread")]
async fn firefox_150_advertises_hybrid_key_shares_and_supported_compression() {
    let fingerprint = resolve_utls_client_hello_id(FIREFOX_150_FINGERPRINT).unwrap();
    let record = capture_client_hello_record(test_tls_proxy(&fingerprint))
        .await
        .unwrap();
    let profile = parse_utls_client_hello_record(&record).unwrap();
    assert_eq!(
        normalized_optional_u16_values(&profile.supported_groups),
        [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.key_share_groups),
        [0x11ec, 0x001d, 0x0017]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.signature_schemes),
        [
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ]
    );
    assert_eq!(extension_body(&record, 0x001b), [2, 0, 2]);
    assert_eq!(extension_body(&record, 0xfe0d)[0], 0);
    let ext = normalized_u16_values(&profile.extension_types);
    assert!(ext.contains(&0x0012));
    assert!(!ext.contains(&0x0a0a));
}

#[tokio::test(flavor = "current_thread")]
async fn firefox_150_reality_uses_the_authentication_key_share_and_signature() {
    let fingerprint = resolve_utls_client_hello_id(FIREFOX_150_FINGERPRINT).unwrap();
    let record = capture_client_hello_record(test_reality_proxy(&fingerprint))
        .await
        .unwrap();
    let profile = parse_utls_client_hello_record(&record).unwrap();
    assert_eq!(profile.session_id_len, 32);
    assert_eq!(
        normalized_optional_u16_values(&profile.supported_groups),
        [0x11ec, 0x001d, 0x0017, 0x0018]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.key_share_groups),
        [0x11ec, 0x001d]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.signature_schemes).first(),
        Some(&0x0807) // Ed25519
    );
    assert_eq!(extension_body(&record, 0x001b), [2, 0, 2]);
    assert_eq!(extension_body(&record, 0xfe0d)[0], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn safari_27_2_clienthello_uses_observed_groups_and_zlib() {
    let fingerprint = resolve_utls_client_hello_id(SAFARI_27_2_FINGERPRINT).unwrap();
    let record = capture_client_hello_record(test_tls_proxy(&fingerprint))
        .await
        .unwrap();
    let profile = parse_utls_client_hello_record(&record).unwrap();
    assert_eq!(
        normalized_optional_u16_values(&profile.supported_groups),
        [0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.key_share_groups),
        [0x0a0a, 0x11ec, 0x001d]
    );
    assert_eq!(
        normalized_optional_u16_values(&profile.signature_schemes),
        [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
        ]
    );
    assert_eq!(
        &normalized_u16_values(&profile.cipher_suites)[4..],
        [
            0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d,
            0x009c, 0x0035, 0x002f
        ]
    );
    assert_eq!(profile.alpn.as_deref().unwrap(), ["h2", "http/1.1"]);
    assert_eq!(extension_body(&record, 0x001b), [2, 0, 1]);
    let extensions = normalized_u16_values(&profile.extension_types);
    assert!(extensions.contains(&0x0012));
    assert!(!extensions.contains(&0x44cd));
    assert!(!extensions.contains(&0xfe0d));
}

#[tokio::test(flavor = "current_thread")]
async fn browser_aliases_send_modern_native_profiles() {
    for (family, canonical) in [
        ("chrome", CHROME_155_FINGERPRINT),
        ("firefox", FIREFOX_150_FINGERPRINT),
        ("safari", SAFARI_27_2_FINGERPRINT),
    ] {
        let auto = format!("{family}_auto");
        for name in [family, &auto, canonical] {
            let fp = resolve_utls_client_hello_id(name).unwrap();
            let record = capture_client_hello_record(test_tls_proxy(&fp))
                .await
                .unwrap();
            let profile = parse_utls_client_hello_record(&record).unwrap();
            let extensions = normalized_u16_values(&profile.extension_types);
            let shares = normalized_optional_u16_values(&profile.key_share_groups);
            assert_eq!(profile.alpn.as_deref().unwrap(), ["h2", "http/1.1"]);
            assert!(extensions.contains(&0x0012));
            assert!(!extensions.contains(&0x12e0) && !extensions.contains(&0xca34));
            assert_eq!(extensions.contains(&0xfe0d), family != "safari");
            assert_eq!(extensions.contains(&0x44cd), family == "chrome");
            if family == "firefox" {
                assert_eq!(shares, [0x11ec, 29, 23]);
            } else {
                assert_eq!(shares, [0x0a0a, 0x11ec, 29]);
            }
            if family == "chrome" {
                assert_eq!(
                    &normalized_optional_u16_values(&profile.signature_schemes)[..4],
                    &[0x0a0a, 0x0904, 0x0905, 0x0906]
                );
            }
            let compression = if family == "safari" { 1 } else { 2 };
            assert_eq!(extension_body(&record, 0x001b), [2, 0, compression]);
        }
    }
}
