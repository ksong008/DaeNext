use super::*;

const XHTTP_H3_ALPN: &str = "h3";
const XHTTP_H3_UNSUPPORTED_FINGERPRINT: &str = "safari_16_0";
const REALITY_PUBLIC_KEY_LEN: usize = 32;

const XHTTP_H3_FRAGMENT_CONFIG: &str = r#"
global {
lan_interface: daerust0
allow_insecure: false
so_mark_from_dae: 1234
mptcp: false
tls_fragment: true
tls_fragment_length: 1-4
tls_fragment_interval: 1-1
}
routing {
fallback: direct
}
"#;

const XHTTP_H3_INSECURE_CONFIG: &str = r#"
global {
lan_interface: daerust0
allow_insecure: true
so_mark_from_dae: 1234
mptcp: false
}
routing {
fallback: direct
}
"#;

fn build_with_config(config: &str, source: String) -> Result<ResidentProxyPlan, String> {
    build_resident_proxy_plan_for_node(
        &parse_config(config),
        "proxy".to_owned(),
        "xhttp-h3-source-shape".to_owned(),
        source,
    )
}

#[test]
fn builder_xhttp_h3_materializes_quic_tls_and_normalizes_global_fragment() {
    let source = vless_xhttp_parser_fixture_url("packet-up", XHTTP_H3_ALPN, "");
    for (config, verification) in [
        (
            XHTTP_H3_FRAGMENT_CONFIG,
            MaterializedQuicVerification::WebPki,
        ),
        (
            XHTTP_H3_INSECURE_CONFIG,
            MaterializedQuicVerification::Insecure,
        ),
    ] {
        let proxy = build_with_config(config, source.clone()).unwrap();
        let shape = materialized_source_shape(&proxy, &source);
        assert_eq!(shape.security, MaterializedSecurity::QuicTls);
        assert_eq!(shape.tls_features, MaterializedTlsFeatures::NONE);
        assert_eq!(shape.quic_verification, verification);
        assert!(proxy.tls_fragment.is_none());
        assert!(
            source_shape_reconciliation("xhttp-h3-wrapper")
                .unwrap()
                .matches(shape)
        );
    }
}

#[test]
fn builder_xhttp_h3_admits_chrome_profiles() {
    let source = vless_xhttp_parser_fixture_url("packet-up", XHTTP_H3_ALPN, "");
    for (fingerprint, provider) in [
        ("chrome", ResidentXhttpQuicTlsProvider::ChromeBoring),
        ("chrome_auto", ResidentXhttpQuicTlsProvider::ChromeBoring),
        (
            "chrome_132",
            ResidentXhttpQuicTlsProvider::ChromeBoringHybrid,
        ),
        ("chrome_152", ResidentXhttpQuicTlsProvider::Chrome152),
    ] {
        let mut link = VLESSLink::parse(&source).unwrap();
        link.fingerprint = fingerprint.to_owned();
        let proxy = build(&link.export_url()).unwrap();
        assert_eq!(
            ResidentXhttpQuicTlsProvider::for_endpoint(proxy.utls_fingerprint.as_ref()).unwrap(),
            provider
        );
        let name = match (cfg!(feature = "experiment-rustls-h3"), provider) {
            (true, ResidentXhttpQuicTlsProvider::ChromeBoring) => "quinn-rustls-chrome",
            (true, ResidentXhttpQuicTlsProvider::ChromeBoringHybrid) => {
                "quinn-rustls-chrome-hybrid"
            }
            (true, ResidentXhttpQuicTlsProvider::Chrome152) => "quinn-rustls-chrome-152",
            _ => provider.as_str(),
        };
        let graph = proxy.executable_graph_value();
        assert_eq!(
            graph["runtimeComponents"]["underlayFactory"]["provider"],
            name
        );
        let primary = &graph["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]
            ["primaryTransport"];
        assert_eq!(primary["endpointRole"], "primary");
        assert_eq!(primary["declaredTlsProvider"], name);
        assert_eq!(primary["factoryTlsProvider"], name);
    }
}

#[test]
fn builder_xhttp_h3_download_uses_its_own_fingerprint_provider() {
    let extra = r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.sni.invalid","alpn":["h3"],"allowInsecure":true,"fingerprint":"chrome_132"},"xhttpSettings":{"host":"download.host.invalid","path":"/down","mode":"packet-up"}}}"#;
    let proxy = build(&vless_xhttp_parser_fixture_url("packet-up", "h2", extra)).unwrap();
    let download = proxy.xhttp_download.as_ref().unwrap();
    assert_eq!(
        download.utls_fingerprint.as_ref().unwrap().canonical,
        "chrome_132"
    );

    let evidence = &proxy.executable_graph_value()["runtimeComponents"]["streamWrapperFactory"]["xhttpExtendedSettings"]
        ["download"];
    assert_eq!(evidence["endpointRole"], "download");
    assert_eq!(evidence["httpVersion"], "h3");
    let provider = if cfg!(feature = "experiment-rustls-h3") {
        "quinn-rustls-chrome-hybrid"
    } else {
        "quinn-boringssl-chrome-hybrid"
    };
    assert_eq!(evidence["declaredTlsProvider"], provider);
    assert_eq!(evidence["factoryTlsProvider"], provider);
}

#[test]
fn builder_xhttp_h3_download_rejects_unsupported_fingerprint() {
    let extra = r#"{"downloadSettings":{"address":"download.transport.invalid","port":18444,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.sni.invalid","alpn":["h3"],"allowInsecure":true,"fingerprint":"safari_16_0"},"xhttpSettings":{"host":"download.host.invalid","path":"/down","mode":"packet-up"}}}"#;
    let error = build(&vless_xhttp_parser_fixture_url("packet-up", "h2", extra)).unwrap_err();
    assert!(error.contains(
        "download xHTTP HTTP/3 QUIC TLS supports only chrome/chrome_auto/chrome_132/chrome_152"
    ));
}

#[test]
fn builder_xhttp_h3_rejects_other_fingerprints() {
    let source = vless_xhttp_parser_fixture_url("packet-up", XHTTP_H3_ALPN, "");
    let mut link = VLESSLink::parse(&source).unwrap();
    link.fingerprint = XHTTP_H3_UNSUPPORTED_FINGERPRINT.to_owned();

    let error = build(&link.export_url()).unwrap_err();
    assert!(
        error.contains("supports only chrome/chrome_auto/chrome_132/chrome_152 fingerprints"),
        "{error}"
    );
}

#[test]
fn builder_xhttp_h3_rejects_reality_download_endpoint() {
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode([FixtureEndpoint::Secondary.slot() as u8; REALITY_PUBLIC_KEY_LEN]);
    let download_port = fixture_port(9);
    let extra = format!(
        r#"{{"downloadSettings":{{"address":"download.transport.invalid","port":{download_port},"network":"xhttp","security":"reality","realitySettings":{{"serverName":"download.sni.invalid","alpn":["h3"],"publicKey":"{public_key}","shortId":"01020304","spiderX":"/download"}},"xhttpSettings":{{"host":"download.host.invalid","path":"/down","mode":"packet-up"}}}}}}"#
    );

    let error = build(&vless_xhttp_parser_fixture_url("packet-up", "h2", &extra)).unwrap_err();
    assert!(
        error.contains("downloadSettings.security=reality"),
        "{error}"
    );
    assert!(
        error.contains("QUIC TLS carrier has no Reality executor"),
        "{error}"
    );
}
