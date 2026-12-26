use super::*;

#[test]
fn configured_alpn_uses_the_supported_intersection() {
    for configured in [None, Some("http/1.1"), Some("h2,http/1.1")] {
        assert_eq!(
            EffectiveHttpProxyApplicationProtocol::from_configured_alpn(configured).unwrap(),
            EffectiveHttpProxyApplicationProtocol::Http1
        );
    }
}

#[test]
fn configured_alpn_without_http1_is_rejected() {
    for configured in [Some(""), Some("h2"), Some("h3,h2")] {
        let error = EffectiveHttpProxyApplicationProtocol::from_configured_alpn(configured)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no supported ALPN"), "{error}");
    }
}

#[test]
fn negotiated_alpn_accepts_only_absent_or_http1() {
    let protocol = EffectiveHttpProxyApplicationProtocol::Http1;
    assert!(protocol.validate_negotiated_alpn(None).is_ok());
    assert!(
        protocol
            .validate_negotiated_alpn(Some(HTTP_1_1_ALPN.as_bytes()))
            .is_ok()
    );
    assert!(protocol.validate_negotiated_alpn(Some(b"h2")).is_err());
}
