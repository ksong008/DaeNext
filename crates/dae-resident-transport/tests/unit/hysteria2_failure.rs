use super::*;

#[test]
fn retry_disposition_is_limited_to_network_and_capacity_classes() {
    assert_eq!(
        Hysteria2Failure::new(
            Hysteria2FailureClass::NetworkAddress,
            "resolve",
            "address failed",
        )
        .retry_disposition(),
        Hysteria2RetryDisposition::Address
    );
    assert_eq!(
        Hysteria2Failure::new(Hysteria2FailureClass::NetworkPort, "connect", "port failed",)
            .retry_disposition(),
        Hysteria2RetryDisposition::Port
    );
    assert_eq!(
        Hysteria2Failure::new(
            Hysteria2FailureClass::Resource,
            "admission",
            "capacity unavailable",
        )
        .retry_disposition(),
        Hysteria2RetryDisposition::Capacity
    );
    for class in [
        Hysteria2FailureClass::TlsCertificate,
        Hysteria2FailureClass::TlsPin,
        Hysteria2FailureClass::Http3Authentication,
        Hysteria2FailureClass::Deadline,
        Hysteria2FailureClass::Draining,
        Hysteria2FailureClass::Cancelled,
        Hysteria2FailureClass::Configuration,
    ] {
        assert_eq!(
            Hysteria2Failure::new(class, "terminal", "terminal failure").retry_disposition(),
            Hysteria2RetryDisposition::Terminal
        );
    }
}

#[test]
fn public_failure_contains_only_static_redacted_fields() {
    let failure = Hysteria2Failure::new(
        Hysteria2FailureClass::TlsPin,
        "hysteria2-tls-pin",
        "Hysteria2 certificate pin verification failed",
    );
    let display = failure.to_string();
    let debug = format!("{failure:?}");
    assert_eq!(
        display,
        "hysteria2-tls-pin: Hysteria2 certificate pin verification failed"
    );
    assert!(!debug.contains("0123456789abcdef"));
    assert!(!debug.contains("hysteria2://"));
}
