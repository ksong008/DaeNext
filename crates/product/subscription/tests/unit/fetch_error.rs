use super::*;

#[test]
fn unknown_issuer_is_a_tls_fetch_failure() {
    let error = io::Error::new(
        io::ErrorKind::InvalidData,
        "BoringSSL TLS handshake: unknown ca",
    );
    let failure = SubscriptionFetchFailure::from_io_error(&error);
    assert_eq!(failure.kind, SubscriptionFetchFailureKind::TlsUnknownIssuer);
    assert_eq!(failure.response_value()["code"], "tls_unknown_issuer");
    assert_eq!(failure.response_value()["retryable"], false);
}

#[test]
fn transport_timeout_remains_retryable() {
    let error = io::Error::new(io::ErrorKind::TimedOut, "read subscription response");
    let failure = SubscriptionFetchFailure::from_io_error(&error);
    assert_eq!(failure.kind, SubscriptionFetchFailureKind::Timeout);
    assert_eq!(failure.response_value()["retryable"], true);
}

#[test]
fn error_response_never_echoes_source_text() {
    let error = io::Error::other(
        "https://example.invalid/api/subscribe?token=do-not-return failed unexpectedly",
    );
    let response = SubscriptionFetchFailure::from_io_error(&error).response_value();
    let encoded = response.to_string();
    assert!(!encoded.contains("example.invalid"));
    assert!(!encoded.contains("do-not-return"));
}
