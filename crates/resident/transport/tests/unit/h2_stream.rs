use super::*;

#[test]
fn legacy_h2_body_request_uses_http2_pseudo_header_encoding() {
    let request = h2_body_request(
        "https://transport.invalid/tunnel".to_owned(),
        "legacy carrier test",
    )
    .unwrap();

    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.method(), http::Method::PUT);
    assert_eq!(request.uri().authority().unwrap(), "transport.invalid");
}
