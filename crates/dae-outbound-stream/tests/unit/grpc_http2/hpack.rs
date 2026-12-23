use super::*;
use crate::hpack::push_hpack_string;

#[test]
fn hpack_string_supports_long_configured_values() {
    let value = vec![b'a'; 255];
    let mut encoded = Vec::new();
    push_hpack_string(&mut encoded, &value);
    assert_eq!(&encoded[..3], &[0x7f, 0x80, 0x01]);
    assert_eq!(&encoded[3..], value);

    let headers = grpc_request_headers_payload(&"s".repeat(200), &"a".repeat(200));
    assert!(!headers.is_empty());
}
