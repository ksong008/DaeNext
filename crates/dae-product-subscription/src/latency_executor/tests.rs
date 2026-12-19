use super::*;

#[test]
fn panic_payload_message_preserves_string_payloads() {
    let literal = "latency panic literal";
    let owned = "latency panic string".to_owned();

    assert_eq!(panic_payload_message(&literal), literal);
    assert_eq!(panic_payload_message(&owned), owned);
}
