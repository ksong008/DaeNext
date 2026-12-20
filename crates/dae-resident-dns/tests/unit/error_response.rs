use super::*;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

fn build_dns_truncated_response(request: &[u8]) -> Result<Vec<u8>, String> {
    let view =
        DnsPacketView::parse(request).map_err(|err| format!("parse DNS request for TC: {err}"))?;
    ensure_dns_request(&view)?;
    build_empty_dns_response(request, &view, DNS_RCODE_NOERROR, true)
}

#[test]
fn servfail_response_preserves_question_and_request_id() {
    let response = build_dns_server_failure_response(QUERY).unwrap();

    assert_eq!(&response[0..2], &[0x12, 0x34]);
    assert_eq!(
        u16::from_be_bytes([response[2], response[3]]) & DNS_RCODE_MASK,
        DNS_RCODE_SERVFAIL
    );
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert_eq!(&response[DNS_HEADER_LEN..], &QUERY[DNS_HEADER_LEN..]);
}

#[test]
fn truncated_response_sets_tc_without_answers() {
    let response = build_dns_truncated_response(QUERY).unwrap();
    let flags = u16::from_be_bytes([response[2], response[3]]);

    assert_ne!(flags & DNS_FLAG_TRUNCATED, 0);
    assert_eq!(flags & DNS_RCODE_MASK, DNS_RCODE_NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
}

#[test]
fn servfail_rejects_response_payload() {
    let mut response = QUERY.to_vec();
    response[2] |= (DNS_FLAG_RESPONSE >> 8) as u8;

    assert!(build_dns_server_failure_response(&response).is_err());
}
