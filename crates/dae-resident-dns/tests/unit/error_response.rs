use super::*;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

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
    use dae_dns::DNS_FLAG_TRUNCATED;
    let mut full = build_dns_server_failure_response(QUERY).unwrap();
    full[3] &= 0xf0;
    full.resize(600, 0);
    let response = crate::fit_dns_response_to_udp_request(QUERY, full).unwrap();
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

#[test]
fn local_servfail_and_reject_reply_with_fresh_opt_and_no_padding() {
    let mut q = QUERY.to_vec();
    q[11] = 1;
    q.extend([0, 0, 41, 16, 0, 0, 0, 128, 0, 0, 6, 0, 12, 0, 2, 0, 0]);
    let view = DnsPacketView::parse(&q).unwrap();
    for reply in [
        build_dns_server_failure_response(&q).unwrap(),
        build_reject_response(&q, &view).unwrap(),
    ] {
        assert_eq!(reply[11], 1);
        assert_eq!(
            &reply[QUERY.len()..],
            &[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]
        );
    }
}

#[test]
fn malformed_opt_and_question_fail_locally_before_routing() {
    let mut bad = QUERY.to_vec();
    bad[11] = 1;
    bad.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 12, 0, 2]);
    for input in [bad.as_slice(), &QUERY[..QUERY.len() - 1]] {
        let CheckedQuery::Reply(reply) = check_query(input).unwrap() else {
            panic!("accepted malformed query")
        };
        assert_eq!(reply[3] & 15, FORMERR as u8);
    }
    assert!(check_query(&QUERY[..11]).is_err());
}
