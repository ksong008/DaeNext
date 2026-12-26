use dae_dns::{DNS_FLAG_TRUNCATED, DNS_HEADER_LEN, DnsPacketView};
use dae_resident_dns::fit_dns_response_to_udp_request;

fn field(packet: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([packet[offset], packet[offset + 1]])
}

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

#[test]
fn classic_udp_oversize_response_becomes_explicitly_truncated() {
    let response = padded_response(QUERY, 700, 0x8180, 7);
    let truncated = fit_dns_response_to_udp_request(QUERY, response).unwrap();

    assert!(truncated.len() <= 512);
    assert_eq!(&truncated[..2], &QUERY[..2]);
    assert_ne!(field(&truncated, 2) & DNS_FLAG_TRUNCATED, 0);
    assert_eq!(field(&truncated, 4), 1);
    assert_eq!(field(&truncated, 6), 0);
    assert_eq!(field(&truncated, 8), 0);
    assert_eq!(field(&truncated, 10), 0);
    assert_eq!(&truncated[DNS_HEADER_LEN..], &QUERY[DNS_HEADER_LEN..]);
}

#[test]
fn response_within_classic_udp_limit_is_unchanged() {
    let response = padded_response(QUERY, 480, 0x8180, 1);
    assert_eq!(
        fit_dns_response_to_udp_request(QUERY, response.clone()).unwrap(),
        response
    );
}

#[test]
fn edns_payload_limit_controls_truncation() {
    let query_1232 = edns_query(1_232);
    let response_1000 = padded_response(&query_1232, 1_000, 0x8180, 8);
    assert_eq!(
        fit_dns_response_to_udp_request(&query_1232, response_1000.clone()).unwrap(),
        response_1000
    );

    let response_1500 = padded_response(&query_1232, 1_500, 0x8183, 8);
    let truncated = fit_dns_response_to_udp_request(&query_1232, response_1500).unwrap();
    assert!(truncated.len() <= 1_232);
    assert_ne!(field(&truncated, 2) & DNS_FLAG_TRUNCATED, 0);
    assert_eq!(field(&truncated, 2) & 0x000f, 3);

    let query_4096 = edns_query(4_096);
    let response_1000 = padded_response(&query_4096, 1_000, 0x8180, 8);
    assert_eq!(
        fit_dns_response_to_udp_request(&query_4096, response_1000.clone()).unwrap(),
        response_1000
    );

    let response_1500 = padded_response(&query_4096, 1_500, 0x8180, 8);
    let truncated = fit_dns_response_to_udp_request(&query_4096, response_1500).unwrap();
    assert!(truncated.len() <= 1_232);
    assert_ne!(field(&truncated, 2) & DNS_FLAG_TRUNCATED, 0);
}

#[test]
fn malformed_or_duplicate_opt_records_are_rejected() {
    let mut duplicate = edns_query(1_232);
    duplicate[10..12].copy_from_slice(&2_u16.to_be_bytes());
    duplicate.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    DnsPacketView::parse(&duplicate).unwrap();
    assert!(
        fit_dns_response_to_udp_request(&duplicate, Vec::new())
            .unwrap_err()
            .contains("more than one OPT")
    );

    let mut malformed = edns_query(1_232);
    malformed.pop();
    DnsPacketView::parse(&malformed).unwrap();
    assert!(fit_dns_response_to_udp_request(&malformed, Vec::new()).is_err());
}

fn edns_query(payload_size: u16) -> Vec<u8> {
    let mut query = QUERY.to_vec();
    query[10..12].copy_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&[0, 0, 41]);
    query.extend_from_slice(&payload_size.to_be_bytes());
    query.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    query
}

fn padded_response(query: &[u8], len: usize, flags: u16, answers: u16) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let mut response = vec![0_u8; len.max(view.answer_offset())];
    response[..2].copy_from_slice(&query[..2]);
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[4..6].copy_from_slice(&query[4..6]);
    response[6..8].copy_from_slice(&answers.to_be_bytes());
    response[DNS_HEADER_LEN..view.answer_offset()]
        .copy_from_slice(&query[DNS_HEADER_LEN..view.answer_offset()]);
    response
}

#[test]
fn max_question_and_empty_opt_always_fit_even_with_a_sub_512_offer() {
    for size in [0, 511, 512, 1232, 4096] {
        let offer = edns_query(size);
        let mut query = offer[..12].to_vec();
        for len in [63, 63, 63, 61] {
            query.push(len);
            query.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        query.extend_from_slice(&offer[QUERY.len() - 5..]);
        let end = query.len() - 11;
        query[end + 7] = 0x80;
        let full = padded_response(&query, 512, 0x8180, 1);
        assert_eq!(
            fit_dns_response_to_udp_request(&query, full.clone()).unwrap(),
            full
        );
        let tc = fit_dns_response_to_udp_request(&query, padded_response(&query, 1500, 0x8183, 1))
            .unwrap();
        assert_eq!(tc.len(), 282);
        assert_eq!(field(&tc, 2), 0x8383);
        assert_eq!(&tc[4..12], &[0, 1, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&tc[12..end], &query[12..end]);
        assert_eq!(&tc[end..], &[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    }
}

#[test]
fn local_tc_keeps_extended_rcode_without_replaying_edns_options() {
    let query = edns_query(512);
    let mut reply = query.clone();
    reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    let end = QUERY.len();
    reply[end + 5] = 1;
    reply[end + 9..].copy_from_slice(&504u16.to_be_bytes());
    reply.extend([0, 12, 1, 244]);
    reply.extend([0; 500]);
    let tc = fit_dns_response_to_udp_request(&query, reply).unwrap();
    assert_eq!(field(&tc, 2), 0x8380);
    assert_eq!(&tc[end..], &[0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
}
