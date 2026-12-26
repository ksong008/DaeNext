use super::*;

#[test]
fn packet_view_validates_question_and_id_without_owned_parse() {
    let request = [
        0x11, 0x11, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let matching = [
        0x11, 0x11, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'E', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'C', b'O', b'M', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let mismatched_id = [
        0x22, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let mismatched_question = [
        0x11, 0x11, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'o', b't',
        b'h', b'e', b'r', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00,
        0x01,
    ];

    let request = DnsPacketView::parse(&request).unwrap();
    let matching = DnsPacketView::parse(&matching).unwrap();
    let mismatched_id = DnsPacketView::parse(&mismatched_id).unwrap();
    let mismatched_question = DnsPacketView::parse(&mismatched_question).unwrap();

    assert!(validate_dns_packet_response_for_request_fast(&request, Some(&matching), true).is_ok());
    assert_eq!(
        validate_dns_packet_response_for_request_fast(&request, Some(&mismatched_id), true),
        Err(DnsValidationError::IdMismatch {
            got: 0x2222,
            want: 0x1111
        })
    );
    assert!(
        validate_dns_packet_response_for_request_fast(&request, Some(&mismatched_id), false)
            .is_ok()
    );
    assert_eq!(
        validate_dns_packet_response_for_request_fast(&request, Some(&mismatched_question), true),
        Err(DnsValidationError::QuestionMismatch { index: 0 })
    );
    assert_eq!(request.question_count(), 1);
    let question = matching.questions().next().unwrap();
    assert_eq!(question.qtype(), 1);
    assert_eq!(
        question.qname_to_canonical_string().unwrap(),
        "example.com."
    );
    assert!(
        question
            .qname_canonical_eq_ignore_ascii_case("Example.COM")
            .unwrap()
    );
    assert_eq!(
        question.format_question().unwrap(),
        "example.com. A class=1"
    );
    assert!(
        validate_dns_packet_response_for_request(request.packet, Some(matching.packet), true)
            .is_ok()
    );
}
