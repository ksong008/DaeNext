use super::{
    ACTIVE_DNS_DEFAULT_QNAME, ACTIVE_DNS_DEFAULT_TARGET_PORT, ACTIVE_DNS_QCLASS_IN,
    ACTIVE_DNS_QTYPE_A, active_dns_cache_contract, active_dns_packet_question_matches,
    active_dns_question_matches, build_active_dns_a_response,
};
use crate::{DnsPacketView, DnsQuestion, validate_dns_packet_response_for_request};
use std::net::Ipv4Addr;

#[test]
fn active_dns_cache_contract_preserves_default_port_and_cache_semantics() {
    let contract = active_dns_cache_contract();
    assert_eq!(ACTIVE_DNS_DEFAULT_TARGET_PORT, 53);
    assert_eq!(contract.qtype, ACTIVE_DNS_QTYPE_A);
    assert_eq!(contract.qclass, ACTIVE_DNS_QCLASS_IN);
    assert!(contract.cache_key_includes_qclass);
    assert!(contract.packed_response_id_rewrite_required);
    assert!(contract.reload_snapshot_required);
    assert!(contract.domain_routing_owner_migration_required);
    assert!(!contract.live_cache_restored);
}

#[test]
fn active_dns_question_match_includes_qclass() {
    let question = DnsQuestion {
        qname: ACTIVE_DNS_DEFAULT_QNAME.to_owned(),
        qtype: ACTIVE_DNS_QTYPE_A,
        qclass: ACTIVE_DNS_QCLASS_IN,
    };
    assert!(active_dns_question_matches(
        &question,
        ACTIVE_DNS_DEFAULT_QNAME
    ));

    let wrong_class = DnsQuestion {
        qclass: 3,
        ..question
    };
    assert!(!active_dns_question_matches(
        &wrong_class,
        ACTIVE_DNS_DEFAULT_QNAME
    ));
}

#[test]
fn active_dns_a_response_roundtrips_request_id_and_validates() {
    let query = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let request = DnsPacketView::parse(&query).unwrap();
    let question = request.questions().next().unwrap();
    assert!(active_dns_packet_question_matches(&question, "example.com").unwrap());
    assert_eq!(
        question.qname_to_canonical_string().unwrap(),
        "example.com."
    );
    let response = build_active_dns_a_response(&query, Ipv4Addr::new(203, 0, 113, 54), 30).unwrap();
    assert_eq!(&response[0..2], &query[0..2]);
    validate_dns_packet_response_for_request(&query, Some(&response), true).unwrap();
}
