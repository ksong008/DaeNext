use super::*;

fn dns_query_packet() -> Vec<u8> {
    vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ]
}

#[test]
fn udp_packet_classifier_uses_dns_timeout_only_for_valid_udp53_dns() {
    let dns = classify_udp_packet_for_contract(DNS_DEFAULT_PORT, &dns_query_packet());
    let non_dns_port = classify_udp_packet_for_contract(853, &dns_query_packet());
    let invalid_dns = classify_udp_packet_for_contract(DNS_DEFAULT_PORT, b"not-dns");

    assert!(dns.is_dns);
    assert_eq!(
        dns.nat_timeout,
        Duration::from_millis(DNS_NAT_TIMEOUT_MS as u64)
    );
    assert!(!non_dns_port.is_dns);
    assert!(!invalid_dns.is_dns);
    assert_eq!(
        non_dns_port.nat_timeout,
        Duration::from_millis(DEFAULT_NAT_TIMEOUT_MS as u64)
    );
    assert_eq!(
        invalid_dns.nat_timeout,
        Duration::from_millis(DEFAULT_NAT_TIMEOUT_MS as u64)
    );
}

#[test]
fn generic_contract_rejects_test_config_as_implementation_standard() {
    let contract = udp_dns_datapath_contract_json();

    assert!(
        !contract["global_hard_rule"]["test_machine_config_is_implementation_standard"]
            .as_bool()
            .unwrap()
    );
    assert!(
        contract["outbound_boundary"]["protocol_agnostic_outbound_selection_required"]
            .as_bool()
            .unwrap()
    );
    assert!(
        contract["runtime_admission"]["production_evidence_required_until_admitted"]
            .as_bool()
            .unwrap()
    );
}
