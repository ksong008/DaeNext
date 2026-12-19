use super::*;

#[test]
fn fixture_user_defined_outbounds_reject_reserved_indices() {
    assert_eq!(
        request_outbound_from_fixture("index:251").unwrap(),
        DnsRequestOutboundIndex::USER_DEFINED_MAX
    );
    assert!(request_outbound_from_fixture("index:252").is_err());
    assert_eq!(
        response_outbound_from_fixture("upstream:251").unwrap(),
        DnsResponseOutboundIndex::USER_DEFINED_MAX
    );
    assert!(response_outbound_from_fixture("upstream:252").is_err());
    assert!(request_outbound_from_fixture("index:65536").is_err());
}

#[test]
fn request_matcher_covers_qname_qtype_not_and_fallback() {
    let matcher = RequestMatcher::from_fixture_value(&serde_json::json!({
        "domain_sets": [
            {"bit": 0, "key": "suffix", "patterns": ["example.com"]}
        ],
        "matches": [
            {"type": "domain_set", "upstream": "logical_and"},
            {"type": "qtype", "value": 1, "upstream": "upstream:2"},
            {"type": "qtype", "value": 28, "not": true, "upstream": "reject"},
            {"type": "fallback", "upstream": "asis"}
        ]
    }))
    .unwrap();

    assert_eq!(
        matcher.match_request("www.example.com", 1).unwrap().value(),
        2
    );
    assert_eq!(
        matcher.match_request("www.example.com", 28).unwrap(),
        DnsRequestOutboundIndex::ASIS
    );
    assert_eq!(
        matcher.match_request("www.invalid.test", 16).unwrap(),
        DnsRequestOutboundIndex::REJECT
    );
}

#[test]
fn response_matcher_covers_qname_qtype_ip_upstream_and_fallback() {
    let matcher = ResponseMatcher::from_fixture_value(&serde_json::json!({
        "domain_sets": [
            {"bit": 0, "key": "suffix", "patterns": ["example.com"]}
        ],
        "lpm_sets": [
            {"prefixes": ["203.0.113.0/24"]}
        ],
        "matches": [
            {"type": "domain_set", "upstream": "logical_and"},
            {"type": "qtype", "qtype": 1, "upstream": "logical_and"},
            {"type": "ip_set", "lpm_index": 0, "upstream": "logical_and"},
            {"type": "upstream", "value": 2, "upstream": "accept"},
            {"type": "fallback", "upstream": "reject"}
        ]
    }))
    .unwrap();

    assert_eq!(
        matcher
            .match_response(
                "www.example.com",
                1,
                &["203.0.113.42".parse().unwrap()],
                DnsRequestOutboundIndex(2),
            )
            .unwrap(),
        DnsResponseOutboundIndex::ACCEPT
    );
    assert_eq!(
        matcher
            .match_response(
                "www.example.com",
                1,
                &["198.51.100.42".parse().unwrap()],
                DnsRequestOutboundIndex(2),
            )
            .unwrap(),
        DnsResponseOutboundIndex::REJECT
    );
}

#[test]
fn response_matcher_typed_sets_cover_qname_qtype_ip_upstream_and_fallback() {
    let patterns = SharedDomainSet::new(vec!["example.com".to_owned()], DomainKey::Suffix)
        .expect("domain set");
    let matcher = ResponseMatcher::from_shared_typed_sets(
        vec![DnsDomainSet { bit: 0, patterns }],
        vec![vec![IpPrefix::parse("203.0.113.0/24").unwrap()]],
        vec![
            DnsResponseMatchSpec {
                kind: DnsResponseMatchKind::DomainSet,
                value: 0,
                not: false,
                upstream: DnsResponseOutboundIndex::LOGICAL_AND,
            },
            DnsResponseMatchSpec {
                kind: DnsResponseMatchKind::QType,
                value: 1,
                not: false,
                upstream: DnsResponseOutboundIndex::LOGICAL_AND,
            },
            DnsResponseMatchSpec {
                kind: DnsResponseMatchKind::IpSet,
                value: 0,
                not: false,
                upstream: DnsResponseOutboundIndex::LOGICAL_AND,
            },
            DnsResponseMatchSpec {
                kind: DnsResponseMatchKind::Upstream,
                value: 2,
                not: false,
                upstream: DnsResponseOutboundIndex::ACCEPT,
            },
            DnsResponseMatchSpec {
                kind: DnsResponseMatchKind::Fallback,
                value: 0,
                not: false,
                upstream: DnsResponseOutboundIndex::REJECT,
            },
        ],
    )
    .unwrap();

    assert_eq!(
        matcher
            .match_response(
                "www.example.com",
                1,
                &["203.0.113.42".parse().unwrap()],
                DnsRequestOutboundIndex(2),
            )
            .unwrap(),
        DnsResponseOutboundIndex::ACCEPT
    );
    assert_eq!(
        matcher
            .match_response(
                "www.example.com",
                1,
                &["198.51.100.42".parse().unwrap()],
                DnsRequestOutboundIndex(2),
            )
            .unwrap(),
        DnsResponseOutboundIndex::REJECT
    );
}
