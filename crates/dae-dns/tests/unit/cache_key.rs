use super::*;

#[test]
fn dns_cache_key_matches_golden_fixture() {
    let fixture = dae_golden::load_json("dns/cache_key/basic.json").unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    for case in cases {
        let key = DnsCacheKey::new(
            case["qname"].as_str().unwrap(),
            u16::try_from(case["qtype"].as_u64().unwrap()).unwrap(),
            u16::try_from(case["qclass"].as_u64().unwrap()).unwrap(),
        );
        assert_eq!(key.qname, case["key"]["qname"].as_str().unwrap());
        assert_eq!(
            key.qtype,
            u16::try_from(case["key"]["qtype"].as_u64().unwrap()).unwrap()
        );
        assert_eq!(
            key.qclass,
            u16::try_from(case["key"]["qclass"].as_u64().unwrap()).unwrap()
        );
        assert_eq!(key.to_string(), case["key"]["string"].as_str().unwrap());
    }

    let inet = &cases[0];
    assert_eq!(
        parse_dns_cache_key(inet["legacy"].as_str().unwrap()).unwrap(),
        DnsCacheKey::new("example.com.", 1, 1)
    );
    assert_eq!(
        parse_dns_cache_key(inet["structured"].as_str().unwrap()).unwrap(),
        DnsCacheKey::new("example.com.", 1, 1)
    );
}
