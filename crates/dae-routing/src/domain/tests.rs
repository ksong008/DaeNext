use super::*;

#[test]
fn domain_matcher_bitmap_matches_golden_fixture() {
    let fixture = dae_golden::load_json("routing/domain_matcher/basic_bitmap.json").unwrap();
    let bit_length = fixture["bit_length"].as_u64().unwrap() as usize;
    let mut matcher = DomainMatcher::new(bit_length);

    for set in fixture["sets"].as_array().unwrap() {
        let bit = set["bit"].as_u64().unwrap() as usize;
        let key = DomainKey::try_from(set["key"].as_str().unwrap()).unwrap();
        let patterns = set["patterns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned());
        matcher.add_set(bit, patterns, key).unwrap();
    }

    for case in fixture["queries"].as_array().unwrap() {
        let domain = case["domain"].as_str().unwrap();
        let want = u32_array(&case["bitmap"]);
        let allocated = matcher.match_domain_bitmap(domain);
        let mut reuse = vec![0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc];
        let reused = matcher.match_domain_bitmap_into(domain, &mut reuse);
        let mut native = vec![0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc];
        let words = matcher.fill_domain_bitmap(domain, &mut native).unwrap();

        assert_eq!(allocated, want, "{domain}");
        assert_eq!(reused, want, "{domain}");
        assert_eq!(&native[..words], want.as_slice(), "{domain}");
        assert_eq!(
            allocated == reused,
            case["reuse_same_bits"].as_bool().unwrap(),
            "{domain}"
        );
    }

    let mut too_short = [0_u32; 1];
    let err = matcher
        .fill_domain_bitmap("example.com", &mut too_short)
        .unwrap_err();
    assert!(err.to_string().contains("domain bitmap buffer too short"));
}

#[test]
fn domain_set_indexes_preserve_full_and_suffix_semantics() {
    let full = SharedDomainSet::new(["Example.COM."], DomainKey::Full).unwrap();
    let mut matcher = DomainMatcher::new(1);
    matcher.add_shared_set(0, full.clone());
    assert_eq!(matcher.match_domain_bitmap("EXAMPLE.COM."), vec![1]);

    assert!(full.matches("example.com"));
    assert!(!full.matches("www.example.com"));

    let suffix = SharedDomainSet::new(["example.com"], DomainKey::Suffix).unwrap();
    assert!(suffix.matches("example.com"));
    assert!(suffix.matches("www.example.com"));

    let subdomain_only = SharedDomainSet::new([".child.example.com"], DomainKey::Suffix).unwrap();
    assert!(!subdomain_only.matches("child.example.com"));
    assert!(subdomain_only.matches("www.child.example.com"));
}

#[test]
fn domain_matcher_normalizes_queries_and_preserves_regex_semantics() {
    let mut matcher = DomainMatcher::new(4);
    matcher
        .add_set(0, ["example.com"], DomainKey::Suffix)
        .unwrap();
    matcher
        .add_set(1, [".child.example.com"], DomainKey::Suffix)
        .unwrap();
    matcher
        .add_set(2, ["streaming"], DomainKey::Keyword)
        .unwrap();
    matcher
        .add_set(3, [r"^api[0-9]+\.service\.example\.com$"], DomainKey::Regex)
        .unwrap();

    assert_eq!(matcher.match_domain_bitmap("WWW.EXAMPLE.COM."), vec![0x1]);
    assert_eq!(matcher.match_domain_bitmap("child.example.com"), vec![0x1]);
    assert_eq!(
        matcher.match_domain_bitmap("edge.child.example.com."),
        vec![0x3]
    );
    assert_eq!(
        matcher.match_domain_bitmap("cdn.streaming.example.com"),
        vec![0x5]
    );
    assert_eq!(
        matcher.match_domain_bitmap("api42.service.example.com."),
        vec![0x9]
    );

    let regex =
        SharedDomainSet::new([r"^api[0-9]+\.service\.example\.com$"], DomainKey::Regex).unwrap();
    assert_eq!(regex.inner.regex.len(), 1);
    assert!(regex.matches("api42.service.example.com"));
    assert!(!regex.matches("www.service.example.com"));
    assert!(SharedDomainSet::new(["("], DomainKey::Regex).is_err());
}

#[test]
fn domain_set_keyword_index_preserves_contains_semantics() {
    let mut patterns = (0..DOMAIN_SET_INDEX_MIN_PATTERNS)
        .map(|index| format!("keyword-{index}"))
        .collect::<Vec<_>>();
    patterns.push("video".to_owned());
    let keyword = SharedDomainSet::from_vec(patterns, DomainKey::Keyword).unwrap();
    assert!(matches!(
        keyword.inner.index,
        Some(SharedDomainSetIndex::Keyword(_))
    ));
    assert!(keyword.matches("cdn.video.example"));
    assert!(!keyword.matches("cdn.audio.example"));

    let mut case_insensitive_patterns = (0..DOMAIN_SET_INDEX_MIN_PATTERNS)
        .map(|index| format!("case-keyword-{index}"))
        .collect::<Vec<_>>();
    case_insensitive_patterns.push("Video".to_owned());
    let case_insensitive =
        SharedDomainSet::from_vec(case_insensitive_patterns, DomainKey::Keyword).unwrap();
    assert!(case_insensitive.matches("cdn.video.example"));
    assert!(case_insensitive.matches("cdn.Video.example"));

    let mut empty_patterns = (0..DOMAIN_SET_INDEX_MIN_PATTERNS)
        .map(|index| format!("empty-keyword-{index}"))
        .collect::<Vec<_>>();
    empty_patterns.push(String::new());
    let empty_keyword = SharedDomainSet::from_vec(empty_patterns, DomainKey::Keyword).unwrap();
    assert!(empty_keyword.inner.index.is_none());
    assert!(empty_keyword.matches("anything.example"));
}

fn u32_array(value: &serde_json::Value) -> Vec<u32> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|value| u32::try_from(value.as_u64().unwrap()).unwrap())
        .collect()
}
