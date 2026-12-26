use super::*;

impl SharedDomainSet {
    fn matches(&self, domain: &str) -> bool {
        self.matches_normalized(&normalize_query_domain(domain))
    }
}

#[test]
fn domain_key_parsing_preserves_try_from_results() {
    for (name, expected) in [
        ("full", DomainKey::Full),
        ("keyword", DomainKey::Keyword),
        ("suffix", DomainKey::Suffix),
        ("regex", DomainKey::Regex),
    ] {
        assert_eq!(name.parse(), Ok(expected));
        assert_eq!(DomainKey::try_from(name), Ok(expected));
    }
    let invalid = "FULL";
    let error = Err(RoutingError::InvalidDomainKey(invalid.to_owned()));
    assert_eq!(invalid.parse::<DomainKey>(), error);
    assert_eq!(DomainKey::try_from(invalid), error);
}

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

#[test]
fn position_index_agrees_with_linear_matcher_on_normalized_patterns() {
    for key in [DomainKey::Full, DomainKey::Suffix] {
        let mut patterns = (0..50)
            .map(|i| format!("domain{i}.org"))
            .collect::<Vec<_>>();
        patterns.extend(
            [
                "EXAMPLE.COM.",
                "example.com",
                ".only.org",
                "..nested.org",
                "",
            ]
            .map(str::to_owned),
        );
        let set = SharedDomainSet::from_vec(patterns, key).unwrap();
        for query in [
            "Only.org",
            "a.only.org.",
            "b.a.only.org",
            "x.example.com",
            "EXAMPLE.com.",
            "example.comm",
            "domain48.org",
            "a..nested.org",
            "a.nested.org",
            "..",
            "a..domain1.org",
        ] {
            assert_eq!(
                set.matches(query),
                linear_domain_set_matches(key, &normalize_query_domain(query), set.patterns(), &[]),
                "{key:?} {query}"
            );
        }
    }
}

#[test]
fn rebuilt_suffix_index_keeps_previous_queries_isolated() {
    let build = |pattern: &str| {
        let mut names = (0..DOMAIN_SET_INDEX_MIN_PATTERNS)
            .map(|i| format!("name{i}.example"))
            .collect::<Vec<_>>();
        names.push(pattern.to_owned());
        SharedDomainSet::from_vec(names, DomainKey::Suffix).unwrap()
    };
    let previous = build("Old.Example.");
    let current = build(".new.example");
    for (name, old, new) in [
        ("old.example", true, false),
        ("www.OLD.example.", true, false),
        ("new.example", false, false),
        ("a.new.EXAMPLE.", false, true),
        ("anew.example", false, false),
        ("x.name3.example", true, true),
        ("name3.example.net", false, false),
    ] {
        assert_eq!(previous.matches(name), old, "{name}");
        assert_eq!(current.matches(name), new, "{name}");
    }
    assert_eq!(previous.patterns().last().unwrap(), "old.example");
    assert_eq!(current.patterns().last().unwrap(), ".new.example");
}

#[test]
fn indexed_patterns_keep_the_last_position_across_power_of_two_boundaries() {
    for count in [32, 33, 63, 64, 65, 1025] {
        let mut names: Vec<_> = (0..count).map(|i| format!("name{i}.example")).collect();
        names[1] = "NAME0.EXAMPLE.".to_owned();
        let set = SharedDomainSet::from_vec(names, DomainKey::Full).unwrap();
        let Some(SharedDomainSetIndex::Full(index)) = set.inner.index.as_ref() else {
            panic!("expected a full domain index")
        };
        assert_eq!(index.slots.len(), count - 1);
        for pattern in set.patterns() {
            assert!(index.contains(set.patterns(), pattern));
        }
        assert!(!set.matches("missing.example"));
    }
}

#[test]
fn a_matching_fingerprint_alone_cannot_match_a_domain() {
    let patterns = vec![String::from("stored.example")];
    let mut index = PatternIndex::new(&patterns).unwrap();
    let other = "other.example";
    let h = PatternIndex::pattern_hash(&index.hash, other);
    // Put the wrong pattern in the exact bucket with the queried fingerprint.
    index.slots.clear();
    index
        .slots
        .insert_unique(h, h as u32 & !index.position_mask, |_| h);
    assert!(!index.contains(&patterns, other));
}

#[test]
fn bitmap_normalizes_once_for_all_kinds_and_preserves_suffix_boundaries() {
    let mut matcher = DomainMatcher::new(3);
    for (bit, key, extra) in [
        (0, DomainKey::Full, "api.example.net"),
        (1, DomainKey::Suffix, ".example.net"),
        (2, DomainKey::Keyword, "api"),
    ] {
        let patterns = (0..32)
            .map(|i| format!("unused{i}.example"))
            .chain([extra.to_owned()]);
        matcher.add_set(bit, patterns, key).unwrap();
    }
    for (query, bits) in [
        ("API.Example.Net.", 7),
        ("Example.NET", 0),
        ("api.other.example.net", 6),
        ("api.otherexample.net", 4),
        ("api.example.net.invalid", 4),
    ] {
        assert_eq!(matcher.match_domain_bitmap(query), [bits], "{query}");
    }
}
