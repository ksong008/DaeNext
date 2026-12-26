use super::*;

#[test]
fn reversed_domain_prefix_matches_golden_fixture() {
    let fixture = dae_golden::load_json("routing/trie/reversed_domain_prefix.json").unwrap();
    let keys = fixture["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned());
    let trie = PrefixSet::new(
        keys,
        ValidChars::new(b"0123456789abcdefghijklmnopqrstuvwxyz-.^_"),
    )
    .unwrap();

    for case in fixture["queries"].as_array().unwrap() {
        let query = case["query"].as_str().unwrap();
        assert_eq!(
            trie.has_prefix(query),
            case["hit"].as_bool().unwrap(),
            "{query}"
        );
    }
}
