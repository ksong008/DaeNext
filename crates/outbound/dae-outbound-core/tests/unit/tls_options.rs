use super::*;

#[test]
fn aliases_preserve_unset_false_and_true() {
    for key in ALLOW_INSECURE_ALIASES {
        for (value, expected) in [
            ("", None),
            ("0", Some(false)),
            ("false", Some(false)),
            ("1", Some(true)),
            ("True", Some(true)),
        ] {
            let query = vec![(Cow::Borrowed(*key), Cow::Borrowed(value))];
            assert_eq!(parse_allow_insecure(&query).unwrap(), expected);
        }
    }
    assert_eq!(parse_allow_insecure(&[]).unwrap(), None);
}

#[test]
fn malformed_and_conflicting_overrides_are_rejected() {
    for raw in [
        "insecure=invalid",
        "insecure=0&allowInsecure=1",
        "insecure=1&insecure=0",
    ] {
        let query = url::form_urlencoded::parse(raw.as_bytes()).collect::<Vec<_>>();
        assert!(parse_allow_insecure(&query).is_err());
    }
}
