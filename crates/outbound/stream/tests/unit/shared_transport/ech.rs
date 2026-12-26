use super::*;

const BORINGSSL_ECH_CONFIG_LIST_BASE64: &str =
    "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";

#[test]
fn parses_and_canonicalizes_official_ech_config_list_bytes() {
    let parsed = EchConfigList::parse_base64(BORINGSSL_ECH_CONFIG_LIST_BASE64).unwrap();

    assert_eq!(parsed.bytes().len(), 64);
    assert_eq!(parsed.canonical_base64(), BORINGSSL_ECH_CONFIG_LIST_BASE64);
    assert_eq!(
        parsed.sha256_hex(),
        "9af1ab5180107aaa5ea758daf3435f20e4815af6889436ad6d884ea139b0c74f"
    );
    assert!(!format!("{parsed:?}").contains(BORINGSSL_ECH_CONFIG_LIST_BASE64));
}

#[test]
fn rejects_non_standard_base64_and_malformed_lists() {
    assert!(matches!(
        EchConfigList::parse_base64("AA-_"),
        Err(EchConfigListError::InvalidBase64(_))
    ));
    assert!(matches!(
        EchConfigList::parse_base64("AQIDBA=="),
        Err(EchConfigListError::InvalidConfigList(_))
    ));
}

#[test]
fn enforces_encoded_and_decoded_size_limits_before_tls_use() {
    assert!(matches!(
        EchConfigList::parse_base64(&"A".repeat(ECH_CONFIG_LIST_MAX_BASE64_BYTES + 1)),
        Err(EchConfigListError::EncodedTooLarge { .. })
    ));
    assert!(matches!(
        EchConfigList::from_bytes(vec![0; ECH_CONFIG_LIST_MAX_BYTES + 1]),
        Err(EchConfigListError::DecodedTooLarge { .. })
    ));
}

#[test]
fn optional_parser_treats_only_trimmed_empty_input_as_absent() {
    assert_eq!(parse_optional_ech_config_list("  \n\t ").unwrap(), None);
    assert!(parse_optional_ech_config_list("not base64").is_err());
}
