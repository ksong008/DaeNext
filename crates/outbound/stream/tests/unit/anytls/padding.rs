use super::*;

#[test]
fn default_scheme_matches_the_advertised_contract_and_half_open_ranges() {
    let scheme = AnyTlsPaddingScheme::official_default();
    assert_eq!(scheme.stop(), contract::PADDING_STOP);
    assert_eq!(scheme.md5_hex(), contract::DEFAULT_PADDING_MD5);
    assert_eq!(scheme.raw(), contract::DEFAULT_PADDING_RAW.as_bytes());
    assert_eq!(
        scheme.settings_bytes(),
        super::super::link::settings_bytes()
    );

    let mut sizes = Vec::new();
    for _ in 0..128 {
        scheme.sample_record_payload_sizes(1, &mut sizes);
        assert_eq!(sizes.len(), 1);
        assert!((100..400).contains(&sizes[0]));
    }
    scheme.sample_record_payload_sizes(2, &mut sizes);
    assert_eq!(sizes.len(), 9);
    assert_eq!(sizes[1], contract::CHECK_MARK);
}

#[test]
fn updated_scheme_is_bounded_by_the_wire_record_limit() {
    let scheme = AnyTlsPaddingScheme::parse(b"stop=2\n1=999999-999999,c").unwrap();
    let mut sizes = Vec::new();
    scheme.sample_record_payload_sizes(1, &mut sizes);
    assert_eq!(sizes, vec![i32::from(u16::MAX), contract::CHECK_MARK]);
    assert!(AnyTlsPaddingScheme::parse(b"1=10-20").is_err());
    assert!(AnyTlsPaddingScheme::parse(b"stop=x\n1=10-20").is_err());
}
