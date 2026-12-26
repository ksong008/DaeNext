use super::*;

#[test]
fn reality_client_version_parser_accepts_three_u8_parts() {
    assert_eq!(parse_reality_client_version("26.6.27"), Some([26, 6, 27]));
    assert_eq!(parse_reality_client_version("0.0.0"), Some([0, 0, 0]));
    assert_eq!(
        parse_reality_client_version("255.255.255"),
        Some([255, 255, 255])
    );
}

#[test]
fn reality_client_version_parser_rejects_invalid_shapes() {
    for input in ["", "26.6", "26.6.27.1", "26..27", "256.6.27", "x.6.27"] {
        assert_eq!(parse_reality_client_version(input), None);
    }
}
