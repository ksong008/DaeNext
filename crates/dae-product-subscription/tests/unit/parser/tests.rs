#[test]
fn imported_mieru_link_preserves_mtu_and_trims_before_storage() {
    let link = "mierus://u:p@example.org?mtu=1400&multiplexing=MULTIPLEXING_OFF&port=443&profile=default&protocol=TCP#home";
    let padded = format!("  {link}\r\n");
    super::validate_mieru_node_link(&padded).unwrap();
    let parsed = super::parse_node_link(&padded, None);
    assert_eq!(parsed.protocol, "mieru");
    assert_eq!(parsed.address, "example.org:443");
    assert_eq!(parsed.display_name, "home");
    assert_eq!(parsed.normalized_link.as_deref(), Some(link));
    assert_eq!(
        parsed.stable_key,
        super::parse_node_link(link, None).stable_key
    );
}

use super::*;

#[test]
fn mieru_node_validation_matches_the_resident_parser() {
    let link = "mierus://user%40mail:p%3Ass@[2001:db8::1]?port=30775&protocol=TCP#node";
    assert_eq!(validate_mieru_node_link(link), Ok(()));
    let parsed = parse_node_link(link, None);
    assert_eq!(parsed.address, "[2001:db8::1]:30775");
    assert_eq!(parsed.protocol, "mieru");
    assert_eq!(parsed.display_name, "node");
    assert!(validate_mieru_node_link(&link.replace("protocol=TCP", "protocol=UDP")).is_err());
    assert!(validate_mieru_node_link("mieru://config").is_err());
    assert!(validate_mieru_node_link("MIERUS://user:pass@host?port=1&protocol=UDP").is_err());
    assert!(validate_mieru_node_link("socks5://127.0.0.1:1080").is_ok());
}

#[test]
fn percent_decode_is_utf8_boundary_safe() {
    assert_eq!(decode_node_label("%E6%B5%8B%E8%AF%95"), "\u{6d4b}\u{8bd5}");
    assert_eq!(
        decode_node_label("\u{539f}\u{59cb}%20label"),
        "\u{539f}\u{59cb} label"
    );
    assert_eq!(decode_node_label("invalid%GG"), "invalid%GG");
}
