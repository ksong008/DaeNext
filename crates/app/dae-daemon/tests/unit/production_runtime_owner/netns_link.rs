use super::{NetnsLinkMode, parse_netns_link_mode};

#[test]
fn parses_compatible_netns_link_modes() {
    assert_eq!(parse_netns_link_mode("").unwrap(), NetnsLinkMode::Auto);
    assert_eq!(
        parse_netns_link_mode(" auto ").unwrap(),
        NetnsLinkMode::Auto
    );
    assert_eq!(parse_netns_link_mode("VETH").unwrap(), NetnsLinkMode::Veth);
    assert_eq!(
        parse_netns_link_mode("netkit").unwrap(),
        NetnsLinkMode::Netkit
    );
    assert!(parse_netns_link_mode("tcx").is_err());
}
