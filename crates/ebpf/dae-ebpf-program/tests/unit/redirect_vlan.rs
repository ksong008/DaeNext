use super::*;

#[test]
fn metadata_preserves_depth_and_tag_protocols() {
    let metadata = 2 | 0b0000_0100;
    assert_eq!(metadata & VLAN_DEPTH_MASK, 2);
    assert_eq!(
        packet::vlan_protocol_at(metadata, 0),
        packet::ETH_P_8021AD_NETWORK as u16
    );
    assert_eq!(
        packet::vlan_protocol_at(metadata, 1),
        packet::ETH_P_8021Q_NETWORK as u16
    );
}

#[test]
fn captured_tci_values_fit_the_compact_redirect_entry() {
    let mut packet = ParsedPacket::zeroed();
    packet.vlan_metadata = 2 | 0b0000_0100;
    packet.vlan_tci = [200, 100];
    let mut entry = BpfRedirectEntry::zeroed();
    assert!(unsafe { capture(&packet, &mut entry) });
    assert_eq!(entry.vlan_metadata & VLAN_DEPTH_MASK, 2);
    assert_eq!(entry.vlan_tci, [200, 100]);
}
