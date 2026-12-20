use super::*;

#[test]
fn proxy_reply_requires_the_runtime_dae0_ingress() {
    assert!(is_proxy_reply_ingress(7, 7));
    assert!(!is_proxy_reply_ingress(8, 7));
    assert!(!is_proxy_reply_ingress(0, 7));
    assert!(!is_proxy_reply_ingress(0, 0));
}

fn redirect_entry(link_layer: u8) -> BpfRedirectEntry {
    let mut entry = BpfRedirectEntry::zeroed();
    entry.link_layer = link_layer;
    entry
}

#[test]
fn redirect_entry_records_original_link_layer_without_changing_layout() {
    assert_eq!(
        redirect_link_layer_for_header_len(ETH_HLEN),
        REDIRECT_LINK_LAYER_L2
    );
    assert_eq!(
        redirect_link_layer_for_header_len(0),
        REDIRECT_LINK_LAYER_L3
    );
}

#[test]
fn chain_next_is_non_terminal_pass_through_action() {
    assert_eq!(TCX_NEXT, TC_ACT_UNSPEC);
    assert_eq!(chain_next(), TCX_NEXT);
    assert_ne!(chain_next(), TC_ACT_OK);
    assert_ne!(chain_next(), TC_ACT_SHOT);
}

#[test]
fn unavailable_udp_state_is_terminal_fail_closed() {
    assert_eq!(udp_state_unavailable_action(), TC_ACT_SHOT);
    assert_ne!(udp_state_unavailable_action(), chain_next());
    assert_ne!(udp_state_unavailable_action(), TC_ACT_OK);
    assert_eq!(
        udp_state_unavailable_action_for_policy(
            crate::abi::UDP_STATE_SATURATION_POLICY_FAIL_CLOSED
        ),
        TC_ACT_SHOT
    );
    assert_eq!(
        udp_state_unavailable_action_for_policy(u32::MAX),
        TC_ACT_SHOT
    );
}

#[test]
fn tproxy_port_protection_only_drops_protected_tcp_and_udp_wan_destinations() {
    let port = u16::to_be(12345);
    assert!(protected_wan_destination(IPPROTO_TCP, port, true, port));
    assert!(protected_wan_destination(IPPROTO_UDP, port, true, port));
    assert!(!protected_wan_destination(IPPROTO_TCP, port, false, port));
    assert!(!protected_wan_destination(
        IPPROTO_TCP,
        u16::to_be(443),
        true,
        port
    ));
    assert!(!protected_wan_destination(IPPROTO_ICMPV6, port, true, port));
}

#[test]
fn physical_wan_control_plane_passthrough_continues_the_chain() {
    assert_eq!(
        physical_wan_control_plane_passthrough_action(),
        chain_next()
    );
    assert_ne!(physical_wan_control_plane_passthrough_action(), TC_ACT_OK);
    assert_ne!(physical_wan_control_plane_passthrough_action(), TC_ACT_SHOT);
}

#[test]
fn l3_wan_egress_return_path_defers_temporary_mac_removal_to_kernel_redirect() {
    let l2 = redirect_entry(REDIRECT_LINK_LAYER_L2);
    let l3 = redirect_entry(REDIRECT_LINK_LAYER_L3);
    let unsupported = redirect_entry(0);

    assert_eq!(
        redirect_link_layer_for_header_len(ETH_HLEN),
        REDIRECT_LINK_LAYER_L2
    );
    assert_eq!(
        redirect_link_layer_for_header_len(0),
        REDIRECT_LINK_LAYER_L3
    );
    assert!(redirect_entry_requires_l2_restore(&l2));
    assert!(!redirect_entry_uses_l3_no_mac_redirect(&l2));
    assert!(!redirect_entry_requires_l2_restore(&l3));
    assert!(redirect_entry_uses_l3_no_mac_redirect(&l3));
    assert!(!redirect_entry_requires_l2_restore(&unsupported));
    assert!(!redirect_entry_uses_l3_no_mac_redirect(&unsupported));
}
