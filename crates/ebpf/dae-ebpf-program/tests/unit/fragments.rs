use super::*;
use crate::packet::IPPROTO_UDP;

#[test]
fn route_misses_and_expiry_at_two_seconds_are_distinct() {
    let mut route: FragmentRoute = unsafe { core::mem::zeroed() };
    route.expires = 17 + FRAGMENT_ROUTE_LIFETIME_NS;
    unsafe {
        assert_eq!(check_route(ptr::null(), 17), Err(RouteError::Miss));
        assert!(check_route(&route, 2_000_000_016).is_ok());
        assert_eq!(check_route(&route, 2_000_000_017), Err(RouteError::Expired));
        assert_eq!(
            check_route(&route, 30_000_000_017),
            Err(RouteError::Expired)
        );
    }
}

#[test]
fn fragment_keys_keep_interfaces_and_paths_distinct_without_udp_ports() {
    let mut skb: __sk_buff = unsafe { core::mem::zeroed() };
    skb.ifindex = 3;
    let mut packet = ParsedPacket::zeroed();
    packet.l4proto = IPPROTO_UDP;
    packet.ipv4_id = 187;
    packet.ipv4_fragment = 0x2000;
    packet.sport = 40001_u16.to_be();
    packet.dport = 30774_u16.to_be();

    let first = unsafe { key(&skb, &packet, WAN_EGRESS) };
    packet.ipv4_fragment = 185;
    packet.sport = 0;
    packet.dport = 0;
    assert_eq!(first, unsafe { key(&skb, &packet, WAN_EGRESS) });
    assert_ne!(first, unsafe { key(&skb, &packet, LAN_INGRESS) });
    assert_ne!(first, unsafe { key(&skb, &packet, PROXY_REPLY) });

    skb.ifindex = 4;
    assert_ne!(first, unsafe { key(&skb, &packet, WAN_EGRESS) });
    skb.ifindex = 3;
    packet.vlan_metadata = 1;
    packet.vlan_tci[0] = 8;
    assert_ne!(first, unsafe { key(&skb, &packet, WAN_EGRESS) });
}
