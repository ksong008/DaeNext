use super::*;
use crate::abi::BpfIpBytes;

fn ip(last: u8) -> BpfIpBytes {
    let mut value = BpfIpBytes::zeroed();
    value.u6_addr8[15] = last;
    value
}

fn tuple(sport: u16, dport: u16, l4proto: u8) -> BpfTuplesKey {
    BpfTuplesKey {
        sip: ip(1),
        dip: ip(2),
        sport,
        dport,
        l4proto,
        padding: [0; 3],
    }
}

#[test]
fn forward_and_return_tuples_rebuild_the_same_flow_key() {
    let forward = tuple(12345, 443, 6);
    let mut forward_key = BpfRedirectKey::zeroed();
    unsafe { from_forward_tuple(&forward, &mut forward_key) };
    let mut reply = packet::ParsedPacket::zeroed();
    reply.sip = forward.dip;
    reply.dip = forward.sip;
    reply.sport = forward.dport;
    reply.dport = forward.sport;
    reply.l4proto = forward.l4proto;
    let return_key = from_return_packet(&reply);
    assert_eq!(forward_key.sip.u6_addr8, return_key.sip.u6_addr8);
    assert_eq!(forward_key.dip.u6_addr8, return_key.dip.u6_addr8);
    assert_eq!(forward_key.sport, return_key.sport);
    assert_eq!(forward_key.dport, return_key.dport);
    assert_eq!(forward_key.l4proto, return_key.l4proto);
    assert_eq!(forward_key.abi_version, REDIRECT_TRACK_ABI_VERSION);
    assert_eq!(forward_key.generation, return_key.generation);
}

#[test]
fn ports_and_protocol_are_part_of_redirect_identity() {
    let mut first = BpfRedirectKey::zeroed();
    let mut second = BpfRedirectKey::zeroed();
    let mut third = BpfRedirectKey::zeroed();
    unsafe {
        from_forward_tuple(&tuple(10000, 443, 6), &mut first);
        from_forward_tuple(&tuple(10001, 443, 6), &mut second);
        from_forward_tuple(&tuple(10000, 443, 17), &mut third);
    }
    assert_ne!(first.sport, second.sport);
    assert_ne!(first.l4proto, third.l4proto);
}
