use super::*;

#[test]
fn routing_tuple_uses_mapped_ipv4_and_network_order_for_both_transports() {
    let v4 = "192.0.2.1:4660".parse().unwrap();
    let v6 = "[2001:db8::2]:443".parse().unwrap();
    for proto in [6, 17] {
        let key = routing_tuple_key(v4, v6, proto);
        assert_eq!(
            key.sip.u6_addr8,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1]
        );
        assert_eq!(
            key.dip.u6_addr8,
            [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(key.sport.to_ne_bytes(), [0x12, 0x34]);
        assert_eq!(key.dport.to_ne_bytes(), [1, 187]);
        assert_eq!(key.l4proto, proto);
        assert_eq!(key.padding, [0; 3]);
    }
}
