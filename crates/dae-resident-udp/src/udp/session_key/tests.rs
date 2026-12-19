use super::*;

#[test]
fn dns_transaction_ids_distribute_stably_across_bounded_lanes() {
    assert_eq!(dns_request_dispatch_lane(&[0x00, 0x05], 1), 0);
    assert_eq!(dns_request_dispatch_lane(&[0x00, 0x05], 4), 1);
    assert_eq!(dns_request_dispatch_lane(&[0x00, 0x09], 4), 1);
    assert_eq!(dns_request_dispatch_lane(&[0x00, 0x06], 4), 2);
    assert_eq!(dns_request_dispatch_lane(&[0x03], 4), 3);
    assert_eq!(dns_request_dispatch_lane(&[], 4), 0);
}

#[test]
fn stable_shard_hash_is_repeatable_and_bounded() {
    let key = ("graph", "outbound", "192.0.2.1:53");
    let first = stable_udp_shard_index(&key, 7);
    assert_eq!(first, stable_udp_shard_index(&key, 7));
    assert!(first < 7);
    assert_eq!(stable_udp_shard_index(&key, 1), 0);
}
