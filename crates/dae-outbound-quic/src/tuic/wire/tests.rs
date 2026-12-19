use super::*;

#[test]
fn cached_target_matches_canonical_packet_across_packet_ids() {
    for target in ["192.0.2.1:443", "[2001:db8::2]:53", "example.org:80"] {
        let cached = TuicUdpTarget::new(target.into()).unwrap();
        for id in [0, 1, u16::MAX] {
            let wire = encode_tuic_udp_payload(42, id, 1, 0, Some(target), b"test").unwrap();
            assert_eq!(cached.encode(42, id, b"test").unwrap(), wire);
            assert_eq!(cached.wire_len(b"test").unwrap(), wire.len());
        }
        assert!(cached.encode(1, 0, b"").is_err());
    }
}
