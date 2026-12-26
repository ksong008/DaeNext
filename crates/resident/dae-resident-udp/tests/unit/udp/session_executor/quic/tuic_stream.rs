use super::*;

#[test]
fn stream_mode_encodes_one_complete_packet_without_datagram_fragmentation() {
    let payload = vec![7_u8; u16::MAX as usize];
    let packet = TuicUdpPacket::new(9, 11, "[2001:db8::1]:5353", &payload).unwrap();
    let encoded = encode_tuic_udp_stream_packet(&packet).unwrap();
    let decoded = dae_outbound_quic::tuic::decode_tuic_udp_stream_packet(&encoded).unwrap();
    assert_eq!(decoded.association_id(), 9);
    assert_eq!(decoded.packet_id(), 11);
    assert_eq!(decoded.fragment_count(), 1);
    assert_eq!(decoded.fragment_id(), 0);
    assert_eq!(decoded.target(), Some("[2001:db8::1]:5353"));
    assert_eq!(decoded.payload(), payload);
}
