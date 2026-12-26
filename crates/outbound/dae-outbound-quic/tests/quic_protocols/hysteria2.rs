use dae_outbound_quic::hysteria2::{
    Hysteria2CapabilityDisposition, hysteria2_capability_ledger, wire::*,
};

#[test]
fn complete_udp_wire_len_matches_encoder_at_address_varint_boundary() {
    for target in [
        "192.0.2.1:53".to_owned(),
        "[2001:db8::1]:53".to_owned(),
        format!("{}:53", "a".repeat(60)), // 63-byte address: one-byte varint
        format!("{}:53", "a".repeat(61)), // 64-byte address: two-byte varint
        format!("{}:53", "a".repeat(HYSTERIA2_MAX_UDP_ADDRESS_LENGTH - 3)),
    ] {
        let capacity = hysteria2_udp_payload_capacity(&target).unwrap();
        for size in [1, 64, 1_200, capacity] {
            let payload = vec![7; size];
            let encoded = encode_hysteria2_udp_payload(7, 0, 0, 1, &target, &payload).unwrap();
            assert_eq!(
                hysteria2_udp_payload_wire_len(&target, size).unwrap(),
                encoded.len()
            );
        }
        for size in [0, capacity + 1] {
            assert!(hysteria2_udp_payload_wire_len(&target, size).is_err());
            assert!(encode_hysteria2_udp_payload(7, 0, 0, 1, &target, &vec![0; size]).is_err());
        }
    }
}

#[test]
fn borrowed_udp_encoder_matches_owned_message_wire() {
    let message = Hysteria2UdpMessage::new(7, "192.0.2.1:53", b"payload").unwrap();
    assert_eq!(
        encode_hysteria2_udp_payload(7, 0, 0, 1, "192.0.2.1:53", b"payload").unwrap(),
        encode_hysteria2_udp_message(&message).unwrap()
    );
}

#[test]
fn tcp_request_padding_is_encoded_and_excluded_from_the_payload() {
    let padding = vec![b'p'; 257];
    let encoded = build_tcp_request_stream_with_padding(
        "target.example:443",
        b"application-payload",
        &padding,
    )
    .unwrap();
    let decoded = parse_tcp_request_stream(&encoded).unwrap();
    assert_eq!(decoded.target, "target.example:443");
    assert_eq!(decoded.payload, b"application-payload");
    assert_eq!(
        decoded.consumed_len,
        encoded.len() - b"application-payload".len()
    );
    assert!(
        build_tcp_request_stream_with_padding("target.example:443", &[], &vec![0; 4_097]).is_err()
    );
}

#[test]
fn udp_message_roundtrips_supported_payload_and_address_shapes() {
    for target in ["192.0.2.1:53", "[2001:db8::1]:5353", "dns.example:853"] {
        let payload_capacity = hysteria2_udp_payload_capacity(target).unwrap();
        for payload_len in [1, 1_250, 1_400, 1_500, payload_capacity] {
            let payload = vec![payload_len as u8; payload_len];
            let message = Hysteria2UdpMessage::new(0x1122_3344, target, payload.clone()).unwrap();
            let encoded = encode_hysteria2_udp_message(&message).unwrap();
            if payload_len == payload_capacity {
                assert_eq!(encoded.len(), HYSTERIA2_MAX_UDP_MESSAGE_LENGTH);
            }
            let decoded = decode_hysteria2_udp_message(&encoded).unwrap();
            assert_eq!(decoded, message);
            assert_eq!(decoded.packet_id(), 0);
            assert_eq!(decoded.fragment_id(), 0);
            assert_eq!(decoded.fragment_count(), 1);
            assert_eq!(decoded.payload(), payload);
        }
    }
}

#[test]
fn udp_message_rejects_empty_and_oversized_payloads() {
    assert!(Hysteria2UdpMessage::new(1, "192.0.2.1:53", Vec::new()).is_err());
    for target in ["192.0.2.1:53", "[2001:db8::1]:5353", "dns.example:853"] {
        let payload_capacity = hysteria2_udp_payload_capacity(target).unwrap();
        assert!(
            Hysteria2UdpMessage::new(1, target, vec![0; payload_capacity + 1]).is_err(),
            "{target} must reject a wire message larger than {HYSTERIA2_MAX_UDP_MESSAGE_LENGTH} bytes"
        );
    }
}

#[test]
fn udp_message_limit_includes_the_wire_header() {
    let target = "127.0.0.1:39452";
    assert_eq!(hysteria2_udp_payload_capacity(target).unwrap(), 4_072);
    let maximum = Hysteria2UdpMessage::new(1, target, vec![0; 4_072]).unwrap();
    assert_eq!(
        encode_hysteria2_udp_message(&maximum).unwrap().len(),
        HYSTERIA2_MAX_UDP_MESSAGE_LENGTH
    );
    assert!(Hysteria2UdpMessage::new(1, target, vec![0; 4_073]).is_err());
}

#[test]
fn udp_message_fragments_repeat_identity_and_reassemble_in_order() {
    let target = "[2001:db8::1]:5353";
    let payload_capacity = hysteria2_udp_payload_capacity(target).unwrap();
    let message = Hysteria2UdpMessage::new(0x0102_0304, target, vec![7; payload_capacity]).unwrap();
    let fragments = fragment_hysteria2_udp_message(&message, 0x7788, 1_250).unwrap();
    assert!(fragments.len() > 1);
    let mut reassembled = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        assert_eq!(fragment.session_id(), message.session_id());
        assert_eq!(fragment.packet_id(), 0x7788);
        assert_eq!(fragment.fragment_id(), index as u8);
        assert_eq!(fragment.fragment_count(), fragments.len() as u8);
        assert_eq!(fragment.target(), message.target());
        assert!(fragment.encoded_len() <= 1_250);
        let decoded =
            decode_hysteria2_udp_message(&encode_hysteria2_udp_message(fragment).unwrap()).unwrap();
        reassembled.extend_from_slice(decoded.payload());
    }
    assert_eq!(reassembled, message.payload());
}

#[test]
fn udp_fragmentation_rejects_invalid_wire_budget_and_packet_identity() {
    let message = Hysteria2UdpMessage::new(7, "dns.example:53", vec![1; 1_500]).unwrap();
    assert!(fragment_hysteria2_udp_message(&message, 0, 1_250).is_err());
    assert!(fragment_hysteria2_udp_message(&message, 1, message.encoded_len()).is_err());
    let header_len = message.encoded_len() - message.payload().len();
    assert!(fragment_hysteria2_udp_message(&message, 1, header_len).is_err());
    assert!(fragment_hysteria2_udp_message(&message, 1, header_len + 1).is_err());
}

#[test]
fn udp_decoder_tolerates_irrelevant_complete_packet_identity() {
    let message = Hysteria2UdpMessage::new(7, "dns.example:53", vec![1]).unwrap();
    let encoded = encode_hysteria2_udp_message(&message).unwrap();

    let mut zero_fragments = encoded.clone();
    zero_fragments[7] = 0;
    let zero_fragments = decode_hysteria2_udp_message(&zero_fragments).unwrap();
    assert_eq!(zero_fragments.fragment_count(), 0);
    assert!(encode_hysteria2_udp_message(&zero_fragments).is_err());

    let mut wrong_fragment_id = encoded.clone();
    wrong_fragment_id[6] = 1;
    let wrong_fragment_id = decode_hysteria2_udp_message(&wrong_fragment_id).unwrap();
    assert_eq!(wrong_fragment_id.fragment_id(), 1);
    assert!(encode_hysteria2_udp_message(&wrong_fragment_id).is_err());

    let mut nonzero_complete_packet = encoded.clone();
    nonzero_complete_packet[5] = 1;
    let nonzero_complete_packet = decode_hysteria2_udp_message(&nonzero_complete_packet).unwrap();
    assert_eq!(nonzero_complete_packet.packet_id(), 1);
    assert!(encode_hysteria2_udp_message(&nonzero_complete_packet).is_err());
}

#[test]
fn udp_decoder_accepts_zero_packet_id_for_fragmented_input() {
    let message = Hysteria2UdpMessage::new(7, "dns.example:53", vec![1]).unwrap();
    let mut encoded = encode_hysteria2_udp_message(&message).unwrap();
    encoded[7] = 2;
    let decoded = decode_hysteria2_udp_message(&encoded).unwrap();
    assert_eq!(decoded.packet_id(), 0);
    assert_eq!(decoded.fragment_id(), 0);
    assert_eq!(decoded.fragment_count(), 2);
    assert!(encode_hysteria2_udp_message(&decoded).is_err());
}

#[test]
fn udp_decoder_keeps_fragment_index_and_address_bounds() {
    let message = Hysteria2UdpMessage::new(7, "dns.example:53", vec![1]).unwrap();
    let encoded = encode_hysteria2_udp_message(&message).unwrap();

    let mut invalid_fragment_id = encoded.clone();
    invalid_fragment_id[6] = 2;
    invalid_fragment_id[7] = 2;
    assert!(decode_hysteria2_udp_message(&invalid_fragment_id).is_err());

    let mut invalid_utf8 = encoded;
    invalid_utf8[9] = 0xff;
    assert!(decode_hysteria2_udp_message(&invalid_utf8).is_err());
}

#[test]
fn capability_ledger_is_bounded_unique_and_decisive() {
    let ledger = hysteria2_capability_ledger();
    assert!(ledger.len() < 32);
    for (index, entry) in ledger.iter().enumerate() {
        assert!(!entry.capability.is_empty());
        assert!(!entry.reason.is_empty());
        assert!(
            ledger[index + 1..]
                .iter()
                .all(|candidate| candidate.capability != entry.capability)
        );
    }
    for capability in ["obfs-gecko", "tls-ech", "tls-custom-ca", "tls-mtls"] {
        assert!(ledger.iter().any(|entry| {
            entry.capability == capability
                && entry.disposition == Hysteria2CapabilityDisposition::Rejected
        }));
    }
}
