use dae_outbound_quic::tuic::wire::*;

#[test]
fn complete_udp_wire_len_matches_encoder_and_header_bound() {
    let max_domain = format!("{}:65535", "a".repeat(u8::MAX as usize));
    for target in [
        "192.0.2.1:53",
        "[2001:db8::1]:53",
        "[::ffff:192.0.2.1]:53",
        &max_domain,
    ] {
        for size in [1, 63, 64, 1_200, TUIC_MAX_UDP_PAYLOAD_LENGTH] {
            let payload = vec![7; size];
            let encoded = encode_tuic_udp_payload(7, 11, 1, 0, Some(target), &payload).unwrap();
            assert_eq!(
                tuic_udp_payload_wire_len(target, &payload).unwrap(),
                encoded.len()
            );
            assert!(encoded.len() - size <= TUIC_MAX_UDP_HEADER_LENGTH);
            if target == max_domain {
                assert_eq!(encoded.len() - size, TUIC_MAX_UDP_HEADER_LENGTH);
            }
        }
    }
    for (target, payload) in [
        ("192.0.2.1:53".to_owned(), vec![]),
        (format!("{}:53", "a".repeat(256)), vec![1]),
        (
            "192.0.2.1:53".to_owned(),
            vec![1; TUIC_MAX_UDP_PAYLOAD_LENGTH + 1],
        ),
    ] {
        assert!(tuic_udp_payload_wire_len(&target, &payload).is_err());
        assert!(encode_tuic_udp_payload(7, 11, 1, 0, Some(&target), &payload).is_err());
    }
}

#[test]
fn borrowed_udp_encoders_match_owned_packet_wire() {
    let packet = TuicUdpPacket::new(7, 11, "192.0.2.1:53", b"payload").unwrap();
    let encoded = encode_tuic_udp_packet(&packet).unwrap();
    assert_eq!(
        encode_tuic_udp_payload(7, 11, 1, 0, Some("192.0.2.1:53"), b"payload").unwrap(),
        encoded
    );
    assert_eq!(
        encode_tuic_udp_stream_payload(7, 11, "192.0.2.1:53", b"payload").unwrap(),
        encode_tuic_udp_stream_packet(&packet).unwrap()
    );
}

#[test]
fn udp_packet_roundtrips_supported_address_families() {
    for target in ["192.0.2.1:53", "[2001:db8::1]:5353", "dns.example:443"] {
        let packet = TuicUdpPacket::new(7, 11, target, b"payload").unwrap();
        let encoded = encode_tuic_udp_packet(&packet).unwrap();
        assert_eq!(encoded.len(), packet.encoded_len().unwrap());
        let decoded = decode_tuic_udp_packet(&encoded).unwrap();
        assert_eq!(decoded, packet);
    }
}

#[test]
fn fragmentation_uses_address_only_on_first_fragment() {
    for target in ["192.0.2.1:53", "[2001:db8::1]:5353"] {
        for payload_len in [1_400, 1_500, 4_096] {
            let payload = vec![payload_len as u8; payload_len];
            let packet = TuicUdpPacket::new(9, 1, target, &payload).unwrap();
            let fragments = fragment_tuic_udp_packet(&packet, 17, 1_200).unwrap();
            assert!(fragments.len() > 1);
            assert_eq!(fragments[0].target(), Some(target));
            assert!(
                fragments
                    .iter()
                    .skip(1)
                    .all(|fragment| fragment.target().is_none())
            );
            let reassembled = fragments
                .iter()
                .flat_map(|fragment| fragment.payload().iter().copied())
                .collect::<Vec<_>>();
            assert_eq!(reassembled, payload);
            for fragment in fragments {
                let encoded = encode_tuic_udp_packet(&fragment).unwrap();
                assert!(encoded.len() <= 1_200);
                let frame = build_packet_frame(
                    9,
                    17,
                    fragment.fragment_count(),
                    fragment.fragment_id(),
                    target,
                    fragment.payload(),
                )
                .unwrap();
                assert_eq!(frame, encoded);
                assert_eq!(decode_tuic_udp_packet(&encoded).unwrap(), fragment);
            }
        }
    }
}

#[test]
fn parser_rejects_wrong_version_and_fragment_address_shape() {
    let packet = TuicUdpPacket::new(5, 8, "192.0.2.1:53", vec![1; 1_500]).unwrap();
    let fragments = fragment_tuic_udp_packet(&packet, 9, 1_200).unwrap();

    let mut wrong_version = encode_tuic_udp_packet(&fragments[0]).unwrap();
    wrong_version[0] = TUIC_VERSION5 - 1;
    assert!(decode_tuic_udp_packet(&wrong_version).is_err());

    let mut address_on_non_first = encode_tuic_udp_packet(&fragments[0]).unwrap();
    address_on_non_first[7] = 1;
    assert!(decode_tuic_udp_packet(&address_on_non_first).is_err());

    let mut missing_first_address = encode_tuic_udp_packet(&fragments[1]).unwrap();
    missing_first_address[7] = 0;
    assert!(decode_tuic_udp_packet(&missing_first_address).is_err());
}

#[test]
fn control_commands_match_the_version_five_wire_shape() {
    assert_eq!(
        build_tuic_dissociate_frame(0x1234),
        [TUIC_VERSION5, TUIC_DISSOCIATE_TYPE, 0x12, 0x34]
    );
    assert_eq!(
        build_tuic_heartbeat_frame(),
        [TUIC_VERSION5, TUIC_HEARTBEAT_TYPE]
    );
    let mut auth = build_authenticate_frame([1; 16], [2; TUIC_AUTH_TOKEN_LEN]);
    assert!(parse_authenticate_frame(&auth).is_ok());
    auth[0] = TUIC_VERSION5 - 1;
    assert!(parse_authenticate_frame(&auth).is_err());
}
