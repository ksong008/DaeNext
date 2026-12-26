use dae_outbound_quic::juicity::packet::*;

#[test]
fn stream_packet_prefix_decoder_preserves_trailing_frame() {
    let first = seal_stream_packet_frame("192.0.2.10:53", b"first").unwrap();
    let second = seal_stream_packet_frame("[2001:db8::10]:5353", b"second").unwrap();
    let mut joined = first.encoded.clone();
    joined.extend_from_slice(&second.encoded);

    let (decoded_first, first_len) = decode_stream_packet_frame_prefix(&joined).unwrap().unwrap();
    assert_eq!(decoded_first.target, "192.0.2.10:53");
    assert_eq!(decoded_first.payload(), b"first");
    assert_eq!(first_len, first.encoded.len());

    let (decoded_second, second_len) = decode_stream_packet_frame_prefix(&joined[first_len..])
        .unwrap()
        .unwrap();
    assert_eq!(decoded_second.target, "[2001:db8::10]:5353");
    assert_eq!(decoded_second.payload(), b"second");
    assert_eq!(second_len, second.encoded.len());
}

#[test]
fn stream_packet_prefix_decoder_waits_for_every_wire_shape() {
    for target in ["192.0.2.20:443", "[2001:db8::20]:443", "packet.example:443"] {
        let frame = seal_stream_packet_frame(target, b"payload").unwrap();
        for prefix_len in 0..frame.encoded.len() {
            assert_eq!(
                decode_stream_packet_frame_prefix(&frame.encoded[..prefix_len]).unwrap(),
                None,
                "prefix_len={prefix_len} target={target}"
            );
        }
        let (decoded, consumed) = decode_stream_packet_frame_prefix(&frame.encoded)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.target, target);
        assert_eq!(decoded.payload(), b"payload");
        assert_eq!(consumed, frame.encoded.len());
    }
}

#[test]
fn stream_packet_frame_bound_is_derived_from_wire_widths() {
    assert_eq!(JUICITY_STREAM_PACKET_MAX_METADATA_LEN, 259);
    assert_eq!(
        JUICITY_STREAM_PACKET_MAX_FRAME_LEN,
        JUICITY_STREAM_PACKET_MAX_METADATA_LEN + 2 + u16::MAX as usize
    );
}

#[test]
fn production_codec_avoids_the_report_frame_payload_copy() {
    let target = "192.0.2.30:53";
    let payload = b"payload";
    let report_frame = seal_stream_packet_frame(target, payload).unwrap();
    assert_eq!(
        encode_stream_packet_frame(target, payload).unwrap(),
        report_frame.encoded
    );

    let mut joined = report_frame.encoded.clone();
    joined.extend_from_slice(b"trailing");
    let (decoded, consumed) = decode_stream_packet_payload_prefix(&joined)
        .unwrap()
        .unwrap();
    assert_eq!(decoded.target, target);
    assert_eq!(decoded.payload, payload);
    assert_eq!(consumed, report_frame.encoded.len());
}

#[test]
fn stream_packet_wire_roundtrips_and_preserves_trailing_frame() {
    let first = seal_stream_packet_frame("192.0.2.10:53", b"first").unwrap();
    let second = seal_stream_packet_frame("[2001:db8::10]:5353", b"second").unwrap();
    let mut joined = first.encoded.clone();
    joined.extend_from_slice(&second.encoded);

    let (decoded, consumed) = decode_stream_packet_frame_prefix(&joined).unwrap().unwrap();
    assert_eq!(decoded.target, first.target);
    assert_eq!(decoded.payload(), b"first");
    assert_eq!(consumed, first.encoded.len());
    assert_eq!(
        decode_stream_packet_frame(&second.encoded)
            .unwrap()
            .payload(),
        b"second"
    );
}

#[test]
fn stream_packet_wire_rejects_port_zero_and_oversized_payload() {
    assert!(seal_stream_packet_frame("192.0.2.10:0", b"payload").is_err());
    assert!(seal_stream_packet_frame("192.0.2.10:53", &vec![0; u16::MAX as usize + 1]).is_err());
}

#[test]
fn stream_packet_wire_bound_matches_address_and_length_widths() {
    assert_eq!(JUICITY_STREAM_PACKET_MAX_METADATA_LEN, 259);
    assert_eq!(
        JUICITY_STREAM_PACKET_MAX_FRAME_LEN,
        JUICITY_STREAM_PACKET_MAX_METADATA_LEN + 2 + u16::MAX as usize
    );
}
