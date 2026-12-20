use super::*;

#[test]
fn data_frame_header_matches_allocating_frame() {
    let id = 0x1234_u16.to_be_bytes();
    let payload = vec![0x5a; 16 * 1024];
    let frame = mux_data_frame(id, &payload).unwrap();
    assert_eq!(
        &frame[..MUX_DATA_FRAME_HEADER_BYTES],
        &mux_data_frame_header(id, payload.len()).unwrap()
    );
    assert_eq!(&frame[MUX_DATA_FRAME_HEADER_BYTES..], payload.as_slice());
}

#[test]
fn streaming_decoder_preserves_partial_and_coalesced_frames() {
    let id = 7_u16.to_be_bytes();
    let new = mux_new_frame(&MuxFrameOptions::new(id, "example.com", 443, "tcp")).unwrap();
    let data = mux_data_frame(id, b"payload").unwrap();
    let end = mux_end_frame(id);
    let wire = [new, data, end].concat();
    let mut decoder = MuxFrameDecoder::default();
    let mut frames = Vec::new();
    for chunk in wire.chunks(3) {
        frames.extend(decoder.push(chunk).unwrap());
    }
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].status, SESSION_STATUS_NEW);
    assert_eq!(frames[1].status, SESSION_STATUS_KEEP);
    assert_eq!(frames[1].payload.as_ref(), b"payload");
    assert_eq!(frames[2].status, SESSION_STATUS_END);
}

#[test]
fn streaming_decoder_rejects_invalid_metadata_status_and_option() {
    let mut decoder = MuxFrameDecoder::default();
    assert!(decoder.push(&[0, 3, 0, 1, SESSION_STATUS_KEEP]).is_err());

    let mut decoder = MuxFrameDecoder::default();
    assert!(decoder.push(&[0, 4, 0, 1, 0xff, OPTION_NONE]).is_err());

    let mut decoder = MuxFrameDecoder::default();
    assert!(
        decoder
            .push(&[0, 4, 0, 1, SESSION_STATUS_KEEP, 0x80])
            .is_err()
    );
}

#[test]
fn mux_new_datagram_frame_preserves_payload_boundaries() {
    let options = MuxFrameOptions::new([0, 1], "192.0.2.1", 53, "udp");
    for length in [0, 1, MUX_MAX_DATAGRAM_BYTES] {
        let payload = vec![0x5a; length];
        let bytes = mux_new_datagram_frame(&options, &payload).unwrap();
        let mut decoder = MuxFrameDecoder::default();
        let frames = decoder.push(&bytes).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].status, SESSION_STATUS_NEW);
        assert_eq!(frames[0].option, OPTION_DATA);
        assert_eq!(frames[0].payload, payload);
    }
    assert!(mux_new_datagram_frame(&options, &[0; MUX_MAX_DATAGRAM_BYTES + 1]).is_err());
}

#[test]
fn streaming_decoder_bounds_incomplete_pending_wire_bytes() {
    let mut wire = vec![0x02, 0x00];
    wire.resize(MUX_MAX_FRAME_BYTES + 1, 0);
    let mut decoder = MuxFrameDecoder::default();
    assert!(decoder.push(&wire).is_err());
}

#[test]
fn synchronous_decoder_consumes_keepalive_payload_before_next_frame() {
    let id = 9_u16.to_be_bytes();
    let mut keepalive = Vec::new();
    keepalive.extend_from_slice(&4_u16.to_be_bytes());
    keepalive.extend_from_slice(&id);
    keepalive.push(SESSION_STATUS_KEEPALIVE);
    keepalive.push(OPTION_DATA);
    keepalive.extend_from_slice(&3_u16.to_be_bytes());
    keepalive.extend_from_slice(b"pad");
    keepalive.extend_from_slice(&mux_data_frame(id, b"next").unwrap());
    let mut wire = std::io::Cursor::new(keepalive);
    let frame = read_mux_frame(&mut wire).unwrap();
    assert_eq!(frame.status, SESSION_STATUS_KEEP);
    assert_eq!(frame.payload.as_ref(), b"next");
}
