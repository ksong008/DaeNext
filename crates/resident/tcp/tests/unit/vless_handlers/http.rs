use super::*;

#[test]
fn vless_h2_initial_payload_is_not_coalesced_with_request_header() {
    let key = [7_u8; 16];
    let sniff = b"TLS-client-hello";
    let chunks =
        vless_h2_initial_data_chunks(&key, "", "203.0.113.10:443", sniff.to_vec()).unwrap();
    let coalesced =
        packet::first_write_bytes(&key, "", "tcp", "203.0.113.10:443", false, sniff).unwrap();

    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[1].as_ref(), sniff);
    assert!(coalesced.starts_with(chunks[0].as_ref()));
    assert_eq!(&coalesced[chunks[0].len()..], sniff);
}
