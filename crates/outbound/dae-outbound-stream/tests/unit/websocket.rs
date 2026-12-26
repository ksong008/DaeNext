use super::*;

#[test]
fn websocket_accept_matches_rfc_sample() {
    assert_eq!(websocket_accept_for_key(DEFAULT_WS_KEY), WS_ACCEPT_SAMPLE);
}

#[test]
fn websocket_codec_rejects_http_control_characters() {
    assert!(validate_http_field("bad\r\nheader", "host").is_err());
    assert!(websocket_client_binary_frame(&vec![0; u16::MAX as usize + 1], WS_MASK_KEY).is_err());
}
