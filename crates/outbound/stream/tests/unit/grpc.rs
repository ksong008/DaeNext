use std::io::Cursor;

#[test]
fn read_grpc_hunk_frame_rejects_oversized_length_before_allocation() {
    let mut head = Vec::new();
    head.push(0); // uncompressed flag
    head.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut reader = Cursor::new(head);
    let err = read_grpc_hunk_frame(&mut reader).unwrap_err();
    assert!(err.to_string().contains("too large"));
}

#[test]
fn read_grpc_hunk_frame_accepts_bounded_message() {
    let payload = b"hello grpc";
    // message = protobuf field 1 (wire type 2, length-delimited) with the
    // Hunk data as its value
    let mut message = Vec::new();
    message.push(0x0a);
    message.push(payload.len() as u8);
    message.extend_from_slice(payload);
    let mut frame = Vec::new();
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    let mut reader = Cursor::new(frame);
    let decoded = read_grpc_hunk_frame(&mut reader).unwrap();
    assert_eq!(decoded, payload);
}

use super::*;

#[test]
fn xray_official_grpc_paths_match_upstream_vectors() {
    assert_eq!(grpc_request_path("hello", GrpcMode::Gun), "/hello/Tun");
    assert_eq!(
        grpc_request_path("hello", GrpcMode::Multi),
        "/hello/TunMulti"
    );
    assert_eq!(
        grpc_request_path("hello/world!", GrpcMode::Gun),
        "/hello%2Fworld%21/Tun"
    );
    assert_eq!(
        grpc_request_path("/my/sample/path/tun_service|multi_service", GrpcMode::Gun),
        "/my/sample/path/tun_service"
    );
    assert_eq!(
        grpc_request_path("/my/sample/path/tun_service|multi_service", GrpcMode::Multi),
        "/my/sample/path/multi_service"
    );
    assert_eq!(
        grpc_request_path("/hello /world!/a|b", GrpcMode::Multi),
        "/hello%20/world%21/b"
    );
}

#[test]
fn multi_hunk_uses_official_repeated_bytes_wire_shape() {
    let frame = grpc_multi_hunk_frame(&[b"a", b"bc"]).unwrap();
    assert_eq!(frame, [0, 0, 0, 0, 7, 0x0a, 1, b'a', 0x0a, 2, b'b', b'c']);
    let payloads = grpc_multi_hunk_payloads(&frame[5..]).unwrap();
    assert_eq!(payloads, [b"a".as_slice(), b"bc".as_slice()]);
}

#[test]
fn unknown_grpc_mode_fails_closed() {
    assert!(GrpcMode::parse_link_value("guna").is_err());
    assert!(GrpcMode::parse_link_value("custom").is_err());
}
