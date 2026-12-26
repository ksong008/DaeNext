use std::io::Cursor;

use super::{
    HttpUpgradeOptions, http_upgrade_request, read_http_head_with_leftover, read_http_message,
    validate_http_field,
};
use crate::error::OutboundError;

#[test]
fn rejects_crlf_injection_in_host() {
    let err = validate_http_field("evil.example\r\nX-Injected: 1", "host").unwrap_err();
    assert!(err.to_string().contains("control characters"));
}

#[test]
fn rejects_crlf_injection_in_path() {
    let options = HttpUpgradeOptions {
        host: "example.com".to_owned(),
        path: "/ok\r\nX-Injected: 1".to_owned(),
    };
    assert!(http_upgrade_request(&options).is_err());
}

#[test]
fn accepts_plain_values() {
    let options = HttpUpgradeOptions {
        host: "example.com".to_owned(),
        path: "/ok".to_owned(),
    };
    assert!(http_upgrade_request(&options).is_ok());
}

#[test]
fn shared_http_head_reader_preserves_leftover_bytes() {
    let mut stream = Cursor::new(b"HTTP/1.1 101 Switching Protocols\r\n\r\nfirst");
    let (head, leftover) =
        read_http_head_with_leftover(&mut stream, 8192, OutboundError::BadSharedTransport).unwrap();
    assert_eq!(head, b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
    assert_eq!(leftover, b"first");
}

#[test]
fn shared_http_message_reader_reads_only_declared_body() {
    let mut stream = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloextra");
    let (head, body) = read_http_message(&mut stream, "fixture").unwrap();
    assert!(head.ends_with(b"\r\n\r\n"));
    assert_eq!(body, b"hello");
}

#[test]
fn shared_http_message_reader_rejects_incomplete_body() {
    let mut stream = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nno");
    let error = read_http_message(&mut stream, "fixture")
        .unwrap_err()
        .to_string();
    assert!(error.contains("incomplete fixture body"));
}

#[test]
fn rejects_all_control_characters() {
    for byte in 0x00_u8..=0x1f {
        let value = format!("a{}b", char::from(byte));
        assert!(
            validate_http_field(&value, "field").is_err(),
            "byte 0x{byte:02x} must be rejected"
        );
    }
    assert!(validate_http_field("a\u{7f}b", "field").is_err());
}
