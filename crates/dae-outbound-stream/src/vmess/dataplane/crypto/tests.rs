use super::*;

#[test]
fn parse_uuid_bytes_accepts_canonical_hex_uuid() {
    let parsed = parse_uuid_bytes("7c12c745-63a5-433d-9e60-022e469b5bd4").unwrap();
    assert_eq!(parsed.len(), 16);
}

#[test]
fn parse_uuid_bytes_rejects_non_hex_chars_without_panicking() {
    // 32 characters including a 3-byte UTF-8 char ('€'). The old
    // implementation sliced the dedashed string by byte offsets and panicked
    // on a mid-character boundary; it must now return BadVmess instead.
    let input = "\u{20ac}1234567890123456789012345678901";
    assert_eq!(input.len(), 34);
    assert_eq!(input.chars().count(), 32);

    let err = parse_uuid_bytes(input).expect_err("non-hex VMess UUID must be rejected, not panic");
    assert!(matches!(err, OutboundError::BadVmess(_)));

    // Plain non-hex ASCII characters are also rejected up front.
    let err = parse_uuid_bytes("gggggggggggggggggggggggggggggggg")
        .expect_err("non-hex ASCII VMess UUID must be rejected");
    assert!(matches!(err, OutboundError::BadVmess(_)));
}

#[test]
fn eauth_timestamp_window_is_symmetric_and_bounded() {
    assert!(eauth_timestamp_is_within_window(1_000, 880));
    assert!(eauth_timestamp_is_within_window(1_000, 1_120));
    assert!(!eauth_timestamp_is_within_window(1_000, 879));
    assert!(!eauth_timestamp_is_within_window(1_000, 1_121));
}

#[test]
fn eauth_replay_guard_is_bounded_and_expires_entries() {
    let mut guard = VMessEauthReplayGuard::new(1);
    assert!(guard.check_and_record([1; 16], 1_000));
    assert!(!guard.check_and_record([1; 16], 1_001));
    assert!(guard.check_and_record([1; 16], 1_121));
    assert!(guard.check_and_record([2; 16], 2_000));
    assert!(guard.check_and_record([1; 16], 2_000));
}
