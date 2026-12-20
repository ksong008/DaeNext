use super::duration_nanos_to_millis;

#[test]
fn nanos_to_millis_rounds_up_without_overflow() {
    assert_eq!(duration_nanos_to_millis(1), 1);
    assert_eq!(duration_nanos_to_millis(1_000_000), 1);
    assert_eq!(duration_nanos_to_millis(i64::MAX), i64::MAX / 1_000_000 + 1);
}
