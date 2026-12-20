use super::*;

#[test]
fn local_control_timeout_accepts_seconds_and_milliseconds() {
    assert_eq!(
        parse_local_control_timeout("60").unwrap(),
        Duration::from_secs(60)
    );
    assert_eq!(
        parse_local_control_timeout("30s").unwrap(),
        Duration::from_secs(30)
    );
    assert_eq!(
        parse_local_control_timeout("250ms").unwrap(),
        Duration::from_millis(250)
    );
    assert!(parse_local_control_timeout("bad").is_err());
}
