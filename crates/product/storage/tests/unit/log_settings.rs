use super::*;

#[test]
fn partial_updates_preserve_other_limit_and_normalize_zero() {
    let dir = std::env::temp_dir().join(format!("log-settings-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.db");
    crate::ensure_state_schema(&state).unwrap();
    update_log_limits(&state, Some(1), None).unwrap();
    update_log_limits(&state, None, Some(i64::MAX)).unwrap();
    let read = || log_settings_tuple(&open_state_connection(&state).unwrap()).unwrap();
    assert_eq!(read(), (MIN_LOG_MAX_ENTRIES, MAX_LOG_MAX_BYTES));
    update_log_limits(&state, Some(0), Some(0)).unwrap();
    assert_eq!(read(), (DEFAULT_LOG_MAX_ENTRIES, DEFAULT_LOG_MAX_BYTES));
    std::fs::remove_dir_all(dir).unwrap();
}
