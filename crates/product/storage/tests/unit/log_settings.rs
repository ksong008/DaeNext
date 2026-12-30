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

#[test]
fn log_generation_and_clear_commit_atomically() {
    let dir = std::env::temp_dir().join(format!("log-generation-{}", fastrand::u64(..)));
    std::fs::create_dir(&dir).unwrap();
    let state = dir.join("state.db");
    crate::ensure_state_schema(&state).unwrap();
    crate::set_metadata_batch(
        &state,
        &[
            ("log_clear_pending", "1"),
            ("last_exit_summary", "prior"),
            ("unrelated", "keep"),
        ],
    )
    .unwrap();
    let read = |key| crate::get_metadata(&state, key).unwrap();
    commit_log_generation(&state, 7, false).unwrap();
    assert_eq!(read("last_exit_summary").as_deref(), Some("prior"));

    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_clear BEFORE DELETE ON daed_product_metadata
         WHEN OLD.key = 'log_clear_pending'
         BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
    )
    .unwrap();
    assert!(commit_log_generation(&state, 8, true).is_err());
    assert_eq!(read("log_generation").as_deref(), Some("7"));
    assert_eq!(read("log_clear_pending").as_deref(), Some("1"));
    assert_eq!(read("last_exit_summary").as_deref(), Some("prior"));

    conn.execute_batch("DROP TRIGGER fail_clear").unwrap();
    drop(conn);
    commit_log_generation(&state, 8, true).unwrap();
    assert_eq!(read("log_generation").as_deref(), Some("8"));
    assert_eq!(read("log_clear_pending"), None);
    assert_eq!(read("last_exit_summary"), None);
    assert_eq!(read("unrelated").as_deref(), Some("keep"));
    std::fs::remove_dir_all(dir).unwrap();
}
