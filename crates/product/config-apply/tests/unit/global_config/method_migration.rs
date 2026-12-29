use super::*;

#[test]
fn migration_is_silent_idempotent_and_preserves_other_values() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE configs(id INTEGER PRIMARY KEY,global TEXT, version INTEGER DEFAULT 7)",
    )
    .unwrap();
    let samples = [
        (
            "global { tcp_check_http_method:'POST' check_tolerance: 0ms } # tcp_check_http_method: OPTIONS",
            "global { tcp_check_http_method:'HEAD' check_tolerance: 0ms } # tcp_check_http_method: OPTIONS",
        ),
        (
            "global { tcp_check_http_method: OPTIONS }",
            "global { tcp_check_http_method: HEAD }",
        ),
        (
            r#"{"tcpCheckHttpMethod":"DELETE","other":"POST"}"#,
            r#"{"other":"POST","tcpCheckHttpMethod":"HEAD"}"#,
        ),
        (
            "global { tcp_check_http_method: GET }",
            "global { tcp_check_http_method: GET }",
        ),
        (
            "global { log_level:'tcp_check_http_method: PATCH' }",
            "global { log_level:'tcp_check_http_method: PATCH' }",
        ),
    ];
    for (raw, _) in samples {
        db.execute("INSERT INTO configs(global) VALUES(?1)", [raw])
            .unwrap();
    }
    migrate(&mut db).unwrap();
    migrate(&mut db).unwrap();
    for (i, (old, expected)) in samples.iter().enumerate() {
        let (text, version): (String, i64) = db
            .query_row(
                "SELECT global,version FROM configs WHERE id=?1",
                [i as i64 + 1],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(&text, expected);
        assert_eq!(version, 7 + i64::from(old != expected));
    }
}
