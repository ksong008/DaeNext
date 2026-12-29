use super::super::{
    TcpListener, ensure_state_schema, fs, json, open_state_connection, params, thread,
};
use super::*;
use crate::daed_product::iso8601_utc;
use std::io::{Read, Write};

#[test]
fn scheduler_tick_refreshes_due_subscription_from_remote() {
    let dir = std::env::temp_dir().join(format!("daed-product-scheduler-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let link = format!("http://{}/sub", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request);
        let body = "http://127.0.0.1:9/scheduled-node#scheduled-node\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(7, ?1, ?2, '* * * * *', 1, '', '', 'scheduled')",
        params![iso8601_utc(unix_utc(2026, 6, 17, 0, 0, 0)), link],
    )
    .unwrap();
    drop(conn);

    let runtime = ProductRuntimeManager::new();
    let report = refresh_due_subscriptions_for_scheduler(
        &state,
        &dir,
        &runtime,
        unix_utc(2026, 6, 17, 0, 1, 0),
    )
    .unwrap();
    handle.join().unwrap();

    assert_eq!(report["dueCount"], json!(1));
    assert_eq!(report["refreshed"], json!(1));
    let conn = open_state_connection(&state).unwrap();
    let imported: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE subscription_id = 7 AND name = 'scheduled-node'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(imported, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scheduler_fetch_failure_is_not_counted_as_refresh_or_runtime_change() {
    let dir = std::env::temp_dir().join(format!("daed-product-scheduler-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(7, ?1, 'file://missing-subscription.txt', '* * * * *', 1, '', '', 'scheduled')",
        params![iso8601_utc(unix_utc(2026, 6, 17, 0, 0, 0))],
    )
    .unwrap();
    drop(conn);

    let runtime = ProductRuntimeManager::new();
    let report = refresh_due_subscriptions_for_scheduler(
        &state,
        &dir,
        &runtime,
        unix_utc(2026, 6, 17, 0, 1, 0),
    )
    .unwrap();

    assert_eq!(report["attempted"], json!(1));
    assert_eq!(report["dueCount"], json!(1));
    assert_eq!(report["refreshed"], json!(0));
    assert_eq!(report["fetchErrors"], json!(1));
    assert_eq!(report["runtimeInputChanged"], json!(0));
    assert_eq!(report["runtimeReloaded"], json!(false));
    fs::remove_dir_all(dir).unwrap();
}

fn unix_utc(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> u64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + hour * 3_600 + minute * 60 + second) as u64
}

#[test]
fn scheduler_callback_retains_safe_reason_and_one_failed_suffix() {
    use crate::daed_product::{
        initialize_log_store, list_logs_value, product_test_control_runtime,
    };
    let dir = std::env::temp_dir().join(format!("daed-scheduler-log-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    initialize_log_store(&dir, &state).unwrap();
    let callbacks = OwnedDaemonSubscriptionSchedulerCallbacks {
        batch: Default::default(),
        control_runtime: product_test_control_runtime(),
        runtime: Arc::new(ProductRuntimeManager::new()),
    };
    callbacks.log_result(
        "scheduler_tick_failed",
        &dir,
        &state,
        None,
        "error",
        "scheduler: database is locked",
    );
    let logs = list_logs_value(&dir, &state, None, None, 10).unwrap();
    let item = &logs["items"][0];
    assert_eq!(item["fields"]["error_code"], "scheduler_tick_failed");
    assert_eq!(item["message"], "scheduler: database is locked");
    fs::remove_dir_all(dir).unwrap();
}
