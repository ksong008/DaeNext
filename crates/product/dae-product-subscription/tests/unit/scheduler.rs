use super::*;
use std::fs;
use std::sync::atomic::AtomicUsize;

use dae_product_core::product_iso8601_utc;
use dae_product_persistence::{ensure_state_schema, open_state_connection};
use rusqlite::params;

#[test]
fn poisoned_scheduler_registry_retains_sender_identity() {
    let (sender, receiver) = std::sync::mpsc::channel();
    let registry = Mutex::new(Some((17, sender)));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry.lock().unwrap();
        panic!("injected scheduler poison");
    }));
    let guard = scheduler_registry_guard(&registry);
    let (id, sender) = guard.as_ref().unwrap();
    assert_eq!(*id, 17);
    sender.send(SchedulerCommand::Wake).unwrap();
    assert!(matches!(
        receiver.recv_timeout(Duration::from_secs(1)).unwrap(),
        SchedulerCommand::Wake
    ));
    assert!(!registry.is_poisoned());
}

#[test]
fn subscription_cron_due_since_matches_default_schedule() {
    let last = unix_utc(2026, 6, 17, 0, 11, 0);
    let due = unix_utc(2026, 6, 17, 6, 10, 0);
    let before_next = unix_utc(2026, 6, 17, 7, 0, 0);

    assert!(subscription_cron_due_since("10 */6 * * *", last, due).unwrap());
    assert!(!subscription_cron_due_since("10 */6 * * *", due, before_next).unwrap());
}

#[test]
fn subscription_cron_due_since_handles_stale_subscriptions_without_window_scan() {
    // A subscription last updated over a year ago must still be reported
    // due when a cron moment fell between its last update and now (the
    // old minute-by-minute window scan cost ~527k probes per tick here).
    let stale_last = unix_utc(2024, 1, 1, 0, 0, 0);
    let now = unix_utc(2025, 6, 17, 10, 0, 0);
    assert!(subscription_cron_due_since("0 0 * * *", stale_last, now).unwrap());
    // Not due while the next cron moment is still in the future.
    let recent_last = unix_utc(2025, 6, 17, 0, 0, 0);
    assert!(!subscription_cron_due_since("0 0 * * *", recent_last, now).unwrap());
    // A cron that can never match (Feb 30) must terminate and report not
    // due instead of scanning forever.
    assert!(!subscription_cron_due_since("0 0 30 2 *", stale_last, now).unwrap());
}

#[test]
fn next_cron_moment_after_finds_the_first_matching_moment() {
    let far_future = unix_utc(2040, 1, 1, 0, 0, 0);
    let cron = parse_cron_expression("10 */6 * * *").unwrap();
    assert_eq!(
        next_cron_moment_after(&cron, unix_utc(2026, 6, 17, 0, 11, 0), far_future).unwrap(),
        unix_utc(2026, 6, 17, 6, 10, 0)
    );
    // A Feb-29 schedule skips non-leap years.
    let feb29 = parse_cron_expression("0 0 29 2 *").unwrap();
    assert_eq!(
        next_cron_moment_after(&feb29, unix_utc(2026, 3, 1, 0, 0, 0), far_future).unwrap(),
        unix_utc(2028, 2, 29, 0, 0, 0)
    );
    // The horizon caps the search: the next moment exists but is later.
    assert_eq!(
        next_cron_moment_after(
            &cron,
            unix_utc(2026, 6, 17, 6, 10, 0),
            unix_utc(2026, 6, 17, 7, 0, 0)
        ),
        None
    );
}

#[test]
fn subscription_cron_parser_supports_ranges_steps_and_sunday_alias() {
    assert!(parse_cron_expression("0,30 1-6/2 * * 0,7").is_ok());
    assert!(parse_cron_expression("*/15 * * * *").is_ok());
    assert!(parse_cron_expression("60 * * * *").is_err());
    assert!(parse_cron_expression("* * *").is_err());
}

#[test]
fn scheduled_subscription_due_scan_respects_enable_and_updated_at() {
    let dir = std::env::temp_dir().join(format!("daed-product-scheduler-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(1, ?1, 'http://127.0.0.1:9/a', '0 */2 * * *', 1, '', '', 'a')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 1, 0))],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(2, ?1, 'http://127.0.0.1:9/b', '0 */2 * * *', 0, '', '', 'b')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 1, 0))],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(3, ?1, 'http://127.0.0.1:9/c', '0 */2 * * *', 1, '', '', 'c')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 2, 1, 0))],
    )
    .unwrap();

    let scan = due_scheduled_subscriptions(&conn, unix_utc(2026, 6, 17, 2, 0, 0)).unwrap();
    assert!(scan.invalid_cron.is_empty());
    assert_eq!(
        scan.due.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![1]
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn next_subscription_deadline_returns_nearest_enabled_schedule() {
    let dir = std::env::temp_dir().join(format!("daed-product-scheduler-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(1, ?1, 'file://a', '0 */2 * * *', 1, '', '', 'a')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 1, 0))],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(2, ?1, 'file://b', '10 * * * *', 1, '', '', 'b')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 1, 0))],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(3, ?1, 'file://c', '0 * * * *', 0, '', '', 'c')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 1, 0))],
    )
    .unwrap();

    let now = unix_utc(2026, 6, 17, 0, 2, 0);
    assert_eq!(
        next_scheduled_subscription_deadline(&conn, now).unwrap(),
        Some(unix_utc(2026, 6, 17, 0, 10, 0))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn due_subscription_deadline_is_delayed_for_retry() {
    let dir = std::env::temp_dir().join(format!("daed-product-scheduler-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
             VALUES(1, ?1, 'file://a', '0 * * * *', 1, '', '', 'a')",
        params![product_iso8601_utc(unix_utc(2026, 6, 17, 0, 0, 0))],
    )
    .unwrap();

    let now = unix_utc(2026, 6, 17, 1, 2, 0);
    assert_eq!(
        next_scheduled_subscription_deadline(&conn, now).unwrap(),
        Some(now + 60)
    );
    fs::remove_dir_all(dir).unwrap();
}

fn unix_utc(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> u64 {
    let days = days_from_civil(year, month, day).unwrap();
    (days * 86_400 + hour * 3_600 + minute * 60 + second) as u64
}

#[test]
fn unchanged_cron_errors_are_reported_once_until_recovery() {
    let mut tracker = InvalidCronLogTracker::default();
    let invalid = |error: &str| InvalidScheduledSubscriptionCron {
        id: 1,
        error: error.to_owned(),
    };
    assert_eq!(tracker.take_changed(&[invalid("first")]).len(), 1);
    assert!(tracker.take_changed(&[invalid("first")]).is_empty());
    assert_eq!(
        tracker.take_changed(&[invalid("second")]),
        vec![invalid("second")]
    );
    assert!(tracker.take_changed(&[]).is_empty());
    assert_eq!(tracker.take_changed(&[invalid("second")]).len(), 1);
}

struct SchedulerLifecycleCallbacks {
    log_calls: AtomicUsize,
}

impl SubscriptionSchedulerCallbacks for SchedulerLifecycleCallbacks {
    fn refresh_subscription(
        &self,
        _state: &Path,
        _config_dir: &Path,
        _subscription_id: i64,
    ) -> io::Result<Value> {
        Ok(json!({"fetched": false}))
    }

    fn apply_runtime(
        &self,
        _state: &Path,
        _config_dir: &Path,
        _requested: bool,
    ) -> SubscriptionSchedulerRuntimeApply {
        SubscriptionSchedulerRuntimeApply::default()
    }

    fn append_log(&self, _config_dir: &Path, _state: &Path, _level: &str, _message: &str) {
        self.log_calls.fetch_add(1, Ordering::Relaxed);
    }
}

struct CancellationCallbacks {
    refresh_calls: AtomicUsize,
    apply_calls: AtomicUsize,
}

impl SubscriptionSchedulerCallbacks for CancellationCallbacks {
    fn refresh_subscription(
        &self,
        _state: &Path,
        _config_dir: &Path,
        _subscription_id: i64,
    ) -> io::Result<Value> {
        self.refresh_calls.fetch_add(1, Ordering::Relaxed);
        Ok(json!({"fetched": true}))
    }

    fn apply_runtime(
        &self,
        _state: &Path,
        _config_dir: &Path,
        _requested: bool,
    ) -> SubscriptionSchedulerRuntimeApply {
        self.apply_calls.fetch_add(1, Ordering::Relaxed);
        SubscriptionSchedulerRuntimeApply::default()
    }

    fn append_log(&self, _config_dir: &Path, _state: &Path, _level: &str, _message: &str) {}
}

#[test]
fn due_batch_stop_check_bounds_shutdown_to_the_current_refresh() {
    let directory = std::env::temp_dir().join(format!(
        "dae-product-subscription-scheduler-cancel-{}",
        fastrand::u64(..)
    ));
    let state = directory.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    for id in [1_i64, 2] {
        conn.execute(
            "INSERT INTO subscriptions(id, updated_at, link, cron_exp, cron_enable, status, info, tag)
                 VALUES(?1, '2026-06-17T00:00:00Z', 'file://fixture', '* * * * *', 1, '', '', ?2)",
            params![id, format!("fixture-{id}")],
        )
        .unwrap();
    }
    drop(conn);
    let callbacks = CancellationCallbacks {
        refresh_calls: AtomicUsize::new(0),
        apply_calls: AtomicUsize::new(0),
    };
    let mut invalid_cron = InvalidCronLogTracker::default();

    let outcome = refresh_due_subscriptions_with_control(
        &callbacks,
        &state,
        &directory,
        unix_utc(2026, 6, 17, 0, 2, 0),
        &mut invalid_cron,
        None,
        || callbacks.refresh_calls.load(Ordering::Relaxed) >= 1,
    )
    .unwrap();

    assert!(outcome.is_none());
    assert_eq!(callbacks.refresh_calls.load(Ordering::Relaxed), 1);
    assert_eq!(callbacks.apply_calls.load(Ordering::Relaxed), 0);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scheduler_handle_owns_thread_and_releases_singleton_registration() {
    let directory = std::env::temp_dir().join(format!(
        "dae-product-subscription-scheduler-lifecycle-{}",
        fastrand::u64(..)
    ));
    let state = directory.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let callbacks = Arc::new(SchedulerLifecycleCallbacks {
        log_calls: AtomicUsize::new(0),
    });
    let handle =
        start_subscription_scheduler(state.clone(), directory.clone(), Arc::clone(&callbacks))
            .unwrap();
    let second =
        start_subscription_scheduler(state.clone(), directory.clone(), Arc::clone(&callbacks))
            .unwrap_err();
    assert_eq!(second.kind(), io::ErrorKind::AlreadyExists);
    handle.shutdown().unwrap();
    assert!(callbacks.log_calls.load(Ordering::Relaxed) >= 1);

    let replacement = start_subscription_scheduler(state, directory.clone(), callbacks).unwrap();
    replacement.shutdown().unwrap();
    fs::remove_dir_all(directory).unwrap();
}
