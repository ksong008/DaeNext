use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use rusqlite::Connection;
use serde_json::{Value, json};
use service_base::product_civil_from_days;
use service_base::product_iso8601_utc;
use service_base::{product_now_text, unix_now};
use storage::{ensure_state_schema, open_state_connection, set_metadata, set_metadata_batch};

use crate::SubscriptionRefreshOutcome;

mod cron;
use self::cron::{next_cron_moment_after, parse_cron_expression, subscription_cron_due_since};

#[derive(Clone, Debug)]
pub struct ScheduledSubscription {
    pub id: i64,
    pub updated_at: String,
    pub cron_exp: String,
}

#[derive(Debug)]
pub struct ScheduledSubscriptionScan {
    pub due: Vec<ScheduledSubscription>,
    pub invalid_cron: Vec<InvalidScheduledSubscriptionCron>,
    pub next_deadline: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidScheduledSubscriptionCron {
    pub id: i64,
    pub error: String,
}

#[derive(Clone, Debug)]
struct CronExpression {
    minute: CronField,
    hour: CronField,
    day_of_month: CronField,
    month: CronField,
    day_of_week: CronField,
}

#[derive(Clone, Debug)]
struct CronField {
    wildcard: bool,
    values: BTreeSet<u8>,
}
pub fn validate_subscription_cron_expression(raw: &str) -> Result<(), String> {
    parse_cron_expression(raw).map(|_| ())
}

pub fn due_scheduled_subscriptions(
    conn: &Connection,
    now_unix: u64,
) -> io::Result<ScheduledSubscriptionScan> {
    let mut stmt = conn
        .prepare(
            "SELECT id, updated_at, COALESCE(cron_exp, '10 */6 * * *')
             FROM subscriptions
             WHERE cron_enable != 0
             ORDER BY id",
        )
        .map_err(scheduler_sqlite_io_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ScheduledSubscription {
                id: row.get(0)?,
                updated_at: row.get(1)?,
                cron_exp: row.get(2)?,
            })
        })
        .map_err(scheduler_sqlite_io_error)?;
    let mut due = Vec::new();
    let mut invalid = Vec::new();
    let mut next_deadline = None;
    for row in rows {
        let subscription = row.map_err(scheduler_sqlite_io_error)?;
        if let Some(deadline) =
            subscription_next_deadline(&subscription.cron_exp, &subscription.updated_at, now_unix)
        {
            next_deadline = min_deadline(next_deadline, deadline);
        }
        match subscription_due_at(&subscription.cron_exp, &subscription.updated_at, now_unix) {
            Ok(true) => due.push(subscription),
            Ok(false) => {}
            Err(err) => invalid.push(InvalidScheduledSubscriptionCron {
                id: subscription.id,
                error: err,
            }),
        }
    }
    Ok(ScheduledSubscriptionScan {
        due,
        invalid_cron: invalid,
        next_deadline,
    })
}

pub fn next_scheduled_subscription_deadline(
    conn: &Connection,
    now_unix: u64,
) -> io::Result<Option<u64>> {
    let mut stmt = conn
        .prepare(
            "SELECT updated_at, COALESCE(cron_exp, '10 */6 * * *')
             FROM subscriptions
             WHERE cron_enable != 0",
        )
        .map_err(scheduler_sqlite_io_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(scheduler_sqlite_io_error)?;
    let mut next_deadline = None;
    for row in rows {
        let (updated_at, cron_exp) = row.map_err(scheduler_sqlite_io_error)?;
        if let Some(deadline) = subscription_next_deadline(&cron_exp, &updated_at, now_unix) {
            next_deadline = min_deadline(next_deadline, deadline);
        }
    }
    Ok(next_deadline)
}

fn subscription_next_deadline(cron_exp: &str, updated_at: &str, now_unix: u64) -> Option<u64> {
    let cron = parse_cron_expression(cron_exp).ok()?;
    let Some(last) = parse_iso8601_utc(updated_at) else {
        return Some(now_unix.saturating_add(60));
    };
    if last < now_unix && next_cron_moment_after(&cron, last, now_unix).is_some() {
        return Some(now_unix.saturating_add(60));
    }
    next_cron_moment_after(
        &cron,
        now_unix,
        now_unix.saturating_add(4 * 366 * 24 * 60 * 60),
    )
}

fn min_deadline(current: Option<u64>, candidate: u64) -> Option<u64> {
    Some(current.map_or(candidate, |current| current.min(candidate)))
}

fn subscription_due_at(cron_exp: &str, updated_at: &str, now_unix: u64) -> Result<bool, String> {
    let Some(last_unix) = parse_iso8601_utc(updated_at) else {
        return Ok(true);
    };
    subscription_cron_due_since(cron_exp, last_unix, now_unix)
}

fn parse_iso8601_utc(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if raw.len() != 20 || !raw.ends_with('Z') {
        return None;
    }
    let year = raw.get(0..4)?.parse::<i64>().ok()?;
    let month = raw.get(5..7)?.parse::<i64>().ok()?;
    let day = raw.get(8..10)?.parse::<i64>().ok()?;
    let hour = raw.get(11..13)?.parse::<i64>().ok()?;
    let minute = raw.get(14..16)?.parse::<i64>().ok()?;
    let second = raw.get(17..19)?.parse::<i64>().ok()?;
    if raw.as_bytes().get(4) != Some(&b'-')
        || raw.as_bytes().get(7) != Some(&b'-')
        || raw.as_bytes().get(10) != Some(&b'T')
        || raw.as_bytes().get(13) != Some(&b':')
        || raw.as_bytes().get(16) != Some(&b':')
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) as u64)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[derive(Debug, Default)]
pub struct InvalidCronLogTracker {
    reported: HashMap<i64, String>,
}

impl InvalidCronLogTracker {
    pub fn take_changed(
        &mut self,
        current: &[InvalidScheduledSubscriptionCron],
    ) -> Vec<InvalidScheduledSubscriptionCron> {
        let active_ids = current.iter().map(|item| item.id).collect::<HashSet<_>>();
        self.reported.retain(|id, _| active_ids.contains(id));

        let mut changed = Vec::new();
        for invalid in current {
            if self.reported.get(&invalid.id) != Some(&invalid.error) {
                changed.push(invalid.clone());
            }
            self.reported.insert(invalid.id, invalid.error.clone());
        }
        changed
    }
}

#[derive(Debug, Default)]
pub struct SubscriptionSchedulerRuntimeApply {
    pub requested: bool,
    pub applied: bool,
    pub report: Value,
    pub error: Option<String>,
}

pub trait SubscriptionSchedulerCallbacks: Send + Sync {
    fn refresh_subscription(
        &self,
        state: &Path,
        config_dir: &Path,
        subscription_id: i64,
    ) -> io::Result<Value>;

    fn apply_runtime(
        &self,
        state: &Path,
        config_dir: &Path,
        requested: bool,
    ) -> SubscriptionSchedulerRuntimeApply;

    fn append_log(&self, config_dir: &Path, state: &Path, level: &str, message: &str);
    fn log_result(
        &self,
        code: &'static str,
        dir: &Path,
        state: &Path,
        id: Option<i64>,
        level: &str,
        message: &str,
    ) {
        let _ = (code, id);
        self.append_log(dir, state, level, message);
    }
}

#[derive(Debug)]
enum SchedulerCommand {
    Stop,
    Wake,
}

type SchedulerWakeRegistry = Mutex<Option<(u64, Sender<SchedulerCommand>)>>;

static NEXT_SCHEDULER_ID: AtomicU64 = AtomicU64::new(1);
static SCHEDULER_WAKE: OnceLock<SchedulerWakeRegistry> = OnceLock::new();

#[derive(Debug)]
pub struct SubscriptionSchedulerHandle {
    id: u64,
    stop: Option<Sender<SchedulerCommand>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl SubscriptionSchedulerHandle {
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(SchedulerCommand::Stop);
        }
        let Some(thread) = self.thread.take() else {
            unregister_scheduler(self.id);
            return Ok(());
        };
        let result = thread
            .join()
            .map_err(|_| io::Error::other("subscription scheduler thread panicked"));
        unregister_scheduler(self.id);
        result
    }
}

impl Drop for SubscriptionSchedulerHandle {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

pub fn start_subscription_scheduler<C: SubscriptionSchedulerCallbacks + 'static>(
    state: std::path::PathBuf,
    config_dir: std::path::PathBuf,
    callbacks: Arc<C>,
) -> io::Result<SubscriptionSchedulerHandle> {
    let (stop, receiver) = std::sync::mpsc::channel();
    let id = NEXT_SCHEDULER_ID.fetch_add(1, Ordering::Relaxed);
    register_scheduler(id, stop.clone())?;
    let thread = thread::Builder::new()
        .name("daed-subscription-scheduler".to_owned())
        .spawn(move || run_subscription_scheduler(state, config_dir, callbacks, receiver));
    let thread = match thread {
        Ok(thread) => thread,
        Err(error) => {
            unregister_scheduler(id);
            return Err(error);
        }
    };
    Ok(SubscriptionSchedulerHandle {
        id,
        stop: Some(stop),
        thread: Some(thread),
    })
}

pub fn notify_subscription_scheduler() {
    let Some(registry) = SCHEDULER_WAKE.get() else {
        return;
    };
    let registry = scheduler_registry_guard(registry);
    if let Some((_, sender)) = registry.as_ref() {
        let _ = sender.send(SchedulerCommand::Wake);
    }
}

fn register_scheduler(id: u64, sender: Sender<SchedulerCommand>) -> io::Result<()> {
    let registry = SCHEDULER_WAKE.get_or_init(|| Mutex::new(None));
    let mut registry = scheduler_registry_guard(registry);
    if registry.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "subscription scheduler is already running",
        ));
    }
    *registry = Some((id, sender));
    Ok(())
}

fn unregister_scheduler(id: u64) {
    let Some(registry) = SCHEDULER_WAKE.get() else {
        return;
    };
    let mut registry = scheduler_registry_guard(registry);
    if registry.as_ref().is_some_and(|(current, _)| *current == id) {
        *registry = None;
    }
}

fn scheduler_registry_guard(
    mutex: &Mutex<Option<(u64, Sender<SchedulerCommand>)>>,
) -> std::sync::MutexGuard<'_, Option<(u64, Sender<SchedulerCommand>)>> {
    let registry = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Retain the live sender and ID: poison must not admit a second scheduler
    // or prevent the original handle from unregistering on stop.
    mutex.clear_poison();
    registry
}

fn run_subscription_scheduler<C: SubscriptionSchedulerCallbacks + 'static>(
    state: std::path::PathBuf,
    config_dir: std::path::PathBuf,
    callbacks: Arc<C>,
    stop: Receiver<SchedulerCommand>,
) {
    let _ = ensure_state_schema(&state);
    let _ = set_metadata(
        &state,
        "subscription_scheduler_started_at",
        &product_now_text(),
    );
    callbacks.log_result(
        "scheduler_started",
        &config_dir,
        &state,
        None,
        "info",
        "subscription scheduler started by Rust daed",
    );
    let mut invalid_cron = InvalidCronLogTracker::default();
    loop {
        let mut wake_during_refresh = false;
        let mut scanned_wait = None;
        let refresh = refresh_due_subscriptions_with_control(
            callbacks.as_ref(),
            &state,
            &config_dir,
            unix_now(),
            &mut invalid_cron,
            Some(&mut scanned_wait),
            || loop {
                match stop.try_recv() {
                    Ok(SchedulerCommand::Wake) => wake_during_refresh = true,
                    Ok(SchedulerCommand::Stop)
                    | Err(std::sync::mpsc::TryRecvError::Disconnected) => return true,
                    Err(std::sync::mpsc::TryRecvError::Empty) => return false,
                }
            },
        );
        match refresh {
            Ok(None) => break,
            Ok(Some(_)) => {}
            Err(error) => {
                callbacks.log_result(
                    "scheduler_tick_failed",
                    &config_dir,
                    &state,
                    None,
                    "error",
                    &format!("subscription scheduler tick failed: {error}"),
                );
            }
        }
        if wake_during_refresh {
            continue;
        }
        let wait = match scanned_wait
            .map(Ok)
            .unwrap_or_else(|| subscription_scheduler_wait(&state, unix_now()))
        {
            Ok(Some(wait)) => Some(wait),
            Ok(None) => None,
            Err(_) => Some(Duration::from_secs(60)),
        };
        let command = match wait {
            Some(wait) => match stop.recv_timeout(wait) {
                Ok(command) => Some(command),
                Err(RecvTimeoutError::Disconnected) => Some(SchedulerCommand::Stop),
                Err(RecvTimeoutError::Timeout) => None,
            },
            None => match stop.recv() {
                Ok(command) => Some(command),
                Err(_) => Some(SchedulerCommand::Stop),
            },
        };
        match command {
            Some(SchedulerCommand::Stop) => break,
            Some(SchedulerCommand::Wake) => loop {
                match stop.try_recv() {
                    Ok(SchedulerCommand::Wake) => {}
                    Ok(SchedulerCommand::Stop)
                    | Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                }
            },
            None => {}
        }
    }
    let _ = set_metadata(
        &state,
        "subscription_scheduler_stopped_at",
        &product_now_text(),
    );
}

fn subscription_scheduler_wait(state: &Path, now_unix: u64) -> io::Result<Option<Duration>> {
    let conn = open_state_connection(state)?;
    let deadline = next_scheduled_subscription_deadline(&conn, now_unix)?;
    Ok(deadline.map(|deadline| Duration::from_secs(deadline.saturating_sub(now_unix).max(1))))
}

pub fn refresh_due_subscriptions_with_callbacks<C: SubscriptionSchedulerCallbacks>(
    callbacks: &C,
    state: &Path,
    config_dir: &Path,
    now_unix: u64,
    invalid_cron: &mut InvalidCronLogTracker,
) -> io::Result<Value> {
    refresh_due_subscriptions_with_control(
        callbacks,
        state,
        config_dir,
        now_unix,
        invalid_cron,
        None,
        || false,
    )?
    .ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "subscription refresh cancelled"))
}

fn refresh_due_subscriptions_with_control<C, F>(
    callbacks: &C,
    state: &Path,
    config_dir: &Path,
    now_unix: u64,
    invalid_cron: &mut InvalidCronLogTracker,
    next_wait: Option<&mut Option<Option<Duration>>>,
    mut stop_requested: F,
) -> io::Result<Option<Value>>
where
    C: SubscriptionSchedulerCallbacks,
    F: FnMut() -> bool,
{
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    let scan = due_scheduled_subscriptions(&conn, now_unix)?;
    drop(conn);

    for invalid in invalid_cron.take_changed(&scan.invalid_cron) {
        callbacks.log_result(
            "scheduler_cron_invalid",
            config_dir,
            state,
            Some(invalid.id),
            "error",
            &format!(
                "subscription {} scheduler cron error: {}",
                invalid.id, invalid.error
            ),
        );
    }

    if scan.due.is_empty()
        && let Some(wait) = next_wait
    {
        *wait = Some(
            scan.next_deadline
                .map(|deadline| Duration::from_secs(deadline.saturating_sub(now_unix).max(1))),
        );
    }
    let attempted = scan.due.len();
    let mut fetched = 0_usize;
    let mut fetch_errors = 0_usize;
    let mut runtime_input_changes = 0_usize;
    for subscription in &scan.due {
        if stop_requested() {
            return Ok(None);
        }
        match callbacks.refresh_subscription(state, config_dir, subscription.id) {
            Ok(report) => {
                let outcome = SubscriptionRefreshOutcome::from_report(&report);
                if outcome.fetched {
                    fetched += 1;
                } else {
                    fetch_errors += 1;
                }
                if outcome.requests_runtime_apply() {
                    runtime_input_changes += 1;
                }
                callbacks.log_result(
                    "subscription_refresh",
                    config_dir,
                    state,
                    Some(subscription.id),
                    if outcome.fetched { "info" } else { "error" },
                    &format!(
                        "subscription {} {} by scheduler",
                        subscription.id,
                        if outcome.fetched {
                            "refreshed"
                        } else {
                            "refresh fetch failed"
                        }
                    ),
                );
            }
            Err(error) => {
                fetch_errors += 1;
                callbacks.log_result(
                    "subscription_refresh",
                    config_dir,
                    state,
                    Some(subscription.id),
                    "error",
                    &format!(
                        "subscription {} scheduler refresh failed: {error}",
                        subscription.id
                    ),
                );
            }
        }
    }

    if stop_requested() {
        return Ok(None);
    }
    let runtime_apply = callbacks.apply_runtime(state, config_dir, runtime_input_changes > 0);
    let checked_at = product_iso8601_utc(now_unix);
    let due_count = scan.due.len().to_string();
    let invalid_count = scan.invalid_cron.len().to_string();
    let _ = set_metadata_batch(
        state,
        &[
            ("subscription_scheduler_last_tick_at", &checked_at),
            ("subscription_scheduler_last_due_count", &due_count),
            ("subscription_scheduler_last_invalid_count", &invalid_count),
        ],
    );
    Ok(Some(json!({
        "checkedAt": checked_at,
        "attempted": attempted,
        "dueCount": scan.due.len(),
        "refreshed": fetched,
        "runtimeInputChanged": runtime_input_changes,
        "fetchErrors": fetch_errors,
        "invalidCronCount": scan.invalid_cron.len(),
        "runtimeApplyRequested": runtime_apply.requested,
        "runtimeReloaded": runtime_apply.applied,
        "runtimeReload": runtime_apply.report,
        "runtimeReloadError": runtime_apply.error,
    })))
}

fn scheduler_sqlite_io_error(error: rusqlite::Error) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
#[path = "../tests/unit/scheduler.rs"]
mod tests;
