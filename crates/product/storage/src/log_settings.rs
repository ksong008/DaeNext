use crate::{open_state_connection, sqlite_io_error};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::io;
use std::path::Path;

const DEFAULT_LOG_MAX_ENTRIES: i64 = 10_000;
const DEFAULT_LOG_MAX_BYTES: i64 = 50 * 1024 * 1024;
pub const MIN_LOG_MAX_ENTRIES: i64 = 500;
pub const MAX_LOG_MAX_ENTRIES: i64 = 50_000;
pub const MIN_LOG_MAX_BYTES: i64 = 5 * 1024 * 1024;
pub const MAX_LOG_MAX_BYTES: i64 = 200 * 1024 * 1024;
pub fn normalize_log_max_entries(value: i64) -> i64 {
    if value == 0 {
        DEFAULT_LOG_MAX_ENTRIES
    } else {
        value.clamp(MIN_LOG_MAX_ENTRIES, MAX_LOG_MAX_ENTRIES)
    }
}

pub fn normalize_log_max_bytes(value: i64) -> i64 {
    if value == 0 {
        DEFAULT_LOG_MAX_BYTES
    } else {
        value.clamp(MIN_LOG_MAX_BYTES, MAX_LOG_MAX_BYTES)
    }
}

pub fn log_settings_tuple(conn: &Connection) -> io::Result<(i64, i64)> {
    conn.query_row(
        "SELECT max_entries, max_bytes FROM log_settings WHERE id = 1",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )
    .optional()
    .map_err(sqlite_io_error)
    .map(|value| {
        let (max_entries, max_bytes) =
            value.unwrap_or((DEFAULT_LOG_MAX_ENTRIES, DEFAULT_LOG_MAX_BYTES));
        (
            normalize_log_max_entries(max_entries),
            normalize_log_max_bytes(max_bytes),
        )
    })
}

/// Serialize partial updates so simultaneous edits cannot restore a stale
/// value of the other limit. No connection escapes into log maintenance.
pub fn update_log_limits(state: &Path, entries: Option<i64>, bytes: Option<i64>) -> io::Result<()> {
    let mut conn = open_state_connection(state)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_io_error)?;
    let (current_entries, current_bytes) = log_settings_tuple(&tx)?;
    let entries = normalize_log_max_entries(entries.unwrap_or(current_entries));
    let bytes = normalize_log_max_bytes(bytes.unwrap_or(current_bytes));
    tx.execute(
        "INSERT OR REPLACE INTO log_settings(id, max_entries, max_bytes) VALUES(1, ?1, ?2)",
        params![entries, bytes],
    )
    .map_err(sqlite_io_error)?;
    tx.commit().map_err(sqlite_io_error)
}

/// Commit the new generation and any completed clear together, so a failed
/// clear remains recoverable on the next startup.
pub fn commit_log_generation(state: &Path, generation: u64, clear: bool) -> io::Result<()> {
    let mut conn = open_state_connection(state)?;
    let tx = conn.transaction().map_err(sqlite_io_error)?;
    crate::set_metadata_with_connection(&tx, "log_generation", &generation.to_string())?;
    if clear {
        tx.execute(
            "DELETE FROM daed_product_metadata WHERE key IN ('log_clear_pending', 'last_exit_summary')",
            [],
        )
        .map_err(sqlite_io_error)?;
    }
    tx.commit().map_err(sqlite_io_error)
}

#[cfg(test)]
#[path = "../tests/unit/log_settings.rs"]
mod tests;
