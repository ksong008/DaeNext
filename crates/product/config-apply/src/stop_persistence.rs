use crate::{RUNTIME_PROBE_GENERATION_METADATA_KEY, RUNTIME_PROCESS_TRANSITION_METADATA_KEY};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::{io, path::Path};
use storage::{ensure_state_schema, open_state_connection, sqlite_io_error};

pub fn should_restore_runtime_on_start(state: &Path) -> io::Result<bool> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    conn.query_row(
        "SELECT running FROM systems ORDER BY id LIMIT 1",
        [],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map(|value| value.unwrap_or(0) != 0)
    .map_err(sqlite_io_error)
}

pub fn mark_runtime_process_stopped(state: &Path) -> io::Result<()> {
    ensure_state_schema(state)?;
    persist_stop(state, StopScope::Process)
}

pub fn persist_system_stopped(state: &Path) -> io::Result<()> {
    persist_stop(state, StopScope::System)
}

enum StopScope {
    Process,
    System,
}

fn persist_stop(state: &Path, scope: StopScope) -> io::Result<()> {
    let mut conn = open_state_connection(state)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_io_error)?;
    // A process exit keeps the configured restart intent. Only an explicit
    // system stop clears that intent and the pending transition together.
    if matches!(scope, StopScope::System) {
        let updated = tx
            .execute("UPDATE systems SET running = 0", [])
            .map_err(sqlite_io_error)?;
        if updated == 0 {
            tx.execute(
            "INSERT INTO systems(running, running_config_version, running_dns_version, running_routing_version, running_group_version_sum, running_group_ids)
             VALUES(0, 0, 0, 0, 0, '')",
            [],
        )
        .map_err(sqlite_io_error)?;
        }

        tx.execute(
            "DELETE FROM daed_product_metadata WHERE key = ?1",
            params![RUNTIME_PROCESS_TRANSITION_METADATA_KEY],
        )
        .map_err(sqlite_io_error)?;
    }
    tx.execute("INSERT OR REPLACE INTO daed_product_metadata(key, value) VALUES('runtime_running', 'false')",[]).map_err(sqlite_io_error)?;
    tx.execute(
        "DELETE FROM daed_product_metadata WHERE key = ?1",
        params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
    )
    .map_err(sqlite_io_error)?;
    tx.commit().map_err(sqlite_io_error)
}
