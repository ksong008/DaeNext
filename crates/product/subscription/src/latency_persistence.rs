use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::thread;

use rusqlite::{Connection, OptionalExtension, params};
use service_base::RUNTIME_PROBE_GENERATION_METADATA_KEY;
use storage::{
    RuntimeDesiredStateRevision, open_state_connection,
    runtime_desired_state_revision_from_connection,
};

use crate::{NodeLatencyWrite, store_node_latency_result};

pub const NODE_LATENCY_DB_WRITE_BATCH_SIZE: usize = 32;

#[derive(Debug, Default)]
pub struct LatencyPersistenceQueue {
    pending: Mutex<BTreeMap<i64, NodeLatencyWrite>>,
}

#[derive(Debug, Default)]
pub struct LatencyPersistenceFlush {
    pub pending: usize,
    pub error: Option<String>,
}

impl LatencyPersistenceQueue {
    pub fn queue(&self, results: &[NodeLatencyWrite]) -> io::Result<usize> {
        if results
            .iter()
            .any(|result| result.desired_state_revision.is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "selected-state latency results cannot enter the retry queue",
            ));
        }
        let mut pending = self.pending_guard();
        for result in results {
            pending.insert(result.node_id, result.clone());
        }
        Ok(pending.len())
    }

    pub fn flush(&self, state: &Path) -> LatencyPersistenceFlush {
        let queued = match self.take_pending() {
            Ok(queued) => queued,
            Err(err) => {
                return LatencyPersistenceFlush {
                    pending: self.pending_count(),
                    error: Some(err.to_string()),
                };
            }
        };
        if queued.is_empty() {
            return LatencyPersistenceFlush::default();
        }
        let results = queued.into_values().collect::<Vec<_>>();
        let result = open_state_connection(state)
            .and_then(|mut conn| write_node_latency_results(&mut conn, &results));
        match result {
            Ok(_) => LatencyPersistenceFlush {
                pending: self.pending_count(),
                error: None,
            },
            Err(err) => {
                self.restore_pending(results);
                LatencyPersistenceFlush {
                    pending: self.pending_count(),
                    error: Some(err.to_string()),
                }
            }
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending_guard().len()
    }

    fn take_pending(&self) -> io::Result<BTreeMap<i64, NodeLatencyWrite>> {
        let mut pending = self.pending_guard();
        Ok(std::mem::take(&mut *pending))
    }

    fn restore_pending(&self, queued: Vec<NodeLatencyWrite>) {
        let mut pending = self.pending_guard();
        for result in queued {
            pending.entry(result.node_id).or_insert(result);
        }
    }

    fn pending_guard(&self) -> std::sync::MutexGuard<'_, BTreeMap<i64, NodeLatencyWrite>> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // These are unwritten results, not a disposable cache. Map mutations
        // preserve complete values; DB generation/link fences still run at flush.
        self.pending.clear_poison();
        pending
    }
}

pub fn write_node_latency_results(
    conn: &mut Connection,
    results: &[NodeLatencyWrite],
) -> io::Result<(usize, usize)> {
    let mut written = 0_usize;
    let mut alive = 0_usize;
    for chunk in results.chunks(NODE_LATENCY_DB_WRITE_BATCH_SIZE) {
        let (chunk_written, chunk_alive) = write_node_latency_results_chunk(conn, chunk, None)?;
        written = written.saturating_add(chunk_written);
        alive = alive.saturating_add(chunk_alive);
        if chunk_written != 0 {
            thread::yield_now();
        }
    }
    Ok((written, alive))
}

pub(crate) fn write_node_latency_results_chunk(
    conn: &mut Connection,
    results: &[NodeLatencyWrite],
    mut committed: Option<&mut Vec<serde_json::Value>>,
) -> io::Result<(usize, usize)> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(latency_sqlite_io_error)?;
    let active_probe_generation = active_runtime_probe_generation(&tx)?;
    let current_desired_state_revision = results
        .iter()
        .any(|result| result.desired_state_revision.is_some())
        .then(|| runtime_desired_state_revision_from_connection(&tx))
        .transpose()?;
    let mut written = 0_usize;
    let mut alive = 0_usize;
    for result in results {
        if latency_result_fence_is_current(
            result,
            active_probe_generation,
            current_desired_state_revision.as_ref(),
        ) && crate::latency_nodes::latency_probe_node_identity_exists(
            &tx,
            result.node_id,
            &result.node_link,
        )? {
            if let Some(out) = committed.as_deref_mut() {
                out.push(crate::latency_storage::store_latency_delta(&tx, result)?);
            } else {
                store_node_latency_result(&tx, result)?;
            }
            written = written.saturating_add(1);
            if result.alive {
                alive = alive.saturating_add(1);
            }
        }
    }
    tx.commit().map_err(latency_sqlite_io_error)?;
    Ok((written, alive))
}

fn active_runtime_probe_generation(conn: &Connection) -> io::Result<Option<u64>> {
    let value = conn
        .query_row(
            "SELECT value FROM daed_product_metadata WHERE key = ?1",
            params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(latency_sqlite_io_error)?;
    value
        .map(|value| {
            value.parse::<u64>().map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid active runtime probe generation {value:?}: {err}"),
                )
            })
        })
        .transpose()
}

fn probe_generation_is_current(write: Option<u64>, active: Option<u64>) -> bool {
    write == active
}

fn latency_result_fence_is_current(
    result: &NodeLatencyWrite,
    active_probe_generation: Option<u64>,
    current_desired_state_revision: Option<&RuntimeDesiredStateRevision>,
) -> bool {
    match result.desired_state_revision.as_deref() {
        Some(desired_state_revision) => {
            result.probe_generation.is_none()
                && active_probe_generation.is_none()
                && current_desired_state_revision == Some(desired_state_revision)
        }
        None => probe_generation_is_current(result.probe_generation, active_probe_generation),
    }
}

fn latency_sqlite_io_error(error: rusqlite::Error) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
#[path = "../tests/unit/latency_persistence.rs"]
mod tests;
