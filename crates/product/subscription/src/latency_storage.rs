use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use service_base::{product_iso8601_utc, product_now_text};
use storage::{RuntimeDesiredStateRevision, ensure_state_schema, open_state_connection};

use crate::{LatencyProbeNode, runtime_execution_identity, runtime_link_hash};
pub const LATENCY_TTL_SEC: u64 = 1800;
mod dimensions;
use dimensions::*;

#[derive(Clone, Debug)]
pub struct NodeLatencyWrite {
    pub job_id: Option<u64>,
    pub target: String,
    pub families: Vec<Value>,
    pub node_id: i64,
    pub node_link: String,
    pub probe_generation: Option<u64>,
    pub desired_state_revision: Option<Arc<RuntimeDesiredStateRevision>>,
    pub latency_ms: Option<i64>,
    pub alive: bool,
    pub tested_at: String,
    pub message: Option<String>,
}

#[derive(Debug)]
pub struct RuntimeNodeLatencyIndex<'a> {
    nodes: &'a [LatencyProbeNode],
    nodes_by_link_hash: HashMap<String, Vec<usize>>,
}

impl<'a> RuntimeNodeLatencyIndex<'a> {
    pub fn new(nodes: &'a [LatencyProbeNode]) -> Self {
        let mut nodes_by_link_hash = HashMap::<String, Vec<usize>>::with_capacity(nodes.len());
        for (index, node) in nodes.iter().enumerate() {
            nodes_by_link_hash
                .entry(runtime_link_hash(&node.link))
                .or_default()
                .push(index);
        }
        Self {
            nodes,
            nodes_by_link_hash,
        }
    }

    pub fn results_for_snapshots(
        &self,
        snapshots: &[Value],
    ) -> (Vec<NodeLatencyWrite>, HashSet<i64>) {
        let mut results = Vec::with_capacity(snapshots.len().min(self.nodes.len()));
        let mut tested_ids = HashSet::with_capacity(self.nodes.len().min(snapshots.len()));
        for snapshot in snapshots {
            let Some(target) = snapshot["targetIdentity"]
                .as_str()
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(families) = snapshot["familyResults"]
                .as_array()
                .filter(|rows| valid_dimensions(rows))
            else {
                continue;
            };
            let summary_success = snapshot["alive"].as_bool() == Some(true);
            if summary_success != families.iter().any(|v| v["alive"] == true)
                || (summary_success
                    && !families
                        .iter()
                        .any(|v| v["alive"] == true && v["latencyMs"] == snapshot["latencyMs"]))
                || !runtime_latency_snapshot_has_result(snapshot)
            {
                continue;
            }
            let Some(link_hash) = runtime_latency_snapshot_link_hash(snapshot) else {
                continue;
            };
            let Some(matched_nodes) = self.nodes_by_link_hash.get(link_hash) else {
                continue;
            };
            let checked_at = snapshot
                .get("checkedAtUnix")
                .and_then(Value::as_i64)
                .filter(|checked_at| *checked_at > 0)
                .map(|checked_at| product_iso8601_utc(checked_at as u64))
                .unwrap_or_else(product_now_text);
            let latency_ms = snapshot.get("latencyMs").and_then(Value::as_i64);
            let alive = snapshot
                .get("alive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let message = snapshot
                .get("message")
                .and_then(Value::as_str)
                .filter(|message| !message.is_empty())
                .map(str::to_owned);
            let probe_generation = snapshot.get("reloadGeneration").and_then(Value::as_u64);
            for &node_index in matched_nodes {
                let node = &self.nodes[node_index];
                if snapshot["executionIdentity"] != runtime_execution_identity(&node.link)
                    || !tested_ids.insert(node.id)
                {
                    continue;
                }
                results.push(NodeLatencyWrite {
                    job_id: None,
                    target: target.to_owned(),
                    families: families.clone(),
                    node_id: node.id,
                    node_link: node.link.clone(),
                    probe_generation,
                    desired_state_revision: None,
                    latency_ms,
                    alive,
                    tested_at: checked_at.clone(),
                    message: if alive { None } else { message.clone() },
                });
            }
        }
        (results, tested_ids)
    }
}

pub fn list_stored_node_latencies_value(state: &Path) -> io::Result<Value> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    let transaction = conn
        .unchecked_transaction()
        .map_err(latency_sqlite_io_error)?;
    let mut dims = load_dimensions(&transaction)?;
    let mut statement = transaction
        .prepare(
            "SELECT n.id, l.latency_ms, COALESCE(l.alive, 0), COALESCE(l.tested_at, ''), l.message
             FROM nodes n
             LEFT JOIN node_latency_results l ON l.node_id = n.id
             ORDER BY n.id",
        )
        .map_err(latency_sqlite_io_error)?;
    let rows = statement
        .query_map([], |row| {
            let latency_ms = row.get::<_, Option<i64>>(1)?;
            let alive = row.get::<_, i64>(2)? != 0;
            let message = if alive && latency_ms.is_some() {
                None
            } else {
                row.get::<_, Option<String>>(4)?
                    .filter(|value| !value.is_empty())
            };
            let id = row.get::<_, i64>(0)?;
            let tested_at = row.get::<_, String>(3)?;
            let families = dims.remove(&id).unwrap_or_default();
            let valid = families.iter().any(|v| v["testedAt"] == tested_at);
            Ok(json!({
                "id": id,
                "familyResults": families,
                "needsRetest": !valid && !tested_at.is_empty(),
                "latencyMs": latency_ms,
                "alive": valid && alive,
                "testedAt": tested_at,
                "message": message,
            }))
        })
        .map_err(latency_sqlite_io_error)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(latency_sqlite_io_error)?);
    }
    drop(statement);
    transaction.commit().map_err(latency_sqlite_io_error)?;
    Ok(json!({"items": items,"ttl_sec":LATENCY_TTL_SEC,"server_now":service_base::unix_now()}))
}

pub fn node_latency_results_for_runtime_snapshots(
    nodes: &[LatencyProbeNode],
    node_index: &RuntimeNodeLatencyIndex<'_>,
    runtime_snapshots: &[Value],
) -> Vec<NodeLatencyWrite> {
    debug_assert_eq!(nodes, node_index.nodes);
    node_index.results_for_snapshots(runtime_snapshots).0
}

pub fn runtime_node_latency_results_for_nodes(
    nodes: &[LatencyProbeNode],
    snapshots: &[Value],
) -> (Vec<NodeLatencyWrite>, HashSet<i64>) {
    RuntimeNodeLatencyIndex::new(nodes).results_for_snapshots(snapshots)
}

pub fn runtime_latency_snapshot_link_hash(snapshot: &Value) -> Option<&str> {
    snapshot
        .get("linkHash")
        .and_then(Value::as_str)
        .or_else(|| {
            snapshot
                .pointer("/linkIdentity/linkHash")
                .and_then(Value::as_str)
        })
}

pub fn runtime_latency_snapshot_has_result(snapshot: &Value) -> bool {
    snapshot["checkedAtUnix"].as_i64().is_some_and(|v| v > 0)
        && match snapshot["alive"].as_bool() {
            Some(true) => snapshot["latencyMs"].as_i64().is_some_and(|v| v >= 0),
            Some(false) => snapshot["latencyMs"].is_null(),
            None => false,
        }
}

pub fn store_node_latency_result(conn: &Connection, result: &NodeLatencyWrite) -> io::Result<()> {
    store_latency_delta(conn, result).map(|_| ())
}
pub(crate) fn store_latency_delta(
    conn: &Connection,
    result: &NodeLatencyWrite,
) -> io::Result<Value> {
    let families = save_dimensions(conn, result)?;
    conn.execute(
        "INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
         VALUES(?1, ?2, ?3, ?4, ?5, ?4)
        ON CONFLICT(node_id) DO UPDATE SET latency_ms=excluded.latency_ms,alive=excluded.alive,tested_at=excluded.tested_at,message=excluded.message,updated_at=excluded.updated_at",
        params![
            result.node_id,
            result.latency_ms,
            result.alive as i64,
            result.tested_at,
            result.message
        ],
    )
    .map_err(latency_sqlite_io_error)?;
    Ok(
        json!({"id":result.node_id,"alive":result.alive,"latencyMs":result.latency_ms,"testedAt":result.tested_at,"familyResults":families}),
    )
}

pub fn all_node_ids(conn: &Connection) -> io::Result<Vec<i64>> {
    let mut stmt = conn
        .prepare("SELECT id FROM nodes ORDER BY id")
        .map_err(latency_sqlite_io_error)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(latency_sqlite_io_error)?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row.map_err(latency_sqlite_io_error)?);
    }
    Ok(ids)
}

fn latency_sqlite_io_error(error: rusqlite::Error) -> io::Error {
    io::Error::other(error.to_string())
}
