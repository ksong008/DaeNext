use crate::{
    LatencyJobManager, LatencyJobRecord, LatencyProbeNode, latency_probe_nodes_for_ids,
    runtime_execution_identity,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, ErrorKind};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum Scope {
    All {
        client_request_id: String,
    },
    Selected {
        client_request_id: String,
        ids: Vec<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_job_id: Option<String>,
    },
    Subscription {
        client_request_id: String,
        subscription_id: i64,
    },
    Group {
        client_request_id: String,
        group_id: i64,
    },
}

pub struct LatencyRequest {
    scope: Scope,
    key: String,
    digest: String,
}
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, msg)
}
fn db(e: rusqlite::Error) -> io::Error {
    io::Error::other(e)
}

impl LatencyRequest {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.iter().all(u8::is_ascii_whitespace)
            || serde_json::from_slice::<Value>(bytes).is_ok_and(|v| v.get("scope").is_none())
        {
            return Err(invalid(
                "Explicit scope required (all, subscription, group or selected). Include client_request_id. 请显式传入 scope 和 client_request_id。",
            ));
        }
        let mut scope: Scope = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid latency scope, parameters or client_request_id"))?;
        let key = match &mut scope {
            Scope::All { client_request_id } => client_request_id,
            Scope::Selected {
                client_request_id,
                ids,
                source_job_id,
            } if source_job_id
                .as_ref()
                .is_none_or(|s| s.parse::<i64>().is_ok_and(|n| n > 0 && n.to_string() == *s))
                && !ids.is_empty()
                && ids.iter().all(|&v| v > 0) =>
            {
                ids.sort_unstable();
                ids.dedup();
                client_request_id
            }
            Scope::Subscription {
                client_request_id,
                subscription_id,
            } if *subscription_id > 0 => client_request_id,
            Scope::Group {
                client_request_id,
                group_id,
            } if *group_id > 0 => client_request_id,
            _ => return Err(invalid("positive target ids required")),
        }
        .clone();
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(invalid("invalid client_request_id"));
        }
        let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&scope)?));
        Ok(Self { scope, key, digest })
    }
    fn resolve(&self, conn: &Connection) -> io::Result<Vec<LatencyProbeNode>> {
        let ids = match &self.scope {
            Scope::All { .. } => crate::all_node_ids(conn)?,
            Scope::Selected { ids, .. } => ids.clone(),
            Scope::Group { group_id, .. } => {
                crate::group_summary_batch::group_probe_members(conn, *group_id)?.1
            }
            Scope::Subscription {
                subscription_id, ..
            } => conn
                .prepare("SELECT id FROM nodes WHERE subscription_id=? ORDER BY id")
                .map_err(db)?
                .query_map([subscription_id], |r| r.get(0))
                .map_err(db)?
                .collect::<Result<Vec<i64>, _>>()
                .map_err(db)?,
        };
        if ids.is_empty() {
            return Err(invalid("empty latency target"));
        }
        let mut nodes = latency_probe_nodes_for_ids(conn, &ids)?;
        if let Scope::Selected {
            source_job_id: Some(source),
            ..
        } = &self.scope
        {
            let mut stmt=conn.prepare("SELECT node_id,identity FROM latency_job_members WHERE job_id=? AND success IS NOT 1").map_err(db)?;
            let allowed = stmt
                .query_map([source], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(db)?
                .collect::<Result<std::collections::HashMap<_, _>, _>>()
                .map_err(db)?;
            nodes.retain(|node| {
                allowed.get(&node.id) == Some(&runtime_execution_identity(&node.link))
            });
            if nodes.is_empty() {
                return Err(invalid("no matching failed or unfinished members"));
            }
            return Ok(nodes);
        }
        if nodes.len() != ids.len() {
            return Err(invalid("unknown node id"));
        }
        Ok(nodes)
    }
}
pub fn latency_group_name(conn: &Connection, id: i64) -> io::Result<String> {
    conn.query_row("SELECT name FROM groups WHERE id=?", [id], |r| r.get(0))
        .optional()
        .map_err(db)?
        .ok_or_else(|| invalid("unknown group"))
}

pub enum LatencyAdmission {
    Start(Box<LatencyJobRecord>, Vec<LatencyProbeNode>),
    Replay(Value),
    Conflict(&'static str, Value),
}

// No worker owns an active persisted row after a restart. Reconstruct only
// confirmed members, whose flags commit in the same transaction as results.
fn recovered(conn: &Connection, id: u64, raw: String) -> io::Result<Value> {
    let mut v: Value = serde_json::from_str(&raw)?;
    if matches!(
        v["status"].as_str(),
        Some("queued" | "running" | "cancelling" | "finalizing")
    ) {
        let (done, ok) = conn.query_row(
            "SELECT count(success),coalesce(sum(success),0) FROM latency_job_members WHERE job_id=?",
            [id as i64], |row| Ok((row.get::<_, i64>(0)? as usize, row.get::<_, i64>(1)? as usize)),
        ).map_err(db)?;
        let mut ids=conn.prepare("SELECT node_id,success FROM latency_job_members WHERE job_id=? AND success IS NOT 1 ORDER BY node_id").map_err(db)?;
        let mut failed = Vec::new();
        let mut unfinished = Vec::new();
        for item in ids
            .query_map([id as i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<bool>>(1)?))
            })
            .map_err(db)?
        {
            let (node, success) = item.map_err(db)?;
            if success.is_none() {
                unfinished.push(node)
            } else {
                failed.push(node)
            }
        }
        v["failed_ids"] = json!(failed);
        v["unfinished_ids"] = json!(unfinished);
        v["status"] = json!("failed");
        v["message"] = json!("worker interrupted");
        v["recovered"] = json!(true);
        v["completed"] = json!(done);
        v["saved"] = json!(done);
        v["succeeded"] = json!(ok);
        v["failed"] = json!(done - ok);
        v["unfinished"] = json!(
            v["total"]
                .as_u64()
                .unwrap_or_default()
                .saturating_sub(done as u64)
        );
        v["finishedAt"] = json!(service_base::product_now_text());
    }
    Ok(v)
}
pub(crate) fn persist_terminal(state: &Path, job: &LatencyJobRecord) -> io::Result<()> {
    let conn = storage::open_state_connection(state)?;
    let changed = conn
        .execute(
            "UPDATE latency_jobs SET snapshot=?,ended=unixepoch() WHERE id=? AND ended IS NULL",
            params![job.to_value().to_string(), job.id() as i64],
        )
        .map_err(db)?;
    if changed != 1 {
        return Err(io::Error::other("job not active"));
    }
    Ok(())
}
impl LatencyJobManager {
    pub fn lookup(
        &self,
        state: &Path,
        caller: i64,
        key: Option<&str>,
        id: Option<u64>,
    ) -> io::Result<Value> {
        if let Some(job) = self.matching(caller, key, id)? {
            return Ok(job);
        }
        let _gate = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("admission unavailable"))?;
        if let Some(job) = self.matching(caller, key, id)? {
            return Ok(job);
        }
        let conn = storage::open_state_connection(state)?;

        let row = conn
            .query_row(
                "SELECT id,snapshot FROM latency_jobs
             WHERE (?1 IS NULL OR (caller=?2 AND request_key=?1)) AND (?3 IS NULL OR id=?3)
             ORDER BY id DESC LIMIT 1",
                params![key, caller, id.map(|i| i as i64)],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
            )
            .optional()
            .map_err(db)?;
        row.map(|(id, raw)| recovered(&conn, id, raw))
            .transpose()
            .map(|v| v.unwrap_or(Value::Null))
    }

    pub fn admit(
        &self,
        state: &Path,
        caller: i64,
        request: LatencyRequest,
    ) -> io::Result<LatencyAdmission> {
        let _gate = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("admission unavailable"))?;
        let mut conn = storage::open_state_connection(state)?;

        let existing = conn
            .query_row(
                "SELECT id,digest,snapshot FROM latency_jobs WHERE caller=? AND request_key=?",
                params![caller, request.key],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?;
        if let Some((id, digest, raw)) = existing {
            let job = match self.matching(caller, Some(&request.key), Some(id))? {
                Some(job) => job,
                None => recovered(&conn, id, raw)?,
            };
            return Ok(if digest == request.digest {
                LatencyAdmission::Replay(job)
            } else {
                LatencyAdmission::Conflict("request_id_conflict", job)
            });
        }
        if let Some(job) = self.busy()? {
            return Ok(LatencyAdmission::Conflict("job_busy", job));
        }
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db)?;
        let nodes = request.resolve(&tx)?;
        tx.execute(
            "UPDATE latency_jobs SET ended=unixepoch() WHERE ended IS NULL",
            [],
        )
        .map_err(db)?;
        tx.execute("DELETE FROM latency_job_members WHERE job_id IN (SELECT id FROM latency_jobs WHERE ended<unixepoch()-86400)",[]).map_err(db)?;
        tx.execute("DELETE FROM latency_jobs WHERE ended<unixepoch()-86400", [])
            .map_err(db)?;
        tx.execute(
            "INSERT INTO latency_jobs(caller,request_key,digest,request) VALUES(?,?,?,?)",
            params![
                caller,
                request.key,
                request.digest,
                serde_json::to_string(&request.scope)?
            ],
        )
        .map_err(db)?;
        let id = tx.last_insert_rowid();
        let mut job = LatencyJobRecord::queued(id as u64, nodes.len(), caller, request.key);
        job.set_members(&nodes);
        tx.execute(
            "UPDATE latency_jobs SET snapshot=? WHERE id=?",
            params![job.to_value().to_string(), id],
        )
        .map_err(db)?;
        {
            let mut insert = tx
                .prepare("INSERT INTO latency_job_members(job_id,node_id,identity) VALUES(?,?,?)")
                .map_err(db)?;
            for node in &nodes {
                insert
                    .execute(params![id, node.id, runtime_execution_identity(&node.link)])
                    .map_err(db)?;
            }
        }
        tx.commit().map_err(db)?;
        self.install(job.clone())?;
        Ok(LatencyAdmission::Start(Box::new(job), nodes))
    }
}
