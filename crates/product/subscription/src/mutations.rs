use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use crate::{notify_subscription_scheduler, subscription_write_guard};
use rusqlite::{Connection, TransactionBehavior, params};
use storage::{
    bump_runtime_external_input_version_with_connection, open_state_connection, sqlite_io_error,
};

#[derive(Debug)]
pub enum SubscriptionMutationError {
    Io(io::Error),
    Database(rusqlite::Error),
    TagConflict,
}

impl std::fmt::Display for SubscriptionMutationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::Database(error) => error.fmt(formatter),
            Self::TagConflict => formatter.write_str("subscription tag already exists"),
        }
    }
}

impl std::error::Error for SubscriptionMutationError {}

impl From<io::Error> for SubscriptionMutationError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct SubscriptionTagConflict;

pub struct NewSubscriptionRecord<'a> {
    pub link: &'a str,
    pub cron_exp: &'a str,
    pub cron_enable: bool,
    pub status: &'a str,
    pub tag: Option<&'a str>,
    pub use_proxy: bool,
    pub dns: crate::SubscriptionDnsUpdate,
    pub exclude_keywords: Option<&'a str>,
    pub updated_at: &'a str,
}

pub struct SubscriptionRecordUpdate<'a> {
    pub id: i64,
    pub link: Option<&'a str>,
    pub tag_present: bool,
    pub tag: Option<&'a str>,
    pub cron_exp: Option<&'a str>,
    pub cron_enable: Option<bool>,
    pub use_proxy: Option<bool>,
    pub dns: crate::SubscriptionDnsUpdate,
    pub exclude_keywords: Option<&'a str>,
    pub updated_at: &'a str,
}

impl SubscriptionTagConflict {
    pub fn matches(error: &rusqlite::Error) -> bool {
        matches!(
            error,
            rusqlite::Error::SqliteFailure(sqlite_error, _)
                if sqlite_error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        )
    }
}

pub fn subscription_tag_exists(conn: &Connection, tag: Option<&str>) -> io::Result<bool> {
    let Some(tag) = tag else {
        return Ok(false);
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE tag = ?1)",
        params![tag],
        |row| row.get::<_, i64>(0),
    )
    .map(|exists| exists != 0)
    .map_err(sqlite_io_error)
}

pub fn create_subscription_record(
    state: &Path,
    record: NewSubscriptionRecord<'_>,
) -> Result<i64, SubscriptionMutationError> {
    let _guard = subscription_write_guard()?;
    let mut db = open_state_connection(state)?;
    let conn = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(SubscriptionMutationError::Database)?;
    record.dns.validate(&conn)?;
    if subscription_tag_exists(&conn, record.tag)? {
        return Err(SubscriptionMutationError::TagConflict);
    }
    let result = conn.execute(
        "INSERT INTO subscriptions(updated_at, link, cron_exp, cron_enable, status, info, tag, use_proxy, fetch_dns, node_dns, exclude_keywords) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            record.updated_at,
            record.link,
            record.cron_exp,
            record.cron_enable as i64,
            record.status,
            "",
            record.tag,
            record.use_proxy as i64,
            record.dns.fetch.flatten().map(|v| v.to_string()),
            record.dns.node.flatten().map(|v| v.to_string()),
            record.exclude_keywords.filter(|s| !s.is_empty())
        ],
    );
    match result {
        Ok(_) => {
            let id = conn.last_insert_rowid();
            conn.execute(
                "UPDATE groups SET version=version+1 WHERE subscription_scope='all'",
                [],
            )
            .map_err(SubscriptionMutationError::Database)?;
            conn.commit().map_err(SubscriptionMutationError::Database)?;
            Ok(id)
        }
        Err(error) if SubscriptionTagConflict::matches(&error) => {
            Err(SubscriptionMutationError::TagConflict)
        }
        Err(error) => Err(SubscriptionMutationError::Database(error)),
    }
}

pub fn update_subscription_record(
    state: &Path,
    update: SubscriptionRecordUpdate<'_>,
) -> Result<bool, SubscriptionMutationError> {
    let _guard = subscription_write_guard()?;
    let mut conn = open_state_connection(state)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(SubscriptionMutationError::Database)?;
    update.dns.validate(&tx)?;
    let node_dns = update
        .dns
        .node
        .as_ref()
        .and_then(Option::as_ref)
        .map(|v| v.to_string());
    let node_changed = update.dns.node.is_some()
        && tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id=?1 AND node_dns IS NOT ?2)",
                params![update.id, node_dns],
                |row| row.get::<_, bool>(0),
            )
            .map_err(SubscriptionMutationError::Database)?;
    let updated = match tx.execute(
        "UPDATE subscriptions
         SET link = COALESCE(?1, link),
             tag = CASE WHEN ?2 THEN ?3 ELSE tag END,
             cron_exp = COALESCE(?4, cron_exp),
             cron_enable = COALESCE(?5, cron_enable),
             use_proxy = COALESCE(?6, use_proxy),
             fetch_dns = CASE WHEN ?9 THEN ?10 ELSE fetch_dns END,
             node_dns = CASE WHEN ?11 THEN ?12 ELSE node_dns END,
             exclude_keywords = CASE WHEN ?13 IS NULL THEN exclude_keywords ELSE NULLIF(?13, '') END,
             updated_at = ?7
         WHERE id = ?8",
        params![
            update.link,
            update.tag_present,
            update.tag,
            update.cron_exp,
            update.cron_enable.map(i64::from),
            update.use_proxy.map(i64::from),
            update.updated_at,
            update.id,
            update.dns.fetch.is_some(),
            update.dns.fetch.flatten().map(|v| v.to_string()),
            update.dns.node.is_some(),
            node_dns,
            update.exclude_keywords
        ],
    ) {
        Ok(updated) => updated,
        Err(error) if SubscriptionTagConflict::matches(&error) => {
            return Err(SubscriptionMutationError::TagConflict);
        }
        Err(error) => return Err(SubscriptionMutationError::Database(error)),
    };
    if node_changed {
        tx.execute("DELETE FROM node_latency_results WHERE node_id IN (SELECT id FROM nodes WHERE subscription_id=?1)",params![update.id]).map_err(SubscriptionMutationError::Database)?;
        bump_runtime_external_input_version_with_connection(&tx)?;
    }
    tx.commit().map_err(SubscriptionMutationError::Database)?;
    Ok(updated != 0)
}

pub fn delete_subscription(state: &Path, id: i64) -> io::Result<usize> {
    delete_subscriptions_by_ids(state, &[id])
}

pub fn delete_subscriptions_by_ids(state: &Path, ids: &[i64]) -> io::Result<usize> {
    delete_inner(state, ids, None, true).map(|out| out.removed)
}

pub struct Deletion {
    pub removed: usize,
    pub warning: Option<serde_json::Value>,
    pub runtime_changed: bool,
}

pub fn delete_checked(
    state: &Path,
    ids: &[i64],
    confirmation: Option<&str>,
) -> io::Result<Deletion> {
    delete_inner(state, ids, confirmation, false)
}
fn delete_inner(
    state: &Path,
    ids: &[i64],
    confirmation: Option<&str>,
    unattended: bool,
) -> io::Result<Deletion> {
    let ids = ids.iter().copied().collect::<BTreeSet<_>>();
    if ids.is_empty() {
        return Ok(Deletion {
            removed: 0,
            warning: None,
            runtime_changed: false,
        });
    }

    let _guard = subscription_write_guard()?;
    let mut conn = open_state_connection(state)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_io_error)?;
    let affected_groups = affected_group_ids(&tx, &ids)?;
    let before = group_impacts(&tx, &affected_groups)?;
    let mut dirty = affected_groups.clone();
    for sid in &ids {
        let mut query=tx.prepare_cached("SELECT group_id FROM group_subscription_exclusions WHERE subscription_id=?1 UNION SELECT group_id FROM group_subscriptions WHERE subscription_id=?1").map_err(sqlite_io_error)?;
        for row in query
            .query_map([sid], |r| r.get::<_, i64>(0))
            .map_err(sqlite_io_error)?
        {
            dirty.insert(row.map_err(sqlite_io_error)?);
        }
    }
    let revision = storage::current_runtime_external_input_version(&tx)?;
    let mut runtime_changed = false;
    let mut removed = 0_usize;
    for &id in &ids {
        tx.execute(
            "DELETE FROM group_subscription_exclusions WHERE subscription_id=?1",
            [id],
        )
        .map_err(sqlite_io_error)?;
        tx.execute(
            "DELETE FROM group_nodes
             WHERE node_id IN (SELECT id FROM nodes WHERE subscription_id = ?1)",
            params![id],
        )
        .map_err(sqlite_io_error)?;
        tx.execute(
            "DELETE FROM node_latency_results
             WHERE node_id IN (SELECT id FROM nodes WHERE subscription_id = ?1)",
            params![id],
        )
        .map_err(sqlite_io_error)?;
        tx.execute(
            "DELETE FROM group_subscriptions WHERE subscription_id = ?1",
            params![id],
        )
        .map_err(sqlite_io_error)?;
        tx.execute("DELETE FROM nodes WHERE subscription_id = ?1", params![id])
            .map_err(sqlite_io_error)?;
        removed = removed.saturating_add(
            tx.execute("DELETE FROM subscriptions WHERE id = ?1", params![id])
                .map_err(sqlite_io_error)?,
        );
    }
    if removed != 0 {
        let after = group_impacts(&tx, &affected_groups)?;
        let mut blocked = Vec::new();
        for (gid, (name, old, version, used, fixed)) in &before {
            let count = after.get(gid).map(|v| v.1).unwrap_or_default();
            if count != *old && *used {
                runtime_changed = true;
            }
            if (*used || *fixed) && *old > 0 && count == 0 {
                blocked.push(serde_json::json!({"id":gid,"name":name,"version":version,"fixed":fixed,"referenced":used}));
            }
        }
        if !blocked.is_empty() {
            use sha2::{Digest, Sha256};
            let key = format!(
                "{:x}",
                Sha256::digest(
                    serde_json::json!([ids, revision, blocked])
                        .to_string()
                        .as_bytes()
                )
            );
            if !unattended && confirmation != Some(&key) {
                return Ok(Deletion {
                    removed: 0,
                    runtime_changed: false,
                    warning: Some(
                        serde_json::json!({"code":"empty_groups","groups":blocked,"confirmation":key,"error":"Removing these subscriptions leaves groups empty"}),
                    ),
                });
            }
        }
        for group_id in dirty {
            tx.execute(
                "UPDATE groups SET version = version + 1 WHERE id = ?1",
                params![group_id],
            )
            .map_err(sqlite_io_error)?;
        }
        bump_runtime_external_input_version_with_connection(&tx)?;
    }
    tx.commit().map_err(sqlite_io_error)?;
    if removed != 0 {
        notify_subscription_scheduler();
    }
    Ok(Deletion {
        removed,
        warning: None,
        runtime_changed,
    })
}

type Impacts = std::collections::BTreeMap<i64, (String, i64, i64, bool, bool)>;
fn group_impacts(conn: &Connection, ids: &BTreeSet<i64>) -> io::Result<Impacts> {
    let mut out = Impacts::new();
    if ids.is_empty() {
        return Ok(out);
    }
    let summary =
        crate::group_summary_batch::summarize_groups(conn, &Default::default(), Some(ids))?;
    for g in summary["items"].as_array().into_iter().flatten() {
        if let Some(gid) = g["id"].as_i64().filter(|id| ids.contains(id)) {
            let used = g["referenced"] == true || storage::running_group_references_id(conn, gid)?;
            out.insert(
                gid,
                (
                    g["name"].as_str().unwrap_or_default().to_owned(),
                    g["materializedCandidateCount"].as_i64().unwrap_or_default(),
                    g["version"].as_i64().unwrap_or_default(),
                    used,
                    g["policy"] == "fixed",
                ),
            );
        }
    }
    Ok(out)
}

fn affected_group_ids(conn: &Connection, ids: &BTreeSet<i64>) -> io::Result<BTreeSet<i64>> {
    let mut groups = BTreeSet::new();
    for id in ids {
        let mut statement = conn
            .prepare_cached(
                "SELECT group_id FROM effective_group_sources WHERE subscription_id = ?1
                 UNION
                 SELECT group_id FROM group_nodes
                 WHERE node_id IN (SELECT id FROM nodes WHERE subscription_id = ?1)",
            )
            .map_err(sqlite_io_error)?;
        let rows = statement
            .query_map(params![id], |row| row.get::<_, i64>(0))
            .map_err(sqlite_io_error)?;
        for row in rows {
            groups.insert(row.map_err(sqlite_io_error)?);
        }
    }
    Ok(groups)
}
