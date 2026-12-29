use std::collections::{HashMap, HashSet};
use std::io;

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use storage::sqlite_io_error;

use crate::{ParsedNodeLink, PreparedSubscriptionNode, StableNodeKey};

pub struct SubscriptionNodeSyncResult {
    pub runtime_input_changed: bool,
    pub items: Vec<Value>,
    pub(crate) fixed_updates: Vec<crate::FixedNodeUpdate>,
}

pub fn replace_prepared_subscription_nodes(
    conn: &Connection,
    subscription_id: i64,
    candidates: &[PreparedSubscriptionNode],
) -> io::Result<SubscriptionNodeSyncResult> {
    sync_candidates(conn, subscription_id, candidates.iter())
}

pub(super) fn sync_candidates<'a>(
    conn: &Connection,
    subscription_id: i64,
    candidates: impl Iterator<Item = &'a PreparedSubscriptionNode> + Clone,
) -> io::Result<SubscriptionNodeSyncResult> {
    let existing_nodes = existing_subscription_nodes(conn, subscription_id)?;
    let mut existing_name_counts = HashMap::<String, usize>::new();
    let mut existing_by_name = HashMap::<String, ExistingSubscriptionNode>::new();
    let mut existing_key_counts = HashMap::<StableNodeKey, usize>::new();
    let mut existing_by_key = HashMap::<StableNodeKey, ExistingSubscriptionNode>::new();
    for node in &existing_nodes {
        *existing_name_counts
            .entry(node.display_name.clone())
            .or_default() += 1;
        existing_by_name.insert(node.display_name.clone(), node.clone());
        *existing_key_counts
            .entry(node.stable_key.clone())
            .or_default() += 1;
        existing_by_key.insert(node.stable_key.clone(), node.clone());
    }
    let mut incoming_name_counts = HashMap::<String, usize>::new();
    let mut incoming_key_counts = HashMap::<StableNodeKey, usize>::new();
    for candidate in candidates.clone() {
        let parsed = &candidate.parsed;
        *incoming_name_counts
            .entry(parsed.display_name.clone())
            .or_default() += 1;
        *incoming_key_counts
            .entry(parsed.stable_key.clone())
            .or_default() += 1;
    }

    let mut reusable_by_name = HashMap::<String, ExistingSubscriptionNode>::new();
    for (name, incoming_count) in &incoming_name_counts {
        if *incoming_count != 1 {
            continue;
        }
        if existing_name_counts.get(name).copied().unwrap_or(0) == 1
            && let Some(node) = existing_by_name.get(name)
        {
            reusable_by_name.insert(name.clone(), node.clone());
        }
    }
    let mut reusable_by_key = HashMap::<StableNodeKey, ExistingSubscriptionNode>::new();
    for (stable_key, incoming_count) in &incoming_key_counts {
        if *incoming_count != 1 {
            continue;
        }
        if existing_key_counts.get(stable_key).copied().unwrap_or(0) == 1
            && let Some(node) = existing_by_key.get(stable_key)
        {
            reusable_by_key.insert(stable_key.clone(), node.clone());
        }
    }
    // Reserve every unique stable match before considering names. An unrelated
    // candidate can take a renamed endpoint's old label earlier in this feed.
    let mut reusable_ids = reusable_by_key
        .values()
        .map(|node| node.id)
        .collect::<HashSet<_>>();
    for candidate in candidates.clone() {
        let parsed = &candidate.parsed;
        if reusable_by_key.contains_key(&parsed.stable_key)
            || reusable_by_name
                .get(&parsed.display_name)
                .is_some_and(|node| reusable_by_key.contains_key(&node.stable_key))
        {
            reusable_by_name.remove(&parsed.display_name);
        }
    }
    reusable_ids.extend(reusable_by_name.values().map(|node| node.id));
    let mut live_links = existing_nodes
        .iter()
        .map(|node| node.link.clone())
        .collect::<HashSet<_>>();
    let mut runtime_input_changed = false;
    let mut affected = std::collections::BTreeSet::new();

    for node in existing_nodes
        .iter()
        .filter(|node| !reusable_ids.contains(&node.id))
    {
        collect_direct(conn, node.id, &mut affected)?;
        // An unmatched old row may have multiple candidates. Keep this
        // distinction even after the node and its direct bindings disappear.
        let incoming = incoming_name_counts
            .get(&node.display_name)
            .copied()
            .unwrap_or(0);
        let ambiguous = incoming > 1
            || (incoming == 1
                && existing_name_counts
                    .get(&node.display_name)
                    .is_some_and(|n| *n > 1))
            || incoming_key_counts
                .get(&node.stable_key)
                .is_some_and(|n| *n > 1);
        if ambiguous {
            crate::verify_pin_change(
                conn,
                node.id,
                &node.link,
                &node.protocol,
                &node.address,
                true,
            )?;
        }
        conn.prepare_cached("DELETE FROM group_nodes WHERE node_id = ?1")
            .map_err(sqlite_io_error)?
            .execute(params![node.id])
            .map_err(sqlite_io_error)?;
        conn.prepare_cached("DELETE FROM node_latency_results WHERE node_id = ?1")
            .map_err(sqlite_io_error)?
            .execute(params![node.id])
            .map_err(sqlite_io_error)?;
        conn.prepare_cached("DELETE FROM nodes WHERE id = ?1")
            .map_err(sqlite_io_error)?
            .execute(params![node.id])
            .map_err(sqlite_io_error)?;
        live_links.remove(&node.link);
        runtime_input_changed = true;
    }

    let mut out = Vec::new();
    let mut fixed_updates = Vec::new();
    let mut reused_nodes = HashSet::<i64>::new();
    for candidate in candidates.clone() {
        let link = &candidate.stored_link;
        let parsed = &candidate.parsed;
        if let Some(preserved) = reusable_by_key
            .get(&parsed.stable_key)
            .or_else(|| reusable_by_name.get(&parsed.display_name))
            && reused_nodes.insert(preserved.id)
        {
            let ambiguous = incoming_key_counts.get(&parsed.stable_key) != Some(&1)
                || existing_key_counts
                    .get(&parsed.stable_key)
                    .is_some_and(|n| *n > 1);
            if !subscription_node_changed(preserved, link, parsed) {
                if ambiguous && conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM group_nodes gn JOIN groups g ON gn.group_id=g.id
                     WHERE gn.node_id=?1 AND g.policy='fixed')",
                    [preserved.id], |row| row.get::<_,bool>(0),
                ).map_err(sqlite_io_error)? {
                    collect_direct(conn, preserved.id, &mut affected)?;
                    crate::verify_pin_change(
                        conn,
                        preserved.id,
                        link,
                        &parsed.protocol,
                        &parsed.address,
                        true,
                    )?;
                    runtime_input_changed = true;
                }
                out.push(json!({
                    "link": link,
                    "error": Value::Null,
                    "node": {"id": preserved.id}
                }));
                continue;
            }
            conn.execute_batch("SAVEPOINT update_preserved_node")
                .map_err(sqlite_io_error)?;
            collect_direct(conn, preserved.id, &mut affected)?;
            let matched = if ambiguous {
                crate::fixed_pin::PinMatch::Ambiguous
            } else if reusable_by_key.contains_key(&parsed.stable_key) {
                crate::fixed_pin::PinMatch::Identity
            } else {
                // This row came from reusable_by_name, unique in both snapshots.
                crate::fixed_pin::PinMatch::UniqueName {
                    source: subscription_id,
                    name: &parsed.display_name,
                }
            };
            let updates = crate::fixed_pin::reconcile_pins(
                conn,
                preserved.id,
                link,
                &parsed.protocol,
                &parsed.address,
                matched,
            )?;
            match conn.prepare_cached(
                "UPDATE nodes
                         SET link = ?1,
                             name = ?2,
                             address = ?3,
                             protocol = ?4,
                             tag = NULL,
                             subscription_id = ?5
                         WHERE id = ?6",
            ) {
                Ok(mut statement) => match statement.execute(params![
                    link,
                    parsed.display_name,
                    parsed.address,
                    parsed.protocol,
                    subscription_id,
                    preserved.id
                ]) {
                    Ok(_) => {
                        if subscription_node_probe_target_changed(preserved, parsed) {
                            conn.prepare_cached(
                                "DELETE FROM node_latency_results WHERE node_id = ?1",
                            )
                            .map_err(sqlite_io_error)?
                            .execute(params![preserved.id])
                            .map_err(sqlite_io_error)?;
                        }
                        conn.execute_batch("RELEASE update_preserved_node")
                            .map_err(sqlite_io_error)?;
                        fixed_updates.extend(updates);
                        live_links.remove(&preserved.link);
                        live_links.insert(link.clone());
                        runtime_input_changed = true;
                        out.push(json!({
                            "link": link,
                            "error": Value::Null,
                            "node": {"id": preserved.id}
                        }));
                        continue;
                    }
                    Err(err) => {
                        conn.execute_batch(
                            "ROLLBACK TO update_preserved_node; RELEASE update_preserved_node",
                        )
                        .map_err(sqlite_io_error)?;
                        out.push(json!({
                            "link": link,
                            "error": err.to_string(),
                            "node": Value::Null
                        }));
                        continue;
                    }
                },
                Err(err) => {
                    conn.execute_batch(
                        "ROLLBACK TO update_preserved_node; RELEASE update_preserved_node",
                    )
                    .map_err(sqlite_io_error)?;
                    out.push(json!({
                        "link": link,
                        "error": err.to_string(),
                        "node": Value::Null
                    }));
                    continue;
                }
            }
        }

        if live_links.contains(link) {
            out.push(json!({
                "link": link,
                "error": "node duplicated",
                "node": Value::Null
            }));
            continue;
        }
        match conn.prepare_cached(
            "INSERT INTO nodes(link, name, address, protocol, tag, subscription_id) VALUES(?1, ?2, ?3, ?4, NULL, ?5)",
        ) {
            Ok(mut statement) => match statement.execute(params![
                link,
                parsed.display_name,
                parsed.address,
                parsed.protocol,
                subscription_id
            ]) {
            Ok(_) => {
                let id = conn.last_insert_rowid();
                live_links.insert(link.clone());
                runtime_input_changed = true;
                out.push(json!({
                    "link": link,
                    "error": Value::Null,
                    "node": {"id": id}
                }));
            }
            Err(err) => out.push(json!({
                "link": link,
                "error": err.to_string(),
                "node": Value::Null
            })),
        },
            Err(err) => out.push(json!({
                "link": link,
                "error": err.to_string(),
                "node": Value::Null
            })),
        }
    }
    if runtime_input_changed {
        for gid in affected {
            conn.execute(
                "UPDATE groups SET version=version+1 WHERE id=?1 AND NOT EXISTS
                 (SELECT 1 FROM effective_group_sources WHERE group_id=?1 AND subscription_id=?2)",
                params![gid, subscription_id],
            )
            .map_err(sqlite_io_error)?;
        }
        bump_group_versions_for_subscription(conn, subscription_id)?;
    }
    Ok(SubscriptionNodeSyncResult {
        runtime_input_changed,
        items: out,
        fixed_updates,
    })
}

#[derive(Clone)]
pub struct ExistingSubscriptionNode {
    pub id: i64,
    pub link: String,
    pub display_name: String,
    pub address: String,
    pub protocol: String,
    pub stable_key: StableNodeKey,
}

pub fn subscription_node_changed(
    current: &ExistingSubscriptionNode,
    next_link: &str,
    next: &ParsedNodeLink,
) -> bool {
    current.link != next_link
        || current.display_name != next.display_name
        || current.address != next.address
        || current.protocol != next.protocol
}

pub fn subscription_node_probe_target_changed(
    current: &ExistingSubscriptionNode,
    next: &ParsedNodeLink,
) -> bool {
    current.address != next.address
        || current.protocol != next.protocol
        || current.stable_key != next.stable_key
}

pub fn existing_subscription_nodes(
    conn: &Connection,
    subscription_id: i64,
) -> io::Result<Vec<ExistingSubscriptionNode>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, link, name, address, protocol
             FROM nodes
             WHERE subscription_id = ?1
             ORDER BY id",
        )
        .map_err(sqlite_io_error)?;
    let rows = stmt
        .query_map(params![subscription_id], |row| {
            let link = row.get::<_, String>(1)?;
            let stable_key = StableNodeKey::from_link(&link);
            Ok(ExistingSubscriptionNode {
                id: row.get(0)?,
                link,
                display_name: row.get(2)?,
                address: row.get(3)?,
                protocol: row.get(4)?,
                stable_key,
            })
        })
        .map_err(sqlite_io_error)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sqlite_io_error)?);
    }
    Ok(out)
}

fn collect_direct(
    conn: &Connection,
    nid: i64,
    ids: &mut std::collections::BTreeSet<i64>,
) -> io::Result<()> {
    let mut stmt = conn
        .prepare_cached("SELECT group_id FROM group_nodes WHERE node_id=?1")
        .map_err(sqlite_io_error)?;
    for v in stmt
        .query_map([nid], |r| r.get::<_, i64>(0))
        .map_err(sqlite_io_error)?
    {
        ids.insert(v.map_err(sqlite_io_error)?);
    }
    Ok(())
}

/// Collect memberships before node edits/removals can drop a direct binding.
/// The union also covers groups which select the node's entire subscription.
pub fn bump_group_versions_for_nodes(
    conn: &Connection,
    ids: &std::collections::BTreeSet<i64>,
) -> io::Result<()> {
    conn.execute(
        "WITH changed AS (SELECT value FROM json_each(?1))
         UPDATE groups SET version = version + 1 WHERE id IN (
             SELECT group_id FROM group_nodes WHERE node_id IN changed
             UNION
             SELECT group_id FROM effective_group_sources WHERE subscription_id IN
                 (SELECT subscription_id FROM nodes WHERE id IN changed)
         )",
        [json!(ids).to_string()],
    )
    .map_err(sqlite_io_error)?;
    Ok(())
}

pub fn bump_group_versions_for_subscription(
    conn: &Connection,
    subscription_id: i64,
) -> io::Result<()> {
    conn.execute(
        "UPDATE groups
         SET version = version + 1
         WHERE id IN (
             SELECT group_id FROM effective_group_sources WHERE subscription_id = ?1
         )",
        params![subscription_id],
    )
    .map_err(sqlite_io_error)?;
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/refresh_node_sync.rs"]
mod tests;
