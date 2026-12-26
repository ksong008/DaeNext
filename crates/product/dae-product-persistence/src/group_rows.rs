//! Ordered group reads through the caller's connection, including uncommitted imports.
use std::collections::{BTreeSet, HashMap};
use std::io;

use dae_product_core::{RuntimeNodeTag, decode_product_label};
use regex::Regex;
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::sqlite_io_error;

pub struct GroupRows<N> {
    pub groups: Vec<GroupRow>,
    pub policy_params: HashMap<i64, Vec<Value>>,
    pub direct_nodes: HashMap<i64, Vec<N>>,
    pub bindings: HashMap<i64, Vec<SubscriptionBinding>>,
    pub subscription_nodes: HashMap<i64, Vec<N>>,
}

#[derive(Debug)]
pub struct GroupRow {
    pub id: i64,
    pub name: String,
    pub policy: String,
    pub version: i64,
}

#[derive(Debug)]
pub struct SubscriptionBinding {
    pub subscription_id: i64,
    updated_at: String,
    link: String,
    status: String,
    info: String,
    tag: Option<String>,
    pub name_filter_regex: Option<String>,
}

/// None selects every group. Some(empty) selects none.
pub fn load_group_rows<N>(
    conn: &Connection,
    names: Option<&BTreeSet<String>>,
    mut read_node: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<N>,
) -> io::Result<GroupRows<N>> {
    let groups = load_groups(conn, names)?;
    let group_ids = groups.iter().map(|group| group.id).collect::<Vec<_>>();
    let policy_params = read_batches(&group_ids, |ids| load_policy_params(conn, ids))?;
    let direct_nodes = read_batches(&group_ids, |ids| {
        load_direct_nodes(conn, ids, &mut read_node)
    })?;
    let bindings = read_batches(&group_ids, |ids| load_subscription_bindings(conn, ids))?;
    let mut subscription_ids = bindings
        .values()
        .flatten()
        .map(|binding| binding.subscription_id)
        .collect::<Vec<_>>();
    subscription_ids.sort_unstable();
    subscription_ids.dedup();
    let subscription_nodes = read_batches(&subscription_ids, |ids| {
        load_subscription_nodes(conn, ids, &mut read_node)
    })?;
    Ok(GroupRows {
        groups,
        policy_params,
        direct_nodes,
        bindings,
        subscription_nodes,
    })
}

// Split only at a key boundary. Each child list is returned in SQL order.
fn read_batches<T>(
    ids: &[i64],
    mut read: impl FnMut(&[i64]) -> io::Result<HashMap<i64, Vec<T>>>,
) -> io::Result<HashMap<i64, Vec<T>>> {
    let mut chunks = ids.chunks(4096);
    let Some(first) = chunks.next() else {
        return Ok(HashMap::new());
    };
    let mut result = read(first)?;
    for chunk in chunks {
        result.extend(read(chunk)?);
    }
    Ok(result)
}

impl GroupRows<Value> {
    pub fn into_group_values(mut self, mut visit: impl FnMut(&Value)) -> io::Result<Vec<Value>> {
        let mut items = Vec::with_capacity(self.groups.len());
        for group in self.groups {
            let direct = self.direct_nodes.remove(&group.id).unwrap_or_default();
            for node in &direct {
                visit(node);
            }
            let mut subscriptions = Vec::new();
            for binding in self.bindings.remove(&group.id).unwrap_or_default() {
                let filter =
                    compile_subscription_name_filter(binding.name_filter_regex.as_deref())?;
                let matched = self
                    .subscription_nodes
                    .get(&binding.subscription_id)
                    .into_iter()
                    .flatten()
                    .filter(|node| subscription_node_matches_name_filter(node, filter.as_ref()))
                    .inspect(|node| visit(node))
                    .cloned()
                    .collect();
                subscriptions.push(binding.into_value(matched));
            }
            let mut item = json!({
                "id": group.id, "name": group.name, "policy": group.policy, "version": group.version,
            });
            item["policyParams"] =
                Value::Array(self.policy_params.remove(&group.id).unwrap_or_default());
            item["nodes"] = Value::Array(direct);
            item["subscriptions"] = Value::Array(subscriptions);
            items.push(item);
        }
        Ok(items)
    }
}

impl SubscriptionBinding {
    fn into_value(self, matched: Vec<Value>) -> Value {
        let mut value = json!({
            "subscriptionId": self.subscription_id,
            "nameFilterRegex": self.name_filter_regex,
            "matchedCount": matched.len(),
            "updatedAt": self.updated_at,
            "status": self.status,
            "info": self.info,
            "link": self.link,
            "tag": self.tag,
        });
        value["matchedNodes"] = Value::Array(matched);
        value
    }
}

fn load_groups(conn: &Connection, names: Option<&BTreeSet<String>>) -> io::Result<Vec<GroupRow>> {
    let sql = match names {
        Some(names) if names.is_empty() => return Ok(Vec::new()),
        Some(names) => format!(
            "SELECT id, name, policy, version FROM groups WHERE name IN ({}) ORDER BY id",
            sql_placeholders(names.len())
        ),
        None => "SELECT id, name, policy, version FROM groups ORDER BY id".to_owned(),
    };
    let mut statement = conn.prepare(&sql).map_err(sqlite_io_error)?;
    let rows = statement
        .query_map(
            rusqlite::params_from_iter(names.into_iter().flatten()),
            |row| {
                Ok(GroupRow {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    policy: row.get(2)?,
                    version: row.get(3)?,
                })
            },
        )
        .map_err(sqlite_io_error)?;
    collect_rows(rows)
}

fn load_policy_params(
    conn: &Connection,
    group_ids: &[i64],
) -> io::Result<HashMap<i64, Vec<Value>>> {
    let sql = format!(
        "SELECT group_id, key, value FROM group_policy_params WHERE group_id IN ({}) ORDER BY group_id, id",
        sql_placeholders(group_ids.len())
    );
    let mut statement = conn.prepare(&sql).map_err(sqlite_io_error)?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(group_ids), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                json!({
                    "key": row.get::<_, String>(1)?,
                    "val": row.get::<_, String>(2)?,
                }),
            ))
        })
        .map_err(sqlite_io_error)?;
    collect_grouped_rows(rows)
}

fn load_direct_nodes<N>(
    conn: &Connection,
    group_ids: &[i64],
    mut read_node: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<N>,
) -> io::Result<HashMap<i64, Vec<N>>> {
    let sql = format!(
        "SELECT n.id, n.link, n.name, n.address, n.protocol, n.tag, n.subscription_id, gn.group_id
         FROM group_nodes gn
         JOIN nodes n ON n.id = gn.node_id
         WHERE gn.group_id IN ({})
         ORDER BY gn.group_id, n.id",
        sql_placeholders(group_ids.len())
    );
    let mut statement = conn.prepare(&sql).map_err(sqlite_io_error)?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(group_ids), |row| {
            Ok((row.get::<_, i64>(7)?, read_node(row)?))
        })
        .map_err(sqlite_io_error)?;
    collect_grouped_rows(rows)
}

fn load_subscription_bindings(
    conn: &Connection,
    group_ids: &[i64],
) -> io::Result<HashMap<i64, Vec<SubscriptionBinding>>> {
    let sql = format!(
        "SELECT gs.group_id, s.id, s.updated_at, s.link, s.status, s.info, s.tag,
                gs.name_filter_regex
         FROM group_subscriptions gs
         JOIN subscriptions s ON s.id = gs.subscription_id
         WHERE gs.group_id IN ({})
         ORDER BY gs.group_id, s.id",
        sql_placeholders(group_ids.len())
    );
    let mut statement = conn.prepare(&sql).map_err(sqlite_io_error)?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(group_ids), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                SubscriptionBinding {
                    subscription_id: row.get(1)?,
                    updated_at: row.get(2)?,
                    link: row.get(3)?,
                    status: row.get(4)?,
                    info: row.get(5)?,
                    tag: row.get(6)?,
                    name_filter_regex: row.get(7)?,
                },
            ))
        })
        .map_err(sqlite_io_error)?;
    collect_grouped_rows(rows)
}

fn load_subscription_nodes<N>(
    conn: &Connection,
    subscription_ids: &[i64],
    mut read_node: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<N>,
) -> io::Result<HashMap<i64, Vec<N>>> {
    let sql = format!(
        "SELECT id, link, name, address, protocol, tag, subscription_id
         FROM nodes
         WHERE subscription_id IN ({})
         ORDER BY subscription_id, id",
        sql_placeholders(subscription_ids.len())
    );
    let mut statement = conn.prepare(&sql).map_err(sqlite_io_error)?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(subscription_ids.iter()), |row| {
            Ok((row.get::<_, i64>(6)?, read_node(row)?))
        })
        .map_err(sqlite_io_error)?;
    collect_grouped_rows(rows)
}

fn sql_placeholders(len: usize) -> String {
    std::iter::repeat_n("?", len).collect::<Vec<_>>().join(",")
}

fn collect_rows<T>(rows: impl Iterator<Item = rusqlite::Result<T>>) -> io::Result<Vec<T>> {
    let mut values = Vec::new();
    for row in rows {
        values.push(row.map_err(sqlite_io_error)?);
    }
    Ok(values)
}

fn collect_grouped_rows<T>(
    rows: impl Iterator<Item = rusqlite::Result<(i64, T)>>,
) -> io::Result<HashMap<i64, Vec<T>>> {
    let mut values = HashMap::<i64, Vec<T>>::new();
    for row in rows {
        let (key, value) = row.map_err(sqlite_io_error)?;
        values.entry(key).or_default().push(value);
    }
    Ok(values)
}

pub fn subscription_node_row_value(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id = row.get::<_, i64>(0)?;
    let subscription_id: Option<i64> = row.get(6)?;
    let name = row.get::<_, String>(2)?;
    let tag = row.get::<_, Option<String>>(5)?;
    let runtime_tag = RuntimeNodeTag::from_node_id(id).into_string();
    Ok(json!({
        "id": id,
        "link": row.get::<_, String>(1)?,
        "name": decode_product_label(&name),
        "address": row.get::<_, String>(3)?,
        "protocol": row.get::<_, String>(4)?,
        "transport": Value::Null,
        "tag": tag.as_deref().map(decode_product_label),
        "runtimeTag": runtime_tag,
        "subscriptionId": subscription_id,
        "subscriptionID": subscription_id.map(|value| value.to_string()),
    }))
}

pub fn compile_subscription_name_filter(
    name_filter_regex: Option<&str>,
) -> io::Result<Option<Regex>> {
    let Some(raw) = name_filter_regex
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    Regex::new(raw)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

pub fn subscription_node_matches_name_filter(node: &Value, filter: Option<&Regex>) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    node.get("name")
        .and_then(Value::as_str)
        .map(|name| filter.is_match(name))
        .unwrap_or(false)
}
