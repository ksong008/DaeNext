use std::collections::{BTreeMap, BTreeSet};
use std::io;

use dae_product_core::{RuntimeNodeTag, decode_product_label};
use dae_product_persistence::group_rows::{
    compile_subscription_name_filter, load_group_rows, subscription_node_row_value,
};
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{referenced_group_names_from_routing, render_routing_section};

#[derive(Debug)]
pub struct ActiveRuntimeResources {
    pub groups: Value,
    pub nodes: Value,
    pub group_ids: Vec<i64>,
    pub group_version_sum: i64,
}

fn referenced_groups(routing_raw: &str) -> io::Result<BTreeSet<String>> {
    let routing_text =
        render_routing_section((!routing_raw.trim().is_empty()).then_some(routing_raw));
    let referenced_groups =
        referenced_group_names_from_routing(&routing_text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "selected routing could not be parsed while resolving runtime groups",
            )
        })?;
    Ok(referenced_groups)
}

pub fn load_active_runtime_resources(
    conn: &Connection,
    routing_raw: &str,
) -> io::Result<ActiveRuntimeResources> {
    let names = referenced_groups(routing_raw)?;
    let rows = load_group_rows(conn, Some(&names), subscription_node_row_value)?;
    let group_ids = rows.groups.iter().map(|group| group.id).collect();
    let group_version_sum = rows
        .groups
        .iter()
        .map(|group| group.version)
        .fold(0_i64, i64::saturating_add);
    let mut active_nodes = BTreeMap::new();
    let mut groups = json!({});
    groups["items"] = Value::Array(rows.into_group_values(|node| {
        if let Some(id) = node["id"].as_i64() {
            active_nodes.entry(id).or_insert_with(|| node.clone());
        }
    })?);
    let mut nodes = json!({"totalCount":active_nodes.len(), "nextAfterId":null});
    nodes["items"] = Value::Array(active_nodes.into_values().collect());
    Ok(ActiveRuntimeResources {
        groups,
        nodes,
        group_ids,
        group_version_sum,
    })
}

// The field order matches the sorted keys of the original JSON fingerprint.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeGroup {
    pub name: String,
    pub node_tags: Vec<String>,
    pub policy: String,
    #[serde(skip)]
    pub fixed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeNode {
    pub link: String,
    pub runtime_tag: String,
}

pub(crate) struct RuntimeResources {
    pub groups: Vec<RuntimeGroup>,
    pub nodes: Vec<RuntimeNode>,
    pub group_ids: Vec<i64>,
    pub group_version_sum: i64,
}

struct NodeRow {
    id: i64,
    link: String,
    name: String,
}

pub(crate) fn runtime_resources(
    conn: &Connection,
    routing_raw: &str,
) -> io::Result<RuntimeResources> {
    let names = referenced_groups(routing_raw)?;
    let mut rows = load_group_rows(conn, Some(&names), |row| {
        Ok(NodeRow {
            id: row.get(0)?,
            link: row.get(1)?,
            name: decode_product_label(&row.get::<_, String>(2)?),
        })
    })?;
    let mut active = BTreeMap::new();
    let mut groups = Vec::with_capacity(rows.groups.len());
    let mut group_ids = Vec::with_capacity(rows.groups.len());
    let mut group_version_sum = 0_i64;
    for group in rows.groups {
        group_ids.push(group.id);
        group_version_sum = group_version_sum.saturating_add(group.version);
        let mut ids = Vec::new();
        let mut add = |node: &mut NodeRow| {
            active.entry(node.id).or_insert_with(|| RuntimeNode {
                link: std::mem::take(&mut node.link),
                runtime_tag: RuntimeNodeTag::from_node_id(node.id).into_string(),
            });
            ids.push(node.id);
        };
        for node in rows.direct_nodes.get_mut(&group.id).into_iter().flatten() {
            add(node);
        }
        for binding in rows.bindings.get(&group.id).into_iter().flatten() {
            let filter = compile_subscription_name_filter(binding.name_filter_regex.as_deref())?;
            for node in rows
                .subscription_nodes
                .get_mut(&binding.subscription_id)
                .into_iter()
                .flatten()
            {
                if filter
                    .as_ref()
                    .is_none_or(|filter| filter.is_match(&node.name))
                {
                    add(node);
                }
            }
        }
        // Database tags are derived solely from the node id.
        let node_tags = crate::rendering::ordered_unique(ids)
            .into_iter()
            .map(|id| active[&id].runtime_tag.clone())
            .collect();
        let params = rows.policy_params.remove(&group.id).unwrap_or_default();
        groups.push(RuntimeGroup {
            name: group.name,
            node_tags,
            fixed: group.policy.trim() == "fixed",
            policy: crate::rendering::policy_text(&group.policy, &params),
        });
    }
    Ok(RuntimeResources {
        groups,
        nodes: active.into_values().collect(),
        group_ids,
        group_version_sum,
    })
}

#[cfg(test)]
#[path = "../tests/unit/active_resources.rs"]
mod tests;
