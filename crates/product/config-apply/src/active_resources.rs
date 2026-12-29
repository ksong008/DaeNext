use std::collections::{BTreeMap, BTreeSet};
use std::io;

use rusqlite::Connection;
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use service_base::{RuntimeNodeTag, decode_product_label};
use storage::group_rows::{load_group_rows, subscription_node_row_value};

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

pub(crate) struct RuntimeGroup {
    pub name: String,
    node_indices: Vec<usize>,
    pub policy: String,
    pub fixed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeNode {
    pub link: String,
    pub runtime_tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_dns: Option<String>,
}

pub(crate) struct RuntimeResources {
    pub groups: Vec<RuntimeGroup>,
    pub nodes: Vec<RuntimeNode>,
    pub group_ids: Vec<i64>,
    pub group_version_sum: i64,
}

// Match the field order and names of the original sorted JSON object.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupFingerprint<'a> {
    name: &'a str,
    node_tags: NodeTags<'a>,
    policy: &'a str,
}

pub(crate) struct NodeTags<'a> {
    indices: &'a [usize],
    nodes: &'a [RuntimeNode],
}

impl NodeTags<'_> {
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.indices
            .iter()
            .map(|&i| self.nodes[i].runtime_tag.as_str())
    }
}

impl Serialize for NodeTags<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

pub(crate) struct GroupFingerprints<'a>(pub &'a RuntimeResources);

impl Serialize for GroupFingerprints<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.groups.iter().map(|group| GroupFingerprint {
            name: &group.name,
            node_tags: self.0.node_tags(group),
            policy: &group.policy,
        }))
    }
}

impl RuntimeResources {
    pub fn node_tags<'a>(&'a self, group: &'a RuntimeGroup) -> NodeTags<'a> {
        NodeTags {
            indices: &group.node_indices,
            nodes: &self.nodes,
        }
    }
}

struct NodeRow {
    node_dns: Option<service_base::DedicatedDns>,
    link: String,
    name: String,
    protocol: String,
    active: bool,
}

pub(crate) fn runtime_resources(
    conn: &Connection,
    routing_raw: &str,
    dns_raw: &str,
) -> io::Result<RuntimeResources> {
    let mut names = referenced_groups(routing_raw)?;
    names.extend(service_base::product_dns_egress_groups(dns_raw)?);
    // A direct binding and a subscription can return the same row. Decode
    // its strings once and keep only the row index in both lists.
    let mut resolver_by_subscription = BTreeMap::new();
    // Read-only validation can precede the writable v2 schema upgrade.
    // Old subscriptions have no override. Keep other SQL errors visible.
    let has_node_dns: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('subscriptions') WHERE name='node_dns')",
            [],
            |row| row.get(0),
        )
        .map_err(io::Error::other)?;
    let sql = if has_node_dns {
        "SELECT id,node_dns FROM subscriptions WHERE node_dns IS NOT NULL"
    } else {
        "SELECT id,NULL FROM subscriptions WHERE 0"
    };
    let mut statement = conn.prepare(sql).map_err(io::Error::other)?;
    let overrides = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(io::Error::other)?;
    for row in overrides {
        let (id, addr) = row.map_err(io::Error::other)?;
        resolver_by_subscription.insert(
            id,
            addr.parse::<service_base::DedicatedDns>()
                .map_err(io::Error::other)?,
        );
    }
    let mut by_id = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut rows = load_group_rows(conn, Some(&names), |row| {
        let id: i64 = row.get(0)?;
        Ok(match by_id.entry(id) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                nodes.push(NodeRow {
                    node_dns: row
                        .get::<_, Option<i64>>(6)?
                        .and_then(|id| resolver_by_subscription.get(&id).cloned()),
                    link: row.get(1)?,
                    name: decode_product_label(&row.get::<_, String>(2)?),
                    protocol: row.get(4)?,
                    active: false,
                });
                *entry.insert(nodes.len() - 1)
            }
        })
    })?;
    let mut groups = Vec::with_capacity(rows.groups.len());
    let mut group_ids = Vec::with_capacity(rows.groups.len());
    let mut group_version_sum = 0_i64;
    for group in rows.groups {
        group_ids.push(group.id);
        group_version_sum = group_version_sum.saturating_add(group.version);
        let shared = group.pool.compile()?;
        let mut indices = rows.direct_nodes.remove(&group.id).unwrap_or_default();
        for binding in rows.bindings.get(&group.id).into_iter().flatten() {
            let filter = binding.rule.compile()?;
            if let Some(members) = rows.subscription_nodes.get(&binding.subscription_id) {
                indices.extend(members.iter().copied().filter(|&index| {
                    shared.decide(&nodes[index].name, &nodes[index].protocol, &filter)
                        == storage::name_filter::Decision::Keep
                }));
            }
        }
        let node_indices = crate::rendering::ordered_unique(indices);
        for &index in &node_indices {
            nodes[index].active = true;
        }
        let params = rows.policy_params.remove(&group.id).unwrap_or_default();
        groups.push(RuntimeGroup {
            name: group.name,
            node_indices,
            fixed: group.policy.trim() == "fixed",
            policy: crate::rendering::policy_text(&group.policy, &params),
        });
    }
    // Keep the historical ID order for the fingerprint and generated text,
    // dropping nodes that matched no filter. Remap group indices in place.
    let mut active = Vec::new();
    let mut remap = vec![0; nodes.len()];
    for (id, index) in by_id {
        let row = &mut nodes[index];
        if row.active {
            remap[index] = active.len();
            active.push(RuntimeNode {
                node_dns: row.node_dns.as_ref().map(ToString::to_string),
                link: std::mem::take(&mut row.link),
                runtime_tag: RuntimeNodeTag::from_node_id(id).into_string(),
            });
        }
    }
    for group in &mut groups {
        for index in &mut group.node_indices {
            *index = remap[*index];
        }
    }
    Ok(RuntimeResources {
        groups,
        nodes: active,
        group_ids,
        group_version_sum,
    })
}

#[cfg(test)]
#[path = "../tests/unit/active_resources.rs"]
mod tests;
