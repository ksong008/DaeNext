use std::collections::HashSet;
use std::io;

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatencyProbeNode {
    pub id: i64,
    /// Execution key, including the subscription resolver if present.
    pub link: String,
}

impl LatencyProbeNode {
    pub fn new(id: i64, link: String) -> Self {
        Self { id, link }
    }
}

pub fn latency_probe_link_chunks(
    nodes: &[LatencyProbeNode],
    chunk_size: usize,
) -> Vec<Vec<String>> {
    latency_probe_unique_links(nodes)
        .chunks(chunk_size.max(1))
        .map(|chunk| chunk.to_vec())
        .collect()
}

pub fn latency_probe_unique_link_count(nodes: &[LatencyProbeNode]) -> usize {
    latency_probe_unique_links(nodes).len()
}

pub fn latency_probe_unique_links(nodes: &[LatencyProbeNode]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(nodes.len());
    let mut links = Vec::with_capacity(nodes.len());
    for node in nodes {
        if seen.insert(node.link.as_str()) {
            links.push(node.link.clone());
        }
    }
    links
}

pub fn latency_probe_nodes_for_links(
    nodes: &[LatencyProbeNode],
    links: &[String],
) -> Vec<LatencyProbeNode> {
    let link_set = links.iter().map(String::as_str).collect::<HashSet<_>>();
    nodes
        .iter()
        .filter(|node| link_set.contains(node.link.as_str()))
        .cloned()
        .collect()
}

pub fn latency_probe_nodes_for_ids(
    conn: &Connection,
    ids: &[i64],
) -> io::Result<Vec<LatencyProbeNode>> {
    if ids.is_empty() || ids.iter().any(|id| *id <= 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "positive node ids required",
        ));
    }
    let target_ids = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let mut nodes = Vec::with_capacity(target_ids.len());
    for id in target_ids {
        let node = conn
            .query_row(
                "SELECT n.id,n.link,s.node_dns FROM nodes n LEFT JOIN subscriptions s ON s.id=n.subscription_id WHERE n.id = ?1",
                params![id],
                |row| {
                    Ok(LatencyProbeNode::new(
                        row.get::<_, i64>(0)?,
                        probe_key(conn,row.get(1)?,row.get(2)?)?,
                    ))
                },
            )
            .optional()
            .map_err(latency_sqlite_io_error)?;
        if let Some(node) = node {
            nodes.push(node);
        }
    }
    Ok(nodes)
}

pub fn current_latency_probe_nodes(
    conn: &Connection,
    nodes: &[LatencyProbeNode],
) -> io::Result<Vec<LatencyProbeNode>> {
    let mut current = Vec::with_capacity(nodes.len());
    for node in nodes {
        if latency_probe_node_identity_exists(conn, node.id, &node.link)? {
            current.push(node.clone());
        }
    }
    Ok(current)
}

pub(crate) fn probe_key(
    conn: &Connection,
    link: String,
    dns: Option<String>,
) -> rusqlite::Result<String> {
    if link.contains('\0') {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let key = dns
        .map(|v| {
            let dns = v.parse().map_err(|_| rusqlite::Error::InvalidQuery)?;
            crate::dedicated_dns::bind(conn, dns)
                .map(|d| d.execution_key())
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })
        .transpose()?;
    Ok(stream::link_identity::node_execution_key(
        link,
        key.as_deref(),
    ))
}

pub(crate) fn latency_probe_node_identity_exists(
    conn: &Connection,
    id: i64,
    link: &str,
) -> io::Result<bool> {
    conn.query_row(
        "SELECT n.link, s.node_dns FROM nodes n LEFT JOIN subscriptions s ON s.id=n.subscription_id WHERE n.id = ?1",
        params![id],
        |row|probe_key(conn,row.get(0)?,row.get(1)?),
    )
    .optional()
    .map(|current| current.as_deref()==Some(link))
    .map_err(latency_sqlite_io_error)
}

fn latency_sqlite_io_error(error: rusqlite::Error) -> io::Error {
    io::Error::other(error.to_string())
}
