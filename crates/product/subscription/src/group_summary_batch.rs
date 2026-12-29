use super::group_summary::{GroupCandidateRow, GroupMaterializedCandidateSummary};
use std::collections::{BTreeMap, HashSet};
use std::io;

use rusqlite::Connection;
use serde_json::{Value, json};
use service_base::RuntimeNodeTag;

mod load;

use load::{GroupSummaryDataset, SubscriptionBindingRow};

const GROUP_SUMMARY_MATCHED_NODE_SAMPLE_LIMIT: usize = 5;

pub fn list_group_summaries_batched(
    conn: &Connection,
    runtime_selectors: &BTreeMap<String, Value>,
) -> io::Result<Value> {
    summarize_groups(conn, runtime_selectors, None)
}

pub(crate) fn summarize_groups(
    conn: &Connection,
    runtime_selectors: &BTreeMap<String, Value>,
    affected: Option<&std::collections::BTreeSet<i64>>,
) -> io::Result<Value> {
    let dataset = GroupSummaryDataset::load(conn)?;
    let mut items = Vec::with_capacity(dataset.groups.len());
    let input = storage::current_runtime_external_input_version(conn)?;
    let referenced = storage::pool::referenced(conn)?;
    for group in &dataset.groups {
        if affected.is_some_and(|ids| !ids.contains(&group.id)) {
            continue;
        }
        let runtime_selection = runtime_selectors.get(&group.name);
        let direct = dataset
            .direct_candidates
            .get(&group.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let bindings = dataset
            .bindings
            .get(&group.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut summary =
            render_group_summary(group, direct, bindings, &dataset, runtime_selection)?;
        group.pool.attach(&mut summary);
        group.updates.attach(&mut summary);
        if affected.is_none() {
            crate::group_store::attach_dormant_filters(conn, &mut summary)?;
        }
        summary["inputVersion"] = json!(input);
        summary["fixedIssue"] = json!(group.issue);
        summary["referenced"] = json!(referenced.contains(&group.name));
        items.push(summary);
    }
    Ok(json!({"items": items}))
}

fn render_group_summary(
    group: &load::GroupSummaryRow,
    direct: &[GroupCandidateRow],
    bindings: &[SubscriptionBindingRow],
    dataset: &GroupSummaryDataset,
    runtime_selection: Option<&Value>,
) -> io::Result<Value> {
    let mut materialized = GroupMaterializedCandidateSummary::new(runtime_selection);
    let mut seen_tags = HashSet::<RuntimeNodeTag>::new();
    for candidate in direct {
        materialized.push_unique(
            &mut seen_tags,
            candidate.clone(),
            GROUP_SUMMARY_MATCHED_NODE_SAMPLE_LIMIT,
        );
    }
    let mut subscription_summaries = Vec::with_capacity(bindings.len());
    let shared = group.pool.compile()?;
    for binding in bindings {
        subscription_summaries.push(render_subscription_summary(
            &shared,
            binding,
            dataset,
            &mut materialized,
            &mut seen_tags,
        )?);
    }
    let policy_params = dataset
        .policy_params
        .get(&group.id)
        .cloned()
        .unwrap_or_default();
    let first_node = direct
        .first()
        .map(|candidate| candidate.node.clone())
        .unwrap_or(Value::Null);
    let sample_nodes = direct
        .iter()
        .take(GROUP_SUMMARY_MATCHED_NODE_SAMPLE_LIMIT)
        .map(|candidate| candidate.node.clone())
        .collect::<Vec<_>>();
    Ok(json!({
        "id": group.id,
        "name": group.name,
        "policy": group.policy,
        "policyParams": policy_params,
        "version": group.version,
        "nodeCount": direct.len(),
        "subscriptionCount": bindings.len(),
        "firstNode": first_node,
        "sampleNodes": sample_nodes,
        "materializedCandidateCount": materialized.count,
        "sampleMaterializedCandidates": materialized.sample_nodes,
        "currentNode": materialized.current_node,
        "bestNode": materialized.best_node,
        "runtimeSelectedNode": materialized.runtime_selected_node,
        "runtimeSelectedNetworkType": runtime_selection_field(runtime_selection, "selectedNetworkType"),
        "runtimeSelectedLatencyMs": runtime_selection_field(runtime_selection, "selectedLatencyMs"),
        "runtimeSelectionSource": runtime_selection_field(runtime_selection, "selectionSource"),
        "runtimeAliveCandidateCount": runtime_selection_field(runtime_selection, "aliveCandidateCount"),
        "runtimeTcpInitializing": runtime_selection_field(runtime_selection, "tcpInitializing"),
        "runtimeCandidateCount": runtime_selection_field(runtime_selection, "admittedCandidateCount"),
        "subscriptions": subscription_summaries,
    }))
}

fn render_subscription_summary(
    shared: &storage::pool::CompiledPool,
    binding: &SubscriptionBindingRow,
    dataset: &GroupSummaryDataset,
    materialized: &mut GroupMaterializedCandidateSummary,
    seen_tags: &mut HashSet<RuntimeNodeTag>,
) -> io::Result<Value> {
    let filter = binding.rule.compile()?;
    let candidates = dataset
        .subscription_candidates
        .get(&binding.subscription_id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut matched_count = 0usize;
    let mut sample_matched_nodes = Vec::new();
    for candidate in candidates {
        if !shared.matches_node(&candidate.node, &filter) {
            continue;
        }
        matched_count = matched_count.saturating_add(1);
        if sample_matched_nodes.len() < GROUP_SUMMARY_MATCHED_NODE_SAMPLE_LIMIT {
            sample_matched_nodes.push(candidate.node.clone());
        }
        materialized.push_unique(
            seen_tags,
            candidate.clone(),
            GROUP_SUMMARY_MATCHED_NODE_SAMPLE_LIMIT,
        );
    }
    Ok(json!({
        "subscriptionId": binding.subscription_id,
        "nameFilterRegex": binding.rule.legacy(),"nameFilter":binding.rule.document(),
        "matchedCount": matched_count,
        "sampleMatchedNodes": sample_matched_nodes,
        "updatedAt": binding.updated_at,
        "status": binding.status,
        "info": binding.info,
        "link": binding.link,
        "tag": binding.tag,
    }))
}

fn runtime_selection_field(runtime_selection: Option<&Value>, field: &str) -> Value {
    runtime_selection
        .and_then(|value| value.get(field))
        .cloned()
        .unwrap_or(Value::Null)
}

pub(crate) fn group_probe_members(conn: &Connection, id: i64) -> io::Result<(String, Vec<i64>)> {
    let data = GroupSummaryDataset::load(conn)?;
    let group = data
        .groups
        .iter()
        .find(|group| group.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown group"))?;
    let mut tags = HashSet::new();
    let mut ids = Vec::new();
    let mut include = |row: &GroupCandidateRow| {
        if tags.insert(service_base::runtime_node_tag(&row.node))
            && let Some(id) = row.node["id"].as_i64()
        {
            ids.push(id);
        }
    };
    for row in data.direct_candidates.get(&id).into_iter().flatten() {
        include(row);
    }
    let pool = group.pool.compile()?;
    for binding in data.bindings.get(&id).into_iter().flatten() {
        let rule = binding.rule.compile()?;
        for row in data
            .subscription_candidates
            .get(&binding.subscription_id)
            .into_iter()
            .flatten()
        {
            if pool.matches_node(&row.node, &rule) {
                include(row);
            }
        }
    }
    Ok((group.name.clone(), ids))
}
