use super::*;
use dialer::DialerGroup;

const RUNTIME_GROUP_SELECTION_SOURCE_FIXED: &str = "fixed";
const RUNTIME_GROUP_SELECTION_SOURCE_MIN: &str = "min-runtime-selector";
const RUNTIME_GROUP_SELECTION_SOURCE_RANDOM: &str = "random-alive-set";
const RUNTIME_GROUP_SELECTION_SOURCE_UNAVAILABLE: &str = "unavailable";
const RUNTIME_GROUP_SELECTOR_DEFAULT_NETWORK_TYPE: NetworkType = NetworkType::TCP4;

pub(crate) fn resident_group_selector_snapshot_map(
    groups: &[Arc<plan::ResidentProxyGroupPlan>],
) -> BTreeMap<String, Value> {
    groups
        .iter()
        .map(|group| {
            (
                group.group_name.clone(),
                resident_group_selector_snapshot(group.as_ref()),
            )
        })
        .collect()
}

fn resident_group_selector_snapshot(group: &plan::ResidentProxyGroupPlan) -> Value {
    json!(selector_view(group))
}

// The UI generation hashes the sorted map representation. Stream the same
// fields in lexical order without materializing one Value per metric.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SelectorView<'a> {
    admitted_candidate_count: usize,
    alive_candidate_count: Option<usize>,
    candidate_count: usize,
    group: &'a str,
    health_bootstrap: plan::BootstrapSnapshot,
    health_dimensions: Dimensions,
    policy: &'static str,
    selected_checked_at_unix: Option<i64>,
    selected_health_state: Option<&'static str>,
    selected_latency_ms: Option<i64>,
    selected_link_hash: Option<&'a str>,
    selected_network_dimension: Option<&'static str>,
    selected_network_type: Option<String>,
    selected_node_tag: Option<&'a str>,
    selected_redacted_link_source: Option<&'a str>,
    selection_source: &'static str,
    tcp_initializing: bool,
}

struct Dimensions(Vec<plan::ResidentProxyLatencySnapshot>);

impl serde::Serialize for Dimensions {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Dimension<'a> {
            alive: bool,
            checked_at_unix: i64,
            execution_identity: &'a str,
            health_state: &'static str,
            last_failure_at_unix: i64,
            last_success_at_unix: i64,
            last_unknown_at_unix: i64,
            latency_ms: Option<i64>,
            link_hash: &'a str,
            network_dimension: &'static str,
            network_type: String,
            node_tag: &'a str,
            target_identity: Option<&'a str>,
        }
        serializer.collect_seq(self.0.iter().map(|s| Dimension {
            alive: s.alive,
            checked_at_unix: s.checked_at_unix,
            execution_identity: &s.execution_identity,
            health_state: s.health_state.as_str(),
            last_failure_at_unix: s.last_failure_at_unix,
            last_success_at_unix: s.last_success_at_unix,
            last_unknown_at_unix: s.last_unknown_at_unix,
            latency_ms: s.latency_ms,
            link_hash: &s.link_hash,
            network_dimension: s.network_type.dimension_name(),
            network_type: s.network_type.string_without_dns(),
            node_tag: &s.node_tag,
            target_identity: s.target_identity.as_deref(),
        }))
    }
}

fn selector_view(group: &plan::ResidentProxyGroupPlan) -> SelectorView<'_> {
    let mut snapshot = SelectorView {
        group: &group.group_name,
        policy: group.group_policy_name(),
        candidate_count: group.candidate_count(),
        admitted_candidate_count: group.admitted_candidate_count(),
        health_dimensions: Dimensions(group.health_state_snapshots()),
        health_bootstrap: group.health_bootstrap.snapshot(),
        selected_node_tag: None,
        selected_link_hash: None,
        selected_redacted_link_source: None,
        selected_network_type: None,
        selected_network_dimension: None,
        selected_health_state: None,
        selected_latency_ms: None,
        selected_checked_at_unix: None,
        alive_candidate_count: None,
        selection_source: RUNTIME_GROUP_SELECTION_SOURCE_UNAVAILABLE,
        tcp_initializing: group.needs_background_checks()
            && group
                .health_bootstrap
                .tcp_initializing(NetworkType::TCP4, false),
    };
    match group.group_policy {
        plan::ResidentGroupPolicyPlan::Fixed { index } => {
            if let Some(candidate) = group.candidates.iter().find(|c| c.match_index == index) {
                snapshot.select(candidate);
                snapshot.selection_source = RUNTIME_GROUP_SELECTION_SOURCE_FIXED;
                let health = snapshot
                    .health_dimensions
                    .0
                    .iter()
                    .filter(|s| {
                        s.node_tag == candidate.binding.plan().node_tag
                            && matches!(s.network_type, NetworkType::TCP4 | NetworkType::TCP6)
                    })
                    .min_by_key(|s| {
                        (
                            runtime_health_state_rank(s.health_state),
                            std::cmp::Reverse(s.checked_at_unix),
                        )
                    });
                if let Some(h) = health {
                    snapshot.selected_network_type = Some(h.network_type.string_without_dns());
                    snapshot.selected_network_dimension = Some(h.network_type.dimension_name());
                    snapshot.selected_health_state = Some(h.health_state.as_str());
                    snapshot.selected_latency_ms = h.latency_ms;
                    snapshot.selected_checked_at_unix = Some(h.checked_at_unix);
                    snapshot.alive_candidate_count = match h.health_state {
                        dialer::HealthState::Alive => Some(1),
                        dialer::HealthState::Dead | dialer::HealthState::Unavailable => Some(0),
                        dialer::HealthState::Unknown => None,
                    };
                }
            }
        }
        plan::ResidentGroupPolicyPlan::Random => {
            let networks = runtime_group_tcp_network_types(group);
            snapshot.alive_candidate_count = group
                .selector
                .read()
                .ok()
                .and_then(|s| tcp_alive_count(&s, &networks));
            snapshot.selection_source = RUNTIME_GROUP_SELECTION_SOURCE_RANDOM;
        }
        plan::ResidentGroupPolicyPlan::MinLastLatency
        | plan::ResidentGroupPolicyPlan::MinAverage10
        | plan::ResidentGroupPolicyPlan::MinMovingAverage => {
            let networks = runtime_group_tcp_network_types(group);
            let Ok(selector) = group.selector.read() else {
                return snapshot;
            };
            if let Some(selected) = first_min_selected_candidate(group, &selector, &networks) {
                drop(selector);
                snapshot.select(selected.candidate);
                snapshot.selected_network_type = Some(selected.network_type.string_without_dns());
                snapshot.selected_network_dimension = Some(selected.network_type.dimension_name());
                snapshot.selected_health_state = Some("alive");
                snapshot.selected_latency_ms = Some(selected.latency_ms);
                snapshot.selected_checked_at_unix = selected.checked_at_unix;
                snapshot.alive_candidate_count = selected.alive_candidate_count;
                snapshot.selection_source = RUNTIME_GROUP_SELECTION_SOURCE_MIN;
            } else {
                snapshot.alive_candidate_count = tcp_alive_count(&selector, &networks);
            }
        }
    }
    snapshot
}

impl<'a> SelectorView<'a> {
    fn select(&mut self, candidate: &'a plan::ResidentProxyCandidatePlan) {
        self.selected_node_tag = Some(&candidate.binding.plan().node_tag);
        self.selected_link_hash = Some(&candidate.link_hash);
        self.selected_redacted_link_source = Some(&candidate.redacted_link_source);
    }
}

pub(crate) fn selector_digest(
    groups: &[Arc<plan::ResidentProxyGroupPlan>],
) -> serde_json::Result<[u8; 32]> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    let mut bytes = Vec::new();
    // Match the API's last-write-wins ordering, borrowing all names.
    let ordered: BTreeMap<_, _> = groups.iter().map(|g| (g.group_name.as_str(), g)).collect();
    for (name, group) in ordered {
        bytes.clear();
        serde_json::to_writer(&mut bytes, &selector_view(group))?;
        for field in [name.as_bytes(), bytes.as_slice()] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
    }
    Ok(hash.finalize().into())
}

fn runtime_health_state_rank(state: dialer::HealthState) -> u8 {
    match state {
        dialer::HealthState::Alive => 0,
        dialer::HealthState::Dead => 1,
        dialer::HealthState::Unknown => 2,
        dialer::HealthState::Unavailable => 3,
    }
}

struct RuntimeSelectedCandidate<'a> {
    candidate: &'a plan::ResidentProxyCandidatePlan,
    network_type: NetworkType,
    latency_ms: i64,
    checked_at_unix: Option<i64>,
    alive_candidate_count: Option<usize>,
}

fn first_min_selected_candidate<'a>(
    group: &'a plan::ResidentProxyGroupPlan,
    selector: &DialerGroup,
    network_types: &[NetworkType],
) -> Option<RuntimeSelectedCandidate<'a>> {
    for network_type in network_types {
        let Some(alive_set) = selector.alive_set(*network_type) else {
            continue;
        };
        let alive_candidate_count = tcp_alive_count(selector, network_types);
        let Some((index, latency_ms)) = alive_set.get_min_latency() else {
            continue;
        };
        let candidate = group.candidates.get(index)?;
        let checked_at_unix = selector
            .dialers
            .get(index)
            .map(|dialer| dialer.last_latency_snapshot(*network_type))
            .and_then(|(_, alive, checked_at, ok)| (ok && alive).then_some(checked_at));
        return Some(RuntimeSelectedCandidate {
            candidate,
            network_type: *network_type,
            latency_ms,
            checked_at_unix,
            alive_candidate_count,
        });
    }
    None
}

fn tcp_alive_count(selector: &DialerGroup, networks: &[NetworkType]) -> Option<usize> {
    let mut seen = vec![false; selector.dialers.len()];
    let mut count = 0;
    for network in networks {
        if let Some(set) = selector.alive_set(*network) {
            for index in set.alive_indexes() {
                if !seen[index] {
                    seen[index] = true;
                    count += 1;
                }
            }
        }
    }
    Some(count)
}

fn runtime_group_tcp_network_types(group: &plan::ResidentProxyGroupPlan) -> Vec<NetworkType> {
    let mut network_types = Vec::new();
    for target in &group.probe_profile.tcp_check.targets {
        if let Some(network_type) = target.network_type_hint() {
            push_unique_runtime_group_network_type(&mut network_types, network_type);
        }
    }
    if network_types.is_empty() {
        network_types.extend([
            RUNTIME_GROUP_SELECTOR_DEFAULT_NETWORK_TYPE,
            NetworkType::TCP6,
        ]);
    }
    network_types
}

fn push_unique_runtime_group_network_type(
    network_types: &mut Vec<NetworkType>,
    network_type: NetworkType,
) {
    if !network_types.contains(&network_type) {
        network_types.push(network_type);
    }
}

#[cfg(test)]
#[path = "../tests/unit/runtime/group_selector_summary.rs"]
mod tests;
