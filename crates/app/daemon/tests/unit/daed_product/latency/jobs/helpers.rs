use super::*;

pub(crate) fn node_latency_results_for_runtime_snapshots_only(
    nodes: &[LatencyProbeNode],
    runtime_snapshots: &[Value],
) -> Vec<NodeLatencyWrite> {
    runtime_node_latency_results_for_nodes(nodes, runtime_snapshots).0
}
