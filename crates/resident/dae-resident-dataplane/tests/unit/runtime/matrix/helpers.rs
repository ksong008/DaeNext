use super::*;

pub(in super::super) fn resident_expanded_source_matrix_rows(
    config: &Config,
    nodes: &[plan::ResidentNodeLinkShape],
    current_config_rows: &[Value],
) -> Vec<Value> {
    resident_expanded_source_matrix(config, nodes, current_config_rows).rows
}
