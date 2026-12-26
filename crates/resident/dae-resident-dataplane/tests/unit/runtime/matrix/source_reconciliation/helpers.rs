use super::*;

pub(crate) fn materialized_source_runtime_ownership_model(
    proxy: &plan::ResidentProxyPlan,
) -> dae_outbound_core::RuntimeOwnershipModel {
    effective_materialized_runtime_ownership(proxy).model
}
