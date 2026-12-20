use super::*;

#[path = "ownership/mapper.rs"]
mod mapper;
use self::mapper::{materialized_execution_shape, materialized_runtime_ownership};

pub(super) fn materialized_source_execution_shape(
    proxy: &plan::ResidentProxyPlan,
) -> dae_outbound_core::MaterializedExecutionShape {
    materialized_execution_shape(proxy.execution_plan())
}

pub(super) fn materialized_runtime_ownership_value(proxy: &plan::ResidentProxyPlan) -> Value {
    let profile = effective_materialized_runtime_ownership(proxy);
    let redacted_identity = format!("runtime:{}", proxy.graph_link_hash);
    if profile.model == dae_outbound_core::RuntimeOwnershipModel::MaterializedShapeRejected {
        profile.to_materialization_rejected_value(&redacted_identity)
    } else {
        profile.to_materialized_value(&redacted_identity)
    }
}

pub(super) fn source_and_materialized_ownership_agree(
    row: &SourceShapeRegistryRow,
    proxy: &plan::ResidentProxyPlan,
) -> bool {
    let materialized = effective_materialized_runtime_ownership(proxy);
    row.runtime_ownership
        .accepts_materialized(materialized.model)
}

pub(super) fn effective_materialized_runtime_ownership(
    proxy: &plan::ResidentProxyPlan,
) -> dae_outbound_core::RuntimeOwnershipProfile {
    let raw = materialized_runtime_ownership(proxy.execution_plan());
    if raw.model == dae_outbound_core::RuntimeOwnershipModel::MaterializedShapeRejected {
        return raw;
    }

    match plan::resident_udp_chain_admission(proxy) {
        plan::ResidentUdpChainAdmission::NotChained => raw,
        plan::ResidentUdpChainAdmission::ParentStream
            if raw.model
                == dae_outbound_core::RuntimeOwnershipModel::FlowStreamAndPacketSession =>
        {
            raw
        }
        plan::ResidentUdpChainAdmission::ParentStream => {
            dae_outbound_core::MATERIALIZED_SHAPE_REJECTED_OWNERSHIP
        }
        plan::ResidentUdpChainAdmission::Unsupported(_) => {
            dae_outbound_core::FLOW_STREAM_POLICY_CLOSED_OWNERSHIP
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/matrix/ownership/real_plan_tests.rs"]
mod real_plan_tests;

#[cfg(test)]
#[path = "../../../tests/unit/runtime/matrix/ownership/tests.rs"]
mod tests;
