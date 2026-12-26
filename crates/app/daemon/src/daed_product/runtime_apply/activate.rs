use super::{
    FaultCheckpoints, PreparedProductRuntime, ProductRuntimeApplySnapshot, ProductRuntimeManager,
    RuntimeApplyCheckpoint, Value,
};

pub(super) fn activate_runtime_generation(
    runtime: &ProductRuntimeManager,
    prepared: PreparedProductRuntime,
    snapshot: &ProductRuntimeApplySnapshot,
    config_content: &str,
    source: &str,
    latency_seed: &[Value],
    checkpoints: &mut dyn FaultCheckpoints<RuntimeApplyCheckpoint>,
) -> Result<Value, dataplane::facade::PolicyError> {
    checkpoints
        .checkpoint(RuntimeApplyCheckpoint::StartCandidate)
        .map_err(|err| format!("start candidate runtime checkpoint: {err}"))?;
    runtime
        .reload_prepared_with_config_content(
            prepared,
            Some(config_content),
            source,
            latency_seed,
            Some(snapshot),
        )
        .map(|outcome| outcome.report)
}
