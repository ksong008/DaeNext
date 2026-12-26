use super::{Path, ProductRuntimeManager, Value, ensure_state_schema, persist_system_stopped};

pub(in crate::daed_product) fn stop_runtime_and_persist(
    state: &Path,
    runtime: &ProductRuntimeManager,
) -> Result<Value, String> {
    ensure_state_schema(state).map_err(|err| format!("prepare runtime stop state: {err}"))?;
    let prepared = runtime.prepare_stop()?;
    persist_system_stopped(state).map_err(|err| format!("persist runtime stop state: {err}"))?;
    runtime.set_runtime_required_for_readiness(false);
    Ok(prepared.commit_background())
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_materialization/stop_state/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(in crate::daed_product) use self::test_helpers::mark_system_stopped;
