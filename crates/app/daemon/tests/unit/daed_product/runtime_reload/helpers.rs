use super::super::{build_runtime_config_from_content, prepare_runtime_materialization_plan};
use super::*;

pub(in crate::daed_product) fn prepare_runtime_reload_config(
    state: &Path,
) -> Result<PreparedRuntimeReload, RuntimeReloadPrepareError> {
    let plan = prepare_runtime_materialization_plan(state)
        .map_err(|err| RuntimeReloadPrepareError::Materialize(err.to_string()))?;
    let config = build_runtime_config_from_content(&plan.content)
        .map_err(RuntimeReloadPrepareError::BuildConfig)?;
    build_prepared_runtime_reload(plan, Arc::new(config), false)
}

pub(super) fn build_prepared_runtime_reload(
    plan: RuntimeMaterializationPlan,
    config: Arc<Config>,
    renew_trust: bool,
) -> Result<PreparedRuntimeReload, RuntimeReloadPrepareError> {
    let mut prepared = runtime_reload_candidate(plan, config, renew_trust);
    prepared.prepare_generation(None)?;
    Ok(prepared)
}
