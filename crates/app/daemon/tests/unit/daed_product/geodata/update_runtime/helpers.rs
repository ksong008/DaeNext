use super::*;

pub(super) fn start_with_config(
    config: control_api::geodata::ProductGeodataUpdateRuntimeConfig,
    context: ProductGeodataUpdateContext,
) -> io::Result<Arc<ProductGeodataUpdateRuntime>> {
    let updates = Arc::clone(&context.updates);
    control_api::geodata::ProductGeodataUpdateRuntime::start(
        config,
        context,
        updates,
        Arc::new(DaemonGeodataUpdateWorkerHooks),
    )
}
