use super::*;

pub(super) fn start_with_config(
    config: dae_product_control::geodata::ProductGeodataUpdateRuntimeConfig,
    context: ProductGeodataUpdateContext,
) -> io::Result<Arc<ProductGeodataUpdateRuntime>> {
    let updates = Arc::clone(&context.updates);
    dae_product_control::geodata::ProductGeodataUpdateRuntime::start(
        config,
        context,
        updates,
        Arc::new(DaemonGeodataUpdateWorkerHooks),
    )
}
