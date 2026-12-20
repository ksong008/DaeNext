use super::*;

impl ProductGeodataUpdateContext {
    pub(in super::super) fn new(
        state: PathBuf,
        web_root: &Path,
        runtime: Arc<ProductRuntimeManager>,
        control_runtime: Arc<ProductControlRuntime>,
        updates: Arc<ProductGeodataUpdateCoordinator>,
        status_cache: Arc<Mutex<GeodataStatusCache>>,
    ) -> Self {
        Self {
            state,
            paths: Arc::new(ProductGeodataPaths::for_directory(
                web_root.parent().unwrap_or(web_root),
            )),
            runtime,
            control_runtime,
            updates,
            status_cache,
        }
    }
}
