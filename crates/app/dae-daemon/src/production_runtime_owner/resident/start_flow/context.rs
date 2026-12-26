use super::*;
pub(in crate::production_runtime_owner::resident) struct ResidentRuntimeArtifactPaths {
    pub(in crate::production_runtime_owner::resident) artifact_dir: PathBuf,
    pub(in crate::production_runtime_owner::resident) start_file: PathBuf,
    pub(in crate::production_runtime_owner::resident) cleanup_file: PathBuf,
}

pub(in crate::production_runtime_owner::resident) struct ResidentRuntimeStartInterfaces {
    pub(in crate::production_runtime_owner::resident) lan: Vec<String>,
    pub(in crate::production_runtime_owner::resident) wan: Vec<String>,
}

pub(in crate::production_runtime_owner::resident) struct ResidentRuntimeStartContext<'a> {
    pub(in crate::production_runtime_owner::resident) options: ProductionRuntimeOwnerOptions,
    pub(in crate::production_runtime_owner::resident) artifacts: ResidentRuntimeArtifactPaths,
    pub(in crate::production_runtime_owner::resident) config: Arc<Config>,
    pub(in crate::production_runtime_owner::resident) geodata: ResidentGeodataStore,
    pub(in crate::production_runtime_owner::resident) dataplane: ResidentPreparedDataplane,
    pub(in crate::production_runtime_owner::resident) interfaces: ResidentRuntimeStartInterfaces,
    pub(in crate::production_runtime_owner::resident) latency_seed: &'a [Value],
    pub(in crate::production_runtime_owner::resident) dns_reload_snapshot:
        Option<ResidentDnsReloadSnapshot>,
}
