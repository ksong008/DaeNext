use super::*;
pub(crate) struct ResidentPreparedGeneration {
    pub(super) topology: Option<TopologyLease>,
    pub(super) config: Arc<Config>,
    pub(super) geodata_asset_dirs: Vec<PathBuf>,
    pub(super) geodata: ResidentGeodataStore,
    pub(super) dataplane: ResidentPreparedDataplane,
}

impl ResidentPreparedGeneration {
    pub(crate) fn supports_routing_swap(&self, runtime: &ResidentProductionRuntime) -> bool {
        runtime
            .routing_owner
            .as_ref()
            .is_some_and(|owner| owner.accepts(&self.config))
            && (!resident_routing_requires_process_name(&self.config)
                || runtime.native_runtime.cgroup_attached())
    }
}

pub(crate) fn prepare_resident_production_generation(
    config: Arc<Config>,
    geodata_asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>,
) -> Result<ResidentPreparedGeneration, String> {
    prepare_with_previous(config, geodata_asset_dirs, None)
}

pub(crate) fn prepare_with_previous(
    config: Arc<Config>,
    geodata_asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>,
    previous: Option<&ResidentActiveGenerationSnapshot>,
) -> Result<ResidentPreparedGeneration, String> {
    super::super::resident_allocator::install_resident_allocator_hooks();
    let geodata_asset_dirs = geodata_asset_dirs
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>();
    let geodata = ResidentGeodataStore::new(geodata_asset_dirs.clone());
    let dataplane = match previous {
        Some(active) => {
            ResidentPreparedDataplane::for_reload(&config, &geodata, &active.generation)?
        }
        None => build_resident_prepared_dataplane_with_geodata(&config, &geodata)?,
    };
    validate_prepared_dataplane(&dataplane)?;
    Ok(ResidentPreparedGeneration {
        topology: None,
        config,
        geodata_asset_dirs,
        geodata,
        dataplane,
    })
}
