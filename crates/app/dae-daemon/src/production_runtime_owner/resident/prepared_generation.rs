use super::*;
pub(crate) struct ResidentPreparedGeneration {
    pub(super) topology: Option<TopologyLease>,
    pub(super) config: Arc<Config>,
    pub(super) geodata_asset_dirs: Vec<PathBuf>,
    pub(super) geodata: ResidentGeodataStore,
    pub(super) dataplane: ResidentPreparedDataplane,
}

impl ResidentProductionRuntime {
    pub(crate) fn routing_swap_blocker(&self, config: &Config) -> Option<&'static str> {
        let Some(owner) = self.routing_owner.as_ref() else {
            return Some("routingOwner");
        };
        if !owner.accepts(config) {
            Some("outboundCapacity")
        } else if resident_routing_requires_process_name(config)
            && !self.native_runtime.cgroup_attached()
        {
            Some("processHook")
        } else {
            None
        }
    }

    pub(crate) fn outbound_capacity(&self, active: &Config, desired: &Config) -> Option<Value> {
        self.routing_owner
            .as_ref()
            .map(|owner| owner.outbound_capacity(active, desired))
    }

    pub(crate) fn generation_identity(&self) -> Value {
        json!({"physical":self.runtime_generation,
            "runtime":self.dataplane.as_ref().map(|plane|plane.active_logical_id()),
            "policy":self.routing_owner.as_ref().map(RoutingOwner::generation),
            "domainMap":self.routing_owner.as_ref().map(RoutingOwner::domain_id),
            "domainValueBytes":self.routing_owner.as_ref().map(RoutingOwner::domain_value_size),
            "previousBank":self.dataplane.as_ref().and_then(|plane|plane.previous_domain_bank()),
            "consistent":self.generation_consistent()})
    }
}

pub(crate) fn prepare_resident_production_generation(
    config: Arc<Config>,
    geodata_asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>,
) -> Result<ResidentPreparedGeneration, String> {
    prepare_with_previous(config, geodata_asset_dirs, None).map_err(Into::into)
}

pub(crate) fn prepare_with_previous(
    config: Arc<Config>,
    geodata_asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>,
    previous: Option<&ResidentActiveGenerationSnapshot>,
) -> Result<ResidentPreparedGeneration, dae_resident_dataplane::facade::PolicyError> {
    super::super::resident_allocator::install_resident_allocator_hooks();
    let geodata_asset_dirs = geodata_asset_dirs
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>();
    let geodata = ResidentGeodataStore::new(geodata_asset_dirs.clone());
    let dataplane = ResidentPreparedDataplane::prepare_policy(
        &config,
        &geodata,
        previous.map(|active| active.generation.as_ref()),
    )?;
    validate_prepared_dataplane(&dataplane)?;
    Ok(ResidentPreparedGeneration {
        topology: None,
        config,
        geodata_asset_dirs,
        geodata,
        dataplane,
    })
}
