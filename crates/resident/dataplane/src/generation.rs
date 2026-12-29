use super::*;
pub(super) use ::executor::ResidentGenerationDrainControl;
use ::executor::{ResidentGenerationLifetime, resident_generation_lifetime_counts};

pub(super) use ::executor::next_resident_generation_id as next_resident_dataplane_generation_id;
pub use ::executor::resident_generation_lifetime_counts as resident_dataplane_generation_lifetime_counts;
pub(super) type ResidentDataplaneGenerationLifetime = ResidentGenerationLifetime;

/// Immutable inputs and policy only. No cache, owner or shutdown handle.
pub(crate) struct GenerationPlan {
    pub(crate) source: Arc<Config>,
    pub(crate) tcp_runtime_config: ResidentTcpRuntimeConfig,
    pub(crate) tcp_admission_automatic: bool,
}

/// A DNS request must keep the matching forwarders alive. A single Arc
/// transfers both, without retaining the publication or its other services.
pub(crate) struct BoundDns {
    pub(crate) plan: Arc<dns::ResidentDnsPlan>,
    pub(crate) lease: dns::ResidentDnsResourceLease,
}

/// Execution handles bound to a specific publication. Each connection
/// borrows only its own transport and resource lease.
pub(crate) struct GenerationServices {
    pub(crate) health_refresh: Option<(
        crate::health_scheduler::ResidentHealthResuscitationHandle,
        BTreeMap<String, u8>,
    )>,
    pub(crate) tcp_router: Arc<ResidentTcpRouter>,
    pub(crate) dns: Arc<BoundDns>,
    pub(crate) udp: udp::UdpGenerationServices,
    pub(crate) groups: Arc<[Arc<plan::ResidentProxyGroupPlan>]>,
    pub(crate) probes: ResidentManualProbeHandle,
    pub(super) domain_routing_maintenance: Option<dns::ResidentDnsDomainRoutingMaintenanceHandle>,
}

pub struct ResidentDataplaneGeneration {
    pub(crate) plan: GenerationPlan,
    pub(crate) services: GenerationServices,
    pub(crate) physical: Arc<runtime_owner::PhysicalResources>,
    pub(crate) id: LogicalGenerationId,
    pub(super) drain_control: Arc<ResidentGenerationDrainControl>,
    pub(super) _lifetime: ResidentDataplaneGenerationLifetime,
}

impl std::fmt::Debug for ResidentDataplaneGeneration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResidentDataplaneGeneration")
            .field("id", &self.id)
            .field("reload_generation", &self.physical.id)
            .field("tcp_runtime_config", &self.plan.tcp_runtime_config)
            .field("group_count", &self.services.groups.len())
            .finish_non_exhaustive()
    }
}

impl ResidentDataplaneGeneration {
    pub(crate) fn token(&self) -> GenerationToken {
        GenerationToken::new(self.physical.id, self.id)
    }

    pub(super) fn activate(&self) -> Result<(), String> {
        self.drain_control.activate()?;
        self.services.dns.plan.activate_domain_routing_generation()
    }

    pub(super) fn admission_is_open(&self) -> bool {
        self.drain_control.admission_is_open()
    }

    pub(super) fn retire_workloads(&self) {
        self.drain_control.retire_workloads();
        if let Some(maintenance) = self.services.domain_routing_maintenance.as_ref() {
            maintenance.stop();
        }
    }

    pub(crate) fn request_stop(&self) {
        self.drain_control.request_force_stop();
        if let Some(maintenance) = self.services.domain_routing_maintenance.as_ref() {
            maintenance.stop();
        }
    }
}

impl ResidentDrainableGeneration for ResidentDataplaneGeneration {
    fn drain_control(&self) -> Arc<dyn ResidentDrainControl> {
        let control: Arc<dyn ResidentDrainControl> = self.drain_control.clone();
        control
    }

    fn retire_workloads(&self) {
        ResidentDataplaneGeneration::retire_workloads(self);
    }

    fn request_force_stop(&self) {
        ResidentDataplaneGeneration::request_stop(self);
    }
}

#[derive(Debug)]
pub(crate) struct ResidentDataplaneGenerationDrainHooks;

impl ResidentGenerationDrainHooks for ResidentDataplaneGenerationDrainHooks {
    fn request_reclaim(&self) {
        resident_allocator_request_reclaim(
            ResidentAllocatorReclaimReason::RetiredGenerationReleased,
        );
    }

    fn lifetime_counts(&self) -> (u64, u64, u64) {
        resident_generation_lifetime_counts()
    }
}
