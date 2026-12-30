use super::*;

#[derive(Clone)]
pub(super) struct ResidentRuntimeOwnerReadHandle {
    pub(super) physical: Arc<runtime_owner::PhysicalResources>,
    pub(super) runtime_owner: Arc<Value>,
    pub(super) packet_session_manager: Arc<Value>,
    pub(super) resources: Arc<Value>,

    pub(super) event_writer: ResidentEventWriterHandle,
    pub(super) h2_carrier_generation_owner: Option<H2CarrierGenerationOwnerHandle>,
    pub(super) meek_transport_generation_owner: Option<MeekTransportGenerationOwnerHandle>,
    pub(super) vless_mux_generation_owner: Option<VlessMuxGenerationOwnerHandle>,
    pub(super) xhttp_xmux_generation_owner: Option<tcp::XhttpXmuxGenerationOwnerHandle>,
}

impl ResidentRuntimeOwnerReadHandle {
    pub(super) fn metrics_snapshot(&self, registries: &ResidentManualProbeHandle) -> Value {
        let mut snapshot = self.physical.metrics.snapshot();
        snapshot["tcpFlowRegistry"] = self.physical.tcp_flows.snapshot();
        snapshot["tcpSocketBudget"] = self.physical.tcp_admission.snapshot();
        let (used, limit) = ::transport::RelayReadBuffer::growth_budget();
        snapshot["tcpRelayGrowth"] =
            json!({"usedBytes": used, "limitBytes": limit, "scope": "process"});
        snapshot["reloadGeneration"] = json!(self.physical.id.get());
        snapshot["runtimeOwner"] = self.runtime_owner.as_ref().clone();
        snapshot["packetSessionManager"] = self.packet_session_manager.as_ref().clone();
        snapshot["resources"] = self.resources.as_ref().clone();
        snapshot["udpPayloadAdmission"] = self.physical.udp_payload_admission.snapshot();
        snapshot["eventWriter"] = self.event_writer.metrics_snapshot();
        snapshot["tlsConfigCache"] = crate::client::resident_tls_config_cache_metrics();
        snapshot["udpSocketBuffers"] = ::lifecycle::udp_socket_buffer_tuning_snapshot();
        snapshot["connectUdpPools"] =
            udp::connect_udp_pool_metrics_snapshot(self.physical.id.get());
        snapshot["quicEndpoints"] = tcp::quic_endpoint_metrics_snapshot(self.physical.id.get());
        snapshot["hysteria2Owners"] = registries
            .hysteria2_owner_registry
            .as_ref()
            .map(Hysteria2OwnerRegistryHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["tuicOwners"] = registries
            .tuic_owner_registry
            .as_ref()
            .map(TuicOwnerRegistryHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["juicityOwners"] = registries
            .juicity_owner_registry
            .as_ref()
            .map(JuicityOwnerRegistryHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["anytlsOwners"] = registries
            .anytls_owner_registry
            .as_ref()
            .map(AnyTlsOwnerRegistryHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["h2CarrierOwners"] = self
            .h2_carrier_generation_owner
            .as_ref()
            .map(H2CarrierGenerationOwnerHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["meekTransportOwners"] = self
            .meek_transport_generation_owner
            .as_ref()
            .map(MeekTransportGenerationOwnerHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["vlessMuxOwners"] = self
            .vless_mux_generation_owner
            .as_ref()
            .map(VlessMuxGenerationOwnerHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot["xhttpXmuxOwner"] = self
            .xhttp_xmux_generation_owner
            .as_ref()
            .map(tcp::XhttpXmuxGenerationOwnerHandle::metrics_snapshot)
            .unwrap_or(Value::Null);
        snapshot
    }
}

#[derive(Clone)]
pub struct ResidentDataplaneReadHandle {
    owner: ResidentRuntimeOwnerReadHandle,
    generation_drain: ResidentGenerationDrain,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
}

impl std::fmt::Debug for ResidentDataplaneReadHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResidentDataplaneReadHandle")
            .field("reload_generation", &self.owner.physical.id.get())
            .finish_non_exhaustive()
    }
}

impl ResidentDataplaneReadHandle {
    pub fn refresh_group_health(&self, name: &str) -> Result<u64, &'static str> {
        let generation = self.coordinator.load();
        let (scheduler, groups) = generation
            .services
            .health_refresh
            .as_ref()
            .ok_or("health_unavailable")?;
        let outbound = *groups.get(name).ok_or("group_not_scheduled")?;
        generation
            .drain_control
            .with_admission(|| scheduler.refresh(outbound))
            .ok_or("health_unavailable")??;
        Ok(generation.id.get())
    }
    pub(super) fn new(
        owner: ResidentRuntimeOwnerReadHandle,
        generation_drain: ResidentGenerationDrain,
        coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    ) -> Self {
        Self {
            owner,
            generation_drain,
            coordinator,
        }
    }

    pub fn group_selector_snapshot_map(&self) -> BTreeMap<String, Value> {
        resident_group_selector_snapshot_map(&self.coordinator.load().services.groups)
    }

    pub fn group_selector_digest(&self) -> serde_json::Result<[u8; 32]> {
        selector_digest(&self.coordinator.load().services.groups)
    }

    pub fn dns_cache_overview(&self) -> Value {
        self.coordinator
            .load()
            .services
            .dns
            .plan
            .reload_handle()
            .cache_overview()
    }

    pub fn metrics_snapshot(&self) -> Value {
        // Protocol owners can first appear in a later generation. The startup
        // handle alone cannot report registries added during a live swap.
        let generation = self.coordinator.load();
        let mut metrics = self.owner.metrics_snapshot(&generation.services.probes);
        metrics["generationDrain"] = self.generation_drain.snapshot();
        let dns = generation.services.dns.plan.reload_handle();
        let (dns_cache_entries, dns_routing_cache_entries) =
            dns.cache_entry_counts().unwrap_or((0, 0));
        let resident_node_count = generation
            .services
            .groups
            .iter()
            .map(|group| group.candidate_count())
            .sum::<usize>();
        metrics["dnsCache"] = dns.cache_metrics();
        metrics["dnsCacheEntries"] = json!(dns_cache_entries);
        metrics["dnsRoutingCacheEntries"] = json!(dns_routing_cache_entries);
        metrics["residentNodeCount"] = json!(resident_node_count);
        metrics["activeGeneration"] = json!(generation.physical.id.get());
        metrics
    }
}
