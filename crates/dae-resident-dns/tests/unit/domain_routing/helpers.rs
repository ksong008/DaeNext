use super::*;

pub(super) type ResidentDomainRoutingMapApply =
    fn(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>;

pub(super) fn apply_resident_domain_routing_event_in_memory(
    _: u32,
    _: &[DomainRoutingStateEntry],
    _: &[DomainRoutingIpKey],
) -> io::Result<()> {
    Ok(())
}

impl ResidentDnsDomainRouting {
    pub(crate) fn new(map_id: u32, routing_matcher: RoutingMatcher) -> Self {
        let generation =
            GenerationToken::new(PhysicalRuntimeId::new(0), LogicalGenerationId::new(0));
        let fence = Arc::new(ResidentDomainRoutingMapOwner::with_gate_and_map(
            Arc::new(GenerationGate::new(Some(generation))),
            map_id,
        ));
        Self::new_for_generation(map_id, generation, routing_matcher, fence)
    }
}

impl ResidentDomainRoutingMapOwner {
    pub(super) fn with_gate_and_map(gate: Arc<GenerationGate>, map_id: u32) -> Self {
        Self {
            inner: gate.resource(ResidentDomainRoutingMapState {
                map_id: Some(map_id),
                ..Default::default()
            }),
        }
    }
}

impl ResidentDomainRoutingMapOwner {
    pub(super) fn apply_event_with(
        &self,
        generation: GenerationToken,
        map_id: u32,
        owner: &mut DomainRoutingOwner,
        event: DomainRoutingDnsEvent<'_>,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.apply_events_with(generation, map_id, owner, [event], apply)
    }
}
