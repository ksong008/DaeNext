use super::*;
pub fn apply_domain_routing_state_entries_by_id(
    map_id: u32,
    updates: &[DomainRoutingStateEntry],
    deletes: &[DomainRoutingIpKey],
) -> io::Result<()> {
    apply_domain_routing_map_by_id(map_id, &encode(updates), deletes).map(|_| ())
}

/// One verified descriptor per generation. Failed opens are never cached.
#[derive(Debug, Default)]
pub struct DomainMapWriter(std::sync::OnceLock<dae_ebpf_support::ValidatedRuntimeMapHandle>);
impl DomainMapWriter {
    pub fn apply(
        &self,
        id: u32,
        updates: &[DomainRoutingStateEntry],
        deletes: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        if self.0.get().is_none() {
            let map = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(id)?;
            if map.info().key_size != 16 || !matches!(map.info().value_size, 32 | 128) {
                return Err(io::Error::other("invalid domain routing map layout"));
            }
            let _ = self.0.set(map);
        }
        let map = self
            .0
            .get()
            .filter(|m| m.info().id == id)
            .ok_or_else(|| io::Error::other("domain map identity changed"))?;
        map.apply_domain_routes(&encode(updates), deletes)
            .map(|_| ())
    }
}

fn encode(updates: &[DomainRoutingStateEntry]) -> Vec<DomainRoutingMapEntry> {
    updates
        .iter()
        .map(|entry| DomainRoutingMapEntry {
            key: entry.key,
            value: BpfDomainRouting {
                bitmap: entry.bitmap,
            },
        })
        .collect()
}
