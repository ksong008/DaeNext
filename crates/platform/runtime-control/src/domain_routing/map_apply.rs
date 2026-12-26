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
        let map = self.handle(id)?;
        if let [entry] = updates {
            map.apply_domain_routes(&[encode_entry(entry)], deletes)?;
        } else {
            map.apply_domain_routes(&encode(updates), deletes)?;
        }
        Ok(())
    }

    /// Replacement in an active, clean generation. At known saturation
    /// retain the ordinary transaction rather than speculate on absence.
    pub fn replace_new(
        &self,
        id: u32,
        update: &DomainRoutingStateEntry,
        retired: &DomainRoutingIpKey,
        published_count: usize,
    ) -> io::Result<()> {
        let map = self.handle(id)?;
        let entry = encode_entry(update);
        if published_count >= map.info().max_entries as usize {
            map.apply_domain_routes(&[entry], std::slice::from_ref(retired))?;
            return Ok(());
        }
        map.replace_new_domain_route(&entry, retired)
    }

    fn handle(&self, id: u32) -> io::Result<&dae_ebpf_support::ValidatedRuntimeMapHandle> {
        if self.0.get().is_none() {
            let map = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(id)?;
            if map.info().key_size != 16 || !matches!(map.info().value_size, 32 | 128) {
                return Err(io::Error::other("invalid domain routing map layout"));
            }
            let _ = self.0.set(map);
        }
        self.0
            .get()
            .filter(|m| m.info().id == id)
            .ok_or_else(|| io::Error::other("domain map identity changed"))
    }
}

fn encode_entry(entry: &DomainRoutingStateEntry) -> DomainRoutingMapEntry {
    DomainRoutingMapEntry {
        key: entry.key,
        value: BpfDomainRouting {
            bitmap: entry.bitmap,
        },
    }
}

fn encode(updates: &[DomainRoutingStateEntry]) -> Vec<DomainRoutingMapEntry> {
    updates.iter().map(encode_entry).collect()
}
