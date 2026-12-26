//! One routing owner per physical native object. Only this owner retains
//! rollback FDs. Packet readers and session generations never own map FDs.
use super::{maps, types::ResidentRoutingPlan as Plan};
use crate::production_runtime_owner::native_ebpf::NativeEbpfRuntimeState;
use dae_ebpf_support::{ValidatedRuntimeMapHandle as Map, abi::*};
use dae_resident_dataplane::facade::{PolicyError, PolicyErrorKind};
use std::{collections::BTreeSet, sync::Arc};

const ZERO: [u8; 4] = [0; 4];

#[derive(Debug)]
pub(in crate::production_runtime_owner) struct RoutingOwner {
    connectivity: Map,
    outbounds: Outbounds,
    banks: Map,
    small: Map,
    domain_capacity: u32,
    selector: Map,
    tries: Map,
    current: Image,
    rollback: Option<Image>,
    equivalent: EquivalentPlan,
    last_generation: u32,
    pending_cleanup: BTreeSet<u32>,
}

#[derive(Debug)]
struct Image {
    plan: Arc<Plan>,
    generation: u32,
    slots: Vec<u32>,
    // None selects the bootstrap routing_map.
    handle: Option<Map>,
    domain: DomainBank,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DomainBank {
    id: u32,
    slot: u32,
    compact: bool,
}

// An unchanged kernel policy still needs to share the immutable sets of
// the new userspace matcher. Keep the old plan until persistence succeeds.
#[derive(Debug, Default)]
struct EquivalentPlan(Option<Arc<Plan>>);

impl EquivalentPlan {
    fn commit(&mut self, current: &mut Arc<Plan>) {
        if let Some(plan) = self.0.take() {
            *current = plan;
        }
    }

    fn rollback(&mut self) {
        self.0 = None;
    }
}

impl Image {
    fn select(&self, selector: &Map) -> Result<(), PolicyError> {
        // BPF_MAP_UPDATE_ELEM / DELETE_ELEM on an ARRAY_OF_MAPS waits
        // for non-sleepable BPF readers (kernel/bpf/syscall.c,
        // maybe_wait_bpf_programs). This is the slot reuse barrier.
        match &self.handle {
            Some(map) => selector.update_elem_bytes(&ZERO, &map.as_raw_fd().to_ne_bytes()),
            None => selector.delete_elem_bytes(&ZERO),
        }
        .map_err(|e| {
            maps::allocation_error(&format!("select routing generation {}", self.generation), e)
        })
    }
}

fn layout_matches(previous: &Plan, next: &Plan) -> bool {
    previous
        .domain_sets
        .iter()
        .map(|s| &s.values)
        .eq(next.domain_sets.iter().map(|s| &s.values))
}

mod allocation;
mod outbounds;
use allocation::{LpmDemand, Slots, allocate};
use outbounds::Outbounds;

fn encode(plan: &Plan, slots: &[u32], generation: u32) -> Result<Vec<u8>, String> {
    if plan.matches.len() > MAX_MATCH_SET_LEN
        || plan
            .matches
            .last()
            .is_none_or(|r| r.bytes[17] != MATCH_TYPE_FALLBACK)
    {
        return Err("invalid resident routing image length or fallback".into());
    }
    let mut bytes = vec![0; size_of::<BpfMatchSet>() * (MAX_MATCH_SET_LEN + 1)];
    bytes[..4].copy_from_slice(&generation.to_ne_bytes());
    bytes[4..8].copy_from_slice(&(plan.matches.len() as u32).to_ne_bytes());
    // Layout 1 is standalone. Full banks use 2/3, compact banks 4/5.
    bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let (records, _) = bytes.as_chunks_mut::<{ size_of::<BpfMatchSet>() }>();
    for (dst, rule) in records.iter_mut().skip(1).zip(&plan.matches) {
        dst.copy_from_slice(&rule.bytes);
        if matches!(
            rule.bytes[17],
            MATCH_TYPE_IP_SET | MATCH_TYPE_SOURCE_IP_SET | MATCH_TYPE_MAC
        ) {
            let index = u32::from_le_bytes([dst[0], dst[1], dst[2], dst[3]]) as usize;
            let slot = slots
                .get(index)
                .ok_or_else(|| format!("routing image references missing LPM slot {index}"))?;
            dst[..4].copy_from_slice(&slot.to_ne_bytes());
        }
    }
    Ok(bytes)
}

fn check_budget(plan: &Plan, slots: &Slots, domain_capacity: u32) -> Result<(), PolicyError> {
    // Allow for a leaf and an intermediate node per new prefix. This is
    // a pressure check, not a reservation or exact kernel accounting.
    let prefixes: usize = slots
        .create
        .iter()
        .map(|(i, _)| plan.lpm_sets[*i].len())
        .sum();
    let estimate = prefixes
        .saturating_mul(160)
        .saturating_add((domain_capacity as usize).saturating_mul(256))
        .saturating_add(slots.create.len() * 8192 + 65536);
    let headroom = dae_resident_dataplane::facade::ResidentMemoryHeadroom::sample();
    if let Some(free) = headroom.hard_headroom()
        && estimate as u64 > free / 2
    {
        return Err(PolicyError::new(
            PolicyErrorKind::MemoryBusy,
            format!(
                "routing update would consume over half of remaining memory (estimated {estimate}, available {free})"
            ),
        ));
    }
    Ok(())
}

impl RoutingOwner {
    pub(in crate::production_runtime_owner) fn from_native(
        native: &NativeEbpfRuntimeState,
        config: &dae_config::Config,
        plan: Arc<Plan>,
        routing_ids: &[Option<u32>],
    ) -> Option<Self> {
        let bootstrap = native.loaded_map_id("routing_map")?;
        if !native.peer_attached()
            || !native.host_attached()
            || routing_ids.iter().any(|id| *id != Some(bootstrap))
        {
            return None;
        }
        let open = |name: &str| Map::open_by_id(native.loaded_map_id(name)?).ok();
        let mut header = [0; 24];
        open("routing_map")?
            .lookup_elem_bytes(&ROUTING_POLICY_SLOT.to_ne_bytes(), &mut header)
            .ok()?;
        let generation = u32::from_ne_bytes(header[..4].try_into().ok()?);
        if generation == 0 || generation > ROUTING_POLICY_MAX_GENERATION {
            return None;
        }
        let selector = open("active_policy")?;
        let tries = open("lpm_array_map")?;
        if selector.info().map_type != 12
            || selector.info().max_entries != 1
            || tries.info().map_type != 12
            || tries.info().max_entries != MAX_LPM_NUM
            || selector
                .lookup_elem_bytes(&ZERO, &mut [0; 4])
                .err()?
                .raw_os_error()
                != Some(libc::ENOENT)
        {
            return None;
        }
        let domain = open("domain_routing_map")?;
        let banks = open("domain_banks")?;
        let small = open("domain_small")?;
        if domain.info().map_type != 9
            || banks.info().map_type != 12
            || banks.info().max_entries != 2
            || small.info().max_entries != 2
            || small.info().map_type != 12
        {
            return None;
        }
        let slots = (0..plan.lpm_sets.len() as u32).collect();
        Some(Self {
            connectivity: open("outbound_connectivity_map")?,
            outbounds: Outbounds::default().extend(config)?,
            banks,
            small,
            domain_capacity: domain.info().max_entries,
            selector,
            tries,
            current: Image {
                plan,
                slots,
                generation,
                handle: None,
                domain: DomainBank {
                    id: domain.info().id,
                    slot: 1,
                    compact: domain.info().value_size == 32,
                },
            },
            rollback: None,
            equivalent: EquivalentPlan::default(),
            last_generation: generation,
            pending_cleanup: BTreeSet::new(),
        })
    }

    pub(in crate::production_runtime_owner) fn outbound_capacity(
        &self,
        active: &dae_config::Config,
        desired: &dae_config::Config,
    ) -> serde_json::Value {
        self.outbounds
            .capacity(active, desired, self.connectivity.info().max_entries)
    }

    pub(in crate::production_runtime_owner) fn accepts(&self, config: &dae_config::Config) -> bool {
        self.outbounds
            .accepts(config, self.connectivity.info().max_entries)
    }

    pub(in crate::production_runtime_owner) fn domain_id(&self) -> u32 {
        self.current.domain.id
    }

    pub(in crate::production_runtime_owner) fn domain_value_size(&self) -> usize {
        if self.current.domain.compact { 32 } else { 128 }
    }

    fn outer(&self, bank: DomainBank) -> &Map {
        if bank.compact {
            &self.small
        } else {
            &self.banks
        }
    }

    fn retire_domain(&self, bank: DomainBank) {
        let slot = bank.slot;
        if bank != self.current.domain
            && let Err(e) = self.outer(bank).delete_elem_bytes(&slot.to_ne_bytes())
            && e.raw_os_error() != Some(libc::ENOENT)
        {
            // The slot is unreachable and will be overwritten before reuse.
            eprintln!("failed to release inactive domain bank {slot}: {e}");
        }
    }

    pub(in crate::production_runtime_owner) fn generation(&self) -> u32 {
        self.current.generation
    }

    pub(in crate::production_runtime_owner) fn slot_counts(&self) -> (usize, usize) {
        (self.current.slots.len(), self.pending_cleanup.len())
    }

    pub(in crate::production_runtime_owner) fn demand(&self, plan: &Plan) -> LpmDemand {
        LpmDemand::compare(&self.current.plan, plan)
    }

    fn collect(&mut self) {
        self.pending_cleanup.retain(|index| {
            match self.tries.delete_elem_bytes(&index.to_ne_bytes()) {
                Ok(()) => false,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => false,
                Err(e) => {
                    eprintln!("defer cleanup of resident LPM slot {index}: {e}");
                    true
                }
            }
        });
    }

    fn retire(&mut self, image: Image) {
        let active: BTreeSet<_> = self.current.slots.iter().copied().collect();
        self.pending_cleanup
            .extend(image.slots.iter().copied().filter(|s| !active.contains(s)));
        self.retire_domain(image.domain);
        drop(image);
        self.collect();
    }

    pub(in crate::production_runtime_owner) fn commit(&mut self) {
        self.equivalent.commit(&mut self.current.plan);
        if let Some(image) = self.rollback.take() {
            self.retire(image);
        }
    }

    pub(in crate::production_runtime_owner) fn restore(
        &mut self,
        generation: u32,
    ) -> Result<(), String> {
        if generation == self.generation() {
            self.equivalent.rollback();
            return Ok(());
        }
        let previous = self
            .rollback
            .as_ref()
            .filter(|v| v.generation == generation)
            .ok_or_else(|| "routing rollback is no longer available".to_owned())?;
        previous.select(&self.selector)?;
        if let Some(previous) = self.rollback.take() {
            let displaced = std::mem::replace(&mut self.current, previous);
            self.retire(displaced);
        }
        Ok(())
    }

    pub(in crate::production_runtime_owner) fn prepare(
        &mut self,
        config: &dae_config::Config,
        demand: &LpmDemand,
        prepared: &mut dae_resident_dataplane::facade::ResidentPreparedDataplane,
    ) -> Result<PreparedRouting<'_>, PolicyError> {
        if self.rollback.is_some() || self.equivalent.0.is_some() {
            return Err("uncommitted routing generation".into());
        }
        let outbounds = self
            .outbounds
            .extend(config)
            .ok_or("stable outbound IDs exhausted")?;
        prepared.assign_outbound_ids(&outbounds.ids(config))?;
        let plan = Arc::clone(prepared.routing_plan());
        let same_layout = layout_matches(&self.current.plan, &plan);
        if same_layout
            && outbounds == self.outbounds
            && self.current.plan.matches == plan.matches
            && matches!(demand, LpmDemand::Unchanged(_))
        {
            // Layout, remapped matches, outbounds and ordered LPM sets
            // were already compared. No additional Geo scan or map update.
            return Ok(PreparedRouting(Preparation::Reuse {
                pending: &mut self.equivalent,
                plan,
                domain_id: self.current.domain.id,
            }));
        }
        let generation = self
            .last_generation
            .checked_add(1)
            .filter(|v| *v <= ROUTING_POLICY_MAX_GENERATION)
            .ok_or_else(|| "routing cache generation exhausted".to_owned())?;
        let capacity = self.tries.info().max_entries;
        let slots = match allocate(&self.current, demand, capacity, &self.pending_cleanup) {
            Err(e) if e.kind == PolicyErrorKind::SlotsBusy => {
                // A failed deletion can clear on retry. Don't sleep in the commit section.
                self.collect();
                allocate(&self.current, demand, capacity, &self.pending_cleanup)?
            }
            result => result?,
        };
        let reserve = if same_layout { 0 } else { self.domain_capacity };
        check_budget(&plan, &slots, reserve)?;
        let mut bytes = encode(&plan, &slots.indices, generation)?;
        let mut domain = self.current.domain;
        let mut fresh = None;
        if !same_layout {
            let compact = plan.domain_sets.len() <= 256;
            let map = maps::create_domain_map(self.domain_capacity, compact)?;
            let slot = 1 - domain.slot;
            domain = DomainBank {
                id: map.info().id,
                slot,
                compact,
            };
            fresh = Some((slot, map));
        }
        bytes[8..12]
            .copy_from_slice(&(domain.slot + if domain.compact { 4 } else { 2 }).to_ne_bytes());
        let next = Image {
            domain,
            plan,
            slots: slots.indices,
            generation,
            handle: Some(maps::create_image(&bytes)?),
        };
        // Until selection succeeds, staged slots are unreachable. On error
        // remove only the subset installed by this transaction.
        let mut staged = StagedImage {
            new_keys: outbounds.new_keys(&self.outbounds, config),
            seeded: 0,
            outbounds,
            owner: self,
            installed: Vec::new(),
            next: None,
            staged_bank: None,
        };
        if let Some((slot, map)) = fresh {
            staged
                .owner
                .outer(domain)
                .update_elem_bytes(&slot.to_ne_bytes(), &map.as_raw_fd().to_ne_bytes())
                .map_err(|e| maps::allocation_error("prepare domain bank", e))?;
            staged.staged_bank = Some(domain);
        }
        for (index, slot) in slots.create {
            let map = maps::create_lpm_map(&next.plan.lpm_sets[index])?;
            staged
                .owner
                .tries
                .update_elem_bytes(&slot.to_ne_bytes(), &map.as_raw_fd().to_ne_bytes())
                .map_err(|e| maps::allocation_error(&format!("stage LPM slot {slot}"), e))?;
            staged.installed.push(slot);
        }
        staged.next = Some(next);
        Ok(PreparedRouting(Preparation::Replace(staged)))
    }
}

pub(in crate::production_runtime_owner) struct PreparedRouting<'a>(Preparation<'a>);

enum Preparation<'a> {
    Reuse {
        pending: &'a mut EquivalentPlan,
        plan: Arc<Plan>,
        domain_id: u32,
    },
    Replace(StagedImage<'a>),
}

impl PreparedRouting<'_> {
    pub(in crate::production_runtime_owner) fn domain_id(&self) -> u32 {
        match &self.0 {
            Preparation::Reuse { domain_id, .. } => *domain_id,
            Preparation::Replace(staged) => {
                staged.staged_bank.unwrap_or(staged.owner.current.domain).id
            }
        }
    }

    pub(in crate::production_runtime_owner) fn publish(self) -> Result<(), PolicyError> {
        match self.0 {
            Preparation::Reuse { pending, plan, .. } => {
                pending.0 = Some(plan);
                Ok(())
            }
            Preparation::Replace(staged) => staged.publish(),
        }
    }
}

struct StagedImage<'a> {
    owner: &'a mut RoutingOwner,
    next: Option<Image>,
    staged_bank: Option<DomainBank>,
    installed: Vec<u32>,
    new_keys: Vec<[u8; 3]>,
    seeded: usize,
    outbounds: Outbounds,
}

impl StagedImage<'_> {
    fn publish(mut self) -> Result<(), PolicyError> {
        let next = self
            .next
            .take()
            .ok_or_else(|| "missing staged policy".to_owned())?;
        for key in &self.new_keys {
            self.owner
                .connectivity
                .update_elem_bytes(key, &1u32.to_ne_bytes())
                .map_err(|e| maps::allocation_error("seed new outbound connectivity", e))?;
            self.seeded += 1;
        }
        next.select(&self.owner.selector)?;
        // Only a successful selection can expose these IDs to in-flight
        // packets. Keep them reserved through a later persistence rollback.
        self.owner.outbounds = std::mem::take(&mut self.outbounds);
        self.seeded = 0;
        self.staged_bank = None;
        self.installed.clear();
        self.owner.last_generation = next.generation;
        self.owner.rollback = Some(std::mem::replace(&mut self.owner.current, next));
        Ok(())
    }
}

impl Drop for StagedImage<'_> {
    fn drop(&mut self) {
        for key in &self.new_keys[..self.seeded] {
            if let Err(error) = self.owner.connectivity.delete_elem_bytes(key)
                && error.raw_os_error() != Some(libc::ENOENT)
            {
                eprintln!("failed to remove unpublished outbound key {key:?}: {error}");
            }
        }
        if let Some(bank) = self.staged_bank.take() {
            self.owner.retire_domain(bank);
        }
        if !self.installed.is_empty() {
            self.owner.pending_cleanup.extend(self.installed.drain(..));
            self.owner.collect();
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/production_runtime_owner/resident_routing/publication.rs"]
mod tests;
