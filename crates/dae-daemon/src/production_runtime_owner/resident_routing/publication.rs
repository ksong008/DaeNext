//! One routing owner per physical native object. Only this owner retains
//! rollback FDs. Packet readers and session generations never own map FDs.
use super::{maps, types::ResidentRoutingPlan as Plan};
use crate::production_runtime_owner::native_ebpf::NativeEbpfRuntimeState;
use dae_ebpf_support::{ValidatedRuntimeMapHandle as Map, abi::*};
use std::{collections::BTreeSet, sync::Arc};

const ZERO: [u8; 4] = [0; 4];

#[derive(Debug)]
pub(in crate::production_runtime_owner) struct RoutingOwner {
    selector: Map,
    tries: Map,
    current: Image,
    rollback: Option<Image>,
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
}

impl Image {
    fn select(&self, selector: &Map) -> Result<(), String> {
        // BPF_MAP_UPDATE_ELEM / DELETE_ELEM on an ARRAY_OF_MAPS waits
        // for non-sleepable BPF readers (kernel/bpf/syscall.c,
        // maybe_wait_bpf_programs). This is the slot reuse barrier.
        match &self.handle {
            Some(map) => selector.update_elem_bytes(&ZERO, &map.as_raw_fd().to_ne_bytes()),
            None => selector.delete_elem_bytes(&ZERO),
        }
        .map_err(|e| format!("select routing generation {}: {e}", self.generation))
    }
}

fn layout_matches(previous: &Plan, next: &Plan) -> bool {
    previous
        .domain_sets
        .iter()
        .map(|s| &s.values)
        .eq(next.domain_sets.iter().map(|s| &s.values))
}

struct Slots {
    indices: Vec<u32>,
    create: Vec<(usize, u32)>,
}

fn allocate(
    current: &Image,
    plan: &Plan,
    capacity: u32,
    unavailable: &BTreeSet<u32>,
) -> Result<Slots, String> {
    let mut used = unavailable.clone();
    used.extend(current.slots.iter().copied());
    let mut free = (0..capacity).filter(|slot| !used.contains(slot));
    let mut slots = Slots {
        indices: Vec::with_capacity(plan.lpm_sets.len()),
        create: Vec::new(),
    };
    for (index, set) in plan.lpm_sets.iter().enumerate() {
        let slot = if let Some(old) = current.plan.lpm_sets.iter().position(|s| s == set) {
            current.slots[old]
        } else if let Some((_, slot)) = slots.create.iter().find(|(i, _)| &plan.lpm_sets[*i] == set)
        {
            *slot
        } else {
            let slot = free.next().ok_or_else(|| {
                format!("insufficient LPM slots for atomic routing update (capacity {capacity}, occupied {})",used.len())
            })?;
            slots.create.push((index, slot));
            slot
        };
        slots.indices.push(slot);
    }
    Ok(slots)
}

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
    // Layout IDs are local to the owning domain map. An incompatible
    // domain layout requires a fresh physical map.
    bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
    for (dst, rule) in bytes.chunks_exact_mut(24).skip(1).zip(&plan.matches) {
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

fn check_budget(plan: &Plan, slots: &Slots) -> Result<(), String> {
    // Allow for a leaf and an intermediate node per new prefix. This is
    // a pressure check, not a reservation or exact kernel accounting.
    let prefixes: usize = slots
        .create
        .iter()
        .map(|(i, _)| plan.lpm_sets[*i].len())
        .sum();
    let estimate = prefixes
        .saturating_mul(160)
        .saturating_add(slots.create.len() * 8192 + 65536);
    let available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<usize>()
                    .ok()
            })
        })
        .map(|kb| kb.saturating_mul(1024));
    let cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| {
            let path = text.lines().find_map(|line| line.strip_prefix("0::/"))?;
            if path.contains("..") {
                return None;
            }
            let root = std::path::Path::new("/sys/fs/cgroup");
            let dir = root.join(path);
            dir.ancestors()
                .take_while(|p| p.starts_with(root))
                .filter_map(|p| {
                    let read = |name: &str| {
                        std::fs::read_to_string(p.join(name))
                            .ok()?
                            .trim()
                            .parse::<usize>()
                            .ok()
                    };
                    Some(read("memory.max")?.saturating_sub(read("memory.current")?))
                })
                .min()
        });
    if let Some(free) = available.into_iter().chain(cgroup).min()
        && estimate > free / 2
    {
        return Err(format!(
            "routing update would consume over half of remaining memory (estimated {estimate}, available {free})"
        ));
    }
    Ok(())
}

impl RoutingOwner {
    pub(in crate::production_runtime_owner) fn from_native(
        native: &NativeEbpfRuntimeState,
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
            || selector
                .lookup_elem_bytes(&ZERO, &mut [0; 4])
                .err()?
                .raw_os_error()
                != Some(libc::ENOENT)
        {
            return None;
        }
        Some(Self::new(selector, tries, plan, generation))
    }

    fn new(selector: Map, tries: Map, plan: Arc<Plan>, generation: u32) -> Self {
        let slots = (0..plan.lpm_sets.len() as u32).collect();
        Self {
            selector,
            tries,
            current: Image {
                plan,
                slots,
                generation,
                handle: None,
            },
            rollback: None,
            last_generation: generation,
            pending_cleanup: BTreeSet::new(),
        }
    }

    pub(in crate::production_runtime_owner) fn compatible(&self, plan: &Plan) -> bool {
        layout_matches(&self.current.plan, plan)
    }

    pub(in crate::production_runtime_owner) fn generation(&self) -> u32 {
        self.current.generation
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
        drop(image);
        self.collect();
    }

    pub(in crate::production_runtime_owner) fn commit(&mut self) {
        if let Some(image) = self.rollback.take() {
            self.retire(image);
        }
    }

    pub(in crate::production_runtime_owner) fn restore(
        &mut self,
        generation: u32,
    ) -> Result<(), String> {
        if generation == self.generation() {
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
        plan: Arc<Plan>,
    ) -> Result<Option<PreparedRouting<'_>>, String> {
        if !self.compatible(&plan) {
            return Err("DNS layout requires a new domain routing map".into());
        }
        if self.current.plan.matches == plan.matches && self.current.plan.lpm_sets == plan.lpm_sets
        {
            return Ok(None);
        }
        if self.rollback.is_some() {
            return Err("uncommitted routing generation".into());
        }
        let generation = self
            .last_generation
            .checked_add(1)
            .filter(|v| *v <= ROUTING_POLICY_MAX_GENERATION)
            .ok_or_else(|| "routing cache generation exhausted".to_owned())?;
        self.collect();
        let slots = allocate(
            &self.current,
            &plan,
            self.tries.info().max_entries,
            &self.pending_cleanup,
        )?;
        check_budget(&plan, &slots)?;
        let bytes = encode(&plan, &slots.indices, generation)?;
        let next = Image {
            plan,
            slots: slots.indices,
            generation,
            handle: Some(maps::create_image(&bytes)?),
        };
        // Until selection succeeds, staged slots are unreachable. On error
        // remove only the subset installed by this transaction.
        let mut staged = PreparedRouting {
            owner: self,
            installed: Vec::new(),
            next: None,
        };
        for (index, slot) in slots.create {
            let map = maps::create_lpm_map(&next.plan.lpm_sets[index])?;
            staged
                .owner
                .tries
                .update_elem_bytes(&slot.to_ne_bytes(), &map.as_raw_fd().to_ne_bytes())
                .map_err(|e| format!("stage LPM slot {slot}: {e}"))?;
            staged.installed.push(slot);
        }
        staged.next = Some(next);
        Ok(Some(staged))
    }
}

pub(in crate::production_runtime_owner) struct PreparedRouting<'a> {
    owner: &'a mut RoutingOwner,
    next: Option<Image>,
    installed: Vec<u32>,
}

impl PreparedRouting<'_> {
    pub(in crate::production_runtime_owner) fn publish(mut self) -> Result<(), String> {
        let next = self
            .next
            .take()
            .ok_or_else(|| "missing staged policy".to_owned())?;
        next.select(&self.owner.selector)?;
        self.installed.clear();
        self.owner.last_generation = next.generation;
        self.owner.rollback = Some(std::mem::replace(&mut self.owner.current, next));
        Ok(())
    }
}

impl Drop for PreparedRouting<'_> {
    fn drop(&mut self) {
        if !self.installed.is_empty() {
            self.owner.pending_cleanup.extend(self.installed.drain(..));
            self.owner.collect();
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/production_runtime_owner/resident_routing/publication.rs"]
mod tests;
