use std::io;
use std::mem::size_of;
use std::os::fd::{FromRawFd, OwnedFd};

use dae_ebpf_abi::{ROUTING_POLICY_DISABLED, ROUTING_POLICY_MAX_GENERATION, ROUTING_POLICY_SLOT};

use crate::{
    BPF_LPM_FULL_PREFIX_BITS, BpfDomainRouting, BpfLpmKey, BpfMatchSet, RuntimeMapUpdateDiffReport,
    ValidatedRuntimeMapHandle, apply_runtime_map_update_diff,
};

const BPF_MAP_CREATE: libc::c_uint = 0;
const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingMapEntry {
    pub index: u32,
    pub value: BpfMatchSet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LpmArrayMapEntry {
    pub index: u32,
    pub map_id: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LpmMapEntry {
    pub key: BpfLpmKey,
    pub value: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LpmMapBuildSpec {
    pub index: u32,
    pub flags: u32,
    pub max_entries: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub entries: Vec<LpmMapEntry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainRoutingMapEntry {
    pub key: [u32; 4],
    pub value: BpfDomainRouting,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoutingMapApplyReport {
    pub routing_entries_updated: usize,
    pub lpm_entries_updated: usize,
    pub lpm_maps_created: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DomainRoutingMapApplyReport {
    pub entries_updated: usize,
    pub entries_deleted: usize,
}

/// The owner already serializes policy writes. Disable cache hits before
/// touching any rule or inner LPM map. A failed update stays disabled.
/// Domain entries are independent and never advance this generation.
pub struct RoutingPolicyUpdate<'a> {
    map: &'a ValidatedRuntimeMapHandle,
    generation: u32,
}

impl<'a> RoutingPolicyUpdate<'a> {
    pub fn begin(map: &'a ValidatedRuntimeMapHandle) -> io::Result<Self> {
        let mut update = Self { map, generation: 0 };
        let info = map.info();
        if info.max_entries != ROUTING_POLICY_SLOT + 1
            || info.key_size != 4
            || info.value_size != size_of::<BpfMatchSet>() as u32
        {
            return Ok(update);
        }
        let mut slot = [0; size_of::<BpfMatchSet>()];
        map.lookup_elem_bytes(&ROUTING_POLICY_SLOT.to_ne_bytes(), &mut slot)?;
        let previous =
            u32::from_ne_bytes(slot[..4].try_into().unwrap()) & ROUTING_POLICY_MAX_GENERATION;
        update.write(ROUTING_POLICY_DISABLED | previous)?;
        // Never reuse a token within an object's lifetime. Older/32-bit
        // platforms keep the regular rule path without aligned u64 snapshots.
        if previous < ROUTING_POLICY_MAX_GENERATION && cfg!(target_pointer_width = "64") {
            update.generation = previous + 1;
        }
        Ok(update)
    }

    fn write(&self, generation: u32) -> io::Result<()> {
        let mut slot = [0; size_of::<BpfMatchSet>()];
        slot[..4].copy_from_slice(&generation.to_ne_bytes());
        self.map
            .update_elem_bytes(&ROUTING_POLICY_SLOT.to_ne_bytes(), &slot)
    }

    pub fn publish(self) -> io::Result<()> {
        if self.generation != 0 {
            self.write(self.generation)?;
        }
        Ok(())
    }
}

fn begin_policy_update<'a>(
    map: &'a ValidatedRuntimeMapHandle,
    entries: &[RoutingMapEntry],
) -> io::Result<RoutingPolicyUpdate<'a>> {
    if entries
        .iter()
        .any(|entry| entry.index >= ROUTING_POLICY_SLOT)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "routing rule index exceeds limit",
        ));
    }
    RoutingPolicyUpdate::begin(map)
}

pub fn apply_routing_maps_by_id(
    routing_map_id: u32,
    lpm_array_map_id: u32,
    routing_entries: &[RoutingMapEntry],
    lpm_entries: &[LpmArrayMapEntry],
) -> io::Result<RoutingMapApplyReport> {
    let routing_map = ValidatedRuntimeMapHandle::open_by_id(routing_map_id)?;
    let lpm_array_map = ValidatedRuntimeMapHandle::open_by_id(lpm_array_map_id)?;
    let policy = begin_policy_update(&routing_map, routing_entries)?;

    for entry in lpm_entries {
        let inner = ValidatedRuntimeMapHandle::open_by_id(entry.map_id)?;
        let key = entry.index.to_ne_bytes();
        let value = (inner.as_raw_fd() as u32).to_ne_bytes();
        lpm_array_map.update_elem_bytes(&key, &value)?;
    }

    for entry in routing_entries {
        let key = entry.index.to_ne_bytes();
        routing_map.update_elem_bytes(&key, plain_bytes(&entry.value))?;
    }

    policy.publish()?;
    Ok(RoutingMapApplyReport {
        routing_entries_updated: routing_entries.len(),
        lpm_entries_updated: lpm_entries.len(),
        lpm_maps_created: 0,
    })
}

pub fn apply_routing_maps_with_lpm_build_by_id(
    routing_map_id: u32,
    lpm_array_map_id: u32,
    routing_entries: &[RoutingMapEntry],
    lpm_entries: &[LpmArrayMapEntry],
    lpm_maps: &[LpmMapBuildSpec],
) -> io::Result<RoutingMapApplyReport> {
    let routing_map = ValidatedRuntimeMapHandle::open_by_id(routing_map_id)?;
    let lpm_array_map = ValidatedRuntimeMapHandle::open_by_id(lpm_array_map_id)?;
    let policy = begin_policy_update(&routing_map, routing_entries)?;
    let mut created_lpm_maps = Vec::with_capacity(lpm_maps.len());

    for spec in lpm_maps {
        let inner = create_lpm_trie_map(spec)?;
        for entry in &spec.entries {
            inner.update_elem_bytes(plain_bytes(&entry.key), plain_bytes(&entry.value))?;
        }
        let key = spec.index.to_ne_bytes();
        let value = (inner.as_raw_fd() as u32).to_ne_bytes();
        lpm_array_map.update_elem_bytes(&key, &value)?;
        created_lpm_maps.push(inner);
    }

    for entry in lpm_entries {
        let inner = ValidatedRuntimeMapHandle::open_by_id(entry.map_id)?;
        let key = entry.index.to_ne_bytes();
        let value = (inner.as_raw_fd() as u32).to_ne_bytes();
        lpm_array_map.update_elem_bytes(&key, &value)?;
    }

    for entry in routing_entries {
        let key = entry.index.to_ne_bytes();
        routing_map.update_elem_bytes(&key, plain_bytes(&entry.value))?;
    }

    policy.publish()?;
    Ok(RoutingMapApplyReport {
        routing_entries_updated: routing_entries.len(),
        lpm_entries_updated: lpm_entries.len() + lpm_maps.len(),
        lpm_maps_created: created_lpm_maps.len(),
    })
}

pub fn apply_domain_routing_map_by_id(
    map_id: u32,
    updates: &[DomainRoutingMapEntry],
    deletes: &[[u32; 4]],
) -> io::Result<DomainRoutingMapApplyReport> {
    let map = ValidatedRuntimeMapHandle::open_by_id(map_id)?;
    apply_domain_entries(&map, updates, deletes)
}

impl ValidatedRuntimeMapHandle {
    pub fn apply_domain_routes(
        &self,
        updates: &[DomainRoutingMapEntry],
        deletes: &[[u32; 4]],
    ) -> io::Result<DomainRoutingMapApplyReport> {
        apply_domain_entries(self, updates, deletes)
    }

    /// Under the owner's write permit, replace a different address with a
    /// presumed new one. Never trust the userspace mirror for rollback.
    pub fn replace_new_domain_route(
        &self,
        entry: &DomainRoutingMapEntry,
        retired: &[u32; 4],
    ) -> io::Result<()> {
        if entry.key == *retired || !self.supports_conditional_insert() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid domain replacement",
            ));
        }
        let width = domain_value_width(self.info().value_size, std::slice::from_ref(entry))?;
        replace_domain_route(self, entry, width, || {
            self.delete_elem_bytes(plain_bytes(retired))
        })
    }
}

fn domain_value_width(value_size: u32, updates: &[DomainRoutingMapEntry]) -> io::Result<usize> {
    let width = value_size as usize;
    if !matches!(width, 32 | 128)
        || (width == 32
            && updates
                .iter()
                .any(|e| e.value.bitmap[8..].iter().any(|&word| word != 0)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "incompatible domain bitmap width",
        ));
    }
    Ok(width)
}

// Only the DNS domain transaction path contributes to these counters.
// A failed operation and the subsequent rollback are both counted.
static DOMAIN_CALLS: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Attempted domain element operations in lookup, update and delete order.
pub fn domain_element_operations() -> [u64; 3] {
    DOMAIN_CALLS
        .each_ref()
        .map(|n| n.load(std::sync::atomic::Ordering::Relaxed))
}

// The last operation never needs a snapshot. A successful NOEXIST proves
// absence at insertion time, even when an earlier repair left an orphan.
// LRU pressure can still evict unrelated keys, as with a normal BPF_ANY write.
fn replace_domain_route(
    map: &ValidatedRuntimeMapHandle,
    entry: &DomainRoutingMapEntry,
    width: usize,
    retire: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let key = plain_bytes(&entry.key);
    let value = &plain_bytes(&entry.value)[..width];
    DOMAIN_CALLS[1].fetch_add(1, Relaxed);
    let previous = match map.insert_if_absent(key, value) {
        Ok(()) => None,
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
            let snapshot = domain_snapshot(map, &entry.key, width)?;
            DOMAIN_CALLS[1].fetch_add(1, Relaxed);
            map.update_elem_bytes(key, value)?;
            snapshot
        }
        Err(error) => return Err(error),
    };
    DOMAIN_CALLS[2].fetch_add(1, Relaxed);
    if let Err(error) = retire()
        && error.raw_os_error() != Some(libc::ENOENT)
    {
        return Err(domain_routing_apply_error(
            error,
            rollback_domain_routing_snapshot(map, &[(entry.key, previous)]),
        ));
    }
    Ok(())
}

fn domain_snapshot(
    map: &ValidatedRuntimeMapHandle,
    key: &[u32; 4],
    width: usize,
) -> io::Result<Option<[u8; size_of::<BpfDomainRouting>()]>> {
    let mut old_value = [0_u8; size_of::<BpfDomainRouting>()];
    DOMAIN_CALLS[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match map.lookup_elem_bytes(plain_bytes(key), &mut old_value[..width]) {
        Ok(()) => Ok(Some(old_value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

fn apply_domain_entries(
    map: &ValidatedRuntimeMapHandle,
    updates: &[DomainRoutingMapEntry],
    deletes: &[[u32; 4]],
) -> io::Result<DomainRoutingMapApplyReport> {
    let width = domain_value_width(map.info().value_size, updates)?;
    // A single syscall has no earlier writes to undo.
    if let ([entry], []) = (updates, deletes) {
        DOMAIN_CALLS[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        map.update_elem_bytes(plain_bytes(&entry.key), &plain_bytes(&entry.value)[..width])?;
        return Ok(DomainRoutingMapApplyReport {
            entries_updated: 1,
            entries_deleted: 0,
        });
    }
    let mut snapshots = Vec::with_capacity(updates.len().saturating_add(deletes.len()));
    let mut seen =
        std::collections::HashSet::with_capacity(updates.len().saturating_add(deletes.len()));
    for key in updates
        .iter()
        .map(|entry| entry.key)
        .chain(deletes.iter().copied())
    {
        if !seen.insert(key) {
            continue;
        }
        snapshots.push((key, domain_snapshot(map, &key, width)?));
    }

    for entry in updates {
        DOMAIN_CALLS[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Err(err) =
            map.update_elem_bytes(plain_bytes(&entry.key), &plain_bytes(&entry.value)[..width])
        {
            return Err(domain_routing_apply_error(
                err,
                rollback_domain_routing_snapshot(map, &snapshots),
            ));
        }
    }
    for key in deletes {
        DOMAIN_CALLS[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Err(err) = map.delete_elem_bytes(plain_bytes(key))
            && err.raw_os_error() != Some(libc::ENOENT)
        {
            return Err(domain_routing_apply_error(
                err,
                rollback_domain_routing_snapshot(map, &snapshots),
            ));
        }
    }
    Ok(DomainRoutingMapApplyReport {
        entries_updated: updates.len(),
        entries_deleted: deletes.len(),
    })
}

fn rollback_domain_routing_snapshot(
    map: &ValidatedRuntimeMapHandle,
    snapshots: &[([u32; 4], Option<[u8; size_of::<BpfDomainRouting>()]>)],
) -> io::Result<()> {
    let mut first_error = None;
    for (key, old_value) in snapshots.iter().rev() {
        DOMAIN_CALLS[if old_value.is_some() { 1 } else { 2 }]
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let result = match old_value {
            Some(old_value) => map.update_elem_bytes(
                plain_bytes(key),
                &old_value[..map.info().value_size as usize],
            ),
            None => map.delete_elem_bytes(plain_bytes(key)),
        };
        if let Err(error) = result
            && (old_value.is_some() || error.raw_os_error() != Some(libc::ENOENT))
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn domain_routing_apply_error(operation: io::Error, rollback: io::Result<()>) -> io::Error {
    match rollback {
        Ok(()) => operation,
        Err(rollback) => io::Error::other(format!(
            "domain routing map operation failed: {operation}; rollback also failed: {rollback}"
        )),
    }
}

pub fn apply_domain_routing_map_diff_by_id(
    map_id: u32,
    current: &[DomainRoutingMapEntry],
    desired: &[DomainRoutingMapEntry],
) -> io::Result<RuntimeMapUpdateDiffReport> {
    let map = ValidatedRuntimeMapHandle::open_by_id(map_id)?;
    // Plan the entire diff before writing. Both entry points validate bitmap
    // width and restore the touched keys on a partial kernel failure.
    let mut updates = Vec::new();
    let mut deletes = Vec::new();
    let report = apply_runtime_map_update_diff(
        current.iter().map(|entry| (entry.key, entry.value)),
        desired.iter().map(|entry| (entry.key, entry.value)),
        |&key, &value| {
            updates.push(DomainRoutingMapEntry { key, value });
            Ok(())
        },
        |&key| {
            deletes.push(key);
            Ok(())
        },
    )?;
    apply_domain_entries(&map, &updates, &deletes)?;
    Ok(report)
}

fn plain_bytes<T>(value: &T) -> &[u8] {
    // SAFETY: The caller only passes repr(C)/plain-old-data keys or values used by
    // the kernel BPF ABI. The returned slice is tied to the input reference.
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
}

fn create_lpm_trie_map(spec: &LpmMapBuildSpec) -> io::Result<ValidatedRuntimeMapHandle> {
    if spec.key_size != size_of::<BpfLpmKey>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "bad LPM key size for index {}: got {}, want {}",
                spec.index,
                spec.key_size,
                size_of::<BpfLpmKey>()
            ),
        ));
    }
    if spec.value_size != size_of::<u32>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "bad LPM value size for index {}: got {}, want {}",
                spec.index,
                spec.value_size,
                size_of::<u32>()
            ),
        ));
    }
    if spec.max_entries == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad LPM max entries for index {}: got 0", spec.index),
        ));
    }
    if spec.entries.len() > spec.max_entries as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "too many LPM entries for index {}: got {}, max {}",
                spec.index,
                spec.entries.len(),
                spec.max_entries
            ),
        ));
    }
    if let Some(entry) = spec
        .entries
        .iter()
        .find(|entry| entry.key.prefix_len > BPF_LPM_FULL_PREFIX_BITS)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "bad LPM prefix length for index {}: got {}, max {}",
                spec.index, entry.key.prefix_len, BPF_LPM_FULL_PREFIX_BITS
            ),
        ));
    }

    let mut attr = BpfMapCreateAttr {
        map_type: BPF_MAP_TYPE_LPM_TRIE,
        key_size: spec.key_size,
        value_size: spec.value_size,
        max_entries: spec.max_entries,
        map_flags: spec.flags,
        ..BpfMapCreateAttr::default()
    };
    attr.map_name[..12].copy_from_slice(b"dae_lpm_rust");
    // SAFETY: The attr pointer references a fully initialized BPF_MAP_CREATE
    // payload for the duration of the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            &attr as *const BpfMapCreateAttr,
            size_of::<BpfMapCreateAttr>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful BPF_MAP_CREATE returns a new owned file descriptor.
    ValidatedRuntimeMapHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    map_ifindex: u32,
    btf_fd: u32,
    btf_key_type_id: u32,
    btf_value_type_id: u32,
    btf_vmlinux_value_type_id: u32,
    map_extra: u64,
}

#[cfg(test)]
#[path = "../tests/unit/routing_maps.rs"]
mod tests;
