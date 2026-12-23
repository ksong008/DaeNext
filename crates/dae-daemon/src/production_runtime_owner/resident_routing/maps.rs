use std::{
    collections::BTreeSet,
    io,
    mem::size_of,
    net::IpAddr,
    os::fd::{FromRawFd, OwnedFd},
};

use dae_config::Config;
use dae_core_types::OutboundIndex;
use dae_ebpf_support::{
    RuntimeMapInfo, RuntimeMapSnapshot, ValidatedRuntimeMapHandle,
    runtime_map_name_matches as support_runtime_map_name_matches,
};
use dae_resident_dataplane::facade::{PolicyError, PolicyErrorKind};
use dae_routing::IpPrefix;
use serde_json::{Value, json};

use super::lpm_batch::update_lpm_batch;
use super::types::OutboundConnectivityEntry;
use super::{
    BPF_F_NO_PREALLOC, BPF_MAP_CREATE, BPF_MAP_TYPE_LPM_TRIE, CONNECTIVITY_IP_VERSION_4,
    CONNECTIVITY_IP_VERSION_6, CONNECTIVITY_L4_TCP, CONNECTIVITY_L4_UDP,
    CONNECTIVITY_L4_UDP_LEGACY, LPM_KEY_SIZE, LPM_MAX_ENTRIES, LPM_VALUE_SIZE,
    UNUSED_LPM_TYPE_NAME,
};
use dae_resident_dataplane::facade::SharedResidentIpPrefixSet;

pub(super) fn update_lpm_array_map(
    lpm_array_map: &ValidatedRuntimeMapHandle,
    lpm_sets: &[SharedResidentIpPrefixSet],
    previous: Option<&[SharedResidentIpPrefixSet]>,
) -> Result<(), String> {
    if lpm_array_map.info().map_type != 12
        || lpm_array_map.info().max_entries != dae_ebpf_support::abi::MAX_LPM_NUM
    {
        return Err("incompatible resident lpm_array_map capacity or type".into());
    }
    for (index, prefixes) in lpm_sets.iter().enumerate() {
        if previous.and_then(|sets| sets.get(index)) == Some(prefixes) {
            continue;
        }
        let inner = create_lpm_map(prefixes)?;
        let key = (index as u32).to_ne_bytes();
        let value = (inner.as_raw_fd() as u32).to_ne_bytes();
        lpm_array_map
            .update_elem_bytes(&key, &value)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

pub(super) fn update_outbound_connectivity_map(
    connectivity_map: &ValidatedRuntimeMapHandle,
    config: &Config,
) -> Result<Value, String> {
    let outbound_ids = resident_user_outbound_ids(config);
    let entries = resident_outbound_connectivity_entries(config);
    let desired_keys = entries
        .iter()
        .map(|entry| [entry.outbound, entry.l4proto, entry.ipversion])
        .collect::<BTreeSet<_>>();
    let mut desired = Vec::new();
    let mut written = Vec::new();
    let mut skipped = Vec::new();
    let mut current = std::collections::HashMap::new();
    connectivity_map
        .visit_entries(|key, value| {
            current.insert(key.to_vec(), value.to_vec());
            Ok(())
        })
        .map_err(|error| error.to_string())?;
    let alive = 1_u32.to_ne_bytes();
    for entry in entries {
        let key = [entry.outbound, entry.l4proto, entry.ipversion];
        let item = json!({
            "outbound": entry.outbound,
            "l4proto": entry.l4proto,
            "ipversion": entry.ipversion,
            "alive": true,
        });
        desired.push(item.clone());
        if current
            .get(key.as_slice())
            .is_some_and(|value| value.as_slice() == alive)
        {
            skipped.push(item);
            continue;
        }
        connectivity_map
            .update_elem_bytes(&key, &alive)
            .map_err(|err| err.to_string())?;
        written.push(item);
    }
    let mut deleted = Vec::new();
    for key in current.keys() {
        let [outbound, l4proto, ipversion] = key.as_slice() else {
            continue;
        };
        let key = [*outbound, *l4proto, *ipversion];
        if desired_keys.contains(&key) {
            continue;
        }
        if let Err(err) = connectivity_map.delete_elem_bytes(&key)
            && err.raw_os_error() != Some(libc::ENOENT)
        {
            return Err(err.to_string());
        }
        deleted.push(json!({
            "outbound": key[0],
            "l4proto": key[1],
            "ipversion": key[2],
        }));
    }
    Ok(json!({
        "status": "pass",
        "outbound_count": outbound_ids.len(),
        "entry_count": desired.len(),
        "written_count": written.len(),
        "skipped_count": skipped.len(),
        "deleted_count": deleted.len(),
        "desired_entries": desired,
        "entries": written,
        "skipped_entries": skipped,
        "deleted_entries": deleted,
        "scope": "resident runtime seeds user-defined outbound connectivity because compatibility control-plane alive callbacks are not running in the Rust resident production daemon",
    }))
}

pub(super) fn resident_user_outbound_ids(config: &Config) -> Vec<u8> {
    config
        .group
        .iter()
        .enumerate()
        .filter_map(|(index, _)| {
            let outbound = index + OutboundIndex::USER_DEFINED_MIN.value() as usize;
            (outbound <= OutboundIndex::USER_DEFINED_MAX.value() as usize).then_some(outbound as u8)
        })
        .collect()
}

pub(super) fn resident_outbound_connectivity_entries(
    config: &Config,
) -> Vec<OutboundConnectivityEntry> {
    let mut entries = Vec::new();
    for outbound in resident_user_outbound_ids(config) {
        for l4proto in [
            CONNECTIVITY_L4_TCP,
            CONNECTIVITY_L4_UDP,
            CONNECTIVITY_L4_UDP_LEGACY,
        ] {
            for ipversion in [CONNECTIVITY_IP_VERSION_4, CONNECTIVITY_IP_VERSION_6] {
                entries.push(OutboundConnectivityEntry {
                    outbound,
                    l4proto,
                    ipversion,
                });
            }
        }
    }
    entries
}

pub(super) fn allocation_error(operation: &str, err: io::Error) -> PolicyError {
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOMEM | libc::EAGAIN | libc::ENOSPC)
    ) {
        PolicyError::new(
            PolicyErrorKind::MemoryBusy,
            format!("resident policy allocation temporarily unavailable: {operation}: {err}"),
        )
    } else {
        format!("{operation}: {err}").into()
    }
}

pub(in crate::production_runtime_owner) fn create_domain_map(
    capacity: u32,
    compact: bool,
) -> Result<ValidatedRuntimeMapHandle, PolicyError> {
    let fd = create_bpf_map(CreateBpfMapSpec {
        name: "domain_routing_map",
        map_type: 9,
        key_size: 16,
        value_size: if compact { 32 } else { 128 },
        max_entries: capacity,
        map_flags: 0,
    })
    .map_err(|e| allocation_error("create domain routing map", e))?;
    ValidatedRuntimeMapHandle::from_owned_fd(fd).map_err(|e| e.to_string().into())
}

pub(super) fn create_image(bytes: &[u8]) -> Result<ValidatedRuntimeMapHandle, PolicyError> {
    let fd = create_bpf_map(CreateBpfMapSpec {
        name: "routing_image",
        map_type: 2, // BPF_MAP_TYPE_ARRAY
        key_size: 4,
        value_size: bytes.len() as u32,
        max_entries: 1,
        map_flags: 0,
    })
    .map_err(|e| allocation_error("create routing image", e))?;
    let map = ValidatedRuntimeMapHandle::from_owned_fd(fd).map_err(|e| e.to_string())?;
    map.update_elem_bytes(&0u32.to_ne_bytes(), bytes)
        .map_err(|e| allocation_error("fill routing image", e))?;
    Ok(map)
}

pub(super) fn create_lpm_map(
    prefixes: &[IpPrefix],
) -> Result<ValidatedRuntimeMapHandle, PolicyError> {
    let map = ValidatedRuntimeMapHandle::from_owned_fd(
        create_bpf_map(CreateBpfMapSpec {
            name: UNUSED_LPM_TYPE_NAME,
            map_type: BPF_MAP_TYPE_LPM_TRIE,
            key_size: LPM_KEY_SIZE,
            value_size: LPM_VALUE_SIZE,
            max_entries: LPM_MAX_ENTRIES,
            map_flags: BPF_F_NO_PREALLOC,
        })
        .map_err(|err| allocation_error("create resident LPM trie map failed", err))?,
    )
    .map_err(|err| format!("create resident LPM trie map failed: {err}"))?;
    let one = 1_u32.to_ne_bytes();
    let mut batch_supported = true;
    for chunk in prefixes.chunks(512) {
        if batch_supported && chunk.len() > 1 {
            match update_lpm_batch(&map, chunk) {
                Ok(()) => continue,
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    batch_supported = false;
                }
                Err(error) => {
                    return Err(allocation_error(
                        "batch update resident LPM trie map failed",
                        error,
                    ));
                }
            }
        }
        // Unsupported kernels retain the scalar path. Reapplying a partially
        // completed batch is safe: this new inner map has not been published.
        for prefix in chunk {
            let key = prefix_to_lpm_key(prefix);
            map.update_elem_bytes(&key, &one)
                .map_err(|err| allocation_error("update resident LPM trie map failed", err))?;
        }
    }
    Ok(map)
}

pub(super) fn prefix_to_lpm_key(prefix: &IpPrefix) -> [u8; 20] {
    let mut key = [0_u8; 20];
    let (bytes, bits) = match prefix.addr() {
        IpAddr::V4(addr) => (addr.to_ipv6_mapped().octets(), prefix.bits() as u32 + 96),
        IpAddr::V6(addr) => (addr.octets(), prefix.bits() as u32),
    };
    key[..4].copy_from_slice(&bits.to_ne_bytes());
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        key[4 + index * 4..8 + index * 4].copy_from_slice(&word.to_ne_bytes());
    }
    key
}

#[cfg(test)]
#[path = "../../../tests/unit/production_runtime_owner/resident_routing/maps/batch.rs"]
mod batch_tests;

pub(super) fn ensure_map_contract(
    info: &RuntimeMapInfo,
    name: &str,
    key_size: u32,
    value_size: u32,
) -> Result<(), String> {
    if !runtime_map_name_matches(&info.name, name)
        || info.key_size != key_size
        || info.value_size != value_size
    {
        return Err(format!(
            "map contract mismatch: expected {name} key_size={key_size} value_size={value_size}; got name={} key_size={} value_size={}",
            info.name, info.key_size, info.value_size
        ));
    }
    Ok(())
}

pub(super) fn open_unique_map(
    snapshot: &RuntimeMapSnapshot,
    ids: &[u32],
    name: &str,
) -> Result<ValidatedRuntimeMapHandle, String> {
    let candidates = snapshot.all_by_name_in_ids(ids, name);
    if candidates.len() != 1 {
        return Err(format!(
            "expected exactly one resident map {name}, found {}",
            candidates.len()
        ));
    }
    open_map_info(candidates[0])
}

pub(super) fn open_optional_unique_map(
    snapshot: &RuntimeMapSnapshot,
    ids: &[u32],
    name: &str,
) -> Result<Option<ValidatedRuntimeMapHandle>, String> {
    let candidates = snapshot.all_by_name_in_ids(ids, name);
    if candidates.len() > 1 {
        return Err(format!(
            "expected at most one resident map {name}, found {}",
            candidates.len()
        ));
    }
    candidates
        .first()
        .map(|info| open_map_info(info))
        .transpose()
}

pub(super) fn open_latest_map_in_ids(
    snapshot: &RuntimeMapSnapshot,
    ids: &[u32],
    name: &str,
) -> Result<Option<ValidatedRuntimeMapHandle>, String> {
    snapshot
        .latest_by_name_in_ids(ids, name)
        .map(open_map_info)
        .transpose()
}

pub(super) fn open_all_maps(
    snapshot: &RuntimeMapSnapshot,
    ids: &[u32],
    name: &str,
) -> Result<Vec<ValidatedRuntimeMapHandle>, String> {
    snapshot
        .all_by_name_in_ids(ids, name)
        .into_iter()
        .map(open_map_info)
        .collect()
}

pub(super) fn runtime_map_name_matches(actual: &str, expected: &str) -> bool {
    support_runtime_map_name_matches(actual, expected)
}

fn open_map_info(info: &RuntimeMapInfo) -> Result<ValidatedRuntimeMapHandle, String> {
    let map = ValidatedRuntimeMapHandle::open_by_id(info.id).map_err(|err| err.to_string())?;
    if map.info() != info {
        return Err(format!(
            "map identity changed while opening id {}: snapshot={info:?} opened={:?}",
            info.id,
            map.info()
        ));
    }
    Ok(map)
}

pub(super) fn map_json(info: &RuntimeMapInfo) -> Value {
    json!({
        "id": info.id,
        "name": info.name,
        "map_type": info.map_type,
        "key_size": info.key_size,
        "value_size": info.value_size,
        "max_entries": info.max_entries,
        "flags": info.flags,
    })
}

#[derive(Clone, Copy, Debug)]
struct CreateBpfMapSpec {
    name: &'static str,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

fn create_bpf_map(spec: CreateBpfMapSpec) -> io::Result<OwnedFd> {
    let mut attr = BpfMapCreateAttr {
        map_type: spec.map_type,
        key_size: spec.key_size,
        value_size: spec.value_size,
        max_entries: spec.max_entries,
        map_flags: spec.map_flags,
        ..BpfMapCreateAttr::default()
    };
    let name = spec.name.as_bytes();
    let copy_len = name.len().min(attr.map_name.len() - 1);
    attr.map_name[..copy_len].copy_from_slice(&name[..copy_len]);
    // SAFETY: attr points to a repr(C) BPF_MAP_CREATE attribute block whose
    // fields are initialized above and the kernel copies it during syscall.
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
    // SAFETY: fd is a fresh descriptor returned by the successful bpf syscall
    // and is transferred into OwnedFd exactly once.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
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
