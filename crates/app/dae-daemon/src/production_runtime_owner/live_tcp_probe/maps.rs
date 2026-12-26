use std::os::fd::AsRawFd;

use dae_datapath::{active_tcp_routing_fallback_value, active_tcp_routing_map_contract};
use dae_ebpf_support::{RuntimeMapInfo, ValidatedRuntimeMapHandle, map_ids, map_info, open_map_fd};
use serde_json::{Value, json};

pub(in crate::production_runtime_owner) fn update_routing_map(
    before_map_ids: &[u32],
    so_mark: u32,
) -> Result<(Value, u32), String> {
    let contract = active_tcp_routing_map_contract(so_mark);
    let (fd, _, new_map_ids) = open_unique_new_map(
        before_map_ids,
        contract.map_name,
        contract.key_size,
        contract.value_size,
    )
    .map_err(|err| err.to_string())?;
    update_routing_map_fd(
        ValidatedRuntimeMapHandle::from_owned_fd(fd).map_err(|err| err.to_string())?,
        new_map_ids,
        so_mark,
        "new_attached_map",
    )
}

pub(in crate::production_runtime_owner) fn update_existing_routing_map(
    map_id: u32,
    so_mark: u32,
) -> Result<(Value, u32), String> {
    let map = ValidatedRuntimeMapHandle::open_by_id(map_id).map_err(|err| err.to_string())?;
    update_routing_map_fd(map, Vec::new(), so_mark, "native_loaded_map")
}

fn update_routing_map_fd(
    map: ValidatedRuntimeMapHandle,
    new_map_ids: Vec<u32>,
    so_mark: u32,
    source: &str,
) -> Result<(Value, u32), String> {
    let contract = active_tcp_routing_map_contract(so_mark);
    let info = map.info();
    if info.name != contract.map_name
        || info.key_size != contract.key_size
        || info.value_size != contract.value_size
    {
        return Err(format!(
            "routing map contract mismatch: name={} key_size={} value_size={}",
            info.name, info.key_size, info.value_size
        ));
    }
    let key = contract.key.to_ne_bytes();
    let value = active_tcp_routing_fallback_value(&contract);
    let policy = dae_ebpf_support::routing_maps::RoutingPolicyUpdate::begin(&map)
        .map_err(|err| err.to_string())?;
    map.update_elem_bytes(&key, &value)
        .map_err(|err| err.to_string())?;
    policy.publish().map_err(|err| err.to_string())?;
    Ok((
        json!({
            "status": "pass",
            "map": map_json(info),
            "new_map_ids": new_map_ids,
            "source": source,
            "key": contract.key,
            "match_type": "Fallback",
            "match_type_value": contract.match_type,
            "outbound": contract.outbound,
            "mark": contract.mark,
            "must": contract.must,
        }),
        info.id,
    ))
}

fn open_unique_new_map(
    before_map_ids: &[u32],
    name: &str,
    key_size: u32,
    value_size: u32,
) -> std::io::Result<(std::os::fd::OwnedFd, RuntimeMapInfo, Vec<u32>)> {
    let current = map_ids()?;
    let new_map_ids = current
        .iter()
        .copied()
        .filter(|id| !before_map_ids.contains(id))
        .collect::<Vec<_>>();
    let mut candidates = Vec::new();
    for id in &new_map_ids {
        let fd = open_map_fd(*id)?;
        let info = map_info(fd.as_raw_fd())?;
        if info.name == name && info.key_size == key_size && info.value_size == value_size {
            candidates.push((fd, info));
        }
    }
    if candidates.len() != 1 {
        return Err(std::io::Error::other(format!(
            "expected exactly one new map {name}, found {}",
            candidates.len()
        )));
    }
    let (fd, info) = candidates.remove(0);
    Ok((fd, info, new_map_ids))
}

fn map_json(info: &RuntimeMapInfo) -> Value {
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
