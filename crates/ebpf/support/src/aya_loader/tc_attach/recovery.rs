use super::*;

/// Read the reserved TC netlink slots on both directions of a host interface.
pub fn aya_host_tc_recovery_slots_occupied(ifindex: u32) -> Result<bool, String> {
    use super::super::tc_netlink_query::reserved_slot_occupied;

    for direction in [TcAttachType::Ingress, TcAttachType::Egress] {
        let parent = TcHandle::from(direction).into();
        if reserved_slot_occupied(ifindex, parent)
            .map_err(|error| format!("observe reserved TC slots on ifindex {ifindex}: {error}"))?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Recover a stale TC netlink classifier at a known product attachment slot.
pub fn detach_stale_aya_tc_filter(
    target: &crate::TcAttachTarget,
    priority: u16,
    handle: u32,
    owners: &[StaleTcOwner<'_>],
    legacy_program_name: &str,
    dae0_ifindex: Option<u32>,
) -> Result<(), String> {
    use aya::programs::{links::Link, tc::SchedClassifierLink};

    with_optional_netns(target.netns.as_deref(), || {
        let ifindex = current_netns_interface_index(&target.iface)?;
        let direction = match target.direction {
            TcAttachDirection::Ingress => TcAttachType::Ingress,
            TcAttachDirection::Egress => TcAttachType::Egress,
        };
        let parent = TcHandle::from(direction);
        let location = super::super::tc_netlink_query::FilterLocation {
            ifindex,
            parent: parent.into(),
            priority,
            handle,
        };
        let Some(identity) = super::super::tc_netlink_query::filter_identity(&location)? else {
            return Ok(());
        };
        // Hold a reference to the verified program through the detach.
        let pin_path =
            |root: &Path| recovery_pin_path(root, ifindex, target.direction, priority, handle);
        let pinned_owner = owners.iter().find_map(|owner| {
            let program = SchedClassifier::from_pin(pin_path(owner.pin_root)).ok()?;
            let info = program.info().ok()?;
            if !recovery_identity_matches(&identity, info.id(), info.tag()) {
                return None;
            }
            program.fd().ok()?.try_clone().ok()
        });
        let _owner_fd = match pinned_owner {
            Some(fd) => fd,
            None => legacy_tc_owner_fd(
                &identity,
                legacy_program_name,
                dae0_ifindex,
                owners,
                pin_path,
            )
            .ok_or_else(|| {
                format!(
                    "foreign or unverified filter at {location:?}: program {}",
                    identity.program_id
                )
            })?,
        };
        SchedClassifierLink::attached(ifindex, parent, priority, handle.into(), None)
            .map_err(|error| format!("recover stale classifier at {location:?}: {error}"))?
            .detach()
            .map_err(|error| format!("detach stale classifier at {location:?}: {error}"))
    })
}

fn legacy_tc_owner_fd(
    filter: &super::super::tc_netlink_query::FilterIdentity,
    program_name: &str,
    dae0_ifindex: Option<u32>,
    owners: &[StaleTcOwner<'_>],
    pin_path: impl Fn(&Path) -> PathBuf,
) -> Option<aya::programs::ProgramFd> {
    if owners.is_empty() {
        return None;
    }
    // Old builds pinned their maps but not the TC program. Its private frozen
    // PARAM map is still referenced by the classifier after the owner exits.
    let program = aya::programs::loaded_programs()
        .filter_map(Result::ok)
        .find(|info| recovery_identity_matches(filter, info.id(), info.tag()))?;
    if program.name_as_str() != Some(crate::truncated_bpf_name(program_name)) {
        return None;
    }
    let fd = program.fd().ok()?;
    let pid = program.map_ids().ok()??.into_iter().find_map(|id| {
        let map = crate::ValidatedRuntimeMapHandle::open_by_id(id).ok()?;
        legacy_param_owner(&map, dae0_ifindex)
    })?;
    owners
        .iter()
        .any(|owner| owner.pid == pid && matches!(pin_path(owner.pin_root).try_exists(), Ok(false)))
        .then_some(fd)
}

fn legacy_param_owner(
    map: &crate::ValidatedRuntimeMapHandle,
    dae0_ifindex: Option<u32>,
) -> Option<u32> {
    use aya::maps::MapType;
    use std::mem::{offset_of, size_of};

    const BPF_F_RDONLY_PROG: u32 = 1 << 7;
    let info = map.info();
    if info.name != ".rodata"
        || info.map_type != MapType::Array as u32
        || info.key_size != 4
        || info.value_size as usize != size_of::<BpfDaeParam>()
        || info.max_entries != 1
        || info.flags & BPF_F_RDONLY_PROG == 0
    {
        return None;
    }
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", map.as_raw_fd())).ok()?;
    if !fdinfo.lines().any(|line| {
        line.strip_prefix("frozen:")
            .is_some_and(|value| value.trim() == "1")
    }) {
        return None;
    }
    let mut param = [0; size_of::<BpfDaeParam>()];
    map.lookup_elem_bytes(&0u32.to_ne_bytes(), &mut param)
        .ok()?;
    let read = |offset| u32::from_le_bytes(param[offset..offset + 4].try_into().unwrap());
    let pid = read(offset_of!(BpfDaeParam, control_plane_pid));
    let ifindex = read(offset_of!(BpfDaeParam, dae0_ifindex));
    (read(offset_of!(BpfDaeParam, abi_version)) == crate::BPF_DAE_PARAM_ABI_VERSION
        && pid != 0
        && ifindex != 0
        && dae0_ifindex.is_none_or(|expected| expected == ifindex))
    .then_some(pid)
}

pub(super) fn recovery_pin_path(
    root: &Path,
    ifindex: u32,
    direction: TcAttachDirection,
    priority: u16,
    handle: u32,
) -> PathBuf {
    root.join("tc-recovery").join(format!(
        "{ifindex}-{}-{priority}-{handle:08x}",
        direction.as_str()
    ))
}

pub(super) fn recovery_identity_matches(
    observed: &super::super::tc_netlink_query::FilterIdentity,
    program_id: u32,
    tag: u64,
) -> bool {
    observed.program_id == program_id && observed.tag == Some(tag.to_be_bytes())
}
