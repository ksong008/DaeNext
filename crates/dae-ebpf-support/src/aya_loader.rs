use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use aya::maps::{Map, MapData, MapType, RingBuf};
use aya::programs::{
    CgroupAttachMode, CgroupSock, CgroupSockAddr, LinkOrder, Program, ProgramError, ProgramId,
    SchedClassifier, SkLookup, TcAttach, TcAttachType,
    links::FdLink,
    tc::{self, NlOptions, SchedClassifierLinkId},
};
use aya::util::KernelVersion;

use crate::{
    AttachBackend, BpfDaeParam, BpfTproxyMetrics, BpfUdpStateMetrics, DaeCgroupAttachLine,
    DaeCgroupProgramKind, LoaderBackend, RuntimeMapRole, TcAttachDirection, TcNativeAttachSpec,
    TcxAttachOrder, map_catalog, pinned_reuse_maps, trace_core_sideload_gate_report,
};

mod types;
pub use self::types::*;
mod load_object;
pub use self::load_object::*;
mod trace;
pub use self::trace::*;
mod retained_links;
mod tc_attach;
mod tc_netlink_query;
pub use self::tc_attach::*;
mod tcx_order;
use self::tcx_order::*;
mod cgroup;
pub use self::cgroup::*;
mod cgroup_preflight;
pub use self::cgroup_preflight::*;
mod netns;
use self::netns::*;
mod lpm_pinning;
use self::lpm_pinning::LoadPinTransaction;
pub use self::lpm_pinning::*;
mod target_btf;
pub use self::target_btf::*;
mod report;
pub use self::report::*;
mod common_helpers;
use self::common_helpers::*;
mod map_metrics;
pub use self::map_metrics::*;

#[cfg(test)]
#[path = "../tests/unit/aya_loader/object_contract_tests.rs"]
mod object_contract_tests;
#[cfg(test)]
#[path = "../tests/unit/aya_loader/upgrade_tests.rs"]
mod upgrade_tests;

mod capability_probe;
pub use self::capability_probe::*;

mod link_metadata;
pub use self::link_metadata::*;

#[cfg(test)]
#[path = "../tests/unit/aya_loader/listener_lifecycle_tests.rs"]
mod listener_lifecycle_tests;

#[cfg(test)]
#[path = "../tests/unit/aya_loader/udp_direction_tests.rs"]
mod udp_direction_tests;

#[cfg(test)]
#[path = "../tests/unit/aya_loader/redirect_pressure_tests.rs"]
mod redirect_pressure_tests;

#[cfg(test)]
#[path = "../tests/unit/aya_loader/udp_timer_capacity_tests.rs"]
mod udp_timer_capacity_tests;

pub fn attach_reassembled_udp_lookup(
    loaded: &mut AyaUserspaceLoadedObject,
    netns: &fs::File,
) -> Result<(), String> {
    let name = "tproxy_udp_reassembled";
    let program: &mut SkLookup = loaded
        .ebpf
        .program_mut(name)
        .ok_or_else(|| format!("native eBPF program {name} is missing"))?
        .try_into()
        .map_err(|error| format!("native eBPF program {name} type: {error}"))?;
    program
        .load()
        .map_err(|error| format!("load native UDP socket lookup: {error:?}"))?;
    program
        .attach(netns)
        .map_err(|error| format!("attach native UDP socket lookup to proxy namespace: {error}"))?;
    Ok(())
}
