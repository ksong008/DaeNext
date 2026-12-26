pub mod abi;
pub mod admission;
pub mod attach;
#[cfg(feature = "aya-loader")]
pub mod aya_loader;
pub mod bpf_error;
pub mod capability;
pub mod cgroup;
pub mod cgroup_query;
pub mod connectivity;
pub mod kernel;
pub mod kernel_program;
pub mod kernel_program_packet;
pub mod kernel_program_trace;
pub mod loader;
pub mod map_diff;
pub mod maps;
pub mod param;
pub mod param_loader;
pub mod param_object;
pub mod routing_maps;
pub mod runtime_decision;
pub mod runtime_maps;
pub mod sockmap;
pub mod temporary_map;
pub mod temporary_program;
pub mod tproxy_listener;

#[cfg(all(test, feature = "aya-loader"))]
#[path = "../tests/support/native_bpf.rs"]
mod native_bpf_test_support;

#[cfg(test)]
#[path = "../tests/unit/admission.rs"]
mod admission_tests;
#[cfg(test)]
#[path = "../tests/unit/cgroup.rs"]
mod cgroup_tests;
#[cfg(test)]
#[path = "../tests/unit/kernel_program_packet.rs"]
mod kernel_program_packet_tests;
#[cfg(test)]
#[path = "../tests/unit/kernel_program.rs"]
mod kernel_program_tests;
#[cfg(test)]
#[path = "../tests/unit/kernel_program_trace.rs"]
mod kernel_program_trace_tests;
#[cfg(test)]
#[path = "../tests/unit/runtime_decision.rs"]
mod runtime_decision_tests;
#[cfg(test)]
#[path = "../tests/unit/ebpf_support.rs"]
mod tests;

pub use self::abi::{
    BASIC_FEATURE_VERSION, BPF_DAE_PARAM_ABI_VERSION, BPF_LOOP_FEATURE_VERSION,
    BPF_LPM_FULL_PREFIX_BITS, BPF_LPM_IPV4_MAPPED_PREFIX_BITS, BPF_LPM_MAC_OFFSET,
    BPF_TIMER_FEATURE_VERSION, BpfAbiContract, BpfDaeParam, BpfDomainRouting, BpfIpBytes,
    BpfLpmKey, BpfMatchSet, BpfOutboundConnectivityQuery, BpfPidPname, BpfRedirectEntry,
    BpfRedirectKey, BpfRoutingResult, BpfTproxyMetrics, BpfTuplesKey, BpfUdpConnState,
    BpfUdpStateMetrics, CHECKSUM_FEATURE_VERSION, LINK_HDR_LEN_ETHERNET, LINK_HDR_LEN_NONE,
    MATCH_TYPE_DOMAIN_SET, MATCH_TYPE_DSCP, MATCH_TYPE_FALLBACK, MATCH_TYPE_IP_SET,
    MATCH_TYPE_IP_VERSION, MATCH_TYPE_L4_PROTO, MATCH_TYPE_MAC, MATCH_TYPE_PORT,
    MATCH_TYPE_PROCESS_NAME, MATCH_TYPE_SOURCE_IP_SET, MATCH_TYPE_SOURCE_PORT, MAX_MATCH_SET_LEN,
    REDIRECT_TRACK_ABI_VERSION, SK_ASSIGN_FEATURE_VERSION, TASK_COMM_LEN, TPROXY_MARK,
    UDP_STATE_IDLE_TIMEOUT_NS_DEFAULT, UDP_STATE_SATURATION_POLICY_FAIL_CLOSED, bpf_abi_contract,
    redirect_runtime_generation,
};
pub use self::loader::{
    LoaderBackend, LoaderContract, PinnedMapAction, loader_contract, pinned_map_action,
};
pub use admission::{
    NativeBackendAdmissionCheck, NativeBackendAdmissionEvidence, NativeBackendAdmissionReport,
    OptionalAdmissionEvidence, native_backend_admission_report, native_backend_required_checks,
};
pub use attach::{
    AttachBackend, AttachBackendAvailability, AttachBackendPlan, DaeTcAttachLine,
    DaeTcAttachMatrixInput, DaeTcAttachRole, ETH_P_ALL, TCX_ATTACH_FEATURE_VERSION,
    TcAttachBackendReport, TcAttachDirection, TcAttachLayer, TcAttachSectionPrefix, TcAttachTarget,
    TcBpfAttachSpec, TcCommandSpec, TcNativeAttachSpec, TcxAttachOrder, dae_tc_attach_matrix,
    plan_attach_backend, tc_handle,
};
#[cfg(feature = "aya-loader")]
pub use aya_loader::{
    AyaCgroupAttachDetachReport, AyaCgroupAttachPreflightLine, AyaCgroupAttachPreflightReport,
    AyaCgroupProgramIdentity, AyaLoadedMapSpec, AyaMapSpecMismatch, AyaNativeRuntimePinReport,
    AyaPinnedObject, AyaPnameBtfOffsets, AyaTargetBtfReport, AyaTargetBtfSelection,
    AyaTargetBtfSource, AyaTcAttachDetachReport, AyaTcxAttachAnchor, AyaTcxBindingSnapshot,
    AyaTcxProgramOrderEntry, AyaTraceAttachRingbufSmokeOptions, AyaTraceAttachRingbufSmokeReport,
    AyaTraceAttachSmokeTrigger, AyaTraceConfig, AyaTraceLoadPinReport, AyaTraceLoaderOptions,
    AyaUserspaceBytesLoaderOptions, AyaUserspaceLoadReport, AyaUserspaceLoadedObject,
    AyaUserspaceLoaderOptions, DEFAULT_ALLOWED_UNSUPPORTED_MAP_NAMES, PinnedTcAttachOptions,
    PinnedTcAttachReport, StaleTcOwner, TRACE_CORE_SIDELOAD_ENABLED, TcxAnchorRelation,
    attach_pin_aya_sched_classifier, attach_reassembled_udp_lookup,
    attach_ringbuf_smoke_aya_trace_object, aya_host_tc_recovery_slots_occupied,
    aya_userspace_load_report, detach_stale_aya_tc_filter, discover_aya_target_btf,
    load_attach_aya_cgroup_program, load_attach_aya_sched_classifier,
    load_attach_aya_sched_classifier_with_recovery, load_attach_detach_aya_cgroup_program,
    load_attach_detach_aya_sched_classifier, load_aya_cgroup_program_for_admission,
    load_aya_userspace_object, load_aya_userspace_object_bytes, load_pin_aya_trace_object,
    pin_aya_loaded_object_for_native_runtime, preflight_aya_cgroup_programs,
    query_aya_interface_index, query_aya_tc_netlink_binding, query_aya_tcx_binding,
    read_aya_tproxy_metrics, read_aya_tproxy_metrics_by_id, read_aya_udp_state_metrics,
    read_aya_udp_state_metrics_by_id, resolve_pname_btf_offsets,
    resolve_pname_btf_offsets_from_path, unload_aya_sched_classifier_in_netns,
};
pub use bpf_error::{BpfErrorClass, classify_bpf_io_error, format_bpf_io_error};
pub use capability::{EbpfBackendCapabilityReport, report_only_ebpf_backend_capability};
pub use cgroup::{
    CGROUP_ATTACH_MODE_ALLOW_MULTIPLE, CGROUP_ATTACH_MODE_BPF_LINK_MULTI,
    CGROUP_ATTACH_MODE_MULTI_COMPATIBLE, DaeCgroupAttachLine, DaeCgroupAttachRole,
    DaeCgroupProgramKind, PinnedCgroupAttachOptions, PinnedCgroupAttachReport,
    attach_pin_cgroup_monitor, dae_cgroup_attach_matrix, detect_cgroup2_mount,
    detect_cgroup2_mount_from_proc_mounts,
};
pub use cgroup_query::{
    CGROUP_ATTACH_FLAG_ALLOW_MULTIPLE, CgroupAttachmentQuery, CgroupAttachmentSnapshot,
    query_cgroup_attachments,
};
pub use connectivity::{
    ConnectivityEvent, ConnectivityKey, ConnectivityMap, ConnectivityMapFdCache,
    ConnectivityWritePlan, connectivity_write_plan, update_connectivity_map_by_id,
};
pub use kernel::{FeatureGateReport, Version};
pub use kernel_program::{
    KernelProgramCoverageLine, KernelProgramCoverageStatus, KernelProgramFeasibilityReport,
    KernelProgramParityAdmissionReport, KernelProgramParityCheck, KernelProgramParityEvidence,
    KernelProgramParityEvidenceLine, KernelProgramParityEvidenceStatus,
    KernelProgramProductionBlocker, KernelProgramProductionEvidence,
    KernelProgramProductionGateReport, KernelProgramSurface, TproxyDataplaneAdmissionReport,
    TraceDiagnosticGateReport, kernel_program_feasibility_report,
    kernel_program_parity_admission_report, kernel_program_parity_evidence_queue,
    kernel_program_parity_required_checks, kernel_program_production_admission_gate_report,
    map_abi_btf_verifier_evidence_admitted, map_abi_btf_verifier_evidence_queue,
    native_benchmark_evidence_admitted, native_benchmark_evidence_queue,
    packet_level_golden_evidence_admitted, packet_level_golden_evidence_queue,
    remote_host_write_runtime_evidence_admitted, remote_host_write_runtime_evidence_queue,
    tproxy_dataplane_admission_report, tproxy_dataplane_evidence_queue,
    tproxy_dataplane_required_checks, tproxy_kernel_program_coverage, trace_diagnostic_gate_report,
    trace_kernel_program_coverage,
};
pub use kernel_program_packet::{
    ETH_HLEN, ETH_P_8021AD_NETWORK, ETH_P_8021Q_NETWORK, ETH_P_IP_NETWORK, ETH_P_IPV6_NETWORK,
    IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, KernelPacketGoldenCase, KernelPacketParseDisposition,
    KernelPacketParseReport, KernelPacketParsed, KernelPacketVlanMetadata, NDP_REDIRECT,
    packet_level_golden_cases, parse_kernel_program_packet, parse_kernel_program_packet_with_vlan,
};
pub use kernel_program_trace::{
    TRACE_CORE_SIDELOAD_DISABLED_REASON, TraceConfigRewriteContract, TraceCoreSideloadGateReport,
    TraceEventAbiContract, TraceKprobeProgramSpec, TraceTargetDiscoveryContract,
    trace_config_rewrite_contract, trace_core_sideload_gate_report, trace_event_abi_contract,
    trace_kprobe_evidence_admitted, trace_kprobe_evidence_queue, trace_kprobe_program_specs,
    trace_target_discovery_contract,
};
pub use map_diff::{RuntimeMapUpdateDiffReport, apply_runtime_map_update_diff};
pub use maps::{
    MapSpec, RuntimeMapContract, RuntimeMapProfile, RuntimeMapRole, map_catalog, pinned_reuse_maps,
    runtime_map_contract,
};
pub use param::{DaeParamInput, build_dae_param, build_dae_param_with_protection, htons};
pub use param_loader::{
    DAE_PARAM_SYMBOL, DAE_PARAM_SYMBOL_SIZE, DaeParamPayload, DaeParamRequirement,
    build_dae_param_payload, dae_param_requirements, dae_param_runtime_values_present,
    direct_tc_object_loader_rewrites_param, param_aware_load_admitted,
};
pub use param_object::{
    ParamObjectRewriteReport, ParamSymbolLocation, locate_param_symbol_in_object,
    param_from_object_bytes, param_to_object_bytes, read_param_from_object,
    write_param_aware_object,
};
pub use routing_maps::{
    DomainRoutingMapApplyReport, DomainRoutingMapEntry, LpmArrayMapEntry, LpmMapBuildSpec,
    LpmMapEntry, RoutingMapApplyReport, RoutingMapEntry, apply_domain_routing_map_by_id,
    apply_domain_routing_map_diff_by_id, apply_routing_maps_by_id,
    apply_routing_maps_with_lpm_build_by_id,
};
pub use runtime_decision::{
    NativeBackendRuntimeDecision, NativeBackendRuntimeReason, NativeBackendRuntimeRequest,
    native_backend_runtime_decision,
};
pub use runtime_maps::{
    MAP_USAGE_PRESSURE_RATIO, MAP_USAGE_WARNING_RATIO, RuntimeMapCapacity, RuntimeMapInfo,
    RuntimeMapLookupHandle, RuntimeMapSnapshot, ValidatedRuntimeMapHandle, count_map_entries_by_fd,
    count_map_entries_by_id, delete_map_elem_bytes, lookup_map_elem_bytes, map_capacity_by_fd,
    map_capacity_by_id, map_capacity_fast_by_fd, map_capacity_fast_by_id, map_ids, map_info,
    map_keys_by_fd, open_map_fd, runtime_map_name_matches, truncated_bpf_name,
    update_map_elem_bytes,
};
pub use sockmap::{
    LISTEN_SOCKET_KEY_READY, LISTEN_SOCKET_KEY_TCP4, LISTEN_SOCKET_KEY_TCP6,
    LISTEN_SOCKET_KEY_UDP4, LISTEN_SOCKET_KEY_UDP6, LISTEN_SOCKET_KEYS,
    LISTEN_SOCKET_MAP_MAX_ENTRIES, ListenSocketMapFdSmoke, ListenerHandoffSmoke, ListenerMapUpdate,
    ListenerPublicationOutcome, LiveLoadedTproxyListenSocketMap, LoadedListenSocketMapFdSmoke,
    LoadedTproxyListenSocketMapFdSmoke, listen_socket_cookie_snapshot,
    run_listen_socket_map_fd_smoke, run_loaded_listen_socket_map_fd_smoke,
    run_loaded_tproxy_listen_socket_map_fd_smoke, stage_live_loaded_tproxy_listen_socket_map,
    stage_live_loaded_tproxy_listen_socket_map_in_netns, stage_tproxy_listener_set_by_id,
    update_listen_socket_map_by_id,
};
pub use temporary_map::{
    TemporaryBpfArrayMapSmoke, default_bpffs_mount, run_temporary_array_map_pin_smoke,
};
pub use temporary_program::{
    TemporaryBpfProgramAttachSmoke, run_temporary_socket_filter_attach_smoke,
};
pub use tproxy_listener::{
    TproxyListenerSet, TproxySocketOptions, open_tproxy_listener_set,
    open_tproxy_listener_set_in_netns, open_transparent_udp_socket_bound,
    open_transparent_udp_socket_bound_in_netns,
};
