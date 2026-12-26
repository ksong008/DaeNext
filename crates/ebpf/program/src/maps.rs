use core::{cell::UnsafeCell, ffi::c_void, ptr};

use aya_ebpf::{
    bindings::{
        bpf_map_def,
        bpf_map_type::{
            BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_LRU_HASH,
            BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_SK_STORAGE, BPF_MAP_TYPE_SOCKMAP,
        },
    },
    btf_maps::{Array, ArrayOfMaps, LpmTrie, LruHashMap},
    macros::{btf_map, map},
};

use crate::abi::{
    BpfDomainRouting, BpfLpmKey, BpfMatchSet, BpfOutboundConnectivityQuery, BpfPidPname,
    BpfRedirectKey, BpfRoutingResult, BpfTcpRedirect, BpfTproxyMetrics, BpfTuplesKey,
    BpfUdpConnState, BpfUdpStateMetrics, MAX_COOKIE_PID_PNAME_MAPPING_NUM, MAX_DOMAIN_ROUTING_NUM,
    MAX_DST_MAPPING_NUM, MAX_LPM_NUM, MAX_LPM_SIZE, MAX_MATCH_SET_LEN,
};

const BPF_F_NO_PREALLOC: u32 = 1;
const PIN_NONE: u32 = 0;
const PIN_BY_NAME: u32 = 1;

#[repr(transparent)]
pub struct RawMap {
    def: UnsafeCell<bpf_map_def>,
}

unsafe impl Sync for RawMap {}

impl RawMap {
    const fn new(
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        flags: u32,
        pinning: u32,
    ) -> Self {
        Self {
            def: UnsafeCell::new(bpf_map_def {
                type_: map_type,
                key_size,
                value_size,
                max_entries,
                map_flags: flags,
                id: 0,
                pinning,
            }),
        }
    }
}

#[repr(C)]
pub struct BtfMapDef<K, V, const TYPE: usize, const MAX_ENTRIES: usize> {
    pub map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
    pub r#type: *const [i32; TYPE],
    pub key: *const K,
    pub value: *const V,
    pub max_entries: *const [i32; MAX_ENTRIES],
}

unsafe impl<K, V, const TYPE: usize, const MAX_ENTRIES: usize> Sync
    for BtfMapDef<K, V, TYPE, MAX_ENTRIES>
{
}

impl<K, V, const TYPE: usize, const MAX_ENTRIES: usize> BtfMapDef<K, V, TYPE, MAX_ENTRIES> {
    pub const fn new() -> Self {
        Self {
            map_flags: ptr::null(),
            r#type: ptr::null(),
            key: ptr::null(),
            value: ptr::null(),
            max_entries: ptr::null(),
        }
    }
}

impl<K, V, const TYPE: usize, const MAX_ENTRIES: usize> Default
    for BtfMapDef<K, V, TYPE, MAX_ENTRIES>
{
    fn default() -> Self {
        Self::new()
    }
}

const fn size_of<T>() -> u32 {
    core::mem::size_of::<T>() as u32
}

#[map(name = "outbound_connectivity_map")]
static OUTBOUND_CONNECTIVITY_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_HASH,
    size_of::<BpfOutboundConnectivityQuery>(),
    size_of::<u32>(),
    crate::abi::MAX_CONNECTIVITY_ENTRIES,
    0,
    PIN_NONE,
);

#[map(name = "listen_socket_map")]
static LISTEN_SOCKET_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_SOCKMAP,
    size_of::<u32>(),
    size_of::<u64>(),
    5,
    0,
    PIN_NONE,
);

#[map(name = "redirect_track")]
static REDIRECT_TRACK: RawMap = RawMap::new(
    BPF_MAP_TYPE_LRU_HASH,
    size_of::<BpfRedirectKey>(),
    size_of::<BpfTcpRedirect>(),
    MAX_DST_MAPPING_NUM,
    0,
    PIN_NONE,
);

#[btf_map(name = "tcp_owner")]
static TCP_OWNER: BtfMapDef<u32, crate::abi::BpfTcpOwner, { BPF_MAP_TYPE_SK_STORAGE as usize }, 0> =
    BtfMapDef::new();

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub(crate) fn tcp_owner_map_ptr() -> *mut c_void {
    btf_map_ptr(&TCP_OWNER)
}

#[btf_map(name = "redirect_udp")]
static REDIRECT_UDP: BtfMapDef<
    BpfRedirectKey,
    crate::abi::BpfUdpRedirect,
    { BPF_MAP_TYPE_HASH as usize },
    { MAX_DST_MAPPING_NUM as usize },
> = BtfMapDef::new();

#[map(name = "udp_v4_fragments")]
static UDP_V4_FRAGMENTS: RawMap = RawMap::new(
    BPF_MAP_TYPE_LRU_HASH,
    size_of::<crate::fragments::FragmentKey>(),
    size_of::<crate::fragments::FragmentRoute>(),
    4096,
    0,
    PIN_NONE,
);

#[map(name = "routing_tuples_map")]
static ROUTING_TUPLES_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_LRU_HASH,
    size_of::<BpfTuplesKey>(),
    size_of::<BpfRoutingResult>(),
    MAX_DST_MAPPING_NUM,
    0,
    PIN_BY_NAME,
);

#[map(name = "unused_lpm_type")]
static UNUSED_LPM_TYPE: RawMap = RawMap::new(
    BPF_MAP_TYPE_LPM_TRIE,
    size_of::<BpfLpmKey>(),
    size_of::<u32>(),
    MAX_LPM_SIZE,
    BPF_F_NO_PREALLOC,
    PIN_NONE,
);

// Aya must see the inner template before it can create or reuse the outer map.
// Keep the raw lookup path below; this definition only describes the map ABI.
#[btf_map(name = "lpm_array_map")]
static LPM_ARRAY_MAP: ArrayOfMaps<
    LpmTrie<[u32; 4], u32, { MAX_LPM_SIZE as usize }>,
    { MAX_LPM_NUM as usize },
> = ArrayOfMaps::new();

// A tiny template suffices for LRU hashes: the concrete map capacity
// follows the resident profile. No second full table at initial load.
#[btf_map(name = "domain_banks")]
static DOMAIN_BANKS: ArrayOfMaps<LruHashMap<[u32; 4], [u32; 32], 1>, 2> = ArrayOfMaps::new();

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn domain_banks_ptr() -> *mut c_void {
    ptr::addr_of!(DOMAIN_BANKS).cast_mut().cast()
}

#[btf_map(name = "domain_small")]
static DOMAIN_SMALL: ArrayOfMaps<LruHashMap<[u32; 4], [u32; 8], 1>, 2> = ArrayOfMaps::new();

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn domain_small_ptr() -> *mut c_void {
    ptr::addr_of!(DOMAIN_SMALL).cast_mut().cast()
}

#[btf_map(name = "active_policy")]
static ACTIVE_POLICY: ArrayOfMaps<Array<[u8; 24 * 1025], 1>, 1> = ArrayOfMaps::new();

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn active_policy_ptr() -> *mut c_void {
    ptr::addr_of!(ACTIVE_POLICY).cast_mut().cast()
}

#[map(name = "routing_map")]
static ROUTING_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_ARRAY,
    size_of::<u32>(),
    size_of::<BpfMatchSet>(),
    MAX_MATCH_SET_LEN + 1,
    0,
    PIN_NONE,
);

#[map(name = "domain_routing_map")]
static DOMAIN_ROUTING_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_LRU_HASH,
    size_of::<[u32; 4]>(),
    size_of::<BpfDomainRouting>(),
    MAX_DOMAIN_ROUTING_NUM,
    0,
    PIN_NONE,
);

#[map(name = "cookie_pid_map")]
static COOKIE_PID_MAP: RawMap = RawMap::new(
    BPF_MAP_TYPE_LRU_HASH,
    size_of::<u64>(),
    size_of::<BpfPidPname>(),
    MAX_COOKIE_PID_PNAME_MAPPING_NUM,
    0,
    PIN_BY_NAME,
);

#[btf_map(name = "udp_pressure")]
static UDP_PRESSURE: Array<crate::abi::BpfUdpPressure, 2> = Array::new();

#[inline(always)]
pub(crate) fn udp_pressure_ptr() -> *mut c_void {
    ptr::addr_of!(UDP_PRESSURE).cast_mut().cast()
}

#[map(name = "udp_state_metrics")]
static UDP_STATE_METRICS: RawMap = RawMap::new(
    BPF_MAP_TYPE_PERCPU_ARRAY,
    size_of::<u32>(),
    size_of::<BpfUdpStateMetrics>(),
    1,
    0,
    PIN_NONE,
);

// Per-CPU failure counters for the tproxy redirect path (sk_assign /
// skb_store_bytes failures that must not go fully silent).  Mirrors the
// udp_state_metrics pattern: userspace reads it through the same
// PerCpuArray-by-id machinery.
#[map(name = "tproxy_metrics")]
static TPROXY_METRICS: RawMap = RawMap::new(
    BPF_MAP_TYPE_PERCPU_ARRAY,
    size_of::<u32>(),
    size_of::<BpfTproxyMetrics>(),
    1,
    0,
    PIN_NONE,
);

#[btf_map(name = "udp_conn_state_map")]
static UDP_CONN_STATE_MAP: BtfMapDef<
    BpfTuplesKey,
    BpfUdpConnState,
    { BPF_MAP_TYPE_HASH as usize },
    { 2 * MAX_DST_MAPPING_NUM as usize },
> = BtfMapDef::new();

#[inline(always)]
fn map_ptr(map: &'static RawMap) -> *mut c_void {
    ptr::addr_of!(*map).cast_mut().cast::<c_void>()
}

#[inline(always)]
fn btf_map_ptr<K, V, const TYPE: usize, const MAX_ENTRIES: usize>(
    map: &'static BtfMapDef<K, V, TYPE, MAX_ENTRIES>,
) -> *mut c_void {
    ptr::addr_of!(*map).cast_mut().cast::<c_void>()
}

#[inline(always)]
pub(crate) fn listen_socket_map_ptr() -> *mut c_void {
    map_ptr(&LISTEN_SOCKET_MAP)
}

#[inline(always)]
pub(crate) fn redirect_track_map_ptr(l4proto: u8) -> *mut c_void {
    // Separate budgets prevent TCP churn from evicting UDP redirect state.
    if l4proto == 17 {
        btf_map_ptr(&REDIRECT_UDP)
    } else {
        map_ptr(&REDIRECT_TRACK)
    }
}

#[inline(always)]
pub(crate) fn udp_v4_fragments_map_ptr() -> *mut c_void {
    map_ptr(&UDP_V4_FRAGMENTS)
}

#[inline(always)]
pub(crate) fn cookie_pid_map_ptr() -> *mut c_void {
    map_ptr(&COOKIE_PID_MAP)
}

#[inline(always)]
pub(crate) fn udp_conn_state_map_ptr() -> *mut c_void {
    btf_map_ptr(&UDP_CONN_STATE_MAP)
}

#[inline(always)]
pub(crate) fn udp_state_metrics_map_ptr() -> *mut c_void {
    map_ptr(&UDP_STATE_METRICS)
}

#[inline(always)]
pub(crate) fn tproxy_metrics_map_ptr() -> *mut c_void {
    map_ptr(&TPROXY_METRICS)
}

#[inline(always)]
pub(crate) fn routing_map_ptr() -> *mut c_void {
    map_ptr(&ROUTING_MAP)
}

#[inline(always)]
pub(crate) fn lpm_array_map_ptr() -> *mut c_void {
    ptr::addr_of!(LPM_ARRAY_MAP).cast_mut().cast::<c_void>()
}

#[inline(always)]
pub(crate) fn domain_routing_map_ptr() -> *mut c_void {
    map_ptr(&DOMAIN_ROUTING_MAP)
}

#[inline(always)]
pub(crate) fn routing_tuples_map_ptr() -> *mut c_void {
    map_ptr(&ROUTING_TUPLES_MAP)
}

#[inline(always)]
pub(crate) fn outbound_connectivity_map_ptr() -> *mut c_void {
    map_ptr(&OUTBOUND_CONNECTIVITY_MAP)
}
