use core::{ffi::c_void, ptr};

use aya_ebpf::bindings::__sk_buff;

use crate::{helpers, maps, packet::ParsedPacket};

pub(crate) const WAN_EGRESS: u8 = 0;
pub(crate) const LAN_INGRESS: u8 = 1;
pub(crate) const PROXY_REPLY: u8 = 2;
// IPv4 IDs can wrap well before ipfrag_time. Bound reuse of stale marks
// and ports independently of the kernel reassembly queue.
const FRAGMENT_ROUTE_LIFETIME_NS: u64 = 2_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RouteError {
    Miss,
    Expired,
}

#[repr(C)]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(crate) struct FragmentKey {
    source: [u8; 4],
    destination: [u8; 4],
    ifindex: u32,
    id: u16,
    vlan_tci: [u16; 2],
    vlan_metadata: u8,
    hook: u8,
}

#[repr(C)]
pub(crate) struct FragmentRoute {
    expires: u64,
    pub action: i32,
    pub mark: u32,
    pub sport: u16,
    pub dport: u16,
    padding: u32,
}

#[inline(always)]
unsafe fn key(skb: *const __sk_buff, packet: &ParsedPacket, hook: u8) -> FragmentKey {
    let source = &packet.sip.u6_addr8;
    let destination = &packet.dip.u6_addr8;
    FragmentKey {
        source: [source[12], source[13], source[14], source[15]],
        destination: [
            destination[12],
            destination[13],
            destination[14],
            destination[15],
        ],
        ifindex: unsafe { (*skb).ifindex },
        id: packet.ipv4_id,
        vlan_tci: packet.vlan_tci,
        vlan_metadata: packet.vlan_metadata,
        hook,
    }
}

#[inline(always)]
fn now_ns() -> u64 {
    #[cfg(target_arch = "bpf")]
    {
        unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() }
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        0
    }
}

#[inline(always)]
pub(crate) unsafe fn remember(
    skb: *const __sk_buff,
    packet: &ParsedPacket,
    hook: u8,
    action: i32,
) -> bool {
    let key = unsafe { key(skb, packet, hook) };
    let route = FragmentRoute {
        expires: now_ns() + FRAGMENT_ROUTE_LIFETIME_NS,
        action,
        mark: unsafe { (*skb).mark },
        sport: packet.sport,
        dport: packet.dport,
        padding: 0,
    };
    unsafe {
        helpers::bpf_map_update_elem(
            maps::udp_v4_fragments_map_ptr(),
            ptr::addr_of!(key).cast::<c_void>(),
            ptr::addr_of!(route).cast::<c_void>(),
            0,
        ) == 0
    }
}

#[inline(always)]
pub(crate) unsafe fn lookup(
    skb: *const __sk_buff,
    packet: &ParsedPacket,
    hook: u8,
) -> Result<*const FragmentRoute, RouteError> {
    let key = unsafe { key(skb, packet, hook) };
    let route = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::udp_v4_fragments_map_ptr(),
            ptr::addr_of!(key).cast::<c_void>(),
        )
    }
    .cast::<FragmentRoute>();
    unsafe { check_route(route, now_ns()) }
}

#[inline(always)]
unsafe fn check_route(
    route: *const FragmentRoute,
    now: u64,
) -> Result<*const FragmentRoute, RouteError> {
    if route.is_null() {
        return Err(RouteError::Miss);
    }
    if unsafe { (*route).expires } <= now {
        return Err(RouteError::Expired);
    }
    Ok(route)
}

#[cfg(test)]
#[path = "../tests/unit/fragments/tests.rs"]
mod tests;
