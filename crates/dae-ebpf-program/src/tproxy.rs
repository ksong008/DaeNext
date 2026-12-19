use core::{ffi::c_void, ptr};

use aya_ebpf::bindings::{__sk_buff, bpf_sk_lookup, bpf_sock};

use crate::abi::{
    BpfRedirectEntry, BpfRedirectKey, BpfTproxyMetrics, BpfTuplesKey, BpfUdpConnState,
    REDIRECT_TRACK_ABI_VERSION, TPROXY_MARK,
};
use crate::packet::{
    self, BpfSockTuple, ETH_HLEN, ETH_PROTO_OFFSET, ETH_SRC_OFFSET, IPPROTO_ICMPV6, IPPROTO_TCP,
    IPPROTO_UDP, NDP_REDIRECT, ParsedPacket,
};
use crate::{fragments, helpers, maps, redirect_key, redirect_vlan, routing, udp_state};

const TC_ACT_UNSPEC: i32 = -1;
const TCX_NEXT: i32 = TC_ACT_UNSPEC;
const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
const TC_ACT_REDIRECT: i32 = 7;

const BPF_F_INGRESS: u64 = 1;
const PACKET_HOST: u32 = 0;
const PACKET_OTHERHOST: u32 = 3;
const BPF_TCP_LISTEN: u32 = 10;
const NOWHERE_IFINDEX: u32 = 0;
const LISTEN_SOCKET_KEY_READY: u32 = 4;
const LISTEN_SOCKET_KEY_TCP4: u32 = 0;
const LISTEN_SOCKET_KEY_TCP6: u32 = 1;
const LISTEN_SOCKET_KEY_UDP4: u32 = 2;
const LISTEN_SOCKET_KEY_UDP6: u32 = 3;
const REDIRECT_LINK_LAYER_L2: u8 = 2;
const REDIRECT_LINK_LAYER_L3: u8 = 3;
const TPROXY_METRICS_KEY: u32 = 0;
const METRIC_SK_ASSIGN_FAILURE: u32 = 0;
const METRIC_REDIRECT_PREP_STORE_FAILURE: u32 = 1;
const METRIC_REDIRECT_RESTORE_STORE_FAILURE: u32 = 2;

const METRIC_REDIRECT_TRACK_UPDATE_FAILURE: u32 = 3;
const METRIC_REDIRECT_PEER_LOOKUP_MISS: u32 = 4;
const METRIC_REDIRECT_PEER_ABI_MISMATCH: u32 = 5;
const METRIC_REDIRECT_RETURN_LOOKUP_MISS: u32 = 6;
const METRIC_REDIRECT_RETURN_ABI_MISMATCH: u32 = 7;
const METRIC_LISTENER_NOT_READY: u32 = 8;
const METRIC_LISTENER_LOOKUP_MISS: u32 = 9;
const METRIC_FRAGMENT_FORWARD_MISS: u32 = 10;
const METRIC_FRAGMENT_FORWARD_EXPIRED: u32 = 11;
const METRIC_FRAGMENT_REPLY_MISS: u32 = 12;
const METRIC_FRAGMENT_REPLY_EXPIRED: u32 = 13;
const METRIC_FRAGMENT_UPDATE_FAILURE: u32 = 14;

// tproxy failure counters live in the per-CPU `tproxy_metrics` map.  They make
// helper failures observable (sk_assign / skb_store_bytes). Store failures
// are counted and dropped fail-closed, including listener assignment.
// Userspace reads the map through the same
// PerCpuArray-by-id machinery as udp_state_metrics.
#[inline(always)]
pub(crate) fn redirect_update_failed() {
    increment_tproxy_metric(METRIC_REDIRECT_TRACK_UPDATE_FAILURE);
}

#[inline(never)]
fn increment_tproxy_metric(metric: u32) {
    let key = TPROXY_METRICS_KEY;
    let metrics = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::tproxy_metrics_map_ptr(),
            ptr::addr_of!(key).cast::<c_void>(),
        )
    }
    .cast::<BpfTproxyMetrics>();
    if metrics.is_null() {
        return;
    }
    let counter = unsafe {
        match metric {
            METRIC_SK_ASSIGN_FAILURE => ptr::addr_of_mut!((*metrics).sk_assign_failure_total),
            METRIC_REDIRECT_PREP_STORE_FAILURE => {
                ptr::addr_of_mut!((*metrics).redirect_prep_store_failure_total)
            }
            METRIC_REDIRECT_RESTORE_STORE_FAILURE => {
                ptr::addr_of_mut!((*metrics).redirect_restore_store_failure_total)
            }
            METRIC_REDIRECT_TRACK_UPDATE_FAILURE => {
                ptr::addr_of_mut!((*metrics).redirect_track_update_failure_total)
            }
            METRIC_REDIRECT_PEER_LOOKUP_MISS => {
                ptr::addr_of_mut!((*metrics).redirect_peer_lookup_miss_total)
            }
            METRIC_REDIRECT_PEER_ABI_MISMATCH => {
                ptr::addr_of_mut!((*metrics).redirect_peer_abi_mismatch_total)
            }
            METRIC_REDIRECT_RETURN_LOOKUP_MISS => {
                ptr::addr_of_mut!((*metrics).redirect_return_lookup_miss_total)
            }
            METRIC_REDIRECT_RETURN_ABI_MISMATCH => {
                ptr::addr_of_mut!((*metrics).redirect_return_abi_mismatch_total)
            }
            METRIC_LISTENER_NOT_READY => ptr::addr_of_mut!((*metrics).listener_not_ready_total),
            METRIC_LISTENER_LOOKUP_MISS => ptr::addr_of_mut!((*metrics).listener_lookup_miss_total),
            METRIC_FRAGMENT_FORWARD_MISS => {
                ptr::addr_of_mut!((*metrics).fragment_forward_miss_total)
            }
            METRIC_FRAGMENT_FORWARD_EXPIRED => {
                ptr::addr_of_mut!((*metrics).fragment_forward_expired_total)
            }
            METRIC_FRAGMENT_REPLY_MISS => ptr::addr_of_mut!((*metrics).fragment_reply_miss_total),
            METRIC_FRAGMENT_REPLY_EXPIRED => {
                ptr::addr_of_mut!((*metrics).fragment_reply_expired_total)
            }
            METRIC_FRAGMENT_UPDATE_FAILURE => {
                ptr::addr_of_mut!((*metrics).fragment_update_failure_total)
            }
            _ => return,
        }
    };
    unsafe {
        counter.write_volatile(counter.read_volatile().wrapping_add(1));
    }
}

#[inline(always)]
fn redirect_link_layer_for_header_len(link_h_len: u32) -> u8 {
    if link_h_len == 0 {
        REDIRECT_LINK_LAYER_L3
    } else {
        REDIRECT_LINK_LAYER_L2
    }
}

#[inline(always)]
fn redirect_entry_requires_l2_restore(entry: *const BpfRedirectEntry) -> bool {
    unsafe { (*entry).link_layer == REDIRECT_LINK_LAYER_L2 }
}

#[inline(always)]
fn redirect_entry_uses_l3_no_mac_redirect(entry: *const BpfRedirectEntry) -> bool {
    unsafe { (*entry).link_layer == REDIRECT_LINK_LAYER_L3 }
}

pub fn chain_next() -> i32 {
    // TC clsact and TCX both use -1 as the explicit "continue" action
    // (TC_ACT_UNSPEC / TCX_NEXT). Keep pass-through physical-interface paths
    // on this action so co-hosted TC/TCX programs, such as NAT helpers, still
    // see the packet.
    TCX_NEXT
}

#[inline(always)]
fn is_new_tcp(info: *const ParsedPacket) -> bool {
    unsafe {
        (*info).l4proto == IPPROTO_TCP
            && packet::tcp_syn((*info).tcp_flags)
            && !packet::tcp_ack((*info).tcp_flags)
    }
}

#[inline(always)]
fn is_dns_udp(info: *const ParsedPacket) -> bool {
    unsafe { (*info).l4proto == IPPROTO_UDP && (*info).dport == u16::to_be(53) }
}

#[inline(always)]
fn protected_wan_destination(l4proto: u8, dport: u16, protect: bool, tproxy_port: u16) -> bool {
    protect && (l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP) && dport == tproxy_port
}

#[inline(always)]
fn udp_state_unavailable_action() -> i32 {
    udp_state_unavailable_action_for_policy(crate::abi::param_udp_state_saturation_policy())
}

#[inline(always)]
fn physical_wan_control_plane_passthrough_action() -> i32 {
    chain_next()
}

#[inline(always)]
const fn udp_state_unavailable_action_for_policy(policy: u32) -> i32 {
    match policy {
        crate::abi::UDP_STATE_SATURATION_POLICY_FAIL_CLOSED => TC_ACT_SHOT,
        _ => TC_ACT_SHOT,
    }
}

#[inline(always)]
fn listener_socket(key: u32) -> *mut c_void {
    let ready_key = LISTEN_SOCKET_KEY_READY;
    let ready = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::listen_socket_map_ptr(),
            ptr::addr_of!(ready_key).cast::<c_void>(),
        )
    };
    if ready.is_null() {
        increment_tproxy_metric(METRIC_LISTENER_NOT_READY);
        return ptr::null_mut();
    }
    unsafe {
        let _ = helpers::bpf_sk_release(ready);
    }
    let sock = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::listen_socket_map_ptr(),
            ptr::addr_of!(key).cast::<c_void>(),
        )
    };
    if sock.is_null() {
        increment_tproxy_metric(METRIC_LISTENER_LOOKUP_MISS);
        return ptr::null_mut();
    }
    sock
}

#[inline(always)]
unsafe fn assign_listener(skb: *mut __sk_buff, l4proto: u32, is_ipv4: u32) -> i32 {
    let key = if l4proto == IPPROTO_TCP as u32 {
        if is_ipv4 != 0 {
            LISTEN_SOCKET_KEY_TCP4
        } else {
            LISTEN_SOCKET_KEY_TCP6
        }
    } else if l4proto == IPPROTO_UDP as u32 {
        if is_ipv4 != 0 {
            LISTEN_SOCKET_KEY_UDP4
        } else {
            LISTEN_SOCKET_KEY_UDP6
        }
    } else {
        return TC_ACT_SHOT;
    };
    let sock = listener_socket(key);
    if sock.is_null() {
        return TC_ACT_SHOT;
    }
    unsafe {
        let assigned = helpers::bpf_sk_assign(skb.cast::<c_void>(), sock, 0);
        let _ = helpers::bpf_sk_release(sock);
        if assigned != 0 {
            increment_tproxy_metric(METRIC_SK_ASSIGN_FAILURE);
            return TC_ACT_SHOT;
        }
    }
    TC_ACT_OK
}

#[inline(always)]
unsafe fn current_dae_netns_tcp_state(
    skb: *mut __sk_buff,
    info: *const ParsedPacket,
    tuple: *mut BpfSockTuple,
) -> Option<u32> {
    let tuple_size = unsafe { packet::build_sock_tuple(info, tuple) };
    let sk = unsafe {
        helpers::bpf_skc_lookup_tcp(
            skb.cast::<c_void>(),
            tuple.cast::<c_void>(),
            tuple_size,
            crate::abi::param_dae_netns_id() as u64,
            0,
        )
    };
    if sk.is_null() {
        return None;
    }
    let state = unsafe { (*sk.cast::<bpf_sock>()).state };
    unsafe {
        helpers::bpf_sk_release(sk);
    }
    Some(state)
}

#[inline(always)]
unsafe fn prepare_peer_frame(
    skb: *mut __sk_buff,
    link_h_len: u32,
    info: *const ParsedPacket,
) -> bool {
    let skb_void = skb.cast::<c_void>();
    if link_h_len == 0 {
        let l3proto = unsafe { (*info).h_proto as u16 };
        if unsafe { helpers::bpf_skb_change_head(skb_void, ETH_HLEN, 0) } != 0 {
            return false;
        }
        if unsafe {
            helpers::bpf_skb_store_bytes(
                skb_void,
                ETH_PROTO_OFFSET,
                ptr::addr_of!(l3proto).cast::<c_void>(),
                2,
                0,
            )
        } != 0
        {
            increment_tproxy_metric(METRIC_REDIRECT_PREP_STORE_FAILURE);
            return false;
        }
    }
    if !unsafe { redirect_vlan::strip(skb, info) } {
        return false;
    }

    let dae0peer_mac = crate::abi::param_dae0peer_mac();
    if unsafe {
        helpers::bpf_skb_store_bytes(
            skb_void,
            packet::ETH_DST_OFFSET,
            dae0peer_mac.as_ptr().cast::<c_void>(),
            6,
            0,
        )
    } != 0
    {
        increment_tproxy_metric(METRIC_REDIRECT_PREP_STORE_FAILURE);
        return false;
    }

    true
}

// Sample arrival once for both records. Keeping the initial timestamps
// equal also lets idle flows with equal TTLs expire on one callback.
#[derive(Clone, Copy, Default)]
struct ForwardUdp {
    state: *mut BpfUdpConnState,
    created: bool,
    seen_ns: u64,
}

#[inline(always)]
fn track_forward_udp(key: &mut BpfTuplesKey) -> Result<ForwardUdp, i32> {
    let seen_ns = crate::udp_timer::now();
    let (state, created) = unsafe { udp_state::refresh_udp_conn_state(key, false, seen_ns) };
    if state.is_null() {
        return Err(udp_state_unavailable_action());
    }
    if unsafe { (*state).is_wan_ingress_direction } != 0 {
        return Err(chain_next());
    }
    Ok(ForwardUdp {
        state,
        created,
        seen_ns,
    })
}

#[inline(always)]
unsafe fn prep_redirect_to_control_plane(
    skb: *mut __sk_buff,
    link_h_len: u32,
    info: *const ParsedPacket,
    key: *const BpfTuplesKey,
    wan_route: Option<(u8, u32)>,
    udp: ForwardUdp,
) -> bool {
    if !unsafe { prepare_peer_frame(skb, link_h_len, info) } {
        return false;
    }

    unsafe {
        let mut redirect_key_value = BpfRedirectKey::zeroed();
        let redirect_track_key = ptr::addr_of_mut!(redirect_key_value);
        let mut entry_value = BpfRedirectEntry::zeroed();
        let redirect_entry = ptr::addr_of_mut!(entry_value);
        redirect_key::from_forward_tuple(key, redirect_track_key);
        ptr::addr_of_mut!((*redirect_entry).ifindex).write((*skb).ifindex);
        packet::copy_mac(
            (*redirect_entry).smac.as_mut_ptr(),
            (*info).eth_src.as_ptr(),
        );
        packet::copy_mac(
            (*redirect_entry).dmac.as_mut_ptr(),
            (*info).eth_dst.as_ptr(),
        );
        ptr::addr_of_mut!((*redirect_entry).from_wan).write(wan_route.is_some() as u8);
        ptr::addr_of_mut!((*redirect_entry).link_layer)
            .write(redirect_link_layer_for_header_len(link_h_len));
        ptr::addr_of_mut!((*redirect_entry).abi_version).write(REDIRECT_TRACK_ABI_VERSION);
        if !redirect_vlan::capture(info, redirect_entry) {
            return false;
        }
        let stored = if (*redirect_track_key).l4proto == IPPROTO_UDP {
            crate::redirect_udp::store(
                redirect_track_key,
                redirect_entry,
                if udp.created {
                    udp.state
                } else {
                    ptr::null_mut()
                },
                udp.seen_ns,
            )
        } else {
            let (outbound, mark) = wan_route.unwrap_or_default();
            crate::redirect_tcp::store(
                redirect_track_key,
                redirect_entry,
                outbound,
                mark,
                is_new_tcp(info),
            )
        };
        if !stored {
            increment_tproxy_metric(METRIC_REDIRECT_TRACK_UPDATE_FAILURE);
            return false;
        }
    }
    true
}

#[inline(always)]
unsafe fn redirect_to_control_plane(
    skb: *mut __sk_buff,
    link_h_len: u32,
    info: *const ParsedPacket,
    key: *const BpfTuplesKey,
    wan_route: Option<(u8, u32)>,
    udp: ForwardUdp,
) -> i32 {
    if !unsafe { prep_redirect_to_control_plane(skb, link_h_len, info, key, wan_route, udp) } {
        return TC_ACT_SHOT;
    }
    unsafe { helpers::bpf_redirect(crate::abi::param_dae0_ifindex(), 0) as i32 }
}

#[inline(always)]
pub fn dae0peer_ingress(skb: *mut __sk_buff) -> i32 {
    let mut info = ParsedPacket::zeroed();
    let parsed = unsafe { packet::parse_transport(skb, ETH_HLEN, ptr::addr_of_mut!(info)) };
    if parsed != 0 {
        if info.ipv4_udp_fragment() && info.ipv4_later_fragment() {
            mark_peer_packet(skb);
            return TC_ACT_OK;
        }
        return TC_ACT_SHOT;
    }
    let mut tuple = BpfTuplesKey::zeroed();
    let mut redirect_track_key = BpfRedirectKey::zeroed();
    unsafe {
        packet::build_tuples(ptr::addr_of!(info), ptr::addr_of_mut!(tuple));
        redirect_key::from_forward_tuple(
            ptr::addr_of!(tuple),
            ptr::addr_of_mut!(redirect_track_key),
        );
    }
    let mut backup = BpfRedirectEntry::zeroed();
    let entry = if info.l4proto == IPPROTO_TCP {
        unsafe { crate::redirect_tcp::lookup(skb, &info, &redirect_track_key, true, &mut backup) }
    } else {
        unsafe {
            helpers::bpf_map_lookup_elem(
                maps::redirect_track_map_ptr(redirect_track_key.l4proto),
                ptr::addr_of!(redirect_track_key).cast::<c_void>(),
            )
        }
        .cast::<BpfRedirectEntry>()
    };
    if entry.is_null() {
        increment_tproxy_metric(METRIC_REDIRECT_PEER_LOOKUP_MISS);
        return TC_ACT_SHOT;
    }
    if unsafe { (*entry).abi_version } != REDIRECT_TRACK_ABI_VERSION {
        increment_tproxy_metric(METRIC_REDIRECT_PEER_ABI_MISMATCH);
        return TC_ACT_SHOT;
    }

    mark_peer_packet(skb);
    if !info.ipv4_udp_fragment() && (is_new_tcp(ptr::addr_of!(info)) || info.l4proto == IPPROTO_UDP)
    {
        return unsafe { assign_listener(skb, info.l4proto as u32, info.is_ipv4 as u32) };
    }
    TC_ACT_OK
}

#[inline(always)]
fn mark_peer_packet(skb: *mut __sk_buff) {
    unsafe {
        (*skb).mark = TPROXY_MARK;
        let _ = helpers::bpf_skb_change_type(skb.cast::<c_void>(), PACKET_HOST);
    }
}

// IPv4 reassembly precedes UDP socket lookup. TC can assign ordinary packets
// directly, but a fragmented datagram needs a socket only after reassembly.
#[inline(always)]
pub fn reassembled_udp_lookup(ctx: *mut bpf_sk_lookup) -> u32 {
    const AF_INET: u32 = 2;
    const SK_DROP: u32 = 0;
    const SK_PASS: u32 = 1;
    if unsafe { (*ctx).family != AF_INET || (*ctx).protocol != IPPROTO_UDP as u32 } {
        return SK_PASS;
    }
    let mut tuple = BpfTuplesKey::zeroed();
    unsafe {
        tuple.sip.u6_addr8[10..12].copy_from_slice(&[0xff, 0xff]);
        tuple.dip.u6_addr8[10..12].copy_from_slice(&[0xff, 0xff]);
        tuple.sip.u6_addr8[12..].copy_from_slice(&(*ctx).remote_ip4.to_ne_bytes());
        tuple.dip.u6_addr8[12..].copy_from_slice(&(*ctx).local_ip4.to_ne_bytes());
        tuple.sport = (*ctx).remote_port;
        tuple.dport = ((*ctx).local_port as u16).to_be();
    }
    tuple.l4proto = IPPROTO_UDP;
    let mut key = BpfRedirectKey::zeroed();
    unsafe { redirect_key::from_forward_tuple(ptr::addr_of!(tuple), ptr::addr_of_mut!(key)) };
    let entry = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::redirect_track_map_ptr(IPPROTO_UDP),
            ptr::addr_of!(key).cast(),
        )
    }
    .cast::<BpfRedirectEntry>();
    if entry.is_null() || unsafe { (*entry).abi_version } != REDIRECT_TRACK_ABI_VERSION {
        return SK_PASS;
    }
    let sock = listener_socket(LISTEN_SOCKET_KEY_UDP4);
    if sock.is_null() {
        return SK_DROP;
    }
    unsafe {
        let assigned = helpers::bpf_sk_assign(ctx.cast(), sock, 0);
        let _ = helpers::bpf_sk_release(sock);
        if assigned != 0 {
            increment_tproxy_metric(METRIC_SK_ASSIGN_FAILURE);
            return SK_DROP;
        }
    }
    SK_PASS
}

#[inline(always)]
pub fn dae0_ingress(skb: *mut __sk_buff) -> i32 {
    let mut info = ParsedPacket::zeroed();
    let parsed = unsafe { packet::parse_transport(skb, ETH_HLEN, ptr::addr_of_mut!(info)) };
    let later_fragment = info.ipv4_udp_fragment() && info.ipv4_later_fragment();
    if later_fragment {
        let route = match unsafe { fragments::lookup(skb, &info, fragments::PROXY_REPLY) } {
            Ok(route) => route,
            Err(error) => {
                increment_tproxy_metric(match error {
                    fragments::RouteError::Miss => METRIC_FRAGMENT_REPLY_MISS,
                    fragments::RouteError::Expired => METRIC_FRAGMENT_REPLY_EXPIRED,
                });
                return TC_ACT_OK;
            }
        };
        if unsafe { (*route).action } != TC_ACT_REDIRECT {
            return TC_ACT_OK;
        }
        unsafe {
            info.sport = (*route).sport;
            info.dport = (*route).dport;
        }
    } else if parsed != 0 {
        return TC_ACT_OK;
    }
    let redirect_track_key = redirect_key::from_return_packet(&info);

    let mut snapshot = BpfRedirectEntry::zeroed();
    let entry = if info.l4proto == IPPROTO_UDP {
        if unsafe { crate::redirect_udp::reply(&redirect_track_key, &mut snapshot) } {
            ptr::addr_of_mut!(snapshot)
        } else {
            ptr::null_mut()
        }
    } else {
        unsafe {
            crate::redirect_tcp::lookup(skb, &info, &redirect_track_key, false, &mut snapshot)
        }
    };
    let valid = !entry.is_null() && unsafe { (*entry).abi_version } == REDIRECT_TRACK_ABI_VERSION;
    if info.ipv4_udp_fragment()
        && !later_fragment
        && !unsafe {
            fragments::remember(
                skb,
                &info,
                fragments::PROXY_REPLY,
                if valid { TC_ACT_REDIRECT } else { TC_ACT_OK },
            )
        }
    {
        increment_tproxy_metric(METRIC_FRAGMENT_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    if !valid {
        increment_tproxy_metric(if entry.is_null() {
            METRIC_REDIRECT_RETURN_LOOKUP_MISS
        } else {
            METRIC_REDIRECT_RETURN_ABI_MISMATCH
        });
        return TC_ACT_OK;
    }
    unsafe { restore_proxy_reply(skb, &info, entry) }
}

#[inline(always)]
unsafe fn restore_proxy_reply(
    skb: *mut __sk_buff,
    info: &ParsedPacket,
    entry: *const BpfRedirectEntry,
) -> i32 {
    unsafe {
        if redirect_entry_requires_l2_restore(entry) {
            if !redirect_vlan::restore(skb, entry, info.h_proto as u16) {
                return TC_ACT_SHOT;
            }
            if helpers::bpf_skb_store_bytes(
                skb.cast::<c_void>(),
                ETH_SRC_OFFSET,
                ptr::addr_of!((*entry).dmac).cast::<c_void>(),
                6,
                0,
            ) != 0
            {
                increment_tproxy_metric(METRIC_REDIRECT_RESTORE_STORE_FAILURE);
                return TC_ACT_SHOT;
            }
            if helpers::bpf_skb_store_bytes(
                skb.cast::<c_void>(),
                packet::ETH_DST_OFFSET,
                ptr::addr_of!((*entry).smac).cast::<c_void>(),
                6,
                0,
            ) != 0
            {
                increment_tproxy_metric(METRIC_REDIRECT_RESTORE_STORE_FAILURE);
                return TC_ACT_SHOT;
            }
        } else if !redirect_entry_uses_l3_no_mac_redirect(entry) {
            return TC_ACT_SHOT;
        }
        // L3 devices such as PPP are handled by bpf_redirect() through the
        // kernel's no-MAC redirect path. BPF_ADJ_ROOM_MAC changes the room
        // between L2 and L3; using it here would remove bytes from the L3
        // header instead of removing the temporary Ethernet header.
        let packet_type = if (*entry).from_wan != 0 {
            PACKET_HOST
        } else {
            PACKET_OTHERHOST
        };
        let _ = helpers::bpf_skb_change_type(skb.cast::<c_void>(), packet_type);
        let flags = if (*entry).from_wan != 0 {
            BPF_F_INGRESS
        } else {
            0
        };
        helpers::bpf_redirect((*entry).ifindex, flags) as i32
    }
}

#[inline(always)]
pub fn lan_egress(skb: *mut __sk_buff, link_h_len: u32) -> i32 {
    let mut info = ParsedPacket::zeroed();
    let ret = unsafe { packet::parse_transport(skb, link_h_len, ptr::addr_of_mut!(info)) };
    if ret != 0 {
        return chain_next();
    }
    if unsafe { (*skb).ingress_ifindex } == NOWHERE_IFINDEX
        && info.l4proto == IPPROTO_ICMPV6
        && info.icmp6_type == NDP_REDIRECT
    {
        return TC_ACT_SHOT;
    }
    // Transparent replies arrive from our own dae0, not a new external flow.
    // The UDP state may already have expired while its userspace proxy actor
    // still accepts delayed replies. Do not let that reply claim the client's
    // forward tuple as inbound and bypass the next packet's routing policy.
    let proxy_reply = is_proxy_reply_ingress(
        unsafe { (*skb).ingress_ifindex },
        crate::abi::param_dae0_ifindex(),
    );
    if info.l4proto == IPPROTO_UDP
        && !proxy_reply
        && !udp_state::refresh_reversed_udp_state(ptr::addr_of!(info), true)
    {
        return udp_state_unavailable_action();
    }
    chain_next()
}

#[inline(always)]
const fn is_proxy_reply_ingress(ingress_ifindex: u32, dae0_ifindex: u32) -> bool {
    dae0_ifindex != 0 && ingress_ifindex == dae0_ifindex
}

#[inline(always)]
pub fn wan_ingress(skb: *mut __sk_buff, link_h_len: u32) -> i32 {
    let mut info = ParsedPacket::zeroed();
    let ret = unsafe { packet::parse_transport(skb, link_h_len, ptr::addr_of_mut!(info)) };
    if ret != 0 {
        return chain_next();
    }
    // `tproxy_port_protect` is a WAN-ingress guard.  Traffic arriving from
    // the physical WAN and addressed directly to the transparent-proxy
    // listener is unsolicited; do not let it reach the dae listener.  LAN
    // ingress and dae-owned outbound traffic use different hooks and remain
    // unaffected.  The flag lives in the historical PARAM padding byte so
    // older object/layout checks continue to pass.
    if protected_wan_destination(
        info.l4proto,
        info.dport,
        crate::abi::param_tproxy_port_protect(),
        crate::abi::param_tproxy_port(),
    ) {
        return TC_ACT_SHOT;
    }
    if info.l4proto == IPPROTO_UDP
        && !udp_state::refresh_reversed_udp_state(ptr::addr_of!(info), true)
    {
        return udp_state_unavailable_action();
    }
    chain_next()
}

#[inline(always)]
fn forward_later_fragment(
    skb: *mut __sk_buff,
    link_h_len: u32,
    info: &ParsedPacket,
    hook: u8,
) -> i32 {
    let route = match unsafe { fragments::lookup(skb, info, hook) } {
        Ok(route) => route,
        Err(error) => {
            increment_tproxy_metric(match error {
                fragments::RouteError::Miss => METRIC_FRAGMENT_FORWARD_MISS,
                fragments::RouteError::Expired => METRIC_FRAGMENT_FORWARD_EXPIRED,
            });
            return TC_ACT_SHOT;
        }
    };
    let action = unsafe { (*route).action };
    if action == TC_ACT_REDIRECT {
        if !unsafe { prepare_peer_frame(skb, link_h_len, ptr::addr_of!(*info)) } {
            return TC_ACT_SHOT;
        }
        return unsafe { helpers::bpf_redirect(crate::abi::param_dae0_ifindex(), 0) as i32 };
    }
    unsafe { (*skb).mark = (*route).mark };
    action
}

#[inline(always)]
fn remember_forward_fragment(
    skb: *mut __sk_buff,
    info: &ParsedPacket,
    hook: u8,
    action: i32,
) -> i32 {
    if info.ipv4_udp_fragment() && !unsafe { fragments::remember(skb, info, hook, action) } {
        increment_tproxy_metric(METRIC_FRAGMENT_UPDATE_FAILURE);
        return TC_ACT_SHOT;
    }
    action
}

#[inline(always)]
pub fn lan_ingress(skb: *mut __sk_buff, link_h_len: u32) -> i32 {
    let mut info = ParsedPacket::zeroed();
    let ret = unsafe { packet::parse_transport(skb, link_h_len, ptr::addr_of_mut!(info)) };
    if info.ipv4_udp_fragment() && info.ipv4_later_fragment() {
        return forward_later_fragment(skb, link_h_len, &info, fragments::LAN_INGRESS);
    }
    if ret != 0 {
        return chain_next();
    }
    let action = classify_lan_ingress(skb, link_h_len, &info);
    remember_forward_fragment(skb, &info, fragments::LAN_INGRESS, action)
}

#[inline(always)]
fn classify_lan_ingress(skb: *mut __sk_buff, link_h_len: u32, info: &ParsedPacket) -> i32 {
    if info.l4proto == IPPROTO_ICMPV6 {
        return chain_next();
    }

    let mut key = BpfTuplesKey::zeroed();
    unsafe {
        packet::build_tuples(ptr::from_ref(info), ptr::addr_of_mut!(key));
    }

    let mut sock_tuple = core::mem::MaybeUninit::<BpfSockTuple>::uninit();
    if info.l4proto == IPPROTO_TCP && !is_new_tcp(ptr::from_ref(info)) {
        if let Some(state) = unsafe {
            current_dae_netns_tcp_state(skb, ptr::from_ref(info), sock_tuple.as_mut_ptr())
        } && state != BPF_TCP_LISTEN
        {
            return unsafe {
                redirect_to_control_plane(
                    skb,
                    link_h_len,
                    ptr::from_ref(info),
                    ptr::addr_of!(key),
                    None,
                    ForwardUdp::default(),
                )
            };
        }
        let routing_result = routing::lookup_routing_result(ptr::addr_of!(key));
        if !routing_result.is_null() {
            unsafe {
                (*skb).mark = (*routing_result).mark;
            }
        }
        return chain_next();
    }

    let mut udp = ForwardUdp::default();
    if info.l4proto == IPPROTO_UDP {
        udp = match track_forward_udp(&mut key) {
            Ok(activity) => activity,
            Err(action) => return action,
        };
    }

    let route_result = routing::route_packet(info, false, ptr::null(), udp.state);
    if route_result < 0 {
        return TC_ACT_SHOT;
    }
    let outbound = (route_result & 0xff) as u8;
    let mark = (route_result >> 8) as u32;
    let must = ((route_result >> 40) & 1) != 0;
    if !routing::save_routing_result(
        ptr::addr_of!(key),
        ptr::from_ref(info),
        outbound,
        mark,
        must,
        ptr::null(),
        info.l4proto == IPPROTO_UDP && !udp.created,
    ) {
        return TC_ACT_SHOT;
    }

    if outbound == routing::ROUTE_OUTBOUND_DIRECT {
        unsafe {
            (*skb).mark = mark;
        }
        return chain_next();
    }
    if outbound == routing::ROUTE_OUTBOUND_BLOCK {
        return TC_ACT_SHOT;
    }
    if !routing::outbound_alive(ptr::from_ref(info), outbound) && !is_dns_udp(ptr::from_ref(info)) {
        return TC_ACT_SHOT;
    }

    unsafe {
        redirect_to_control_plane(
            skb,
            link_h_len,
            ptr::from_ref(info),
            ptr::addr_of!(key),
            None,
            udp,
        )
    }
}

#[inline(always)]
pub fn wan_egress(skb: *mut __sk_buff, link_h_len: u32) -> i32 {
    if unsafe { (*skb).ingress_ifindex } != NOWHERE_IFINDEX {
        return chain_next();
    }
    let mut info = ParsedPacket::zeroed();
    let ret = unsafe { packet::parse_transport(skb, link_h_len, ptr::addr_of_mut!(info)) };
    if info.ipv4_udp_fragment() && info.ipv4_later_fragment() {
        return forward_later_fragment(skb, link_h_len, &info, fragments::WAN_EGRESS);
    }
    if ret != 0 {
        return chain_next();
    }
    let action = classify_wan_egress(skb, link_h_len, &info);
    remember_forward_fragment(skb, &info, fragments::WAN_EGRESS, action)
}

#[inline(always)]
fn classify_wan_egress(skb: *mut __sk_buff, link_h_len: u32, info: &ParsedPacket) -> i32 {
    if info.l4proto == IPPROTO_ICMPV6 {
        return chain_next();
    }

    let mut key = BpfTuplesKey::zeroed();
    unsafe {
        packet::build_tuples(ptr::from_ref(info), ptr::addr_of_mut!(key));
    }

    let cookie = unsafe { helpers::bpf_get_socket_cookie(skb.cast()) };
    let pid_pname = routing::pid_pname_for_cookie(cookie);
    let new_tcp = is_new_tcp(ptr::from_ref(info));
    let track_direct = new_tcp && unsafe { crate::redirect_tcp::begin_syn(skb, pid_pname) };
    if routing::pid_is_control_plane(skb, pid_pname) {
        return physical_wan_control_plane_passthrough_action();
    }

    let mut udp = ForwardUdp::default();
    let outbound: u8;
    let mark: u32;
    if info.l4proto == IPPROTO_TCP && !new_tcp {
        let routing_result = routing::lookup_routing_result(ptr::addr_of!(key));
        if routing_result.is_null() {
            if !packet::tcp_syn(info.tcp_flags)
                && unsafe { crate::redirect_tcp::is_direct(skb, pid_pname, cookie) }
            {
                return chain_next();
            }
            let route = unsafe { crate::redirect_tcp::wan_route(skb, info) };
            if route < 0 {
                return chain_next();
            }
            outbound = route as u8;
            mark = (route >> 8) as u32;
        } else {
            unsafe {
                outbound = (*routing_result).outbound;
                mark = (*routing_result).mark;
            }
        }
    } else {
        if info.l4proto == IPPROTO_UDP {
            udp = match track_forward_udp(&mut key) {
                Ok(activity) => activity,
                Err(action) => return action,
            };
        }

        let route_result = routing::route_packet(info, true, pid_pname, udp.state);
        if route_result < 0 {
            return TC_ACT_SHOT;
        }
        outbound = (route_result & 0xff) as u8;
        mark = (route_result >> 8) as u32;
        let must = ((route_result >> 40) & 1) != 0;
        let handoff = outbound != routing::ROUTE_OUTBOUND_DIRECT || mark != 0 || must;
        if !handoff && track_direct && !pid_pname.is_null() {
            unsafe { ptr::addr_of_mut!((*pid_pname).direct_cookie).write_volatile(cookie) };
        }
        if handoff
            && !routing::save_routing_result(
                ptr::addr_of!(key),
                ptr::from_ref(info),
                outbound,
                mark,
                must,
                pid_pname,
                info.l4proto == IPPROTO_UDP && !udp.created,
            )
        {
            return TC_ACT_SHOT;
        }
    }

    if outbound == routing::ROUTE_OUTBOUND_DIRECT && mark == 0 {
        unsafe {
            (*skb).mark = mark;
        }
        return chain_next();
    }
    if outbound == routing::ROUTE_OUTBOUND_BLOCK {
        return TC_ACT_SHOT;
    }
    if !routing::outbound_alive(ptr::from_ref(info), outbound) && !is_dns_udp(ptr::from_ref(info)) {
        return TC_ACT_SHOT;
    }

    unsafe {
        redirect_to_control_plane(
            skb,
            link_h_len,
            ptr::from_ref(info),
            ptr::addr_of!(key),
            Some((outbound, mark)),
            udp,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_reply_requires_the_runtime_dae0_ingress() {
        assert!(is_proxy_reply_ingress(7, 7));
        assert!(!is_proxy_reply_ingress(8, 7));
        assert!(!is_proxy_reply_ingress(0, 7));
        assert!(!is_proxy_reply_ingress(0, 0));
    }

    fn redirect_entry(link_layer: u8) -> BpfRedirectEntry {
        let mut entry = BpfRedirectEntry::zeroed();
        entry.link_layer = link_layer;
        entry
    }

    #[test]
    fn redirect_entry_records_original_link_layer_without_changing_layout() {
        assert_eq!(
            redirect_link_layer_for_header_len(ETH_HLEN),
            REDIRECT_LINK_LAYER_L2
        );
        assert_eq!(
            redirect_link_layer_for_header_len(0),
            REDIRECT_LINK_LAYER_L3
        );
    }

    #[test]
    fn chain_next_is_non_terminal_pass_through_action() {
        assert_eq!(TCX_NEXT, TC_ACT_UNSPEC);
        assert_eq!(chain_next(), TCX_NEXT);
        assert_ne!(chain_next(), TC_ACT_OK);
        assert_ne!(chain_next(), TC_ACT_SHOT);
    }

    #[test]
    fn unavailable_udp_state_is_terminal_fail_closed() {
        assert_eq!(udp_state_unavailable_action(), TC_ACT_SHOT);
        assert_ne!(udp_state_unavailable_action(), chain_next());
        assert_ne!(udp_state_unavailable_action(), TC_ACT_OK);
        assert_eq!(
            udp_state_unavailable_action_for_policy(
                crate::abi::UDP_STATE_SATURATION_POLICY_FAIL_CLOSED
            ),
            TC_ACT_SHOT
        );
        assert_eq!(
            udp_state_unavailable_action_for_policy(u32::MAX),
            TC_ACT_SHOT
        );
    }

    #[test]
    fn tproxy_port_protection_only_drops_protected_tcp_and_udp_wan_destinations() {
        let port = u16::to_be(12345);
        assert!(protected_wan_destination(IPPROTO_TCP, port, true, port));
        assert!(protected_wan_destination(IPPROTO_UDP, port, true, port));
        assert!(!protected_wan_destination(IPPROTO_TCP, port, false, port));
        assert!(!protected_wan_destination(
            IPPROTO_TCP,
            u16::to_be(443),
            true,
            port
        ));
        assert!(!protected_wan_destination(IPPROTO_ICMPV6, port, true, port));
    }

    #[test]
    fn physical_wan_control_plane_passthrough_continues_the_chain() {
        assert_eq!(
            physical_wan_control_plane_passthrough_action(),
            chain_next()
        );
        assert_ne!(physical_wan_control_plane_passthrough_action(), TC_ACT_OK);
        assert_ne!(physical_wan_control_plane_passthrough_action(), TC_ACT_SHOT);
    }

    #[test]
    fn l3_wan_egress_return_path_defers_temporary_mac_removal_to_kernel_redirect() {
        let l2 = redirect_entry(REDIRECT_LINK_LAYER_L2);
        let l3 = redirect_entry(REDIRECT_LINK_LAYER_L3);
        let unsupported = redirect_entry(0);

        assert_eq!(
            redirect_link_layer_for_header_len(ETH_HLEN),
            REDIRECT_LINK_LAYER_L2
        );
        assert_eq!(
            redirect_link_layer_for_header_len(0),
            REDIRECT_LINK_LAYER_L3
        );
        assert!(redirect_entry_requires_l2_restore(&l2));
        assert!(!redirect_entry_uses_l3_no_mac_redirect(&l2));
        assert!(!redirect_entry_requires_l2_restore(&l3));
        assert!(redirect_entry_uses_l3_no_mac_redirect(&l3));
        assert!(!redirect_entry_requires_l2_restore(&unsupported));
        assert!(!redirect_entry_uses_l3_no_mac_redirect(&unsupported));
    }
}
