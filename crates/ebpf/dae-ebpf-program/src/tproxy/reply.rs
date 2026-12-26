use super::*;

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
