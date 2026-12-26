use super::*;

#[inline(always)]
pub(super) unsafe fn prepare_peer_frame(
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

#[inline(always)]
pub(super) fn track_forward_udp(key: &mut BpfTuplesKey) -> Result<ForwardUdp, i32> {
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
pub(super) unsafe fn redirect_to_control_plane(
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
