//! Established proxy sockets retain an independent copy of the return path.
//! The LRU remains the handoff for the handshake and for sockets without storage.
use crate::{
    abi::{BpfRedirectEntry, BpfRedirectKey, BpfTcpRedirect, REDIRECT_TRACK_ABI_VERSION},
    helpers, maps,
    packet::{self, IPPROTO_TCP, ParsedPacket},
};
use aya_ebpf::bindings::__sk_buff;
use core::ptr;

#[inline(never)]
pub(super) unsafe fn store(
    key: *const BpfRedirectKey,
    entry: *const BpfRedirectEntry,
    outbound: u8,
    mark: u32,
    syn: bool,
) -> bool {
    unsafe {
        let map = maps::redirect_track_map_ptr(IPPROTO_TCP);
        // SYN always starts with an unsaved handoff, even for tuple reuse.
        if !syn {
            let old = helpers::bpf_map_lookup_elem(map, key.cast()).cast::<BpfTcpRedirect>();
            if !old.is_null()
                && (*old).outbound == outbound
                && (*old).mark == mark
                && (*old).entry == *entry
            {
                return true;
            }
        }
        let next = BpfTcpRedirect {
            entry: *entry,
            mark,
            outbound,
            ..Default::default()
        };
        helpers::bpf_map_update_elem(map, key.cast(), ptr::addr_of!(next).cast(), 0) == 0
    }
}

#[inline(always)]
fn proxy_netns() -> u64 {
    // Kernel network namespace IDs are signed. -1 denotes the current namespace.
    crate::abi::param_dae_netns_id() as i32 as i64 as u64
}

// Only an established connection or a child in teardown can own a
// redirect. Exclude listening sockets, pending handshakes and time wait.
#[cfg(any(target_arch = "bpf", test))]
#[inline(always)]
fn socket_owns_flow(state: u32) -> bool {
    // ESTABLISHED, FIN_WAIT1/2, CLOSE_WAIT, LAST_ACK and CLOSING.
    matches!(state, 1 | 4 | 5 | 8 | 9 | 11)
}

// Both the peer and reply hooks pass the forward tuple. Only the peer is
// already in the namespace containing the transparent proxy socket.
#[cfg(target_arch = "bpf")]
#[inline(always)]
unsafe fn socket_copy(
    skb: *mut __sk_buff,
    key: &BpfRedirectKey,
    ipv4: bool,
    netns: u64,
    source: *mut BpfTcpRedirect,
    dst: *mut BpfTcpRedirect,
) -> bool {
    use crate::{abi::BpfTcpOwner, packet::BpfSockTuple};
    use aya_ebpf::helpers::{bpf_sk_lookup_tcp, bpf_sk_release, bpf_sk_storage_get};
    const CREATE: u64 = 1;
    unsafe {
        let mut tuple = core::mem::MaybeUninit::<BpfSockTuple>::uninit();
        let t = tuple.as_mut_ptr();
        let len = packet::write_sock_tuple(t, ipv4, &key.sip, &key.dip, key.sport, key.dport);
        let sk = bpf_sk_lookup_tcp(skb.cast(), t.cast(), len, netns, 0);
        if sk.is_null() {
            return false;
        }
        // Never let the listening socket share a return path across clients.
        let mut success = false;
        if socket_owns_flow((*sk).state) {
            let storage = bpf_sk_storage_get(
                maps::tcp_owner_map_ptr().cast(),
                sk.cast(),
                ptr::null_mut(),
                if source.is_null() { 0 } else { CREATE },
            )
            .cast::<BpfTcpOwner>();
            if !storage.is_null() {
                success = helpers::locked(ptr::addr_of_mut!((*storage).lock), || {
                    let data = ptr::addr_of_mut!((*storage).redirect);
                    if !source.is_null() {
                        ptr::copy_nonoverlapping(source, data, 1);
                        true
                    } else if (*data).entry.abi_version == REDIRECT_TRACK_ABI_VERSION {
                        ptr::copy_nonoverlapping(data, dst, 1);
                        true
                    } else {
                        false
                    }
                });
            }
        }
        bpf_sk_release(sk.cast());
        success
    }
}

#[cfg(not(target_arch = "bpf"))]
unsafe fn socket_copy(
    _: *mut __sk_buff,
    _: &BpfRedirectKey,
    _: bool,
    _: u64,
    _: *mut BpfTcpRedirect,
    _: *mut BpfTcpRedirect,
) -> bool {
    false
}

#[inline(always)]
pub(super) unsafe fn lookup(
    skb: *mut __sk_buff,
    info: &ParsedPacket,
    key: &BpfRedirectKey,
    peer: bool,
    out: *mut BpfRedirectEntry,
) -> *mut BpfRedirectEntry {
    unsafe {
        let value = helpers::bpf_map_lookup_elem(
            maps::redirect_track_map_ptr(IPPROTO_TCP),
            ptr::from_ref(key).cast(),
        )
        .cast::<BpfTcpRedirect>();
        if packet::tcp_syn(info.tcp_flags)
            || (!value.is_null()
                && ((*value).saved != 0
                    || (*value).entry.abi_version != REDIRECT_TRACK_ABI_VERSION))
        {
            return value.cast();
        }
        let mut backup = BpfTcpRedirect::default();
        if socket_copy(
            skb,
            key,
            info.is_ipv4 != 0,
            if peer { u64::MAX } else { proxy_netns() },
            value,
            &mut backup,
        ) {
            if value.is_null() {
                *out = backup.entry;
                return out;
            }
            (*value).saved = 1;
        }
        value.cast()
    }
}

// A proxy socket can outlive the shared routing handoff as well as the
// redirect LRU. Reuse only a WAN decision for this object's live socket.
#[inline(never)]
pub(super) unsafe fn wan_route(skb: *mut __sk_buff, info: &ParsedPacket) -> i64 {
    if packet::tcp_syn(info.tcp_flags) {
        return -1;
    }
    let key = BpfRedirectKey {
        sip: info.sip,
        dip: info.dip,
        sport: info.sport,
        dport: info.dport,
        l4proto: IPPROTO_TCP,
        abi_version: REDIRECT_TRACK_ABI_VERSION,
        padding: [0; 2],
        generation: crate::abi::param_redirect_generation(),
    };
    let mut backup = BpfTcpRedirect::default();
    if unsafe {
        socket_copy(
            skb,
            &key,
            info.is_ipv4 != 0,
            proxy_netns(),
            ptr::null_mut(),
            &mut backup,
        )
    } && backup.entry.from_wan != 0
    {
        ((backup.mark as i64) << 8) | backup.outbound as i64
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_live_child_sockets_can_own_redirects() {
        let owners = (0..=12)
            .filter(|state| super::socket_owns_flow(*state))
            .collect::<Vec<_>>();
        assert_eq!(owners, [1, 4, 5, 8, 9, 11]);
    }
}
