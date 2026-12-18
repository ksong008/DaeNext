//! UDP replies can keep a proxy session alive beyond its direction timer.
//! First observers cooperate to arm the timer without replacing a timed value.
use crate::abi::{
    BpfRedirectEntry, BpfRedirectKey, BpfUdpRedirect, param_udp_state_idle_timeout_ns,
};
use crate::udp_timer::{self, Touch};
use crate::{helpers, maps, packet::IPPROTO_UDP};
use core::{ffi::c_void, ptr};

const BPF_NOEXIST: u64 = 1;

#[inline(always)]
fn timeout_ns() -> u64 {
    // Match the resident proxy idle floor, including low-memory profiles.
    param_udp_state_idle_timeout_ns().max(120_000_000_000)
}

// Both directions may encounter the NOEXIST snapshot before its creator
// starts the timer. Never publish a reply snapshot until a start succeeds.
#[inline(always)]
unsafe fn access(
    key: *const BpfRedirectKey,
    value: *mut BpfUdpRedirect,
    update: impl Fn() + Copy,
) -> bool {
    unsafe {
        let lock = ptr::addr_of_mut!((*value).lock);
        let stamp = ptr::addr_of_mut!((*value).last_seen_ns);
        match udp_timer::touch(lock, stamp, false, update) {
            Touch::Live => return true,
            Touch::Retiring => return false,
            Touch::Pending => {}
        }
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let armed = udp_timer::arm(
            ptr::addr_of_mut!((*value).timer),
            map,
            expire as *const c_void,
            timeout_ns(),
        )
        .is_ok();
        if !armed && udp_timer::abandon(lock, stamp) {
            let _ = helpers::bpf_map_delete_elem(map, key.cast());
            return false;
        }
        udp_timer::touch(lock, stamp, armed, update) == Touch::Live
    }
}

#[inline(always)]
pub unsafe fn reply(key: *const BpfRedirectKey, out: *mut BpfRedirectEntry) -> bool {
    unsafe {
        let value =
            helpers::bpf_map_lookup_elem(maps::redirect_track_map_ptr(IPPROTO_UDP), key.cast())
                .cast::<BpfUdpRedirect>();
        !value.is_null() && access(key, value, || *out = (*value).entry)
    }
}

#[inline(never)]
pub unsafe fn store(
    key: *const BpfRedirectKey,
    entry: *const BpfRedirectEntry,
    new_direction: bool,
) -> bool {
    unsafe {
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let mut value = if new_direction {
            ptr::null_mut()
        } else {
            helpers::bpf_map_lookup_elem(map, key.cast()).cast::<BpfUdpRedirect>()
        };
        if value.is_null() {
            let initial = BpfUdpRedirect {
                entry: *entry,
                ..Default::default()
            };
            // A concurrent creator or a still-live downstream mapping wins.
            let _ = helpers::bpf_map_update_elem(
                map,
                key.cast(),
                ptr::addr_of!(initial).cast(),
                BPF_NOEXIST,
            );
            value = helpers::bpf_map_lookup_elem(map, key.cast()).cast();
            if value.is_null() {
                return false;
            }
        }
        access(key, value, || (*value).entry = *entry)
    }
}

#[inline(never)]
extern "C" fn expire(
    _map: *mut c_void,
    key: *mut BpfRedirectKey,
    value: *mut BpfUdpRedirect,
) -> i32 {
    unsafe {
        match udp_timer::expire(
            ptr::addr_of_mut!((*value).lock),
            ptr::addr_of_mut!((*value).last_seen_ns),
            ptr::addr_of_mut!((*value).timer),
            timeout_ns(),
        ) {
            Ok(false) => return 0,
            Ok(true) => {}
            Err(()) => crate::tproxy::redirect_update_failed(),
        }
        let _ = helpers::bpf_map_delete_elem(maps::redirect_track_map_ptr(IPPROTO_UDP), key.cast());
    }
    0
}
