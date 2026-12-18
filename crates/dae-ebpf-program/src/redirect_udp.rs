//! UDP replies can keep a proxy session alive beyond its direction timer.
//! Only the inserting CPU initializes the timer. Never replace a timed value.
use crate::abi::{
    BpfRedirectEntry, BpfRedirectKey, BpfUdpRedirect, param_udp_state_idle_timeout_ns,
};
use crate::{helpers, maps, packet::IPPROTO_UDP};
use core::{ffi::c_void, ptr};

const BPF_NOEXIST: u64 = 1;
const CLOCK_MONOTONIC: u64 = 1;

#[inline(always)]
fn timeout_ns() -> u64 {
    // Match the resident proxy idle floor, including low-memory profiles.
    param_udp_state_idle_timeout_ns().max(120_000_000_000)
}

#[inline(always)]
fn now() -> u64 {
    #[cfg(target_arch = "bpf")]
    unsafe {
        aya_ebpf::helpers::bpf_ktime_get_ns()
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        1
    }
}

#[inline(always)]
unsafe fn lock(value: *mut BpfUdpRedirect) {
    #[cfg(target_arch = "bpf")]
    unsafe {
        aya_ebpf::helpers::bpf_spin_lock(ptr::addr_of_mut!((*value).lock).cast());
    }
    #[cfg(not(target_arch = "bpf"))]
    let _ = value;
}

#[inline(always)]
unsafe fn unlock(value: *mut BpfUdpRedirect) {
    #[cfg(target_arch = "bpf")]
    unsafe {
        aya_ebpf::helpers::bpf_spin_unlock(ptr::addr_of_mut!((*value).lock).cast());
    }
    #[cfg(not(target_arch = "bpf"))]
    let _ = value;
}

// Keep the MAC, VLAN and interface snapshot coherent across a path change.
// Zero denotes an initializing or retiring entry. A packet cannot revive it
// between the expiry decision and the deletion.
#[inline(always)]
unsafe fn refresh(value: *mut BpfUdpRedirect, entry: *const BpfRedirectEntry) -> bool {
    unsafe {
        let time = now();
        lock(value);
        let live = (*value).last_seen_ns != 0;
        if live {
            (*value).last_seen_ns = time.max((*value).last_seen_ns);
            (*value).entry = *entry;
        }
        unlock(value);
        live
    }
}

#[inline(always)]
pub unsafe fn reply(key: *const BpfRedirectKey, out: *mut BpfRedirectEntry) -> bool {
    unsafe {
        let value =
            helpers::bpf_map_lookup_elem(maps::redirect_track_map_ptr(IPPROTO_UDP), key.cast())
                .cast::<BpfUdpRedirect>();
        if value.is_null() {
            return false;
        }
        let time = now();
        lock(value);
        let live = (*value).last_seen_ns != 0;
        if live {
            (*value).last_seen_ns = time.max((*value).last_seen_ns);
            *out = (*value).entry;
        }
        unlock(value);
        live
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
        // New direction is a hint. A downstream-only reply mapping may
        // still exist. NOEXIST below protects its timer and we refresh the
        // winning entry on collision.
        if !new_direction {
            let value = helpers::bpf_map_lookup_elem(map, key.cast()).cast::<BpfUdpRedirect>();
            if !value.is_null() {
                return refresh(value, entry);
            }
        }
        let initial = BpfUdpRedirect {
            entry: *entry,
            ..Default::default()
        };
        let inserted = helpers::bpf_map_update_elem(
            map,
            key.cast(),
            ptr::addr_of!(initial).cast(),
            BPF_NOEXIST,
        ) == 0;
        let value = helpers::bpf_map_lookup_elem(map, key.cast()).cast::<BpfUdpRedirect>();
        if value.is_null() {
            return false;
        }
        if !inserted {
            return refresh(value, entry);
        }
        let timer = ptr::addr_of_mut!((*value).timer).cast();
        if helpers::bpf_timer_init(timer, map, CLOCK_MONOTONIC) != 0
            || helpers::bpf_timer_set_callback(timer, expire as *const c_void) != 0
            || helpers::bpf_timer_start(timer, timeout_ns(), 0) != 0
        {
            let _ = helpers::bpf_map_delete_elem(map, key.cast());
            return false;
        }
        let time = now();
        lock(value);
        (*value).last_seen_ns = time;
        unlock(value);
        true
    }
}

#[inline(never)]
extern "C" fn expire(
    _map: *mut c_void,
    key: *mut BpfRedirectKey,
    value: *mut BpfUdpRedirect,
) -> i32 {
    unsafe {
        let time = now();
        let ttl = timeout_ns();
        lock(value);
        let remaining = ttl.saturating_sub(time.saturating_sub((*value).last_seen_ns));
        if remaining == 0 {
            (*value).last_seen_ns = 0;
        }
        unlock(value);
        if remaining != 0 {
            let timer = ptr::addr_of_mut!((*value).timer).cast();
            if helpers::bpf_timer_start(timer, remaining, 0) == 0 {
                return 0;
            }
            crate::tproxy::redirect_update_failed();
        }
        let _ = helpers::bpf_map_delete_elem(maps::redirect_track_map_ptr(IPPROTO_UDP), key.cast());
    }
    0
}
