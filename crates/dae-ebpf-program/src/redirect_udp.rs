//! UDP replies can keep a proxy session alive beyond its direction timer.
//! First observers cooperate to arm the timer without replacing a timed value.
use crate::abi::{
    BpfRedirectEntry, BpfRedirectKey, BpfTuplesKey, BpfUdpConnState, BpfUdpRedirect,
    param_udp_state_idle_timeout_ns,
};
use crate::udp_timer::{self, Touch};
use crate::{helpers, maps, packet::IPPROTO_UDP};
use core::{ffi::c_void, ptr};

const BPF_NOEXIST: u64 = 1;

#[inline(always)]
fn timeout_ns() -> u64 {
    // Match the resident proxy idle floor, including low-memory profiles.
    udp_timer::deadline_ns(param_udp_state_idle_timeout_ns().max(120_000_000_000))
}

// Both directions may encounter the NOEXIST snapshot before its creator
// arranges expiry. An observer of a pending entry can still arm it directly.
#[inline(always)]
unsafe fn access(
    key: *const BpfRedirectKey,
    value: *mut BpfUdpRedirect,
    inserted: bool,
    time: u64,
    update: impl Fn() + Copy,
) -> bool {
    unsafe {
        let lock = ptr::addr_of_mut!((*value).lock);
        let stamp = ptr::addr_of_mut!((*value).last_seen_ns);
        // A new direction alone does not prove the reply was just inserted.
        if !inserted {
            match udp_timer::touch(lock, stamp, time, false, update) {
                Touch::Live => return true,
                Touch::Retiring => return false,
                Touch::Pending => {}
            }
        }
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let armed = udp_timer::arm(
            ptr::addr_of_mut!((*value).timer),
            map,
            expire as *const c_void,
            timeout_ns(),
            time,
        )
        .is_ok();
        if !armed && udp_timer::abandon(lock, stamp) {
            let _ = helpers::bpf_map_delete_elem(map, key.cast());
            return false;
        }
        udp_timer::touch(lock, stamp, time, armed, update) == Touch::Live
    }
}

#[inline(always)]
pub unsafe fn reply(key: *const BpfRedirectKey, out: *mut BpfRedirectEntry) -> bool {
    unsafe {
        let value =
            helpers::bpf_map_lookup_elem(maps::redirect_track_map_ptr(IPPROTO_UDP), key.cast())
                .cast::<BpfUdpRedirect>();
        !value.is_null()
            && access(key, value, false, udp_timer::now(), || {
                *out = (*value).entry
            })
    }
}

// A recent forward packet may have nothing to publish. The extra second
// on the idle deadline covers the maximum skipped refresh interval.
// Compare the entire link-layer entry. Never use this unlocked observation
// to restore a packet. A simultaneous metadata change may win, just as
// it would if it acquired the writer lock immediately after this packet.
#[inline(always)]
unsafe fn already_published(
    value: *const BpfUdpRedirect,
    entry: *const BpfRedirectEntry,
    time: u64,
) -> bool {
    unsafe {
        let stamp = ptr::addr_of!((*value).last_seen_ns).read_volatile();
        udp_timer::recent(stamp, time, timeout_ns())
            && ptr::addr_of!((*value).entry).read_volatile() == *entry
    }
}

// Inlining lets LLVM reuse the routing scratch space for the initial
// value instead of stacking another frame on the TC program.
#[inline(always)]
pub unsafe fn store(
    key: *const BpfRedirectKey,
    entry: *const BpfRedirectEntry,
    new_direction: *mut BpfUdpConnState,
    time: u64,
) -> bool {
    unsafe {
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let mut value = if !new_direction.is_null() {
            ptr::null_mut()
        } else {
            helpers::bpf_map_lookup_elem(map, key.cast()).cast::<BpfUdpRedirect>()
        };
        if !value.is_null() && already_published(value, entry, time) {
            return true;
        }
        let mut inserted = false;
        if value.is_null() {
            let initial = BpfUdpRedirect {
                entry: *entry,
                ..Default::default()
            };
            // A concurrent creator or a still-live downstream mapping wins.
            inserted = helpers::bpf_map_update_elem(
                map,
                key.cast(),
                ptr::addr_of!(initial).cast(),
                BPF_NOEXIST,
            ) == 0;
            value = helpers::bpf_map_lookup_elem(map, key.cast()).cast();
            if value.is_null() {
                return false;
            }
        }
        // The source is on the TC stack and the destination is in the map.
        // A generic aggregate assignment may emit a looping memmove inside
        // the spin lock, exhausting the WAN verifier budget.
        let destination = ptr::addr_of_mut!((*value).entry);
        let publish = || ptr::copy_nonoverlapping(entry, destination, 1);
        // Register after insertion and before publishing the timestamp. A
        // racing callback sees either a pending value or its real deadline.
        if inserted
            && !new_direction.is_null()
            && crate::udp_state::share_first_wakeup(new_direction)
        {
            return udp_timer::touch(
                ptr::addr_of_mut!((*value).lock),
                ptr::addr_of_mut!((*value).last_seen_ns),
                time,
                true,
                publish,
            ) == Touch::Live;
        }
        access(key, value, inserted, time, publish)
    }
}

#[inline(never)]
extern "C" fn expire(
    _map: *mut c_void,
    key: *mut BpfRedirectKey,
    value: *mut BpfUdpRedirect,
) -> i32 {
    unsafe {
        reclaim(key, value, false);
    }
    0
}

#[inline(always)]
unsafe fn reclaim(key: *const BpfRedirectKey, value: *mut BpfUdpRedirect, first: bool) {
    unsafe {
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let timer = ptr::addr_of_mut!((*value).timer);
        match udp_timer::expire(
            ptr::addr_of_mut!((*value).lock),
            ptr::addr_of_mut!((*value).last_seen_ns),
            timeout_ns(),
            |left| {
                if first {
                    udp_timer::arm(timer, map, expire as *const c_void, left, 0).is_ok()
                } else {
                    helpers::bpf_timer_start(timer.cast(), left, 0) == 0
                }
            },
        ) {
            Ok(false) => return,
            Ok(true) => {}
            Err(()) => crate::tproxy::redirect_update_failed(),
        }
        let _ = helpers::bpf_map_delete_elem(map, key.cast());
    }
}

// At the first direction wakeup, expire an idle reply immediately. If
// downstream activity or the 120 s floor extended its life, give it its
// own timer for the remaining interval before releasing the direction.
#[inline(always)]
pub(super) unsafe fn first_wakeup(tuple: *const BpfTuplesKey) {
    unsafe {
        let mut key = BpfRedirectKey::zeroed();
        crate::redirect_key::from_forward_tuple(tuple, &mut key);
        let map = maps::redirect_track_map_ptr(IPPROTO_UDP);
        let value =
            helpers::bpf_map_lookup_elem(map, ptr::addr_of!(key).cast()).cast::<BpfUdpRedirect>();
        if !value.is_null() {
            reclaim(&key, value, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_identical_recent_forward_metadata_can_skip_the_lock() {
        let mut value = BpfUdpRedirect {
            last_seen_ns: 100,
            ..Default::default()
        };
        let entry = value.entry;
        unsafe {
            assert!(already_published(&value, &entry, 100));
            assert!(already_published(&value, &entry, 1_000_000_099));
            assert!(!already_published(&value, &entry, 1_000_000_100));
            assert!(!already_published(&value, &entry, 99));
            for different in [
                BpfRedirectEntry {
                    ifindex: 3,
                    ..entry
                },
                BpfRedirectEntry {
                    smac: [1; 6],
                    ..entry
                },
                BpfRedirectEntry {
                    dmac: [2; 6],
                    ..entry
                },
                BpfRedirectEntry {
                    from_wan: 1,
                    ..entry
                },
                BpfRedirectEntry {
                    link_layer: 1,
                    ..entry
                },
                BpfRedirectEntry {
                    abi_version: 1,
                    ..entry
                },
                BpfRedirectEntry {
                    vlan_metadata: 2,
                    ..entry
                },
                BpfRedirectEntry {
                    vlan_tci: [0, 123],
                    ..entry
                },
            ] {
                assert!(!already_published(&value, &different, 101));
            }
            for stamp in [udp_timer::PENDING, udp_timer::RETIRING] {
                value.last_seen_ns = stamp;
                assert!(!already_published(&value, &entry, 101));
            }
        }
    }

    #[test]
    fn delayed_inserter_preserves_newer_activity_and_cannot_revive_a_reply() {
        let key = BpfRedirectKey::zeroed();
        let mut reply = BpfUdpRedirect::default();
        unsafe {
            // The observer finished setup while the NOEXIST winner was delayed.
            assert!(access(&key, &mut reply, false, 200, || {}));
            assert!(access(&key, &mut reply, true, 100, || {}));
            assert_eq!(reply.last_seen_ns, 200);
            reply.last_seen_ns = udp_timer::RETIRING;
            assert!(!access(&key, &mut reply, true, 300, || panic!()));
        }
    }
}
