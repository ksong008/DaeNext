use crate::udp_pressure::{self, DIRECTION};
use core::{ffi::c_void, ptr};

use crate::abi::{BpfTuplesKey, BpfUdpConnState, BpfUdpStateMetrics};
use crate::packet::{self, ParsedPacket};
use crate::udp_timer::{self, ArmError, Touch};
use crate::{helpers, maps};

const BPF_NOEXIST: u64 = 1;
const UDP_STATE_METRICS_KEY: u32 = 0;
const METRIC_STATE_CREATED: u32 = 0;
const METRIC_STATE_REFRESH: u32 = 1;
const METRIC_INSERT_FAILURE: u32 = 2;
const METRIC_POST_INSERT_LOOKUP_FAILURE: u32 = 3;
const METRIC_TIMER_INIT_FAILURE: u32 = 4;
const METRIC_TIMER_CALLBACK_FAILURE: u32 = 5;
const METRIC_TIMER_START_FAILURE: u32 = 6;

#[inline(never)]
fn increment_udp_state_metric(metric: u32) {
    let key = UDP_STATE_METRICS_KEY;
    let metrics = unsafe {
        helpers::bpf_map_lookup_elem(
            maps::udp_state_metrics_map_ptr(),
            ptr::addr_of!(key).cast::<c_void>(),
        )
    }
    .cast::<BpfUdpStateMetrics>();
    if metrics.is_null() {
        return;
    }
    let counter = unsafe {
        match metric {
            METRIC_STATE_CREATED => ptr::addr_of_mut!((*metrics).state_created_total),
            METRIC_STATE_REFRESH => ptr::addr_of_mut!((*metrics).state_refresh_total),
            METRIC_INSERT_FAILURE => ptr::addr_of_mut!((*metrics).insert_failure_total),
            METRIC_POST_INSERT_LOOKUP_FAILURE => {
                ptr::addr_of_mut!((*metrics).post_insert_lookup_failure_total)
            }
            METRIC_TIMER_INIT_FAILURE => {
                ptr::addr_of_mut!((*metrics).timer_init_failure_total)
            }
            METRIC_TIMER_CALLBACK_FAILURE => {
                ptr::addr_of_mut!((*metrics).timer_callback_failure_total)
            }
            METRIC_TIMER_START_FAILURE => {
                ptr::addr_of_mut!((*metrics).timer_start_failure_total)
            }
            _ => return,
        }
    };
    unsafe {
        counter.write_volatile(counter.read_volatile().wrapping_add(1));
    }
}

#[inline(always)]
unsafe fn refresh_state_timer(
    key: *const BpfTuplesKey,
    state: *mut BpfUdpConnState,
    inserted: bool,
    time: u64,
) -> *mut BpfUdpConnState {
    unsafe {
        let lock = ptr::addr_of_mut!((*state).lock);
        let stamp = ptr::addr_of_mut!((*state).last_seen_ns);
        let idle = crate::abi::param_udp_state_idle_timeout_ns();
        // Only a published timestamp may bypass the lock. The timer includes
        // the skipped interval, so it cannot retire a recently seen flow.
        if !inserted && udp_timer::recent(stamp.read_volatile(), time, idle) {
            return state;
        }
        // A successful NOEXIST insertion starts pending. A concurrent
        // observer may still finish first. Publication rechecks under lock.
        if !inserted {
            match udp_timer::touch(lock, stamp, time, false, || {}) {
                Touch::Live => return state,
                Touch::Retiring => return ptr::null_mut(),
                Touch::Pending => {}
            }
        }
        let map = maps::udp_conn_state_map_ptr();
        let result = udp_timer::arm(
            ptr::addr_of_mut!((*state).timer),
            map,
            refresh_udp_conn_state_timer_cb as *const c_void,
            udp_timer::deadline_ns(idle),
            time,
        );
        if let Err(error) = result {
            increment_udp_state_metric(match error {
                ArmError::Init => METRIC_TIMER_INIT_FAILURE,
                ArmError::Callback => METRIC_TIMER_CALLBACK_FAILURE,
                ArmError::Start => METRIC_TIMER_START_FAILURE,
            });
            if udp_timer::abandon(lock, stamp) {
                if helpers::bpf_map_delete_elem(map, key.cast()) == 0 {
                    udp_pressure::account(DIRECTION, udp_pressure::ABANDONED);
                }
                return ptr::null_mut();
            }
        }
        if udp_timer::touch(lock, stamp, time, result.is_ok(), || {}) == Touch::Live {
            state
        } else {
            ptr::null_mut()
        }
    }
}

// Only the winner of both NOEXIST insertions can lend its first wakeup.
// The direction and redirect hashes are private to this object. A downstream
// mapping can survive direction expiry, so lending on a collision is unsafe.
#[inline(always)]
pub(super) unsafe fn share_first_wakeup(state: *mut BpfUdpConnState) -> bool {
    unsafe {
        helpers::locked(ptr::addr_of_mut!((*state).lock), || {
            if (*state).reply_wakeup != BpfUdpConnState::WAKEUP_OPEN
                || matches!(
                    (*state).last_seen_ns,
                    udp_timer::PENDING | udp_timer::RETIRING
                )
            {
                return false;
            }
            (*state).reply_wakeup = BpfUdpConnState::WAKEUP_SHARED;
            true
        })
    }
}

// Even an early callback closes registration. After this point an
// inserter must arm its own timer, regardless of remaining direction TTL.
#[inline(always)]
unsafe fn take_first_wakeup(state: *mut BpfUdpConnState) -> bool {
    unsafe {
        helpers::locked(ptr::addr_of_mut!((*state).lock), || {
            let shared = (*state).reply_wakeup == BpfUdpConnState::WAKEUP_SHARED;
            (*state).reply_wakeup = BpfUdpConnState::WAKEUP_CLOSED;
            shared
        })
    }
}

#[inline(never)]
extern "C" fn refresh_udp_conn_state_timer_cb(
    _map: *mut c_void,
    key: *mut BpfTuplesKey,
    state: *mut BpfUdpConnState,
) -> i32 {
    unsafe {
        if take_first_wakeup(state) {
            crate::redirect_udp::first_wakeup(key);
        }
        let event = match udp_timer::expire(
            ptr::addr_of_mut!((*state).lock),
            ptr::addr_of_mut!((*state).last_seen_ns),
            udp_timer::deadline_ns(crate::abi::param_udp_state_idle_timeout_ns()),
            |left| helpers::bpf_timer_start(ptr::addr_of_mut!((*state).timer).cast(), left, 0) == 0,
        ) {
            Ok(false) => return 0,
            Ok(true) => udp_pressure::EXPIRED,
            Err(()) => {
                increment_udp_state_metric(METRIC_TIMER_START_FAILURE);
                udp_pressure::ABANDONED
            }
        };
        if helpers::bpf_map_delete_elem(maps::udp_conn_state_map_ptr(), key.cast()) == 0 {
            udp_pressure::account(DIRECTION, event);
        }
    }
    0
}

#[inline(always)]
pub(super) unsafe fn refresh_udp_conn_state(
    key: *mut BpfTuplesKey,
    is_wan_ingress_direction: bool,
    time: u64,
) -> (*mut BpfUdpConnState, bool) {
    let state = unsafe {
        helpers::bpf_map_lookup_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>())
    }
    .cast::<BpfUdpConnState>();
    if !state.is_null() {
        increment_udp_state_metric(METRIC_STATE_REFRESH);
        return (
            unsafe { refresh_state_timer(key, state, false, time) },
            false,
        );
    }

    unsafe {
        let new_state = BpfUdpConnState::new(is_wan_ingress_direction);
        let admitted = udp_pressure::reserve(DIRECTION, (*key).dport);
        let result = if admitted {
            let result = helpers::bpf_map_update_elem(
                maps::udp_conn_state_map_ptr(),
                key.cast::<c_void>(),
                ptr::addr_of!(new_state).cast::<c_void>(),
                BPF_NOEXIST,
            );
            udp_pressure::account(DIRECTION, result);
            result
        } else {
            -7
        };
        if result != 0 {
            let raced_state =
                helpers::bpf_map_lookup_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>())
                    .cast::<BpfUdpConnState>();
            if !raced_state.is_null() {
                increment_udp_state_metric(METRIC_STATE_REFRESH);
                return (refresh_state_timer(key, raced_state, false, time), false);
            }
            if !admitted {
                udp_pressure::account(DIRECTION, udp_pressure::REJECTED);
            }
            increment_udp_state_metric(METRIC_INSERT_FAILURE);
            return (ptr::null_mut(), false);
        }
    }
    increment_udp_state_metric(METRIC_STATE_CREATED);

    let state = unsafe {
        helpers::bpf_map_lookup_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>())
    }
    .cast::<BpfUdpConnState>();
    if state.is_null() {
        increment_udp_state_metric(METRIC_POST_INSERT_LOOKUP_FAILURE);
        return (ptr::null_mut(), false);
    }

    (unsafe { refresh_state_timer(key, state, true, time) }, true)
}

pub fn refresh_reversed_udp_state(info: *const ParsedPacket, from_wan: bool) -> bool {
    let mut key = BpfTuplesKey::zeroed();
    let mut reversed_key = BpfTuplesKey::zeroed();
    unsafe {
        packet::build_tuples(info, ptr::addr_of_mut!(key));
        packet::reverse_tuples(ptr::addr_of!(key), ptr::addr_of_mut!(reversed_key));
        !refresh_udp_conn_state(ptr::addr_of_mut!(reversed_key), from_wan, udp_timer::now())
            .0
            .is_null()
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp_state.rs"]
mod tests;
