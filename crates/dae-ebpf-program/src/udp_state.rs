use core::{ffi::c_void, ptr};

use crate::abi::{BpfTuplesKey, BpfUdpConnState, BpfUdpStateMetrics};
use crate::packet::{self, ParsedPacket};
use crate::{helpers, maps};

const BPF_NOEXIST: u64 = 1;
const CLOCK_MONOTONIC: u64 = 1;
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

// About 1 ms per tick. Keep long custom timeouts on direct rearming.
const TICK_SHIFT: u32 = 20;
const MAX_LAZY_TIMEOUT: u64 = (i32::MAX as u64) << TICK_SHIFT;

#[inline(always)]
fn now_tick() -> u32 {
    #[cfg(target_arch = "bpf")]
    {
        (unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() } >> TICK_SHIFT) as u32
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        0
    }
}

#[inline(always)]
fn remaining_ns(last: u32, now: u32, timeout: u64) -> u64 {
    // Round elapsed time down so quantization never shortens the idle timeout.
    let elapsed = now.wrapping_sub(last).saturating_sub(1);
    timeout.saturating_sub((elapsed as u64) << TICK_SHIFT)
}

#[inline(always)]
// A NOEXIST entry is visible before the inserting CPU initializes its timer.
// Any CPU may complete initialization; -EBUSY means a peer already did init.
// Classification is allowed only after callback installation and a valid start.
unsafe fn initialize_state_timer(state: *mut BpfUdpConnState) -> bool {
    unsafe {
        let timer = ptr::addr_of_mut!((*state).timer).cast::<c_void>();
        let result =
            helpers::bpf_timer_init(timer, maps::udp_conn_state_map_ptr(), CLOCK_MONOTONIC);
        if result != 0 && result != -16 {
            // EBUSY: the same entry already has a timer.
            increment_udp_state_metric(METRIC_TIMER_INIT_FAILURE);
            return false;
        }
        if helpers::bpf_timer_set_callback(timer, refresh_udp_conn_state_timer_cb as *const c_void)
            != 0
        {
            increment_udp_state_metric(METRIC_TIMER_CALLBACK_FAILURE);
            return false;
        }
        ptr::addr_of_mut!((*state).last_seen_tick).write_volatile(now_tick());
        if helpers::bpf_timer_start(timer, crate::abi::param_udp_state_idle_timeout_ns(), 0) != 0 {
            increment_udp_state_metric(METRIC_TIMER_START_FAILURE);
            return false;
        }
        ptr::addr_of_mut!((*state).timer_armed).write_volatile(1);
    }
    true
}

#[inline(always)]
unsafe fn refresh_state_timer(state: *mut BpfUdpConnState) -> *mut BpfUdpConnState {
    // Only initialized timers may take the fast path. The callback checks
    // recent activity before expiry and rearms for the remaining interval.
    let timeout = crate::abi::param_udp_state_idle_timeout_ns();
    if timeout <= MAX_LAZY_TIMEOUT
        && unsafe { ptr::addr_of!((*state).timer_armed).read_volatile() } != 0
    {
        unsafe { ptr::addr_of_mut!((*state).last_seen_tick).write_volatile(now_tick()) };
        return state;
    }
    let result = unsafe {
        helpers::bpf_timer_start(
            ptr::addr_of_mut!((*state).timer).cast::<c_void>(),
            crate::abi::param_udp_state_idle_timeout_ns(),
            0,
        )
    };
    if result == -22 {
        // EINVAL with flags=0: initialization/callback is incomplete.
        if unsafe { initialize_state_timer(state) } {
            return state;
        }
        return ptr::null_mut();
    }
    if result != 0 {
        increment_udp_state_metric(METRIC_TIMER_START_FAILURE);
        return ptr::null_mut();
    }
    state
}

#[inline(never)]
extern "C" fn refresh_udp_conn_state_timer_cb(
    _map: *mut c_void,
    key: *mut BpfTuplesKey,
    state: *mut BpfUdpConnState,
) -> i32 {
    unsafe {
        let timeout = crate::abi::param_udp_state_idle_timeout_ns();
        if timeout <= MAX_LAZY_TIMEOUT {
            let stamp = ptr::addr_of!((*state).last_seen_tick);
            let last = stamp.read_volatile();
            let mut remaining = remaining_ns(last, now_tick(), timeout);
            if remaining == 0 && stamp.read_volatile() != last {
                remaining = remaining_ns(stamp.read_volatile(), now_tick(), timeout);
            }
            if remaining != 0 {
                let timer = ptr::addr_of_mut!((*state).timer).cast::<c_void>();
                if helpers::bpf_timer_start(timer, remaining, 0) == 0 {
                    return 0;
                }
                increment_udp_state_metric(METRIC_TIMER_START_FAILURE);
            }
            ptr::addr_of_mut!((*state).timer_armed).write_volatile(0);
        }
        let _ = helpers::bpf_map_delete_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>());
    }
    0
}

#[inline(always)]
pub unsafe fn refresh_udp_conn_state(
    key: *mut BpfTuplesKey,
    is_wan_ingress_direction: bool,
) -> (*mut BpfUdpConnState, bool) {
    let state = unsafe {
        helpers::bpf_map_lookup_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>())
    }
    .cast::<BpfUdpConnState>();
    if !state.is_null() {
        increment_udp_state_metric(METRIC_STATE_REFRESH);
        return (unsafe { refresh_state_timer(state) }, false);
    }

    unsafe {
        let new_state = BpfUdpConnState::new(is_wan_ingress_direction);
        if helpers::bpf_map_update_elem(
            maps::udp_conn_state_map_ptr(),
            key.cast::<c_void>(),
            ptr::addr_of!(new_state).cast::<c_void>(),
            BPF_NOEXIST,
        ) != 0
        {
            let raced_state =
                helpers::bpf_map_lookup_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>())
                    .cast::<BpfUdpConnState>();
            if !raced_state.is_null() {
                increment_udp_state_metric(METRIC_STATE_REFRESH);
                return (refresh_state_timer(raced_state), false);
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

    if !unsafe { initialize_state_timer(state) } {
        unsafe {
            let _ =
                helpers::bpf_map_delete_elem(maps::udp_conn_state_map_ptr(), key.cast::<c_void>());
        }
        return (ptr::null_mut(), false);
    }

    (state, true)
}

pub fn refresh_reversed_udp_state(info: *const ParsedPacket, from_wan: bool) -> bool {
    let mut key = BpfTuplesKey::zeroed();
    let mut reversed_key = BpfTuplesKey::zeroed();
    unsafe {
        packet::build_tuples(info, ptr::addr_of_mut!(key));
        packet::reverse_tuples(ptr::addr_of!(key), ptr::addr_of_mut!(reversed_key));
        !refresh_udp_conn_state(ptr::addr_of_mut!(reversed_key), from_wan)
            .0
            .is_null()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_elapsed_rounds_down_and_crosses_wrap() {
        let tick = 1_u64 << TICK_SHIFT;
        let ttl = 100 * tick;
        assert_eq!(remaining_ns(42, 42, ttl), ttl);
        assert_eq!(remaining_ns(42, 43, ttl), ttl);
        assert_eq!(remaining_ns(u32::MAX - 10, 89, ttl), tick);
        assert_eq!(remaining_ns(u32::MAX - 10, 90, ttl), 0);
        assert_eq!(remaining_ns(1, 250, ttl), 0);
    }
}
