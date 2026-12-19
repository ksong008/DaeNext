//! Timer ownership shared by UDP direction and reply maps. BTF requires
//! the lock and timer to be direct members of each map value.
use crate::{
    abi::{bpf_spin_lock, bpf_timer},
    helpers,
};
use core::ffi::c_void;

pub(super) const PENDING: u64 = 0;
pub(super) const RETIRING: u64 = u64::MAX;

#[inline(always)]
pub(super) fn now() -> u64 {
    #[cfg(target_arch = "bpf")]
    unsafe {
        // Both helpers use CLOCK_MONOTONIC. Only long idle windows have
        // slack for the scheduler tick used by the coarse clock.
        if coalescing(crate::abi::param_udp_state_idle_timeout_ns()) {
            aya_ebpf::helpers::bpf_ktime_get_coarse_ns().max(1)
        } else {
            aya_ebpf::helpers::bpf_ktime_get_ns().max(1)
        }
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        1
    }
}

// Coalesce writes for busy flows. Give the deadline the same slack so
// that a skipped refresh can never shorten the configured idle interval.
// Short test and diagnostic timeouts retain their exact semantics.
const REFRESH_NS: u64 = 1_000_000_000;

#[inline(always)]
fn coalescing(idle: u64) -> bool {
    idle >= 5 * REFRESH_NS
}

#[inline(always)]
pub(super) fn deadline_ns(idle: u64) -> u64 {
    if coalescing(idle) {
        idle.saturating_add(REFRESH_NS)
    } else {
        idle
    }
}

#[inline(always)]
pub(super) fn recent(last: u64, time: u64, idle: u64) -> bool {
    coalescing(idle) && last != PENDING && last != RETIRING && time.wrapping_sub(last) < REFRESH_NS
}

use crate::helpers::locked;

#[derive(PartialEq, Eq, Debug)]
pub enum Touch {
    Pending,
    Live,
    Retiring,
}

#[inline(always)]
unsafe fn record(stamp: *mut u64, time: u64, armed: bool, update: impl FnOnce()) -> Touch {
    unsafe {
        match *stamp {
            RETIRING => Touch::Retiring,
            PENDING if !armed => Touch::Pending,
            last => {
                // A racing observer may have recorded the same tick already.
                // Metadata can still change independently of the clock.
                if time > last {
                    *stamp = time;
                }
                update();
                Touch::Live
            }
        }
    }
}

// Only publish after a successful start or delegation to a live timer. Delayed
// observers cannot roll back a newer timestamp or revive a retiring value.
#[inline(always)]
pub unsafe fn touch(
    lock: *mut bpf_spin_lock,
    stamp: *mut u64,
    time: u64,
    armed: bool,
    update: impl FnOnce(),
) -> Touch {
    unsafe { locked(lock, || record(stamp, time, armed, update)) }
}

#[derive(Clone, Copy)]
pub enum ArmError {
    Init,
    Callback,
    Start,
}

#[inline(always)]
pub unsafe fn arm(
    timer: *mut bpf_timer,
    map: *mut c_void,
    callback: *const c_void,
    ttl: u64,
    arrival: u64,
) -> Result<(), ArmError> {
    const CLOCK_MONOTONIC: u64 = 1;
    const EBUSY: i64 = -16;
    unsafe {
        let timer = timer.cast();
        let result = helpers::bpf_timer_init(timer, map, CLOCK_MONOTONIC);
        // Init is serialized by the kernel. A competitor may have initialized
        // the timer without setting the callback or starting it yet.
        if result != 0 && result != EBUSY {
            return Err(ArmError::Init);
        }
        if helpers::bpf_timer_set_callback(timer, callback) != 0 {
            return Err(ArmError::Callback);
        }
        start_at_arrival(arrival, ttl, |when, flags| {
            helpers::bpf_timer_start(timer, when, flags)
        })
    }
}

// Reuse the arrival timestamp for the first deadline. Callbacks that
// transfer a remaining interval (arrival == 0) always use a relative delay.
#[inline(always)]
fn start_at_arrival(
    arrival: u64,
    ttl: u64,
    mut start: impl FnMut(u64, u64) -> i64,
) -> Result<(), ArmError> {
    const BPF_F_TIMER_ABS: u64 = 1;
    const EINVAL: i64 = -22;
    if arrival != 0 && coalescing(ttl) {
        match start(arrival.saturating_add(ttl), BPF_F_TIMER_ABS) {
            0 => return Ok(()),
            // Older kernels reject the unsupported flag before arming.
            EINVAL => {}
            _ => return Err(ArmError::Start),
        }
    }
    if start(ttl, 0) == 0 {
        Ok(())
    } else {
        Err(ArmError::Start)
    }
}

// Exactly one failing initializer may claim deletion, and only while no
// successful initializer has published a usable value.
#[inline(always)]
pub unsafe fn abandon(lock: *mut bpf_spin_lock, stamp: *mut u64) -> bool {
    unsafe {
        locked(lock, || {
            if *stamp != PENDING {
                return false;
            }
            *stamp = RETIRING;
            true
        })
    }
}

#[inline(always)]
unsafe fn remaining(stamp: *mut u64, time: u64, ttl: u64) -> u64 {
    unsafe {
        // A very short timer can fire between start and publication.
        if *stamp == PENDING {
            return ttl;
        }
        if *stamp == RETIRING {
            return 0;
        }
        let left = ttl.saturating_sub(time.saturating_sub(*stamp));
        if left == 0 {
            *stamp = RETIRING;
        }
        left
    }
}

// A zero remaining interval claims deletion under the same lock as touch.
// Nonzero intervals may be rearmed outside the lock. A subsequent refresh
// can only move expiry later, so an early callback is harmless.
#[inline(always)]
pub unsafe fn expire(
    lock: *mut bpf_spin_lock,
    stamp: *mut u64,
    ttl: u64,
    reschedule: impl FnOnce(u64) -> bool,
) -> Result<bool, ()> {
    let time = now();
    unsafe {
        let left = locked(lock, || {
            if *stamp == RETIRING {
                return None;
            }
            Some(remaining(stamp, time, ttl))
        });
        let Some(left) = left else { return Ok(false) };
        if left == 0 {
            return Ok(true);
        }
        if reschedule(left) {
            return Ok(false);
        }
        let delete = locked(lock, || {
            if *stamp == RETIRING {
                return false;
            }
            *stamp = RETIRING;
            true
        });
        if delete { Err(()) } else { Ok(false) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_deadline_falls_back_only_for_unsupported_absolute_time() {
        let ttl = 60 * REFRESH_NS;
        for (arrival, interval, first, expected) in [
            (100, ttl, 0, vec![(ttl + 100, 1)]),
            (100, ttl, -22, vec![(ttl + 100, 1), (ttl, 0)]),
            (0, ttl, 0, vec![(ttl, 0)]),
            (100, 200, 0, vec![(200, 0)]),
        ] {
            let mut calls = vec![];
            assert!(
                start_at_arrival(arrival, interval, |t, f| {
                    calls.push((t, f));
                    if calls.len() == 1 { first } else { 0 }
                })
                .is_ok()
            );
            assert_eq!(calls, expected);
        }
        let mut n = 0;
        assert!(matches!(
            start_at_arrival(100, ttl, |_, _| {
                n += 1;
                -12
            }),
            Err(ArmError::Start)
        ));
        assert_eq!(n, 1);
        assert!(matches!(
            start_at_arrival(100, ttl, |_, _| -22),
            Err(ArmError::Start)
        ));
    }

    #[test]
    fn recent_window_only_skips_live_refreshes_and_preserves_idle_time() {
        let idle = 60 * REFRESH_NS;
        let last = 10 * REFRESH_NS;
        assert!(!recent(PENDING, 1, idle));
        assert!(!recent(RETIRING, 1, idle));
        assert!(!recent(last, last - 1, idle));
        assert!(recent(last, last, idle));
        assert!(recent(last, last + REFRESH_NS - 1, idle));
        assert!(!recent(last, last + REFRESH_NS, idle));
        assert!(!recent(last, last, REFRESH_NS));
        assert_eq!(deadline_ns(REFRESH_NS), REFRESH_NS);
        let mut stamp = last;
        unsafe {
            assert_eq!(
                remaining(&mut stamp, last + REFRESH_NS - 1, deadline_ns(idle)),
                idle + 1
            );
            assert_eq!(
                remaining(&mut stamp, last + REFRESH_NS + idle, deadline_ns(idle)),
                0
            );
        }
    }

    #[test]
    fn refresh_and_expiry_linearize_in_both_orders() {
        let mut stamp = 100;
        unsafe {
            assert_eq!(record(&mut stamp, 200, false, || {}), Touch::Live);
            assert_eq!(remaining(&mut stamp, 199, 100), 100);
            assert_eq!(record(&mut stamp, 180, false, || {}), Touch::Live);
            assert_eq!(remaining(&mut stamp, 250, 100), 50);
            assert_eq!(remaining(&mut stamp, 300, 100), 0);
            for armed in [false, true] {
                assert_eq!(record(&mut stamp, 301, armed, || panic!()), Touch::Retiring);
            }
        }
    }

    #[test]
    fn reschedule_failure_claims_deletion_once_even_before_publication() {
        let mut lock = bpf_spin_lock::default();
        for mut stamp in [PENDING, 1] {
            unsafe {
                assert_eq!(
                    expire(&mut lock, &mut stamp, 120, |left| {
                        assert_eq!(left, 120);
                        false
                    }),
                    Err(())
                );
                assert_eq!(stamp, RETIRING);
                assert_eq!(expire(&mut lock, &mut stamp, 120, |_| panic!()), Ok(false));
                assert_eq!(
                    touch(&mut lock, &mut stamp, 1, true, || panic!()),
                    Touch::Retiring
                );
            }
        }
    }

    #[test]
    fn initializer_cannot_discard_a_published_timer_or_revive_a_failed_one() {
        let mut stamp = PENDING;
        let mut lock = bpf_spin_lock::default();
        unsafe {
            assert_eq!(remaining(&mut stamp, 1000, 10), 10);
            assert_eq!(
                touch(&mut lock, &mut stamp, 1, false, || panic!()),
                Touch::Pending
            );
            assert_eq!(touch(&mut lock, &mut stamp, 1, true, || {}), Touch::Live);
            assert!(!abandon(&mut lock, &mut stamp));
            stamp = PENDING;
            assert!(abandon(&mut lock, &mut stamp));
            assert!(!abandon(&mut lock, &mut stamp));
            assert_eq!(
                touch(&mut lock, &mut stamp, 1, true, || panic!()),
                Touch::Retiring
            );
        }
    }
}
