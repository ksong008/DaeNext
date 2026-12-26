use super::{
    ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS, ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS,
    ALLOCATOR_IDLE_RECLAIM_STATE, AllocatorIdleReclaimPolicy, AllocatorIdleTrafficRate, Duration,
    Instant, Mutex, Value, default_idle_reclaim_state, json,
};
use crate::allocator::allocator_trim_native_heap;

const MINIMUM_FREE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRAFFIC_BYTES_PER_SECOND: u64 = 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
const TRIM_COOLDOWN: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Default)]
pub(super) struct NativeHeapReclaim {
    next_check: Option<Instant>,
    last_attempt_rss: Option<u64>,
    trims: u64,
    last_check: Value,
    last_trim: Value,
}

impl NativeHeapReclaim {
    pub(super) fn json(&self) -> Value {
        json!({
            "minimumFreeChunkBytes": MINIMUM_FREE_BYTES,
            "maxTrafficRateBytesPerSecond": MAX_TRAFFIC_BYTES_PER_SECOND,
            "trims": self.trims,
            "lastCheck": self.last_check,
            "lastTrim": self.last_trim,
        })
    }

    fn begin_check(&mut self, now: Instant, traffic: AllocatorIdleTrafficRate) -> bool {
        if self.next_check.is_some_and(|next| now < next)
            || traffic.window < Duration::from_secs(1)
            || traffic.bytes_per_second > MAX_TRAFFIC_BYTES_PER_SECOND
            || traffic.packets_per_second > ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS
            || traffic.requests_per_second > ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS
            || traffic.queue_depth != 0
            || traffic.udp_inflight_work != 0
            || traffic.queue_growing
            || traffic.inflight_growing
            || traffic.active_count_growing
        {
            return false;
        }
        self.next_check = Some(now + CHECK_INTERVAL);
        true
    }
}

pub(super) fn maybe_reclaim(
    now: Instant,
    policy: AllocatorIdleReclaimPolicy,
    traffic: AllocatorIdleTrafficRate,
) {
    let state =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let previous_rss = {
        let Ok(mut state) = state.lock() else { return };
        if !state.native_heap.begin_check(now, traffic) {
            return;
        }
        state.native_heap.last_attempt_rss
    };
    // Run without the state lock. malloc_trim takes glibc arena locks, while
    // the reclaim gate serializes it with the existing full allocator purge.
    let (rss, report) = allocator_trim_native_heap(MINIMUM_FREE_BYTES, previous_rss);
    if let Ok(mut state) = state.lock() {
        let native = &mut state.native_heap;
        if let Some(rss) = rss {
            native.last_attempt_rss = Some(rss);
            native.next_check = Some(now + TRIM_COOLDOWN.max(policy.min_interval));
            native.trims = native.trims.saturating_add(1);
            native.last_trim = report.clone();
        }
        native.last_check = report;
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/daed_product/runtime_overview/idle_reclaim/native_heap.rs"]
mod tests;
