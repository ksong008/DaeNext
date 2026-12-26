use super::{
    ALLOCATOR_IDLE_RECLAIM_DYNAMIC_PRESSURE_MAX_BYTES,
    ALLOCATOR_IDLE_RECLAIM_ELEVATED_PRESSURE_MIN_BYTES,
    ALLOCATOR_IDLE_RECLAIM_POST_BURST_PRESSURE_BYTES, ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_MIN,
    ALLOCATOR_IDLE_RECLAIM_STATE, CgroupReclaimPressureLevel, Duration, Mutex, Value,
    default_idle_reclaim_state, json,
};

const ALLOCATOR_RECLAIM_MEANINGFUL_RELEASE_DIVISOR: u64 = 8;
const ALLOCATOR_RECLAIM_HIGH_YIELD_INTERVAL: Duration = Duration::from_secs(60);
const ALLOCATOR_RECLAIM_LOW_YIELD_FIRST_INTERVAL: Duration = Duration::from_secs(300);
const ALLOCATOR_RECLAIM_LOW_YIELD_SECOND_INTERVAL: Duration = Duration::from_secs(600);
const ALLOCATOR_RECLAIM_LOW_YIELD_MAX_INTERVAL: Duration = Duration::from_secs(1_200);

pub(super) fn idle_reclaim_pressure_threshold(
    configured_bytes: u64,
    configured_source: &'static str,
    application_live_excluding_tcache: u64,
    pressure_level: CgroupReclaimPressureLevel,
    post_burst: bool,
) -> u64 {
    let dynamic_base = (application_live_excluding_tcache / 8).clamp(
        ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_MIN,
        ALLOCATOR_IDLE_RECLAIM_DYNAMIC_PRESSURE_MAX_BYTES,
    );
    let base = if matches!(configured_source, "env" | "config") {
        configured_bytes
    } else {
        dynamic_base
    };
    if pressure_level.is_urgent() {
        ALLOCATOR_IDLE_RECLAIM_ELEVATED_PRESSURE_MIN_BYTES
    } else if pressure_level.is_elevated() {
        (base / 2).max(ALLOCATOR_IDLE_RECLAIM_ELEVATED_PRESSURE_MIN_BYTES)
    } else if post_burst {
        ALLOCATOR_IDLE_RECLAIM_POST_BURST_PRESSURE_BYTES
    } else {
        base
    }
}

pub(super) fn idle_reclaim_effective_min_interval(
    base: Duration,
    allow_high_yield_shortening: bool,
) -> Duration {
    let (shift, last_high_yield) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
        .ok()
        .map(|state| {
            (
                u32::from(state.low_yield_streak),
                state.last_reclaim_high_yield,
            )
        })
        .unwrap_or((0, false));
    match shift {
        0 if allow_high_yield_shortening && last_high_yield => {
            base.min(ALLOCATOR_RECLAIM_HIGH_YIELD_INTERVAL)
        }
        0 => base,
        1 => base.max(ALLOCATOR_RECLAIM_LOW_YIELD_FIRST_INTERVAL),
        2 => base.max(ALLOCATOR_RECLAIM_LOW_YIELD_SECOND_INTERVAL),
        _ => base.max(ALLOCATOR_RECLAIM_LOW_YIELD_MAX_INTERVAL),
    }
}

pub(super) fn record_idle_reclaim_outcome(reclaim: &Value, pressure_threshold_bytes: u64) -> Value {
    let released_bytes = reclaim
        .pointer("/detail/jemallocResidentDecreaseBytes")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok());
    let executed = matches!(
        reclaim.get("status").and_then(Value::as_str),
        Some("pass" | "partial")
    );
    let meaningful_release_bytes = pressure_threshold_bytes
        .saturating_add(ALLOCATOR_RECLAIM_MEANINGFUL_RELEASE_DIVISOR - 1)
        / ALLOCATOR_RECLAIM_MEANINGFUL_RELEASE_DIVISOR;

    let mut low_yield_streak = 0_u8;
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        if executed {
            state.last_released_bytes = released_bytes;
            state.last_reclaim_high_yield =
                released_bytes.is_some_and(|released| released >= pressure_threshold_bytes);
            state.low_yield_streak = match released_bytes {
                Some(released) if released >= meaningful_release_bytes => 0,
                Some(_) | None => state.low_yield_streak.saturating_add(1),
            };
        }
        low_yield_streak = state.low_yield_streak;
    }

    json!({
        "executed": executed,
        "physicalResidentReleasedBytes": released_bytes.map(|value| value.to_string()),
        "meaningfulReleaseBytes": meaningful_release_bytes.to_string(),
        "lowYieldStreak": low_yield_streak,
        "backoffSeconds": idle_reclaim_effective_min_interval(Duration::ZERO, true).as_secs(),
    })
}

#[cfg(test)]
#[path = "../../../../tests/unit/daed_product/runtime_overview/idle_reclaim/adaptive.rs"]
mod tests;
