use super::*;

pub(super) fn idle_reclaim_observation(app: &AppState) -> Option<AllocatorIdleObservation> {
    let read = app.runtime.resident_traffic_read();
    idle_reclaim_observation_from_read(read)
}

pub(super) fn idle_reclaim_observation_from_read(
    read: dae_product_control::runtime::RuntimeTrafficRead,
) -> Option<AllocatorIdleObservation> {
    if read.availability == RuntimeTrafficAvailability::TemporarilyUnavailable {
        return None;
    }
    // A stopped runtime has authoritative zero traffic. Treating it as missing
    // telemetry prevented StopRuntime and merged control-plane requests forever.
    let counters = read.counters;
    Some(AllocatorIdleObservation {
        active_tcp: counters.active_tcp_connections,
        active_udp: counters.active_udp_sessions,
        upload_total_counter: counters.upload_total,
        download_total_counter: counters.download_total,
        packet_total_counter: counters.packet_total,
        request_total_counter: counters.request_total,
        queue_depth: counters.queue_depth,
        inflight_work: counters.inflight_work,
        udp_inflight_work: counters.udp_inflight_work,
    })
}

pub(super) fn idle_reclaim_wait_remaining(
    now: Instant,
    min_interval: Duration,
) -> Option<Duration> {
    let state_lock =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let state = state_lock.lock().ok()?;
    let last_attempt = state.last_attempt?;
    idle_reclaim_wait_remaining_since(now, last_attempt, min_interval)
}

pub(super) fn idle_reclaim_wait_remaining_since(
    now: Instant,
    last_attempt: Instant,
    min_interval: Duration,
) -> Option<Duration> {
    let elapsed = now
        .checked_duration_since(last_attempt)
        .unwrap_or(Duration::ZERO);
    min_interval
        .checked_sub(elapsed)
        .filter(|remaining| !remaining.is_zero())
}

pub(super) fn record_idle_reclaim_attempt(now: Instant) {
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        state.last_attempt = Some(now);
    }
}

pub(super) fn idle_reclaim_traffic_rate(
    now: Instant,
    observation: AllocatorIdleObservation,
) -> Option<AllocatorIdleTrafficRate> {
    let state_lock =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let mut state = state_lock.lock().ok()?;
    idle_reclaim_traffic_rate_from_state(&mut state, now, observation)
}

pub(super) fn idle_reclaim_traffic_rate_from_state(
    state: &mut AllocatorIdleReclaimState,
    now: Instant,
    observation: AllocatorIdleObservation,
) -> Option<AllocatorIdleTrafficRate> {
    let previous = state.last_sample.replace(AllocatorIdleTrafficSample {
        upload_total_counter: observation.upload_total_counter,
        download_total_counter: observation.download_total_counter,
        packet_total_counter: observation.packet_total_counter,
        request_total_counter: observation.request_total_counter,
        queue_depth: observation.queue_depth,
        inflight_work: observation.inflight_work,
        udp_inflight_work: observation.udp_inflight_work,
        active_tcp: observation.active_tcp,
        active_udp: observation.active_udp,
        observed_at: now,
    });
    let Some(previous) = previous else {
        state.low_traffic_since = None;
        return None;
    };
    let rate = idle_reclaim_traffic_rate_from_samples(previous, now, observation);
    if rate.is_none() {
        state.low_traffic_since = None;
    }
    rate
}

pub(super) fn idle_reclaim_traffic_rate_from_samples(
    previous: AllocatorIdleTrafficSample,
    now: Instant,
    observation: AllocatorIdleObservation,
) -> Option<AllocatorIdleTrafficRate> {
    if observation.upload_total_counter < previous.upload_total_counter
        || observation.download_total_counter < previous.download_total_counter
        || observation.packet_total_counter < previous.packet_total_counter
        || observation.request_total_counter < previous.request_total_counter
    {
        return None;
    }
    let window = now.checked_duration_since(previous.observed_at)?;
    let elapsed = window.as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    let bytes = observation
        .upload_total_counter
        .saturating_sub(previous.upload_total_counter)
        .saturating_add(
            observation
                .download_total_counter
                .saturating_sub(previous.download_total_counter),
        );
    let packets = observation
        .packet_total_counter
        .saturating_sub(previous.packet_total_counter);
    let requests = observation
        .request_total_counter
        .saturating_sub(previous.request_total_counter);
    Some(AllocatorIdleTrafficRate {
        bytes_per_second: (bytes as f64 / elapsed) as u64,
        packets_per_second: (packets as f64 / elapsed) as u64,
        requests_per_second: (requests as f64 / elapsed) as u64,
        queue_depth: observation.queue_depth,
        queue_growing: observation.queue_depth > previous.queue_depth,
        inflight_work: observation.inflight_work,
        udp_inflight_work: observation.udp_inflight_work,
        inflight_growing: observation.inflight_work > previous.inflight_work
            || observation.udp_inflight_work > previous.udp_inflight_work,
        active_count_growing: observation.active_tcp > previous.active_tcp
            || observation.active_udp > previous.active_udp,
        window,
        window_started_at: previous.observed_at,
    })
}

pub(super) fn idle_reclaim_low_traffic_window(
    now: Instant,
    traffic_rate: AllocatorIdleTrafficRate,
    required: Duration,
) -> AllocatorLowTrafficWindow {
    let state_lock =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let mut state = match state_lock.lock() {
        Ok(state) => state,
        Err(_) => {
            return AllocatorLowTrafficWindow {
                elapsed: Duration::ZERO,
                ready: false,
            };
        }
    };
    idle_reclaim_low_traffic_window_from_since(
        &mut state.low_traffic_since,
        now,
        traffic_rate,
        required,
    )
}

pub(super) fn idle_reclaim_low_traffic_window_from_since(
    low_traffic_since: &mut Option<Instant>,
    now: Instant,
    traffic_rate: AllocatorIdleTrafficRate,
    required: Duration,
) -> AllocatorLowTrafficWindow {
    let window_start = traffic_rate.window_started_at.min(now);
    let low_since = low_traffic_since.get_or_insert(window_start);
    if now.checked_duration_since(*low_since).is_none() {
        *low_since = window_start;
    }
    let elapsed = now
        .checked_duration_since(*low_since)
        .unwrap_or(Duration::ZERO);
    AllocatorLowTrafficWindow {
        elapsed,
        ready: elapsed >= required,
    }
}

pub(super) fn reset_idle_reclaim_low_traffic_window() {
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        state.low_traffic_since = None;
    }
}

pub(super) fn reset_idle_reclaim_observation() {
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        state.last_sample = None;
        state.low_traffic_since = None;
    }
}

pub(super) fn default_idle_reclaim_state() -> AllocatorIdleReclaimState {
    AllocatorIdleReclaimState {
        #[cfg(all(
            feature = "allocator-jemalloc",
            target_os = "linux",
            target_env = "gnu"
        ))]
        native_heap: native_heap::NativeHeapReclaim::default(),
        started: false,
        last_attempt: None,
        last_sample: None,
        low_traffic_since: None,
        low_yield_streak: 0,
        last_released_bytes: None,
        last_reclaim_high_yield: false,
        last_cgroup_high_events: None,
        cgroup_high_event_latched: false,
        previous_busy_count: 0,
        previous_busy_completion_count: allocator_reclaim_busy_completion_count(),
        heavy_task_quiet_since: None,
        allocated_high_water: 0,
        post_burst_quiet_since: None,
        last_report: json!({"status": "not_started"}),
    }
}
