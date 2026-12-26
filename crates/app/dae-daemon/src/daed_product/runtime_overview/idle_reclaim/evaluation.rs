use super::*;

pub(super) fn evaluate_control_plane_reclaim() -> Value {
    // The UI requested this purge after its owners and their caches drained.
    // The allocator gate serializes it with any reclaim already executing.
    let mut pending = AllocatorReclaimEvaluationBatch(allocator_take_control_plane_reclaim());
    let reclaim_reason = AllocatorReclaimReason::ControlPlaneIdle;
    let reclaim = allocator_reclaim_control_plane(reclaim_reason);
    let (status, deferred) = match reclaim.get("status").and_then(Value::as_str) {
        Some("pass") => ("reclaimed", pending.take()),
        Some("subsumed") => ("subsumed", pending.0.clone()),
        Some("fail" | "partial") => pending.retry_after_failure(),
        _ => ("failed", pending.0.clone()),
    };
    json!({
        "status": status,
        "state": "cold",
        "reason": reclaim_reason.as_str(),
        "scope": AllocatorReclaimScope::ControlPlane.as_str(),
        "deferred": deferred.json(),
        "reclaim": reclaim,
    })
}

pub(super) fn evaluate_allocator_idle_reclaim_with_observers(
    policy: AllocatorIdleReclaimPolicy,
    admit_deferred_requests: bool,
    observe_traffic: impl FnOnce() -> Option<AllocatorIdleObservation>,
    observe_pressure: impl FnOnce() -> CgroupReclaimPressure,
) -> Value {
    let deferred_waiting = allocator_pending_reclaim_requests();
    let mut pending = AllocatorReclaimEvaluationBatch(if admit_deferred_requests {
        allocator_take_reclaim_requests()
    } else {
        AllocatorReclaimRequestBatch::default()
    });
    let deferred_pending = !pending.0.is_empty();
    let publication_reclaim_pending = pending.0.has_publication();
    let required_reclaim =
        pending.0.requires_lifecycle_reclaim() || (!policy.enabled && deferred_pending);
    if !policy.enabled && !deferred_pending {
        reset_idle_reclaim_observation();
        clear_cgroup_reclaim_pressure_latch();
        // Disabling the automatic idle policy must not discard lifecycle or
        // control-plane requests queued by explicit operations.
        return json!({
            "status": "skipped",
            "reason": "disabled",
            "deferred": AllocatorReclaimRequestBatch::default().json(),
        });
    }

    let now = Instant::now();
    let retired_generation_release_only = pending
        .0
        .is_only(AllocatorReclaimReason::RetiredGenerationReleased);
    let cgroup_pressure = observe_pressure();
    // The startup publication has already completed. Reclaim its temporary
    // allocations even while background health checks are busy or traffic
    // samples are unavailable. The allocator gate and worker acknowledgments
    // still protect the purge; ordinary requests retain the idle policy.
    let startup_reclaim = required_reclaim
        && pending
            .0
            .reasons()
            .any(|reason| reason == AllocatorReclaimReason::StartupControlBuilt);
    if startup_reclaim {
        let reclaim_reason = pending
            .0
            .primary_reason()
            .unwrap_or(AllocatorReclaimReason::IdleMemoryPressure);
        if allocator_profile() == "system" {
            return evaluate_system_allocator_reclaim(&mut pending, now, &cgroup_pressure);
        }
        let reclaim = allocator_reclaim(reclaim_reason);
        let reclaim_status = reclaim.get("status").and_then(Value::as_str);
        let reclaim_executed = matches!(reclaim_status, Some("pass" | "partial"));
        let (status, deferred) = finish_global_reclaim(&mut pending, reclaim_status);
        if reclaim_executed {
            record_idle_reclaim_attempt(now);
            if let Some(stats) = allocator_stats_snapshot() {
                reset_idle_reclaim_allocated_high_water(stats.allocated);
            }
            clear_cgroup_reclaim_pressure_latch();
        }
        return json!({
            "status": status,
            "state": "lifecycle",
            "reason": reclaim_reason.as_str(),
            "scope": deferred.scope().as_str(),
            "deferred": deferred.json(),
            "reclaim": reclaim,
            "cgroupPressure": cgroup_pressure.json(),
        });
    }

    let busy_count = allocator_reclaim_busy_count();
    let busy_completion_count = allocator_reclaim_busy_completion_count();
    let busy_quiet_required = if required_reclaim || cgroup_pressure.level.is_urgent() {
        ALLOCATOR_IDLE_RECLAIM_DEFERRED_SETTLE_INTERVAL
    } else {
        ALLOCATOR_IDLE_RECLAIM_HEAVY_TASK_QUIET
    };
    let busy_quiet =
        idle_reclaim_busy_quiet_window(now, busy_count, busy_completion_count, busy_quiet_required);
    if busy_count > 0 {
        reset_idle_reclaim_low_traffic_window();
        return json!({
            "status": "skipped",
            "state": "hot",
            "reason": "reclaim_busy_lease_active",
            "busyLeaseCount": busy_count,
            "cgroupPressure": cgroup_pressure.json(),
        });
    }
    if !busy_quiet.ready {
        return json!({
            "status": "skipped",
            "state": "cooling",
            "reason": "heavy_task_quiet_window",
            "busyLeaseCount": busy_count,
            "quietElapsedMillis": busy_quiet.elapsed.as_millis().to_string(),
            "quietRequiredMillis": busy_quiet_required.as_millis().to_string(),
            "cgroupPressure": cgroup_pressure.json(),
        });
    }
    let Some(observation) = observe_traffic() else {
        reset_idle_reclaim_observation();
        return json!({"status": "skipped", "reason": "runtime_metrics_unavailable"});
    };
    let Some(traffic_rate) = idle_reclaim_traffic_rate(now, observation) else {
        return json!({"status": "skipped", "reason": "traffic_sample_warming_up"});
    };
    let activity_blockers = traffic_rate.blockers(policy);
    if activity_blockers.iter().any(|(_, blocked)| *blocked) && !cgroup_pressure.level.is_urgent() {
        reset_idle_reclaim_low_traffic_window();
        #[cfg(all(
            feature = "allocator-jemalloc",
            target_os = "linux",
            target_env = "gnu"
        ))]
        if policy.enabled {
            native_heap::maybe_reclaim(now, policy, traffic_rate);
        }
        return json!({
            "status": "skipped",
            "state": "hot",
            "reason": "traffic_active",
            "activityBlockers": activity_blockers.into_iter()
                .filter_map(|(reason, blocked)| blocked.then_some(reason)).collect::<Vec<_>>(),
            "maxPacketQps": policy.max_packet_qps,
            "maxRequestQps": ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS,
            "trafficRateBytesPerSecond": traffic_rate.bytes_per_second.to_string(),
            "packetRatePerSecond": traffic_rate.packets_per_second,
            "requestRatePerSecond": traffic_rate.requests_per_second,
            "queueDepth": traffic_rate.queue_depth,
            "queueGrowing": traffic_rate.queue_growing,
            "inflightWork": traffic_rate.inflight_work,
            "inflightGrowing": traffic_rate.inflight_growing,
            "activeCountGrowing": traffic_rate.active_count_growing,
            "trafficRateSource": "resident_dataplane_typed_activity_delta",
            "trafficRateWindowMillis": traffic_rate.window.as_millis().to_string(),
            "activity": traffic_rate.json(),
            "maxTrafficRateBytesPerSecond": policy.max_traffic_rate_bytes_per_second.to_string(),
            "activeTcpConnections": observation.active_tcp,
            "activeUdpSessions": observation.active_udp,
            "deferredReclaimPending": deferred_pending,
            "deferredReclaimWaiting": deferred_waiting,
            "cgroupPressure": cgroup_pressure.json(),
        });
    }
    let low_traffic =
        idle_reclaim_low_traffic_window(now, traffic_rate, policy.low_traffic_duration);
    // A pure retired-generation notification may be emitted by ordinary flow/session reaping
    // and therefore still observes the low-traffic window. If it is merged with a completed
    // reload (or any other explicit reclaim request), it must not suppress that request and
    // leave a publication-scoped purge pending indefinitely.
    let known_heavy_task_finished =
        deferred_pending && (!retired_generation_release_only || !policy.enabled);
    if !known_heavy_task_finished && !cgroup_pressure.level.is_urgent() && !low_traffic.ready {
        return json!({
            "status": "skipped",
            "state": "cooling",
            "reason": "low_traffic_window_warming_up",
            "trafficRateBytesPerSecond": traffic_rate.bytes_per_second.to_string(),
            "trafficRateSource": "resident_dataplane_total_counter_delta",
            "trafficRateWindowMillis": traffic_rate.window.as_millis().to_string(),
            "lowTrafficElapsedMillis": low_traffic.elapsed.as_millis().to_string(),
            "lowTrafficRequiredMillis": policy.low_traffic_duration.as_millis().to_string(),
            "activeTcpConnections": observation.active_tcp,
            "activeUdpSessions": observation.active_udp,
            "cgroupPressure": cgroup_pressure.json(),
            "activity": traffic_rate.json(),
        });
    }
    let adaptive_min_interval = idle_reclaim_effective_min_interval(
        policy.min_interval,
        policy.sources.min_interval == "default",
    );
    let effective_min_interval = if cgroup_pressure.level.is_emergency() {
        Duration::ZERO
    } else {
        adaptive_min_interval
    };
    if !publication_reclaim_pending
        && pending.0.failed_attempts == 0
        && let Some(wait_remaining) = idle_reclaim_wait_remaining(now, effective_min_interval)
    {
        return json!({
            "status": "skipped",
            "reason": "cooldown",
            "waitRemainingMillis": wait_remaining.as_millis().to_string(),
            "trafficRateBytesPerSecond": traffic_rate.bytes_per_second.to_string(),
            "trafficRateSource": "resident_dataplane_total_counter_delta",
            "lowTrafficElapsedMillis": low_traffic.elapsed.as_millis().to_string(),
            "activeTcpConnections": observation.active_tcp,
            "activeUdpSessions": observation.active_udp,
            "deferredReclaimPending": deferred_pending,
            "deferredReclaimWaiting": deferred_waiting,
            "effectiveMinIntervalMillis": effective_min_interval.as_millis().to_string(),
            "cgroupPressure": cgroup_pressure.json(),
            "activity": traffic_rate.json(),
        });
    }

    // Pool capacity is still live from the allocator's point of view. Release
    // it before assessing allocator pressure, even below the purge threshold.
    if policy.enabled && low_traffic.ready {
        dae_netutil::trim_idle_buffers();
    }
    if allocator_profile() == "system" {
        return evaluate_system_allocator_reclaim(&mut pending, now, &cgroup_pressure);
    }

    let Some(stats) = allocator_stats_snapshot() else {
        return json!({"status": "skipped", "reason": "allocator_stats_unavailable"});
    };
    let page_pressure =
        allocator_reclaimable_page_bytes().unwrap_or_else(|| stats.idle_reclaim_pressure_bytes());
    let cache_pressure = stats.cache_reclaim_pressure_bytes();
    let pressure = page_pressure.max(cache_pressure);
    let (post_burst, post_burst_quiet) = idle_reclaim_post_burst_quiet_window(
        now,
        stats.allocated,
        ALLOCATOR_IDLE_RECLAIM_POST_BURST_QUIET,
    );
    if post_burst
        && !post_burst_quiet.ready
        && !cgroup_pressure.level.is_urgent()
        && !required_reclaim
    {
        return json!({
            "status": "skipped",
            "state": "cooling",
            "reason": "post_burst_quiet_window",
            "quietElapsedMillis": post_burst_quiet.elapsed.as_millis().to_string(),
            "quietRequiredMillis": ALLOCATOR_IDLE_RECLAIM_POST_BURST_QUIET.as_millis().to_string(),
            "allocatorApplicationLiveExcludingTcacheBytes": stats.application_live_excluding_tcache().to_string(),
            "allocatorRetainedBytes": stats.retained.to_string(),
            "cgroupPressure": cgroup_pressure.json(),
            "activity": traffic_rate.json(),
        });
    }
    let effective_pressure_threshold = idle_reclaim_pressure_threshold(
        policy.pressure_threshold_bytes,
        policy.sources.pressure_threshold_bytes,
        stats.application_live_excluding_tcache(),
        cgroup_pressure.level,
        post_burst,
    );
    if pressure < effective_pressure_threshold && !required_reclaim {
        #[cfg(all(
            feature = "allocator-jemalloc",
            target_os = "linux",
            target_env = "gnu"
        ))]
        if policy.enabled {
            native_heap::maybe_reclaim(now, policy, traffic_rate);
        }
        let deferred = if deferred_pending {
            pending.take()
        } else {
            AllocatorReclaimRequestBatch::default()
        };
        reset_idle_reclaim_allocated_high_water(stats.allocated);
        clear_cgroup_reclaim_pressure_latch();
        return json!({
            "status": "skipped",
            "state": if cgroup_pressure.level.is_elevated() { "pressure" } else { "cold" },
            "reason": "pressure_below_threshold",
            "pressureBytes": pressure.to_string(),
            "pressureMetric": "maximum-of-page-and-worker-cache-pressure",
            "pressureThresholdBytes": effective_pressure_threshold.to_string(),
            "allocatorReclaimablePageBytes": page_pressure.to_string(),
            "allocatorMergedTcacheBytes": cache_pressure.to_string(),
            "allocatorApplicationLiveExcludingTcacheBytes": stats.application_live_excluding_tcache().to_string(),
            "allocatorRetainedBytes": stats.retained.to_string(),
            "postBurst": post_burst,
            "trafficRateBytesPerSecond": traffic_rate.bytes_per_second.to_string(),
            "trafficRateSource": "resident_dataplane_total_counter_delta",
            "lowTrafficElapsedMillis": low_traffic.elapsed.as_millis().to_string(),
            "activeTcpConnections": observation.active_tcp,
            "activeUdpSessions": observation.active_udp,
            "deferred": deferred.json(),
            "effectiveMinIntervalMillis": effective_min_interval.as_millis().to_string(),
            "cgroupPressure": cgroup_pressure.json(),
            "activity": traffic_rate.json(),
        });
    }

    let reclaim_reason = pending
        .0
        .primary_reason()
        .unwrap_or(AllocatorReclaimReason::IdleMemoryPressure);
    let reclaim = allocator_reclaim(reclaim_reason);
    let reclaim_status = reclaim.get("status").and_then(Value::as_str);
    let reclaim_executed = matches!(reclaim_status, Some("pass" | "partial"));
    let (status, deferred) = finish_global_reclaim(&mut pending, reclaim_status);
    if reclaim_executed {
        record_idle_reclaim_attempt(now);
        reset_idle_reclaim_allocated_high_water(stats.allocated);
        clear_cgroup_reclaim_pressure_latch();
    }
    let adaptive = record_idle_reclaim_outcome(&reclaim, effective_pressure_threshold);
    json!({
        "status": status,
        "state": if cgroup_pressure.level.is_elevated() { "pressure" } else { "cold" },
        "reason": reclaim_reason.as_str(),
        "scope": deferred.scope().as_str(),
        "pressureBytes": pressure.to_string(),
        "pressureMetric": "maximum-of-page-and-worker-cache-pressure",
        "allocatorReclaimablePageBytes": page_pressure.to_string(),
        "allocatorMergedTcacheBytes": cache_pressure.to_string(),
        "allocatorApplicationLiveExcludingTcacheBytes": stats.application_live_excluding_tcache().to_string(),
        "allocatorRetainedBytes": stats.retained.to_string(),
        "postBurst": post_burst,
        "trafficRateBytesPerSecond": traffic_rate.bytes_per_second.to_string(),
        "trafficRateSource": "resident_dataplane_total_counter_delta",
        "lowTrafficElapsedMillis": low_traffic.elapsed.as_millis().to_string(),
        "activeTcpConnections": observation.active_tcp,
        "activeUdpSessions": observation.active_udp,
        "deferred": deferred.json(),
        "effectiveMinIntervalMillis": effective_min_interval.as_millis().to_string(),
        "cgroupPressure": cgroup_pressure.json(),
        "activity": traffic_rate.json(),
        "adaptive": adaptive,
        "reclaim": reclaim,
    })
}

fn evaluate_system_allocator_reclaim(
    pending: &mut AllocatorReclaimEvaluationBatch,
    now: Instant,
    pressure: &CgroupReclaimPressure,
) -> Value {
    // System builds have no jemalloc statistics or dedicated control-plane
    // arena. Explicit requests and urgent cgroup pressure still reach trim.
    if pending.0.is_empty() && !pressure.level.is_urgent() {
        return json!({"status": "skipped", "reason": "allocator_stats_unavailable"});
    }
    let reason = pending
        .0
        .primary_reason()
        .unwrap_or(AllocatorReclaimReason::IdleMemoryPressure);
    let reclaim = allocator_reclaim(reason);
    let status = reclaim.get("status").and_then(Value::as_str);
    let executed = status == Some("pass");
    let skipped = matches!(status, Some("skipped" | "unsupported"));
    let deferred = if executed || skipped {
        if executed {
            allocator_record_publication_reclaim(&pending.0);
        } else {
            crate::allocator::allocator_discard_reclaim_requests(&pending.0);
        }
        record_idle_reclaim_attempt(now);
        clear_cgroup_reclaim_pressure_latch();
        pending.take()
    } else {
        pending.0.clone()
    };
    json!({
        "status": if executed { "reclaimed" } else if skipped { "skipped" }
            else if status == Some("merged_pending") { "merged_pending" } else { "failed" },
        "scope": "global",
        "reason": reason.as_str(),
        "deferred": deferred.json(),
        "cgroupPressure": pressure.json(),
        "reclaim": reclaim,
    })
}

pub(super) fn finish_global_reclaim(
    pending: &mut AllocatorReclaimEvaluationBatch,
    status: Option<&str>,
) -> (&'static str, AllocatorReclaimRequestBatch) {
    match status {
        Some("pass") => {
            let completed = pending.take();
            allocator_record_publication_reclaim(&completed);
            ("reclaimed", completed)
        }
        Some("merged_pending") => ("merged_pending", pending.0.clone()),
        Some("partial") if pending.0.has_publication() => {
            ("partial_retry_pending", pending.0.clone())
        }
        Some("partial" | "fail")
            if !pending.0.has_publication() && pending.0.requires_lifecycle_reclaim() =>
        {
            pending.retry_after_failure()
        }
        Some("partial") => ("reclaimed", pending.take()),
        _ => ("failed", pending.0.clone()),
    }
}

pub(super) fn deferred_reclaim_evaluation_due(
    deadline: &mut Option<Instant>,
    now: Instant,
    pending: bool,
) -> bool {
    if !pending {
        *deadline = None;
        return false;
    }
    let deadline = deadline.get_or_insert(now + ALLOCATOR_IDLE_RECLAIM_DEFERRED_SETTLE_INTERVAL);
    now >= *deadline
}
