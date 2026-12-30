use super::{
    AllocatorStatsSnapshot, AppState, HttpRequest, ProcessMetrics, ProductRuntimeSampleView,
    RuntimeTrafficAvailability, Value, allocator_derived_stats_json_from,
    allocator_idle_reclaim_snapshot_json, allocator_profile, allocator_reclaim_snapshot_json,
    allocator_stats_json_from, iso8601_utc, json, product_log_runtime_snapshot, query_u64,
    query_usize, resource_pool_policy_json, runtime_revision_report, runtime_sample_view_for_app,
    total_resource_ledger_json, unix_now,
};
pub(crate) fn runtime_overview_report(app: &AppState, request: &HttpRequest) -> Value {
    let telemetry = overview_is_telemetry(request);
    let window_sec = query_u64(request, "windowSec")
        .unwrap_or(60)
        .clamp(1, 3_600);
    let max_points = query_usize(request, "maxPoints")
        .unwrap_or(120)
        .clamp(1, 1_000);
    let sampled = runtime_sample_view_for_app(app, window_sec, max_points);
    let mut report = sample_fields(app, &sampled);
    report["samples"] = Value::Array(sampled.samples.into_samples());
    report["udpTaskQueues"] = Value::Null;
    report["udpTaskDropTotal"] = Value::Null;
    report["packetSnifferSessions"] = Value::Null;
    report["allocatorProfile"] = allocator_profile().into();
    report["allocatorStats"] = allocator_stats_json_from(sampled.allocator.as_ref());
    if telemetry {
        report["runtime"] = app.runtime.telemetry_summary();
    } else {
        report["allocatorRequests"] = crate::allocator::allocation_requests().into();
        let [lookup, update, delete] = ::support::routing_maps::domain_element_operations();
        report["dnsDomainOperations"] = json!({"lookup":lookup,"update":update,"delete":delete});
        add_diagnostics(
            app,
            &mut report,
            sampled.process,
            sampled.allocator.as_ref(),
            sampled
                .cgroup_memory
                .as_ref()
                .map_or(Value::Null, |snapshot| snapshot.json()),
        );
    }
    report
}

// Share the scalar fields across snapshot and delta responses. Only render
// selected points after releasing the sampler lock.
fn sample_fields(app: &AppState, sampled: &ProductRuntimeSampleView) -> Value {
    let traffic = &sampled.traffic;
    let process = sampled.process;
    let allocator_stats = sampled.allocator;
    let allocator_live_heap = allocator_stats.map(|stats| stats.allocated);
    let traffic_available = sampled.traffic_availability == RuntimeTrafficAvailability::Active;
    let traffic_age_ms = sampled
        .last_runtime_counter_at
        .map(|at| unix_now().saturating_sub(at).saturating_mul(1_000));
    json!({
        "updatedAt": iso8601_utc(sampled.sampled_at),
        "uploadRate": traffic.upload_rate.to_string(),
        "downloadRate": traffic.download_rate.to_string(),
        "uploadTotal": traffic.upload_total.to_string(),
        "downloadTotal": traffic.download_total.to_string(),
        "activeConnections": traffic.active_connections,
        "udpSessions": traffic.udp_sessions,
        "trafficAvailable": traffic_available,
        "trafficSampleStatus": sampled.traffic_availability.as_str(),
        "trafficScope": "resident-userspace-payload",
        "directIncluded": false,
        "counterEpoch": sampled.counter_epoch,
        "lastTrafficSampleAt": sampled.last_runtime_counter_at.map(iso8601_utc),
        "trafficAgeMs": traffic_age_ms,
        "dnsCache": app.runtime.dns_cache_overview(),
        "cpuUsagePercent": process.cpu_usage_percent,
        "rssBytes": process.rss_bytes.to_string(),
        "rssAnonBytes": process.anonymous_rss_bytes.to_string(),
        "rssFileBytes": process.file_rss_bytes.to_string(),
        "anonymousRssBytes": process.anonymous_rss_bytes.to_string(),
        "fileRssBytes": process.file_rss_bytes.to_string(),
        "vmDataBytes": process.vm_data_bytes.to_string(),
        "heapLiveBytes": allocator_live_heap.map(|bytes| bytes.to_string()),
        "heapMetricSource": if allocator_live_heap.is_some() { "allocator-stats" } else { "unavailable" },
        "heapCompatBytes": process.heap_alloc_bytes_compat().to_string(),
        "heapCompatBytesSource": "compat-alias-rss-anon-not-live-heap",
        "goroutines": process.thread_count,
        "runtimeSampleCount": sampled.sample_count,
        "sequence": sampled.sample_count,
    })
}

// The periodic telemetry stream never needs the full diagnostic tree.
#[cold]
fn add_diagnostics(
    app: &AppState,
    report: &mut Value,
    process: ProcessMetrics,
    allocator: Option<&AllocatorStatsSnapshot>,
    cgroup_memory: Value,
) {
    let runtime = app.runtime.summary();
    let pool = netutil::pool_stats();
    report["relayBufferPool"] = json!({
        "idleBytes": pool.idle_bytes,
        "trimmedBytes": pool.trimmed_bytes,
        "reuseRatio": pool.reuse_hits_per_acquisition(),
    });
    report["allocatorDerived"] =
        allocator_derived_stats_json_from(allocator, process.anonymous_rss_bytes);
    report["allocatorReclaim"] = allocator_reclaim_snapshot_json();
    report["allocatorIdleReclaim"] = allocator_idle_reclaim_snapshot_json(app);
    report["totalResourceLedger"] =
        total_resource_ledger_json(&runtime, process, allocator, &cgroup_memory);
    report["cgroupMemory"] = cgroup_memory;
    report["resourcePools"] = resource_pool_policy_json();
    report["productHttp"] = app.http_metrics.snapshot();
    report["productUi"] = app.ui_runtime.snapshot();
    report["productLogWriter"] = product_log_runtime_snapshot(&app.config_dir);
    report["productAuth"] = app.auth_runtime.snapshot();
    report["productControl"] = app.control_runtime.snapshot();
    report["productGeodataUpdate"] = app
        .geodata_update_runtime
        .as_ref()
        .map(|runtime| runtime.snapshot())
        .unwrap_or(Value::Null);
    report["runtimeSampler"] = sampler_snapshot(app);
    report["runtimeRevision"] = runtime_revision_report(&app.state, &app.runtime, &runtime)
        .unwrap_or_else(|err| json!({"error": err.to_string()}));
    report["runtime"] = runtime;
}

fn sampler_snapshot(app: &AppState) -> Value {
    app.runtime_sampler
        .as_ref()
        .map(|sampler| sampler.snapshot())
        .unwrap_or(Value::Null)
}

pub(in crate::daed_product) fn overview_is_telemetry(request: &HttpRequest) -> bool {
    request
        .query
        .get("view")
        .and_then(|values| values.first())
        .is_some_and(|view| view == "telemetry")
}

pub(crate) fn runtime_overview_delta_report(app: &AppState) -> Value {
    let runtime_delta = app.runtime.runtime_overview_delta_state();
    let sampled = runtime_sample_view_for_app(app, 1, 1);
    let mut report = sample_fields(app, &sampled);
    report["samples"] = Value::Array(sampled.samples.into_samples());
    report["cgroupMemory"] = sampled
        .cgroup_memory
        .as_ref()
        .map_or(Value::Null, |snapshot| snapshot.json());
    report["runtimeSampler"] = sampler_snapshot(app);
    report["reloadCount"] = runtime_delta.reload_count.into();
    report
}
