use super::*;
use crate::allocator::{
    AllocatorReclaimRequestBatch, allocator_pending_control_plane_reclaim,
    allocator_pending_reclaim_requests, allocator_take_control_plane_reclaim,
    allocator_take_reclaim_requests,
};
use dae_product_control::runtime::RuntimeTrafficAvailability;

#[path = "idle_reclaim/adaptive.rs"]
mod adaptive;
use self::adaptive::*;
#[path = "idle_reclaim/activity.rs"]
mod activity;
use self::activity::*;
#[cfg(all(
    feature = "allocator-jemalloc",
    target_os = "linux",
    target_env = "gnu"
))]
#[path = "idle_reclaim/native_heap.rs"]
mod native_heap;
#[path = "idle_reclaim/pressure.rs"]
mod pressure;
pub(super) use self::pressure::publish_resident_memory_pressure;
use self::pressure::*;

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_overview/idle_reclaim/coordinator_tests.rs"]
mod coordinator_tests;

mod evaluation;
use self::evaluation::{
    deferred_reclaim_evaluation_due, evaluate_allocator_idle_reclaim_with_observers,
    evaluate_control_plane_reclaim,
};
mod observation;
use self::observation::{
    default_idle_reclaim_state, idle_reclaim_low_traffic_window, idle_reclaim_observation,
    idle_reclaim_traffic_rate, idle_reclaim_wait_remaining, record_idle_reclaim_attempt,
    reset_idle_reclaim_low_traffic_window, reset_idle_reclaim_observation,
};

const ALLOCATOR_IDLE_RECLAIM_MONITOR_STACK_BYTES: usize = 256 * 1024;
const ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL: Duration = Duration::from_secs(5);
const ALLOCATOR_IDLE_RECLAIM_DEFERRED_SETTLE_INTERVAL: Duration = Duration::from_secs(5);
const ALLOCATOR_IDLE_RECLAIM_DEFERRED_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const ALLOCATOR_RECLAIM_MAX_ATTEMPTS: u8 = 3;
const ALLOCATOR_IDLE_RECLAIM_HEAVY_TASK_QUIET: Duration = Duration::from_secs(10);
const ALLOCATOR_IDLE_RECLAIM_POST_BURST_QUIET: Duration = Duration::from_secs(30);
const ALLOCATOR_IDLE_RECLAIM_POST_BURST_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
const ALLOCATOR_IDLE_RECLAIM_POST_BURST_THRESHOLD_PERCENT: u64 = 20;
const ALLOCATOR_IDLE_RECLAIM_POST_BURST_PRESSURE_BYTES: u64 = 4 * 1024 * 1024;
const ALLOCATOR_IDLE_RECLAIM_DYNAMIC_PRESSURE_MAX_BYTES: u64 = 16 * 1024 * 1024;
const ALLOCATOR_IDLE_RECLAIM_ELEVATED_PRESSURE_MIN_BYTES: u64 = 2 * 1024 * 1024;
const ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS_ENV: &str = "ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS";
const ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS: u64 = 128;
const ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS: u64 = 128;

#[derive(Clone, Copy, Debug)]
struct AllocatorIdleReclaimPolicy {
    enabled: bool,
    sample_interval: Duration,
    min_interval: Duration,
    low_traffic_duration: Duration,
    pressure_threshold_bytes: u64,
    max_traffic_rate_bytes_per_second: u64,
    max_packet_qps: u64,
    pressure_capacity_bytes: Option<u64>,
    pressure_capacity_source: Option<&'static str>,
    sources: AllocatorIdleReclaimPolicySources,
}

#[derive(Clone, Copy, Debug)]
struct AllocatorIdleReclaimPolicySources {
    enabled: &'static str,
    sample_interval: &'static str,
    min_interval: &'static str,
    low_traffic_duration: &'static str,
    pressure_threshold_bytes: &'static str,
    max_traffic_rate_bytes_per_second: &'static str,
    max_packet_qps: &'static str,
}

impl AllocatorIdleReclaimPolicy {
    fn from_config(config: Option<&Config>) -> Self {
        let global = config.map(|config| &config.global);
        let (enabled, enabled_source) = effective_bool(
            ALLOCATOR_IDLE_RECLAIM_ENABLED_ENV,
            global.and_then(|global| global.allocator_idle_reclaim_enabled),
            ALLOCATOR_IDLE_RECLAIM_ENABLED_DEFAULT,
        );
        let (sample_interval_seconds, sample_interval_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_SAMPLE_INTERVAL_SECONDS_ENV,
            global.and_then(|global| {
                global
                    .allocator_idle_reclaim_sample_interval
                    .map(|duration| config_duration_seconds_from_nanos(duration.as_nanos()))
            }),
            ALLOCATOR_IDLE_RECLAIM_SAMPLE_INTERVAL_SECONDS_DEFAULT,
            ALLOCATOR_IDLE_RECLAIM_SAMPLE_INTERVAL_SECONDS_MIN,
            ALLOCATOR_IDLE_RECLAIM_SAMPLE_INTERVAL_SECONDS_MAX,
        );
        let (min_interval_seconds, min_interval_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_MIN_INTERVAL_SECONDS_ENV,
            global.and_then(|global| {
                global
                    .allocator_idle_reclaim_min_interval
                    .map(|duration| config_duration_seconds_from_nanos(duration.as_nanos()))
            }),
            ALLOCATOR_IDLE_RECLAIM_MIN_INTERVAL_SECONDS_DEFAULT,
            ALLOCATOR_IDLE_RECLAIM_MIN_INTERVAL_SECONDS_MIN,
            ALLOCATOR_IDLE_RECLAIM_MIN_INTERVAL_SECONDS_MAX,
        );
        let (low_traffic_seconds, low_traffic_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_LOW_TRAFFIC_SECONDS_ENV,
            global.and_then(|global| {
                global
                    .allocator_idle_reclaim_low_traffic_duration
                    .map(|duration| config_duration_seconds_from_nanos(duration.as_nanos()))
            }),
            ALLOCATOR_IDLE_RECLAIM_LOW_TRAFFIC_SECONDS_DEFAULT,
            ALLOCATOR_IDLE_RECLAIM_LOW_TRAFFIC_SECONDS_MIN,
            ALLOCATOR_IDLE_RECLAIM_LOW_TRAFFIC_SECONDS_MAX,
        );
        let (configured_pressure_threshold_bytes, configured_pressure_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_ENV,
            global.and_then(|global| global.allocator_idle_reclaim_pressure_threshold_bytes),
            ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_DEFAULT,
            ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_MIN,
            ALLOCATOR_IDLE_RECLAIM_PRESSURE_BYTES_MAX,
        );
        let pressure_capacity =
            crate::production_runtime_owner::effective_process_memory_capacity();
        let pressure_source = if configured_pressure_source == "default" {
            "application-live-working-set"
        } else {
            configured_pressure_source
        };
        let (max_traffic_rate_bytes_per_second, max_rate_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_MAX_TRAFFIC_RATE_BYTES_PER_SECOND_ENV,
            global
                .and_then(|global| global.allocator_idle_reclaim_max_traffic_rate_bytes_per_second),
            ALLOCATOR_IDLE_RECLAIM_MAX_TRAFFIC_RATE_BYTES_PER_SECOND_DEFAULT,
            0,
            ALLOCATOR_IDLE_RECLAIM_MAX_TRAFFIC_RATE_BYTES_PER_SECOND_MAX,
        );
        let (max_packet_qps, packet_rate_source) = effective_u64(
            ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS_ENV,
            None,
            ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS,
            0,
            u64::MAX,
        );
        Self {
            enabled,
            sample_interval: Duration::from_secs(sample_interval_seconds),
            min_interval: Duration::from_secs(min_interval_seconds),
            low_traffic_duration: Duration::from_secs(low_traffic_seconds),
            pressure_threshold_bytes: configured_pressure_threshold_bytes,
            max_traffic_rate_bytes_per_second,
            max_packet_qps,
            pressure_capacity_bytes: pressure_capacity.map(|capacity| capacity.bytes()),
            pressure_capacity_source: pressure_capacity.map(|capacity| capacity.source()),
            sources: AllocatorIdleReclaimPolicySources {
                enabled: enabled_source,
                sample_interval: sample_interval_source,
                min_interval: min_interval_source,
                low_traffic_duration: low_traffic_source,
                pressure_threshold_bytes: pressure_source,
                max_traffic_rate_bytes_per_second: max_rate_source,
                max_packet_qps: packet_rate_source,
            },
        }
    }

    fn json(self) -> Value {
        json!({
            "enabled": self.enabled,
            "idleDetection": "traffic-rate-plus-busy-leases-and-allocator-state",
            "stateMachine": ["hot", "cooling", "cold", "pressure"],
            "sampleIntervalSeconds": self.sample_interval.as_secs(),
            "minIntervalSeconds": self.min_interval.as_secs(),
            "lowTrafficSeconds": self.low_traffic_duration.as_secs(),
            "pressureThresholdBytes": self.pressure_threshold_bytes.to_string(),
            "pressureCapacityBytes": self.pressure_capacity_bytes.map(|value| value.to_string()),
            "pressureCapacitySource": self.pressure_capacity_source,
            "pressureMetric": "maximum-of-arena-dirty-plus-muzzy-pages-and-worker-tcache",
            "retainedMetric": "diagnostic-virtual-address-space",
            "maxTrafficRateBytesPerSecond": self.max_traffic_rate_bytes_per_second.to_string(),
            "maxPacketQps": self.max_packet_qps,
            "maxPacketQpsEnv": ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS_ENV,
            "maxRequestQps": ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS,
            "sessionCountGate": false,
            "monitorFallbackWakeSeconds": ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL.as_secs(),
            "heavyTaskQuietSeconds": ALLOCATOR_IDLE_RECLAIM_HEAVY_TASK_QUIET.as_secs(),
            "postBurstQuietSeconds": ALLOCATOR_IDLE_RECLAIM_POST_BURST_QUIET.as_secs(),
            "deferredSettleSeconds": ALLOCATOR_IDLE_RECLAIM_DEFERRED_SETTLE_INTERVAL.as_secs(),
            "sources": {
                "enabled": self.sources.enabled,
                "sampleIntervalSeconds": self.sources.sample_interval,
                "minIntervalSeconds": self.sources.min_interval,
                "lowTrafficSeconds": self.sources.low_traffic_duration,
                "pressureThresholdBytes": self.sources.pressure_threshold_bytes,
                "maxTrafficRateBytesPerSecond": self.sources.max_traffic_rate_bytes_per_second,
                "maxPacketQps": self.sources.max_packet_qps,
            },
        })
    }
}

#[derive(Clone, Debug)]
struct AllocatorIdleReclaimState {
    started: bool,
    last_attempt: Option<Instant>,
    last_sample: Option<AllocatorIdleTrafficSample>,
    low_traffic_since: Option<Instant>,
    low_yield_streak: u8,
    last_released_bytes: Option<u64>,
    last_reclaim_high_yield: bool,
    last_cgroup_high_events: Option<u64>,
    cgroup_high_event_latched: bool,
    previous_busy_count: u64,
    previous_busy_completion_count: u64,
    heavy_task_quiet_since: Option<Instant>,
    allocated_high_water: u64,
    post_burst_quiet_since: Option<Instant>,
    last_report: Value,
    #[cfg(all(
        feature = "allocator-jemalloc",
        target_os = "linux",
        target_env = "gnu"
    ))]
    native_heap: native_heap::NativeHeapReclaim,
}

#[derive(Clone, Copy, Debug)]
struct AllocatorIdleTrafficSample {
    upload_total_counter: u64,
    download_total_counter: u64,
    packet_total_counter: u64,
    request_total_counter: u64,
    queue_depth: u64,
    inflight_work: u64,
    udp_inflight_work: u64,
    active_tcp: u64,
    active_udp: u64,
    observed_at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct AllocatorIdleObservation {
    active_tcp: u64,
    active_udp: u64,
    upload_total_counter: u64,
    download_total_counter: u64,
    packet_total_counter: u64,
    request_total_counter: u64,
    queue_depth: u64,
    inflight_work: u64,
    udp_inflight_work: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllocatorIdleTrafficRate {
    bytes_per_second: u64,
    packets_per_second: u64,
    requests_per_second: u64,
    queue_depth: u64,
    queue_growing: bool,
    inflight_work: u64,
    udp_inflight_work: u64,
    inflight_growing: bool,
    active_count_growing: bool,
    window: Duration,
    window_started_at: Instant,
}

impl AllocatorIdleTrafficRate {
    fn blockers(self, policy: AllocatorIdleReclaimPolicy) -> [(&'static str, bool); 8] {
        [
            (
                "byte_rate",
                self.bytes_per_second > policy.max_traffic_rate_bytes_per_second,
            ),
            (
                "udp_packet_rate",
                self.packets_per_second > policy.max_packet_qps,
            ),
            (
                "tcp_dns_request_rate",
                self.requests_per_second > ALLOCATOR_IDLE_RECLAIM_MAX_REQUEST_QPS,
            ),
            ("queue_nonempty", self.queue_depth > 0),
            ("udp_inflight", self.udp_inflight_work > 0),
            ("queue_growing", self.queue_growing),
            ("inflight_growing", self.inflight_growing),
            ("active_count_growing", self.active_count_growing),
        ]
    }

    fn json(self) -> Value {
        json!({
            "bytesPerSecond": self.bytes_per_second.to_string(),
            "packetsPerSecond": self.packets_per_second,
            "requestsPerSecond": self.requests_per_second,
            "queueDepth": self.queue_depth,
            "queueGrowing": self.queue_growing,
            "inflightWork": self.inflight_work,
            "udpInflightWork": self.udp_inflight_work,
            "inflightGrowing": self.inflight_growing,
            "activeCountGrowing": self.active_count_growing,
            "windowMillis": self.window.as_millis().to_string(),
            "source": "resident_dataplane_typed_activity_delta",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllocatorLowTrafficWindow {
    elapsed: Duration,
    ready: bool,
}

static ALLOCATOR_IDLE_RECLAIM_STATE: OnceLock<Mutex<AllocatorIdleReclaimState>> = OnceLock::new();
static ALLOCATOR_IDLE_RECLAIM_EVALUATION_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOCATOR_IDLE_RECLAIM_EXECUTED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOCATOR_IDLE_RECLAIM_SKIPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOCATOR_IDLE_RECLAIM_MERGED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOCATOR_IDLE_RECLAIM_FAILED_TOTAL: AtomicU64 = AtomicU64::new(0);

struct AllocatorIdleReclaimStartedGuard;

impl Drop for AllocatorIdleReclaimStartedGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
            .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
            .lock()
        {
            state.started = false;
        }
    }
}

pub(crate) struct ProductAllocatorIdleReclaimMonitor {
    join: Option<thread::JoinHandle<()>>,
}

impl ProductAllocatorIdleReclaimMonitor {
    pub(crate) fn shutdown(mut self) -> io::Result<()> {
        if let Some(join) = self.join.take() {
            allocator_notify_reclaim_monitor();
            join.join()
                .map_err(|_| io::Error::other("allocator idle reclaim monitor panicked"))?;
        }
        Ok(())
    }
}

impl Drop for ProductAllocatorIdleReclaimMonitor {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub(crate) fn spawn_allocator_idle_reclaim_monitor(
    app: &Arc<AppState>,
) -> io::Result<Option<ProductAllocatorIdleReclaimMonitor>> {
    {
        let state_lock =
            ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
        let Ok(mut state) = state_lock.lock() else {
            return Ok(None);
        };
        if state.started {
            return Ok(None);
        }
        state.started = true;
    }

    // Evaluate startup work before READY; incomplete worker flushes remain
    // queued for the monitor to retry.
    if allocator_pending_reclaim_requests() {
        let config = app.runtime.current_config();
        let policy = AllocatorIdleReclaimPolicy::from_config(config.as_deref());
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            allocator_idle_reclaim_tick(app, policy, true)
        })) {
            Ok(report) => {
                let mut fields = BTreeMap::new();
                for key in ["status", "reason"] {
                    if let Some(value) = report.get(key).and_then(Value::as_str) {
                        fields.insert(key.to_owned(), value.to_owned());
                    }
                }
                fields.insert(
                    "pending".to_owned(),
                    allocator_pending_reclaim_requests().to_string(),
                );
                if let Some(value) = report
                    .pointer("/reclaim/detail/jemallocResidentDecreaseBytes")
                    .and_then(Value::as_str)
                {
                    fields.insert("releasedBytes".to_owned(), value.to_owned());
                }
                let _ = append_lifecycle_log_fields_for_config(
                    &app.config_dir,
                    &app.state,
                    "info",
                    "[Startup] allocator reclaim evaluated",
                    fields,
                );
            }
            Err(_) => record_idle_reclaim_tick_panic(),
        }
    }

    let app = Arc::clone(app);
    let join = thread::Builder::new()
        .name("allocator-idle-reclaim".to_owned())
        .stack_size(ALLOCATOR_IDLE_RECLAIM_MONITOR_STACK_BYTES)
        .spawn(move || {
            let _started = AllocatorIdleReclaimStartedGuard;
            let mut next_periodic_evaluation = Instant::now();
            let mut next_deferred_evaluation = None;
            let mut next_control_plane_retry = Instant::now();
            let mut next_log_cache_expiry = Instant::now();
            while !app.shutdown.is_requested() {
                let wake_epoch = allocator_reclaim_request_wake_epoch();
                let config = app.runtime.current_config();
                let policy = AllocatorIdleReclaimPolicy::from_config(config.as_deref());
                let now = Instant::now();
                if now >= next_log_cache_expiry {
                    logs::expire_parsed_log_caches(now);
                    next_log_cache_expiry = now + ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL;
                }
                if now >= next_control_plane_retry && allocator_pending_control_plane_reclaim() {
                    next_control_plane_retry =
                        match std::panic::catch_unwind(evaluate_control_plane_reclaim) {
                            Ok(report) => {
                                let finished = matches!(
                                    report["status"].as_str(),
                                    Some("reclaimed" | "retry_exhausted")
                                );
                                record_idle_reclaim_report(&report);
                                if finished {
                                    now
                                } else {
                                    now + ALLOCATOR_IDLE_RECLAIM_DEFERRED_RETRY_INTERVAL
                                }
                            }
                            Err(_) => {
                                record_idle_reclaim_tick_panic();
                                now + ALLOCATOR_IDLE_RECLAIM_DEFERRED_RETRY_INTERVAL
                            }
                        };
                }
                let periodic_due = now >= next_periodic_evaluation;
                let deferred_due = deferred_reclaim_evaluation_due(
                    &mut next_deferred_evaluation,
                    now,
                    allocator_pending_reclaim_requests(),
                );
                if periodic_due || deferred_due {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        allocator_idle_reclaim_tick(&app, policy, deferred_due);
                    }))
                    .is_err()
                    {
                        record_idle_reclaim_tick_panic();
                    }
                    if periodic_due {
                        next_periodic_evaluation = now + policy.sample_interval;
                    }
                    if deferred_due {
                        next_deferred_evaluation = allocator_pending_reclaim_requests()
                            .then_some(now + ALLOCATOR_IDLE_RECLAIM_DEFERRED_RETRY_INTERVAL);
                    }
                }
                if app.shutdown.is_requested() {
                    break;
                }
                let now = Instant::now();
                let deferred_wait = next_deferred_evaluation
                    .map(|deadline| deadline.saturating_duration_since(now))
                    .unwrap_or(ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL);
                let control_plane_wait = if allocator_pending_control_plane_reclaim() {
                    next_control_plane_retry.saturating_duration_since(now)
                } else {
                    ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL
                };
                allocator_wait_for_reclaim_request_since(
                    wake_epoch,
                    deferred_wait
                        .min(control_plane_wait)
                        .min(ALLOCATOR_IDLE_RECLAIM_MONITOR_WAKE_INTERVAL),
                );
            }
        });
    let join = match join {
        Ok(join) => join,
        Err(err) => {
            if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
                .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
                .lock()
            {
                state.started = false;
            }
            return Err(err);
        }
    };
    Ok(Some(ProductAllocatorIdleReclaimMonitor {
        join: Some(join),
    }))
}

pub(crate) fn allocator_idle_reclaim_snapshot_json(app: &AppState) -> Value {
    let config = app.runtime.current_config();
    let policy = AllocatorIdleReclaimPolicy::from_config(config.as_deref());
    let state = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
        .ok();
    let last_report = state
        .as_ref()
        .map(|state| state.last_report.clone())
        .unwrap_or_else(|| json!({"status": "unavailable"}));
    #[cfg(all(
        feature = "allocator-jemalloc",
        target_os = "linux",
        target_env = "gnu"
    ))]
    let native_heap = state.as_ref().map(|state| state.native_heap.json());
    #[cfg(not(all(
        feature = "allocator-jemalloc",
        target_os = "linux",
        target_env = "gnu"
    )))]
    let native_heap = Value::Null;
    json!({
        "policy": policy.json(),
        "evaluations": {
            "total": ALLOCATOR_IDLE_RECLAIM_EVALUATION_TOTAL.load(Ordering::Relaxed),
            "executed": ALLOCATOR_IDLE_RECLAIM_EXECUTED_TOTAL.load(Ordering::Relaxed),
            "skipped": ALLOCATOR_IDLE_RECLAIM_SKIPPED_TOTAL.load(Ordering::Relaxed),
            "merged": ALLOCATOR_IDLE_RECLAIM_MERGED_TOTAL.load(Ordering::Relaxed),
            "failed": ALLOCATOR_IDLE_RECLAIM_FAILED_TOTAL.load(Ordering::Relaxed),
        },
        "last": last_report,
        "nativeHeap": native_heap,
    })
}

fn allocator_idle_reclaim_tick(
    app: &AppState,
    policy: AllocatorIdleReclaimPolicy,
    admit_deferred_requests: bool,
) -> Value {
    let report = evaluate_allocator_idle_reclaim(app, policy, admit_deferred_requests);
    record_idle_reclaim_report(&report);
    report
}

fn record_idle_reclaim_report(report: &Value) {
    record_idle_reclaim_evaluation(report);
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        state.last_report = report.clone();
    }
}

fn record_idle_reclaim_evaluation(report: &Value) {
    ALLOCATOR_IDLE_RECLAIM_EVALUATION_TOTAL.fetch_add(1, Ordering::Relaxed);
    match report.get("status").and_then(Value::as_str) {
        Some("reclaimed") => {
            ALLOCATOR_IDLE_RECLAIM_EXECUTED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        Some("skipped") => {
            ALLOCATOR_IDLE_RECLAIM_SKIPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        Some("merged_pending" | "subsumed" | "partial_retry_pending") => {
            ALLOCATOR_IDLE_RECLAIM_MERGED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        Some("failed" | "retry_exhausted") | None => {
            ALLOCATOR_IDLE_RECLAIM_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        Some(_) => {}
    }
}

fn evaluate_allocator_idle_reclaim(
    app: &AppState,
    policy: AllocatorIdleReclaimPolicy,
    admit_deferred_requests: bool,
) -> Value {
    evaluate_allocator_idle_reclaim_with_observers(
        policy,
        admit_deferred_requests,
        || idle_reclaim_observation(app),
        observe_cgroup_reclaim_pressure,
    )
}

// A batch is claimed atomically before making decisions about its scope. New
// requests remain queued, and every early return (including unwinding) restores
// the claimed batch unless a terminal decision explicitly consumes it.
struct AllocatorReclaimEvaluationBatch(AllocatorReclaimRequestBatch);

impl AllocatorReclaimEvaluationBatch {
    fn take(&mut self) -> AllocatorReclaimRequestBatch {
        if !self.0.is_empty() {
            allocator_record_trailing_reclaim_evaluation();
        }
        std::mem::take(&mut self.0)
    }

    fn retry_after_failure(&mut self) -> (&'static str, AllocatorReclaimRequestBatch) {
        self.0.failed_attempts = self.0.failed_attempts.saturating_add(1);
        if self.0.failed_attempts < ALLOCATOR_RECLAIM_MAX_ATTEMPTS {
            ("partial_retry_pending", self.0.clone())
        } else {
            ("retry_exhausted", self.take())
        }
    }
}

impl Drop for AllocatorReclaimEvaluationBatch {
    fn drop(&mut self) {
        allocator_restore_reclaim_requests(&self.0);
    }
}

fn record_idle_reclaim_tick_panic() {
    if let Ok(mut state) = ALLOCATOR_IDLE_RECLAIM_STATE
        .get_or_init(|| Mutex::new(default_idle_reclaim_state()))
        .lock()
    {
        state.low_traffic_since = None;
        state.last_report = json!({
            "status": "skipped",
            "reason": "monitor_tick_panicked",
            "lowTrafficWindowReset": true,
        });
    }
}

fn effective_bool(name: &str, configured: Option<bool>, default: bool) -> (bool, &'static str) {
    if let Some(value) = std::env::var(name)
        .ok()
        .and_then(|value| parse_env_bool(&value))
    {
        return (value, "env");
    }
    if let Some(value) = configured {
        return (value, "config");
    }
    (default, "default")
}

fn effective_u64(
    name: &str,
    configured: Option<u64>,
    default: u64,
    min: u64,
    max: u64,
) -> (u64, &'static str) {
    if let Some(value) = std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        return (value.clamp(min, max), "env");
    }
    if let Some(value) = configured {
        return (value.clamp(min, max), "config");
    }
    (default.clamp(min, max), "default")
}

fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "TRUE" | "on" | "ON" | "yes" | "YES" => Some(true),
        "0" | "false" | "FALSE" | "off" | "OFF" | "no" | "NO" => Some(false),
        _ => None,
    }
}

fn config_duration_seconds_from_nanos(nanos: i64) -> u64 {
    if nanos <= 0 {
        return 0;
    }
    ((nanos as u64).saturating_add(999_999_999)) / 1_000_000_000
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_overview/idle_reclaim/traffic_tests.rs"]
mod tests;
