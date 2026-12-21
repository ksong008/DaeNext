// UDP session manager keeps kernel sockets, routing maps, session queues, and metrics explicit.
#![allow(clippy::too_many_arguments)]

use std::collections::HashMap;
use std::io;
use std::path::Path;

#[cfg(not(test))]
use dae_datapath::TcpDialMode;
#[cfg(test)]
use dae_datapath::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT, TcpDialMode};
#[cfg(test)]
use dae_ebpf_support::BpfRoutingResult;
use dae_routing::RoutingMatcher;
use dae_sniffing::QuicInitialSniffer;
use serde_json::Value;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinSet;

use crate::UdpIngressMetricObservation;
use crate::admission_capacity::{ResidentAdmissionCapacity, ResidentAdmissionSample};

use super::super::plan::resident_data_udp_network_type;
use super::super::{
    ResidentDataplaneGeneration, ResidentGenerationDrainControl, ResidentRuntimeCoordinator,
};
use super::*;

mod binding;
mod dns_dispatcher;
mod dns_fast_path;
mod dns_runtime;
mod ingress;
mod pinned_route;
mod pins;
use self::pins::UdpGenerationPins;
mod route_events;
mod router;
mod session_shards;
mod shutdown_evidence;
mod sniff;

use self::dns_dispatcher::{ResidentDnsFastPathDispatcher, ResidentDnsFastPathHandle};
use self::dns_fast_path::{
    minimal_resident_dns_routing_result, resident_udp_dns_fast_path_applies,
    resident_udp_dns_fast_path_can_bypass_missing_tuple,
};
use self::dns_runtime::ResidentUdpDnsRuntime;
use self::ingress::recv_udp_batch_with_original_dst_async;
#[cfg(test)]
use self::pinned_route::ResidentUdpRetainedResources;
use self::pinned_route::{ResidentUdpPinnedRoute, retained_udp_resources_for_generation};
use self::router::{ResidentUdpRouteSelection, ResidentUdpRouter, ResidentUdpSelection};
use self::session_shards::{LocalSessions, ResidentUdpSessionShardPool, SharedUdpSniffedDomain};
use self::shutdown_evidence::*;
use self::sniff::{UdpSniffDecision, UdpSniffReady, UdpSnifferTable, udp_sniff_reroute_decision};
use binding::{bind_manager_packet, dispatch_sniffed_packets};
#[cfg(test)]
use route_events::udp_route_chosen_event_without_packet_session;
use route_events::{
    append_udp_route_selection_failed, udp_direct_route_chosen_event, udp_route_chosen_event,
};

mod registry;
use registry::{GenerationLease, GenerationRegistry};
mod generation;
use self::generation::admit_new_udp_generation;
mod retirement;
use self::retirement::{retire_expired_udp_route, retire_idle_udp_generations};

const UDP_ROUTE_CHOSEN_EVENT: &str = "udp_route_chosen";
const UDP_ROUTE_KIND_PROXY: &str = "proxy";
const UDP_ROUTE_KIND_BLOCK: &str = "block";
const UDP_ROUTE_KIND_DIRECT: &str = "direct";
const UDP_ROUTE_POLICY_FIXED: &str = "fixed";
const UDP_ROUTE_DIALER_BLOCK: &str = "block";
const UDP_ROUTE_DIALER_DIRECT: &str = "direct";
const UDP_ROUTE_REASON_BLOCK: &str = "selected block outbound";
const UDP_ROUTE_REASON_LIMIT: &str = "session limit reached";
const UDP_ROUTE_REASON_QUEUE_FULL: &str = "session queue full";
const UDP_ROUTE_REASON_DISPATCH_QUEUE_FULL: &str = "session dispatch queue full";
const UDP_ROUTE_REASON_SESSION_UNAVAILABLE: &str = "session actor closed during recreation";
const UDP_ROUTE_REASON_QUEUED: &str = "queued packet for resident UDP session";

// Keep the original cap for low-memory devices. Larger profiles must retain
// active tuples through publication, otherwise a cyclic working set larger
// than the cache can evict every old route before it is reused.
const UDP_GENERATION_PIN_MAX_ENTRIES: usize = 4096;

#[derive(Clone)]
pub(crate) struct ResidentUdpGenerationPlan {
    router: Arc<ResidentUdpRouter>,
    dns: ResidentDnsDispatcher,
    runtime_config: ResidentUdpRuntimeConfig,
    hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
}

impl ResidentUdpGenerationPlan {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        proxy_groups: SharedResidentProxyGroupMap,
        default_outbound: u8,
        routing_tuple_map_id: Option<u32>,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        so_mark_from_dae: u32,
        dns: ResidentDnsDispatcher,
        runtime_config: ResidentUdpRuntimeConfig,
        health_resuscitation: Arc<dyn ResidentHealthResuscitation>,
        hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
        tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
        juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
        anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
    ) -> Result<Self, String> {
        Ok(Self {
            router: Arc::new(ResidentUdpRouter::new(
                proxy_groups,
                default_outbound,
                routing_tuple_map_id,
                routing_matcher,
                dial_mode,
                so_mark_from_dae,
                health_resuscitation,
            )?),
            dns,
            runtime_config,
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
            anytls_owner_registry,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Ord, PartialOrd)]
struct UdpGenerationPinKey {
    peer: SocketAddr,
    original_dst: SocketAddr,
}

#[derive(Clone)]
struct UdpGenerationPin {
    generation: u64,
    expires_at: Instant,
    route: Option<ResidentUdpPinnedRoute>,
    requires_sni: bool,
    recheck_quic: bool,
}

impl UdpGenerationPin {
    fn follows_active_generation(&self) -> bool {
        self.route
            .as_ref()
            .is_some_and(ResidentUdpPinnedRoute::follows_active_generation)
    }

    fn can_reuse_retired_owner(&self, owner: &ResidentUdpGenerationRuntime) -> bool {
        !self.follows_active_generation() && !owner.drain_control.udp_stop_is_requested()
    }

    fn route_for_payload(&self, payload: &[u8]) -> Option<&ResidentUdpPinnedRoute> {
        self.route
            .as_ref()
            .filter(|_| !self.recheck_quic || !QuicInitialSniffer::looks_like_initial(payload))
    }
}

struct ResidentUdpGenerationRuntime {
    generation_id: u64,
    drain_control: Arc<ResidentGenerationDrainControl>,
    router: Option<Arc<ResidentUdpRouter>>,
    runtime_config: ResidentUdpRuntimeConfig,
    sniffers: UdpSnifferTable,
    dns: Option<ResidentDnsFastPathHandle>,
    sessions: LocalSessions,
    lease: GenerationLease,
}

pub(super) async fn run_resident_udp_session_manager_async(
    socket: UdpSocket,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    active_sessions: Arc<AtomicUsize>,
    ready: std::sync::mpsc::SyncSender<&'static str>,
) -> Value {
    let active_generation = coordinator.active_generation_slot();
    let mut publication = active_generation.subscribe_publication();
    let maintenance_notify = Arc::new(tokio::sync::Notify::new());
    let initial_generation = active_generation.load();
    let initial_plan = &initial_generation.plan.udp;
    let initial_config = &initial_plan.runtime_config;
    let shared_payload_admission = initial_config.payload_admission.clone();
    let session_admission = Arc::new(ResidentUdpSessionAdmission::new(
        initial_config.session_admission_limit,
    ));
    let admission_capacity = Arc::new(ResidentAdmissionCapacity::new());
    if let Err(err) = socket.set_nonblocking(true) {
        let report = udp_session_manager_start_failure("socket-nonblocking", err.to_string());
        append_event_with_metadata(
            &event_file,
            &event_lock,
            ResidentEventMetadata::new(ResidentEventKind::UdpSocketNonblockingFailed),
            || udp_session_manager_event("udp_socket_nonblocking_failed", &report),
        );
        return report;
    }
    let socket = match AsyncFd::new(socket) {
        Ok(socket) => socket,
        Err(err) => {
            let report = udp_session_manager_start_failure("async-fd", err.to_string());
            append_event_with_metadata(
                &event_file,
                &event_lock,
                ResidentEventMetadata::new(ResidentEventKind::UdpSessionManagerAsyncFdFailed),
                || udp_session_manager_event("udp_session_manager_async_fd_failed", &report),
            );
            return report;
        }
    };
    let default_proxy_group = initial_plan.router.default_proxy_group();
    append_event_with_metadata(
        &event_file,
        &event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpSessionManagerStarted),
        || {
            json!({
                "event": "udp_session_manager_started",
                "proxy_group": default_proxy_group.group_name,
                "group_policy": default_proxy_group.group_policy_name(),
                "candidate_count": default_proxy_group.candidate_count(),
                "admitted_candidate_count": default_proxy_group.admitted_candidate_count(),
                "default_outbound": initial_plan.router.default_outbound(),
                "routing_tuple_map_id": initial_plan.router.routing_tuple_map_id(),
                "session_admission": {
                    "mode": if initial_config.session_admission_limit.is_some() { "fixed" } else { "automatic" },
                    "fixed_limit": initial_config.session_admission_limit,
                    "soft_watermark": initial_config.session_soft_watermark,
                    "scope": "resident-udp-manager",
                },
                "dns_fast_path_concurrency": initial_config.dns_fast_path_concurrency,
                "dns_fast_path_queue_depth": initial_config.dns_fast_path_queue_depth,
                "forced_dns_session_lanes": initial_config.runtime_shards,
                "generation": initial_config.generation,
                "runtimeProfile": initial_config.profile,
                "queuedPayloadAdmission": initial_config.payload_admission.snapshot(),
                "generationAdmission": "fixed-at-transparent-session-boundary",
                "packetSessionManager": {
                    "schemaVersion": 2,
                    "manager": "resident-udp-session-manager",
                    "runtime": "process-owned-shared-multi-thread",
                    "sessionShardCount": initial_config.runtime_shards,
                    "sharedDataPlaneWorkerThreads": initial_config.runtime_worker_threads,
                    "sessionAdmission": {
                        "mode": if initial_config.session_admission_limit.is_some() { "fixed" } else { "automatic" },
                        "fixedLimit": initial_config.session_admission_limit,
                        "softWatermark": initial_config.session_soft_watermark,
                        "scope": "resident-udp-manager",
                    },
                    "perSessionQueueDepth": initial_config.session_queue_depth,
                    "replyQueueDepth": initial_config.reply_queue_depth,
                    "replySocketCacheCapacity": initial_config.reply_socket_cache_capacity,
                    "keyFields": [
                        "graphIdentityHash",
                        "outbound",
                        "peerSocketAddr",
                        "originalDestinationSocketAddr",
                        "packetSemantics",
                    ],
                },
            })
        },
    );

    let payload_pool = UdpPayloadPool::new(
        initial_config.payload_pool_capacity(),
        initial_config.runtime_shards,
    );
    let mut ingress_batch_receiver =
        UdpBatchReceiver::new(initial_config.ingress_syscall_batch_limit);
    let ingress_drain_budget = initial_config.ingress_drain_budget;
    let mut ingress_packets = Vec::with_capacity(ingress_drain_budget.min(32));
    let mut retired_shutdowns = JoinSet::new();
    let mut retired_component_shutdowns = JoinSet::new();
    let mut retired_shutdown_count = 0_u64;
    let mut retired_shutdown_failures = 0_u64;
    let mut retired_shutdown_forced = 0_u64;
    let mut retired_shutdown_degraded = 0_u64;
    let mut retired_component_shutdown_count = 0_u64;
    let mut retired_component_shutdown_failures = 0_u64;
    let mut retired_component_shutdown_forced = 0_u64;
    let mut retired_component_shutdown_degraded = 0_u64;
    let registry = Arc::new(GenerationRegistry::new(
        coordinator,
        event_file.clone(),
        event_lock.clone(),
        active_sessions.clone(),
        session_admission.clone(),
        maintenance_notify.clone(),
    ));
    registry.prepare(&initial_generation);
    let pool = ResidentUdpSessionShardPool::start(
        initial_config,
        event_file.clone(),
        event_lock.clone(),
        initial_generation.metrics.clone(),
        registry.clone(),
    );
    let handle = pool.handle();
    let shutdown_timeout = initial_config.shutdown_timeout;
    let tcp_admission = initial_generation.tcp_admission.clone();
    admission_capacity
        .sample(&tcp_admission, &session_admission)
        .apply(
            &tcp_admission,
            &session_admission,
            resident_memory_pressure(),
        );
    drop(initial_generation);
    // Socket adoption and the initial dispatch generation are ready before
    // the owner publishes the BPF ready slot.
    if ready.send("udp").is_err() {
        return udp_session_manager_start_failure(
            "adoption-ack",
            "startup owner closed".to_owned(),
        );
    }
    drop(ready);

    let mut stop_listener = stop.listener();
    let period = Duration::from_secs(1);
    let mut memory_maintenance = time::interval_at(time::Instant::now() + period, period);
    memory_maintenance.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut admission_samples = JoinSet::new();
    while !stop.load(Ordering::Relaxed) {
        let mut maintenance_due = false;
        tokio::select! {
            batch = recv_udp_batch_with_original_dst_async(
                &socket,
                &payload_pool,
                &mut ingress_batch_receiver,
                ingress_drain_budget,
                &mut ingress_packets,
            ) => {
                match batch {
                    Ok(batch) => {
                        let active = active_generation.load();
                        active.metrics.record_udp_ingress_batch(UdpIngressMetricObservation {
                            packets: ingress_packets.len(),
                            truncated: batch.truncated,
                            control_truncated: batch.control_truncated,
                            invalid: batch.invalid,
                            budget_hit: batch.budget_hit,
                            syscalls: batch.syscall_count,
                            syscall_batches: batch.batch_syscalls,
                            batch_datagrams: batch.batch_datagrams,
                            batch_max: batch.batch_max,
                            would_block: batch.would_block,
                        });
                        if let Some(reason) = &batch.fallback_activated {
                            append_event_with_metadata(
                                &event_file,
                                &event_lock,
                                ResidentEventMetadata::new(ResidentEventKind::UdpRecvmmsgFallback),
                                || json!({"event": "udp_recvmmsg_fallback", "reason": reason}),
                            );
                        }
                        for mut packet in ingress_packets.drain(..) {
                            if admit_udp_payload(&mut packet.payload, &shared_payload_admission).is_ok() {
                                handle.submit(packet);
                            }
                        }
                        if batch.budget_hit {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(err) => {
                        if !stop.load(Ordering::Relaxed) {
                            append_event_with_metadata(
                                &event_file,
                                &event_lock,
                                ResidentEventMetadata::new(ResidentEventKind::UdpReceiveFailed),
                                || json!({"event": "udp_receive_failed", "error": err}),
                            );
                        }
                    }
                }
            }
            _ = memory_maintenance.tick() => {
                let pressure = resident_memory_pressure();
                session_admission.set_memory_pressure(pressure);
                payload_pool.trim_idle(Instant::now(), Duration::from_secs(30), session_admission.memory_pressured());
                if admission_samples.is_empty() {
                    let capacity = Arc::clone(&admission_capacity);
                    let tcp = tcp_admission.clone();
                    let sessions = Arc::clone(&session_admission);
                    admission_samples.spawn_blocking(move || capacity.sample(&tcp, &sessions));
                }
            }
            sample = admission_samples.join_next(), if !admission_samples.is_empty() => {
                if let Some(result) = sample {
                    let sample = result.unwrap_or_else(|_| ResidentAdmissionSample::unavailable());
                    sample.apply(&tcp_admission, &session_admission, resident_memory_pressure());
                }
            }
            _ = registry.released.notified() => registry.collect(&mut retired_shutdowns, &mut retired_component_shutdowns),
            _ = publication.changed() => maintenance_due = true,
            _ = maintenance_notify.notified() => maintenance_due = true,
            completed = retired_shutdowns.join_next(), if !retired_shutdowns.is_empty() => {
                retired_shutdown_count = retired_shutdown_count.saturating_add(1);
                match completed {
                    Some(Ok(report)) if cleanup_report_passed(&report) => {
                        record_udp_cleanup_mode(
                            &report,
                            &mut retired_shutdown_forced,
                            &mut retired_shutdown_degraded,
                        );
                    }
                    _ => {
                        retired_shutdown_failures = retired_shutdown_failures.saturating_add(1);
                    }
                }
            }
            completed = retired_component_shutdowns.join_next(), if !retired_component_shutdowns.is_empty() => {
                retired_component_shutdown_count = retired_component_shutdown_count.saturating_add(1);
                match completed {
                    Some(Ok(report)) if cleanup_report_passed(&report) => {
                        record_udp_cleanup_mode(
                            &report,
                            &mut retired_component_shutdown_forced,
                            &mut retired_component_shutdown_degraded,
                        );
                    }
                    _ => {
                        retired_component_shutdown_failures = retired_component_shutdown_failures.saturating_add(1);
                    }
                }
            }
            _ = stop_listener.cancelled() => break,
        }
        if maintenance_due {
            pool.maintain();
            registry.collect(&mut retired_shutdowns, &mut retired_component_shutdowns);
        }
    }

    drop(handle);
    let pool_report = pool.shutdown(time::Instant::now() + shutdown_timeout).await;
    if !cleanup_report_passed(&pool_report) {
        retired_component_shutdown_failures += 1;
    }
    let generations = registry.take_all();
    let active_generation_count = generations.len();
    for (_, generation) in generations {
        retired_shutdowns.spawn(generation.shutdown());
    }
    while let Some(completed) = retired_component_shutdowns.join_next().await {
        retired_component_shutdown_count = retired_component_shutdown_count.saturating_add(1);
        match completed {
            Ok(report) if cleanup_report_passed(&report) => {
                record_udp_cleanup_mode(
                    &report,
                    &mut retired_component_shutdown_forced,
                    &mut retired_component_shutdown_degraded,
                );
            }
            _ => {
                retired_component_shutdown_failures =
                    retired_component_shutdown_failures.saturating_add(1);
            }
        }
    }
    let mut generation_shutdown = Vec::with_capacity(active_generation_count);
    while let Some(completed) = retired_shutdowns.join_next().await {
        retired_shutdown_count = retired_shutdown_count.saturating_add(1);
        match completed {
            Ok(report) => {
                if !cleanup_report_passed(&report) {
                    retired_shutdown_failures = retired_shutdown_failures.saturating_add(1);
                } else {
                    record_udp_cleanup_mode(
                        &report,
                        &mut retired_shutdown_forced,
                        &mut retired_shutdown_degraded,
                    );
                }
                generation_shutdown.push(report);
            }
            Err(error) => {
                retired_shutdown_failures = retired_shutdown_failures.saturating_add(1);
                generation_shutdown.push(json!({
                    "status": "fail",
                    "error": error.to_string(),
                }));
            }
        }
    }
    let active_sessions = active_sessions.load(Ordering::Acquire);
    let queued_payload_admission = shared_payload_admission.snapshot();
    let queued_payload_released = queued_payload_admission["currentBytes"].as_u64() == Some(0);
    let cleanup_passed = udp_manager_cleanup_passed(
        active_sessions,
        retired_shutdown_failures,
        retired_component_shutdown_failures,
    );
    let forced_cleanup_count =
        retired_shutdown_forced.saturating_add(retired_component_shutdown_forced);
    let degraded_cleanup_count =
        retired_shutdown_degraded.saturating_add(retired_component_shutdown_degraded);
    let graceful = cleanup_passed && forced_cleanup_count == 0 && degraded_cleanup_count == 0;
    let completion_mode = if !cleanup_passed {
        "incomplete"
    } else if forced_cleanup_count != 0 {
        "forced-bounded"
    } else if graceful {
        "graceful"
    } else {
        "completed-degraded"
    };
    let report = json!({
        "status": if cleanup_passed { "pass" } else { "fail" },
        "safetyStatus": if cleanup_passed { "pass" } else { "fail" },
        "graceful": graceful,
        "completionMode": completion_mode,
        "physicalSessionShards": pool_report,
        "activeSessions": active_sessions,
        "sessionAdmission": session_admission.snapshot(),
        "queuedPayloadAdmission": queued_payload_admission,
        "queuedPayloadReleased": queued_payload_released,
        // DNS consumer owners share this budget and join independently. The
        // physical runtime checks zero bytes after all consumers have joined.
        "queuedPayloadReleaseCheck": "physical-runtime-after-consumer-joins",
        "retiredGenerationShutdowns": retired_shutdown_count,
        "retiredGenerationShutdownFailures": retired_shutdown_failures,
        "retiredGenerationShutdownForced": retired_shutdown_forced,
        "retiredGenerationShutdownDegraded": retired_shutdown_degraded,
        "retiredComponentShutdowns": retired_component_shutdown_count,
        "retiredComponentShutdownFailures": retired_component_shutdown_failures,
        "retiredComponentShutdownForced": retired_component_shutdown_forced,
        "retiredComponentShutdownDegraded": retired_component_shutdown_degraded,
        "generations": generation_shutdown,
    });
    append_event_with_metadata(
        &event_file,
        &event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpSessionManagerStopped),
        || udp_session_manager_event("udp_session_manager_stopped", &report),
    );
    report
}

fn refresh_udp_generation_pin_expiry(
    pin: &mut UdpGenerationPin,
    now: Instant,
    idle_timeout: Duration,
    active_generation: u64,
) {
    if pin.generation == active_generation {
        pin.expires_at = now + idle_timeout;
    }
}

fn retired_udp_pin_is_required(
    route_is_bound: bool,
    retirement_started: bool,
    sniff_is_pending: bool,
) -> bool {
    route_is_bound || !retirement_started || sniff_is_pending
}

fn udp_session_manager_start_failure(stage: &'static str, error: String) -> Value {
    json!({
        "status": "fail",
        "stage": stage,
        "error": error,
    })
}

#[cfg(not(test))]
fn request_udp_generation_reclaim() {
    resident_allocator_request_reclaim(ResidentAllocatorReclaimReason::RetiredGenerationReleased);
}

fn udp_session_manager_event(event: &'static str, report: &Value) -> Value {
    let mut value = report.clone();
    if let Some(object) = value.as_object_mut() {
        object.insert("event".to_owned(), json!(event));
    }
    value
}

#[cfg(test)]
#[path = "../../tests/unit/udp/manager/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::{
    UDP_ROUTE_REASON_DNS_FAST_PATH, request_udp_generation_reclaim, udp_generation_pin_for_packet,
};

#[cfg(test)]
#[path = "../../tests/unit/udp/manager.rs"]
mod tests;
