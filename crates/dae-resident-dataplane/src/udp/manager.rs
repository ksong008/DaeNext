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

mod dns_dispatcher;
mod dns_fast_path;
mod dns_runtime;
mod ingress;
mod pinned_route;
mod pins;
use self::pins::UdpGenerationPins;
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
use self::session_shards::{
    ResidentUdpSessionShardHandle, ResidentUdpSessionShardPool, SharedUdpSniffedDomain,
};
use self::shutdown_evidence::*;
use self::sniff::{UdpSniffDecision, UdpSniffReady, UdpSnifferTable, udp_sniff_reroute_decision};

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
#[cfg(test)]
const UDP_ROUTE_REASON_DNS_FAST_PATH: &str = "handled resident DNS packet without UDP session";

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
    fn route_for_payload(&self, payload: &[u8]) -> Option<&ResidentUdpPinnedRoute> {
        self.route
            .as_ref()
            .filter(|_| !self.recheck_quic || !QuicInitialSniffer::looks_like_initial(payload))
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpGenerationChoice {
    Available(u64),
    PinUnavailable,
}

struct ResidentUdpGenerationRuntime {
    generation_id: u64,
    reload_generation: u64,
    drain_control: Arc<ResidentGenerationDrainControl>,
    router: Option<Arc<ResidentUdpRouter>>,
    runtime_config: ResidentUdpRuntimeConfig,
    sniffers: UdpSnifferTable,
    reply_dispatcher: UdpReplyDispatcher,
    udp_reply: UdpReplyHandle,
    dns_runtime: Option<ResidentUdpDnsRuntime>,
    session_shards: ResidentUdpSessionShardPool,
    session_shard_handle: ResidentUdpSessionShardHandle,
}

impl ResidentUdpGenerationRuntime {
    fn start(
        generation: &ResidentDataplaneGeneration,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
        active_sessions: &Arc<AtomicUsize>,
        session_admission: &Arc<ResidentUdpSessionAdmission>,
        maintenance_notify: &Arc<tokio::sync::Notify>,
    ) -> Self {
        generation
            .drain_control
            .set_udp_maintenance_notify(maintenance_notify);
        let plan = &generation.udp;
        let config = plan.runtime_config.clone();
        session_admission.set_limit(config.session_admission_limit);
        session_admission.set_resource_budget(config.session_resource_budget_bytes());
        session_admission.set_memory_pressure(resident_memory_pressure());
        let reply_dispatcher = UdpReplyDispatcher::start(
            config.reply_shards(),
            config.reply_queue_depth,
            config.reply_socket_cache_capacity,
            config.reply_socket_idle_timeout,
            config.reply_send_batch_limit,
            config.payload_admission.clone(),
            Arc::clone(&generation.metrics),
        );
        let udp_reply = reply_dispatcher.handle();
        let dns_runtime = ResidentUdpDnsRuntime::start(
            plan.dns.clone(),
            udp_reply.clone(),
            Arc::clone(&generation.metrics),
            config.dns_fast_path_concurrency,
            config.dns_fast_path_queue_depth,
        );
        let session_shards = ResidentUdpSessionShardPool::start(
            &config,
            event_file.to_path_buf(),
            Arc::clone(event_lock),
            Arc::clone(&generation.metrics),
            udp_reply.clone(),
            Arc::clone(active_sessions),
            Arc::clone(session_admission),
            plan.hysteria2_owner_registry.clone(),
            plan.tuic_owner_registry.clone(),
            plan.juicity_owner_registry.clone(),
            plan.anytls_owner_registry.clone(),
        );
        let session_shard_handle = session_shards.handle();
        generation.drain_control.register_udp_runtime();
        Self {
            generation_id: generation.id.get(),
            reload_generation: generation.reload_generation.get(),
            drain_control: Arc::clone(&generation.drain_control),
            router: Some(Arc::clone(&plan.router)),
            runtime_config: config,
            sniffers: UdpSnifferTable::new(
                generation.tcp_router.sniffing_timeout(),
                Arc::clone(&generation.metrics),
            ),
            reply_dispatcher,
            udp_reply,
            dns_runtime: Some(dns_runtime),
            session_shards,
            session_shard_handle,
        }
    }

    fn dispatch_pinned(
        &self,
        packet: UdpOriginalDstPacket,
        now: Instant,
        active: u64,
        pin: &mut UdpGenerationPin,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
    ) -> Result<(), (UdpOriginalDstPacket, bool)> {
        let Some(route) = pin.route_for_payload(&packet.payload) else {
            return Err((packet, pin.requires_sni));
        };
        route.dispatch(
            packet,
            event_file,
            event_lock,
            self.dns_runtime.as_ref().map(|runtime| &runtime.handle),
            &self.session_shard_handle,
            self.runtime_config.runtime_shards,
        );
        let timeout = route.idle_timeout(
            self.runtime_config.session_idle_timeout,
            self.runtime_config.proxy_session_idle_timeout,
        );
        refresh_udp_generation_pin_expiry(pin, now, timeout, active);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_packet(
        &mut self,
        mut requires_sni: bool,
        packet: UdpOriginalDstPacket,
        now: Instant,
        active_generation: u64,
        pins: &mut UdpGenerationPins,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
    ) {
        let key = packet.original_dst.map(|original_dst| UdpGenerationPinKey {
            peer: packet.peer,
            original_dst,
        });
        let (Some(router), Some(dns)) = (self.router.as_deref(), self.dns_runtime.as_ref()) else {
            return;
        };
        let mut expired = Vec::new();
        let (route, recheck_quic) = bind_manager_packet(
            packet,
            router,
            event_file,
            event_lock,
            &mut self.sniffers,
            &dns.handle,
            &self.session_shard_handle,
            self.runtime_config.runtime_shards,
            now,
            &mut expired,
            &mut requires_sni,
        );
        self.dispatch_sniffer_batches(
            expired,
            now,
            active_generation,
            pins,
            event_file,
            event_lock,
        );
        if let Some(key) = key {
            let idle_timeout =
                route
                    .as_ref()
                    .map_or(self.runtime_config.session_idle_timeout, |route| {
                        route.idle_timeout(
                            self.runtime_config.session_idle_timeout,
                            self.runtime_config.proxy_session_idle_timeout,
                        )
                    });
            let requires_sni = route.is_none() && requires_sni;
            if let Some(mut pin) = pins
                .get_mut(&key)
                .filter(|pin| pin.generation == self.generation_id && pin.expires_at > now)
            {
                pin.requires_sni = requires_sni;
                pin.recheck_quic = recheck_quic;
                pin.route = route;
                refresh_udp_generation_pin_expiry(&mut pin, now, idle_timeout, active_generation);
            } else {
                pins.insert(
                    key,
                    UdpGenerationPin {
                        generation: self.generation_id,
                        expires_at: now + idle_timeout,
                        route,
                        requires_sni,
                        recheck_quic,
                    },
                );
            }
        }
    }

    fn detach_retired_resources(
        &mut self,
        keep_router: bool,
        keep_dns_runtime: bool,
    ) -> Option<(ResidentUdpDnsRuntime, Duration)> {
        let mut detached = false;
        if !keep_router && self.router.take().is_some() {
            self.sniffers.clear();
            self.drain_control.release_udp_router();
            detached = true;
        }
        let dns_runtime = if keep_dns_runtime {
            None
        } else {
            self.dns_runtime.take().map(|runtime| {
                self.drain_control.release_udp_dns_runtime();
                detached = true;
                (runtime, self.runtime_config.shutdown_timeout)
            })
        };
        if detached {
            request_udp_generation_reclaim();
        }
        dns_runtime
    }

    fn dispatch_expired_sniffers(
        &mut self,
        now: Instant,
        active_generation: u64,
        pins: &mut UdpGenerationPins,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
    ) {
        let expired = self.sniffers.take_expired(now);
        self.dispatch_sniffer_batches(
            expired,
            now,
            active_generation,
            pins,
            event_file,
            event_lock,
        );
    }

    fn dispatch_sniffer_batches(
        &self,
        expired: Vec<(UdpGenerationPinKey, UdpSniffReady)>,
        now: Instant,
        active_generation: u64,
        pins: &mut UdpGenerationPins,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
    ) {
        if expired.is_empty() {
            return;
        }
        let (Some(router), Some(dns)) = (self.router.as_deref(), self.dns_runtime.as_ref()) else {
            return;
        };
        if self.drain_control.udp_stop_is_requested() {
            return;
        }
        for (key, ready) in expired {
            let Some(mut pin) = pins.get_mut(&key).filter(|pin| {
                pin.generation == self.generation_id && pin.route.is_none() && pin.expires_at > now
            }) else {
                continue;
            };
            pin.requires_sni |= ready.requires_sni;
            pin.recheck_quic = ready.recheck_quic;
            if let Some(route) = dispatch_sniffed_packets(
                ready,
                router,
                event_file,
                event_lock,
                &dns.handle,
                &self.session_shard_handle,
                self.runtime_config.runtime_shards,
            ) {
                let idle_timeout = route.idle_timeout(
                    self.runtime_config.session_idle_timeout,
                    self.runtime_config.proxy_session_idle_timeout,
                );
                pin.route = Some(route);
                pin.requires_sni = false;
                refresh_udp_generation_pin_expiry(&mut pin, now, idle_timeout, active_generation);
            }
        }
    }

    fn has_pending_sniffer(&self, key: UdpGenerationPinKey) -> bool {
        self.sniffers.contains_key(&key)
    }

    async fn shutdown(self) -> Value {
        self.drain_control.release_udp_router();
        self.drain_control.release_udp_dns_runtime();
        let ResidentUdpGenerationRuntime {
            generation_id,
            reload_generation,
            drain_control: _,
            router: _,
            runtime_config,
            sniffers,
            reply_dispatcher,
            udp_reply,
            dns_runtime,
            session_shards,
            session_shard_handle,
        } = self;
        let shutdown_deadline = time::Instant::now() + runtime_config.shutdown_timeout;
        let component_deadline = shutdown_deadline
            .checked_sub(RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE)
            .unwrap_or(shutdown_deadline);
        drop(sniffers);
        drop(session_shard_handle);
        let dns_shutdown = async move {
            match dns_runtime {
                Some(runtime) => runtime.shutdown(component_deadline).await,
                None => json!({
                    "status": "pass",
                    "dnsFastPathDispatcher": {"status": "pass", "detached": true},
                    "dnsForwarders": {"status": "pass", "detached": true},
                }),
            }
        };
        let (session_shard_shutdown, dns_shutdown) =
            tokio::join!(session_shards.shutdown(component_deadline), dns_shutdown,);
        drop(udp_reply);
        let reply_shutdown = reply_dispatcher.shutdown(shutdown_deadline).await;
        let cleanup_passed =
            udp_generation_cleanup_passed(&session_shard_shutdown, &dns_shutdown, &reply_shutdown);
        let (graceful, completion_mode) = udp_cleanup_completion(
            cleanup_passed,
            [&session_shard_shutdown, &dns_shutdown, &reply_shutdown],
        );
        json!({
            "status": if cleanup_passed { "pass" } else { "fail" },
            "safetyStatus": if cleanup_passed { "pass" } else { "fail" },
            "graceful": graceful,
            "completionMode": completion_mode,
            "generation": reload_generation,
            "generationId": generation_id,
            "reloadGeneration": reload_generation,
            "queuedPayloadAdmission": runtime_config.payload_admission.snapshot(),
            "queuedPayloadAdmissionScope": "resident-runtime-shared",
            "sessionShards": session_shard_shutdown,
            "dnsFastPathDispatcher": dns_shutdown["dnsFastPathDispatcher"].clone(),
            "dnsForwarders": dns_shutdown["dnsForwarders"].clone(),
            "replyDispatcher": reply_shutdown,
        })
    }
}

fn admit_new_udp_generation(
    coordinator: &ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
) -> Option<Arc<ResidentDataplaneGeneration>> {
    for _ in 0..2 {
        let (publication, candidate) = coordinator.load_versioned();
        let admitted = coordinator
            .with_current(publication, candidate.token(), &candidate, |generation| {
                generation
                    .drain_control
                    .with_admission(|| Arc::clone(&candidate))
            })
            .flatten();
        if admitted.is_some() {
            return admitted;
        }
        candidate.metrics.udp_generation_snapshot_reselected();
    }
    None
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
    let initial_plan = &initial_generation.udp;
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
    let mut generations = HashMap::<u64, ResidentUdpGenerationRuntime>::new();
    let mut pins = UdpGenerationPins::for_profile(initial_config.profile);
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
    generations.insert(
        initial_generation.id.get(),
        ResidentUdpGenerationRuntime::start(
            initial_generation.as_ref(),
            &event_file,
            &event_lock,
            &active_sessions,
            &session_admission,
            &maintenance_notify,
        ),
    );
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
    let retirement = time::sleep(Duration::from_secs(1));
    tokio::pin!(retirement);
    let mut retirement_enabled = false;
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
                        let (mut epoch, mut active) = active_generation.load_versioned();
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
                        let batch_now = Instant::now();
                        for mut packet in ingress_packets.drain(..) {
                            if !active_generation.is_current_publication(epoch) {
                                (epoch, active) = active_generation.load_versioned();
                            }
                            let now = batch_now;
                            let pin_key = packet.original_dst.map(|original_dst| UdpGenerationPinKey {
                                peer: packet.peer,
                                original_dst,
                            });
                            let mut recheck = None;
                            {
                                let pinned = pin_key.and_then(|key| {
                                    pins.get_mut(&key)
                                        .filter(|pin| {
                                            if pin.expires_at > now {
                                                return true;
                                            }
                                            retire_expired_udp_route(key, pin, active.id.get(), &generations);
                                            false
                                        })
                                        .filter(|pin| udp_generation_pin_is_eligible(pin, active.id.get()))
                                });
                                if let Some(mut pin) = pinned {
                                    let generation_id = pin.generation;
                                    if generation_id == active.id.get() {
                                        generations.entry(generation_id).or_insert_with(|| {
                                            ResidentUdpGenerationRuntime::start(
                                                active.as_ref(),
                                                &event_file,
                                                &event_lock,
                                                &active_sessions,
                                                &session_admission,
                                                &maintenance_notify,
                                            )
                                        });
                                    } else if !generations.contains_key(&generation_id) {
                                        active.metrics.udp_generation_pin_unavailable();
                                        continue;
                                    }
                                    let generation = generations
                                        .get_mut(&generation_id)
                                        .expect("eligible UDP generation runtime is installed");
                                    if generation.drain_control.udp_stop_is_requested() {
                                        active.metrics.udp_generation_admission_rejected();
                                        continue;
                                    }
                                    if admit_udp_payload(
                                        &mut packet.payload,
                                        &generation.runtime_config.payload_admission,
                                    )
                                    .is_err()
                                    {
                                        continue;
                                    }
                                    match generation.dispatch_pinned(
                                        packet, now, active.id.get(), &mut pin, &event_file, &event_lock,
                                    ) {
                                        Ok(()) => continue,
                                        Err((returned, requires_sni)) => { packet = returned; recheck = Some((generation, requires_sni)); },
                                    }
                                }
                            }
                            if let Some((generation, requires_sni)) = recheck {
                                generation.bind_packet(
                                    requires_sni, packet, now, active.id.get(), &mut pins, &event_file, &event_lock,
                                );
                                continue;
                            }

                            let Some(active) = admit_new_udp_generation(&coordinator) else {
                                active.metrics.udp_generation_admission_rejected();
                                continue;
                            };
                            let generation_id = active.id.get();
                            generations.entry(generation_id).or_insert_with(|| {
                                ResidentUdpGenerationRuntime::start(
                                        active.as_ref(),
                                        &event_file,
                                        &event_lock,
                                        &active_sessions,
                                        &session_admission,
                                        &maintenance_notify,
                                    )
                            });
                            let generation = generations
                                .get_mut(&generation_id)
                                .expect("selected UDP generation runtime is installed");
                            if generation.drain_control.udp_stop_is_requested() {
                                active.metrics.udp_generation_admission_rejected();
                                continue;
                            }
                            if admit_udp_payload(
                                &mut packet.payload,
                                &generation.runtime_config.payload_admission,
                            )
                            .is_err()
                            {
                                continue;
                            }
                            generation.bind_packet(
                                false, packet, now, active.id.get(), &mut pins, &event_file, &event_lock,
                            );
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
            _ = &mut retirement, if retirement_enabled => maintenance_due = true,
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
            retire_idle_udp_generations(
                &active_generation,
                &mut pins,
                &mut generations,
                &mut retired_shutdowns,
                &mut retired_component_shutdowns,
                &event_file,
                &event_lock,
            );
        }
        let next_expiry = pins
            .next_expiry()
            .into_iter()
            .chain(
                generations
                    .values()
                    .filter_map(|runtime| runtime.sniffers.next_expiry()),
            )
            .min();
        retirement_enabled = next_expiry.is_some();
        if let Some(deadline) = next_expiry {
            let deadline = time::Instant::from_std(deadline);
            if retirement.deadline() != deadline {
                retirement.as_mut().reset(deadline);
            }
        }
    }

    drop(pins);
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

#[cfg(test)]
fn udp_generation_pin_for_packet(
    pins: &HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    key: UdpGenerationPinKey,
    now: Instant,
    active_generation: u64,
) -> Option<&UdpGenerationPin> {
    pins.get(&key)
        .filter(|pin| pin.expires_at > now)
        .filter(|pin| udp_generation_pin_is_eligible(pin, active_generation))
}

fn udp_generation_pin_is_eligible(pin: &UdpGenerationPin, active_generation: u64) -> bool {
    pin.generation == active_generation
        || !pin
            .route
            .as_ref()
            .is_some_and(ResidentUdpPinnedRoute::follows_active_generation)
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

/// Evict the pin with the earliest expiry once the map is at its cap.
///
/// Pins with the earliest `expires_at` are the ones closest to being reclaimed
/// by the idle sweep, so evicting them loses the least active routing state.
/// Active-generation sessions keep refreshing their pin's `expires_at`, so an
/// eviction only forces the next packet of that tuple to be re-routed.
#[cfg(test)]
fn udp_generation_choice(
    pinned: Option<u64>,
    active: u64,
    is_available: impl FnOnce(u64) -> bool,
) -> UdpGenerationChoice {
    match pinned {
        Some(generation) if is_available(generation) => UdpGenerationChoice::Available(generation),
        Some(_) => UdpGenerationChoice::PinUnavailable,
        None => UdpGenerationChoice::Available(active),
    }
}

// Never retire an active-generation session here. Its downstream traffic
// can extend the actor lifetime independently of its routing cache entry.
fn retire_expired_udp_route(
    key: UdpGenerationPinKey,
    pin: &UdpGenerationPin,
    active_id: u64,
    generations: &HashMap<u64, ResidentUdpGenerationRuntime>,
) {
    if pin.generation != active_id
        && let Some(route) = pin.route.as_ref()
        && let Some(old) = generations.get(&pin.generation)
        && old.drain_control.stop_is_requested()
        && !old.drain_control.udp_stop_is_requested()
    {
        old.session_shard_handle.retire_expired_route(key, route);
    }
}

fn retire_idle_udp_generations(
    active_generation: &ActiveGenerationSlot<ResidentDataplaneGeneration>,
    pins: &mut UdpGenerationPins,
    generations: &mut HashMap<u64, ResidentUdpGenerationRuntime>,
    shutdowns: &mut JoinSet<Value>,
    component_shutdowns: &mut JoinSet<Value>,
    event_file: &Path,
    event_lock: &Arc<Mutex<()>>,
) {
    let now = Instant::now();
    let active_id = active_generation.load().id.get();
    for runtime in generations.values_mut() {
        runtime.dispatch_expired_sniffers(now, active_id, pins, event_file, event_lock);
    }
    pins.retain(|key, pin| {
        if pin.expires_at <= now {
            retire_expired_udp_route(*key, pin, active_id, generations);
            return false;
        }
        if !udp_generation_pin_is_eligible(pin, active_id) {
            return false;
        }
        let runtime = generations.get(&pin.generation);
        if runtime.is_some_and(|runtime| runtime.drain_control.udp_stop_is_requested()) {
            return false;
        }
        udp_generation_pin_is_required(
            pin.generation == active_id,
            pin.route.is_some(),
            runtime.is_some_and(|runtime| runtime.drain_control.stop_is_requested()),
            runtime.is_some_and(|runtime| runtime.has_pending_sniffer(*key)),
        )
    });
    for (generation_id, runtime) in generations.iter_mut() {
        if *generation_id == active_id
            || !runtime.drain_control.stop_is_requested()
            || runtime.drain_control.udp_stop_is_requested()
        {
            continue;
        }
        let retained = retained_udp_resources_for_generation(pins.as_map(), *generation_id);
        if retained.has_pin
            && let Some((dns_runtime, shutdown_timeout)) =
                runtime.detach_retired_resources(retained.router, retained.dns_runtime)
        {
            component_shutdowns.spawn(async move {
                let report = dns_runtime
                    .shutdown(time::Instant::now() + shutdown_timeout)
                    .await;
                request_udp_generation_reclaim();
                report
            });
        }
    }
    let retired = generations
        .keys()
        .copied()
        .filter(|generation| {
            *generation != active_id
                && (generations
                    .get(generation)
                    .is_some_and(|runtime| runtime.drain_control.udp_stop_is_requested())
                    || !pins
                        .as_map()
                        .values()
                        .any(|pin| pin.generation == *generation))
        })
        .collect::<Vec<_>>();
    for generation in retired {
        if let Some(runtime) = generations.remove(&generation) {
            shutdowns.spawn(runtime.shutdown());
        }
    }
}

fn udp_generation_pin_is_required(
    active_generation: bool,
    route_is_bound: bool,
    retirement_started: bool,
    sniff_is_pending: bool,
) -> bool {
    active_generation || route_is_bound || !retirement_started || sniff_is_pending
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

#[cfg(test)]
fn request_udp_generation_reclaim() {}

fn udp_session_manager_event(event: &'static str, report: &Value) -> Value {
    let mut value = report.clone();
    if let Some(object) = value.as_object_mut() {
        object.insert("event".to_owned(), json!(event));
    }
    value
}

fn bind_manager_packet(
    packet: UdpOriginalDstPacket,
    router: &ResidentUdpRouter,
    event_file: &Path,
    event_lock: &Arc<Mutex<()>>,
    sniffers: &mut UdpSnifferTable,
    dns_fast_path: &ResidentDnsFastPathHandle,
    session_shards: &ResidentUdpSessionShardHandle,
    forced_dns_session_lanes: usize,
    now: Instant,
    expired: &mut Vec<(UdpGenerationPinKey, UdpSniffReady)>,
    requires_sni: &mut bool,
) -> (Option<ResidentUdpPinnedRoute>, bool) {
    let Some(original_dst) = packet.original_dst else {
        append_event_with_metadata(
            event_file,
            event_lock,
            ResidentEventMetadata::new(ResidentEventKind::UdpPacketSkipped),
            || json!({"event": "udp_packet_skipped", "reason": "missing original destination", "peer": resident_socket_addr_display(packet.peer)}),
        );
        return (None, false);
    };
    let initial = match router.lookup_routing_result(packet.peer, original_dst) {
        Ok(initial) => initial,
        Err(err) => {
            if resident_udp_dns_fast_path_can_bypass_missing_tuple(original_dst, &packet.payload) {
                minimal_resident_dns_routing_result()
            } else {
                append_udp_route_selection_failed(
                    event_file,
                    event_lock,
                    packet.peer,
                    original_dst,
                    None,
                    err,
                );
                return (None, false);
            }
        }
    };
    let peer = packet.peer;
    let ready = match udp_sniff_reroute_decision(
        packet,
        router,
        original_dst,
        initial,
        sniffers,
        now,
        expired,
        *requires_sni,
    ) {
        UdpSniffDecision::Ready(ready) => ready,
        // A pending ClientHello owns the route decision until it resolves or
        // expires. Clear any provisional route from an earlier non-QUIC packet.
        UdpSniffDecision::Pending => return (None, false),
        UdpSniffDecision::CapacityRejected => {
            *requires_sni = true;
            append_udp_route_selection_failed(
                event_file,
                event_lock,
                peer,
                original_dst,
                Some(initial.dscp),
                "resident UDP QUIC sniffing capacity exhausted before SNI could be resolved"
                    .to_owned(),
            );
            return (None, false);
        }
    };
    *requires_sni |= ready.requires_sni && ready.sniffed_domain.is_empty();
    let recheck_quic = ready.recheck_quic;
    let route = dispatch_sniffed_packets(
        ready,
        router,
        event_file,
        event_lock,
        dns_fast_path,
        session_shards,
        forced_dns_session_lanes,
    );
    (route, recheck_quic)
}

fn dispatch_sniffed_packets(
    ready: UdpSniffReady,
    router: &ResidentUdpRouter,
    event_file: &Path,
    event_lock: &Arc<Mutex<()>>,
    dns_fast_path: &ResidentDnsFastPathHandle,
    session_shards: &ResidentUdpSessionShardHandle,
    forced_dns_session_lanes: usize,
) -> Option<ResidentUdpPinnedRoute> {
    let sniffed_domain = if ready.sniffed_domain.is_empty() {
        None
    } else {
        Some(Arc::<str>::from(ready.sniffed_domain))
    };
    let first = ready.packets.first()?;
    let first_original_dst = first.original_dst?;
    if ready.requires_sni && sniffed_domain.is_none() {
        append_udp_route_selection_failed(
            event_file,
            event_lock,
            first.peer,
            first_original_dst,
            Some(ready.initial.dscp),
            "resident UDP QUIC ClientHello remained incomplete and its SNI can change the route"
                .to_owned(),
        );
        return None;
    }
    let selection = match router.select_from_routing_result_with_domain(
        first.peer,
        first_original_dst,
        ready.initial,
        sniffed_domain.as_deref().unwrap_or_default(),
    ) {
        Ok(selection) => selection,
        Err(err) => {
            append_udp_route_selection_failed(
                event_file,
                event_lock,
                first.peer,
                first_original_dst,
                Some(ready.initial.dscp),
                err,
            );
            return None;
        }
    };
    let route = match selection {
        ResidentUdpSelection::ResidentDns => ResidentUdpPinnedRoute::ResidentDns,
        ResidentUdpSelection::Proxy(selection) => {
            let graph_identity_hash = graph_identity_hash(selection.proxy.plan());
            let session_key = UdpSessionKey::new_with_graph_identity_hash(
                selection.proxy.plan(),
                &graph_identity_hash,
                first.peer,
                first_original_dst,
            );
            ResidentUdpPinnedRoute::Proxy {
                proxy: selection.proxy,
                session_key,
                selected_network_type: selection.selected_network_type,
                force_proxy_packet: selection.force_proxy_packet,
                route: selection.route,
                data_udp_availability: selection.data_udp_availability,
                sniffed_domain,
                dscp: ready.initial.dscp,
            }
        }
        ResidentUdpSelection::Direct(selection) => ResidentUdpPinnedRoute::Direct {
            route: selection.route,
            sniffed_domain,
            dscp: ready.initial.dscp,
        },
        ResidentUdpSelection::Block(route) => ResidentUdpPinnedRoute::Block {
            route,
            sniffed_domain,
            dscp: ready.initial.dscp,
        },
    };
    for packet in ready.packets {
        route.dispatch(
            packet,
            event_file,
            event_lock,
            Some(dns_fast_path),
            session_shards,
            forced_dns_session_lanes,
        );
    }
    Some(route)
}

fn append_udp_route_selection_failed(
    event_file: &Path,
    event_lock: &Arc<Mutex<()>>,
    peer: SocketAddr,
    original_dst: SocketAddr,
    dscp: Option<u8>,
    err: String,
) {
    append_event_with_metadata(
        event_file,
        event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpExchangeFailed),
        || {
            let mut event = json!({
                "event": "udp_exchange_failed",
                "peer": resident_socket_addr_display(peer),
                "original_dst": resident_socket_addr_display(original_dst),
                "error": err,
                "network": resident_udp_network_name(original_dst),
            });
            if let Some(dscp) = dscp {
                event["dscp"] = json!(dscp);
            }
            event
        },
    );
}

fn udp_route_chosen_event(
    peer: SocketAddr,
    original_dst: SocketAddr,
    route: &ResidentUdpRouteSelection,
    proxy: Option<&ResidentProxyPlan>,
    packet_session: Option<&UdpSessionKey>,
    sniffed_domain: &str,
    dscp: u8,
    task_queued: bool,
    reason: &str,
) -> serde_json::Value {
    let outbound_kind = if proxy.is_some() {
        UDP_ROUTE_KIND_PROXY
    } else {
        UDP_ROUTE_KIND_BLOCK
    };
    let outbound = proxy
        .map(|proxy| proxy.group_name.as_str())
        .unwrap_or(UDP_ROUTE_KIND_BLOCK);
    let policy = proxy
        .map(|proxy| proxy.group_policy.as_str())
        .unwrap_or(UDP_ROUTE_POLICY_FIXED);
    let dialer = proxy
        .map(|proxy| proxy.node_tag.as_str())
        .unwrap_or(UDP_ROUTE_DIALER_BLOCK);
    let mut event = json!({
        "event": UDP_ROUTE_CHOSEN_EVENT,
        "outbound_kind": outbound_kind,
        "peer": resident_socket_addr_display(peer),
        "original_dst": resident_socket_addr_display(original_dst),
        "direct_target": resident_socket_addr_display(original_dst),
        "initial_outbound": route.initial_outbound,
        "final_outbound": route.final_outbound,
        "final_mark": route.final_mark,
        "userspace_route_executed": route.userspace_route_executed,
        "userspace_route_must": route.userspace_route_must,
        "sniffed_domain": sniffed_domain,
        "network": resident_udp_network_name(original_dst),
        "outbound": outbound,
        "policy": policy,
        "dialer": dialer,
        "ip": resident_socket_addr_display(original_dst),
        "task_queued": task_queued,
        "reason": reason,
        "dscp": dscp,
    });
    if let Some(proxy) = proxy
        && let Some(map) = event.as_object_mut()
    {
        map.insert(
            "proxy_group".to_owned(),
            serde_json::Value::String(proxy.group_name.clone()),
        );
        map.insert(
            "group_policy".to_owned(),
            serde_json::Value::String(proxy.group_policy.clone()),
        );
        map.insert(
            "node_tag".to_owned(),
            serde_json::Value::String(proxy.node_tag.clone()),
        );
        map.insert(
            "protocol".to_owned(),
            serde_json::Value::String(proxy.protocol.to_owned()),
        );
        map.insert(
            "handler".to_owned(),
            serde_json::Value::String(resident_udp_proxy_handler_name(proxy).to_owned()),
        );
        map.insert(
            "graphId".to_owned(),
            serde_json::Value::String(proxy.graph_id.clone()),
        );
        let packet_session = packet_session
            .map(UdpSessionKey::to_value)
            .unwrap_or_else(|| UdpSessionKey::new(proxy, peer, original_dst).to_value());
        map.insert("packetSession".to_owned(), packet_session);
    }
    event
}

fn udp_direct_route_chosen_event(
    peer: SocketAddr,
    original_dst: SocketAddr,
    route: &ResidentUdpRouteSelection,
    key: &UdpDirectSessionKey,
    sniffed_domain: &str,
    dscp: u8,
    task_queued: bool,
    reason: &str,
) -> serde_json::Value {
    json!({
        "event": UDP_ROUTE_CHOSEN_EVENT,
        "outbound_kind": UDP_ROUTE_KIND_DIRECT,
        "peer": resident_socket_addr_display(peer),
        "original_dst": resident_socket_addr_display(original_dst),
        "direct_target": resident_socket_addr_display(original_dst),
        "initial_outbound": route.initial_outbound,
        "final_outbound": route.final_outbound,
        "final_mark": route.final_mark,
        "userspace_route_executed": route.userspace_route_executed,
        "userspace_route_must": route.userspace_route_must,
        "sniffed_domain": sniffed_domain,
        "network": resident_udp_network_name(original_dst),
        "outbound": UDP_ROUTE_KIND_DIRECT,
        "policy": UDP_ROUTE_POLICY_FIXED,
        "dialer": UDP_ROUTE_DIALER_DIRECT,
        "ip": resident_socket_addr_display(original_dst),
        "task_queued": task_queued,
        "reason": reason,
        "dscp": dscp,
        "packetSession": key.to_value(),
    })
}

#[cfg(test)]
fn udp_route_chosen_event_without_packet_session(
    peer: SocketAddr,
    original_dst: SocketAddr,
    route: &ResidentUdpRouteSelection,
    proxy: &ResidentProxyPlan,
    sniffed_domain: &str,
    dscp: u8,
    reason: &str,
) -> serde_json::Value {
    let mut event = udp_route_chosen_event(
        peer,
        original_dst,
        route,
        Some(proxy),
        None,
        sniffed_domain,
        dscp,
        false,
        reason,
    );
    if let Some(map) = event.as_object_mut() {
        map.remove("packetSession");
    }
    event
}

#[cfg(test)]
mod tests;
