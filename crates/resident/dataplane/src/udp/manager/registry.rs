use super::*;

// Cold path only. The mutex serializes the first attachment of a generation
// with collection. No route lookup, socket I/O or task join holds it.
pub(super) struct GenerationRegistry {
    pub(super) coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    pub(super) event_file: PathBuf,
    pub(super) event_lock: Arc<Mutex<()>>,
    pub(super) active_sessions: Arc<AtomicUsize>,
    pub(super) admission: Arc<ResidentUdpSessionAdmission>,
    maintenance: Arc<tokio::sync::Notify>,
    pub(super) released: Arc<tokio::sync::Notify>,
    owners: Mutex<HashMap<u64, GenerationOwner>>,
    sniffers: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Partitions {
    started: AtomicUsize,
    joined: AtomicUsize,
    attached: AtomicUsize,
    routers: AtomicUsize,
    dns: AtomicUsize,
}

pub(super) struct GenerationLease {
    stats: Arc<Partitions>,
    released: Arc<tokio::sync::Notify>,
    router: bool,
    dns: bool,
}

impl GenerationLease {
    pub(super) fn release_router(&mut self) {
        if std::mem::take(&mut self.router) {
            self.stats.routers.fetch_sub(1, Ordering::AcqRel);
            self.released.notify_one();
        }
    }

    pub(super) fn release_dns(&mut self) {
        if std::mem::take(&mut self.dns) {
            self.stats.dns.fetch_sub(1, Ordering::AcqRel);
            self.released.notify_one();
        }
    }

    pub(super) fn finish(self, passed: bool) {
        if passed {
            self.stats.joined.fetch_add(1, Ordering::Release);
        }
    }
}

impl Drop for GenerationLease {
    fn drop(&mut self) {
        self.release_router();
        self.release_dns();
        self.stats.attached.fetch_sub(1, Ordering::AcqRel);
        self.released.notify_one();
    }
}

pub(super) struct GenerationOwner {
    generation_id: u64,
    reload_generation: u64,
    drain_control: Arc<ResidentGenerationDrainControl>,
    runtime_config: ResidentUdpRuntimeConfig,
    stats: Arc<Partitions>,
    reply_dispatcher: UdpReplyDispatcher,
    udp_reply: UdpReplyHandle,
    dns_runtime: Option<ResidentUdpDnsRuntime>,
    router_released: bool,
}

impl GenerationRegistry {
    pub(super) fn new(
        coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
        event_file: PathBuf,
        event_lock: Arc<Mutex<()>>,
        active_sessions: Arc<AtomicUsize>,
        admission: Arc<ResidentUdpSessionAdmission>,
        maintenance: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            coordinator,
            event_file,
            event_lock,
            active_sessions,
            admission,
            maintenance,
            released: Arc::default(),
            owners: Mutex::default(),
            sniffers: Arc::default(),
        }
    }

    pub(super) fn prepare(&self, generation: &ResidentDataplaneGeneration) {
        self.owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(generation.id.get())
            .or_insert_with(|| self.start(generation));
    }

    fn start(&self, generation: &ResidentDataplaneGeneration) -> GenerationOwner {
        let maintenance_notify = &self.maintenance;
        let session_admission = &self.admission;
        generation
            .drain_control
            .set_udp_maintenance_notify(maintenance_notify);
        let plan = &generation.services.udp;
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
            Arc::clone(&generation.physical.metrics),
        );
        let udp_reply = reply_dispatcher.handle();
        let dns_runtime = ResidentUdpDnsRuntime::start(
            ResidentDnsDispatcher::new(generation.services.dns.plan.clone())
                .with_resource_lease(generation.services.dns.lease.clone()),
            udp_reply.clone(),
            Arc::clone(&generation.physical.metrics),
            config.dns_fast_path_concurrency,
            config.dns_fast_path_queue_depth,
        );

        generation.drain_control.register_udp_runtime();
        GenerationOwner {
            generation_id: generation.id.get(),
            reload_generation: generation.physical.id.get(),
            drain_control: generation.drain_control.clone(),
            runtime_config: config,
            stats: Arc::default(),
            reply_dispatcher,
            udp_reply,
            dns_runtime: Some(dns_runtime),
            router_released: false,
        }
    }

    pub(super) fn attach(
        &self,
        generation: &ResidentDataplaneGeneration,
    ) -> Option<ResidentUdpGenerationRuntime> {
        let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
        // A publication may have overtaken admission while waiting for the registry.
        if self.coordinator.active_generation_slot().load().id != generation.id
            || generation.drain_control.udp_stop_is_requested()
        {
            return None;
        }
        Some(
            self.partition(
                generation,
                owners
                    .entry(generation.id.get())
                    .or_insert_with(|| self.start(generation)),
            ),
        )
    }

    fn partition(
        &self,
        generation: &ResidentDataplaneGeneration,
        owner: &GenerationOwner,
    ) -> ResidentUdpGenerationRuntime {
        let stats = owner.stats.clone();
        stats.attached.fetch_add(1, Ordering::Relaxed);
        stats.started.fetch_add(1, Ordering::Relaxed);
        stats.routers.fetch_add(1, Ordering::Relaxed);
        stats.dns.fetch_add(1, Ordering::Relaxed);
        let lease = GenerationLease {
            stats,
            released: self.released.clone(),
            router: true,
            dns: true,
        };
        let mut sniffers = UdpSnifferTable::new(
            generation.services.tcp_router.sniffing_timeout(),
            generation.physical.metrics.clone(),
        );
        sniffers.used = self.sniffers.clone();
        ResidentUdpGenerationRuntime {
            generation_id: owner.generation_id,
            drain_control: owner.drain_control.clone(),
            router: Some(generation.services.udp.router.clone()),
            runtime_config: owner.runtime_config.clone(),
            sniffers,
            dns: owner.dns_runtime.as_ref().map(|dns| dns.handle.clone()),
            sessions: LocalSessions::new(generation, self, owner.udp_reply.clone()),
            lease,
            retained: ResidentUdpRetainedResources::default(),
        }
    }

    pub(super) fn collect(&self, shutdowns: &mut JoinSet<Value>, components: &mut JoinSet<Value>) {
        let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
        let active = self.coordinator.active_generation_slot().load().id.get();
        for (_, owner) in owners.extract_if(|id, owner| {
            if *id == active {
                return false;
            }
            if owner.stats.attached.load(Ordering::Acquire) == 0 {
                return true;
            }
            if !owner.drain_control.stop_is_requested()
                || owner.drain_control.udp_stop_is_requested()
            {
                return false;
            }
            if !owner.router_released && owner.stats.routers.load(Ordering::Acquire) == 0 {
                owner.router_released = true;
                owner.drain_control.release_udp_router();
                request_udp_generation_reclaim();
            }
            if owner.stats.dns.load(Ordering::Acquire) == 0
                && let Some(dns) = owner.dns_runtime.take()
            {
                owner.drain_control.release_udp_dns_runtime();
                let timeout = owner.runtime_config.shutdown_timeout;
                components.spawn(async move {
                    let report = dns.shutdown(time::Instant::now() + timeout).await;
                    request_udp_generation_reclaim();
                    report
                });
            }
            false
        }) {
            shutdowns.spawn(owner.shutdown());
        }
    }

    pub(super) fn take_all(&self) -> HashMap<u64, GenerationOwner> {
        std::mem::take(&mut *self.owners.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl GenerationOwner {
    // Detach synchronously while removal is serialized. A delayed cleanup
    // must never reset flags after the same generation has been reattached.
    pub(super) fn shutdown(self) -> impl Future<Output = Value> {
        if !self.router_released {
            self.drain_control.release_udp_router();
        }
        if self.dns_runtime.is_some() {
            self.drain_control.release_udp_dns_runtime();
        }
        // No partition remains attached at this point. The JoinSet still
        // owns DNS and reply cleanup, but their futures no longer need a
        // generation stop handle. Do not hold it across either await.
        let Self {
            generation_id,
            reload_generation,
            runtime_config,
            stats,
            reply_dispatcher,
            udp_reply,
            dns_runtime,
            drain_control,
            ..
        } = self;
        drop(drain_control);
        async move {
            let shutdown_deadline = time::Instant::now() + runtime_config.shutdown_timeout;
            let component_deadline = shutdown_deadline
                .checked_sub(RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE)
                .unwrap_or(shutdown_deadline);
            let joined = stats.joined.load(Ordering::Acquire);
            let count = stats.started.load(Ordering::Acquire);
            let session_shard_shutdown = json!({
                "status":if joined == count { "pass" } else { "fail" },
                "shardCount":count,"joined":joined, "scope":"generation-partitions"
            });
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
            let dns_shutdown = dns_shutdown.await;
            drop(udp_reply);
            let reply_shutdown = reply_dispatcher.shutdown(shutdown_deadline).await;
            let cleanup_passed = udp_generation_cleanup_passed(
                &session_shard_shutdown,
                &dns_shutdown,
                &reply_shutdown,
            );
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
}
