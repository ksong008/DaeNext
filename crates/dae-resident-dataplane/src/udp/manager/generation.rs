use super::*;

impl ResidentUdpGenerationRuntime {
    pub(super) fn start(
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
        let plan = &generation.plan.udp;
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
                generation.plan.tcp_router.sniffing_timeout(),
                Arc::clone(&generation.metrics),
            ),
            reply_dispatcher,
            udp_reply,
            dns_runtime: Some(dns_runtime),
            session_shards,
            session_shard_handle,
        }
    }

    /// Returns the packet and SNI requirement only when the route needs rebinding.
    pub(super) fn dispatch_pinned(
        &self,
        packet: UdpOriginalDstPacket,
        now: Instant,
        active: u64,
        pin: &mut UdpGenerationPin,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
    ) -> Option<(UdpOriginalDstPacket, bool)> {
        let Some(route) = pin.route_for_payload(&packet.payload) else {
            return Some((packet, pin.requires_sni));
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
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind_packet(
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

    pub(super) fn detach_retired_resources(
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

    pub(super) fn dispatch_expired_sniffers(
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

    pub(super) fn has_pending_sniffer(&self, key: UdpGenerationPinKey) -> bool {
        self.sniffers.contains_key(&key)
    }

    pub(super) async fn shutdown(self) -> Value {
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

pub(super) fn admit_new_udp_generation(
    coordinator: &ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
) -> Option<Arc<ResidentDataplaneGeneration>> {
    // Retry only a closed admission window. A physical shutdown clears the
    // published token and must not resurrect a generation from a stale pin.
    for _ in 0..2 {
        let result =
            coordinator.reserve_current(ResidentDataplaneGeneration::token, |candidate| {
                let admitted = candidate
                    .drain_control
                    .with_admission(|| Arc::clone(candidate));
                if admitted.is_none() {
                    candidate.metrics.udp_generation_snapshot_reselected();
                }
                Some(admitted)
            })?;
        if result.is_some() {
            return result;
        }
    }
    None
}
