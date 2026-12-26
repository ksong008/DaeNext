use super::*;

impl ResidentUdpGenerationRuntime {
    /// Returns the packet and SNI requirement only when the route needs rebinding.
    pub(super) fn dispatch_pinned(
        &mut self,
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
            self.dns.as_ref(),
            &mut self.sessions,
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
        let (Some(router), Some(dns)) = (self.router.as_deref(), self.dns.as_ref()) else {
            return;
        };
        let mut expired = Vec::new();
        let (route, recheck_quic) = bind_manager_packet(
            packet,
            router,
            event_file,
            event_lock,
            &mut self.sniffers,
            dns,
            &mut self.sessions,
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

    pub(super) fn detach_retired_resources(&mut self, keep_router: bool, keep_dns: bool) {
        if !keep_router && self.router.take().is_some() {
            self.sniffers.clear();
            self.lease.release_router();
        }
        if !keep_dns && self.dns.take().is_some() {
            self.lease.release_dns();
        }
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
        &mut self,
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
        let (Some(router), Some(dns)) = (self.router.as_deref(), self.dns.as_ref()) else {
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
                dns,
                &mut self.sessions,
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

    pub(super) async fn shutdown_on(
        self,
        pool_stop: impl Future<Output = Option<time::Instant>>,
    ) -> Value {
        let local = time::Instant::now() + self.runtime_config.shutdown_timeout;
        // Retiring partitions can already be draining when the pool stops.
        // Respect the earlier deadline without restarting either timer.
        let deadline = async move {
            tokio::select! {
                _ = time::sleep_until(local) => {},
                limit = pool_stop => time::sleep_until(limit.unwrap_or(local).min(local)).await,
            }
        };
        let passed = self.sessions.shutdown(deadline).await;
        self.lease.finish(passed);
        json!({"status":if passed {"pass"} else {"fail"}})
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
                    candidate
                        .physical
                        .metrics
                        .udp_generation_snapshot_reselected();
                }
                Some(admitted)
            })?;
        if result.is_some() {
            return result;
        }
    }
    None
}
