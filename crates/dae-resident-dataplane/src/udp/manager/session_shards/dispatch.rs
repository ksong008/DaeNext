use super::*;

impl ResidentUdpSessionShardHandle {
    // Keep retirement behind any already accepted data on the same shard.
    // A full channel falls back to the existing idle / generation shutdown.
    pub(in super::super) fn retire_expired_route(
        &self,
        tuple: UdpGenerationPinKey,
        route: &ResidentUdpPinnedRoute,
    ) {
        let (shard, message) = match route {
            ResidentUdpPinnedRoute::Proxy {
                session_key,
                upstream,
                ..
            } => {
                // Forced DNS has multiple request lanes and its own short TTL.
                if upstream.force_proxy_packet
                    && resident_udp_dns_fast_path_applies(tuple.original_dst)
                {
                    return;
                }
                (
                    stable_udp_shard_index(session_key, self.senders.len()),
                    ResidentUdpShardPacket::RetireProxy(session_key.as_ref().clone()),
                )
            }
            ResidentUdpPinnedRoute::Direct { route, .. } => {
                let key =
                    UdpDirectSessionKey::new(tuple.peer, tuple.original_dst, route.final_mark);
                (
                    stable_udp_shard_index(&key, self.senders.len()),
                    ResidentUdpShardPacket::RetireDirect(key),
                )
            }
            ResidentUdpPinnedRoute::Block { .. } | ResidentUdpPinnedRoute::ResidentDns => return,
        };
        if let Some(sender) = self.senders.get(shard) {
            let _ = sender.try_send(message);
        }
    }

    pub(in super::super) fn try_dispatch_proxy(
        &self,
        key: Arc<UdpSessionKey>,
        upstream: Arc<UdpSessionUpstream>,
        mut managed: ManagedUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
    ) {
        managed.work = Some(ResidentUdpWorkGuard::new(
            Arc::clone(&self.metrics),
            ResidentUdpWorkStage::Dispatch,
        ));
        let shard_index = stable_udp_shard_index(&key, self.senders.len());
        let packet = ResidentUdpShardPacket::Proxy(ResidentUdpProxyShardPacket {
            key,
            upstream,
            managed,
            route,
            sniffed_domain,
        });
        self.try_dispatch(shard_index, packet);
    }

    pub(in super::super) fn try_dispatch_direct(
        &self,
        key: UdpDirectSessionKey,
        mut managed: ManagedDirectUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
    ) {
        managed.work = Some(ResidentUdpWorkGuard::new(
            Arc::clone(&self.metrics),
            ResidentUdpWorkStage::Dispatch,
        ));
        let shard_index = stable_udp_shard_index(&key, self.senders.len());
        let packet = ResidentUdpShardPacket::Direct(ResidentUdpDirectShardPacket {
            key,
            managed,
            route,
            sniffed_domain,
        });
        self.try_dispatch(shard_index, packet);
    }

    fn try_dispatch(&self, shard_index: usize, packet: ResidentUdpShardPacket) {
        if self.closing.load(Ordering::Acquire) {
            self.record_dispatch_rejected(packet, "resident UDP sessions are closing");
            return;
        }
        let Some(sender) = self.senders.get(shard_index) else {
            self.record_dispatch_rejected(packet, "resident UDP session actor is missing");
            return;
        };
        match sender.try_send(packet) {
            Ok(()) => self.metrics.udp_session_dispatch_queued(),
            Err(mpsc::error::TrySendError::Full(packet)) => {
                self.metrics.udp_session_dispatch_queue_full();
                self.record_dispatch_rejected(packet, UDP_ROUTE_REASON_DISPATCH_QUEUE_FULL);
            }
            Err(mpsc::error::TrySendError::Closed(packet)) => {
                self.record_dispatch_rejected(packet, "resident UDP session actor stopped");
            }
        }
    }

    fn record_dispatch_rejected(&self, packet: ResidentUdpShardPacket, reason: &str) {
        match packet {
            ResidentUdpShardPacket::RetireProxy(_) | ResidentUdpShardPacket::RetireDirect(_) => {}
            ResidentUdpShardPacket::Proxy(packet) => append_event_with_metadata(
                &self.event_file,
                &self.event_lock,
                ResidentEventMetadata::new(ResidentEventKind::UdpRouteChosen),
                || {
                    udp_route_chosen_event(
                        packet.key.peer(),
                        packet.key.original_destination(),
                        &packet.route,
                        Some(&packet.upstream.proxy),
                        Some(&packet.key),
                        packet.sniffed_domain.as_deref().unwrap_or_default(),
                        packet.managed.dscp,
                        false,
                        reason,
                    )
                },
            ),
            ResidentUdpShardPacket::Direct(packet) => append_event_with_metadata(
                &self.event_file,
                &self.event_lock,
                ResidentEventMetadata::new(ResidentEventKind::UdpRouteChosen),
                || {
                    udp_direct_route_chosen_event(
                        packet.key.peer(),
                        packet.key.original_destination(),
                        &packet.route,
                        &packet.key,
                        packet.sniffed_domain.as_deref().unwrap_or_default(),
                        packet.managed.dscp,
                        false,
                        reason,
                    )
                },
            ),
        }
    }
}
