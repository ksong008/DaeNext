use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ResidentUdpRetainedResources {
    pub(super) has_pin: bool,
    pub(super) router: bool,
    pub(super) dns_runtime: bool,
}

#[derive(Clone)]
pub(super) enum ResidentUdpPinnedRoute {
    ResidentDns,
    Proxy {
        session_key: Arc<UdpSessionKey>,
        upstream: Arc<UdpSessionUpstream>,
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
        dscp: u8,
    },
    Direct {
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
        dscp: u8,
    },
    Block {
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
        dscp: u8,
    },
}

impl ResidentUdpPinnedRoute {
    fn uses_dns_fast_path(&self) -> bool {
        matches!(self, Self::ResidentDns)
    }

    pub(super) fn follows_active_generation(&self) -> bool {
        matches!(self, Self::ResidentDns)
    }

    pub(super) fn idle_timeout(
        &self,
        session_idle_timeout: Duration,
        proxy_session_idle_timeout: Duration,
    ) -> Duration {
        match self {
            Self::ResidentDns => RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT,
            Self::Proxy { .. } => proxy_session_idle_timeout,
            Self::Direct { .. } | Self::Block { .. } => session_idle_timeout,
        }
    }

    pub(super) fn dispatch(
        &self,
        packet: UdpOriginalDstPacket,
        event_file: &Path,
        event_lock: &Arc<Mutex<()>>,
        dns_fast_path: Option<&ResidentDnsFastPathHandle>,
        session_shards: &mut LocalSessions,
        forced_dns_session_lanes: usize,
    ) {
        let Some(original_dst) = packet.original_dst else {
            append_event_with_metadata(
                event_file,
                event_lock,
                ResidentEventMetadata::new(ResidentEventKind::UdpPacketSkipped),
                || json!({"event": "udp_packet_skipped", "reason": "missing original destination", "peer": resident_socket_addr_display(packet.peer)}),
            );
            return;
        };
        match self {
            Self::ResidentDns => {
                if let Some(dns_fast_path) = dns_fast_path {
                    dns_fast_path.try_dispatch(packet, original_dst);
                } else {
                    append_udp_route_selection_failed(
                        event_file,
                        event_lock,
                        packet.peer,
                        original_dst,
                        None,
                        "pinned resident DNS runtime is unavailable".to_owned(),
                    );
                }
            }
            Self::Proxy {
                session_key,
                upstream,
                route,
                sniffed_domain,
                dscp,
            } => {
                // A pinned decision belongs to exactly one original tuple. DNS
                // is the exception to a single lane, never to the tuple.
                if session_key.peer() != packet.peer
                    || session_key.original_destination() != original_dst
                {
                    append_udp_route_selection_failed(
                        event_file,
                        event_lock,
                        packet.peer,
                        original_dst,
                        Some(*dscp),
                        "UDP route tuple changed".to_owned(),
                    );
                    return;
                }
                let lane_key;
                let key = if upstream.force_proxy_packet
                    && resident_udp_dns_fast_path_applies(original_dst)
                {
                    let lane = dns_request_dispatch_lane(&packet.payload, forced_dns_session_lanes);
                    lane_key = Arc::new(session_key.with_dispatch_lane_for_session(lane));
                    &lane_key
                } else {
                    session_key
                };
                let managed = ManagedUdpPacket {
                    work: None,
                    payload: packet.payload,
                    dscp: *dscp,
                };
                session_shards.try_dispatch_proxy(
                    key,
                    upstream,
                    managed,
                    *route,
                    sniffed_domain.as_deref().unwrap_or_default(),
                );
            }
            Self::Direct {
                route,
                sniffed_domain,
                dscp,
            } => {
                let key = UdpDirectSessionKey::new(packet.peer, original_dst, route.final_mark);
                let managed = ManagedDirectUdpPacket {
                    work: None,
                    payload: packet.payload,
                    dscp: *dscp,
                };
                session_shards.try_dispatch_direct(
                    key,
                    managed,
                    *route,
                    sniffed_domain.as_deref().unwrap_or_default(),
                );
            }
            Self::Block {
                route,
                sniffed_domain,
                dscp,
            } => {
                let sniffed_domain = sniffed_domain.as_deref().unwrap_or_default();
                append_event_with_metadata(
                    event_file,
                    event_lock,
                    ResidentEventMetadata::new(ResidentEventKind::UdpRouteChosen),
                    || {
                        udp_route_chosen_event(
                            packet.peer,
                            original_dst,
                            route,
                            None,
                            None,
                            sniffed_domain,
                            *dscp,
                            false,
                            UDP_ROUTE_REASON_BLOCK,
                        )
                    },
                );
                append_event_with_metadata(
                    event_file,
                    event_lock,
                    ResidentEventMetadata::new(ResidentEventKind::UdpPacketDropped)
                        .with_context(::lifecycle::events::EventContext::PolicyBlock),
                    || {
                        json!({
                            "event": "udp_packet_dropped",
                            "reason": "resident UDP selected block outbound",
                            "peer": resident_socket_addr_display(packet.peer),
                            "original_dst": resident_socket_addr_display(original_dst),
                            "initial_outbound": route.initial_outbound,
                            "final_outbound": route.final_outbound,
                            "network": resident_udp_network_name(original_dst),
                            "dscp": dscp,
                        })
                    },
                );
            }
        }
    }
}

impl ResidentUdpRetainedResources {
    pub(super) fn include(&mut self, pin: &UdpGenerationPin) {
        self.has_pin = true;
        if let Some(route) = pin.route.as_ref().filter(|_| !pin.recheck_quic) {
            self.dns_runtime |= route.uses_dns_fast_path();
        } else {
            self.router = true;
            self.dns_runtime = true;
        }
    }
}
