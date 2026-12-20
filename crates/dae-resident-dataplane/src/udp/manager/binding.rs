use super::*;

pub(super) fn bind_manager_packet(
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

pub(super) fn dispatch_sniffed_packets(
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
            )
            .with_socket_mark(selection.proxy.effective_socket_mark());
            let availability = (!selection.force_proxy_packet).then(|| {
                let network = if selection.selected_network_type.is_data_udp() {
                    selection.selected_network_type
                } else {
                    resident_data_udp_network_type(first_original_dst)
                };
                (network, selection.data_udp_availability)
            });
            ResidentUdpPinnedRoute::Proxy {
                session_key: Arc::new(session_key),
                upstream: Arc::new(UdpSessionUpstream {
                    proxy: selection.proxy,
                    force_proxy_packet: selection.force_proxy_packet,
                    availability,
                }),
                route: selection.route,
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
