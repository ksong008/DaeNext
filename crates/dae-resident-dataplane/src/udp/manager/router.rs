use std::net::SocketAddr;
use std::os::fd::OwnedFd;

use dae_core_types::OutboundIndex;
use dae_datapath::{
    OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT, TcpDialMode,
    outbound_is_reserved,
};
use dae_dns::DNS_DEFAULT_PORT;
use dae_ebpf_support::{BpfRoutingResult, RuntimeMapLookupHandle, open_map_fd};
use dae_outbound_core::NetworkType;
use dae_routing::userspace::MatchOutcome;
use dae_routing::{Query, RoutingMatcher};

use super::super::super::plan::{
    ResidentProxySelection, effective_so_mark_from_dae, resident_data_udp_network_type,
    resident_udp_check_network_type,
};
use super::*;

const BPF_L4_UDP: u8 = 17;

fn udp_routing_query(
    peer: SocketAddr,
    original_dst: SocketAddr,
    initial: BpfRoutingResult,
    sniffed_domain: &str,
) -> Query {
    Query::udp(original_dst.ip(), original_dst.port(), sniffed_domain).with_flow(
        peer,
        &initial.pname,
        initial.dscp,
        initial.mac,
    )
}

pub(super) struct ResidentUdpRouter {
    proxy_groups: SharedResidentProxyGroupMap,
    default_outbound: u8,
    routing_tuple_map_id: u32,
    routing_tuple_map_fd: Option<RuntimeMapLookupHandle>,
    #[cfg(test)]
    pub(super) test_routing_result: Option<BpfRoutingResult>,
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
    so_mark_from_dae: u32,
    resuscitator: Option<Arc<dyn ResidentHealthResuscitation>>,
}

impl ResidentUdpRouter {
    pub(super) fn new(
        proxy_groups: SharedResidentProxyGroupMap,
        default_outbound: u8,
        routing_tuple_map_id: Option<u32>,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        so_mark_from_dae: u32,
        resuscitator: Arc<dyn ResidentHealthResuscitation>,
    ) -> Result<Self, String> {
        let routing_tuple_map_id = routing_tuple_map_id.ok_or_else(|| {
            "resident UDP router needs routing_tuples_map id for compatible per-packet outbound selection"
                .to_owned()
        })?;
        let routing_tuple_map_fd = open_map_fd(routing_tuple_map_id).map_err(|err| {
            format!("open routing_tuples_map id {routing_tuple_map_id} for resident UDP: {err}")
        })?;
        Self::from_validated_parts(
            proxy_groups,
            default_outbound,
            routing_tuple_map_id,
            Some(routing_tuple_map_fd),
            routing_matcher,
            dial_mode,
            so_mark_from_dae,
            Some(resuscitator),
        )
    }

    #[cfg(test)]
    pub(super) fn from_parts(
        proxy_groups: SharedResidentProxyGroupMap,
        default_outbound: u8,
        routing_tuple_map_id: u32,
        routing_tuple_map_fd: Option<OwnedFd>,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        so_mark_from_dae: u32,
    ) -> Result<Self, String> {
        Self::from_validated_parts(
            proxy_groups,
            default_outbound,
            routing_tuple_map_id,
            routing_tuple_map_fd,
            routing_matcher,
            dial_mode,
            so_mark_from_dae,
            None,
        )
    }

    fn from_validated_parts(
        proxy_groups: SharedResidentProxyGroupMap,
        default_outbound: u8,
        routing_tuple_map_id: u32,
        routing_tuple_map_fd: Option<OwnedFd>,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        so_mark_from_dae: u32,
        resuscitator: Option<Arc<dyn ResidentHealthResuscitation>>,
    ) -> Result<Self, String> {
        if proxy_groups.is_empty() {
            return Err("resident UDP router needs at least one proxy outbound".to_owned());
        }
        if !proxy_groups.contains_key(&default_outbound) {
            return Err(format!(
                "resident UDP default outbound {} has no Rust proxy plan",
                OutboundIndex(default_outbound)
            ));
        }
        Ok(Self {
            proxy_groups,
            default_outbound,
            routing_tuple_map_id,
            routing_tuple_map_fd: routing_tuple_map_fd.map(RuntimeMapLookupHandle::new),
            #[cfg(test)]
            test_routing_result: None,
            routing_matcher,
            dial_mode,
            so_mark_from_dae: effective_so_mark_from_dae(so_mark_from_dae),
            resuscitator,
        })
    }

    pub(super) const fn routing_tuple_map_id(&self) -> u32 {
        self.routing_tuple_map_id
    }

    pub(super) const fn default_outbound(&self) -> u8 {
        self.default_outbound
    }

    pub(super) fn default_proxy_group(&self) -> &ResidentProxyGroupPlan {
        self.proxy_groups
            .get(&self.default_outbound)
            .expect("default outbound was validated")
    }

    #[cfg(test)]
    pub(super) fn select_from_routing_result(
        &self,
        original_dst: SocketAddr,
        initial: BpfRoutingResult,
    ) -> Result<ResidentUdpSelection, String> {
        self.select_from_routing_result_with_domain(
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            original_dst,
            initial,
            "",
        )
    }

    pub(super) fn select_from_routing_result_with_domain(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        initial: BpfRoutingResult,
        sniffed_domain: &str,
    ) -> Result<ResidentUdpSelection, String> {
        let force_proxy_packet = original_dst.port() == DNS_DEFAULT_PORT && initial.must > 0;
        if original_dst.port() == DNS_DEFAULT_PORT && !force_proxy_packet {
            return Ok(ResidentUdpSelection::ResidentDns);
        }
        let userspace_route_executed =
            self.should_userspace_reroute(initial.outbound, sniffed_domain);
        let outcome = self
            .routing_matcher
            .resolve_flow(
                initial.outbound,
                initial.mark,
                self.so_mark_from_dae,
                userspace_route_executed
                    .then(|| udp_routing_query(peer, original_dst, initial, sniffed_domain)),
            )
            .map_err(|err| format!("resident UDP userspace reroute: {err}"))?;
        let final_mark = outcome.mark;
        let final_outbound = outcome.outbound.value();
        let route = ResidentUdpRouteSelection {
            initial_outbound: initial.outbound,
            final_outbound,
            final_mark,
            userspace_route_executed,
            userspace_route_must: outcome.must,
        };
        match final_outbound {
            OUTBOUND_BLOCK => Ok(ResidentUdpSelection::Block(route)),
            OUTBOUND_DIRECT => Ok(ResidentUdpSelection::Direct(ResidentUdpDirectSelection {
                route,
            })),
            OUTBOUND_CONTROL_PLANE_ROUTING => Err(
                "resident UDP selected control-plane routing but no UDP domain/SNI was available for userspace reroute; DNS domain_routing_map or QUIC sniffing must resolve this before userspace"
                    .to_owned(),
            ),
            outbound => self
                .select_proxy_from_group(outbound, final_mark, original_dst, force_proxy_packet)
                .map(|(selection, data_udp_availability)| {
                    let route = ResidentUdpRouteSelection {
                        final_mark: selection.proxy.effective_socket_mark(),
                        ..route
                    };
                    ResidentUdpSelection::Proxy(ResidentUdpProxySelection {
                        proxy: selection.proxy,
                        selected_network_type: selection.network_type,
                        force_proxy_packet,
                        route,
                        data_udp_availability,
                    })
                }),
        }
    }

    pub(super) fn needs_sniffed_domain_for_reroute(
        &self,
        original_dst: SocketAddr,
        initial: BpfRoutingResult,
    ) -> bool {
        original_dst.port() != DNS_DEFAULT_PORT
            && (initial.outbound == OUTBOUND_CONTROL_PLANE_ROUTING
                || (self.dial_mode == TcpDialMode::DomainPlusPlus
                    && !outbound_is_reserved(initial.outbound)))
    }

    fn should_userspace_reroute(&self, outbound: u8, sniffed_domain: &str) -> bool {
        !sniffed_domain.is_empty()
            && (outbound == OUTBOUND_CONTROL_PLANE_ROUTING
                || (self.dial_mode == TcpDialMode::DomainPlusPlus
                    && !outbound_is_reserved(outbound)))
    }

    pub(super) fn requires_sni_for_incomplete_initial(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        initial: BpfRoutingResult,
    ) -> bool {
        initial.outbound == OUTBOUND_CONTROL_PLANE_ROUTING
            || !self.routing_matcher.preserves_route_with_unknown_domain(
                &udp_routing_query(peer, original_dst, initial, ""),
                MatchOutcome {
                    outbound: OutboundIndex(initial.outbound),
                    mark: initial.mark,
                    must: initial.must > 0,
                },
            )
    }

    fn select_proxy_from_group(
        &self,
        outbound: u8,
        mark: u32,
        original_dst: SocketAddr,
        force_proxy_packet: bool,
    ) -> Result<(ResidentProxySelection, ResidentDataUdpAvailabilityHandle), String> {
        let Some(proxy_group) = self.proxy_groups.get(&outbound) else {
            return Err(format!(
                "resident UDP selected outbound {} but no Rust proxy plan is available; unsupported protocol must stay fail-closed until implemented",
                OutboundIndex(outbound)
            ));
        };
        let network_type = if force_proxy_packet {
            resident_udp_check_network_type(original_dst)
        } else {
            resident_data_udp_network_type(original_dst)
        };
        let selection =
            match proxy_group.select_proxy_for_udp_runtime_candidate_detail(network_type, true) {
                Ok(selection) => selection,
                Err(err) => {
                    if network_type.is_data_udp()
                        && err.no_alive
                        && let Some(resuscitator) = self.resuscitator.as_ref()
                    {
                        resuscitator.trigger(outbound, network_type.into());
                    }
                    return Err(err.message);
                }
            };
        let ResidentProxySelection {
            proxy,
            network_type,
            latency_ms,
        } = selection;
        let data_udp_availability = proxy_group.data_udp_availability_handle(&proxy.node_tag)?;
        Ok((
            ResidentProxySelection {
                proxy: proxy.with_route_socket_mark(mark),
                network_type,
                latency_ms,
            },
            data_udp_availability,
        ))
    }

    pub(super) fn lookup_routing_result(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
    ) -> Result<BpfRoutingResult, String> {
        #[cfg(test)]
        if let Some(initial) = self.test_routing_result {
            return Ok(initial);
        }
        let Some(fd) = self.routing_tuple_map_fd.as_ref() else {
            return Err("resident UDP router has no routing_tuples_map fd".to_owned());
        };
        fd.lookup_routing_result(peer, original_dst, BPF_L4_UDP)
            .map_err(|err| {
                format!(
                    "lookup routing_tuples_map id {} for {} -> {} udp: {err}",
                    self.routing_tuple_map_id, peer, original_dst
                )
            })
    }
}

pub(super) struct ResidentUdpProxySelection {
    pub(super) proxy: ResidentProxyBinding,
    pub(super) selected_network_type: NetworkType,
    pub(super) force_proxy_packet: bool,
    pub(super) route: ResidentUdpRouteSelection,
    pub(super) data_udp_availability: ResidentDataUdpAvailabilityHandle,
}

pub(super) struct ResidentUdpDirectSelection {
    pub(super) route: ResidentUdpRouteSelection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ResidentUdpRouteSelection {
    pub(super) initial_outbound: u8,
    pub(super) final_outbound: u8,
    pub(super) final_mark: u32,
    pub(super) userspace_route_executed: bool,
    pub(super) userspace_route_must: bool,
}

pub(super) enum ResidentUdpSelection {
    ResidentDns,
    Proxy(ResidentUdpProxySelection),
    Direct(ResidentUdpDirectSelection),
    Block(ResidentUdpRouteSelection),
}
