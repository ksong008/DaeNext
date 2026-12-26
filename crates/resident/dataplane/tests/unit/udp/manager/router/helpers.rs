use super::*;

impl ResidentUdpRouter {
    pub(in super::super) fn from_parts(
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

    pub(in super::super) fn select_from_routing_result(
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
}
