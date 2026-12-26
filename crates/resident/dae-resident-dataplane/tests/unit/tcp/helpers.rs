use super::*;

pub(super) fn resident_tcp_router_for_test(
    proxies: BTreeMap<u8, ResidentProxyGroupPlan>,
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
    sniffing_timeout: Duration,
    so_mark_from_dae: u32,
    mptcp: bool,
) -> Result<ResidentTcpRouter, String> {
    resident_tcp_router_for_test_shared(
        share_resident_proxy_groups(proxies),
        routing_matcher,
        dial_mode,
        sniffing_timeout,
        so_mark_from_dae,
        mptcp,
    )
}

pub(super) fn resident_tcp_router_for_test_shared(
    proxies: SharedResidentProxyGroupMap,
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
    sniffing_timeout: Duration,
    so_mark_from_dae: u32,
    mptcp: bool,
) -> Result<ResidentTcpRouter, String> {
    ResidentTcpRouter::new_for_test(
        super::super::plan::ResidentTcpProxyGroupSelector::shared(proxies),
        ResidentTcpDnsResolverPort::shared(ResidentDnsResolver::new(Arc::new(
            dae_resident_dns::ResidentDnsPlan::asis(so_mark_from_dae),
        ))),
        routing_matcher,
        dial_mode,
        sniffing_timeout,
        so_mark_from_dae,
        mptcp,
    )
}
