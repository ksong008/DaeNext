use super::*;

impl ResidentTcpRouter {
    pub fn new_for_test(
        proxies: SharedResidentTcpProxySelector,
        dns: SharedResidentTcpDnsResolver,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        sniffing_timeout: Duration,
        so_mark_from_dae: u32,
        mptcp: bool,
    ) -> Result<Self, String> {
        let routing_tuple_map_fd: OwnedFd = std::fs::File::open("/dev/null")
            .map_err(|err| format!("open /dev/null for resident TCP router test fd: {err}"))?
            .into();
        Self::from_open_routing_tuple_map(
            proxies,
            1,
            routing_tuple_map_fd,
            routing_matcher,
            dns,
            dial_mode,
            sniffing_timeout,
            so_mark_from_dae,
            mptcp,
            None,
            None,
            None,
            None,
            None,
        )
    }
}
