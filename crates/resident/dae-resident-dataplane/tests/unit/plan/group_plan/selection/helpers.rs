use super::*;

impl ResidentProxyGroupPlan {
    pub(crate) fn select_proxy_for_tcp(&self) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_tcp_network(NetworkType::TCP4)
    }

    pub(crate) fn select_proxy_for_tcp_runtime(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_tcp_runtime_detail(network_type, strict_ip_version)
            .map(ResidentProxyBinding::into_shared_plan)
            .map_err(|err| err.message)
    }

    pub(crate) fn select_proxy_for_udp(&self) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_udp_network(NetworkType::DNS_UDP4)
    }

    pub(crate) fn select_proxy_for_udp_network(
        &self,
        network_type: NetworkType,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_candidate(network_type, false)
            .map(|candidate| Arc::clone(candidate.binding.shared_plan()))
    }

    pub(crate) fn select_proxy_for_udp_runtime(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_udp_runtime_candidate(network_type, strict_ip_version)
            .map(|selection| selection.proxy.into_shared_plan())
    }

    pub(crate) fn select_proxy_for_udp_runtime_candidate(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentProxySelection, String> {
        self.select_proxy_for_udp_runtime_candidate_detail(network_type, strict_ip_version)
            .map_err(|err| err.message)
    }

    pub(crate) fn select_proxy_for_dns_upstream(
        &self,
        network_type: NetworkType,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_dns_upstream_candidate(network_type)
            .map(|selection| selection.proxy.into_shared_plan())
    }

    pub(crate) fn select_proxy_for_dns_upstream_candidate(
        &self,
        network_type: NetworkType,
    ) -> Result<ResidentProxySelection, String> {
        self.select_proxy_for_dns_upstream_candidate_detail(network_type)
            .map_err(|err| err.message)
    }
}
