use super::*;

impl UdpSessionExecutor {
    pub fn new(proxy: &ResidentProxyPlan, original_dst: SocketAddr) -> Self {
        if original_dst.port() == RESIDENT_DNS_DEFAULT_PORT {
            return Self::Dns;
        }
        Self::new_proxy_packet(proxy)
    }

    pub fn new_proxy_packet(proxy: &ResidentProxyPlan) -> Self {
        let mut proxy = proxy.clone();
        proxy.materialize_execution();
        Self::new_proxy_packet_with_optional_transport_owner(
            match ResidentProxyBinding::configuration(Arc::new(proxy)) {
                Ok(binding) => binding,
                Err(_) => return Self::Dns,
            },
            None,
            None,
            None,
            None,
        )
    }
}
