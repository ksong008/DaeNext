use super::*;

impl ResidentTcpRouter {
    pub async fn select_from_routing_result(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        sniffed_domain: &str,
        initial: BpfRoutingResult,
    ) -> Result<TcpSelection, String> {
        self.select_from_routing_result_with_domain_real(
            peer,
            original_dst,
            sniffed_domain,
            initial,
            false,
        )
        .await
    }
}
