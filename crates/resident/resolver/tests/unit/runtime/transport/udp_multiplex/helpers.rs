use super::*;

pub async fn open_udp_multiplex_handle(
    target: SocketAddr,
    mark: u32,
) -> Result<ResidentDnsUdpMultiplexHandle, String> {
    let runtime = ResidentDnsUdpRuntimeConfig::standalone();
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    open_udp_multiplex_handle_with_config(target, mark, &runtime, metrics).await
}

pub(super) async fn open_udp_multiplex_handle_with_config(
    target: SocketAddr,
    mark: u32,
    runtime: &ResidentDnsUdpRuntimeConfig,
    metrics: Arc<ResidentDataplaneMetrics>,
) -> Result<ResidentDnsUdpMultiplexHandle, String> {
    let socket = open_connected_dns_udp_socket(target, mark, runtime.socket_buffer_bytes).await?;
    let opened = start_udp_multiplex_actor(target, socket, runtime, metrics);
    Ok(opened.handle)
}

impl ResidentDnsUdpMultiplexHandle {
    pub async fn exchange(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut failures = Vec::new();
        for attempt in 0..self.attempts {
            if attempt > 0 {
                self.metrics.dns_udp_retry();
            }
            match self.exchange_once(payload).await {
                Ok(response) => return Ok(response),
                Err(err) => failures.push(err),
            }
        }
        Err(format!(
            "receive DNS UDP response timeout after {} attempts: {}",
            self.attempts,
            failures.join("; ")
        ))
    }
}
