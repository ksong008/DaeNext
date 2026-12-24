use super::*;

impl ResidentDnsForwarderCache {
    pub fn quic_forwarder(
        &self,
        upstream: &ResidentDnsUpstream,
        mark: u32,
    ) -> Result<Arc<AsyncMutex<ResidentDnsQuicForwarder>>, String> {
        let key = ResidentDnsForwarderKey {
            scheme: upstream.scheme,
            authority: upstream.target.authority.clone(),
            path: upstream.path.clone(),
            mark,
            target: None,
            selection: ResidentDnsForwarderSelectionKey::Unrouted,
            transport: ResidentDnsForwarderTransport::Quic,
        };
        self.get_or_insert_forwarder_lazy(
            key,
            "QUIC",
            || {
                Ok(Arc::new(AsyncMutex::new(ResidentDnsQuicForwarder {
                    owner_observation: ResidentDnsTransportOwnerObservation::new(
                        Arc::clone(&self.metrics),
                        std::mem::size_of::<ResidentDnsQuicForwarder>(),
                    ),
                    task_executor: Arc::clone(&self.udp_executor),
                    upstream: upstream.clone(),
                    generation: self.udp_runtime.generation,
                    mark,
                    fixed_remote: None,
                    quic_endpoint_transport: Arc::clone(&self.quic_endpoint_transport),
                    endpoint: None,
                    connection: None,
                    consecutive_timeouts: 0,
                    session_cache: dae_outbound_quic::boring_quic::new_boring_quic_session_cache(),
                    permits: Arc::new(Semaphore::new(DNS_MULTIPLEX_MAX_CONCURRENT_STREAMS)),
                    open_lock: Arc::new(AsyncMutex::new(())),
                    closing: false,
                })))
            },
            |kind| match kind {
                ResidentDnsForwarderEntryKind::Quic(forwarder) => Some(Arc::clone(forwarder)),
                _ => None,
            },
            ResidentDnsForwarderEntryKind::Quic,
        )
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.entries.len())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn health_len(&self) -> usize {
        self.health_state
            .lock()
            .map(|state| state.entries.len())
            .unwrap_or_default()
    }
}
