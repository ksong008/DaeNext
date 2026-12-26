use super::*;

impl ResidentDnsUdpActorExecutor {
    pub async fn open_handle(
        &self,
        target: std::net::SocketAddr,
        mark: u32,
    ) -> Result<ResidentDnsUdpMultiplexHandle, String> {
        self.open_handle_with_config(target, mark, self.runtime_config.clone())
            .await
    }

    pub fn for_test_worker_count(worker_count: usize) -> Self {
        let mut runtime_config = ResidentDnsUdpRuntimeConfig::standalone();
        runtime_config.direct_shards = worker_count.max(1);
        runtime_config.actor_worker_threads = worker_count.max(1);
        Self::new(
            runtime_config,
            Arc::new(ResidentDataplaneMetrics::default()),
        )
    }

    pub async fn pool_worker_count(&self) -> Option<usize> {
        self.pool
            .lock()
            .await
            .as_ref()
            .and_then(|pool| pool.worker_count())
    }

    pub async fn pool_identity(&self) -> Option<usize> {
        self.pool
            .lock()
            .await
            .as_ref()
            .map(|pool| Arc::as_ptr(pool) as usize)
    }
}
