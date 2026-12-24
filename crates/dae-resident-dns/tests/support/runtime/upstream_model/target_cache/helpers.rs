use super::*;

pub(super) const DNS_UPSTREAM_REFRESH_TEST_INTERVAL: Duration = Duration::from_secs(60);

impl Default for ResidentDnsResolvedTargetCache {
    fn default() -> Self {
        Self::new(DNS_UPSTREAM_REFRESH_TEST_INTERVAL)
    }
}

impl ResidentDnsResolvedTargetSnapshot {
    pub fn stale_literal(addr: SocketAddr) -> Self {
        Self {
            addrs: Arc::from([addr]),
            epoch: 1,
            stale: true,
        }
    }

    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

impl ResidentDnsResolvedTargetCache {
    pub async fn refresh_after_stale_failure<F, Fut>(
        &self,
        snapshot: &ResidentDnsResolvedTargetSnapshot,
        resolver: F,
    ) -> Result<(), String>
    where
        F: FnOnce(Duration) -> Fut,
        Fut: std::future::Future<Output = Result<ResolvedHostAddrs, String>>,
    {
        let deadline = time::Instant::now() + self.refresh_interval;
        self.refresh_after_stale_failure_and_resolve(snapshot, deadline, resolver)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub async fn seed(&self, addrs: Vec<SocketAddr>, valid_for: Duration) {
        let epoch = self.next_epoch.fetch_add(1, Ordering::AcqRel);
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(ResidentDnsResolvedTargetEntry {
                addrs: Arc::from(addrs),
                refresh_at: time::Instant::now() + valid_for,
                epoch,
                invalidated: false,
                invalidated_refresh_attempted: false,
            });
    }

    pub fn seeded(addrs: Vec<SocketAddr>, valid_for: Duration) -> Self {
        Self {
            health: Default::default(),
            state: RwLock::new(Some(ResidentDnsResolvedTargetEntry {
                addrs: Arc::from(addrs),
                refresh_at: time::Instant::now() + valid_for,
                epoch: 1,
                invalidated: false,
                invalidated_refresh_attempted: false,
            })),
            initial_refresh: AsyncMutex::new(()),
            refresh_handle: OnceLock::new(),
            refreshing: AtomicBool::new(false),
            refresh_changed: Notify::new(),
            next_epoch: AtomicU64::new(2),
            refresh_interval: DNS_UPSTREAM_REFRESH_TEST_INTERVAL,
        }
    }

    pub fn cached_addrs_for_test(&self) -> Option<Arc<[SocketAddr]>> {
        self.cached_entry().map(|entry| entry.addrs)
    }
}
