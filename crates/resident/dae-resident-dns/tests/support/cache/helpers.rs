use super::*;

impl ResidentDnsRuntimeCache {
    pub fn with_cache_entry_limit(cache_entry_limit: usize) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self {
            failures: Default::default(),
            publications: Default::default(),
            shards: Self::new_shards(cache_entry_limit.max(1)),
            shard_hasher: RandomState::new(),
            next_sweep: AtomicI64::new(0),
            maintenance_running: AtomicBool::new(false),
            deadline_changed: tokio::sync::Notify::new(),
            flight_followers_joined: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            activity: Default::default(),
            upstream_exchanges: AtomicU64::new(0),
            stale_retention: 0,
            inflight: Default::default(),
            registered_flights: AtomicUsize::new(0),
            cache_entry_limit: cache_entry_limit.max(1),
            flight_entry_limit: resources.flight_entry_limit(),
            flight_follower_limit: resources.flight_followers_per_entry(),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                resources.flight_retained_bytes(),
            )),
        }
    }

    pub fn with_flight_entry_limit(flight_entry_limit: usize) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self::with_flight_limits(
            flight_entry_limit,
            resources.flight_followers_per_entry(),
            resources.flight_retained_bytes(),
        )
    }

    pub fn with_flight_limits(
        flight_entry_limit: usize,
        flight_follower_limit: usize,
        flight_retained_bytes: usize,
    ) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self {
            failures: Default::default(),
            publications: Default::default(),
            shards: Self::new_shards(resources.dns_cache_entry_limit()),
            shard_hasher: RandomState::new(),
            next_sweep: AtomicI64::new(0),
            maintenance_running: AtomicBool::new(false),
            deadline_changed: tokio::sync::Notify::new(),
            flight_followers_joined: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            activity: Default::default(),
            upstream_exchanges: AtomicU64::new(0),
            stale_retention: 0,
            inflight: Default::default(),
            registered_flights: AtomicUsize::new(0),
            cache_entry_limit: resources.dns_cache_entry_limit(),
            flight_entry_limit: flight_entry_limit.max(1),
            flight_follower_limit: flight_follower_limit.max(1),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                flight_retained_bytes,
            )),
        }
    }

    pub fn flight_follower_count(&self) -> usize {
        self.inflight
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .values()
                    .map(|state| state.followers.load(Ordering::Acquire))
                    .sum::<usize>()
            })
            .sum()
    }

    pub fn inflight_len(&self) -> usize {
        self.registered_flights.load(Ordering::Relaxed)
    }

    pub fn flight_retained_bytes(&self) -> usize {
        self.flight_retained_budget.current.load(Ordering::Acquire)
    }

    pub fn entry_len(&self) -> usize {
        self.shards
            .iter()
            .map(lock_cache_shard)
            .map(|state| state.entries.len())
            .sum()
    }

    pub fn deadline_len(&self) -> usize {
        self.shards
            .iter()
            .map(lock_cache_shard)
            .map(|state| state.deadlines.len())
            .sum()
    }

    pub fn stats(&self) -> dae_dns::DnsCacheStats {
        let mut stats = DnsCacheStats::default();
        for state in self.shards.iter().map(lock_cache_shard) {
            stats.hit_total += state.stats.hit_total;
            stats.expired_removal_total += state.stats.expired_removal_total;
            stats.remove_callback_total += state.stats.remove_callback_total;
        }
        stats
    }
}
