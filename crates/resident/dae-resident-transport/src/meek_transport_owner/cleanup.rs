use super::*;

// The registry lock serializes root pins and final removal. Pool slots pin
// the entry through build, use, recycle and idle destruction. Pruning does
// not acquire an idle or state lock.
pub(super) fn prune_empty_meek_keys(pools: &mut HashMap<MeekTransportKey, Arc<MeekTransportPool>>) {
    pools.retain(|_, pool| !pool.usage.is_quiescent());
}

pub(super) fn prune_expired_meek_idle(owner: &Arc<MeekTransportGenerationOwner>) {
    let pools = cleanup_lock(&owner.pools)
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let now = Instant::now();
    for pool in pools {
        prune_pool_expired_idle(owner, &pool, now);
    }
    prune_empty_meek_keys(&mut cleanup_lock(&owner.pools));
}

pub(super) fn prune_pool_expired_idle(
    owner: &Arc<MeekTransportGenerationOwner>,
    pool: &Arc<MeekTransportPool>,
    now: Instant,
) {
    let mut expired = Vec::new();
    {
        let mut idle = cleanup_lock(&pool.idle);
        while idle.front().is_some_and(|entry| {
            pool.idle.is_poisoned()
                || now.saturating_duration_since(entry.idle_since)
                    >= owner.resources.idle_connection_timeout()
        }) {
            if let Some(entry) = idle.pop_front() {
                expired.push(entry.physical);
            }
        }
    }
    if expired.is_empty() {
        return;
    }
    owner
        .metrics
        .idle_physical
        .fetch_sub(expired.len(), Ordering::Relaxed);
    owner
        .metrics
        .cumulative_idle_expirations
        .fetch_add(expired.len() as u64, Ordering::Relaxed);
    drop(expired);
}

pub(super) async fn cleanup_meek_transport_owner(owner: &Arc<MeekTransportGenerationOwner>) {
    owner.closing.store(true, Ordering::Release);
    owner.changed.notify_waiters();
    let pools = cleanup_lock(&owner.pools)
        .drain()
        .map(|(_, pool)| pool)
        .collect::<Vec<_>>();
    let cleanup = async {
        let build_aborts = cleanup_lock(&owner.builds)
            .drain()
            .map(|(_, abort)| abort)
            .collect::<Vec<_>>();
        for abort in build_aborts {
            abort.abort();
        }
        for pool in pools {
            let idle = cleanup_lock(&pool.idle).drain(..).collect::<Vec<_>>();
            owner
                .metrics
                .idle_physical
                .fetch_sub(idle.len(), Ordering::Relaxed);
            drop(idle);
        }
        owner.changed.notify_waiters();
        while owner.metrics.active_physical.load(Ordering::Relaxed) != 0
            || owner.metrics.active_leases.load(Ordering::Relaxed) != 0
            || owner.metrics.active_builds.load(Ordering::Relaxed) != 0
            || owner.metrics.reserved_physical.load(Ordering::Relaxed) != 0
        {
            tokio::task::yield_now().await;
        }
    };
    if time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, cleanup)
        .await
        .is_err()
    {
        owner
            .metrics
            .shutdown_timed_out
            .store(true, Ordering::Relaxed);
    }
}
