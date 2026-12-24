use super::*;
use crate::{ResidentDnsResponseCacheKey, ResidentDnsRuntimeCache};
use dae_resident_transport::{
    ProxyDnsRequestContext, ProxyDnsRequestFailure, ProxyDnsRequestStage,
};
use std::sync::atomic::{AtomicBool, Ordering};

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl ResidentDnsDomainRouting {
    pub(crate) fn active(&self) -> bool {
        self.fence.gate().is_active(self.generation)
    }

    // An answer and its IP owner have independent capacity and expiry indexes.
    // Never hold a response shard lock while waiting for a map transaction.
    pub(crate) async fn ensure_cached_route(
        self: &Arc<Self>,
        cache: &Arc<ResidentDnsRuntimeCache>,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
        context: ProxyDnsRequestContext,
    ) -> Result<bool, String> {
        if entry.ips.is_empty() {
            return Ok(true);
        }
        // Capture before inspecting the owner. A concurrent eviction can
        // only make the remembered stamp stale, never validate the wrong IPs.
        let epoch = self.owner_epoch();
        let plan = {
            let mut state = self.lock_state()?;
            if let Some(owner) = state.cache.shared_entry(&key.base) {
                drop(state);
                let matching = owner.ips == entry.ips && owner.cache_expires_at() > unix_now();
                if matching && owner.cache_expires_at() >= entry.deadline_unix {
                    cache.remember_owner(key, entry, epoch);
                }
                return Ok(matching);
            }
            reload::build_resident_dns_domain_routing_update_plan_from_entry(
                &self.routing_matcher,
                &mut state.domain_bitmap,
                &key.base,
                entry,
            )?
        };
        let Some(plan) = plan else {
            cache.remember_owner(key, entry, epoch);
            return Ok(true);
        };
        let revision = self.response_revisions.begin(&key.base)?;
        let cache = Arc::clone(cache);
        let entry = Arc::clone(entry);
        let key = key.clone();
        self.dispatch_mutation(context, move |routing, mutation| {
            if !cache.is_current(&key, &entry) || !revision.can_commit()? {
                return Ok(false);
            }
            if let Some(owner) = routing.lock_state()?.cache.shared_entry(&key.base) {
                return Ok(owner.ips == entry.ips && owner.cache_expires_at() > unix_now());
            }
            let repaired =
                routing.commit_response_locked(Some(plan), &revision, || Ok(()), mutation)?;
            if repaired {
                routing.maintenance.notify_deadline_changed();
                cache.activity.route_repairs.fetch_add(1, Ordering::Relaxed);
            }
            Ok(repaired)
        })
        .await
    }

    pub(crate) async fn record_accepted_response_async(
        self: &Arc<Self>,
        cache_plan: DnsResponseCachePlan,
        context: ProxyDnsRequestContext,
        refresh: Option<crate::cache::RefreshGuard>,
        publish_response: impl FnOnce(DnsResponseCachePlan) -> Result<(), String> + Send + 'static,
    ) -> Result<bool, String> {
        let foreground = refresh.is_none();
        // Register before admission so Reject/newer responses can invalidate
        // an older response even while its transaction is queued.
        let revision = self.response_revisions.begin(&cache_plan.key)?;
        self.dispatch_mutation(context, move |routing, mutation| {
            if let Some(guard) = refresh
                && (!routing.active() || !guard.current())
            {
                return Err("DNS prefetch superseded before commit".into());
            }
            let plan = routing.prepare_response(&cache_plan)?;
            match routing.commit_response_locked(
                plan,
                &revision,
                || publish_response(cache_plan),
                mutation,
            ) {
                Ok(committed) => {
                    if committed {
                        routing.maintenance.notify_deadline_changed();
                    }
                    Ok(true)
                }
                // Only an actual kernel transaction failure may degrade to
                // an uncached foreground answer. Preserve all other errors.
                Err(CommitError::Map(_)) if foreground => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
        .await
    }

    pub(crate) async fn remove_key_async(
        self: &Arc<Self>,
        key: DnsCacheKey,
        context: ProxyDnsRequestContext,
        remove_response: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> Result<(), String> {
        self.dispatch_mutation(context, move |routing, mutation| {
            routing.remove_key_locked(&key, remove_response, mutation)
        })
        .await
    }

    async fn dispatch_mutation<T: Send + 'static>(
        self: &Arc<Self>,
        context: ProxyDnsRequestContext,
        operation: impl FnOnce(&Self, &std::sync::MutexGuard<'_, ()>) -> Result<T, String>
        + Send
        + 'static,
    ) -> Result<T, String> {
        let admission = context
            .run(
                ProxyDnsRequestStage::Queued,
                ProxyDnsRequestFailure::Cancelled,
                async {
                    Ok::<_, std::convert::Infallible>(Arc::clone(&self.dispatch).lock_owned().await)
                },
            )
            .await
            .map_err(|error| error.to_string())?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancelled));
        let routing = Arc::clone(self);
        // Admission remains owned by the blocking job even when its caller
        // times out. No second blocking job can accumulate behind this one.
        let task = tokio::task::spawn_blocking(move || {
            let _admission = admission;
            let mutation = routing.lock_mutation()?;
            if cancelled.load(Ordering::Acquire) {
                return Err(
                    "resident DNS domain routing transaction cancelled before commit".into(),
                );
            }
            context
                .ensure(ProxyDnsRequestStage::Cleanup)
                .map_err(|error| error.to_string())?;
            // Once BPF starts, finish the transaction, including rollback and
            // cache publication. Cancellation must not split those effects.
            operation(&routing, &mutation)
        });
        context
            .run(
                ProxyDnsRequestStage::Cleanup,
                ProxyDnsRequestFailure::Cancelled,
                async {
                    task.await.map_err(|error| {
                        format!("join resident DNS domain routing transaction: {error}")
                    })?
                },
            )
            .await
            .map_err(|error| error.to_string())
    }
}
