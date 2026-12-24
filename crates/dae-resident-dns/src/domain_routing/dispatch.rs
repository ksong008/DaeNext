use super::*;
use crate::outcome::{self, Kind};
use crate::{ResidentDnsResponseCacheKey, ResidentDnsRuntimeCache};
use dae_resident_transport::{
    ProxyDnsRequestContext, ProxyDnsRequestFailure, ProxyDnsRequestStage,
};
use std::sync::atomic::Ordering;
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
            if entry.hint_targets.is_some() {
                return Ok(state.temporary.covers(&key.base, entry, unix_now())
                    || self
                        .routing_matcher
                        .domain_bitmap_for_domain_into(&key.base.qname, &mut state.domain_bitmap)
                        .map_err(|e| e.to_string())?
                        .iter()
                        .all(|&word| word == 0));
            }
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
            let repaired = routing
                .commit_response_locked(Some(plan), &revision, || Ok(()), mutation)
                .map_err(|e| Kind::Projection.error(String::from(e)))?;
            if repaired {
                routing.maintenance.notify_deadline_changed();
                cache.activity.route_repairs.fetch_add(1, Ordering::Relaxed);
            }
            Ok(repaired)
        })
        .await
        .map_err(|e| e.message)
    }

    pub(crate) async fn record_accepted_response_async(
        self: &Arc<Self>,
        cache_plan: DnsResponseCachePlan,
        context: ProxyDnsRequestContext,
        change: Option<super::Change>,
        publish: impl FnOnce(DnsResponseCachePlan) -> Result<(), String> + Send + 'static,
    ) -> outcome::Result<bool> {
        let revision = self.response_revisions.begin(&cache_plan.key)?;
        self.dispatch_mutation(context, move |routing, mutation| {
            if !revision.can_commit()? {
                return Ok(true);
            }
            let commit = || {
                if let Some(change) = &change
                    && let Some(guard) = &change.refresh
                    && (!routing.active() || !guard.current())
                {
                    return Err(Kind::Superseded.error("DNS prefetch superseded before commit"));
                }
                if let Some(c) = &change
                    && c.version.superseded(&cache_plan.key, &cache_plan.entry)
                {
                    return Err(Kind::Superseded.error("DNS target invalidated before publication"));
                }
                let whole = change.as_ref().is_some_and(|c| c.whole);
                let ok = routing
                    .commit_live(&cache_plan, change.as_ref(), mutation)
                    .map_err(|e| Kind::Projection.error(e))?;
                revision.committed()?;
                routing.maintenance.notify_deadline_changed();
                if !ok {
                    if let Some(change) = &change {
                        change.cache.discard_base_key(&cache_plan.key)?;
                        if whole {
                            change.discard_related(&cache_plan.key)?;
                        }
                    }
                } else {
                    let start = std::time::Instant::now();
                    publish(cache_plan)?;
                    timings::record(6, start);
                }
                Ok(ok)
            };
            match &change {
                Some(change) => change.version.commit(change.whole, commit),
                None => commit(),
            }
        })
        .await
    }

    pub(crate) async fn restore_stale(
        self: &Arc<Self>,
        cache: Arc<ResidentDnsRuntimeCache>,
        key: ResidentDnsResponseCacheKey,
        entry: Arc<DnsCacheEntry>,
        until: i64,
        context: ProxyDnsRequestContext,
    ) -> Result<bool, String> {
        if entry.ips.is_empty() {
            return Ok(cache.still_stale(&key, &entry, until));
        }
        let revision = self.response_revisions.begin(&key.base)?;
        self.dispatch_mutation(context, move |routing, mutation| {
            if !routing.active()
                || !cache.still_stale(&key, &entry, until)
                || !revision.can_commit()?
            {
                return Ok(false);
            }
            let mut state = routing.lock_state()?;
            if let Some(current) = state.cache.shared_entry(&key.base)
                && current.cache_expires_at() > unix_now()
            {
                return Ok(current.ips == entry.ips
                    && current.cache_expires_at() >= until
                    && routing.repair_wait().is_none());
            }
            let Some(mut plan) = reload::build_resident_dns_domain_routing_update_plan_from_entry(
                &routing.routing_matcher,
                &mut state.domain_bitmap,
                &key.base,
                &entry,
            )?
            else {
                return Ok(true);
            };
            drop(state);
            plan.entry.deadline_unix = until;
            plan.entry.original_deadline_unix = until;
            plan.restore_only = false;
            let changed = routing
                .commit_response_locked(Some(plan), &revision, || Ok(()), mutation)
                .map_err(|e| Kind::Projection.error(String::from(e)))?;
            if changed {
                routing.maintenance.notify_deadline_changed();
            }
            Ok(changed)
        })
        .await
        .map_err(|e| e.message)
    }

    pub(crate) async fn remove_key_async(
        self: &Arc<Self>,
        key: DnsCacheKey,
        context: ProxyDnsRequestContext,
        remove_response: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> Result<(), String> {
        self.dispatch_mutation(context, move |routing, mutation| {
            Ok(routing.remove_key_locked(&key, remove_response, mutation)?)
        })
        .await
        .map_err(|e| e.message)
    }

    async fn dispatch_mutation<T: Send + 'static>(
        self: &Arc<Self>,
        context: ProxyDnsRequestContext,
        operation: impl FnOnce(&Self, &std::sync::MutexGuard<'_, ()>) -> outcome::Result<T>
        + Send
        + 'static,
    ) -> outcome::Result<T> {
        let started = std::time::Instant::now();
        let slot = context
            .run(
                ProxyDnsRequestStage::Queued,
                ProxyDnsRequestFailure::Cancelled,
                self.submissions.reserve(),
            )
            .await?;
        let (send, receive) = tokio::sync::oneshot::channel();
        self.submissions.push(
            self,
            Box::new(move |routing| {
                let _slot = slot;
                super::timings::record(0, started);
                let result = routing
                    .lock_mutation()
                    .map_err(outcome::Failure::from)
                    .and_then(|mutation| {
                        if send.is_closed() {
                            return Err(Kind::Cancelled.error(
                                "resident DNS domain routing transaction cancelled before commit",
                            ));
                        }
                        context.ensure(ProxyDnsRequestStage::Cleanup)?;
                        // Once BPF starts, finish the transaction, including rollback
                        // and publication, even if the receiver subsequently leaves.
                        let start = std::time::Instant::now();
                        let result = operation(routing, &mutation);
                        super::timings::record(3, start);
                        result
                    });
                let _ = send.send(result);
            }),
        );
        context
            .run(
                ProxyDnsRequestStage::Cleanup,
                ProxyDnsRequestFailure::Cancelled,
                receive,
            )
            .await?
    }
}
