use super::*;
use crate::outcome::{self, Kind};
use crate::{ResidentDnsResponseCacheKey, ResidentDnsRuntimeCache};
use dae_dns::cache::SingleAddressSlot;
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
        // Ordinary address answers have bounded work. Keep the very same
        // revision, generation fence, owner transaction and publication closure
        // on both paths, including the no-owner case in commit_live.
        let simple = matches!(cache_plan.key.qtype, 1 | 28)
            && cache_plan.min_ttl > 0
            && cache_plan.entry.ips.len() == 1
            && cache_plan.entry.aliases.is_none()
            && cache_plan.entry.hint_targets.is_none()
            && change.as_ref().is_some_and(|c| {
                !c.negative && !c.whole && c.refresh.is_none() && c.source.is_none()
            });
        let operation = {
            let key = &cache_plan.key;
            // Only the matcher and the validated answer determine the plan.
            // Compute it once with this generation's scratch space. Mutable
            // ownership, expiry and revision checks stay inside admission.
            let start = std::time::Instant::now();
            let mut state = self.lock_state()?;
            let prepared = build_resident_dns_domain_routing_update_plan(
                &self.routing_matcher,
                &mut state.domain_bitmap,
                &cache_plan,
            )?;
            // Hold the read fence through publication. Never wait here in
            // reverse lock order. A concurrent mutation forces a recheck.
            let read = if simple
                && prepared.is_none()
                && !state.cache.contains_key(key)
                && !state.temporary.related(key)
            {
                self.mutation.try_read().ok()
            } else {
                None
            };
            drop(state);
            timings::Stage::RouteCheck.record(start);
            let turn =
                (simple && read.is_none() && self.submissions.idle()).then(|| self.address_turn());
            let held = turn.as_ref().map(|_| std::time::Instant::now());
            let admission = turn.as_ref().and_then(|_| self.dispatch.try_lock().ok());
            let inline = admission
                .as_ref()
                .and_then(|_| self.try_address_mutation(key));
            let operation = move |routing: &Self,
                                  mutation: Option<&std::sync::RwLockWriteGuard<'_, ()>>,
                                  slot: Option<&SingleAddressSlot>,
                                  revision: &revision::ResponseRevision,
                                  change: Option<&Change>| {
                if !revision.can_commit()? {
                    return Ok(true);
                }
                let commit = || {
                    if let Some(change) = change
                        && let Some(guard) = &change.refresh
                        && (!routing.active() || !guard.current())
                    {
                        return Err(Kind::Superseded.error("DNS prefetch superseded before commit"));
                    }
                    if let Some(c) = change
                        && c.version.superseded(&cache_plan.key, &cache_plan.entry)
                    {
                        return Err(
                            Kind::Superseded.error("DNS target invalidated before publication")
                        );
                    }
                    let whole = change.is_some_and(|c| c.whole);
                    let ok = if let Some(mutation) = mutation {
                        routing
                            .commit_live(&cache_plan, prepared, change, mutation, slot)
                            .map_err(|e| Kind::Projection.error(e))?
                    } else {
                        // Shared readers can overlap. Recheck under the name's
                        // publication lock before invalidating older repairs.
                        if !revision.can_commit()? {
                            return Ok(true);
                        }
                        routing.response_revisions.invalidate(&cache_plan.key)?;
                        true
                    };
                    revision.committed()?;
                    if !ok {
                        if let Some(change) = change {
                            change.cache.discard_base_key(&cache_plan.key)?;
                            if whole {
                                change.discard_related(&cache_plan.key)?;
                            }
                        }
                    } else {
                        let start = std::time::Instant::now();
                        publish(cache_plan)?;
                        timings::Stage::Publish.record(start);
                    }
                    Ok(ok)
                };
                match change {
                    Some(change) => change.version.commit(change.whole, commit),
                    None => commit(),
                }
            };
            if read.is_some() || inline.is_some() {
                context.ensure(ProxyDnsRequestStage::Cleanup)?;
                let start = std::time::Instant::now();
                // Borrow the revision and publication guards so their registry
                // cleanup happens only after releasing the address turn.
                let result = operation(
                    self,
                    inline.as_ref().map(|(guard, _)| guard),
                    inline.as_ref().map(|(_, slot)| slot),
                    &revision,
                    change.as_ref(),
                );
                if read.is_some() {
                    timings::Stage::Unrouted.record(start);
                }
                timings::Stage::InlineCommit.record(start);
                timings::Stage::Commit.record(start);
                drop(inline);
                drop(admission);
                drop(turn);
                if let Some(t) = held {
                    timings::Stage::AddressHold.record(t);
                }
                return result;
            }
            operation
        };
        self.dispatch_mutation(context, move |routing, mutation| {
            operation(routing, Some(mutation), None, &revision, change.as_ref())
        })
        .await
    }

    fn address_turn(&self) -> std::sync::MutexGuard<'_, ()> {
        if let Ok(turn) = self.single_address.try_lock() {
            return turn;
        }
        let start = std::time::Instant::now();
        // Avoid parking for a short handoff, but never spin on single-CPU
        // runtimes or on the maintenance/queued mutation path.
        const HANDOFF_BUDGET: std::time::Duration = std::time::Duration::from_micros(8);
        if self.parallel_address_writers {
            // Sample the clock in batches. The iteration cap also bounds
            // retries if the clock is coarse or the lock stays poisoned.
            for _ in 0..64 {
                for _ in 0..8 {
                    std::hint::spin_loop();
                    if let Ok(turn) = self.single_address.try_lock() {
                        timings::Stage::InlineWait.record(start);
                        return turn;
                    }
                }
                if start.elapsed() >= HANDOFF_BUDGET {
                    break;
                }
            }
        }
        let turn = self
            .single_address
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        timings::Stage::InlineWait.record(start);
        turn
    }

    fn try_address_mutation(
        &self,
        key: &DnsCacheKey,
    ) -> Option<(std::sync::RwLockWriteGuard<'_, ()>, SingleAddressSlot)> {
        let mutation = self.mutation.try_write().ok()?;
        let state = self.lock_state().ok()?;
        // Replacing a large RRset, evicting one, or changing temporary
        // leases can fan out. Leave those transactions on the bounded drain.
        if state.temporary.related(key) {
            return None;
        }
        Some((mutation, state.cache.single_address_slot(key)?))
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
        operation: impl FnOnce(&Self, &std::sync::RwLockWriteGuard<'_, ()>) -> outcome::Result<T>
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
                super::timings::Stage::Admission.record(started);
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
                        super::timings::Stage::Commit.record(start);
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
