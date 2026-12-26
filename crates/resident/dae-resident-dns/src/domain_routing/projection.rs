use super::*;
use crate::outcome::{self, Kind};
use dae_dns::cache::SingleAddressSlot;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const MAX_DIRTY: usize = 8192;
const BATCH: usize = 128;
const ADDRESS_TYPES: [u16; 4] = [1, 28, 64, 65];

pub(crate) struct Change {
    pub cache: Arc<crate::ResidentDnsRuntimeCache>,
    pub version: crate::cache::Publication,
    pub whole: bool,
    pub source: Option<crate::ResidentDnsResponseCacheKey>,
    pub negative: bool,
    pub nx: bool,
    pub refresh: Option<crate::cache::RefreshGuard>,
}

impl Change {
    pub fn discard_related(&self, key: &DnsCacheKey) -> Result<(), String> {
        for other in related(key) {
            self.cache.discard_base_key(&other)?;
        }
        Ok(())
    }
}

fn related(key: &DnsCacheKey) -> impl Iterator<Item = DnsCacheKey> + '_ {
    ADDRESS_TYPES
        .into_iter()
        .filter(move |&kind| kind != key.qtype)
        .map(|qtype| DnsCacheKey {
            qtype,
            ..key.clone()
        })
}

/// The active fence owns applied state and unknown keys. The tracker owns
/// desired state, including a missing entry for a pending deletion.
#[derive(Debug, Default)]
pub(super) struct Repair {
    dirty: BTreeSet<DomainRoutingIpKey>,
    reconcile: bool,
    retry: Option<Instant>,
    failures: u8,
}

impl Repair {
    pub(super) fn keys(&self) -> impl Iterator<Item = &DomainRoutingIpKey> {
        self.dirty.iter()
    }
    pub(super) fn contains(&self, key: &DomainRoutingIpKey) -> bool {
        self.reconcile || self.dirty.contains(key)
    }
    fn defer(&mut self) {
        if self.retry.is_none() {
            let delay = (100u64 << self.failures.min(6)).min(5000);
            self.retry = Some(
                Instant::now()
                    + Duration::from_millis((delay + fastrand::u64(0..=delay / 10)).min(5000)),
            );
        }
    }
}

impl ResidentDomainRoutingMapState {
    fn acknowledged(
        &mut self,
        updates: &[DomainRoutingStateEntry],
        deletes: &[DomainRoutingIpKey],
    ) {
        for e in updates {
            self.published.insert(e.key, e.bitmap);
            self.repair.dirty.remove(&e.key);
        }
        for ip in deletes {
            self.published.remove(ip);
            self.repair.dirty.remove(ip);
        }
        if self.repair.dirty.is_empty() && !self.repair.reconcile {
            self.repair = Repair::default();
        }
    }
}

impl ResidentDnsDomainRouting {
    pub(super) fn write_map(
        &self,
        id: u32,
        updates: &[DomainRoutingStateEntry],
        deletes: &[DomainRoutingIpKey],
        new_address: Option<&ResidentDomainRoutingMapState>,
    ) -> io::Result<()> {
        #[cfg(test)]
        if let Some(apply) = self.test_apply_map {
            return apply(id, updates, deletes);
        }
        let start = Instant::now();
        let result = match (new_address, updates, deletes) {
            (Some(state), [update], [old])
                if update.key != *old
                    && !state.repair.contains(&update.key)
                    && !state.repair.contains(old)
                    && !state.published.contains_key(&update.key)
                    && state.published.contains_key(old) =>
            {
                self.writer
                    .replace_new(id, update, old, state.published.len())
            }
            _ => self.writer.apply(id, updates, deletes),
        };
        super::timings::Stage::KernelTransaction.record(start);
        result
    }

    pub(super) fn commit_live(
        &self,
        answer: &DnsResponseCachePlan,
        prepared: Option<ResidentDnsDomainRoutingUpdatePlan>,
        change: Option<&Change>,
        mutation: &std::sync::RwLockWriteGuard<'_, ()>,
        slot: Option<&SingleAddressSlot>,
    ) -> Result<bool, String> {
        let started = Instant::now();
        let mut state = self.lock_state()?;
        let previous = state.earliest();
        let transient = answer.min_ttl == 0 || matches!(answer.key.qtype, 64 | 65);
        let update = prepared.as_ref().filter(|_| !transient);
        if update
            .as_ref()
            .is_some_and(|p| p.entry.cache_expires_at() <= unix_now())
        {
            return Err("DNS owner expired before admission".into());
        }
        let mut denied = Vec::new();
        if change.map_or(answer.entry.ips.is_empty(), |c| c.negative) {
            denied.push(answer.key.clone());
            let terminal = answer.entry.aliases.as_deref().and_then(|path| path.last());
            if let Some(name) = terminal {
                denied.push(dependencies::named(&answer.key, name, answer.key.qtype));
            }
            if change.is_some_and(|c| c.nx) {
                // A CNAME NXDOMAIN denies only the actual endpoint. The
                // policy name may still have a separate route for its sibling.
                let endpoint = denied.last().cloned().unwrap_or_else(|| answer.key.clone());
                denied.extend(related(&endpoint));
            }
        }
        let delta = state.temporary.stage(
            answer,
            &denied,
            prepared.as_ref().map(|p| p.entry.domain_bitmap.as_slice()),
            change,
            state.cache.capacity(),
            unix_now(),
        );
        let mut removed = Vec::new();
        let mut keys = Vec::new();
        for target in &denied {
            keys.push(target.clone());
            keys.extend(state.dependencies.dependents(target).cloned());
        }
        let mut invalidated = keys.clone();
        if !denied.is_empty() {
            invalidated.extend(delta.deleted.iter().map(|(id, _)| id.0.clone()));
            invalidated.sort_unstable();
            invalidated.dedup();
        }
        // Admission and installation share one exclusive mutation guard.
        // An unmatched answer must never evict an unrelated capacity victim.
        let mut victim = None;
        let replaces = match slot.filter(|_| update.is_some() && denied.is_empty()) {
            Some(SingleAddressSlot::Replace) => true,
            Some(SingleAddressSlot::Vacant) => false,
            Some(SingleAddressSlot::Evict(key, entry)) => {
                victim = Some((key, entry));
                false
            }
            None => {
                let replaces = state.cache.contains_key(&answer.key);
                if update.is_none() {
                    // Even unmatched answers must invalidate an outstanding revision.
                    // Avoid manufacturing empty work when no owner is installed.
                    if replaces || !denied.is_empty() {
                        keys.push(answer.key.clone());
                    }
                } else if let Some(evicted) =
                    state.cache.capacity_eviction_key_for_insert(&answer.key)
                {
                    keys.push(evicted);
                }
                keys.sort_unstable();
                keys.dedup();
                for key in &keys {
                    if let Some(entry) = state.cache.shared_entry(key) {
                        removed.push(entry);
                    }
                }
                replaces
            }
        };
        let changed =
            victim.is_some() || !delta.deleted.is_empty() || !removed.is_empty() || replaces;
        if update.is_none() && denied.is_empty() && !replaces && delta.is_empty() {
            timings::Stage::Prepare.record(started);
            drop(state);
            self.response_revisions.invalidate(&answer.key)?;
            return Ok(true);
        }
        // Do not charge unmatched queries, hints or idle generations for
        // four full tables. Retry only after idle maintenance shrinks them.
        let reserve = if update.is_some() && state.reserve_on_insert {
            state.reserve_on_insert = false;
            state.cache.reserve_entry_capacity();
            let routes = state.cache.capacity();
            state.owner.reserve_route_capacity(routes);
            Some(routes)
        } else {
            None
        };
        let fresh = update.is_some()
            && !replaces
            && delta.is_empty()
            && denied.is_empty()
            && matches!(answer.key.qtype, 1 | 28)
            && prepared.as_ref().is_some_and(|p| p.ips.len() == 1);
        let mut owner = state.take_owner(mutation);
        drop(state);
        let mut synced = true;
        let result = {
            let deletes = removed
                .iter()
                .chain(victim.map(|(_, entry)| entry))
                .map(|e| DomainRoutingDnsEvent::remove(&e.route_owner_key));
            let additions = update.iter().map(|p| {
                DomainRoutingDnsEvent::from_keys(
                    &p.entry.route_owner_key,
                    &p.entry.domain_bitmap,
                    p.ips.iter().copied(),
                )
            });
            let removals = delta
                .deleted
                .iter()
                .map(|(_, l)| DomainRoutingDnsEvent::remove(&l.owner));
            let inserts = delta.inserts();
            let mut events = Some(deletes.chain(removals).chain(additions).chain(inserts));
            timings::Stage::Prepare.record(started);
            let merging = Instant::now();
            let result = self
                .fence
                .inner
                .with_active(self.generation, |state| {
                    if state.map_id != Some(self.map_id) {
                        return Ok::<_, io::Error>(());
                    }
                    if let Some(routes) = reserve {
                        // A replacement acknowledges the new address before
                        // unlinking its victim. Leave room for that overlap.
                        let _ = state.published.try_reserve(
                            routes
                                .saturating_add(1)
                                .saturating_sub(state.published.len()),
                        );
                    }
                    let batch = events
                        .take()
                        .ok_or_else(|| io::Error::other("DNS change reused"))?;
                    owner.apply_dns_events_with(self.map_id, batch, |id, updates, deletes| {
                        // Before starting a fallible multi-key write reserve enough
                        // space to remember every key even after a partial rollback.
                        if state.repair.dirty.len() + updates.len() + deletes.len() > MAX_DIRTY {
                            state.repair.reconcile = true;
                        } else if self
                            .write_map(id, updates, deletes, fresh.then_some(state))
                            .is_ok()
                        {
                            state.acknowledged(updates, deletes);
                            return Ok(());
                        } else {
                            state.repair.dirty.extend(
                                updates.iter().map(|e| e.key).chain(deletes.iter().copied()),
                            );
                        }
                        synced = false;
                        state.repair.defer();
                        Ok(())
                    })?;
                    if let Some(p) = &prepared {
                        synced &= !p.ips.iter().any(|ip| state.repair.contains(ip));
                    }
                    Ok(())
                })
                .and_then(|_| {
                    // Inactive generations can update their own desired snapshot only.
                    if let Some(batch) = events.take() {
                        owner.apply_dns_events_with(self.map_id, batch, |_, _, _| Ok(()))?;
                    }
                    Ok(())
                });
            timings::Stage::OwnerMerge.record(merging);
            result
        };
        let mut state = self.lock_state()?;
        state.restore_owner(owner, mutation);
        result.map_err(|e| e.to_string())?;
        for key in keys.iter().chain(victim.map(|(key, _)| key)) {
            state.discard_owner(key);
            self.response_revisions.invalidate(key)?;
        }
        state.temporary.apply(delta);
        if !transient && let Some(p) = prepared {
            state.install_owner(p.key, p.entry)?;
        }
        if let Some(change) = change {
            change.version.deny(&denied, state.cache.capacity().max(1));
        }
        // A stale earlier alarm is harmless. Moving the first deadline
        // forward or arming a repair must wake the sleeping worker.
        let wake = !synced
            || state
                .earliest()
                .is_some_and(|next| previous.is_none_or(|old| next < old));
        drop(state);
        self.maintenance.record_change(wake);
        if let Some(change) = change {
            for key in invalidated {
                if key != answer.key {
                    change.cache.discard_base_key(&key)?;
                }
            }
        }
        if changed || !synced {
            self.owners_changed();
        }
        Ok(synced)
    }

    pub(super) fn repair_wait(&self) -> Option<Duration> {
        self.fence
            .inner
            .with_active(self.generation, |s| Ok::<_, io::Error>(s.repair.retry))
            .ok()
            .flatten()
            .flatten()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    pub(super) fn repair_batch(&self) -> outcome::Result<Kind> {
        let operation = outcome::REPAIR.begin();
        let result = self.repair_pending();
        operation.finish(&result, |kind| *kind);
        result
    }
    fn repair_pending(&self) -> outcome::Result<Kind> {
        let _slot = self.dispatch.blocking_lock();
        let _mutation = self.lock_mutation()?;
        let state = self.lock_state()?;
        // Expiry gets first turn. Never project a stale addition after its deadline.
        if state
            .cache
            .next_expiry_unix()
            .into_iter()
            .chain(state.temporary.next())
            .any(|t| t <= unix_now())
        {
            return Ok(Kind::Skipped);
        }
        let tracker = state.owner.tracker();
        self.fence
            .inner
            .with_active(self.generation, |s| {
                if s.map_id != Some(self.map_id) {
                    return Ok::<_, io::Error>(Kind::Skipped);
                }
                if s.repair.reconcile && s.repair.dirty.is_empty() {
                    s.repair.reconcile = false;
                    for ip in s
                        .published
                        .keys()
                        .filter(|k| tracker.merged_bitmap(k).is_none())
                        .copied()
                        .chain(
                            tracker
                                .entries()
                                .into_iter()
                                .filter(|e| s.published.get(&e.key) != Some(&e.bitmap))
                                .map(|e| e.key),
                        )
                    {
                        if s.repair.dirty.len() >= MAX_DIRTY {
                            s.repair.reconcile = true;
                            break;
                        }
                        s.repair.dirty.insert(ip);
                    }
                }
                let mut updates = Vec::new();
                let mut deletes = Vec::new();
                for &key in s.repair.keys().take(BATCH) {
                    if let Some(bitmap) = tracker.merged_bitmap(&key) {
                        updates.push(DomainRoutingStateEntry { key, bitmap });
                    } else {
                        deletes.push(key);
                    }
                }
                s.repair.retry = None;
                if (!updates.is_empty() || !deletes.is_empty())
                    && let Err(e) = self.write_map(self.map_id, &updates, &deletes, None)
                {
                    s.repair.failures = s.repair.failures.saturating_add(1);
                    s.repair.defer();
                    return Err(e);
                }
                s.acknowledged(&updates, &deletes);
                if s.repair.reconcile || !s.repair.dirty.is_empty() {
                    s.repair.retry = Some(Instant::now());
                }
                Ok(if updates.is_empty() && deletes.is_empty() {
                    Kind::Skipped
                } else {
                    Kind::Repaired
                })
            })
            .map_err(|e| Kind::Projection.error(e.to_string()))
            .map(|r| r.unwrap_or(Kind::Skipped))
    }
}
