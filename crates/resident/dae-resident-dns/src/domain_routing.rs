use dae_routing::RouteIndex;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use dae_dns::{DnsCacheEntry, DnsCacheKey, DnsCacheStore, DnsPacketView, DnsResponseCachePlan};
use dae_routing::RoutingMatcher;

use dae_runtime_control::{
    DomainMapWriter, DomainRoutingDnsEvent, DomainRoutingIpKey, DomainRoutingOwner,
    DomainRoutingStateEntry, ip_to_key,
};

use dae_resident_core::{
    GenerationFence, GenerationGate, GenerationToken, ResidentDnsResourceProfile,
};
#[cfg(test)]
use dae_resident_core::{LogicalGenerationId, PhysicalRuntimeId};

use super::unix_now;

mod dependencies;
mod dispatch;
mod projection;
mod submissions;
mod temporary;
pub(crate) mod timings;
pub(crate) use projection::Change;
mod maintenance;
mod reload;
mod revision;
#[cfg(test)]
#[path = "../tests/unit/domain_routing.rs"]
mod tests;
pub use self::maintenance::ResidentDnsDomainRoutingMaintenanceHandle;
#[cfg(test)]
use self::reload::build_resident_dns_domain_routing_update_plan_from_entry;
pub use self::reload::{
    ResidentDnsDomainRoutingReloadSnapshot, ResidentDnsDomainRoutingRestoreReport,
};

#[derive(Debug)]
pub struct ResidentDnsDomainRouting {
    map_id: u32,
    writer: DomainMapWriter,
    owner_epoch: AtomicU64,
    generation: GenerationToken,
    fence: Arc<ResidentDomainRoutingMapOwner>,
    routing_matcher: RoutingMatcher,
    mutation: std::sync::RwLock<()>,
    // Only single-address commits take this lock. Never wait here on
    // maintenance, the blocking drain or a generation handoff.
    single_address: Mutex<()>,
    parallel_address_writers: bool,
    // FIFO admission bounds blocking submissions to one per generation and
    // gives foreground commits a turn between maintenance batches.
    dispatch: Arc<tokio::sync::Mutex<()>>,
    submissions: submissions::Queue,
    response_revisions: Arc<revision::ResponseRevisions>,
    state: Mutex<ResidentDnsDomainRoutingState>,
    maintenance: maintenance::ResidentDnsDomainRoutingMaintenanceSignal,
    #[cfg(test)]
    test_apply_map: Option<ResidentDomainRoutingMapApply>,
}

#[derive(Debug, Default)]
struct ResidentDomainRoutingMapState {
    map_id: Option<u32>,
    repair: projection::Repair,
    // The active generation alone owns DNS keys and per-bit reference counts.
    published: RouteIndex<DomainRoutingIpKey, [u32; 32]>,
    // Only the immediately preceding bank can be restored. Its bitmaps are
    // republished from the tracker, so only the keys are needed for deletes.
    previous_since: Option<std::time::Instant>,
    previous_bank: Option<(u32, Vec<DomainRoutingIpKey>)>,
}

#[derive(Debug)]
pub struct ResidentDomainRoutingMapOwner {
    inner: GenerationFence<ResidentDomainRoutingMapState>,
}

impl Default for ResidentDomainRoutingMapOwner {
    fn default() -> Self {
        Self::with_gate(Arc::new(GenerationGate::default()))
    }
}

impl ResidentDomainRoutingMapOwner {
    pub fn with_gate(gate: Arc<GenerationGate>) -> Self {
        Self {
            inner: gate.resource(ResidentDomainRoutingMapState::default()),
        }
    }

    pub fn previous_bank_stats(&self, token: GenerationToken) -> Option<(u32, usize, u64)> {
        self.inner
            .with_active(token, |state| {
                let stats = state.previous_bank.as_ref().zip(state.previous_since).map(
                    |((id, keys), since)| (*id, keys.len(), since.elapsed().as_millis() as u64),
                );
                Ok::<_, std::convert::Infallible>(stats)
            })
            .ok()
            .flatten()
            .flatten()
    }

    pub fn gate(&self) -> &Arc<GenerationGate> {
        self.inner.gate()
    }
}

#[derive(Debug)]
struct ResidentDnsDomainRoutingState {
    // owner is unavailable while a mutation applies BPF outside the state
    // lock. Functional owner readers must also hold the mutation lock.
    owner: DomainRoutingOwner,
    owner_checked_out: bool,
    reserve_on_insert: bool,
    temporary: temporary::Index,
    dependencies: dependencies::Index,
    cache: DnsCacheStore,
    domain_bitmap: Vec<u32>,
}

impl ResidentDnsDomainRoutingState {
    fn take_owner(
        &mut self,
        _mutation: &std::sync::RwLockWriteGuard<'_, ()>,
    ) -> DomainRoutingOwner {
        debug_assert!(!self.owner_checked_out, "routing owner already checked out");
        self.owner_checked_out = true;
        std::mem::take(&mut self.owner)
    }

    fn restore_owner(
        &mut self,
        owner: DomainRoutingOwner,
        _mutation: &std::sync::RwLockWriteGuard<'_, ()>,
    ) {
        debug_assert!(self.owner_checked_out, "routing owner was not checked out");
        self.owner = owner;
        self.owner_checked_out = false;
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResidentDnsDomainRoutingUpdatePlan {
    pub(super) key: DnsCacheKey,
    pub(super) entry: DnsCacheEntry,
    pub(super) ips: Vec<DomainRoutingIpKey>,
    pub(super) restore_only: bool,
}

// Cache hits may skip the routing lock only while the owner set is unchanged.
// Use distinct stamps across generations, including a return to a previous map.
fn next_owner_epoch() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, AtomicOrdering::Relaxed)
}

enum CommitError {
    Map(String),
    Other(String),
}
impl From<String> for CommitError {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}
impl From<CommitError> for String {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Map(e) | CommitError::Other(e) => e,
        }
    }
}

impl ResidentDnsDomainRouting {
    pub(crate) fn owner_epoch(&self) -> u64 {
        self.owner_epoch.load(AtomicOrdering::Acquire)
    }

    fn owners_changed(&self) {
        self.owner_epoch
            .store(next_owner_epoch(), AtomicOrdering::Release);
    }

    pub fn new_for_generation(
        map_id: u32,
        generation: GenerationToken,
        routing_matcher: RoutingMatcher,
        fence: Arc<ResidentDomainRoutingMapOwner>,
    ) -> Self {
        Self {
            map_id,
            writer: Default::default(),
            owner_epoch: AtomicU64::new(next_owner_epoch()),
            generation,
            fence,
            routing_matcher,
            mutation: std::sync::RwLock::new(()),
            single_address: Mutex::new(()),
            parallel_address_writers: std::thread::available_parallelism()
                .is_ok_and(|n| n.get() > 1),
            dispatch: Arc::new(tokio::sync::Mutex::new(())),
            submissions: Default::default(),
            response_revisions: Arc::new(revision::ResponseRevisions::default()),
            state: Mutex::new(ResidentDnsDomainRoutingState {
                owner: DomainRoutingOwner::default(),
                owner_checked_out: false,
                reserve_on_insert: true,
                temporary: Default::default(),
                dependencies: Default::default(),
                cache: DnsCacheStore::new(
                    ResidentDnsResourceProfile::selected().dns_routing_cache_entry_limit(),
                ),
                domain_bitmap: Vec::new(),
            }),
            maintenance: maintenance::ResidentDnsDomainRoutingMaintenanceSignal::default(),
            #[cfg(test)]
            test_apply_map: None,
        }
    }

    pub fn record_accepted_response(
        &self,
        cache_plan: &DnsResponseCachePlan,
    ) -> Result<(), String> {
        self.record_accepted_response_with(cache_plan, || Ok(()))
    }

    pub(crate) fn record_accepted_response_with(
        &self,
        cache_plan: &DnsResponseCachePlan,
        publish_response: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let revision = self.response_revisions.begin(&cache_plan.key)?;
        let plan = self.prepare_response(cache_plan)?;
        if self.commit_response(plan, &revision, publish_response)? {
            self.maintenance.notify_deadline_changed();
        }
        Ok(())
    }

    fn prepare_response(
        &self,
        cache_plan: &DnsResponseCachePlan,
    ) -> Result<Option<ResidentDnsDomainRoutingUpdatePlan>, String> {
        let mut state = self.lock_state()?;
        build_resident_dns_domain_routing_update_plan(
            &self.routing_matcher,
            &mut state.domain_bitmap,
            cache_plan,
        )
    }

    fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ResidentDnsDomainRoutingState>, String> {
        self.state
            .lock()
            .map_err(|_| "resident DNS domain routing state lock poisoned".to_owned())
    }

    fn lock_mutation(&self) -> Result<std::sync::RwLockWriteGuard<'_, ()>, String> {
        self.mutation
            .write()
            .map_err(|_| "resident DNS domain routing mutation lock poisoned".to_owned())
    }

    fn commit_response(
        &self,
        plan: Option<ResidentDnsDomainRoutingUpdatePlan>,
        revision: &revision::ResponseRevision,
        publish_response: impl FnOnce() -> Result<(), String>,
    ) -> Result<bool, String> {
        let mutation = self.lock_mutation()?;
        self.commit_response_locked(plan, revision, publish_response, &mutation)
            .map_err(String::from)
    }

    fn commit_response_locked(
        &self,
        plan: Option<ResidentDnsDomainRoutingUpdatePlan>,
        revision: &revision::ResponseRevision,
        publish_response: impl FnOnce() -> Result<(), String>,
        _mutation: &std::sync::RwLockWriteGuard<'_, ()>,
    ) -> Result<bool, CommitError> {
        // Serialize writers, but keep committed cache state available while BPF
        // executes. The generation fence still surrounds every map transaction.
        if !revision.can_commit()? {
            return Ok(false);
        }
        let Some(plan) = plan else {
            // An accepted negative or now-unmatched response supersedes stale IP ownership.
            let mut state = self.lock_state()?;
            if let Some(entry) = state.cache.shared_entry(&revision.key) {
                let mut owner = state.take_owner(_mutation);
                drop(state);
                let result = self.apply_event(
                    &mut owner,
                    DomainRoutingDnsEvent::remove(&entry.route_owner_key),
                );
                state = self.lock_state()?;
                state.restore_owner(owner, _mutation);
                result
                    .map_err(|e| CommitError::Map(format!("remove superseded DNS owner: {e}")))?;
                state.discard_owner(&revision.key);
                self.owners_changed();
            }
            drop(state);
            revision.committed()?;
            publish_response()?;
            return Ok(true);
        };
        debug_assert_eq!(plan.key, revision.key);
        let mut state = self.lock_state()?;
        if plan.entry.cache_expires_at() <= unix_now()
            || state.cache.capacity() == 0
            || (plan.restore_only && state.cache.contains_key(&plan.key))
        {
            return Ok(false);
        }
        let replaces = state.cache.contains_key(&plan.key);
        let evicted = state
            .cache
            .capacity_eviction_key_for_insert(&plan.key)
            .and_then(|key| state.cache.shared_entry(&key));
        let mut owner = state.take_owner(_mutation);
        drop(state);
        let removes = evicted
            .iter()
            .filter(|entry| !entry.route_owner_key.is_empty())
            .map(|entry| DomainRoutingDnsEvent::remove(&entry.route_owner_key));
        let update = DomainRoutingDnsEvent::from_keys(
            &plan.entry.route_owner_key,
            &plan.entry.domain_bitmap,
            plan.ips,
        );
        let result = self.apply_events(&mut owner, removes.chain(std::iter::once(update)));
        let mut state = self.lock_state()?;
        state.restore_owner(owner, _mutation);
        result.map_err(|error| {
            CommitError::Map(format!(
                "apply resident DNS domain routing response: {error}"
            ))
        })?;
        state.install_owner(plan.key, plan.entry)?;
        if replaces || evicted.is_some() {
            self.owners_changed();
        }
        drop(state);
        // Reconstructing a missing owner from an older answer must not cancel
        // a live upstream response already waiting for admission.
        if !plan.restore_only {
            revision.committed()?;
        }
        publish_response()?;
        Ok(true)
    }

    pub fn cache_entry_count(&self) -> Result<usize, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "resident DNS domain routing state lock poisoned".to_owned())?;
        Ok(state.cache.cache_stats_entries(unix_now()))
    }

    pub fn remove_request(&self, request: &DnsPacketView<'_>) -> Result<(), String> {
        self.remove_request_with(request, || Ok(()))
    }

    pub(crate) fn remove_request_with(
        &self,
        request: &DnsPacketView<'_>,
        remove_response: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let question = request
            .questions()
            .next()
            .ok_or_else(|| "DNS request has no question".to_owned())?;
        let key = DnsCacheKey::new(
            question
                .qname_to_canonical_string()
                .map_err(|e| e.to_string())?,
            question.qtype(),
            question.qclass(),
        );
        let mutation = self.lock_mutation()?;
        self.remove_key_locked(&key, remove_response, &mutation)
    }

    fn remove_key_locked(
        &self,
        key: &DnsCacheKey,
        remove_response: impl FnOnce() -> Result<(), String>,
        _mutation: &std::sync::RwLockWriteGuard<'_, ()>,
    ) -> Result<(), String> {
        let mut state = self.lock_state()?;
        let Some(entry) = state.cache.shared_entry(key) else {
            drop(state);
            self.response_revisions.invalidate(key)?;
            remove_response()?;
            return Ok(());
        };
        let mut owner = state.take_owner(_mutation);
        drop(state);
        let result = if entry.route_owner_key.is_empty() {
            Ok(())
        } else {
            self.apply_event(
                &mut owner,
                DomainRoutingDnsEvent::remove(&entry.route_owner_key),
            )
        };
        let mut state = self.lock_state()?;
        state.restore_owner(owner, _mutation);
        result.map_err(|e| format!("remove resident DNS domain routing owner: {e}"))?;
        self.response_revisions.invalidate(key)?;
        drop(entry);
        state.discard_owner(key);
        self.owners_changed();
        drop(state);
        remove_response()?;
        self.maintenance.notify_deadline_changed();
        Ok(())
    }

    fn sweep_expired_until(&self, now_unix: i64) -> Result<(), String> {
        loop {
            if self
                .next_expiry_unix()?
                .is_none_or(|deadline| deadline > now_unix)
            {
                return Ok(());
            }
            self.sweep_expired_batch(now_unix)?;
            std::thread::yield_now();
        }
    }

    fn sweep_expired_batch(&self, now_unix: i64) -> Result<(), String> {
        let _mutation = self.lock_mutation()?;
        let mut state = self.lock_state()?;
        let temporary = state.temporary.expired(now_unix);
        let expired = state.cache.expired_entries_shared(now_unix, 128);
        if expired.is_empty() && temporary.is_empty() {
            state.cache.discard_expired_entries_limited(now_unix, 128);
            return Ok(());
        }
        let mut owner = state.take_owner(&_mutation);
        drop(state);
        let events = expired
            .iter()
            .filter(|(_, entry)| !entry.route_owner_key.is_empty())
            .map(|(_, entry)| DomainRoutingDnsEvent::remove(&entry.route_owner_key));
        let result = self.apply_events(
            &mut owner,
            events.chain(
                temporary
                    .iter()
                    .map(|(_, lease)| DomainRoutingDnsEvent::remove(&lease.owner)),
            ),
        );
        let mut state = self.lock_state()?;
        state.restore_owner(owner, &_mutation);
        result.map_err(|err| format!("remove expired resident DNS domain routing owner: {err}"))?;
        for (id, _) in temporary {
            state.temporary.remove(&id);
        }
        for (key, entry) in &expired {
            state.dependencies.unlink(key, entry);
        }
        drop(expired);
        self.owners_changed();
        state.cache.discard_expired_entries_limited(now_unix, 128);
        Ok(())
    }

    fn apply_event(
        &self,
        owner: &mut DomainRoutingOwner,
        event: DomainRoutingDnsEvent<'_>,
    ) -> io::Result<()> {
        self.apply_events(owner, [event])
    }

    fn apply_events<'event>(
        &self,
        owner: &mut DomainRoutingOwner,
        events: impl IntoIterator<Item = DomainRoutingDnsEvent<'event>>,
    ) -> io::Result<()> {
        #[cfg(test)]
        if let Some(apply_map) = self.test_apply_map {
            return self.fence.apply_events_with(
                self.generation,
                self.map_id,
                owner,
                events,
                apply_map,
            );
        }
        self.fence
            .apply_events_with(self.generation, self.map_id, owner, events, |id, u, d| {
                self.write_map(id, u, d, None)
            })
    }

    pub fn activate_generation(&self) -> Result<(), String> {
        self.sweep_expired_until(unix_now())?;
        let _mutation = self.lock_mutation()?;
        let mut state = self.lock_state()?;
        let owner = state.take_owner(&_mutation);
        drop(state);
        let result = self
            .fence
            .activate_with(self.generation, self.map_id, &owner, |id, u, d| {
                self.write_map(id, u, d, None)
            });
        self.lock_state()?.restore_owner(owner, &_mutation);
        result.map_err(|error| format!("activate resident DNS domain routing generation: {error}"))
    }
}

impl ResidentDomainRoutingMapOwner {
    fn apply_events_with<'event>(
        &self,
        generation: GenerationToken,
        map_id: u32,
        owner: &mut DomainRoutingOwner,
        events: impl IntoIterator<Item = DomainRoutingDnsEvent<'event>>,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut events = Some(events);
        let mut apply = Some(apply);
        let applied = self.inner.with_active(generation, |state| {
            if state.map_id != Some(map_id) {
                return Ok::<_, io::Error>(None);
            }
            let apply = apply
                .take()
                .ok_or_else(|| io::Error::other("domain routing map apply callback was reused"))?;
            let events = events
                .take()
                .ok_or_else(|| io::Error::other("domain routing event was reused"))?;
            owner.apply_dns_events_with(map_id, events, |id, updates, deletes| {
                apply(id, updates, deletes)?;
                for entry in updates {
                    state.published.insert(entry.key, entry.bitmap);
                }
                for key in deletes {
                    state.published.remove(key);
                }
                Ok(())
            })?;
            Ok(Some(()))
        })?;
        if applied.flatten().is_none() {
            owner.apply_dns_events_with(
                map_id,
                events
                    .take()
                    .ok_or_else(|| io::Error::other("domain routing event was reused"))?,
                |_, _, _| Ok(()),
            )?;
        }
        Ok(())
    }

    fn activate_with(
        &self,
        generation: GenerationToken,
        map_id: u32,
        owner: &DomainRoutingOwner,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.inner.switch(generation, |state| {
            let mut updates = owner.tracker().entries();
            let mut published = RouteIndex::default();
            let _ = published.try_reserve(updates.len().saturating_add(1));
            for e in &updates {
                published.insert(e.key, e.bitmap);
            }
            let same_bank = state.map_id == Some(map_id);
            let mut deletes = Vec::new();
            let obsolete = |key: &&DomainRoutingIpKey| !published.contains_key(*key);
            if same_bank {
                updates.retain(|e| {
                    state.repair.contains(&e.key) || state.published.get(&e.key) != Some(&e.bitmap)
                });
                deletes.extend(state.repair.keys().filter(obsolete).copied());
                deletes.extend(state.published.keys().filter(obsolete).copied());
            } else if let Some((previous_id, keys)) = &state.previous_bank
                && *previous_id == map_id
            {
                deletes.extend(keys.iter().filter(obsolete).copied());
            }
            deletes.sort_unstable();
            deletes.dedup();
            if !updates.is_empty() || !deletes.is_empty() {
                apply(map_id, &updates, &deletes)?;
            }
            // Keep the rollback baseline intact until the map transaction succeeds.
            if !same_bank {
                state.previous_since = state.map_id.map(|_| std::time::Instant::now());
                state.previous_bank = state.map_id.map(|id| {
                    (
                        id,
                        state
                            .published
                            .keys()
                            .chain(state.repair.keys())
                            .copied()
                            .collect(),
                    )
                });
            }
            state.repair = Default::default();
            state.map_id = Some(map_id);
            state.published = published;
            Ok(())
        })
    }
}

pub(super) fn build_resident_dns_domain_routing_update_plan(
    routing_matcher: &RoutingMatcher,
    domain_bitmap: &mut Vec<u32>,
    cache_plan: &DnsResponseCachePlan,
) -> Result<Option<ResidentDnsDomainRoutingUpdatePlan>, String> {
    if cache_plan.entry.ips.is_empty() {
        return Ok(None);
    }
    let bitmap = routing_matcher
        .domain_bitmap_for_domain_into(&cache_plan.key.qname, domain_bitmap)
        .map_err(|err| format!("match resident DNS response domain routing bitmap: {err}"))?;
    if bitmap.iter().all(|word| *word == 0) {
        return Ok(None);
    }
    Ok(Some(routing_update(
        &cache_plan.key,
        &cache_plan.entry,
        bitmap,
        false,
    )))
}

// The response cache owns the wire payload. Both normal updates and restored
// owners only need the IPs, lifetime and bitmap for the current routing layout.
fn routing_update(
    key: &DnsCacheKey,
    source: &DnsCacheEntry,
    bitmap: &[u32],
    restore_only: bool,
) -> ResidentDnsDomainRoutingUpdatePlan {
    let mut entry = DnsCacheEntry::new(source.deadline_unix, source.original_deadline_unix);
    entry.route_owner_key = if restore_only && source.route_owner_key.is_empty() {
        key.to_string()
    } else {
        source.route_owner_key.clone()
    };
    entry.aliases = source.aliases.clone();
    entry.ips = source.ips.clone();
    entry.has_any_ip = source.has_any_ip;
    entry.domain_bitmap.extend_from_slice(bitmap);
    ResidentDnsDomainRoutingUpdatePlan {
        key: key.clone(),
        ips: entry.ips.iter().copied().map(ip_to_key).collect(),
        entry,
        restore_only,
    }
}

#[cfg(test)]
#[path = "../tests/unit/domain_routing/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::{
    ResidentDomainRoutingMapApply, apply_resident_domain_routing_event_in_memory,
};
