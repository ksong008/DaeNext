use std::collections::{BTreeMap, BTreeSet, hash_map::RandomState};
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
};

use dae_resident_core::ResidentDnsResourceProfile;
use dae_resident_transport::{
    ProxyDnsRequestContext, ProxyDnsRequestFailure, ProxyDnsRequestStage,
};

use crate::unix_now;
use dae_dns::{DnsCacheEntry, DnsCacheKey, DnsCacheStats, DnsPacketView};

mod reload;
pub use self::reload::ResidentDnsRuntimeCacheSnapshot;
mod deadline_index;
use self::deadline_index::{ResidentDnsCacheDeadline, ResidentDnsCacheDeadlineIndex};
mod maintenance;
use self::maintenance::lock_cache_shard;

const DNS_RUNTIME_CACHE_SWEEP_INTERVAL_SECS: i64 = 60;
const DNS_RUNTIME_CACHE_BYTES_PER_SLOT: usize = 1024;
const DNS_RUNTIME_CACHE_MIN_SHARD_BYTES: usize = 16 * 1024;
const DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES: usize = 4 * 1024;

#[derive(Debug)]
pub struct ResidentDnsRuntimeCache {
    shards: Vec<Mutex<ResidentDnsRuntimeCacheState>>,
    shard_hasher: RandomState,
    next_sweep: AtomicI64,
    maintenance_running: AtomicBool,
    deadline_changed: tokio::sync::Notify,
    flight_followers_joined: AtomicU64,
    stale_hits: AtomicU64,
    upstream_exchanges: AtomicU64,
    stale_retention: i64,
    inflight: Mutex<BTreeMap<ResidentDnsResponseCacheKey, Arc<ResidentDnsFlightState>>>,
    cache_entry_limit: usize,
    flight_entry_limit: usize,
    flight_follower_limit: usize,
    flight_retained_budget: Arc<ResidentDnsFlightRetainedBudget>,
}

impl Default for ResidentDnsRuntimeCache {
    fn default() -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self {
            shards: Self::new_shards(resources.dns_cache_entry_limit()),
            shard_hasher: RandomState::new(),
            next_sweep: AtomicI64::new(0),
            maintenance_running: AtomicBool::new(false),
            deadline_changed: tokio::sync::Notify::new(),
            flight_followers_joined: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            upstream_exchanges: AtomicU64::new(0),
            stale_retention: 0,
            inflight: Mutex::new(BTreeMap::new()),
            cache_entry_limit: resources.dns_cache_entry_limit(),
            flight_entry_limit: resources.flight_entry_limit(),
            flight_follower_limit: resources.flight_followers_per_entry(),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                resources.flight_retained_bytes(),
            )),
        }
    }
}

#[derive(Debug, Default)]
struct ResidentDnsRuntimeCacheState {
    entries: BTreeMap<ResidentDnsResponseCacheKey, ResidentDnsStoredCacheEntry>,
    deadlines: ResidentDnsCacheDeadlineIndex,
    stats: DnsCacheStats,
    next_sweep_unix: i64,
    retained_bytes: usize,
    capacity_evictions: u64,
    stale_candidates: BTreeSet<(i64, Arc<ResidentDnsResponseCacheKey>)>,
}

#[derive(Debug)]
struct ResidentDnsStoredCacheEntry {
    entry: Arc<DnsCacheEntry>,
    deadline: ResidentDnsCacheDeadline,
    bytes: usize,
    stale_until: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ResidentDnsResponseCacheKey {
    base: DnsCacheKey,
    scope: ResidentDnsResponseCacheScope,
    reuse: Option<dae_dns::DnsRequestReuse>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ResidentDnsResponseCacheScope {
    Reject,
    AsIs {
        original_dst: SocketAddr,
    },
    Upstream {
        index: u8,
        scheme: &'static str,
        authority: Arc<str>,
        path: Arc<str>,
    },
}

impl ResidentDnsResponseCacheKey {
    pub fn new(base: DnsCacheKey, scope: ResidentDnsResponseCacheScope) -> Self {
        Self {
            base,
            scope,
            reuse: Some(dae_dns::DnsRequestReuse::default()),
        }
    }

    pub fn with_request(mut self, request: &DnsPacketView<'_>) -> Self {
        self.reuse = dae_dns::DnsRequestReuse::from_request(request);
        self
    }

    pub fn with_base(&self, base: DnsCacheKey) -> Self {
        Self {
            base,
            scope: self.scope.clone(),
            reuse: self.reuse.clone(),
        }
    }

    fn first_for_base(base: &DnsCacheKey) -> Self {
        Self {
            base: base.clone(),
            scope: ResidentDnsResponseCacheScope::Reject,
            reuse: None,
        }
    }
}

impl ResidentDnsResponseCacheScope {
    pub fn upstream(index: u8, scheme: &'static str, authority: &str, path: &str) -> Self {
        Self::Upstream {
            index,
            scheme,
            authority: authority.into(),
            path: path.into(),
        }
    }
}

#[derive(Debug)]
struct ResidentDnsFlightState {
    outcome: Mutex<Option<Arc<ResidentDnsFlightOutcome>>>,
    notify: tokio::sync::Notify,
    followers: AtomicUsize,
}

impl ResidentDnsFlightState {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            notify: tokio::sync::Notify::new(),
            followers: AtomicUsize::new(0),
        }
    }
}

#[derive(Debug)]
struct ResidentDnsFlightOutcome {
    leader_terminated: bool,
    result: Result<Arc<[u8]>, Arc<str>>,
    _retained: Option<ResidentDnsFlightRetainedLease>,
}

#[derive(Debug)]
struct ResidentDnsFlightRetainedBudget {
    current: AtomicUsize,
    limit: usize,
}

impl ResidentDnsFlightRetainedBudget {
    fn new(limit: usize) -> Self {
        Self {
            current: AtomicUsize::new(0),
            limit: limit.max(1),
        }
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<ResidentDnsFlightRetainedLease> {
        let bytes = bytes.max(1);
        self.current
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|next| *next <= self.limit)
            })
            .ok()?;
        Some(ResidentDnsFlightRetainedLease {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

#[derive(Debug)]
struct ResidentDnsFlightRetainedLease {
    budget: Arc<ResidentDnsFlightRetainedBudget>,
    bytes: usize,
}

impl Drop for ResidentDnsFlightRetainedLease {
    fn drop(&mut self) {
        let _ = self
            .budget
            .current
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(self.bytes))
            });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResidentDnsFlightRole {
    Leader,
    DetachedLeader,
    Follower,
}

#[derive(Debug)]
pub enum ResidentDnsFlightWaitError {
    LeaderTerminated,
    Failed(String),
}

impl std::fmt::Display for ResidentDnsFlightWaitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LeaderTerminated => {
                formatter.write_str("resident DNS flight leader ended before publishing a result")
            }
            Self::Failed(error) => formatter.write_str(error),
        }
    }
}

pub struct ResidentDnsFlightPermit<'a> {
    cache: &'a ResidentDnsRuntimeCache,
    key: ResidentDnsResponseCacheKey,
    state: Arc<ResidentDnsFlightState>,
    role: ResidentDnsFlightRole,
    published: bool,
}

impl ResidentDnsRuntimeCache {
    pub(crate) fn with_stale_retention(seconds: u32) -> Self {
        Self {
            stale_retention: i64::from(seconds),
            ..Self::default()
        }
    }

    pub(crate) fn record_upstream_exchange(&self) {
        self.upstream_exchanges.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stale_enabled(&self) -> bool {
        self.stale_retention != 0
    }

    pub(crate) fn stale_response(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
    ) -> Option<Vec<u8>> {
        if !self.stale_enabled() || key.reuse.is_none() {
            return None;
        }
        let now = unix_now();
        let entry = {
            let state = lock_cache_shard(self.shard(&key.base));
            let stored = state.entries.get(key)?;
            if stored.entry.deadline_unix > now || stored.stale_until? <= now {
                return None;
            }
            Arc::clone(&stored.entry)
        };
        let mut response = entry.fill_packed_response(request.id())?;
        dae_dns::restore_dns_response_for_request(request, &mut response).ok()?;
        dae_dns::cap_dns_response_ttls(&mut response, 0).ok()?;
        self.stale_hits.fetch_add(1, Ordering::Relaxed);
        Some(response)
    }

    pub(crate) fn discard_response(&self, key: &ResidentDnsResponseCacheKey) {
        let mut state = lock_cache_shard(self.shard(&key.base));
        remove_cache_entry_shared(&mut state, key);
    }

    fn new_shards(limit: usize) -> Vec<Mutex<ResidentDnsRuntimeCacheState>> {
        let count = if limit < 64 { 1 } else { 16 };
        (0..count).map(|_| Mutex::default()).collect()
    }

    fn shard_index(&self, key: &DnsCacheKey) -> usize {
        (self.shard_hasher.hash_one(key) as usize) % self.shards.len()
    }

    fn shard(&self, key: &DnsCacheKey) -> &Mutex<ResidentDnsRuntimeCacheState> {
        &self.shards[self.shard_index(key)]
    }

    fn shard_limit(&self, key: &DnsCacheKey) -> usize {
        // Fixed shares bound per-shard memory and keep hits independent. A hot
        // working set can evict early; unused shares are not borrowed globally.
        self.cache_entry_limit / self.shards.len()
            + usize::from(self.shard_index(key) < self.cache_entry_limit % self.shards.len())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_cache_entry_limit(cache_entry_limit: usize) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self {
            shards: Self::new_shards(cache_entry_limit.max(1)),
            shard_hasher: RandomState::new(),
            next_sweep: AtomicI64::new(0),
            maintenance_running: AtomicBool::new(false),
            deadline_changed: tokio::sync::Notify::new(),
            flight_followers_joined: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            upstream_exchanges: AtomicU64::new(0),
            stale_retention: 0,
            inflight: Mutex::new(BTreeMap::new()),
            cache_entry_limit: cache_entry_limit.max(1),
            flight_entry_limit: resources.flight_entry_limit(),
            flight_follower_limit: resources.flight_followers_per_entry(),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                resources.flight_retained_bytes(),
            )),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_flight_entry_limit(flight_entry_limit: usize) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self::with_flight_limits(
            flight_entry_limit,
            resources.flight_followers_per_entry(),
            resources.flight_retained_bytes(),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_flight_limits(
        flight_entry_limit: usize,
        flight_follower_limit: usize,
        flight_retained_bytes: usize,
    ) -> Self {
        let resources = ResidentDnsResourceProfile::selected();
        Self {
            shards: Self::new_shards(resources.dns_cache_entry_limit()),
            shard_hasher: RandomState::new(),
            next_sweep: AtomicI64::new(0),
            maintenance_running: AtomicBool::new(false),
            deadline_changed: tokio::sync::Notify::new(),
            flight_followers_joined: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            upstream_exchanges: AtomicU64::new(0),
            stale_retention: 0,
            inflight: Mutex::new(BTreeMap::new()),
            cache_entry_limit: resources.dns_cache_entry_limit(),
            flight_entry_limit: flight_entry_limit.max(1),
            flight_follower_limit: flight_follower_limit.max(1),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                flight_retained_bytes,
            )),
        }
    }

    pub fn begin_flight(
        &self,
        key: ResidentDnsResponseCacheKey,
    ) -> Result<ResidentDnsFlightPermit<'_>, String> {
        let mut inflight = self.lock_flights();
        let (state, role) = if key.reuse.is_none() {
            (
                Arc::new(ResidentDnsFlightState::new()),
                ResidentDnsFlightRole::DetachedLeader,
            )
        } else {
            match inflight.get(&key) {
                Some(state) => {
                    state
                        .followers
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |followers| {
                            (followers < self.flight_follower_limit).then_some(followers + 1)
                        })
                        .map_err(|_| {
                            format!(
                                "resident DNS flight follower limit reached: limit={}",
                                self.flight_follower_limit
                            )
                        })?;
                    self.flight_followers_joined.fetch_add(1, Ordering::Relaxed);
                    (Arc::clone(state), ResidentDnsFlightRole::Follower)
                }
                None => {
                    let state = Arc::new(ResidentDnsFlightState::new());
                    if inflight.len() >= self.flight_entry_limit {
                        (state, ResidentDnsFlightRole::DetachedLeader)
                    } else {
                        inflight.insert(key.clone(), Arc::clone(&state));
                        (state, ResidentDnsFlightRole::Leader)
                    }
                }
            }
        };
        Ok(ResidentDnsFlightPermit {
            cache: self,
            key,
            state,
            role,
            published: false,
        })
    }

    fn lock_flights(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<ResidentDnsResponseCacheKey, Arc<ResidentDnsFlightState>>>
    {
        // Entries contain valid Arc identities; retain live leaders/followers
        // and their budgets instead of resetting coordination as a cache shard.
        let flights = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.inflight.clear_poison();
        flights
    }

    pub fn lookup_response_into(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
        ignore_fixed_ttl: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, String> {
        self.lookup_response_into_with_udp_limit(key, request, ignore_fixed_ttl, false, out)
    }

    pub fn lookup_udp_response_into(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
        ignore_fixed_ttl: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, String> {
        self.lookup_response_into_with_udp_limit(key, request, ignore_fixed_ttl, true, out)
    }

    fn lookup_response_into_with_udp_limit(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
        ignore_fixed_ttl: bool,
        udp_limit: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, String> {
        if key.reuse != dae_dns::DnsRequestReuse::from_request(request) {
            out.clear();
            return Ok(false);
        }
        self.lookup_for_current_request(key, request, ignore_fixed_ttl, udp_limit, out)
    }

    /// The caller derived `key`, including its reuse attributes, from `request`.
    pub(crate) fn lookup_for_current_request(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
        ignore_fixed_ttl: bool,
        udp_limit: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, String> {
        out.clear();
        if key.reuse.is_none() {
            return Ok(false);
        }
        let now_unix = unix_now();
        // The hit linearizes while the entry is valid under the lock. Readers
        // own only an Arc snapshot; packet restoration and UDP fitting do not
        // serialize other cache users or mutate the stored response.
        let entry = {
            let mut state = lock_cache_shard(self.shard(&key.base));
            lookup_scoped_response_snapshot(&mut state, now_unix, key, ignore_fixed_ttl)
        };
        let Some(entry) = entry else {
            return Ok(false);
        };
        if entry.fill_packed_response_into(request.id(), out).is_none() {
            return Ok(false);
        }
        if dae_dns::restore_dns_response_for_request(request, out).is_err() {
            out.clear();
            return Ok(false);
        }
        let remaining = entry
            .lookup_deadline(ignore_fixed_ttl)
            .saturating_sub(now_unix)
            .clamp(0, i64::from(u32::MAX)) as u32;
        dae_dns::cap_dns_response_ttls(out, remaining)
            .map_err(|e| format!("age cached DNS TTLs: {e}"))?;
        if udp_limit {
            let response = std::mem::take(out);
            *out = crate::udp_response::fit_udp_response(request, response)
                .map_err(|error| format!("fit cached DNS response to request: {error}"))?;
        }
        Ok(true)
    }

    pub fn lookup_key_has_any_ip(
        &self,
        key: &DnsCacheKey,
        ignore_fixed_ttl: bool,
    ) -> Result<bool, String> {
        let now_unix = unix_now();
        let mut state = lock_cache_shard(self.shard(key));
        if !self.maintenance_running.load(Ordering::Relaxed) {
            sweep_expired_if_due(&mut state, now_unix);
        }
        let first_scoped_key = ResidentDnsResponseCacheKey::first_for_base(key);
        Ok(state
            .entries
            .range(first_scoped_key..)
            .take_while(|(candidate, _)| &candidate.base == key)
            .any(|(_, stored)| {
                stored.entry.lookup_deadline(ignore_fixed_ttl) > now_unix && stored.entry.has_any_ip
            }))
    }

    pub fn insert_response(
        &self,
        now_unix: i64,
        key: ResidentDnsResponseCacheKey,
        mut entry: DnsCacheEntry,
    ) -> Result<(), String> {
        if key.reuse.is_none() {
            return Ok(());
        }
        if entry.packed_response.len() > DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES {
            if self.stale_enabled() {
                self.discard_response(&key);
            }
            return Ok(());
        }
        if !dae_dns::parse_dns_cache_key_view(&entry.route_owner_key)
            .is_some_and(|owner| key.base.matches_view(owner))
        {
            entry.route_owner_key = key.base.to_string();
        }
        let stale_until = (self.stale_enabled()
            && entry.deadline_unix > now_unix
            && is_positive_response(&key, &entry))
        .then(|| entry.deadline_unix.saturating_add(self.stale_retention));
        self.store_response(now_unix, key, Arc::new(entry), stale_until, false);
        Ok(())
    }

    fn store_response(
        &self,
        now_unix: i64,
        key: ResidentDnsResponseCacheKey,
        entry: Arc<DnsCacheEntry>,
        stale_until: Option<i64>,
        restore: bool,
    ) -> bool {
        let limit = self.shard_limit(&key.base);
        let byte_limit =
            (limit * DNS_RUNTIME_CACHE_BYTES_PER_SLOT).max(DNS_RUNTIME_CACHE_MIN_SHARD_BYTES);
        let mut bytes = cache_entry_bytes(&key, &entry);
        if stale_until.is_some() {
            bytes += size_of::<(i64, Arc<ResidentDnsResponseCacheKey>)>();
        }
        if bytes > byte_limit {
            return false;
        }
        let active = self.maintenance_running.load(Ordering::Relaxed);
        if !active && !restore {
            self.sweep_all_if_due(now_unix);
        }
        let mut state = lock_cache_shard(self.shard(&key.base));
        if restore && state.entries.contains_key(&key) {
            return false;
        }
        if !active {
            sweep_expired_if_due(&mut state, now_unix);
        }
        // A restored answer that is only available for fallback must not
        // displace fresh entries when the destination is already full.
        if restore
            && entry.cache_expires_at() <= now_unix
            && (state.entries.len() >= limit || state.retained_bytes > byte_limit - bytes)
        {
            return false;
        }
        let previous_deadline = state.deadlines.next_expiry();
        remove_cache_entry_shared(&mut state, &key);
        evict_entries(&mut state, now_unix, limit, byte_limit - bytes);
        insert_cache_entry(&mut state, key, entry, bytes, stale_until);
        let earlier = previous_deadline
            .is_none_or(|old| state.deadlines.next_expiry().is_some_and(|new| new < old));
        drop(state);
        if earlier {
            self.deadline_changed.notify_one();
        }
        true
    }

    pub fn remove_base_key(&self, key: &DnsCacheKey) -> Result<Vec<DnsCacheEntry>, String> {
        Ok(self
            .remove_base_key_shared(key)
            .into_iter()
            .map(|entry| Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()))
            .collect())
    }

    pub(crate) fn discard_base_key(&self, key: &DnsCacheKey) -> Result<usize, String> {
        Ok(self.remove_base_key_shared(key).len())
    }

    fn remove_base_key_shared(&self, key: &DnsCacheKey) -> Vec<Arc<DnsCacheEntry>> {
        let mut state = lock_cache_shard(self.shard(key));
        let first_scoped_key = ResidentDnsResponseCacheKey::first_for_base(key);
        let scoped_keys = state
            .entries
            .range(first_scoped_key..)
            .map(|(candidate, _)| candidate)
            .take_while(|candidate| &candidate.base == key)
            .cloned()
            .collect::<Vec<_>>();
        let mut removed = Vec::with_capacity(scoped_keys.len());
        for scoped_key in scoped_keys {
            if let Some(entry) = remove_cache_entry_shared(&mut state, &scoped_key) {
                removed.push(entry);
            }
        }
        state.stats.remove_callback_total += removed.len() as u64;
        removed
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn flight_follower_count(&self) -> usize {
        self.lock_flights()
            .values()
            .map(|state| state.followers.load(Ordering::Acquire))
            .sum()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn inflight_len(&self) -> usize {
        self.inflight
            .lock()
            .map(|inflight| inflight.len())
            .unwrap_or(0)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn flight_retained_bytes(&self) -> usize {
        self.flight_retained_budget.current.load(Ordering::Acquire)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn entry_len(&self) -> usize {
        self.shards
            .iter()
            .map(lock_cache_shard)
            .map(|state| state.entries.len())
            .sum()
    }

    pub fn entry_count(&self) -> Result<usize, String> {
        let now_unix = unix_now();
        let mut count = 0;
        for shard in &self.shards {
            let mut state = lock_cache_shard(shard);
            if !self.maintenance_running.load(Ordering::Relaxed) {
                sweep_expired_if_due(&mut state, now_unix);
            }
            count += state.entries.len();
        }
        Ok(count)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn deadline_len(&self) -> usize {
        self.shards
            .iter()
            .map(lock_cache_shard)
            .map(|state| state.deadlines.len())
            .sum()
    }

    pub fn cache_metrics(&self) -> serde_json::Value {
        let mut entries = 0;
        let mut bytes = 0;
        let mut hits = 0;
        let mut expired = 0;
        let mut capacity = 0;
        for state in self.shards.iter().map(lock_cache_shard) {
            entries += state.entries.len();
            bytes += state.retained_bytes;
            hits += state.stats.hit_total;
            expired += state.stats.expired_removal_total;
            capacity += state.capacity_evictions;
        }
        serde_json::json!({
            "entries": entries, "retainedBytes": bytes, "freshHits": hits,
            "expiredRemovals": expired, "capacityEvictions": capacity,
            "flightFollowersJoined": self.flight_followers_joined.load(Ordering::Relaxed),
            "staleHits": self.stale_hits.load(Ordering::Relaxed),
            "upstreamExchanges": self.upstream_exchanges.load(Ordering::Relaxed),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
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

fn lookup_scoped_response_snapshot(
    state: &mut ResidentDnsRuntimeCacheState,
    now_unix: i64,
    key: &ResidentDnsResponseCacheKey,
    ignore_fixed_ttl: bool,
) -> Option<Arc<DnsCacheEntry>> {
    let stored = state.entries.get(key)?;
    if stored.entry.lookup_deadline(ignore_fixed_ttl) > now_unix {
        state.stats.hit_total += 1;
        return Some(Arc::clone(&stored.entry));
    }
    if stored.deadline.expires_at <= now_unix {
        remove_cache_entry_shared(state, key);
        state.stats.expired_removal_total += 1;
        state.stats.remove_callback_total += 1;
    }
    None
}

fn evict_entries(
    state: &mut ResidentDnsRuntimeCacheState,
    now_unix: i64,
    cache_entry_limit: usize,
    remaining_bytes: usize,
) {
    while state.entries.len() >= cache_entry_limit.max(1) || state.retained_bytes > remaining_bytes
    {
        let Some(oldest) = state.deadlines.first() else {
            break;
        };
        let expired = oldest.expires_at <= now_unix;
        let stale = state
            .stale_candidates
            .first()
            .filter(|(deadline, _)| !expired && *deadline <= now_unix);
        let key = Arc::clone(stale.map_or(&oldest.key, |(_, key)| key));
        let evict_stale = stale.is_some();
        if remove_cache_entry_shared(state, &key).is_none() {
            // Discard a dangling index entry and retry without charging an eviction.
            if evict_stale {
                state.stale_candidates.pop_first();
            } else {
                state.deadlines.pop_expired(i64::MAX);
            }
            continue;
        }
        state.stats.remove_callback_total += 1;
        if expired {
            state.stats.expired_removal_total += 1;
        } else {
            state.capacity_evictions += 1;
        }
    }
}

fn sweep_expired_if_due(state: &mut ResidentDnsRuntimeCacheState, now_unix: i64) {
    if now_unix < state.next_sweep_unix {
        return;
    }
    remove_expired_entries(state, now_unix);
    state.next_sweep_unix = now_unix.saturating_add(DNS_RUNTIME_CACHE_SWEEP_INTERVAL_SECS);
}

fn remove_expired_entries(state: &mut ResidentDnsRuntimeCacheState, now_unix: i64) {
    remove_expired_batch(state, now_unix, usize::MAX);
}

fn remove_expired_batch(state: &mut ResidentDnsRuntimeCacheState, now_unix: i64, limit: usize) {
    let mut removed = 0_usize;
    for _ in 0..limit {
        let Some(deadline) = state.deadlines.pop_expired(now_unix) else {
            break;
        };
        if state
            .entries
            .get(deadline.key.as_ref())
            .is_some_and(|stored| stored.deadline == deadline)
        {
            remove_cache_entry_shared(state, deadline.key.as_ref());
            removed += 1;
        }
    }
    state.stats.expired_removal_total += removed as u64;
    state.stats.remove_callback_total += removed as u64;
}

fn is_positive_response(key: &ResidentDnsResponseCacheKey, entry: &DnsCacheEntry) -> bool {
    DnsPacketView::parse(&entry.packed_response).is_ok_and(|packet| {
        packet.packet()[3] & 0x0f == 0
            && packet
                .answers()
                .any(|answer| answer.is_ok_and(|rr| rr.qtype() == key.base.qtype))
    })
}

fn cache_entry_bytes(key: &ResidentDnsResponseCacheKey, entry: &DnsCacheEntry) -> usize {
    let scope_bytes = match &key.scope {
        ResidentDnsResponseCacheScope::Upstream {
            authority, path, ..
        } => authority.len() + path.len(),
        _ => 0,
    };
    // Charge both ordered indexes, the shared entry, and the owned buffers.
    // Node slack and allocator overhead are measured separately by RSS.
    size_of::<ResidentDnsResponseCacheKey>() * 2
        + size_of::<ResidentDnsStoredCacheEntry>()
        + size_of::<ResidentDnsCacheDeadline>()
        + size_of::<DnsCacheEntry>()
        + key.base.qname.capacity() * 2
        + scope_bytes
        + entry.route_owner_key.capacity()
        + entry.ips.capacity() * size_of::<std::net::IpAddr>()
        + entry.domain_bitmap.capacity() * size_of::<u32>()
        + entry.packed_response.capacity()
}

fn insert_cache_entry(
    state: &mut ResidentDnsRuntimeCacheState,
    key: ResidentDnsResponseCacheKey,
    entry: Arc<DnsCacheEntry>,
    bytes: usize,
    stale_until: Option<i64>,
) {
    let physical_expiry = entry.cache_expires_at().max(stale_until.unwrap_or(0));
    let deadline = state.deadlines.insert(key.clone(), physical_expiry);
    if stale_until.is_some() {
        state
            .stale_candidates
            .insert((entry.cache_expires_at(), Arc::clone(&deadline.key)));
    }
    state.retained_bytes += bytes;
    state.entries.insert(
        key,
        ResidentDnsStoredCacheEntry {
            entry,
            deadline,
            bytes,
            stale_until,
        },
    );
}

fn remove_cache_entry_shared(
    state: &mut ResidentDnsRuntimeCacheState,
    key: &ResidentDnsResponseCacheKey,
) -> Option<Arc<DnsCacheEntry>> {
    let stored = state.entries.remove(key)?;
    state.deadlines.remove(&stored.deadline);
    if stored.stale_until.is_some() {
        state.stale_candidates.remove(&(
            stored.entry.cache_expires_at(),
            Arc::clone(&stored.deadline.key),
        ));
    }
    state.retained_bytes -= stored.bytes;
    Some(stored.entry)
}

impl ResidentDnsFlightPermit<'_> {
    pub fn is_leader(&self) -> bool {
        matches!(
            self.role,
            ResidentDnsFlightRole::Leader | ResidentDnsFlightRole::DetachedLeader
        )
    }

    pub async fn wait(
        &self,
        context: ProxyDnsRequestContext,
        request_id: u16,
    ) -> Result<Vec<u8>, String> {
        self.wait_recoverable(context, request_id)
            .await
            .map_err(|error| error.to_string())
    }

    pub async fn wait_recoverable(
        &self,
        context: ProxyDnsRequestContext,
        request_id: u16,
    ) -> Result<Vec<u8>, ResidentDnsFlightWaitError> {
        use ResidentDnsFlightWaitError::{Failed, LeaderTerminated};
        if self.is_leader() {
            return Err(Failed(
                "resident DNS flight leader cannot wait for itself".to_owned(),
            ));
        }
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(outcome) = self.outcome().map_err(Failed)? {
                if outcome.leader_terminated {
                    return Err(LeaderTerminated);
                }
                return restore_flight_response_id(outcome, request_id).map_err(Failed);
            }
            context
                .run(
                    ProxyDnsRequestStage::Queued,
                    ProxyDnsRequestFailure::Cancelled,
                    async {
                        notified.await;
                        Ok::<(), std::convert::Infallible>(())
                    },
                )
                .await
                .map_err(|error| Failed(error.to_string()))?;
        }
    }

    pub fn publish(&mut self, result: Result<&[u8], &str>) -> Result<(), String> {
        if !self.is_leader() {
            return Err("resident DNS flight follower cannot publish".to_owned());
        }
        if self.published {
            return Err("resident DNS flight outcome was already published".to_owned());
        }
        // Registration and removal use the same lock. Once removed, no new
        // follower can join this state; existing followers may only disappear.
        self.remove_registry_entry();
        if self.state.followers.load(Ordering::Acquire) == 0 {
            self.published = true;
            return Ok(());
        }
        let bytes = match &result {
            Ok(response) => response.len(),
            Err(error) => error.len(),
        };
        let (result, retained) = match self.cache.flight_retained_budget.try_reserve(bytes) {
            Some(retained) => (
                result.map(Arc::<[u8]>::from).map_err(Arc::<str>::from),
                Some(retained),
            ),
            None => (
                Err(Arc::from(
                    "resident DNS flight retained response byte limit reached",
                )),
                None,
            ),
        };
        self.publish_outcome(Arc::new(ResidentDnsFlightOutcome {
            leader_terminated: false,
            result,
            _retained: retained,
        }))
    }

    fn outcome(&self) -> Result<Option<Arc<ResidentDnsFlightOutcome>>, String> {
        self.state
            .outcome
            .lock()
            .map(|outcome| outcome.clone())
            .map_err(|_| "resident DNS flight outcome lock poisoned".to_owned())
    }

    fn publish_outcome(&mut self, outcome: Arc<ResidentDnsFlightOutcome>) -> Result<(), String> {
        let mut poisoned = false;
        {
            let mut current = match self.state.outcome.lock() {
                Ok(current) => current,
                Err(error) => {
                    poisoned = true;
                    error.into_inner()
                }
            };
            if current.is_some() && !poisoned {
                return Err("resident DNS flight outcome was already published".to_owned());
            }
            *current = if poisoned {
                Some(Arc::new(ResidentDnsFlightOutcome {
                    leader_terminated: false,
                    result: Err(Arc::from("resident DNS flight outcome lock poisoned")),
                    _retained: None,
                }))
            } else {
                Some(outcome)
            };
        }
        self.published = true;
        self.state.notify.notify_waiters();
        self.remove_registry_entry();
        if poisoned {
            Err("resident DNS flight outcome lock poisoned".to_owned())
        } else {
            Ok(())
        }
    }

    fn remove_registry_entry(&self) {
        if self.role == ResidentDnsFlightRole::DetachedLeader {
            return;
        }
        let mut inflight = self.cache.lock_flights();
        if inflight
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.state))
        {
            inflight.remove(&self.key);
        }
    }
}

fn restore_flight_response_id(
    outcome: Arc<ResidentDnsFlightOutcome>,
    request_id: u16,
) -> Result<Vec<u8>, String> {
    let response = outcome.result.as_ref().map_err(|error| error.to_string())?;
    if response.len() < 2 {
        return Err("resident DNS flight response is too short to restore request id".to_owned());
    }
    let mut response = response.to_vec();
    response[0..2].copy_from_slice(&request_id.to_be_bytes());
    Ok(response)
}

impl Drop for ResidentDnsFlightPermit<'_> {
    fn drop(&mut self) {
        if self.role == ResidentDnsFlightRole::Follower {
            let _ =
                self.state
                    .followers
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |followers| {
                        Some(followers.saturating_sub(1))
                    });
        }
        if !self.is_leader() || self.published {
            return;
        }
        // Remove the old identity before waking followers. They may immediately
        // elect one replacement, and this Drop must never erase that entry.
        self.remove_registry_entry();
        let mut outcome = self
            .state
            .outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if outcome.is_none() {
            *outcome = Some(Arc::new(ResidentDnsFlightOutcome {
                leader_terminated: true,
                result: Err(Arc::<str>::from(
                    "resident DNS flight leader ended before publishing a result",
                )),
                _retained: None,
            }));
        }
        drop(outcome);
        self.state.notify.notify_waiters();
        self.remove_registry_entry();
    }
}

#[cfg(test)]
mod poison_tests;
