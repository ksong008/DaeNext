use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, hash_map::RandomState};
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
};

use ::lifecycle::ResidentDnsResourceProfile;
use ::transport::{ProxyDnsRequestContext, ProxyDnsRequestFailure, ProxyDnsRequestStage};

use crate::unix_now;
use dns::{DnsCacheEntry, DnsCacheKey, DnsCacheStats, DnsPacketView};

mod publication;
pub(crate) use publication::Publication;
mod reload;
pub use self::reload::ResidentDnsRuntimeCacheSnapshot;
mod deadline_index;
use self::deadline_index::{ResidentDnsCacheDeadline, ResidentDnsCacheDeadlineIndex};
mod maintenance;
use self::maintenance::lock_cache_shard;

mod buckets;
mod entries;
mod wire;
use wire::WireLayout;
mod flight;
use self::entries::{
    cache_entry_bytes, evict_entries, insert_cache_entry, is_positive_response,
    lookup_scoped_response_snapshot, remove_cache_entry_shared, sweep_expired_if_due,
};

const DNS_RUNTIME_CACHE_SWEEP_INTERVAL_SECS: i64 = 60;
const DNS_RUNTIME_CACHE_BYTES_PER_SLOT: usize = 1024;
const DNS_RUNTIME_CACHE_MIN_SHARD_BYTES: usize = 16 * 1024;
pub(crate) const DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES: usize = 4 * 1024;

type FlightMap = BTreeMap<ResidentDnsResponseCacheKey, Arc<ResidentDnsFlightState>>;
const FLIGHT_SHARDS: usize = 16;

#[derive(Default, Debug)]
pub(crate) struct CacheActivity {
    pub(crate) wire_sizes: [AtomicU64; 6],
    pub(crate) wire_bytes: AtomicU64,
    first_hits: AtomicU64,
    first_misses: AtomicU64,
    pub(crate) misses: AtomicU64,
    pub(crate) recheck_hits: AtomicU64,
    pub(crate) route_repairs: AtomicU64,
    pub(crate) route_write_failures: AtomicU64,
    pub(crate) oversized: AtomicU64,
    pub(crate) refreshing: AtomicU64,
    pub(crate) prefetch_queued: AtomicU64,
    pub(crate) prefetch_success: AtomicU64,
    pub(crate) prefetch_skipped: AtomicU64,
    pub(crate) prefetch_failed: AtomicU64,
    pub(crate) races: AtomicU64,
    pub(crate) secondary_started: AtomicU64,
    pub(crate) secondary_wins: AtomicU64,
    pub(crate) upstream_truncated: AtomicU64,
}

#[derive(Debug)]
pub struct ResidentDnsRuntimeCache {
    failures: Mutex<BTreeMap<ResidentDnsResponseCacheKey, std::time::Instant>>,
    publications: publication::Registry,
    shards: Vec<Mutex<ResidentDnsRuntimeCacheState>>,
    shard_hasher: RandomState,
    next_sweep: AtomicI64,
    maintenance_running: AtomicBool,
    deadline_changed: tokio::sync::Notify,
    flight_followers_joined: AtomicU64,
    stale_hits: AtomicU64,
    pub(crate) activity: CacheActivity,
    upstream_exchanges: AtomicU64,
    stale_retention: i64,
    inflight: [Mutex<FlightMap>; FLIGHT_SHARDS],
    registered_flights: AtomicUsize,
    cache_entry_limit: usize,
    flight_entry_limit: usize,
    flight_follower_limit: usize,
    flight_retained_budget: Arc<ResidentDnsFlightRetainedBudget>,
}

impl Default for ResidentDnsRuntimeCache {
    fn default() -> Self {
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
            flight_entry_limit: resources.flight_entry_limit(),
            flight_follower_limit: resources.flight_followers_per_entry(),
            flight_retained_budget: Arc::new(ResidentDnsFlightRetainedBudget::new(
                resources.flight_retained_bytes(),
            )),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreMode {
    Insert,
    Publish,
    Restore,
}

#[derive(Debug, Default)]
struct ResidentDnsRuntimeCacheState {
    entries: buckets::Buckets,
    access: u64,
    deadlines: ResidentDnsCacheDeadlineIndex,
    stats: DnsCacheStats,
    next_sweep_unix: i64,
    retained_bytes: usize,
    capacity_evictions: u64,
    byte_evictions: u64,
    stale_candidates: BTreeSet<(i64, Arc<ResidentDnsResponseCacheKey>)>,
}

#[derive(Debug)]
struct ResidentDnsStoredCacheEntry {
    access: u64,
    entry: Arc<DnsCacheEntry>,
    deadline: ResidentDnsCacheDeadline,
    bytes: usize,
    stale_until: Option<i64>,
    metadata: EntryMetadata,
    // Deliberately absent from reload snapshots. The new matcher must recheck.
    owner_epoch: u64,
    refresh_attempted: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct EntryMetadata {
    dependency_epoch: u64,
    layout: WireLayout,
    heat: u8,
    referenced: bool,
    refresh_at: Option<std::time::Instant>,
}

// Contains no mutable publication state. Epochs and conflicts must be
// evaluated only after the version and projection checks have succeeded.
pub(crate) struct PreparedResponse {
    key: ResidentDnsResponseCacheKey,
    layout: WireLayout,
    refresh_at: Option<std::time::Instant>,
    stale_until: Option<i64>,
}

pub(crate) struct RefreshGuard {
    pub(crate) cache: Arc<ResidentDnsRuntimeCache>,
    pub(crate) key: ResidentDnsResponseCacheKey,
    pub(crate) entry: Arc<dns::DnsCacheEntry>,
}

impl RefreshGuard {
    pub(crate) fn current(&self) -> bool {
        !::lifecycle::resident_memory_pressure() && self.cache.is_current(&self.key, &self.entry)
    }
}

#[derive(Clone)]
pub(crate) struct CacheHit {
    pub(crate) entry: Arc<DnsCacheEntry>,
    layout: WireLayout,
    pub(crate) refresh: bool,
    pub(crate) owner_epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ResidentDnsResponseCacheKey {
    pub(crate) base: DnsCacheKey,
    scope: ResidentDnsResponseCacheScope,
    reuse: Option<dns::DnsRequestReuse>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ResidentDnsResponseCacheScope {
    Reject,
    Emergency(u64),
    Group {
        ordered: bool,
        staggered: bool,
        upstreams: Arc<[Self]>,
    },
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
            reuse: Some(dns::DnsRequestReuse::default()),
        }
    }

    pub fn with_request(mut self, request: &DnsPacketView<'_>) -> Self {
        self.reuse = dns::DnsRequestReuse::from_request(request);
        self
    }

    pub(crate) fn reusable(&self) -> bool {
        self.reuse.is_some()
    }

    pub(crate) fn bypass_reuse(&mut self) {
        self.reuse = None;
    }

    pub(crate) fn emergency_epoch(&self) -> Option<u64> {
        match self.scope {
            ResidentDnsResponseCacheScope::Emergency(epoch) => Some(epoch),
            _ => None,
        }
    }

    pub(crate) fn recursive_answer(mut self) -> Self {
        self.reuse = self.reuse.map(dns::DnsRequestReuse::recursive_answer);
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

enum ResidentDnsFlightRole<'a> {
    Leader(Cow<'a, ResidentDnsResponseCacheKey>, &'a Mutex<FlightMap>),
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
    state: Arc<ResidentDnsFlightState>,
    role: ResidentDnsFlightRole<'a>,
    published: bool,
}

impl ResidentDnsRuntimeCache {
    pub(crate) fn configured(seconds: u32, size: u32) -> Self {
        let mut cache = Self::with_stale_retention(seconds);
        if size != 0 {
            cache.cache_entry_limit = size as usize;
            cache.shards = Self::new_shards(cache.cache_entry_limit);
        }
        cache
    }

    pub(crate) fn record_initial_lookup(&self, hit: bool) {
        let counter = if hit {
            &self.activity.first_hits
        } else {
            &self.activity.first_misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn with_stale_retention(seconds: u32) -> Self {
        Self {
            stale_retention: i64::from(seconds),
            ..Self::default()
        }
    }

    pub(crate) fn record_upstream_exchange(&self) {
        self.upstream_exchanges.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn suppress(&self, key: &ResidentDnsResponseCacheKey) {
        if key.reuse.is_none() {
            return;
        }
        if let Ok(mut failures) = self.failures.lock() {
            let now = std::time::Instant::now();
            if failures.len() >= 512 {
                failures.retain(|_, until| *until > now);
            }
            if failures.len() < 512 {
                failures
                    .entry(key.clone())
                    .or_insert(now + std::time::Duration::from_secs(2));
            }
        }
    }
    pub(crate) fn clear_failure(&self, key: &ResidentDnsResponseCacheKey) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(key);
        }
    }
    pub(crate) fn suppressed(&self, key: &ResidentDnsResponseCacheKey) -> bool {
        if let Ok(mut failures) = self.failures.lock()
            && let Some(&until) = failures.get(key)
        {
            if until > std::time::Instant::now() {
                return true;
            }
            failures.remove(key);
        }
        false
    }

    pub(crate) fn stale_enabled(&self) -> bool {
        self.stale_retention != 0
    }

    #[cfg(test)]
    pub(crate) fn stale_response(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
    ) -> Option<Vec<u8>> {
        self.stale_snapshot(key, request).map(|(_, wire, _)| wire)
    }

    pub(crate) fn service_addresses(
        &self,
        key: &ResidentDnsResponseCacheKey,
        now: i64,
    ) -> Option<Arc<DnsCacheEntry>> {
        let state = lock_cache_shard(self.shard(&key.base));
        let stored = state.entries.get(key)?;
        (stored.entry.deadline_unix > now
            && !stored.entry.ips.is_empty()
            && self.publications.valid(&key.base, stored))
        .then(|| stored.entry.clone())
    }

    pub(crate) fn still_stale(
        &self,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
        until: i64,
    ) -> bool {
        let now = unix_now();
        lock_cache_shard(self.shard(&key.base))
            .entries
            .get(key)
            .is_some_and(|s| {
                self.publications.valid(&key.base, s)
                    && Arc::ptr_eq(entry, &s.entry)
                    && now < until
                    && s.stale_until.is_some_and(|end| end >= until)
            })
    }

    pub(crate) fn stale_snapshot(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
    ) -> Option<(Arc<DnsCacheEntry>, Vec<u8>, i64)> {
        if !self.stale_enabled() || key.reuse.is_none() {
            return None;
        }
        let now = unix_now();
        let (entry, layout, until) = {
            let state = lock_cache_shard(self.shard(&key.base));
            let stored = state.entries.get(key)?;
            if !self.publications.valid(&key.base, stored)
                || stored.entry.deadline_unix > now
                || stored.stale_until? <= now
            {
                return None;
            }
            (
                Arc::clone(&stored.entry),
                stored.metadata.layout.clone(),
                stored.stale_until?.min(now + 5),
            )
        };
        let mut response = entry.fill_packed_response(request.id())?;
        layout.restore(request, &mut response, 0).then_some(())?;
        Some((entry, response, until))
    }

    pub(crate) fn count_stale(&self) {
        self.stale_hits.fetch_add(1, Ordering::Relaxed);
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
        (self
            .shard_hasher
            .hash_one((key.view_id, &key.qname, key.qtype, key.qclass)) as usize)
            % self.shards.len()
    }

    fn shard(&self, key: &DnsCacheKey) -> &Mutex<ResidentDnsRuntimeCacheState> {
        &self.shards[self.shard_index(key)]
    }

    fn shard_limit(&self, index: usize) -> usize {
        // Fixed shares bound per-shard memory and keep hits independent. A hot
        // working set can evict early; unused shares are not borrowed globally.
        self.cache_entry_limit / self.shards.len()
            + usize::from(index < self.cache_entry_limit % self.shards.len())
    }

    pub fn begin_flight(
        &self,
        key: ResidentDnsResponseCacheKey,
    ) -> Result<ResidentDnsFlightPermit<'_>, String> {
        self.acquire_flight(Cow::Owned(key))
    }

    pub(crate) fn acquire_flight<'a>(
        &'a self,
        key: Cow<'a, ResidentDnsResponseCacheKey>,
    ) -> Result<ResidentDnsFlightPermit<'a>, String> {
        let (state, role) = if key.reuse.is_none() {
            (
                Arc::new(ResidentDnsFlightState::new()),
                ResidentDnsFlightRole::DetachedLeader,
            )
        } else {
            let shard = self.flight_shard(&key);
            let mut inflight = Self::lock_flights(shard);
            match inflight.get(key.as_ref()) {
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
                    // Do not split the global limit among shards. A hot shard
                    // can use every free slot. The shard lock publishes identity.
                    if self
                        .registered_flights
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                            (n < self.flight_entry_limit).then_some(n + 1)
                        })
                        .is_err()
                    {
                        (state, ResidentDnsFlightRole::DetachedLeader)
                    } else {
                        inflight.insert(key.as_ref().clone(), Arc::clone(&state));
                        (state, ResidentDnsFlightRole::Leader(key, shard))
                    }
                }
            }
        };
        Ok(ResidentDnsFlightPermit {
            cache: self,
            state,
            role,
            published: false,
        })
    }

    fn flight_shard(&self, key: &ResidentDnsResponseCacheKey) -> &Mutex<FlightMap> {
        &self.inflight[self.shard_hasher.hash_one(&key.base) as usize % FLIGHT_SHARDS]
    }

    fn lock_flights(shard: &Mutex<FlightMap>) -> std::sync::MutexGuard<'_, FlightMap> {
        shard.lock().unwrap_or_else(|poisoned| {
            // Retain registered identities and their capacity after a panic.
            shard.clear_poison();
            poisoned.into_inner()
        })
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
        if key.reuse != dns::DnsRequestReuse::from_request(request) {
            out.clear();
            return Ok(false);
        }
        self.lookup_for_current_request(key, request, ignore_fixed_ttl, udp_limit, out)
            .map(|hit| hit.is_some())
    }

    /// The caller derived `key`, including its reuse attributes, from `request`.
    pub(crate) fn lookup_for_current_request(
        &self,
        key: &ResidentDnsResponseCacheKey,
        request: &DnsPacketView<'_>,
        ignore_fixed_ttl: bool,
        udp_limit: bool,
        out: &mut Vec<u8>,
    ) -> Result<Option<CacheHit>, String> {
        out.clear();
        if key.reuse.is_none() {
            return Ok(None);
        }
        let now_unix = unix_now();
        // The hit linearizes while the entry is valid under the lock. Readers
        // own only an Arc snapshot; packet restoration and UDP fitting do not
        // serialize other cache users or mutate the stored response.
        let entry = {
            let mut state = lock_cache_shard(self.shard(&key.base));
            lookup_scoped_response_snapshot(
                &mut state,
                now_unix,
                key,
                ignore_fixed_ttl,
                &self.publications,
            )
        };
        let Some(hit) = entry else {
            return Ok(None);
        };
        let entry = &hit.entry;
        if udp_limit && entry.packed_response.len() > 512 {
            let opt = crate::edns::inspect(request)?;
            if entry.packed_response.len() > crate::edns::Edns::limit(opt) {
                *out = crate::udp_response::truncated(request, opt, &entry.packed_response)?;
                return Ok(Some(hit));
            }
        }
        if entry.fill_packed_response_into(request.id(), out).is_none() {
            return Ok(None);
        }
        let remaining = entry
            .lookup_deadline(ignore_fixed_ttl)
            .saturating_sub(now_unix)
            .clamp(0, i64::from(u32::MAX)) as u32;
        if !hit.layout.restore(request, out, remaining) {
            out.clear();
            return Ok(None);
        }
        // Restoration patches fixed offsets only. The size check above
        // already truncated oversized UDP templates. Still reject malformed
        // OPTs on small packets passed via the standalone cache API.
        if udp_limit && out.len() <= 512 && request.packet()[10..12] != [0, 0] {
            crate::edns::inspect(request)?;
        }
        Ok(Some(hit))
    }

    // Return whether the exact scoped entry still needs to be removed.
    // The range scan already visits it if it exists, so a cold publication
    // can skip a second search in the same tree.
    fn discard_conflicting_answers(
        state: &mut ResidentDnsRuntimeCacheState,
        key: &ResidentDnsResponseCacheKey,
        entry: &DnsCacheEntry,
    ) -> bool {
        // The kernel owner is keyed by the question, while the answer cache
        // can have several upstream/EDNS views. Once an owner is superseded,
        // older views must not revive it after a later capacity eviction.
        let mut replace = false;
        let mut conflicts = Vec::new();
        for (candidate, stored) in state
            .entries
            .scoped(ResidentDnsResponseCacheKey::first_for_base(&key.base))
        {
            if candidate.base != key.base {
                break;
            }
            if stored.entry.ips != entry.ips {
                conflicts.push(Arc::clone(candidate));
            } else if candidate.as_ref() == key {
                replace = true;
            }
        }
        for candidate in conflicts {
            remove_cache_entry_shared(state, &candidate);
            state.stats.remove_callback_total += 1;
        }
        replace
    }

    // Lookup is advisory. Only a caller ready to enqueue may claim the
    // current version, after rendering and any route repair succeeded.
    pub(crate) fn claim_prefetch(
        &self,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
    ) -> bool {
        let mut state = lock_cache_shard(self.shard(&key.base));
        let Some(stored) = state.entries.get_mut(key) else {
            return false;
        };
        if !Arc::ptr_eq(entry, &stored.entry)
            || stored.refresh_attempted
            || stored
                .metadata
                .refresh_at
                .is_none_or(|at| std::time::Instant::now() < at)
        {
            return false;
        }
        stored.refresh_attempted = true;
        true
    }

    pub(crate) fn retry_prefetch(
        &self,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
    ) {
        let mut state = lock_cache_shard(self.shard(&key.base));
        if let Some(stored) = state.entries.get_mut(key)
            && Arc::ptr_eq(entry, &stored.entry)
        {
            stored.refresh_attempted = false;
            stored.metadata.refresh_at =
                Some(std::time::Instant::now() + std::time::Duration::from_millis(250));
        }
    }

    pub(crate) fn remember_owner(
        &self,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
        epoch: u64,
    ) {
        let mut state = lock_cache_shard(self.shard(&key.base));
        if let Some(stored) = state.entries.get_mut(key)
            && Arc::ptr_eq(&stored.entry, entry)
        {
            stored.owner_epoch = epoch;
        }
    }

    pub(crate) fn is_current(
        &self,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<DnsCacheEntry>,
    ) -> bool {
        let state = lock_cache_shard(self.shard(&key.base));
        state.entries.get(key).is_some_and(|stored| {
            self.publications.valid(&key.base, stored)
                && Arc::ptr_eq(&stored.entry, entry)
                && entry.deadline_unix > unix_now()
        })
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
            .scoped(first_scoped_key)
            .take_while(|(candidate, _)| &candidate.base == key)
            .any(|(candidate, stored)| {
                candidate.emergency_epoch().is_none()
                    && stored.entry.lookup_deadline(ignore_fixed_ttl) > now_unix
                    && stored.entry.has_any_ip
                    && self.publications.valid(key, stored)
            }))
    }

    pub fn insert_response(
        &self,
        now_unix: i64,
        key: ResidentDnsResponseCacheKey,
        entry: DnsCacheEntry,
    ) -> Result<(), String> {
        let prepared = self.prepare_response(now_unix, key, &entry);
        self.insert(now_unix, prepared, entry, StoreMode::Insert)
    }

    pub(crate) fn prepare_response(
        &self,
        now_unix: i64,
        key: ResidentDnsResponseCacheKey,
        entry: &DnsCacheEntry,
    ) -> PreparedResponse {
        if key.reuse.is_none()
            || entry.packed_response.len() > DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES
        {
            return PreparedResponse {
                key,
                layout: WireLayout::default(),
                refresh_at: None,
                stale_until: None,
            };
        }
        let lifetime = entry.deadline_unix.saturating_sub(now_unix);
        // No prefetch or serve-stale beyond the emergency lifetime.
        let positive =
            key.emergency_epoch().is_none() && lifetime > 0 && is_positive_response(&key, entry);
        let refresh_at = (positive && lifetime >= 5).then(|| {
            let permille = 900 + self.shard_hasher.hash_one((&key.base, entry.deadline_unix)) % 201;
            let advance = (lifetime as u64 * 200).min(30000) * permille / 1000;
            crate::clock::instant_for(entry.deadline_unix)
                - std::time::Duration::from_millis(advance)
        });
        let stale_until = (self.stale_enabled() && positive && entry.hint_targets.is_none())
            .then(|| entry.deadline_unix.saturating_add(self.stale_retention));
        PreparedResponse {
            key,
            layout: WireLayout::index(&entry.packed_response).unwrap_or_default(),
            refresh_at,
            stale_until,
        }
    }

    pub(crate) fn publish_prepared(
        &self,
        now_unix: i64,
        prepared: PreparedResponse,
        entry: DnsCacheEntry,
    ) -> Result<(), String> {
        self.insert(now_unix, prepared, entry, StoreMode::Publish)
    }

    fn insert(
        &self,
        now_unix: i64,
        prepared: PreparedResponse,
        mut entry: DnsCacheEntry,
        mode: StoreMode,
    ) -> Result<(), String> {
        let PreparedResponse {
            key,
            layout,
            refresh_at,
            stale_until,
        } = prepared;
        if key.reuse.is_none() {
            if mode == StoreMode::Publish {
                Self::discard_conflicting_answers(
                    &mut lock_cache_shard(self.shard(&key.base)),
                    &key,
                    &entry,
                );
            }
            return Ok(());
        }
        if entry.packed_response.len() > DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES {
            self.activity.oversized.fetch_add(1, Ordering::Relaxed);
            if self.stale_enabled() {
                self.discard_response(&key);
            }
            return Ok(());
        }
        if !dns::parse_dns_cache_key_view(&entry.route_owner_key)
            .is_some_and(|owner| key.base.matches_view(owner))
        {
            entry.route_owner_key = key.base.to_string();
        }
        let metadata = EntryMetadata {
            dependency_epoch: self.publications.epoch(),
            layout,
            refresh_at,
            ..Default::default()
        };
        self.store_response(
            now_unix,
            Arc::new(key),
            Arc::new(entry),
            stale_until,
            metadata,
            mode,
        );
        Ok(())
    }

    fn store_response(
        &self,
        now_unix: i64,
        key: Arc<ResidentDnsResponseCacheKey>,
        entry: Arc<DnsCacheEntry>,
        stale_until: Option<i64>,
        metadata: EntryMetadata,
        mode: StoreMode,
    ) -> bool {
        let restore = mode == StoreMode::Restore;
        if entry.packed_response.len() > DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES {
            return false;
        }
        let index = self.shard_index(&key.base);
        let limit = self.shard_limit(index);
        let byte_limit =
            (limit * DNS_RUNTIME_CACHE_BYTES_PER_SLOT).max(DNS_RUNTIME_CACHE_MIN_SHARD_BYTES);
        let mut bytes = cache_entry_bytes(&key, &entry) + metadata.layout.bytes();
        if stale_until.is_some() {
            bytes += size_of::<(i64, Arc<ResidentDnsResponseCacheKey>)>();
        }
        if bytes > byte_limit {
            if mode == StoreMode::Publish {
                Self::discard_conflicting_answers(
                    &mut lock_cache_shard(&self.shards[index]),
                    &key,
                    &entry,
                );
            }
            return false;
        }
        let active = self.maintenance_running.load(Ordering::Relaxed);
        if !active && !restore {
            self.sweep_all_if_due(now_unix);
        }
        let mut state = lock_cache_shard(&self.shards[index]);
        let replace = mode != StoreMode::Publish
            || Self::discard_conflicting_answers(&mut state, &key, &entry);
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
        if replace && !restore {
            remove_cache_entry_shared(&mut state, &key);
        }
        if let Some(victim) = state.entries.victim(&key, now_unix) {
            if restore && entry.cache_expires_at() <= now_unix {
                return false;
            }
            let expired = state
                .entries
                .get(&victim)
                .is_some_and(|v| v.deadline.expires_at <= now_unix);
            remove_cache_entry_shared(&mut state, &victim);
            state.stats.remove_callback_total += 1;
            if expired {
                state.stats.expired_removal_total += 1;
            } else {
                state.capacity_evictions += 1;
            }
        }
        evict_entries(&mut state, now_unix, limit, byte_limit - bytes);
        insert_cache_entry(&mut state, key, entry, bytes, stale_until, metadata);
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
            .scoped(first_scoped_key)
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

    // The overview feed only needs six counters. Avoid the detailed transport
    // diagnostics and never traverse cache entries or trigger maintenance.
    pub(crate) fn cache_overview(&self) -> serde_json::Value {
        let mut entries = 0;
        let mut evictions = 0;
        for shard in &self.shards {
            let state = lock_cache_shard(shard);
            entries += state.entries.len();
            evictions += state.capacity_evictions;
        }
        serde_json::json!({
            "entries": entries,
            "entryLimit": self.cache_entry_limit,
            "firstHits": self.activity.first_hits.load(Ordering::Relaxed),
            "firstMisses": self.activity.first_misses.load(Ordering::Relaxed),
            "capacityEvictions": evictions,
            "upstreamExchanges": self.upstream_exchanges.load(Ordering::Relaxed),
        })
    }

    pub fn cache_metrics(&self) -> serde_json::Value {
        let mut entries = 0;
        let mut bytes = 0;
        let mut hits = 0;
        let mut expired = 0;
        let mut capacity = 0;
        let mut by_bytes = 0;
        for state in self.shards.iter().map(lock_cache_shard) {
            entries += state.entries.len();
            bytes += state.retained_bytes;
            hits += state.stats.hit_total;
            expired += state.stats.expired_removal_total;
            capacity += state.capacity_evictions;
            by_bytes += state.byte_evictions;
        }
        serde_json::json!({
            "entryLimit": self.cache_entry_limit,
            "firstHits": self.activity.first_hits.load(Ordering::Relaxed),
            "firstMisses": self.activity.first_misses.load(Ordering::Relaxed),
            "misses": self.activity.misses.load(Ordering::Relaxed),
            "recheckHits": self.activity.recheck_hits.load(Ordering::Relaxed),
            "exchangeBudget":crate::runtime::exchanges::metrics(),
            "wireSizes":self.activity.wire_sizes.each_ref().map(|n|n.load(Ordering::Relaxed)),
            "wireBytes":self.activity.wire_bytes.load(Ordering::Relaxed),
            "tlsHandshakes":crate::domain_routing::timings::tls_metrics(),
            "routingTimings":crate::domain_routing::timings::metrics(),
            "processOutcomes":crate::outcome::metrics(),
            "upstreamBudget":crate::runtime::budget::metrics(),
            "byteBudgetEvictions":by_bytes,
            "oversizedSkipped":self.activity.oversized.load(Ordering::Relaxed),
            "routeWriteFailures":self.activity.route_write_failures.load(Ordering::Relaxed),
            "routeRepairs": self.activity.route_repairs.load(Ordering::Relaxed),
            "prefetchInFlight":self.activity.refreshing.load(Ordering::Relaxed),
            "prefetchQueued": self.activity.prefetch_queued.load(Ordering::Relaxed),
            "prefetchSuccess": self.activity.prefetch_success.load(Ordering::Relaxed),
            "prefetchSkipped": self.activity.prefetch_skipped.load(Ordering::Relaxed),
            "prefetchFailed": self.activity.prefetch_failed.load(Ordering::Relaxed),
            "races": self.activity.races.load(Ordering::Relaxed),
            "secondaryStarted": self.activity.secondary_started.load(Ordering::Relaxed),
            "secondaryWins": self.activity.secondary_wins.load(Ordering::Relaxed),
            "entries": entries, "retainedBytes": bytes, "freshHits": hits,
            "expiredRemovals": expired, "capacityEvictions": capacity,
            "flightFollowersJoined": self.flight_followers_joined.load(Ordering::Relaxed),
            "staleHits": self.stale_hits.load(Ordering::Relaxed),
            "upstreamTruncated": self.activity.upstream_truncated.load(Ordering::Relaxed),
            "upstreamExchanges": self.upstream_exchanges.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/cache/poison.rs"]
mod poison_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/cache/helpers.rs"]
mod test_support;
