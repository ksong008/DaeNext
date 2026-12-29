use super::*;

pub(super) fn lookup_scoped_response_snapshot(
    state: &mut ResidentDnsRuntimeCacheState,
    now_unix: i64,
    key: &ResidentDnsResponseCacheKey,
    ignore_fixed_ttl: bool,
    registry: &publication::Registry,
) -> Option<CacheHit> {
    let stored = state.entries.get_mut(key)?;
    if !registry.valid(&key.base, stored) {
        remove_cache_entry_shared(state, key);
        return None;
    }
    if stored.entry.lookup_deadline(ignore_fixed_ttl) > now_unix {
        state.stats.hit_total += 1;
        state.access = state.access.wrapping_add(1);
        stored.access = state.access;
        stored.metadata.referenced = true;
        stored.metadata.heat = stored.metadata.heat.saturating_add(1);
        let refresh = !stored.refresh_attempted
            && !ignore_fixed_ttl
            && stored.metadata.heat >= 3
            && stored
                .metadata
                .refresh_at
                .is_some_and(|when| std::time::Instant::now() >= when);
        return Some(CacheHit {
            entry: Arc::clone(&stored.entry),
            layout: stored.metadata.layout.clone(),
            refresh,
            owner_epoch: stored.owner_epoch,
        });
    }
    if stored.deadline.expires_at <= now_unix {
        remove_cache_entry_shared(state, key);
        state.stats.expired_removal_total += 1;
        state.stats.remove_callback_total += 1;
    }
    None
}

pub(super) fn evict_entries(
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
        let mut key = Arc::clone(stale.map_or(&oldest.key, |(_, key)| key));
        if !expired && stale.is_none() {
            // Bound the scan under the shard lock. If all candidates are hot,
            // evict the earliest deadline anyway to keep both budgets strict.
            for candidate in state.deadlines.candidates().take(8) {
                if let Some(stored) = state.entries.get_mut(candidate.key.as_ref())
                    && !std::mem::take(&mut stored.metadata.referenced)
                {
                    key = Arc::clone(&candidate.key);
                    break;
                }
            }
        }
        let evict_stale = stale.is_some();
        let over_bytes = state.retained_bytes > remaining_bytes;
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
            state.byte_evictions += u64::from(over_bytes);
        }
    }
}

pub(super) fn sweep_expired_if_due(state: &mut ResidentDnsRuntimeCacheState, now_unix: i64) {
    if now_unix < state.next_sweep_unix {
        return;
    }
    remove_expired_entries(state, now_unix);
    state.next_sweep_unix = now_unix.saturating_add(DNS_RUNTIME_CACHE_SWEEP_INTERVAL_SECS);
}

pub(super) fn remove_expired_entries(state: &mut ResidentDnsRuntimeCacheState, now_unix: i64) {
    remove_expired_batch(state, now_unix, usize::MAX);
}

pub(super) fn remove_expired_batch(
    state: &mut ResidentDnsRuntimeCacheState,
    now_unix: i64,
    limit: usize,
) {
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

pub(super) fn is_positive_response(
    key: &ResidentDnsResponseCacheKey,
    entry: &DnsCacheEntry,
) -> bool {
    DnsPacketView::parse(&entry.packed_response).is_ok_and(|packet| {
        packet.packet()[3] & 0x0f == 0
            && packet
                .answers()
                .any(|answer| answer.is_ok_and(|rr| rr.qtype() == key.base.qtype))
    })
}

pub(super) fn cache_entry_bytes(key: &ResidentDnsResponseCacheKey, entry: &DnsCacheEntry) -> usize {
    fn charge(scope: &ResidentDnsResponseCacheScope) -> usize {
        match scope {
            ResidentDnsResponseCacheScope::Group { upstreams, .. } => {
                size_of_val(upstreams.as_ref()) + upstreams.iter().map(charge).sum::<usize>()
            }
            ResidentDnsResponseCacheScope::Upstream {
                authority, path, ..
            } => authority.len() + path.len(),
            _ => 0,
        }
    }
    let scope_bytes = charge(&key.scope);
    // Charge both ordered indexes, the shared entry, and the owned buffers.
    // Node slack and allocator overhead are measured separately by RSS.
    size_of::<ResidentDnsResponseCacheKey>()
        + size_of::<Arc<ResidentDnsResponseCacheKey>>()
        + size_of::<ResidentDnsStoredCacheEntry>()
        + size_of::<buckets::Bucket>()
        + size_of::<ResidentDnsCacheDeadline>()
        + size_of::<DnsCacheEntry>()
        + key.base.qname.capacity()
        + scope_bytes
        + entry.route_owner_key.capacity()
        + entry.ips.capacity() * size_of::<std::net::IpAddr>()
        + entry.domain_bitmap.capacity() * size_of::<u32>()
        + entry.aliases.as_deref().map_or(0, |names| {
            size_of_val(names) + names.iter().map(String::capacity).sum::<usize>()
        })
        + entry.hint_targets.as_deref().map_or(0, |targets| {
            size_of_val(targets) + targets.iter().map(String::capacity).sum::<usize>()
        })
        + entry.packed_response.capacity()
}

pub(super) fn insert_cache_entry(
    state: &mut ResidentDnsRuntimeCacheState,
    key: Arc<ResidentDnsResponseCacheKey>,
    entry: Arc<DnsCacheEntry>,
    bytes: usize,
    stale_until: Option<i64>,
    metadata: EntryMetadata,
) {
    let physical_expiry = entry.cache_expires_at().max(stale_until.unwrap_or(0));
    let deadline = state.deadlines.insert(key.clone(), physical_expiry);
    if stale_until.is_some() {
        state
            .stale_candidates
            .insert((entry.cache_expires_at(), Arc::clone(&deadline.key)));
    }
    state.retained_bytes += bytes;
    state.access = state.access.wrapping_add(1);
    state.entries.insert(
        key,
        ResidentDnsStoredCacheEntry {
            access: state.access,
            entry,
            deadline,
            bytes,
            stale_until,
            metadata,
            owner_epoch: 0,
            refresh_attempted: false,
        },
    );
}

pub(super) fn remove_cache_entry_shared(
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
