use super::*;

pub(super) fn lookup_scoped_response_snapshot(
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

pub(super) fn insert_cache_entry(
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
