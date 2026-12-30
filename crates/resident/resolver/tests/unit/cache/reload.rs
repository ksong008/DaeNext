use super::*;

#[test]
fn overview_matches_diagnostics_after_capacity_eviction() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    let now = unix_now();
    for name in ["a.example", "b.example"] {
        let key = ResidentDnsResponseCacheKey::new(
            DnsCacheKey::new(name, 1, 1),
            ResidentDnsResponseCacheScope::Reject,
        );
        cache
            .insert_response(now, key, DnsCacheEntry::new(now + 60, now + 60))
            .unwrap();
    }
    cache.record_initial_lookup(true);
    cache.record_initial_lookup(false);
    cache.record_initial_lookup(false);
    cache.record_upstream_exchange();
    let overview = cache.cache_overview();
    assert_eq!(
        overview,
        serde_json::json!({
            "entries": 1, "entryLimit": 1, "capacityEvictions": 1,
            "firstHits": 1, "firstMisses": 2, "upstreamExchanges": 1
        })
    );
    let diagnostics = cache.cache_metrics();
    for (field, value) in overview.as_object().unwrap() {
        assert_eq!(value, &diagnostics[field], "{field}");
    }
}

#[test]
fn reload_does_not_replace_an_existing_live_response() {
    let source = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    let key = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("reload.example", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    let now = unix_now();
    source
        .insert_response(now, key.clone(), DnsCacheEntry::new(now + 300, now + 300))
        .unwrap();
    let snapshot = source.snapshot_for_reload().unwrap();
    let destination = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    destination
        .insert_response(now, key.clone(), DnsCacheEntry::new(now + 100, now + 100))
        .unwrap();
    assert_eq!(destination.restore_reload_snapshot(&snapshot).unwrap(), 0);
    let state = destination.shard(&key.base).lock().unwrap();
    assert_eq!(state.entries[&key].entry.deadline_unix, now + 100);
}

#[test]
fn reload_restores_the_absolute_stale_window_without_evicting_fresh_entries() {
    let now = unix_now();
    let key = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("stale.example", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    let mut snapshot = ResidentDnsRuntimeCacheSnapshot {
        entries: vec![SnapshotEntry {
            key: Arc::new(key.clone()),
            metadata: Default::default(),
            entry: Arc::new(DnsCacheEntry::new(now - 5, now - 5)),
            stale_until: Some(now + 20),
        }],
        epoch: Some(crate::clock::cache_epoch()),
    };

    let disabled = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    assert_eq!(disabled.restore_reload_snapshot(&snapshot).unwrap(), 0);

    let mut enlarged = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    enlarged.stale_retention = 60;
    assert_eq!(enlarged.restore_reload_snapshot(&snapshot).unwrap(), 1);
    let state = enlarged.shard(&key.base).lock().unwrap();
    assert_eq!(state.entries[&key].stale_until, Some(now + 20));
    drop(state);

    let mut shortened = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    shortened.stale_retention = 10;
    assert_eq!(shortened.restore_reload_snapshot(&snapshot).unwrap(), 1);
    let state = shortened.shard(&key.base).lock().unwrap();
    assert_eq!(state.entries[&key].stale_until, Some(now + 5));
    drop(state);

    let mut occupied = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    occupied.stale_retention = 30;
    let fresh = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("fresh.example", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    occupied
        .insert_response(now, fresh.clone(), DnsCacheEntry::new(now + 60, now + 60))
        .unwrap();
    assert_eq!(occupied.restore_reload_snapshot(&snapshot).unwrap(), 0);
    assert!(
        occupied
            .shard(&fresh.base)
            .lock()
            .unwrap()
            .entries
            .contains_key(&fresh)
    );

    snapshot.entries[0].stale_until = Some(now);
    let expired = ResidentDnsRuntimeCache::with_stale_retention(30);
    assert_eq!(expired.restore_reload_snapshot(&snapshot).unwrap(), 0);
}

#[test]
fn reload_snapshot_shares_entries_with_the_source_cache() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    let key = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("shared.example.", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    cache
        .insert_response(
            unix_now(),
            key,
            DnsCacheEntry::new(unix_now() + 60, unix_now() + 60),
        )
        .unwrap();

    let snapshot = cache.snapshot_for_reload().unwrap();
    assert_eq!(snapshot.entry_count(), 1);
    assert_eq!(Arc::strong_count(&snapshot.entries[0].entry), 2);

    let restored = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    assert_eq!(restored.restore_reload_snapshot(&snapshot).unwrap(), 1);
    assert_eq!(Arc::strong_count(&snapshot.entries[0].entry), 3);
}

#[test]
fn cache_capacity_is_profileled_and_large_packed_responses_are_not_retained() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    let now = unix_now();
    let first = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("first.example.", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    let second = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("second.example.", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    cache
        .insert_response(now, first, DnsCacheEntry::new(now + 60, now + 60))
        .unwrap();
    cache
        .insert_response(now, second.clone(), DnsCacheEntry::new(now + 60, now + 60))
        .unwrap();
    assert_eq!(cache.entry_len(), 1);

    let large = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("large.example.", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    let mut large_entry = DnsCacheEntry::new(now + 60, now + 60);
    large_entry.packed_response = vec![0; DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES + 1];
    cache
        .insert_response(now, large.clone(), large_entry)
        .unwrap();
    assert_eq!(cache.cache_metrics()["oversizedSkipped"], 1);
    let shard = cache.shard(&second.base).lock().unwrap();
    assert!(shard.entries.contains_key(&second));
    assert!(!shard.entries.contains_key(&large));
    drop(shard);
    assert_eq!(cache.entry_len(), 1);
}

#[test]
fn second_chance_preserves_a_referenced_answer_and_its_shared_key_on_reload() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(2);
    let now = unix_now();
    let make_key = |i| {
        ResidentDnsResponseCacheKey::new(
            DnsCacheKey::new(format!("{i}.example"), 1, 1),
            ResidentDnsResponseCacheScope::upstream(0, "udp", "local", ""),
        )
    };
    let insert = |i| {
        cache
            .insert_response(
                now,
                make_key(i),
                DnsCacheEntry::new(now + 60 + i, now + 60 + i),
            )
            .unwrap()
    };
    insert(1);
    insert(2);
    let touch = || {
        let mut state = cache.shards[0].lock().unwrap();
        assert!(
            lookup_scoped_response_snapshot(
                &mut state,
                now,
                &make_key(1),
                false,
                &cache.publications
            )
            .is_some()
        );
    };
    touch();
    insert(3);
    let state = cache.shards[0].lock().unwrap();
    assert!(state.entries.contains_key(&make_key(1)));
    assert!(!state.entries.contains_key(&make_key(2)));
    assert!(!state.entries[&make_key(1)].metadata.referenced);
    assert_eq!(state.entries.len(), 2);
    drop(state);
    touch();
    let snapshot = cache.snapshot_for_reload().unwrap();
    let dest = ResidentDnsRuntimeCache::with_cache_entry_limit(1);
    dest.restore_reload_snapshot(&snapshot).unwrap();
    let state = dest.shards[0].lock().unwrap();
    assert_eq!(state.entries.len(), 1);
    let hot = &state.entries[&make_key(1)];
    assert!(hot.metadata.referenced);
    assert!(Arc::ptr_eq(
        &hot.deadline.key,
        &cache.shards[0].lock().unwrap().entries[&make_key(1)]
            .deadline
            .key
    ));
}

#[test]
fn custom_capacity_limits_restore_and_keeps_profile_defaults_separate() {
    let source = ResidentDnsRuntimeCache::configured(30, 0);
    assert_eq!(
        source.cache_entry_limit,
        ResidentDnsResourceProfile::selected().dns_cache_entry_limit()
    );
    let now = unix_now();
    for n in 0..1024 {
        let key = ResidentDnsResponseCacheKey::new(
            DnsCacheKey::new(format!("entry{n}.example"), 1, 1),
            ResidentDnsResponseCacheScope::Reject,
        );
        source
            .insert_response(now, key, DnsCacheEntry::new(now + 120, now + 120))
            .unwrap();
    }
    let cache = ResidentDnsRuntimeCache::configured(30, 257);
    let snapshot = source.snapshot_for_reload().unwrap();
    let restored = cache.restore_reload_snapshot(&snapshot).unwrap();
    // Restore counts successful insertions, including those evicted later
    // in the same pass. Live occupancy must respect both shard budgets.
    assert_eq!(restored, 1024);
    assert!(cache.entry_len() > 0 && cache.entry_len() <= 257);
    assert_eq!(cache.cache_metrics()["entries"], cache.entry_len());
    for (i, shard) in cache.shards.iter().enumerate() {
        let state = shard.lock().unwrap();
        assert!(state.entries.len() <= cache.shard_limit(i));
        assert!(state.retained_bytes <= cache.shard_limit(i) * DNS_RUNTIME_CACHE_BYTES_PER_SLOT);
    }
    assert_eq!(cache.stale_retention, 30);
    assert_eq!(
        (0..cache.shards.len())
            .map(|i| cache.shard_limit(i))
            .sum::<usize>(),
        257
    );
    cache.record_initial_lookup(false);
    cache.record_initial_lookup(true);
    let metrics = cache.cache_metrics();
    assert_eq!(metrics["entryLimit"], 257);
    assert_eq!(metrics["firstHits"], 1);
    assert_eq!(metrics["firstMisses"], 1);
    assert_eq!(source.cache_metrics()["firstHits"], 0);
}
