use super::*;

#[test]
fn map_capacity_eviction_and_rollback_preserve_entries_and_statistics() {
    let mut cache = DnsCacheStore::new(17);
    for id in 0..17 {
        cache.insert(
            0,
            DnsCacheKey::new(format!("{id}.test"), 1, 1),
            DnsCacheEntry::new(100 + id, 100 + id),
        );
    }
    let key = DnsCacheKey::new("new.test", 1, 1);
    let before = cache.snapshot_live_entries_shared(0);
    let stats = cache.stats().clone();
    assert_eq!(
        cache.insert_with_eviction(key.clone(), DnsCacheEntry::new(500, 500), |victims, _| {
            assert_eq!(victims.len(), 1);
            assert_eq!(victims[0].0, DnsCacheKey::new("0.test", 1, 1));
            Err("map failure")
        }),
        Err("map failure")
    );
    assert_eq!(cache.snapshot_live_entries_shared(0), before);
    assert_eq!(cache.stats(), &stats);
    cache
        .insert_with_eviction(key, DnsCacheEntry::new(500, 500), |victims, _| {
            assert_eq!(victims[0].0, DnsCacheKey::new("0.test", 1, 1));
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_eq!(cache.len(), 17);
    assert!(!cache.contains_key(&DnsCacheKey::new("0.test", 1, 1)));
}

#[test]
fn owned_insert_and_shared_snapshot_leave_expiry_to_explicit_transaction() {
    let mut cache = DnsCacheStore::new(4096);
    let expired = DnsCacheKey::new("expired.test", 1, 1);
    cache.insert(0, expired.clone(), DnsCacheEntry::new(1, 1));
    cache
        .insert_with_eviction(
            DnsCacheKey::new("live.test", 1, 1),
            DnsCacheEntry::new(100, 100),
            |victims, _| {
                assert!(victims.is_empty());
                Ok::<_, ()>(())
            },
        )
        .unwrap();
    assert_eq!(cache.snapshot_live_entries_shared(2).len(), 1);
    assert!(cache.contains_key(&expired));
    let removed = cache.sweep_entries(2);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].0, expired);
}

#[test]
fn map_replacement_at_capacity_keeps_the_exact_expiry_order() {
    let mut cache = DnsCacheStore::new(17);
    let key = |n| DnsCacheKey::new(format!("{n}.test"), 1, 1);
    for i in 0..17 {
        cache.insert(0, key(i), DnsCacheEntry::new(10 + i, 10 + i));
    }
    for deadline in [10, 50, 50, 5] {
        cache
            .insert_with_eviction(
                key(0),
                DnsCacheEntry::new(deadline, deadline),
                |evicted, _| {
                    assert!(evicted.is_empty());
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert_eq!(cache.len(), 17);
        assert_eq!(
            cache.capacity_eviction_key_for_insert(&key(17)),
            Some(key(if deadline == 50 { 1 } else { 0 }))
        );
    }
    assert_eq!(cache.discard_expired_entries_limited(10, 17), 1);
    assert_eq!(cache.len(), 16);
}
