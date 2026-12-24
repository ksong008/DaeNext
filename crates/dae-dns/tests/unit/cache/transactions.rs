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

#[test]
fn equal_deadline_eviction_uses_write_order_and_preserves_it_on_failure() {
    for capacity in [3, 17] {
        let mut store = DnsCacheStore::new(capacity);
        let key = |i| DnsCacheKey::new(format!("z{i}.test"), 1, 1);
        let entry = || DnsCacheEntry::new(60, 60);
        for i in 0..capacity {
            store.insert(0, key(i), entry());
        }
        let early = DnsCacheKey::new("a.test", 1, 1);
        let miss = DnsCacheKey::new("unrelated.test", 1, 1);
        let rejected = store.insert_with_eviction(early.clone(), entry(), |victims, _| {
            assert_eq!(victims[0].0, key(0));
            Err("map failed")
        });
        assert!(rejected.is_err());
        assert_eq!(store.capacity_eviction_key_for_insert(&miss), Some(key(0)));
        store.insert(0, early.clone(), entry());
        assert_eq!(store.capacity_eviction_key_for_insert(&miss), Some(key(1)));
        store.insert(0, key(1), entry());
        assert_eq!(store.capacity_eviction_key_for_insert(&miss), Some(key(2)));
        store.insert(0, early.clone(), DnsCacheEntry::new(59, 59));
        assert_eq!(store.capacity_eviction_key_for_insert(&miss), Some(early));
    }
}

#[test]
fn over_capacity_restore_needs_all_victims_and_retains_order_after_failure() {
    for capacity in [3, 17] {
        let mut store = DnsCacheStore::new(capacity);
        let key = |i| DnsCacheKey::new(format!("k{i}.test"), 1, 1);
        let entry = || DnsCacheEntry::new(60, 60);
        store.restore_swept_entries((0..capacity + 2).rev().map(|i| (key(i), entry())));
        let new = DnsCacheKey::new("new.test", 1, 1);
        assert!(store.single_address_slot(&new).is_none());
        for accept in [false, true] {
            let result = store.insert_with_eviction(new.clone(), entry(), |victims, _| {
                assert_eq!(victims.len(), 3);
                for (i, (old, _)) in victims.iter().enumerate() {
                    assert_eq!(*old, key(capacity + 1 - i));
                }
                accept.then_some(()).ok_or(())
            });
            assert_eq!(result.is_ok(), accept);
            assert_eq!(store.len(), if accept { capacity } else { capacity + 2 });
            assert_eq!(
                store.stats().remove_callback_total,
                if accept { 3 } else { 0 }
            );
        }
    }
}
