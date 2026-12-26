use super::*;

#[test]
fn map_victim_recovers_missing_stale_and_incomplete_deadlines() {
    let mut index = DnsCacheEntries::new(4096);
    let a = DnsCacheKey::new("a.example", 1, 1);
    let b = DnsCacheKey::new("b.example", 1, 1);
    index.insert(a.clone(), DnsCacheEntry::new(100, 100));
    index.insert(b.clone(), DnsCacheEntry::new(200, 200));
    if let DnsCacheEntries::Map { deadlines, .. } = &mut index {
        deadlines.clear();
        deadlines.insert((10, 0, DnsCacheKey::new("missing.example", 1, 1)));
        deadlines.insert((20, 0, b.clone()));
    }
    assert!(
        index
            .small_replacement(&DnsCacheKey::new("new.test", 1, 1), 2)
            .is_none()
    );
    assert_eq!(index.oldest_key(), Some(a.clone()));
    index.remove(&a).unwrap();
    assert_eq!(index.oldest_key(), Some(b.clone()));
    if let DnsCacheEntries::Map { deadlines, .. } = &mut index {
        deadlines.clear();
    }
    assert_eq!(index.oldest_key(), Some(b));
}

#[test]
fn expired_stale_index_does_not_remove_a_refreshed_entry() {
    let mut index = DnsCacheEntries::new(4096);
    let key = DnsCacheKey::new("a.example", 1, 1);
    index.insert(key.clone(), DnsCacheEntry::new(200, 200));
    if let DnsCacheEntries::Map { deadlines, .. } = &mut index {
        deadlines.insert((10, 0, key.clone()));
    }
    assert!(index.expired_shared(20, 1).is_empty());
    assert!(index.remove_expired_entries(20, 1).is_empty());
    assert!(index.get(&key).is_some());
    assert_eq!(index.next_expiry_unix(), Some(200));
}

#[test]
fn expiry_snapshot_and_removal_observe_the_same_mixed_batch_limit() {
    let mut index = DnsCacheEntries::new(4096);
    let live = DnsCacheKey::new("live.test", 1, 1);
    let expired = DnsCacheKey::new("expired.test", 1, 1);
    index.insert(live.clone(), DnsCacheEntry::new(200, 200));
    index.insert(expired.clone(), DnsCacheEntry::new(12, 12));
    if let DnsCacheEntries::Map { deadlines, .. } = &mut index {
        deadlines.insert((10, 0, live.clone()));
        deadlines.insert((11, 0, DnsCacheKey::new("missing.test", 1, 1)));
    }
    assert!(index.expired_shared(20, 2).is_empty());
    assert!(index.remove_expired_entries(20, 2).is_empty());
    let snapshot = index.expired_shared(20, 2);
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].0, expired);
    let removed = index.remove_expired_entries(20, 2);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].0, snapshot[0].0);
    assert!(index.get(&live).is_some());
}

#[test]
fn deadline_index_tracks_replace_remove_sweep_and_restore() {
    let mut entries = DnsCacheEntries::new(4096);
    let a = DnsCacheKey::new("a.example", 1, 1);
    let b = DnsCacheKey::new("b.example", 1, 1);
    for tick in 0..1000 {
        entries.insert(a.clone(), DnsCacheEntry::new(tick + 1, tick + 2));
        match &entries {
            DnsCacheEntries::Map {
                entries, deadlines, ..
            } => {
                assert_eq!(entries.len(), deadlines.len())
            }
            _ => unreachable!(),
        }
    }
    entries.insert(b.clone(), DnsCacheEntry::new(50, 60));
    assert_eq!(entries.next_expiry_unix(), Some(60));
    let removed = entries.remove_expired_entries(1001, 1);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].0, b);
    assert_eq!(entries.next_expiry_unix(), Some(1001));
    entries.insert(removed[0].0.clone(), removed[0].1.as_ref().clone());
    assert_eq!(entries.next_expiry_unix(), Some(60));
    entries
        .remove_view(DnsCacheKeyView {
            qname: "B.EXAMPLE",
            qtype: 1,
            qclass: 1,
        })
        .unwrap();
    assert_eq!(entries.next_expiry_unix(), Some(1001));
    entries.remove(&a).unwrap();
    assert!(entries.next_expiry_unix().is_none());
}

#[test]
fn inline_replacement_checks_the_old_rrset_or_the_actual_victim() {
    for capacity in [2, 17] {
        let mut index = DnsCacheEntries::new(capacity);
        let first = DnsCacheKey::new("a.example", 1, 1);
        let new = DnsCacheKey::new("miss.example", 1, 1);
        let mut rrset = DnsCacheEntry::new(1, 1);
        rrset.ips = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
        index.insert(first.clone(), rrset);
        assert!(index.small_replacement(&first, capacity).is_none());
        assert!(index.small_replacement(&new, capacity).is_some());
        for n in 1..capacity {
            let key = DnsCacheKey::new(format!("n{n}.example"), 1, 1);
            index.insert(key.clone(), DnsCacheEntry::new(2, 2));
            assert!(index.small_replacement(&key, capacity).is_some());
        }
        assert!(index.small_replacement(&new, capacity).is_none());
        index.insert(first, DnsCacheEntry::new(1, 1));
        assert!(index.small_replacement(&new, capacity).is_some());
        if let DnsCacheEntries::Map { deadlines, .. } = &mut index {
            deadlines.clear();
            assert!(index.small_replacement(&new, capacity).is_none());
            assert!(index.oldest_key().is_some());
            assert!(index.small_replacement(&new, capacity).is_some());
        }
    }
}
