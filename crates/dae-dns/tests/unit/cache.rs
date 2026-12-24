use super::*;

#[test]
fn cache_ttl_eviction_and_stats_match_golden_fixture() {
    let fixture = dae_golden::load_json("dns/cache/ttl_eviction_stats.json").unwrap();
    let now = fixture["now_unix"].as_i64().unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        match case["name"].as_str().unwrap() {
            "min-answer-ttl" => {
                let ttls: Vec<DnsAnswer> = case["answer_ttls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|ttl| DnsAnswer::Other {
                        name: "example.com.".to_owned(),
                        qtype: 1,
                        ttl: u32::try_from(ttl.as_u64().unwrap()).unwrap(),
                    })
                    .collect();
                let ttl = min_answer_ttl(&ttls).unwrap() as i64;
                assert_eq!(
                    effective_deadline_from_ttl(now, ttl, None),
                    (
                        case["effective_deadline"].as_i64().unwrap(),
                        case["original_deadline"].as_i64().unwrap()
                    )
                );
            }
            "fixed-domain-ttl" | "fixed-domain-ttl-zero" => {
                let got = effective_deadline_from_ttl(
                    now,
                    case["upstream_ttl"].as_i64().unwrap(),
                    Some(case["fixed_domain_ttl"].as_i64().unwrap()),
                );
                assert_eq!(
                    got,
                    (
                        case["effective_deadline"].as_i64().unwrap(),
                        case["original_deadline"].as_i64().unwrap()
                    )
                );
            }
            "explicit-deadline-ignores-fixed-ttl" => {
                let explicit = case["explicit_deadline"].as_i64().unwrap();
                assert_eq!(explicit, case["effective_deadline"].as_i64().unwrap());
                assert_eq!(explicit, case["original_deadline"].as_i64().unwrap());
            }
            name => panic!("unexpected ttl case: {name}"),
        }
    }

    let eviction = &fixture["eviction"];
    let mut store = DnsCacheStore::new(eviction["capacity"].as_u64().unwrap() as usize);
    let existing = eviction["existing"].as_array().unwrap();
    let deadlines = eviction["deadlines"].as_array().unwrap();
    for (name, deadline) in existing.iter().zip(deadlines) {
        store.insert(
            now,
            DnsCacheKey::new(name.as_str().unwrap(), 1, 1),
            DnsCacheEntry::new(deadline.as_i64().unwrap(), deadline.as_i64().unwrap()),
        );
    }
    store.insert(
        now,
        DnsCacheKey::new(eviction["insert"].as_str().unwrap(), 1, 1),
        DnsCacheEntry::new(now + 600, now + 600),
    );
    assert_eq!(
        store.len(),
        eviction["size_after"].as_u64().unwrap() as usize
    );
    for removed in eviction["removed"].as_array().unwrap() {
        assert!(!store.contains_key(&DnsCacheKey::new(removed.as_str().unwrap(), 1, 1)));
    }

    let stats = &fixture["stats_no_mutation"];
    let mut stats_store = DnsCacheStore::new(8);
    stats_store.entries.insert(
        DnsCacheKey::new("expired.example.", 1, 1),
        DnsCacheEntry::new(now - 60, now - 60),
    );
    stats_store.entries.insert(
        DnsCacheKey::new("client-expired.example.", 1, 1),
        DnsCacheEntry::new(now - 60, now + 60),
    );
    stats_store.entries.insert(
        DnsCacheKey::new("live.example.", 1, 1),
        DnsCacheEntry::new(now + 60, now + 60),
    );
    assert_eq!(
        stats_store.cache_stats_entries(now),
        stats["cache_stats_live"].as_u64().unwrap() as usize
    );
    assert_eq!(
        stats_store.len(),
        stats["map_size_after_cache_stats"].as_u64().unwrap() as usize
    );
    assert_eq!(
        stats_store.stats().remove_callback_total,
        stats["remove_callback_called"].as_u64().unwrap()
    );
}

#[test]
fn packet_question_lookup_and_packed_response_into_match_owned_paths() {
    let now = 1_700_000_000_i64;
    let request = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'E', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'C', b'O', b'M', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let view = crate::message::DnsPacketView::parse(&request).unwrap();
    let question = view.questions().next().unwrap();

    let mut entry = DnsCacheEntry::new(now + 60, now + 60);
    entry.packed_response = vec![0, 0, 0x81, 0x80];

    let mut store = DnsCacheStore::new(8);
    store.insert_without_route_owner_key(now, DnsCacheKey::new("example.com.", 1, 1), entry);
    let found = store
        .lookup_packet_question(now, &question, false)
        .unwrap()
        .expect("packet question cache hit");
    let mut restored = Vec::with_capacity(found.packed_response.len());
    found
        .fill_packed_response_into(view.id(), &mut restored)
        .expect("packed response restore into");
    assert_eq!(restored, vec![0x12, 0x34, 0x81, 0x80]);
    assert_eq!(store.stats().hit_total, 1);
}

#[test]
fn snapshot_live_entries_sweeps_expired_and_orders_by_key() {
    let now = 1_700_000_000_i64;
    let mut store = DnsCacheStore::new(8);
    store.insert(
        now,
        DnsCacheKey::new("z.example.", 1, 1),
        DnsCacheEntry::new(now + 60, now + 60),
    );
    store.insert(
        now,
        DnsCacheKey::new("expired.example.", 1, 1),
        DnsCacheEntry::new(now - 1, now - 1),
    );
    store.insert(
        now,
        DnsCacheKey::new("a.example.", 1, 1),
        DnsCacheEntry::new(now + 60, now + 60),
    );

    let snapshot = store.snapshot_live_entries(now);

    assert_eq!(
        snapshot
            .iter()
            .map(|(key, _)| key.qname.as_str())
            .collect::<Vec<_>>(),
        vec!["a.example.", "z.example."]
    );
    assert!(!store.contains_key(&DnsCacheKey::new("expired.example.", 1, 1)));
}

#[test]
fn swept_entries_can_be_restored_without_advancing_removal_stats() {
    let now = 1_700_000_000_i64;
    let key = DnsCacheKey::new("retry.example.", 1, 1);
    let mut store = DnsCacheStore::new(8);
    store.insert(now, key.clone(), DnsCacheEntry::new(now - 1, now - 1));

    let swept = store.sweep_entries(now);
    assert_eq!(swept.len(), 1);
    assert_eq!(store.stats().expired_removal_total, 1);
    assert_eq!(store.stats().remove_callback_total, 1);
    store.restore_swept_entries(swept);

    assert!(store.contains_key(&key));
    assert_eq!(store.next_expiry_unix(), Some(now - 1));
    assert_eq!(store.stats().expired_removal_total, 0);
    assert_eq!(store.stats().remove_callback_total, 0);
}

#[test]
fn capacity_eviction_can_be_committed_or_rolled_back() {
    let now = 1_700_000_000_i64;
    let first = DnsCacheKey::new("first.example.", 1, 1);
    let second = DnsCacheKey::new("second.example.", 1, 1);
    let mut store = DnsCacheStore::new(1);
    store.insert(now, first.clone(), DnsCacheEntry::new(now + 60, now + 60));

    let candidate = store
        .capacity_eviction_key_for_insert(&second)
        .expect("full cache must select an eviction candidate");
    assert_eq!(candidate, first);
    assert!(store.contains_key(&first));
    let removed = store.remove_capacity_eviction(&candidate).unwrap();
    assert!(!store.contains_key(&first));
    assert_eq!(store.stats().remove_callback_total, 1);

    store.restore_capacity_eviction(candidate, removed);
    assert!(store.contains_key(&first));
    assert_eq!(store.stats().remove_callback_total, 0);
}

#[test]
fn routing_reservation_is_fallible_without_affecting_expiry_or_capacity() {
    let mut cache = DnsCacheStore::new(usize::MAX);
    cache.reserve_entry_capacity();
    let key = DnsCacheKey::new("reserve.test", 1, 1);
    cache.insert(1, key.clone(), DnsCacheEntry::new(100, 100));
    assert!(cache.contains_key(&key));
    assert_eq!(cache.next_expiry_unix(), Some(100));
    let mut cache = DnsCacheStore::new(1024);
    cache.reserve_entry_capacity();
    let capacity = |cache: &DnsCacheStore| match &cache.entries {
        DnsCacheEntries::Map { entries, .. } => entries.capacity(),
        _ => panic!("expected routing index"),
    };
    assert!(capacity(&cache) >= 1024);
    cache.trim_sparse_entries();
    assert_eq!(capacity(&cache), 0);
    cache.reserve_entry_capacity();
    assert!(capacity(&cache) >= 1024);
}

#[test]
fn single_address_admission_reuses_the_exact_victim_and_rejects_fanout() {
    for capacity in [2, 17] {
        let mut cache = DnsCacheStore::new(capacity);
        let new = DnsCacheKey::new("new.test", 1, 1);
        let victim = DnsCacheKey::new("0.test", 1, 1);
        assert!(matches!(
            cache.single_address_slot(&new),
            Some(SingleAddressSlot::Vacant)
        ));
        for i in (0..capacity).rev() {
            let deadline = 100 + i as i64;
            let mut entry = DnsCacheEntry::new(deadline, deadline);
            entry.ips.push("192.0.2.1".parse().unwrap());
            cache.insert(0, DnsCacheKey::new(format!("{i}.test"), 1, 1), entry);
        }
        assert!(matches!(
            cache.single_address_slot(&victim),
            Some(SingleAddressSlot::Replace)
        ));
        let Some(SingleAddressSlot::Evict(key, old)) = cache.single_address_slot(&new) else {
            panic!("expected capacity eviction")
        };
        assert_eq!(key, victim);
        assert!(Arc::ptr_eq(&old, &cache.shared_entry(&key).unwrap()));
        assert_eq!(Some(key), cache.capacity_eviction_key_for_insert(&new));
        let mut multiple = (*old).clone();
        multiple.ips.push("192.0.2.2".parse().unwrap());
        cache.insert(0, victim.clone(), multiple);
        assert!(!cache.single_address_replacement(&new));
        assert!(!cache.single_address_replacement(&victim));
    }
}
