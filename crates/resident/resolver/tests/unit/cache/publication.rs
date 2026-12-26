use super::*;

impl ResidentDnsRuntimeCache {
    fn publish_response(
        &self,
        now: i64,
        key: ResidentDnsResponseCacheKey,
        entry: DnsCacheEntry,
    ) -> Result<(), String> {
        self.publish_prepared(now, self.prepare_response(now, key, &entry), entry)
    }
}

#[test]
fn only_registered_publishers_retain_a_name() {
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let key = DnsCacheKey::new("until-dropped.test", 1, 1);
    let a = cache.start(&key);
    let b = cache.start(&DnsCacheKey {
        qtype: 28,
        ..key.clone()
    });
    // Emulate a concurrent destructor that has exited the registry lock
    // but has yet to release its fields.
    let pending_drop = Arc::clone(&a.state);
    drop(a);
    assert_eq!(cache.publications.names.lock().unwrap().len(), 1);
    drop(b);
    assert!(cache.publications.names.lock().unwrap().is_empty());
    assert!(!Arc::ptr_eq(&pending_drop, &cache.start(&key).state));
}

#[test]
fn negative_fences_untracked_templates_and_does_not_replay_them_on_reload() {
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let base = DnsCacheKey::new("app.test", 1, 1);
    let key = ResidentDnsResponseCacheKey::new(base, ResidentDnsResponseCacheScope::Reject);
    let now = unix_now();
    let mut entry = DnsCacheEntry::new(now + 20, now + 20);
    entry.aliases = Some(Arc::from(["edge.test.".into()]));
    entry.ips.push("192.0.2.1".parse().unwrap());
    let insert = || {
        cache
            .insert_response(now, key.clone(), entry.clone())
            .unwrap()
    };
    insert();
    let target = DnsCacheKey::new("edge.test", 1, 1);
    let denial = cache.start(&target);
    let mut other = target.clone();
    other.view_id = 2;
    denial.deny(&[other], 1);
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 1);
    denial.deny(std::slice::from_ref(&target), 1);
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 0);
    // A response template can outlive its routing owner. It must not
    // recreate that owner through the cached-response repair path.
    let mut state = cache.shard(&key.base).lock().unwrap();
    assert!(
        lookup_scoped_response_snapshot(&mut state, now, &key, false, &cache.publications)
            .is_none()
    );
    drop(state);
    insert();
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 1);
}

#[test]
fn newer_type_fences_whole_name_but_not_its_sibling() {
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let a = DnsCacheKey::new("order.test", 1, 1);
    let aaaa = DnsCacheKey::new("order.test", 28, 1);
    let negative = cache.start(&a);
    let earlier_a = cache.start(&a);
    let earlier_aaaa = cache.start(&aaaa);
    let later_aaaa = cache.start(&aaaa);
    later_aaaa.commit(false, || Ok(())).unwrap();
    earlier_a.commit(false, || Ok(())).unwrap();
    assert!(negative.commit(true, || Ok(())).is_err());
    assert!(earlier_aaaa.commit(false, || Ok(())).is_err());
    let later_a = cache.start(&a);
    later_a.commit(false, || Ok(())).unwrap();
    assert!(earlier_a.commit(false, || Ok(())).is_err());
    assert!(later_aaaa.commit(true, || Ok(())).is_err());
}

#[test]
fn publishing_retires_conflicting_views_even_when_the_new_key_is_unshareable() {
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let base = DnsCacheKey::new("scoped.test", 1, 1);
    let mut other = ResidentDnsResponseCacheKey::new(
        base.clone(),
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "192.0.2.1:53".parse().unwrap(),
        },
    );
    let key = ResidentDnsResponseCacheKey::new(base, ResidentDnsResponseCacheScope::Reject);
    let now = unix_now();
    let mut entry = DnsCacheEntry::new(now + 30, now + 30);
    entry.ips.push("192.0.2.2".parse().unwrap());
    cache
        .insert_response(now, key.clone(), entry.clone())
        .unwrap();
    cache
        .publish_response(now, other.clone(), entry.clone())
        .unwrap();
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 2);
    entry.ips[0] = "192.0.2.3".parse().unwrap();
    cache.publish_response(now, key, entry.clone()).unwrap();
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 1);
    other.reuse = None;
    entry.ips[0] = "192.0.2.4".parse().unwrap();
    cache.publish_response(now, other, entry).unwrap();
    assert_eq!(cache.snapshot_for_reload().unwrap().entry_count(), 0);
}

#[test]
fn wire_offsets_cap_all_positive_ttls_and_preserve_zero_and_opt() {
    let query = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'A', 0, 0, 1, 0, 1];
    let request = DnsPacketView::parse(&query).unwrap();
    let mut wire = query.to_vec();
    wire[2] = 0x81;
    wire[7] = 1;
    let rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 4];
    wire.extend(rr);
    let layout = WireLayout::index(&wire).unwrap();
    assert_eq!(layout.bytes(), 0);
    assert!(layout.restore(&request, &mut wire, 45));
    assert_eq!(wire[28], 45);
    wire[7] = 3;
    wire[11] = 1;
    wire.extend(rr);
    wire.extend(rr);
    wire[60] = 0;
    let opt = [0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0];
    wire.extend(opt);
    let layout = WireLayout::index(&wire).unwrap();
    assert!(layout.restore(&request, &mut wire, 30));
    assert_eq!([wire[28], wire[44], wire[60]], [30, 30, 0]);
    assert_eq!(&wire[67..], &opt);
}

#[test]
fn republishing_one_scope_replaces_its_deadline_and_bytes_only_once() {
    let cache = ResidentDnsRuntimeCache::default();
    let base = DnsCacheKey::new("one-address.test", 1, 1);
    let key = ResidentDnsResponseCacheKey::new(base.clone(), ResidentDnsResponseCacheScope::Reject);
    let other = ResidentDnsResponseCacheKey::new(
        base.clone(),
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "192.0.2.1:53".parse().unwrap(),
        },
    );
    let now = unix_now();
    let mut entry = DnsCacheEntry::new(now + 120, now + 120);
    entry.ips.push("192.0.2.2".parse().unwrap());
    for k in [&key, &other] {
        cache
            .publish_response(now, k.clone(), entry.clone())
            .unwrap();
    }
    for ttl in [30, 60, 60, 90] {
        entry.deadline_unix = now + ttl;
        entry.original_deadline_unix = now + ttl;
        cache
            .publish_response(now, key.clone(), entry.clone())
            .unwrap();
        let state = cache.shard(&base).lock().unwrap();
        assert_eq!(state.entries.len(), 2);
        assert_eq!(state.deadlines.len(), 2);
        assert_eq!(state.deadlines.next_expiry(), Some(now + ttl));
        assert_eq!(
            state.retained_bytes,
            state.entries.values().map(|v| v.bytes).sum::<usize>()
        );
        assert_eq!(state.entries[&other].entry.cache_expires_at(), now + 120);
    }
}
