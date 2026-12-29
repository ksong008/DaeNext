use super::*;

impl std::ops::Index<&Key> for Buckets {
    type Output = Stored;
    fn index(&self, key: &Key) -> &Stored {
        self.get(key).unwrap()
    }
}
impl Buckets {
    pub(in crate::cache) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub(in crate::cache) fn values(&self) -> impl Iterator<Item = &Stored> {
        self.iter().map(|(_, v)| v)
    }
}
fn key(name: &str, tag: u64) -> Key {
    let mut base = DnsCacheKey::new(name, 1, 1);
    base.ecs_tag = tag;
    Key::new(base, ResidentDnsResponseCacheScope::Reject)
}
fn insert(cache: &ResidentDnsRuntimeCache, key: Key, now: i64, ttl: i64) {
    cache
        .insert_response(now, key, DnsCacheEntry::new(now + ttl, now + ttl))
        .unwrap();
}
#[test]
fn ninth_replaces_expired_then_lru_and_last_removal_unlinks_bucket() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(512);
    let now = unix_now();
    let k = |t| key("hot.example", t);
    for i in 0..8 {
        insert(&cache, k(i), now, if i == 5 { 1 } else { 600 });
    }
    {
        let mut state = cache.shard(&k(0).base).lock().unwrap();
        let order = |state: &ResidentDnsRuntimeCacheState| {
            state
                .entries
                .map
                .values()
                .next()
                .unwrap()
                .iter()
                .map(|s| s.0)
                .collect::<Vec<_>>()
        };
        let before = order(&state);
        entries::lookup_scoped_response_snapshot(
            &mut state,
            now,
            &k(0),
            false,
            &cache.publications,
        )
        .unwrap();
        assert_eq!(before, order(&state));
        assert_eq!(
            state.entries.victim(&k(8), now + 2).unwrap().base.ecs_tag,
            5
        );
    }
    insert(&cache, k(8), now + 2, 600);
    insert(&cache, k(9), now + 2, 600);
    let mut state = cache.shard(&k(0).base).lock().unwrap();
    assert!(state.entries.contains_key(&k(0)));
    for i in [1, 5] {
        assert!(!state.entries.contains_key(&k(i)));
    }
    assert_eq!(state.entries.len(), 8);
    entries::remove_expired_entries(&mut state, now + 1000);
    assert_eq!(
        (
            state.entries.len(),
            state.entries.map.len(),
            state.retained_bytes
        ),
        (0, 0, 0)
    );
}

#[test]
fn concurrent_same_name_saturation_and_capacity_cleanup() {
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(160);
    let now = unix_now();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for worker in 0..8 {
            let cache = &cache;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for i in 0..600 {
                    let tag = (worker * 5 + i) % 23;
                    let k = key("hot.example", tag);
                    insert(cache, k.clone(), now, 300);
                    cache.lookup_key_has_any_ip(&k.base, false).unwrap();
                    insert(cache, key(&format!("{worker}-{i}.example"), tag), now, 300);
                }
            });
        }
    });
    let mut total = 0;
    let mut capacity = 0;
    for shard in &cache.shards {
        let mut state = shard.lock().unwrap();
        let n = state.entries.len();
        total += n;
        capacity += state.capacity_evictions;
        assert_eq!(state.deadlines.candidates().count(), n);
        assert_eq!(state.entries.iter().count(), n);
        assert_eq!(
            state.entries.values().map(|v| v.bytes).sum::<usize>(),
            state.retained_bytes
        );
        assert!(
            state
                .entries
                .map
                .values()
                .all(|b| (1..=8).contains(&b.len()))
        );
        entries::remove_expired_entries(&mut state, now + 301);
        assert_eq!(
            (
                state.entries.len(),
                state.entries.map.len(),
                state.retained_bytes
            ),
            (0, 0, 0)
        );
    }
    assert!(total <= 160 && capacity > 0);
    assert_eq!(cache.entry_count().unwrap(), 0);
}

#[test]
fn reload_keeps_inline_only_and_never_falls_back_to_a_plain_answer() {
    let now = unix_now();
    let source = ResidentDnsRuntimeCache::with_cache_entry_limit(512);
    let inline = (25u64 << 56) | 0x08080400;
    let k = |t| key("reload.example", t);
    insert(&source, k(inline), now, 200);
    insert(&source, k(1 << 63 | 123), now, 100);
    let snapshot = source.snapshot_for_reload().unwrap();
    assert_eq!(snapshot.entry_count(), 1);
    let dest = ResidentDnsRuntimeCache::with_cache_entry_limit(512);
    assert_eq!(dest.restore_reload_snapshot(&snapshot).unwrap(), 1);
    let state = dest.shard(&k(0).base).lock().unwrap();
    assert!(state.entries.contains_key(&k(inline)));
    assert!(!state.entries.contains_key(&k(0)));
    assert!(!state.entries.contains_key(&k(inline + 256)));
}
