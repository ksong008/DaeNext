use super::*;
#[test]
fn response_reload_rejects_snapshots_without_the_current_clock_epoch() {
    let source = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    let now = unix_now();
    let key = ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new("epoch.example", 1, 1),
        ResidentDnsResponseCacheScope::Reject,
    );
    source
        .insert_response(now, key, DnsCacheEntry::new(now + 60, now + 60))
        .unwrap();
    let mut snapshot = source.snapshot_for_reload().unwrap();
    snapshot.epoch = None;
    let target = ResidentDnsRuntimeCache::with_cache_entry_limit(4);
    assert_eq!(target.restore_reload_snapshot(&snapshot).unwrap(), 0);
    assert_eq!(target.entry_count().unwrap(), 0);
}
