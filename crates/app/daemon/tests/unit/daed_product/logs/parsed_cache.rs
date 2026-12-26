use super::*;

fn version(seed: u64) -> ProductLogContentVersion {
    let path = std::env::temp_dir().join(format!("dae-parsed-cache-{}-{seed}", std::process::id()));
    std::fs::write(&path, seed.to_string().repeat(seed as usize)).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let version = ProductLogContentVersion::from_metadata(&metadata);
    std::fs::remove_file(path).unwrap();
    version
}

fn entries() -> Arc<[ProductLogEntry]> {
    Vec::new().into()
}

fn low_memory_cache() -> ParsedLogCache {
    ParsedLogCache {
        max_bytes: PARSED_LOG_LOW_MEMORY_BYTES,
        ..Default::default()
    }
}

#[test]
fn cache_evicts_by_total_bytes_but_keeps_recent_hits() {
    let now = Instant::now();
    let mut cache = low_memory_cache();
    for seed in 1..=5 {
        let scan = now + Duration::from_millis(seed);
        cache.insert(version(seed), entries(), 512 * 1024, scan, scan);
    }
    assert_eq!(cache.entries.len(), 4);
    assert_eq!(cache.retained_bytes, PARSED_LOG_LOW_MEMORY_BYTES);

    let key = cache.entries.front().unwrap().version;
    assert!(cache.get(key, now + Duration::from_secs(1)).is_some());
    cache.insert(
        version(6),
        entries(),
        512 * 1024,
        now + Duration::from_secs(2),
        now + Duration::from_secs(2),
    );
    assert_eq!(cache.entries.len(), 4);
    assert_eq!(cache.retained_bytes, PARSED_LOG_LOW_MEMORY_BYTES);
    assert!(cache.entries.iter().any(|entry| entry.version == key));
}

#[test]
fn wide_scan_keeps_segments_it_has_already_read() {
    let now = Instant::now();
    let mut cache = low_memory_cache();
    let first = version(11);
    cache.insert(first, entries(), 512 * 1024, now, now);
    for seed in 12..=15 {
        cache.insert(version(seed), entries(), 512 * 1024, now, now);
    }
    assert_eq!(cache.entries.len(), 4);
    assert_eq!(cache.retained_bytes, PARSED_LOG_LOW_MEMORY_BYTES);
    assert_eq!(cache.entries.front().unwrap().version, first);
}

#[test]
fn cache_drops_entries_idle_for_thirty_seconds() {
    let now = Instant::now();
    let mut cache = ParsedLogCache::default();
    let key = version(10);
    cache.insert(key, entries(), 128 * 1024, now, now);
    assert!(cache.get(key, now + Duration::from_secs(29)).is_some());
    assert!(cache.get(key, now + Duration::from_secs(60)).is_none());
    assert!(cache.entries.is_empty());
    assert_eq!(cache.retained_bytes, 0);
}

#[test]
fn cache_clear_releases_all_entries() {
    let now = Instant::now();
    let mut cache = ParsedLogCache::default();
    cache.insert(version(20), entries(), 1024, now, now);
    cache.insert(version(21), entries(), 2048, now, now);
    cache.clear();
    assert!(cache.entries.is_empty());
    assert_eq!(cache.retained_bytes, 0);
}
