use super::*;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResidentDnsRuntimeCacheSnapshot {
    entries: Vec<SnapshotEntry>,
    epoch: Option<std::time::Instant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SnapshotEntry {
    key: ResidentDnsResponseCacheKey,
    entry: Arc<DnsCacheEntry>,
    stale_until: Option<i64>,
}

impl ResidentDnsRuntimeCacheSnapshot {
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

impl ResidentDnsRuntimeCache {
    pub fn snapshot_for_reload(&self) -> Result<ResidentDnsRuntimeCacheSnapshot, String> {
        let now_unix = unix_now();
        let mut entries = Vec::new();
        for shard in &self.shards {
            let mut state = lock_cache_shard(shard);
            remove_expired_entries(&mut state, now_unix);
            entries.extend(
                state
                    .entries
                    .iter()
                    .filter(|(_, stored)| {
                        let expires = if self.stale_enabled() {
                            stored.entry.deadline_unix
                        } else {
                            stored.entry.cache_expires_at()
                        };
                        expires > now_unix
                            || stored
                                .stale_until
                                .is_some_and(|deadline| deadline > now_unix)
                    })
                    .map(|(key, stored)| SnapshotEntry {
                        key: key.clone(),
                        entry: Arc::clone(&stored.entry),
                        stale_until: stored.stale_until,
                    }),
            );
        }
        entries.sort_by(|left, right| left.key.cmp(&right.key));
        Ok(ResidentDnsRuntimeCacheSnapshot {
            entries,
            epoch: Some(crate::clock::cache_epoch()),
        })
    }

    pub fn restore_reload_snapshot(
        &self,
        snapshot: &ResidentDnsRuntimeCacheSnapshot,
    ) -> Result<usize, String> {
        // This opaque snapshot is for same-process reload only. A future disk
        // format must explicitly validate wall expiry and remaining lifetime.
        if snapshot.epoch != Some(crate::clock::cache_epoch()) || snapshot.entries.is_empty() {
            return Ok(0);
        }
        let now_unix = unix_now();
        let mut restored = 0_usize;
        for stored in &snapshot.entries {
            let entry = &stored.entry;
            // Carry the source's absolute cutoff across the reload. Allow a
            // stricter destination policy to shorten or disable that window.
            let stale_until = stored
                .stale_until
                .filter(|_| self.stale_enabled())
                .map(|deadline| {
                    deadline.min(entry.deadline_unix.saturating_add(self.stale_retention))
                })
                .filter(|deadline| *deadline > now_unix);
            if entry.cache_expires_at() <= now_unix && stale_until.is_none() {
                continue;
            }
            restored += usize::from(self.store_response(
                now_unix,
                stored.key.clone(),
                Arc::clone(entry),
                stale_until,
                true,
            ));
        }
        Ok(restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                key: key.clone(),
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
            .insert_response(now, second, DnsCacheEntry::new(now + 60, now + 60))
            .unwrap();
        assert_eq!(cache.entry_len(), 1);

        let large = ResidentDnsResponseCacheKey::new(
            DnsCacheKey::new("large.example.", 1, 1),
            ResidentDnsResponseCacheScope::Reject,
        );
        let mut large_entry = DnsCacheEntry::new(now + 60, now + 60);
        large_entry.packed_response = vec![0; DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES + 1];
        cache.insert_response(now, large, large_entry).unwrap();
        assert_eq!(cache.entry_len(), 1);
    }
}

#[cfg(test)]
mod epoch_tests {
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
}
