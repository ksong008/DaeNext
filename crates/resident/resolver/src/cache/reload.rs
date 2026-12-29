use super::entries::remove_expired_entries;
use super::*;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResidentDnsRuntimeCacheSnapshot {
    entries: Vec<SnapshotEntry>,
    epoch: Option<std::time::Instant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SnapshotEntry {
    key: Arc<ResidentDnsResponseCacheKey>,
    metadata: EntryMetadata,
    entry: Arc<DnsCacheEntry>,
    stale_until: Option<i64>,
}

impl ResidentDnsRuntimeCacheSnapshot {
    pub(crate) fn routing_candidates(
        &self,
    ) -> impl Iterator<Item = (&DnsCacheKey, &Arc<DnsCacheEntry>)> {
        let now = unix_now();
        let valid = self.epoch == Some(crate::clock::cache_epoch());
        self.entries
            .iter()
            .filter(move |v| {
                valid
                    && !v.entry.ips.is_empty()
                    && v.entry.cache_expires_at() > now
                    && !matches!(v.key.scope, ResidentDnsResponseCacheScope::Reject)
            })
            .map(|v| (&v.key.base, &v.entry))
    }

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
                        if stored.deadline.key.emergency_epoch().is_some()
                            || stored.deadline.key.base.view_id != 0
                            || stored.deadline.key.base.ecs_tag >> 63 != 0
                            || stored.entry.hint_targets.is_some()
                            || !self.publications.valid(&stored.deadline.key.base, stored)
                        {
                            return false;
                        }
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
                    .map(|(_, stored)| SnapshotEntry {
                        key: Arc::clone(&stored.deadline.key),
                        metadata: stored.metadata.clone(),
                        entry: Arc::clone(&stored.entry),
                        stale_until: stored.stale_until,
                    }),
            );
        }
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
        // Visit hot answers last when shrinking. The second linear pass
        // avoids sorting or allocating a second vector of all snapshots.
        let cold = snapshot.entries.iter().filter(|s| !s.metadata.referenced);
        let hot = snapshot.entries.iter().filter(|s| s.metadata.referenced);
        for stored in cold.chain(hot) {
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
            let mut metadata = stored.metadata.clone();
            metadata.dependency_epoch = self.publications.epoch();
            restored += usize::from(self.store_response(
                now_unix,
                Arc::clone(&stored.key),
                Arc::clone(entry),
                stale_until,
                metadata,
                StoreMode::Restore,
            ));
        }
        Ok(restored)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/reload.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/cache/reload/epoch.rs"]
mod epoch_tests;
