use super::*;

impl DnsCacheStore {
    /// Insert after a transactional external-owner update. Expiration is left to
    /// the caller's explicit sweep transaction; no removed owner is hidden.
    /// On callback failure the victim retains its original position without changing
    /// removal statistics or replacing the previous value of the inserted key.
    pub fn insert_with_eviction<E>(
        &mut self,
        key: DnsCacheKey,
        entry: DnsCacheEntry,
        apply: impl FnOnce(&[(DnsCacheKey, Arc<DnsCacheEntry>)], &DnsCacheEntry) -> Result<(), E>,
    ) -> Result<bool, E> {
        if self.capacity == 0 {
            return Ok(false);
        }
        // A bounded store admits one key at a time. Stage the victim
        // without unlinking it until the callback accepts the transaction.
        // Removing and reinserting on failure would change equal-TTL order.
        if self.entries.len() > self.capacity && !self.entries.contains_key(&key) {
            // Restoring a batch can temporarily exceed capacity. Select all
            // victims from live entries, including when an index needs repair.
            let count = self.entries.len() - self.capacity + 1;
            let evicted = self.entries.overflow_victims(count);
            apply(&evicted, &entry)?;
            for (key, _) in &evicted {
                self.entries.remove(key);
            }
            self.stats.remove_callback_total += evicted.len() as u64;
        } else if let Some(victim) = self.capacity_eviction_key_for_insert(&key)
            && let Some(old) = self.shared_entry(&victim)
        {
            let evicted = (victim, old);
            apply(std::slice::from_ref(&evicted), &entry)?;
            self.entries.remove(&evicted.0);
            self.stats.remove_callback_total += 1;
        } else {
            apply(&[], &entry)?;
        }
        self.entries.insert(key, entry);
        Ok(true)
    }
}

impl DnsCacheEntries {
    fn overflow_victims(&self, count: usize) -> Vec<(DnsCacheKey, Arc<DnsCacheEntry>)> {
        let mut ordered: Vec<_> = match self {
            Self::Small(entries) => entries
                .iter()
                .enumerate()
                .map(|(i, (k, e))| (i as u64, k, e))
                .collect(),
            Self::Map { entries, .. } => entries.iter().map(|(k, (id, e))| (*id, k, e)).collect(),
        };
        ordered.sort_unstable_by_key(|(id, _, e)| (e.cache_expires_at(), *id));
        ordered
            .into_iter()
            .take(count)
            .map(|(_, k, e)| (k.clone(), Arc::clone(e)))
            .collect()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/transactions.rs"]
mod tests;
