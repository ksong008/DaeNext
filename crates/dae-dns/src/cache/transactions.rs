use super::*;

impl DnsCacheStore {
    /// Insert after a transactional external-owner update. Expiration is left to
    /// the caller's explicit sweep transaction; no removed owner is hidden.
    /// On callback failure all capacity victims are restored without changing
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
        let mut evicted = Vec::new();
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            while self.entries.len() >= self.capacity {
                let Some(victim) = self.entries.oldest_key() else {
                    break;
                };
                if let Some(entry) = self.entries.remove(&victim) {
                    evicted.push((victim, entry));
                }
            }
        }
        if let Err(error) = apply(&evicted, &entry) {
            for (key, entry) in evicted {
                self.entries.insert(
                    key,
                    Arc::try_unwrap(entry).unwrap_or_else(|entry| (*entry).clone()),
                );
            }
            return Err(error);
        }
        self.stats.remove_callback_total += evicted.len() as u64;
        self.entries.insert(key, entry);
        Ok(true)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/transactions.rs"]
mod tests;
