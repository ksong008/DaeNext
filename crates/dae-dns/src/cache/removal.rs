use super::*;

impl DnsCacheStore {
    /// Remove without materializing an owned entry or notifying its external
    /// owner. The caller must first finish any external owner transaction.
    pub fn discard(&mut self, key: &DnsCacheKey) -> bool {
        self.entries.remove(key).is_some()
    }

    /// Discard a bounded expired batch after its external owner transaction.
    /// Shared snapshots can outlive this call without forcing deep copies.
    /// Stale deadline records count toward the scan limit and are also cleared,
    /// even when the batch contains no actual expired cache entries.
    pub fn discard_expired_entries_limited(&mut self, now_unix: i64, limit: usize) -> usize {
        let removed = self.entries.remove_expired_entries(now_unix, limit);
        let count = removed.len();
        self.stats.expired_removal_total += count as u64;
        self.stats.remove_callback_total += count as u64;
        count
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/removal/tests.rs"]
mod tests;
