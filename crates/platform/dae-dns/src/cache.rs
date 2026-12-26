use std::net::IpAddr;
use std::sync::Arc;

use crate::cache_key::{DnsCacheKey, DnsCacheKeyView};
use crate::error::DnsError;
use crate::message::{
    DnsAnswer, DnsPacketQuestionView, restore_packed_response_request_id,
    restore_packed_response_request_id_into,
};

mod entries;
mod removal;
mod transactions;

use entries::DnsCacheEntries;

pub const DNS_CACHE_MAX_ENTRIES: usize = 4096;

/// One-address admission snapshot. Only valid until the next store mutation.
/// A replacement updates its owner in place, an eviction removes another key.
#[derive(Debug)]
pub enum SingleAddressSlot {
    Vacant,
    Replace,
    Evict(DnsCacheKey, Arc<DnsCacheEntry>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsCacheEntry {
    pub route_owner_key: String,
    pub domain_bitmap: Vec<u32>,
    pub ips: Vec<IpAddr>,
    /// Ordered canonical CNAME targets, excluding the policy name.
    pub aliases: Option<Arc<[String]>>,
    pub hint_targets: Option<Box<[String]>>,
    pub has_any_ip: bool,
    pub deadline_unix: i64,
    pub original_deadline_unix: i64,
    pub packed_response: Vec<u8>,
}

impl DnsCacheEntry {
    pub fn new(deadline_unix: i64, original_deadline_unix: i64) -> Self {
        Self {
            route_owner_key: String::new(),
            domain_bitmap: Vec::new(),
            ips: Vec::new(),
            aliases: None,
            hint_targets: None,
            has_any_ip: false,
            deadline_unix,
            original_deadline_unix,
            packed_response: Vec::new(),
        }
    }

    pub fn cache_expires_at(&self) -> i64 {
        self.deadline_unix.max(self.original_deadline_unix)
    }

    pub fn lookup_deadline(&self, ignore_fixed_ttl: bool) -> i64 {
        if ignore_fixed_ttl {
            self.original_deadline_unix
        } else {
            self.deadline_unix
        }
    }

    pub fn fill_packed_response(&self, request_id: u16) -> Option<Vec<u8>> {
        restore_packed_response_request_id(&self.packed_response, request_id)
    }

    pub fn fill_packed_response_into(&self, request_id: u16, out: &mut Vec<u8>) -> Option<()> {
        restore_packed_response_request_id_into(&self.packed_response, request_id, out)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsCacheStats {
    pub hit_total: u64,
    pub expired_removal_total: u64,
    pub remove_callback_total: u64,
}

#[derive(Clone, Debug)]
pub struct DnsCacheStore {
    capacity: usize,
    entries: DnsCacheEntries,
    stats: DnsCacheStats,
}

impl Default for DnsCacheStore {
    fn default() -> Self {
        Self::new(DNS_CACHE_MAX_ENTRIES)
    }
}

impl DnsCacheStore {
    /// Best-effort preallocation for a bounded routing index. It must not
    /// change the admission limit, deadlines or the response cache policy.
    pub fn reserve_entry_capacity(&mut self) {
        if let DnsCacheEntries::Map { entries, .. } = &mut self.entries {
            let _ = entries.try_reserve(self.capacity.saturating_sub(entries.len()));
        }
    }

    /// Release excess buckets after a burst without evicting any responses.
    pub fn trim_sparse_entries(&mut self) {
        if let DnsCacheEntries::Map { entries, .. } = &mut self.entries
            && entries.capacity() >= 256
            && entries.len() <= entries.capacity() / 4
        {
            entries.shrink_to(entries.len() * 2);
        }
    }

    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: DnsCacheEntries::new(capacity),
            stats: DnsCacheStats::default(),
        }
    }

    /// Insert into a standalone cache. Automatic expiry/capacity eviction does
    /// not notify external routing owners; use `insert_with_eviction` and an
    /// explicit owner sweep transaction when entries have external owners.
    pub fn insert(&mut self, now_unix: i64, key: DnsCacheKey, mut entry: DnsCacheEntry) {
        entry.route_owner_key = key.to_string();
        self.insert_entry(now_unix, key, entry);
    }

    /// Insert without changing the owner key. Like `insert`, this can evict
    /// entries without updating any external routing owner.
    pub fn insert_without_route_owner_key(
        &mut self,
        now_unix: i64,
        key: DnsCacheKey,
        entry: DnsCacheEntry,
    ) {
        self.insert_entry(now_unix, key, entry);
    }

    fn insert_entry(&mut self, now_unix: i64, key: DnsCacheKey, entry: DnsCacheEntry) {
        if self.capacity == 0 {
            return;
        }
        if !self.entries.contains_key(&key) {
            self.evict_entries(now_unix);
        }
        self.entries.insert(key, entry);
    }

    pub fn lookup(
        &mut self,
        now_unix: i64,
        key: &DnsCacheKey,
        ignore_fixed_ttl: bool,
    ) -> Option<DnsCacheEntry> {
        self.lookup_ref(now_unix, key, ignore_fixed_ttl).cloned()
    }

    pub fn lookup_ref(
        &mut self,
        now_unix: i64,
        key: &DnsCacheKey,
        ignore_fixed_ttl: bool,
    ) -> Option<&DnsCacheEntry> {
        let (lookup_deadline, cache_expires_at) = {
            let entry = self.entries.get(key)?;
            (
                entry.lookup_deadline(ignore_fixed_ttl),
                entry.cache_expires_at(),
            )
        };
        if lookup_deadline > now_unix {
            self.stats.hit_total += 1;
            return self.entries.get(key);
        }
        if cache_expires_at > now_unix {
            return None;
        }
        self.entries.remove(key);
        self.stats.expired_removal_total += 1;
        self.stats.remove_callback_total += 1;
        None
    }

    pub fn lookup_view(
        &mut self,
        now_unix: i64,
        key: DnsCacheKeyView<'_>,
        ignore_fixed_ttl: bool,
    ) -> Option<&DnsCacheEntry> {
        let (lookup_deadline, cache_expires_at) = {
            let entry = self.entries.get_view(key)?;
            (
                entry.lookup_deadline(ignore_fixed_ttl),
                entry.cache_expires_at(),
            )
        };
        if lookup_deadline > now_unix {
            self.stats.hit_total += 1;
            return self.entries.get_view(key);
        }
        if cache_expires_at > now_unix {
            return None;
        }
        self.entries.remove_view(key);
        self.stats.expired_removal_total += 1;
        self.stats.remove_callback_total += 1;
        None
    }

    pub fn lookup_packet_question(
        &mut self,
        now_unix: i64,
        question: &DnsPacketQuestionView<'_>,
        ignore_fixed_ttl: bool,
    ) -> Result<Option<&DnsCacheEntry>, DnsError> {
        let (lookup_deadline, cache_expires_at) = {
            let Some(entry) = self.entries.get_packet_question(question)? else {
                return Ok(None);
            };
            (
                entry.lookup_deadline(ignore_fixed_ttl),
                entry.cache_expires_at(),
            )
        };
        if lookup_deadline > now_unix {
            self.stats.hit_total += 1;
            return self.entries.get_packet_question(question);
        }
        if cache_expires_at > now_unix {
            return Ok(None);
        }
        self.entries.remove_packet_question(question)?;
        self.stats.expired_removal_total += 1;
        self.stats.remove_callback_total += 1;
        Ok(None)
    }

    pub fn sweep(&mut self, now_unix: i64) -> Vec<DnsCacheEntry> {
        self.sweep_entries(now_unix)
            .into_iter()
            .map(|(_, entry)| entry)
            .collect()
    }

    pub fn sweep_entries(&mut self, now_unix: i64) -> Vec<(DnsCacheKey, DnsCacheEntry)> {
        self.sweep_entries_limited(now_unix, usize::MAX)
    }

    /// Remove at most `limit` expired entries; each returned entry may be restored
    /// if its external routing transaction fails.
    pub fn sweep_entries_limited(
        &mut self,
        now_unix: i64,
        limit: usize,
    ) -> Vec<(DnsCacheKey, DnsCacheEntry)> {
        let removed = self.entries.remove_expired_entries(now_unix, limit);
        self.stats.expired_removal_total += removed.len() as u64;
        self.stats.remove_callback_total += removed.len() as u64;
        removed
            .into_iter()
            .map(|(key, entry)| {
                (
                    key,
                    Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()),
                )
            })
            .collect()
    }

    pub fn next_expiry_unix(&self) -> Option<i64> {
        self.entries.next_expiry_unix()
    }

    pub fn restore_swept_entries(
        &mut self,
        entries: impl IntoIterator<Item = (DnsCacheKey, DnsCacheEntry)>,
    ) {
        let mut restored = 0_u64;
        for (key, entry) in entries {
            self.entries.insert(key, entry);
            restored = restored.saturating_add(1);
        }
        self.stats.expired_removal_total =
            self.stats.expired_removal_total.saturating_sub(restored);
        self.stats.remove_callback_total =
            self.stats.remove_callback_total.saturating_sub(restored);
    }

    pub fn snapshot_live_entries(&mut self, now_unix: i64) -> Vec<(DnsCacheKey, DnsCacheEntry)> {
        let _ = self.sweep(now_unix);
        let mut entries = Vec::with_capacity(self.entries.len());
        self.entries.for_each(|key, entry| {
            if entry.cache_expires_at() > now_unix {
                entries.push((key.clone(), entry.clone()));
            }
        });
        entries.sort_by(|(left, _), (right, _)| left.cmp(right));
        entries
    }

    pub fn snapshot_live_entries_shared(
        &self,
        now_unix: i64,
    ) -> Vec<(DnsCacheKey, Arc<DnsCacheEntry>)> {
        // A snapshot must not delete entries whose external owners still exist.
        let mut entries = Vec::with_capacity(self.entries.len());
        self.entries.for_each_shared(|key, entry| {
            if entry.cache_expires_at() > now_unix {
                entries.push((key.clone(), Arc::clone(entry)));
            }
        });
        entries.sort_by(|(left, _), (right, _)| left.cmp(right));
        entries
    }

    pub fn cache_stats_entries(&self, now_unix: i64) -> usize {
        self.entries.live_count(now_unix)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, key: &DnsCacheKey) -> bool {
        self.entries.contains_key(key)
    }

    pub fn remove(&mut self, key: &DnsCacheKey) -> Option<DnsCacheEntry> {
        self.entries
            .remove(key)
            .map(|entry| Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()))
    }

    pub fn shared_entry(&self, key: &DnsCacheKey) -> Option<Arc<DnsCacheEntry>> {
        self.entries.shared(key)
    }

    pub fn expired_entries_shared(
        &self,
        now: i64,
        limit: usize,
    ) -> Vec<(DnsCacheKey, Arc<DnsCacheEntry>)> {
        self.entries.expired_shared(now, limit)
    }

    /// Whether inserting one address touches at most one prior address.
    /// This is a read-only admission hint. An inconsistent deadline index
    /// must fall back to the transactional path for repair.
    pub fn single_address_replacement(&self, key: &DnsCacheKey) -> bool {
        self.single_address_slot(key).is_some()
    }

    /// Return the exact victim for a caller holding exclusive mutation access.
    /// Complex replacements and inconsistent indexes require the general path.
    pub fn single_address_slot(&self, key: &DnsCacheKey) -> Option<SingleAddressSlot> {
        self.entries.small_replacement(key, self.capacity)
    }

    pub fn capacity_eviction_key_for_insert(&mut self, key: &DnsCacheKey) -> Option<DnsCacheKey> {
        if self.entries.len() < self.capacity || self.entries.contains_key(key) {
            return None;
        }
        self.entries.oldest_key()
    }

    pub fn remove_capacity_eviction(&mut self, key: &DnsCacheKey) -> Option<DnsCacheEntry> {
        let entry = self.entries.remove(key)?;
        self.stats.remove_callback_total = self.stats.remove_callback_total.saturating_add(1);
        Some(Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()))
    }

    pub fn restore_capacity_eviction(&mut self, key: DnsCacheKey, entry: DnsCacheEntry) {
        self.entries.insert(key, entry);
        self.stats.remove_callback_total = self.stats.remove_callback_total.saturating_sub(1);
    }

    pub fn remove_packet_question(
        &mut self,
        question: &DnsPacketQuestionView<'_>,
    ) -> Result<Option<DnsCacheEntry>, DnsError> {
        self.entries.remove_packet_question(question).map(|entry| {
            entry.map(|entry| Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()))
        })
    }

    pub fn remove_packet_question_entry(
        &mut self,
        question: &DnsPacketQuestionView<'_>,
    ) -> Result<Option<(DnsCacheKey, DnsCacheEntry)>, DnsError> {
        self.entries
            .remove_packet_question_entry(question)
            .map(|entry| {
                entry.map(|(key, entry)| {
                    (
                        key,
                        Arc::try_unwrap(entry).unwrap_or_else(|entry| entry.as_ref().clone()),
                    )
                })
            })
    }

    pub fn stats(&self) -> &DnsCacheStats {
        &self.stats
    }

    fn evict_entries(&mut self, now_unix: i64) {
        let expired_count = self.entries.remove_expired(now_unix);
        self.stats.expired_removal_total += expired_count as u64;
        self.stats.remove_callback_total += expired_count as u64;

        while self.entries.len() >= self.capacity {
            let Some(oldest_key) = self.entries.oldest_key() else {
                break;
            };
            if self.entries.remove(&oldest_key).is_some() {
                self.stats.remove_callback_total += 1;
            }
        }
    }
}

pub fn effective_deadline_from_ttl(
    now_unix: i64,
    upstream_ttl: i64,
    fixed_domain_ttl: Option<i64>,
) -> (i64, i64) {
    let original = now_unix + upstream_ttl;
    let effective = fixed_domain_ttl
        .map(|ttl| now_unix + ttl)
        .unwrap_or(original);
    (effective, original)
}

pub fn min_answer_ttl(answers: &[DnsAnswer]) -> Option<u32> {
    answers.iter().map(DnsAnswer::ttl).min()
}

pub fn summarize_answer_ips(answers: &[DnsAnswer]) -> (Vec<IpAddr>, bool) {
    let mut ips = Vec::new();
    let mut has_any_ip = false;
    for answer in answers {
        if let Some(ip) = answer.ip() {
            has_any_ip = true;
            if !ip.is_unspecified() {
                ips.push(ip);
            }
        }
    }
    (ips, has_any_ip)
}

#[cfg(test)]
#[path = "../tests/unit/cache.rs"]
mod tests;
