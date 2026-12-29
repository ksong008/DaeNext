use super::*;
use crate::outcome::{self, Kind};
use std::collections::HashMap;

#[derive(Default, Debug)]
pub(super) struct Registry {
    names: Mutex<HashMap<DnsCacheKey, ActiveName>>,
    sequence: AtomicU64,
    dependencies: Mutex<History>,
    epoch: AtomicU64,
}

// Arrival order guards cached templates. Issue order guards older queries
// that discover a dependency only after the negative answer was committed.
// On overflow a conservative floor prevents resurrection of a removed key.
#[derive(Default, Debug)]
struct Stamp {
    issued: u64,
    epoch: u64,
}
#[derive(Default, Debug)]
struct History {
    denied: HashMap<DnsCacheKey, Stamp>,
    floor: Stamp,
}
impl History {
    fn newer(
        &self,
        key: &DnsCacheKey,
        entry: &DnsCacheEntry,
        at: u64,
        read: impl Fn(&Stamp) -> u64,
    ) -> bool {
        if self.denied.is_empty() && read(&self.floor) == 0 {
            return false;
        }
        let newer = |target: &DnsCacheKey| self.denied.get(target).is_some_and(|s| read(s) > at);
        if newer(key) {
            return true;
        }
        let check = |name: &str, qtype| {
            read(&self.floor) > at
                || newer(&DnsCacheKey {
                    qname: name.to_owned(),
                    qtype,
                    qclass: key.qclass,
                    view_id: key.view_id,
                    ecs_tag: key.ecs_tag,
                })
        };
        entry
            .aliases
            .as_deref()
            .is_some_and(|path| path.iter().any(|n| check(n, key.qtype)))
            || entry.hint_targets.iter().any(|names| {
                names
                    .iter()
                    .zip(&entry.ips)
                    .any(|(n, ip)| check(n, if ip.is_ipv4() { 1 } else { 28 }))
            })
    }
}
impl Registry {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    pub(super) fn valid(&self, key: &DnsCacheKey, s: &ResidentDnsStoredCacheEntry) -> bool {
        (s.entry.aliases.is_none() && s.entry.hint_targets.is_none())
            || s.metadata.dependency_epoch == self.epoch()
            || !self
                .dependencies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .newer(key, &s.entry, s.metadata.dependency_epoch, |stamp| {
                    stamp.epoch
                })
    }
}

#[derive(Default, Debug)]
struct ActiveName {
    publishers: usize,
    state: Arc<Mutex<Versions>>,
}

#[derive(Default, Debug)]
struct Versions {
    denied: u64,
    // Most names only have one active question type. Keep that version
    // inline and allocate a tree only for overlapping address families.
    first: Option<(u16, u64)>,
    types: BTreeMap<u16, u64>,
}

/// Only outstanding queries retain versions. Ordering starts before the
/// network exchange, independently of when a complete answer arrives.
pub(crate) struct Publication {
    cache: Arc<ResidentDnsRuntimeCache>,
    name: DnsCacheKey,
    kind: u16,
    sequence: u64,
    state: Arc<Mutex<Versions>>,
}

impl ResidentDnsRuntimeCache {
    pub(crate) fn start(self: &Arc<Self>, key: &DnsCacheKey) -> Publication {
        let mut name = key.clone();
        name.qtype = 0;
        let mut names = self
            .publications
            .names
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let active = names.entry(name.clone()).or_default();
        active.publishers += 1;
        let state = Arc::clone(&active.state);
        let sequence = self.publications.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        Publication {
            cache: Arc::clone(self),
            name,
            kind: key.qtype,
            sequence,
            state,
        }
    }
}

impl Publication {
    pub(crate) fn superseded(&self, key: &DnsCacheKey, entry: &DnsCacheEntry) -> bool {
        if self.cache.publications.epoch() == 0 {
            return false;
        }
        self.cache
            .publications
            .dependencies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .newer(key, entry, self.sequence, |v| v.issued)
    }

    pub(crate) fn deny(&self, targets: &[DnsCacheKey], limit: usize) {
        if targets.is_empty() {
            return;
        }
        let registry = &self.cache.publications;
        let mut history = registry
            .dependencies
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let epoch = registry.epoch.load(Ordering::Relaxed) + 1;
        for key in targets {
            if history.denied.len() >= limit && !history.denied.contains_key(key) {
                let History { floor, denied } = &mut *history;
                for (_, stamp) in denied.drain() {
                    floor.issued = floor.issued.max(stamp.issued);
                    floor.epoch = floor.epoch.max(stamp.epoch);
                }
            }
            let stamp = history.denied.entry(key.clone()).or_default();
            stamp.issued = stamp.issued.max(self.sequence);
            stamp.epoch = epoch;
        }
        registry.epoch.store(epoch, Ordering::Release);
    }

    // Called inside routing admission when enabled, otherwise this short
    // per-name section serializes cross-shard cache invalidation and insertion.
    pub(crate) fn commit<T>(
        &self,
        whole_name: bool,
        operation: impl FnOnce() -> outcome::Result<T>,
    ) -> outcome::Result<T> {
        let mut versions = self
            .state
            .lock()
            .map_err(|_| Kind::Internal.error("DNS publication lock poisoned"))?;
        if versions.denied > self.sequence
            || versions
                .first
                .is_some_and(|(kind, n)| (whole_name || kind == self.kind) && n > self.sequence)
            || if whole_name {
                versions.types.values().any(|&n| n > self.sequence)
            } else {
                versions
                    .types
                    .get(&self.kind)
                    .is_some_and(|&n| n > self.sequence)
            }
        {
            return Err(Kind::Superseded.error("DNS answer superseded by a newer publication"));
        }
        let result = operation()?;
        if whole_name {
            versions.denied = self.sequence;
        }
        if versions.first.is_none_or(|(kind, _)| kind == self.kind) {
            versions.first = Some((self.kind, self.sequence));
        } else {
            versions.types.insert(self.kind, self.sequence);
        }
        Ok(result)
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        let mut names = self
            .cache
            .publications
            .names
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Concurrent destructors release their Arc fields only after leaving
        // this lock. Count registrations here so neither can miss the last one.
        if let Some(active) = names.get_mut(&self.name) {
            active.publishers -= 1;
            if active.publishers == 0 {
                names.remove(&self.name);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/publication.rs"]
mod tests;
