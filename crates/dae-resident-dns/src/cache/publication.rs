use super::*;
use crate::outcome::{self, Kind};
use std::collections::HashMap;

#[derive(Default, Debug)]
pub(super) struct Registry {
    names: Mutex<HashMap<DnsCacheKey, ActiveName>>,
    sequence: AtomicU64,
}

#[derive(Default, Debug)]
struct ActiveName {
    publishers: usize,
    state: Arc<Mutex<Versions>>,
}

#[derive(Default, Debug)]
struct Versions {
    denied: u64,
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
        versions.types.insert(self.kind, self.sequence);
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
