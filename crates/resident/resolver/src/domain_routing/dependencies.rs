//! The policy name owns the contribution. Canonical names only identify
//! dependencies. All changes run inside the same routing transaction.
use super::*;
use std::collections::BTreeSet;

#[derive(Default, Debug)]
pub(super) struct Index {
    // Address owners are bounded by the routing cache. Each has <=16 links.
    sources: HashMap<DnsCacheKey, BTreeSet<DnsCacheKey>>,
}

pub(super) fn named(key: &DnsCacheKey, name: &str, kind: u16) -> DnsCacheKey {
    DnsCacheKey {
        qname: name.to_owned(),
        qtype: kind,
        view_id: key.view_id,
        ecs_tag: key.ecs_tag,
        qclass: key.qclass,
    }
}

impl Index {
    pub fn link(&mut self, key: &DnsCacheKey, entry: &DnsCacheEntry) {
        for name in entry.aliases.as_deref().unwrap_or_default() {
            self.sources
                .entry(named(key, name, key.qtype))
                .or_default()
                .insert(key.clone());
        }
    }
    pub fn unlink(&mut self, key: &DnsCacheKey, entry: &DnsCacheEntry) {
        for name in entry.aliases.as_deref().unwrap_or_default() {
            let target = named(key, name, key.qtype);
            if let Some(keys) = self.sources.get_mut(&target) {
                keys.remove(key);
                if keys.is_empty() {
                    self.sources.remove(&target);
                }
            }
        }
    }
    pub fn dependents(&self, key: &DnsCacheKey) -> impl Iterator<Item = &DnsCacheKey> {
        self.sources.get(key).into_iter().flatten()
    }
}

impl ResidentDnsDomainRoutingState {
    pub(super) fn discard_owner(&mut self, key: &DnsCacheKey) {
        if !self.dependencies.sources.is_empty()
            && let Some(entry) = self.cache.shared_entry(key)
        {
            self.dependencies.unlink(key, &entry);
        }
        self.cache.discard(key);
    }

    pub(super) fn install_owner(
        &mut self,
        key: DnsCacheKey,
        entry: DnsCacheEntry,
    ) -> Result<(), String> {
        if !self.dependencies.sources.is_empty()
            && let Some(old) = self.cache.shared_entry(&key)
        {
            self.dependencies.unlink(&key, &old);
        }
        self.dependencies.link(&key, &entry);
        self.cache.insert_with_eviction(key, entry, |evicted, _| {
            for (victim, old) in evicted {
                self.dependencies.unlink(victim, old);
            }
            Ok::<_, String>(())
        })?;
        Ok(())
    }
}
