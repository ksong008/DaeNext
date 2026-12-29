//! The shard mutex serializes accesses already. A hit advances a local clock
//! without moving a slot. All removals go through entries::remove_cache_entry_shared.
use super::*;
use smallvec::SmallVec;
use std::borrow::Borrow;
use std::cmp::Ordering;

type Key = ResidentDnsResponseCacheKey;
type Stored = ResidentDnsStoredCacheEntry;
const MAX: usize = 8;
pub(super) type Bucket = SmallVec<[(u64, Box<Stored>); 2]>;

// Compare the immutable parts of the full key without allocating a second
// qname or cloning a group scope on a cache hit.
trait Identity {
    fn key(&self) -> &Key;
}
impl Identity for Key {
    fn key(&self) -> &Key {
        self
    }
}
#[derive(Debug)]
struct Anchor(Arc<Key>);
impl Identity for Anchor {
    fn key(&self) -> &Key {
        &self.0
    }
}
impl Borrow<dyn Identity> for Anchor {
    fn borrow(&self) -> &(dyn Identity + 'static) {
        self
    }
}
fn identity(
    k: &Key,
) -> (
    u32,
    &str,
    u16,
    u16,
    &ResidentDnsResponseCacheScope,
    &Option<dns::DnsRequestReuse>,
) {
    (
        k.base.view_id,
        &k.base.qname,
        k.base.qtype,
        k.base.qclass,
        &k.scope,
        &k.reuse,
    )
}
macro_rules! order {
    ($ty:ty) => {
        impl Ord for $ty {
            fn cmp(&self, other: &Self) -> Ordering {
                identity(self.key()).cmp(&identity(other.key()))
            }
        }
        impl PartialOrd for $ty {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
        impl PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                self.cmp(other) == Ordering::Equal
            }
        }
        impl Eq for $ty {}
    };
}
order!(Anchor);
order!(dyn Identity);

#[derive(Debug, Default)]
pub(super) struct Buckets {
    map: BTreeMap<Anchor, Bucket>,
    count: usize,
}
impl Buckets {
    pub(super) fn len(&self) -> usize {
        self.count
    }
    pub(super) fn contains_key(&self, key: &Key) -> bool {
        self.get(key).is_some()
    }
    pub(super) fn get(&self, key: &Key) -> Option<&Stored> {
        self.map
            .get(key as &dyn Identity)?
            .iter()
            .find(|s| s.0 == key.base.ecs_tag)
            .map(|s| s.1.as_ref())
    }
    pub(super) fn get_mut(&mut self, key: &Key) -> Option<&mut Stored> {
        self.map
            .get_mut(key as &dyn Identity)?
            .iter_mut()
            .find(|s| s.0 == key.base.ecs_tag)
            .map(|s| s.1.as_mut())
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = (&Arc<Key>, &Stored)> {
        self.map
            .values()
            .flatten()
            .map(|(_, v)| (&v.deadline.key, v.as_ref()))
    }
    pub(super) fn scoped(&self, first: Key) -> impl Iterator<Item = (&Arc<Key>, &Stored)> {
        let tag = first.base.ecs_tag;
        let first = Arc::new(first);
        self.map
            .range(Anchor(Arc::clone(&first))..)
            .take_while(move |(anchor, _)| {
                let a = &anchor.0.base;
                let b = &first.base;
                a.qname == b.qname
                    && a.qclass == b.qclass
                    && a.qtype == b.qtype
                    && a.view_id == b.view_id
            })
            .filter_map(move |(_, bucket)| {
                let (_, v) = bucket.iter().find(|s| s.0 == tag)?;
                Some((&v.deadline.key, v.as_ref()))
            })
    }
    pub(super) fn victim(&self, key: &Key, now: i64) -> Option<Arc<Key>> {
        let b = self.map.get(key as &dyn Identity)?;
        if b.len() < MAX {
            return None;
        }
        b.iter()
            .min_by_key(|(_, v)| (v.entry.cache_expires_at() > now, v.access))
            .map(|(_, v)| Arc::clone(&v.deadline.key))
    }
    pub(super) fn insert(&mut self, key: Arc<Key>, value: Stored) {
        let tag = key.base.ecs_tag;
        let b = self.map.entry(Anchor(key)).or_default();
        debug_assert!(b.len() < MAX && b.iter().all(|s| s.0 != tag));
        b.push((tag, Box::new(value)));
        self.count += 1;
    }
    pub(super) fn remove(&mut self, key: &Key) -> Option<Stored> {
        let b = self.map.get_mut(key as &dyn Identity)?;
        let index = b.iter().position(|s| s.0 == key.base.ecs_tag)?;
        let (_, stored) = b.swap_remove(index);
        if b.is_empty() {
            self.map.remove(key as &dyn Identity);
        }
        self.count -= 1;
        Some(*stored)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/cache/buckets.rs"]
mod tests;
