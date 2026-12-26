//! Dense storage for routing indexes with continuous one-in/one-out eviction.
//! Only the chain heads are sparse. A removal unlinks a row immediately,
//! so churn cannot exhaust the insertion budget while the live set fits.
use hashbrown::Equivalent;
use std::collections::TryReserveError;
use std::hash::{BuildHasher, Hash, RandomState};

// Row indices never escape the table. Reserve the last link for end of chain.
const END: u32 = u32::MAX;

#[derive(Debug, Clone)]
struct Row<K, V> {
    hash: u64,
    next: u32,
    key: K,
    value: V,
}

#[derive(Debug, Clone)]
pub struct RouteIndex<K, V> {
    hash: RandomState,
    heads: Vec<u32>,
    rows: Vec<Row<K, V>>,
}

impl<K, V> Default for RouteIndex<K, V> {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            heads: Vec::new(),
            rows: Vec::new(),
        }
    }
}

impl<K: Hash + Eq, V> RouteIndex<K, V> {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.rows.capacity().min(self.heads.len())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.rows.iter().map(|r| (&r.key, &r.value))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.rows.iter().map(|r| &r.key)
    }

    fn rebuild(&mut self, buckets: usize) {
        self.heads.clear();
        self.heads.resize(buckets, END);
        for (index, row) in self.rows.iter_mut().enumerate() {
            let head = &mut self.heads[row.hash as usize & (buckets - 1)];
            row.next = std::mem::replace(head, index as u32);
        }
    }

    /// Preallocate for live rows, including multi-address spillover when known.
    /// Neither allocation failure can invalidate existing chains.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        if additional > END as usize - self.len() {
            // Report capacity overflow without allocating or changing either vector.
            return self.heads.try_reserve_exact(usize::MAX);
        }
        self.rows.try_reserve_exact(additional)?;
        let needed = self.len() + additional;
        if needed > self.heads.len() {
            // Reserving two compact chain heads per live row
            // avoids following a large row on most negative lookups.
            let buckets = needed.next_power_of_two() * 2;
            self.heads.try_reserve_exact(buckets - self.heads.len())?;
            self.rebuild(buckets);
        }
        Ok(())
    }

    pub fn shrink_to(&mut self, min: usize) {
        let target = self.len().max(min);
        self.rows.shrink_to(target);
        let buckets = if target == 0 {
            0
        } else {
            target
                .saturating_mul(2)
                .checked_next_power_of_two()
                .unwrap_or(self.heads.len())
        };
        if buckets < self.heads.len() {
            self.rebuild(buckets);
            self.heads.shrink_to_fit();
        }
    }

    fn find<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q, hash: u64) -> Option<usize> {
        if self.heads.is_empty() {
            return None;
        }
        let mut index = self.heads[hash as usize & (self.heads.len() - 1)];
        while index != END {
            let row = &self.rows[index as usize];
            if row.hash == hash && key.equivalent(&row.key) {
                return Some(index as usize);
            }
            index = row.next;
        }
        None
    }

    pub fn get<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> Option<&V> {
        self.find(key, self.hash.hash_one(key))
            .map(|i| &self.rows[i].value)
    }

    pub fn get_mut<Q: Hash + Equivalent<K> + ?Sized>(&mut self, key: &Q) -> Option<&mut V> {
        self.find(key, self.hash.hash_one(key))
            .map(|i| &mut self.rows[i].value)
    }

    pub fn contains_key<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> bool {
        self.get(key).is_some()
    }

    fn append(&mut self, hash: u64, key: K, value: V) -> &mut V {
        let index = self.len();
        assert!(index < END as usize, "routing index capacity exceeded");
        if index == self.heads.len() {
            self.rebuild((index * 2).max(8));
        }
        let bucket = hash as usize & (self.heads.len() - 1);
        let head = &mut self.heads[bucket];
        self.rows.push(Row {
            hash,
            next: *head,
            key,
            value,
        });
        *head = index as u32;
        &mut self.rows[index].value
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let hash = self.hash.hash_one(&key);
        if let Some(i) = self.find(&key, hash) {
            return Some(std::mem::replace(&mut self.rows[i].value, value));
        }
        self.append(hash, key, value);
        None
    }

    pub fn get_or_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        let hash = self.hash.hash_one(&key);
        if let Some(i) = self.find(&key, hash) {
            return &mut self.rows[i].value;
        }
        self.append(hash, key, V::default())
    }

    pub fn remove_entry<Q: Hash + Equivalent<K> + ?Sized>(&mut self, key: &Q) -> Option<(K, V)> {
        if self.rows.is_empty() {
            return None;
        }
        let hash = self.hash.hash_one(key);
        let mask = self.heads.len() - 1;
        let head = &mut self.heads[hash as usize & mask];
        let mut index = *head;
        let mut prev = END;
        while index != END {
            let row = &self.rows[index as usize];
            if hash == row.hash && key.equivalent(&row.key) {
                // Unlink before moving the tail, including when both rows
                // belong to the same chain or point directly at each other.
                let next = row.next;
                if prev == END {
                    *head = next;
                } else {
                    self.rows[prev as usize].next = next;
                }
                let removed = self.rows.swap_remove(index as usize);
                let last = self.rows.len() as u32;
                if index != last {
                    let moved = &mut self.heads[self.rows[index as usize].hash as usize & mask];
                    if *moved == last {
                        *moved = index;
                    } else {
                        let mut pred = *moved;
                        while self.rows[pred as usize].next != last {
                            pred = self.rows[pred as usize].next;
                        }
                        self.rows[pred as usize].next = index;
                    }
                }
                return Some((removed.key, removed.value));
            }
            prev = index;
            index = row.next;
        }
        None
    }

    pub fn remove<Q: Hash + Equivalent<K> + ?Sized>(&mut self, key: &Q) -> Option<V> {
        self.remove_entry(key).map(|(_, v)| v)
    }
}

impl<K: Hash + Eq, V: PartialEq> PartialEq for RouteIndex<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}
impl<K: Hash + Eq, V: Eq> Eq for RouteIndex<K, V> {}

#[cfg(test)]
#[path = "../tests/unit/route_index.rs"]
mod tests;
