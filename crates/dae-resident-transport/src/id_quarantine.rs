use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::time::Instant;

/// Closed UDP IDs stay unavailable to late replies until expiry or eviction.
/// Each ID owns exactly one deadline, including when its deadline is renewed.
#[derive(Default)]
pub(super) struct IdQuarantine<Id> {
    ids: HashMap<Id, Instant>,
    deadlines: BTreeSet<(Instant, Id)>,
    next: Option<Instant>,
}

impl<Id: Copy + Hash + Ord> IdQuarantine<Id> {
    pub(super) fn len(&self) -> usize {
        self.ids.len()
    }

    pub(super) fn contains_key(&self, id: &Id) -> bool {
        self.ids.contains_key(id)
    }

    pub(super) fn clear(&mut self) {
        self.ids.clear();
        self.deadlines.clear();
        self.next = None;
    }

    /// Reports a net increase for the owner's active-ID counter.
    pub(super) fn insert(&mut self, id: Id, expiry: Instant, limit: usize) -> bool {
        let before = self.len();
        if let Some(previous) = self.ids.remove(&id) {
            self.deadlines.remove(&(previous, id));
        } else if before >= limit.max(1) {
            self.pop_first();
        }
        self.ids.insert(id, expiry);
        self.deadlines.insert((expiry, id));
        self.next = self.deadlines.first().map(|entry| entry.0);
        self.len() > before
    }

    fn pop_first(&mut self) {
        let (_, id) = self.deadlines.pop_first().expect("nonempty quarantine");
        self.ids.remove(&id);
    }

    pub(super) fn expire(&mut self, now: Instant) -> usize {
        let before = self.len();
        while self.next.is_some_and(|expiry| expiry <= now) {
            self.pop_first();
            self.next = self.deadlines.first().map(|entry| entry.0);
        }
        before - self.len()
    }

    #[cfg(test)]
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.next
    }

    #[cfg(test)]
    pub(super) fn last_expiry(&self) -> Option<Instant> {
        self.deadlines.last().map(|entry| entry.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn renewal_and_eviction_preserve_late_reply_protection() {
        let mut q = IdQuarantine::default();
        let t = Instant::now();
        let later = t + Duration::from_secs(1);
        assert!(q.insert(7u16, t, 2));
        assert!(q.insert(8, t, 2));
        for _ in 0..4096 {
            assert!(!q.insert(7, later, 2));
        }
        assert_eq!(q.deadlines.len(), 2);
        assert!(!q.insert(9, later, 2));
        assert!(!q.contains_key(&8));
        assert_eq!(q.expire(t), 0);
        assert!(q.contains_key(&7));
        assert!(q.contains_key(&9));
        assert_eq!(q.expire(later), 2);
        assert_eq!(q.len(), 0);
    }
}
