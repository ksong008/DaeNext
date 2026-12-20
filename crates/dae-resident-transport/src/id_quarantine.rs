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
        if let Some((_, id)) = self.deadlines.pop_first() {
            self.ids.remove(&id);
        }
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
#[path = "../tests/unit/id_quarantine/tests.rs"]
mod tests;
