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

impl<Id: Copy + Hash + Ord> IdQuarantine<Id> {
    pub(in super::super) fn next_expiry(&self) -> Option<Instant> {
        self.next
    }

    pub(in super::super) fn last_expiry(&self) -> Option<Instant> {
        self.deadlines.last().map(|entry| entry.0)
    }
}
