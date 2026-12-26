use super::*;
use dae_dns::{DnsCacheEntry, DnsCacheKey, DnsCacheStore};
use std::cell::Cell;
use std::time::Duration;
struct FakeClock {
    wall: Cell<i64>,
    mono: Cell<Instant>,
}
impl ClockSource for FakeClock {
    fn wall_unix(&self) -> i64 {
        self.wall.get()
    }
    fn monotonic(&self) -> Instant {
        self.mono.get()
    }
}
#[test]
fn wall_clock_steps_do_not_change_fixed_original_ttls_or_reload_deadlines() {
    let clock = CacheClock::new(FakeClock {
        wall: Cell::new(1_700_000_000),
        mono: Cell::new(Instant::now()),
    });
    let key = DnsCacheKey::new("clock.example", 1, 1);
    let now = clock.now();
    let mut source = DnsCacheStore::new(4096);
    source.insert(now, key.clone(), DnsCacheEntry::new(now + 5, now + 10));
    for wall in [now - 3600, now + 86400, -1, i64::MAX] {
        clock.source.wall.set(wall);
        assert_eq!(clock.now(), now);
        assert!(source.lookup_ref(clock.now(), &key, false).is_some());
    }
    clock.source.mono.set(clock.epoch + Duration::from_secs(6));
    assert!(source.lookup_ref(clock.now(), &key, false).is_none());
    assert!(source.lookup_ref(clock.now(), &key, true).is_some());
    let snapshot = source.snapshot_live_entries_shared(clock.now());
    let mut restored = DnsCacheStore::new(4096);
    for (key, entry) in snapshot {
        restored.insert(clock.now(), key, (*entry).clone());
    }
    assert_eq!(restored.next_expiry_unix(), Some(now + 10));
    clock.source.mono.set(clock.epoch + Duration::from_secs(10));
    assert!(restored.lookup_ref(clock.now(), &key, true).is_none());
    assert!(source.lookup_ref(clock.now(), &key, true).is_none());
}
