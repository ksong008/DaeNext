use super::*;
use std::time::Duration;

#[tokio::test(flavor = "current_thread")]
async fn opening_lease_drop_releases_capacity_and_wakes_waiters() {
    let lifecycle = XhttpXmuxManagerLifecycle::new();
    let lease = lifecycle.reserve_dial(false).unwrap();
    let generation = lease.generation();
    assert_eq!(generation, lifecycle.generation());
    assert_eq!(lifecycle.opening(), 1);

    let waiter = lifecycle.waiter(None);
    drop(lease);
    tokio::time::timeout(Duration::from_millis(50), waiter.wait())
        .await
        .expect("opening lease drop did not wake xmux waiters");
    assert_eq!(lifecycle.opening(), 0);
}

#[test]
fn closing_lifecycle_rejects_old_generation_and_new_reservations() {
    let lifecycle = XhttpXmuxManagerLifecycle::new();
    let lease = lifecycle.reserve_dial(false).unwrap();
    assert!(lease.is_current());

    lifecycle.close();
    assert!(lifecycle.is_closing());
    assert!(!lease.is_current());
    assert!(lifecycle.reserve_dial(false).is_none());

    drop(lease);
    assert_eq!(lifecycle.opening(), 0);
}

impl XhttpXmuxOpeningLease {
    pub fn generation(&self) -> u64 {
        self.generation
    }
}
