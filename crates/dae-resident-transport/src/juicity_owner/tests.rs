use super::*;

#[test]
fn unfinished_registry_drop_reconciles_accounting_and_marks_shutdown_incomplete() {
    let metrics = Arc::new(JuicityOwnerMetrics::default());
    metrics.active_pools.store(1, Ordering::Release);
    metrics.active_physical_owners.store(2, Ordering::Release);
    metrics.active_builds.store(1, Ordering::Release);
    metrics.active_waiters.store(3, Ordering::Release);

    drop(JuicityRegistryOwnershipReconciler::new(Arc::clone(
        &metrics,
    )));

    assert_eq!(metrics.active_pools.load(Ordering::Acquire), 0);
    assert_eq!(metrics.active_physical_owners.load(Ordering::Acquire), 0);
    assert_eq!(metrics.active_builds.load(Ordering::Acquire), 0);
    assert_eq!(metrics.active_waiters.load(Ordering::Acquire), 0);
    assert!(metrics.shutdown_timed_out.load(Ordering::Acquire));
}
