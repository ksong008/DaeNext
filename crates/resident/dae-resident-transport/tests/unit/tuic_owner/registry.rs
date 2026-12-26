use super::*;

#[test]
fn unfinished_registry_drop_closes_cells_and_marks_shutdown_incomplete() {
    let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
    metrics.owner_opened();
    let index = Arc::new(Mutex::new(TuicOwnerIndex::new()));
    let cell = Arc::new(TuicOwnerCell::new());
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cells
        .insert(
            TuicOwnerKey {
                generation: OwnerGeneration::new(70),
                digest: [0_u8; 32],
            },
            Arc::clone(&cell),
        );

    drop(TuicRegistryOwnershipReconciler::new(
        Arc::clone(&metrics),
        Arc::clone(&index),
    ));

    let index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(index.draining);
    assert!(index.cells.is_empty());
    assert_eq!(
        cell.snapshot().state,
        dae_runtime_control::PhysicalOwnerState::Closed
    );
    assert_eq!(metrics.active_owners.load(Ordering::Acquire), 0);
    assert!(metrics.shutdown_timed_out.load(Ordering::Acquire));
}
