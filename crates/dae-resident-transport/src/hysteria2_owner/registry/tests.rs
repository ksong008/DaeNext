use super::*;

#[test]
fn unfinished_registry_drop_closes_cells_and_marks_shutdown_incomplete() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    metrics.owner_opened();
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let cell = Arc::new(Hysteria2OwnerCell::new());
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cells
        .insert(
            Hysteria2OwnerKey::fixture(30, b"cancelled-registry"),
            Arc::clone(&cell),
        );

    drop(Hysteria2RegistryOwnershipReconciler::new(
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

fn quiescent_failed_cell() -> (Arc<Hysteria2OwnerCell>, u64) {
    let cell = Arc::new(Hysteria2OwnerCell::new());
    let cancellation = OwnerCancellationSignal::new();
    let deadline = AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
    let SingleFlightDecision::Build(builder) = cell
        .begin_or_observe(deadline, &cancellation)
        .expect("fresh cell must elect one builder")
    else {
        panic!("fresh cell did not elect a builder");
    };
    builder.publish_failed(PhysicalOwnerFailure::new(
        OwnerFailureClass::Connect,
        "hysteria2-test-connect",
    ));
    let snapshot = cell
        .prepare_retry()
        .expect("failed cell must become quiescent after cooldown");
    (cell, snapshot.revision)
}

#[test]
fn owner_budget_counts_paired_stream_and_datagram_cells_once() {
    let mut index = Hysteria2OwnerIndex::new();
    let stream = Hysteria2OwnerKey::fixture(1, b"first");
    let datagram = Hysteria2OwnerKey {
        datagram_only: true,
        ..stream
    };
    let other = Hysteria2OwnerKey::fixture(1, b"second");

    for (first, second) in [(stream, datagram), (datagram, stream)] {
        index
            .cells
            .insert(first, Arc::new(Hysteria2OwnerCell::new()));
        assert!(index.admits_new_cell(second, 1));
        index
            .cells
            .insert(second, Arc::new(Hysteria2OwnerCell::new()));
        assert_eq!(index.binding_count(), 1);
        assert!(!index.admits_new_cell(other, 1));

        index.cells.remove(&first);
        assert!(!index.admits_new_cell(other, 1));
        index.cells.remove(&second);
        assert!(index.admits_new_cell(other, 1));
    }
}

#[test]
fn quiescent_failed_cells_release_registered_key_capacity() {
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let metrics = Hysteria2OwnerRegistryMetrics::default();
    let churn =
        Hysteria2OwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
            .owner_limit()
            .saturating_mul(3);

    for sequence in 0..churn {
        let key = Hysteria2OwnerKey::fixture(31, &sequence.to_be_bytes());
        let (cell, revision) = quiescent_failed_cell();
        {
            let mut guard = index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(guard.cells.len() < 2);
            guard.cells.insert(key, Arc::clone(&cell));
        }
        record_quiescent_owner_cell_removal(&index, &metrics, key, &cell, revision);
    }

    assert!(
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .is_empty()
    );
    assert_eq!(
        metrics.failed_cell_evictions.load(Ordering::Relaxed),
        churn as u64
    );
    assert_eq!(
        metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
        0
    );
}

#[test]
fn quiescent_cell_removal_cannot_delete_a_concurrent_rebuild() {
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let metrics = Hysteria2OwnerRegistryMetrics::default();
    let key = Hysteria2OwnerKey::fixture(32, b"same-key");
    let (cell, old_revision) = quiescent_failed_cell();
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cells
        .insert(key, Arc::clone(&cell));
    let cancellation = OwnerCancellationSignal::new();
    let deadline = AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
    let SingleFlightDecision::Build(builder) = cell
        .begin_or_observe(deadline, &cancellation)
        .expect("quiescent cell must allow a rebuild")
    else {
        panic!("quiescent cell did not elect a rebuild");
    };

    record_quiescent_owner_cell_removal(&index, &metrics, key, &cell, old_revision);

    assert!(
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &cell))
    );
    assert_eq!(
        metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
        1
    );
    builder.publish_failed(PhysicalOwnerFailure::new(
        OwnerFailureClass::Connect,
        "hysteria2-test-rebuild",
    ));
}

#[test]
fn quiescent_cell_removal_cannot_delete_a_replacement_cell() {
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let metrics = Hysteria2OwnerRegistryMetrics::default();
    let key = Hysteria2OwnerKey::fixture(33, b"replacement-key");
    let (old_cell, old_revision) = quiescent_failed_cell();
    let replacement = Arc::new(Hysteria2OwnerCell::new());
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cells
        .insert(key, Arc::clone(&replacement));

    record_quiescent_owner_cell_removal(&index, &metrics, key, &old_cell, old_revision);

    assert!(
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &replacement))
    );
    assert_eq!(
        metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn owner_build_failure_is_published_synchronously_before_cleanup() {
    let cell = Hysteria2OwnerCell::new();
    let cancellation = OwnerCancellationSignal::new();
    let deadline = AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
    let SingleFlightDecision::Build(builder) = cell
        .begin_or_observe(deadline, &cancellation)
        .expect("fresh cell must elect one builder")
    else {
        panic!("fresh cell did not elect a builder");
    };
    let (response, mut receiver) = oneshot::channel();
    let error = Hysteria2OwnerBuildError::new(
        OwnerFailureClass::Authentication,
        "hysteria2-owner-auth",
        "Hysteria2 owner authentication exchange failed",
    );

    publish_hysteria2_owner_build_failure(builder, response, &error);

    let visible_result = receiver
        .try_recv()
        .expect("elected caller must be notified synchronously");
    let visible_error = match visible_result {
        Ok(_) => panic!("build failure unexpectedly published a ready owner"),
        Err(error) => error,
    };
    assert_eq!(visible_error, error.detail);
    let snapshot = cell.snapshot();
    assert_eq!(
        snapshot.state,
        dae_runtime_control::PhysicalOwnerState::Failed
    );
    assert_eq!(snapshot.failure.unwrap().operation, "hysteria2-owner-auth");
}
