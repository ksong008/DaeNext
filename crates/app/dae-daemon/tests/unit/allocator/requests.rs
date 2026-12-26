use super::*;

#[test]
fn deferred_reclaim_requests_merge_scope_urgency_reasons_and_count() {
    if !crate::tests::in_isolated_process() {
        return;
    }

    let _ = allocator_request_control_plane_reclaim();
    allocator_request_reclaim(AllocatorReclaimReason::GroupHealthProbe);
    allocator_request_reclaim(AllocatorReclaimReason::ManualLatencyProbe);

    assert!(allocator_pending_reclaim_reason(
        AllocatorReclaimReason::ManualLatencyProbe
    ));
    assert_eq!(
        allocator_pending_reclaim_scope(),
        Some(AllocatorReclaimScope::Global)
    );

    let batch = allocator_take_reclaim_requests();
    assert_eq!(batch.scope(), AllocatorReclaimScope::Global);
    let mut reasons = vec![
        AllocatorReclaimReason::ManualLatencyProbe,
        AllocatorReclaimReason::GroupHealthProbe,
    ];
    if cfg!(feature = "allocator-jemalloc") {
        let scoped = allocator_take_control_plane_reclaim();
        assert_eq!(scoped.scope(), AllocatorReclaimScope::ControlPlane);
        assert_eq!(scoped.request_count(), 1);
        assert!(scoped.is_only(AllocatorReclaimReason::ControlPlaneIdle));
        allocator_restore_reclaim_requests(&scoped);
        assert!(allocator_pending_control_plane_reclaim());
        assert!(
            allocator_take_control_plane_reclaim()
                .is_only(AllocatorReclaimReason::ControlPlaneIdle)
        );
    } else {
        reasons.push(AllocatorReclaimReason::ControlPlaneIdle);
    }
    assert_eq!(batch.request_count(), reasons.len() as u64);
    assert_eq!(batch.reasons().collect::<Vec<_>>(), reasons);
    assert!(!allocator_pending_reclaim_requests());
    assert!(!allocator_pending_control_plane_reclaim());
}

#[test]
fn same_publication_is_pending_once_and_purged_at_most_once() {
    if !crate::tests::in_isolated_process() {
        return;
    }

    let first =
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 42);
    let duplicate =
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 42);
    assert_eq!(first["status"], json!("requested"));
    assert_eq!(duplicate["status"], json!("deduplicated"));
    assert!(allocator_pending_publication_reclaim());

    let batch = allocator_take_reclaim_requests();
    assert_eq!(batch.publication_ids(), &[42]);
    assert!(!allocator_pending_publication_reclaim());
    allocator_record_publication_reclaim(&batch);

    let after_purge =
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 42);
    assert_eq!(after_purge["status"], json!("deduplicated"));
    assert_eq!(
        allocator_reclaim_request_snapshot_json()["publicationPurges"][0]["purgeCount"],
        json!(1)
    );
}

#[test]
fn publication_reclaim_overflow_remains_deduplicated_during_retry_and_after_purge() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    for id in 1..=256 {
        assert_eq!(
            allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, id)
                ["status"],
            "requested"
        );
    }
    let pending = allocator_reclaim_request_snapshot_json();
    assert_eq!(
        pending["pending"]["publicationIds"]
            .as_array()
            .unwrap()
            .len(),
        MAX_PENDING_PUBLICATION_IDS
    );
    assert_eq!(pending["pending"]["publicationOverflow"], 192);
    assert_eq!(pending["pending"]["publicationThrough"], 256);
    let duplicate =
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 256);
    assert_eq!(duplicate["alreadyPending"], true);

    let batch = allocator_take_reclaim_requests();
    let in_flight =
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 256);
    assert_eq!(in_flight["alreadyInFlight"], true);
    allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 257);
    allocator_restore_reclaim_requests(&batch);
    let restored = allocator_take_reclaim_requests();
    assert_eq!(restored.publication_through, Some(257));
    assert_eq!(restored.publication_ids.len(), MAX_PENDING_PUBLICATION_IDS);
    allocator_record_publication_reclaim(&restored);
    for id in [1, 65, 256, 257] {
        let receipt =
            allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, id);
        assert_eq!(receipt["alreadyPurged"], true);
    }
    assert!(!allocator_pending_reclaim_requests());
}

#[test]
fn publication_reclaim_history_eviction_does_not_forget_successful_purges() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    for id in 1..=(MAX_PUBLICATION_PURGE_HISTORY as u64 + 2) {
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, id);
        allocator_record_publication_reclaim(&allocator_take_reclaim_requests());
    }
    let snapshot = allocator_reclaim_request_snapshot_json();
    assert_eq!(
        snapshot["publicationPurges"].as_array().unwrap().len(),
        MAX_PUBLICATION_PURGE_HISTORY
    );
    assert_eq!(
        allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 1)["alreadyPurged"],
        true
    );
    assert!(!allocator_pending_reclaim_requests());
}

#[test]
fn retired_generation_only_detection_does_not_hide_a_merged_reload() {
    if !crate::tests::in_isolated_process() {
        return;
    }

    allocator_request_reclaim(AllocatorReclaimReason::RetiredGenerationReleased);
    assert!(allocator_pending_reclaim_is_only(
        AllocatorReclaimReason::RetiredGenerationReleased
    ));

    allocator_request_reclaim(AllocatorReclaimReason::ReloadCompleted);
    assert!(!allocator_pending_reclaim_is_only(
        AllocatorReclaimReason::RetiredGenerationReleased
    ));
    let _ = allocator_take_reclaim_requests();
}

#[test]
fn a_taken_batch_can_be_restored_without_losing_metadata() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let _ = allocator_request_reclaim_for_publication(AllocatorReclaimReason::ReloadCompleted, 7);
    let batch = allocator_take_reclaim_requests();
    allocator_restore_reclaim_requests(&batch);
    let restored = allocator_take_reclaim_requests();
    assert_eq!(restored.publication_ids(), &[7]);
    assert_eq!(restored.scope(), AllocatorReclaimScope::Global);
    assert_eq!(restored.urgency(), AllocatorReclaimUrgency::Lifecycle);
}

#[test]
fn a_new_request_wakes_the_event_driven_coordinator_wait() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let epoch = allocator_reclaim_request_wake_epoch();
    let requested = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(10));
        allocator_request_reclaim(AllocatorReclaimReason::GeodataUpdate);
    });
    let started_at = Instant::now();
    allocator_wait_for_reclaim_request_since(epoch, Duration::from_secs(1));
    requested.join().unwrap();

    assert!(started_at.elapsed() < Duration::from_millis(500));
    assert!(allocator_pending_reclaim_requests());
    let _ = allocator_take_reclaim_requests();
}
