use super::*;

#[test]
fn quarantine_deadline_preserves_replacement_and_boundary() {
    let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
    let (sender, _receiver) = mpsc::channel(1);
    let manager = TuicAssociationManager::new(
        TuicOwnerResourceProfile::selected(),
        Arc::clone(&metrics),
        sender,
    );
    let mut state = manager.state.lock().unwrap();
    let now = Instant::now();
    manager.insert_quarantine(&mut state, 7, now);
    let first = state.quarantine.next_expiry().unwrap();
    manager.insert_quarantine(&mut state, 7, now + std::time::Duration::from_secs(1));
    manager.insert_quarantine(&mut state, 8, now);
    manager.purge_quarantine(&mut state, first - std::time::Duration::from_nanos(1));
    assert_eq!(state.quarantine.len(), 2);
    manager.purge_quarantine(&mut state, first);
    assert!(state.quarantine.contains_key(&7));
    assert!(!state.quarantine.contains_key(&8));
    assert_eq!(
        metrics
            .active_association_quarantine
            .load(Ordering::Relaxed),
        1
    );
    let last = state.quarantine.next_expiry().unwrap();
    manager.purge_quarantine(&mut state, last);
    assert_eq!(state.quarantine.len(), 0);
    assert!(state.quarantine.next_expiry().is_none());
    assert_eq!(
        metrics
            .active_association_quarantine
            .load(Ordering::Relaxed),
        0
    );
    drop(state);
    manager.close();
}

#[test]
fn association_allocator_skips_active_and_quarantined_ids() {
    let mut state = TuicAssociationState {
        sessions: HashMap::new(),
        quarantine: Default::default(),
        next_id: 7,
    };
    let (sender, _receiver) = mpsc::channel(1);
    state.sessions.insert(
        7,
        TuicAssociationQueue {
            sender,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        },
    );
    state.quarantine.insert(8, Instant::now(), 1);
    assert_eq!(allocate_association_id(&mut state).unwrap(), 9);
}

#[test]
fn logical_lease_and_queue_byte_admission_are_bounded() {
    let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
    let admission = Arc::new(TuicLogicalLeaseAdmission::new(1, Arc::clone(&metrics)));
    let lease = admission.reserve().unwrap();
    assert!(admission.reserve().is_err());
    drop(lease);
    assert!(admission.reserve().is_ok());

    let queued = AtomicUsize::new(0);
    assert!(reserve_queued_bytes(&queued, 5, 8));
    assert!(!reserve_queued_bytes(&queued, 4, 8));
    subtract_count(&queued, 5);
    assert_eq!(queued.load(Ordering::Relaxed), 0);
}
