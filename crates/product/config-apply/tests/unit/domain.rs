use super::*;

#[test]
fn domain_keeps_one_shared_state_and_reconciler() {
    let domain = ProductRuntimeDomain::<u8, u64, String>::new(RuntimeApplyCoordinator::new());
    let state = domain.state().clone();
    let lifecycle = domain.lifecycle().clone();
    assert!(state.lock().unwrap().runtime.is_none());
    assert!(lifecycle.try_lock().is_ok());
    assert!(domain.reconciler().summary().is_object());
}

#[test]
fn revisions_are_independent_of_later_writes_and_stale_applies_are_rejected() {
    let domain = ProductRuntimeDomain::<u8, u64, String>::new(RuntimeApplyCoordinator::new());
    let before = domain.revision().unwrap();
    {
        let mut state = domain.state().try_lock().unwrap();
        state.runtime = Some(42);
        state.reload_count = 2;
        state.lifecycle_epoch = 3;
        state.allocator_publication_id = 7;
    }
    let stale = domain.begin_apply_generation().unwrap();
    let active = domain.begin_apply_generation().unwrap();
    assert!(!domain.set_apply_generation_phase(&stale, "activating"));
    assert!(!domain.finish_apply_generation(&stale, "committed", None, false));
    assert!(domain.active_generation().is_none());
    assert!(domain.set_apply_generation_phase(&active, "activating"));
    assert!(domain.finish_apply_generation(&active, "committed", None, false));
    assert_eq!(domain.active_generation(), Some(active));
    assert!(!before.running);
    let current = domain.revision().unwrap();
    assert!(current.running);
    assert_eq!(
        (
            current.reload_count,
            current.lifecycle_epoch,
            current.allocator_publication_id
        ),
        (2, 3, 7)
    );
}

#[test]
fn poisoned_state_never_reports_a_successful_read_or_apply() {
    let domain = ProductRuntimeDomain::<u8, u64, String>::new(RuntimeApplyCoordinator::new());
    let state = Arc::clone(domain.state());
    assert!(
        std::thread::spawn(move || {
            let _guard = state.lock().unwrap();
            panic!("poison runtime state");
        })
        .join()
        .is_err()
    );
    assert!(domain.revision().is_none());
    assert!(domain.begin_apply_generation().is_none());
    assert!(!domain.finish_apply_generation("missing", "committed", None, false));
}
