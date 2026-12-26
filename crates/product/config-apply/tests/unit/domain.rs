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
