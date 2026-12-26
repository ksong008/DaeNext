use super::*;

#[test]
fn stale_generation_cannot_overwrite_active_apply_state() {
    let mut state = RuntimeApplyState::default();
    let first = state.begin();
    let second = state.begin();
    assert!(!state.set_phase(&first, "committed"));
    assert!(state.finish(&second, "committed", None, false));
    assert_eq!(state.summary()["phase"], json!("committed"));
}

#[test]
fn unresolved_rollback_survives_failed_retry_until_commit() {
    let mut state = RuntimeApplyState::default();
    let first = state.begin();
    assert!(state.finish(&first, "reconcile", Some("failed"), true));
    let retry = state.begin();
    assert!(state.reconciliation_required());
    assert!(state.finish(&retry, "prepare", Some("not-required"), false));
    assert!(state.reconciliation_required());
    let committed = state.begin();
    assert!(state.finish(&committed, "committed", None, false));
    assert!(!state.reconciliation_required());
}
