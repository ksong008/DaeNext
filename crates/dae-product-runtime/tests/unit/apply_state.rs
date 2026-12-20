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
