use super::*;
use crate::{RuntimeApplyCoordinator, RuntimeApplyIntent};
use serde_json::json;

#[test]
fn identity_tracks_runtime_and_coordinator_state() {
    let state = ProductRuntimeState::<u8>::default();
    let coordinator = RuntimeApplyCoordinator::new();
    let idle = ProductRuntimeEventIdentity::from_state(&state, &coordinator.summary());
    assert_eq!(
        idle,
        ProductRuntimeEventIdentity::from_snapshot(&state, coordinator.event_identity())
    );
    let permit = coordinator
        .begin_apply(RuntimeApplyIntent::ApiReload)
        .unwrap();
    let admitted = ProductRuntimeEventIdentity::from_state(&state, &coordinator.summary());
    assert_ne!(idle, admitted);
    permit.finish_coalesced();
    assert_eq!(
        ProductRuntimeEventIdentity::from_state(&state, &coordinator.summary())
            .coordinator_last_result(),
        Some("coalesced")
    );
}

#[test]
fn identity_includes_pending_process_transition() {
    let mut state = ProductRuntimeState::<u8>::default();
    let coordinator = json!({"state": "idle"});
    let initial = ProductRuntimeEventIdentity::from_state(&state, &coordinator);
    state.pending_process_transition = Some(json!({"state": "pending-process-transition"}));
    assert_ne!(
        initial,
        ProductRuntimeEventIdentity::from_state(&state, &coordinator)
    );
}
