use super::*;

#[test]
fn generation_moves_from_prepared_through_retired_and_can_reactivate() {
    let lifecycle = ResidentGenerationLifecycle::default();
    assert_eq!(
        lifecycle.state().unwrap(),
        ResidentGenerationState::Prepared
    );
    assert!(!lifecycle.admission_is_open());

    lifecycle.activate().unwrap();
    assert_eq!(lifecycle.state().unwrap(), ResidentGenerationState::Active);
    assert!(lifecycle.admission_is_open());

    lifecycle.close_admission();
    assert_eq!(lifecycle.state().unwrap(), ResidentGenerationState::Retired);
    assert!(!lifecycle.admission_is_open());
    lifecycle.reopen_admission().unwrap();
    assert_eq!(lifecycle.state().unwrap(), ResidentGenerationState::Active);
}

#[test]
fn draining_and_stopped_generations_cannot_reactivate() {
    let lifecycle = ResidentGenerationLifecycle::default();
    lifecycle.activate().unwrap();
    lifecycle.close_admission();
    assert!(lifecycle.request_stop());
    assert!(!lifecycle.request_stop());
    assert_eq!(
        lifecycle.state().unwrap(),
        ResidentGenerationState::Draining
    );
    assert!(lifecycle.stop_is_requested());
    assert!(lifecycle.reopen_admission().is_err());

    assert!(lifecycle.stop());
    assert!(!lifecycle.stop());
    assert_eq!(lifecycle.state().unwrap(), ResidentGenerationState::Stopped);
    assert!(lifecycle.reopen_admission().is_err());
}
