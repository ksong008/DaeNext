use super::*;
#[test]
fn close_and_force_stop_fence_new_work_but_reactivation_restores_admission() {
    let control = ResidentGenerationDrainControl::new(
        LogicalGenerationId::new(1),
        ResidentStopSignal::shared(),
    );
    control.activate().unwrap();
    assert_eq!(control.with_admission(|| 1), Some(1));
    control.close_admission();
    assert_eq!(
        control.with_admission(|| panic!("closed admission")),
        None::<()>
    );
    control.reopen_admission().unwrap();
    assert_eq!(control.with_admission(|| 2), Some(2));
    control.request_force_stop();
    assert_eq!(
        control.with_admission(|| panic!("stopped admission")),
        None::<()>
    );
}
