use super::*;

#[test]
fn hysteria2_endpoint_admission_preserves_terminal_failure_class() {
    let deadline = hysteria2_endpoint_open_failure(QuicEndpointOpenError::Admission(
        dae_runtime_control::OwnerAdmissionRejection::Cancelled(
            dae_runtime_control::OwnerCancellation::DeadlineElapsed,
        ),
    ));
    assert_eq!(deadline.class(), Hysteria2FailureClass::Deadline);

    let draining = hysteria2_endpoint_open_failure(QuicEndpointOpenError::Admission(
        dae_runtime_control::OwnerAdmissionRejection::Draining(
            dae_runtime_control::OwnerDrainReason::Reload,
        ),
    ));
    assert_eq!(draining.class(), Hysteria2FailureClass::Draining);

    let resource = hysteria2_endpoint_open_failure(QuicEndpointOpenError::Admission(
        dae_runtime_control::OwnerAdmissionRejection::LimitsExceeded {
            count: true,
            charged_bytes: false,
        },
    ));
    assert_eq!(resource.class(), Hysteria2FailureClass::Resource);
    assert!(!deadline.allows_candidate_retry());
    assert!(!draining.allows_candidate_retry());
    assert!(!resource.allows_candidate_retry());
}
