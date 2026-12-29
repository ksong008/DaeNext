use super::*;

#[tokio::test]
async fn timeout_bounds_the_complete_native_probe_future() {
    let timeout = Duration::from_millis(1);
    let deadline = runtime_control::AbsoluteDeadline::from_now(std::time::Instant::now(), timeout);
    let result = await_native_tcp_probe_with_timeout(
        deadline,
        NativeTcpProbeStage::ResponseRead,
        std::future::pending::<Result<(), String>>(),
    )
    .await;
    let error = result.unwrap_err();
    assert_eq!(error.stage(), NativeTcpProbeStage::ResponseRead);
    assert_eq!(
        error.to_string(),
        "native outbound probe [response-read]: deadline elapsed"
    );
}

#[test]
fn latency_failure_kind_is_independent_of_text() {
    for (stage, expected) in [
        (NativeTcpProbeStage::Security, "tls_error"),
        (NativeTcpProbeStage::Connect, "connect_error"),
        (NativeTcpProbeStage::ResponseRead, "http_error"),
        (NativeTcpProbeStage::Admission, "unknown"),
    ] {
        assert_eq!(
            NativeTcpProbeFailure::new(stage, "timeout").error_kind(),
            expected
        );
        assert_eq!(
            NativeTcpProbeFailure::deadline(stage).error_kind(),
            "timeout"
        );
    }
}
