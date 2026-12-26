use super::*;

#[tokio::test]
async fn timeout_bounds_the_complete_native_probe_future() {
    let timeout = Duration::from_millis(1);
    let deadline =
        dae_runtime_control::AbsoluteDeadline::from_now(std::time::Instant::now(), timeout);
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
