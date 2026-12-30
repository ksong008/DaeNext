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

#[test]
fn diagnostic_distinguishes_tunnel_and_destination_failures() {
    use super::{NativeTcpProbeFailure as Failure, NativeTcpProbeStage as Stage};
    for (stage, detail, expected) in [
        (
            Stage::ProtocolOpen,
            "validate websocket upgrade: unexpected status: 403",
            ("ws", Some(403)),
        ),
        (
            Stage::ResponseRead,
            "resident TCP probe bad HTTP status: 403",
            ("status", Some(403)),
        ),
        (Stage::Security, "TLS handshake failed", ("node_tls", None)),
        (
            Stage::TargetSecurity,
            "TLS handshake failed",
            ("target_tls", None),
        ),
        (
            Stage::ProtocolOpen,
            "resolve server: failed",
            ("node_dns", None),
        ),
        (
            Stage::ProtocolOpen,
            "certificate expired",
            ("expired_cert", None),
        ),
        (Stage::Connect, "Connection refused", ("refused", None)),
    ] {
        assert_eq!(Failure::new(stage, detail).diagnostic(), expected);
    }
    assert_eq!(
        Failure::deadline(Stage::ResponseRead).diagnostic(),
        ("read_timeout", None)
    );
}
