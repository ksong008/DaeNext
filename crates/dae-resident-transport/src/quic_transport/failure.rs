use super::*;

pub(super) fn format_quic_candidate_race_failure(
    context: &str,
    failure: QuicCandidateRaceFailure<String>,
) -> String {
    match failure {
        QuicCandidateRaceFailure::Empty => {
            format!("{context}: no resolved address candidates")
        }
        QuicCandidateRaceFailure::Exhausted {
            candidate_count,
            failures,
        } => format_quic_candidate_failures(
            context,
            "failed",
            candidate_count,
            candidate_count,
            failures,
        ),
        QuicCandidateRaceFailure::Deadline {
            candidate_count,
            started_count,
            failures,
        } => format_quic_candidate_failures(
            context,
            "deadline elapsed",
            candidate_count,
            started_count,
            failures,
        ),
        QuicCandidateRaceFailure::Cancelled(reason) => {
            format!("{context}: resolved address candidate race was cancelled: {reason:?}")
        }
        QuicCandidateRaceFailure::Terminal { candidate, error } => {
            format!("{context}: terminal candidate {candidate} failure: {error}")
        }
    }
}

fn format_quic_candidate_failures(
    context: &str,
    outcome: &str,
    candidate_count: usize,
    started_count: usize,
    failures: Vec<(SocketAddr, String)>,
) -> String {
    let mut message = format!(
        "{context}: resolved address candidate race {outcome} after starting {started_count} of {candidate_count} candidates"
    );
    for (candidate, detail) in &failures {
        message.push_str(&format!("; {candidate}: {detail}"));
    }
    let omitted = candidate_count.saturating_sub(failures.len());
    if omitted > 0 {
        message.push_str(&format!("; {omitted} candidate details omitted"));
    }
    message
}

pub(super) fn hysteria2_candidate_attempt_failure(
    failure: Hysteria2Failure,
) -> QuicCandidateAttemptFailure<Hysteria2Failure> {
    if failure.allows_candidate_retry() {
        QuicCandidateAttemptFailure::Retryable(failure)
    } else {
        QuicCandidateAttemptFailure::Terminal(failure)
    }
}

pub(super) fn hysteria2_candidate_connect_timeout() -> Hysteria2Failure {
    Hysteria2Failure::new(
        Hysteria2FailureClass::NetworkPort,
        "hysteria2-connect-port-timeout",
        "Hysteria2 QUIC handshake did not reach the selected server port",
    )
}

pub(super) fn hysteria2_candidate_race_failure(
    failure: QuicCandidateRaceFailure<Hysteria2Failure>,
) -> Hysteria2ConnectionFailure {
    let failure = match failure {
        QuicCandidateRaceFailure::Empty => Hysteria2Failure::new(
            Hysteria2FailureClass::NetworkAddress,
            "hysteria2-resolve",
            "Hysteria2 server resolved to no usable address",
        ),
        QuicCandidateRaceFailure::Exhausted { failures, .. } => failures
            .into_iter()
            .next()
            .map(|(_, failure)| failure)
            .unwrap_or_else(|| {
                Hysteria2Failure::new(
                    Hysteria2FailureClass::NetworkAddress,
                    "hysteria2-connect-candidates",
                    "Hysteria2 has no usable network address candidate",
                )
            }),
        QuicCandidateRaceFailure::Deadline { .. } => Hysteria2Failure::new(
            Hysteria2FailureClass::Deadline,
            "hysteria2-connect-deadline",
            "Hysteria2 QUIC connect deadline elapsed",
        ),
        QuicCandidateRaceFailure::Cancelled(reason) => hysteria2_cancellation_failure(reason),
        QuicCandidateRaceFailure::Terminal { error, .. } => error,
    };
    Hysteria2ConnectionFailure::without_endpoint(failure)
}

pub(super) fn hysteria2_cancellation_failure(
    reason: dae_runtime_control::OwnerCancellation,
) -> Hysteria2Failure {
    match reason {
        dae_runtime_control::OwnerCancellation::DeadlineElapsed => Hysteria2Failure::new(
            Hysteria2FailureClass::Deadline,
            "hysteria2-connect-deadline",
            "Hysteria2 QUIC connect deadline elapsed",
        ),
        dae_runtime_control::OwnerCancellation::GenerationDraining => Hysteria2Failure::new(
            Hysteria2FailureClass::Draining,
            "hysteria2-generation-draining",
            "Hysteria2 owner generation is draining",
        ),
        dae_runtime_control::OwnerCancellation::CallerCancelled
        | dae_runtime_control::OwnerCancellation::OwnerFault
        | dae_runtime_control::OwnerCancellation::DependencyFailed => Hysteria2Failure::new(
            Hysteria2FailureClass::Cancelled,
            "hysteria2-connect-cancelled",
            "Hysteria2 QUIC connect was cancelled",
        ),
    }
}

pub(super) fn classify_hysteria2_connect_start_error(
    error: &quinn::ConnectError,
) -> Hysteria2Failure {
    let (class, operation, detail) = match error {
        quinn::ConnectError::InvalidRemoteAddress(_) => (
            Hysteria2FailureClass::NetworkAddress,
            "hysteria2-connect-address",
            "Hysteria2 QUIC remote address is unusable",
        ),
        quinn::ConnectError::EndpointStopping => (
            Hysteria2FailureClass::Draining,
            "hysteria2-endpoint-draining",
            "Hysteria2 QUIC Endpoint is draining",
        ),
        quinn::ConnectError::CidsExhausted => (
            Hysteria2FailureClass::Resource,
            "hysteria2-connection-id-capacity",
            "Hysteria2 QUIC connection-ID capacity is exhausted",
        ),
        quinn::ConnectError::InvalidServerName(_)
        | quinn::ConnectError::NoDefaultClientConfig
        | quinn::ConnectError::UnsupportedVersion => (
            Hysteria2FailureClass::Configuration,
            "hysteria2-connect-configuration",
            "Hysteria2 QUIC client configuration is invalid",
        ),
    };
    Hysteria2Failure::new(class, operation, detail)
}

pub(super) fn classify_hysteria2_connection_error(
    error: &quinn::ConnectionError,
    has_certificate_pin: bool,
    requires_webpki: bool,
) -> Hysteria2Failure {
    if let Some(code) = hysteria2_crypto_error_code(error) {
        let pin_alert = quinn::TransportErrorCode::crypto(TLS_ALERT_ACCESS_DENIED);
        if has_certificate_pin && (!requires_webpki || code == pin_alert) {
            return Hysteria2Failure::new(
                Hysteria2FailureClass::TlsPin,
                "hysteria2-tls-pin",
                "Hysteria2 certificate pin verification failed",
            );
        }
        return Hysteria2Failure::new(
            Hysteria2FailureClass::TlsCertificate,
            "hysteria2-tls-certificate",
            "Hysteria2 TLS certificate verification failed",
        );
    }

    let (class, operation, detail) = match error {
        quinn::ConnectionError::LocallyClosed => (
            Hysteria2FailureClass::Cancelled,
            "hysteria2-connect-cancelled",
            "Hysteria2 QUIC connect was cancelled locally",
        ),
        quinn::ConnectionError::CidsExhausted => (
            Hysteria2FailureClass::Resource,
            "hysteria2-connection-id-capacity",
            "Hysteria2 QUIC connection-ID capacity is exhausted",
        ),
        quinn::ConnectionError::VersionMismatch
        | quinn::ConnectionError::TransportError(_)
        | quinn::ConnectionError::ConnectionClosed(_)
        | quinn::ConnectionError::ApplicationClosed(_)
        | quinn::ConnectionError::Reset
        | quinn::ConnectionError::TimedOut => (
            Hysteria2FailureClass::NetworkPort,
            "hysteria2-connect-port",
            "Hysteria2 QUIC handshake did not reach a usable server port",
        ),
    };
    Hysteria2Failure::new(class, operation, detail)
}

fn hysteria2_crypto_error_code(
    error: &quinn::ConnectionError,
) -> Option<quinn::TransportErrorCode> {
    let code = match error {
        quinn::ConnectionError::TransportError(error) => error.code,
        quinn::ConnectionError::ConnectionClosed(error) => error.error_code,
        _ => return None,
    };
    let raw = u64::from(code);
    (0x100..0x200).contains(&raw).then_some(code)
}
