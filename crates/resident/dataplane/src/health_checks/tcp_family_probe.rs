use super::*;
use dialer::HealthState;

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProbeDetail {
    reason: &'static str,
    status: Option<u16>,
    elapsed_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResidentTcpFamilyProbeResult {
    detail: Option<ProbeDetail>,
    pub(super) network_type: NetworkType,
    pub(super) health_state: HealthState,
    pub(super) latency_ms: Option<i64>,
    pub(super) message: Option<String>,
    pub(super) error_kind: Option<&'static str>,
}

impl ResidentTcpFamilyProbeResult {
    pub(super) fn alive(&self) -> bool {
        self.health_state == HealthState::Alive && self.latency_ms.is_some()
    }

    pub(super) fn to_json(&self, host: &str) -> Value {
        json!({
            "networkType": self.network_type.string_without_dns(),
            "family":probe_dimensions(self.network_type).0,"probeType":probe_dimensions(self.network_type).1,
            "networkDimension": self.network_type.dimension_name(),
            "healthState": self.health_state.as_str(),
            "latencyMs": self.latency_ms,
            "alive": self.alive(),
            "message": self.message,
            "diagnostic":self.detail.as_ref().map(|d| json!({
                "reason":d.reason,"httpStatus":d.status,"elapsedMs":d.elapsed_ms,"host":host
            })),
            "error_kind":self.error_kind,
        })
    }
}

pub(super) async fn probe_resident_candidate_tcp_families(
    candidate: &plan::ResidentProxyProbePlan,
    stop: Option<&SharedResidentStopSignal>,
    owners: ResidentTransportOwnerRegistries,
    caller: QuicEndpointCallerClass,
) -> Result<Vec<ResidentTcpFamilyProbeResult>, HealthCheckRoundStatus> {
    // Manual probes have one deadline across resolution, both families and
    // address fallback. Background checks retain their separate policy.
    let end = tokio::time::Instant::now() + candidate.tcp_probe_timeout;
    let deadline = stop.is_none().then_some(end);
    let targets = match stop {
        Some(stop) => {
            tokio::select! {
                _ = wait_until_stopped_async(Arc::clone(stop)) => {
                    return Err(HealthCheckRoundStatus::Cancelled);
                }
                targets = candidate.tcp_check.resolver.resolve() => targets,
            }
        }
        None => match tokio::time::timeout_at(end, candidate.tcp_check.resolver.resolve()).await {
            Ok(targets) => targets,
            Err(_) => {
                return Ok(vec![
                    timed_out(NetworkType::TCP4),
                    timed_out(NetworkType::TCP6),
                ]);
            }
        },
    };
    let (ipv4, ipv6) = tokio::join!(
        Box::pin(probe_with_budget(
            deadline,
            candidate,
            NetworkType::TCP4,
            targets.ipv4,
            stop,
            owners.clone(),
            caller,
        )),
        Box::pin(probe_with_budget(
            deadline,
            candidate,
            NetworkType::TCP6,
            targets.ipv6,
            stop,
            owners.clone(),
            caller,
        )),
    );
    Ok(vec![ipv4?, ipv6?])
}

fn timed_out(network_type: NetworkType) -> ResidentTcpFamilyProbeResult {
    ResidentTcpFamilyProbeResult {
        network_type,
        detail: None,
        health_state: HealthState::Dead,
        latency_ms: None,
        message: Some("manual probe deadline elapsed".into()),
        error_kind: Some("timeout"),
    }
}
async fn probe_with_budget(
    deadline: Option<tokio::time::Instant>,
    candidate: &plan::ResidentProxyProbePlan,
    network_type: NetworkType,
    family: plan::ResidentHealthTargetFamily,
    stop: Option<&SharedResidentStopSignal>,
    owners: ResidentTransportOwnerRegistries,
    caller: QuicEndpointCallerClass,
) -> Result<ResidentTcpFamilyProbeResult, HealthCheckRoundStatus> {
    let probe = probe_tcp_family(candidate, network_type, family, stop, owners, caller);
    if let Some(end) = deadline {
        let started = std::time::Instant::now();
        let mut result = tokio::time::timeout_at(end, probe)
            .await
            .unwrap_or_else(|_| Ok(timed_out(network_type)))?;
        if result.health_state != HealthState::Alive
            && result.health_state != HealthState::Unavailable
        {
            let detail = result.detail.get_or_insert(ProbeDetail {
                reason: result.error_kind.unwrap_or("unknown"),
                status: None,
                elapsed_ms: 0,
            });
            detail.elapsed_ms = elapsed_millis(started.elapsed());
        }
        Ok(result)
    } else {
        probe.await
    }
}

pub(super) async fn probe_tcp_family(
    candidate: &plan::ResidentProxyProbePlan,
    network_type: NetworkType,
    family: plan::ResidentHealthTargetFamily,
    stop: Option<&SharedResidentStopSignal>,
    owners: ResidentTransportOwnerRegistries,
    caller: QuicEndpointCallerClass,
) -> Result<ResidentTcpFamilyProbeResult, HealthCheckRoundStatus> {
    match family {
        plan::ResidentHealthTargetFamily::Present(addrs) => {
            let mut best_latency = None::<i64>;
            let mut detail = None;
            let mut failures = Vec::new();
            let mut failure_kind = "unknown";
            for addr in addrs {
                if stop.is_some_and(|stop| stop.load(Ordering::Relaxed)) {
                    return Err(HealthCheckRoundStatus::Cancelled);
                }
                let target = plan::ResidentTcpCheckTarget {
                    target: addr.to_string(),
                    network_type: Some(network_type),
                };
                let result = match stop {
                    Some(stop) => {
                        tokio::select! {
                            _ = wait_until_stopped_async(Arc::clone(stop)) => {
                                return Err(HealthCheckRoundStatus::Cancelled);
                            }
                            result = probe_resident_candidate_tcp_target_endpoint_async(
                                candidate,
                                &target,
                                owners.clone(),
                                caller,
                            ) => result,
                        }
                    }
                    None => {
                        probe_resident_candidate_tcp_target_endpoint_async(
                            candidate,
                            &target,
                            owners.clone(),
                            caller,
                        )
                        .await
                    }
                };
                match result {
                    Ok((latency, status)) => {
                        if stop.is_none() {
                            detail = Some(ProbeDetail {
                                reason: "http",
                                status: Some(status),
                                elapsed_ms: latency,
                            });
                            best_latency = Some(latency);
                            break;
                        }
                        best_latency = Some(best_latency.map_or(latency, |best| best.min(latency)));
                    }
                    Err(err) => {
                        if stop.is_none() {
                            let (reason, status) = err.diagnostic();
                            detail = Some(ProbeDetail {
                                reason,
                                status,
                                elapsed_ms: 0,
                            });
                        }
                        failure_kind = err.error_kind();
                        failures.push(format!("{}: {err}", target.target));
                    }
                }
            }
            Ok(match best_latency {
                Some(latency_ms) => ResidentTcpFamilyProbeResult {
                    network_type,
                    detail,
                    health_state: HealthState::Alive,
                    error_kind: None,
                    latency_ms: Some(latency_ms),
                    message: None,
                },
                None => ResidentTcpFamilyProbeResult {
                    network_type,
                    detail,
                    health_state: HealthState::Dead,
                    error_kind: Some(failure_kind),
                    latency_ms: None,
                    message: Some(if failures.is_empty() {
                        "TCP health target family had no probe result".to_owned()
                    } else {
                        failures.join("; ")
                    }),
                },
            })
        }
        plan::ResidentHealthTargetFamily::Absent => Ok(ResidentTcpFamilyProbeResult {
            network_type,
            detail: None,
            health_state: HealthState::Unavailable,
            error_kind: Some("unsupported_family"),
            latency_ms: None,
            message: Some("TCP health target has no address in this family".to_owned()),
        }),
        plan::ResidentHealthTargetFamily::Unknown(err) => Ok(ResidentTcpFamilyProbeResult {
            network_type,
            detail: None,
            health_state: HealthState::Unknown,
            error_kind: Some("dns_error"),
            latency_ms: None,
            message: Some(err),
        }),
    }
}

pub(super) fn preferred_tcp_family_probe_result(
    results: &[ResidentTcpFamilyProbeResult],
) -> Option<&ResidentTcpFamilyProbeResult> {
    results.iter().reduce(|current, next| {
        if prefer_tcp_family_result(next, current) {
            next
        } else {
            current
        }
    })
}

fn prefer_tcp_family_result(
    next: &ResidentTcpFamilyProbeResult,
    current: &ResidentTcpFamilyProbeResult,
) -> bool {
    match (next.latency_ms, current.latency_ms) {
        (Some(_), Some(_)) => {
            next.network_type == NetworkType::TCP4 && current.network_type != NetworkType::TCP4
        }
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => {
            health_state_failure_rank(next.health_state)
                < health_state_failure_rank(current.health_state)
        }
    }
}

fn health_state_failure_rank(state: HealthState) -> u8 {
    match state {
        HealthState::Dead => 0,
        HealthState::Unknown => 1,
        HealthState::Unavailable => 2,
        HealthState::Alive => 3,
    }
}
