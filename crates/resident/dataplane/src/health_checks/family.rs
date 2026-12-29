use super::*;

pub(super) async fn run_resident_candidate_family_health_checks(
    group: &plan::ResidentProxyGroupPlan,
    candidate: &plan::ResidentProxyProbePlan,
    stop: SharedResidentStopSignal,
    owners: ResidentTransportOwnerRegistries,
    dns: Arc<dns::ResidentDnsPlan>,
) -> HealthCheckRoundStatus {
    scope_quic_endpoint_observation(
        QuicEndpointCallerClass::BackgroundHealth,
        Some(candidate.binding.runtime_generation()),
        run_resident_candidate_family_health_checks_scoped(group, candidate, stop, owners, dns),
    )
    .await
}

async fn run_resident_candidate_family_health_checks_scoped(
    group: &plan::ResidentProxyGroupPlan,
    candidate: &plan::ResidentProxyProbePlan,
    stop: SharedResidentStopSignal,
    owners: ResidentTransportOwnerRegistries,
    dns: Arc<dns::ResidentDnsPlan>,
) -> HealthCheckRoundStatus {
    let tcp_observations = [NetworkType::TCP4, NetworkType::TCP6]
        .map(|network| group.dispatch_health(candidate, network));
    let tcp_results = match super::tcp_family_probe::probe_resident_candidate_tcp_families(
        candidate,
        Some(&stop),
        owners.clone(),
        QuicEndpointCallerClass::BackgroundHealth,
    )
    .await
    {
        Ok(results) => results,
        Err(status) => return status,
    };
    for (obs, result) in tcp_observations.into_iter().zip(tcp_results) {
        let _ = group.commit_health(
            obs,
            result.network_type,
            result.health_state,
            result.latency_ms,
            unix_now_secs(),
            &stop,
        );
    }

    let udp_observations = [NetworkType::DNS_UDP4, NetworkType::DNS_UDP6]
        .map(|network| group.dispatch_health(candidate, network));
    let udp_results = match super::udp_family_probe::probe_resident_candidate_udp_families(
        candidate,
        Some(&stop),
        dns,
    )
    .await
    {
        Ok(results) => results,
        Err(status) => return status,
    };
    for (obs, result) in udp_observations.into_iter().zip(udp_results) {
        let _ = group.commit_health(
            obs,
            result.network_type,
            result.health_state,
            result.latency_ms,
            unix_now_secs(),
            &stop,
        );
    }
    HealthCheckRoundStatus::Completed
}
