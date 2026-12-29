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
    let tcp = [NetworkType::TCP4, NetworkType::TCP6].map(|n| group.dispatch_health(candidate, n));
    let resolved = tokio::select! {
        _=wait_until_stopped_async(stop.clone())=>return HealthCheckRoundStatus::Cancelled,
        result=candidate.tcp_check.resolver.resolve()=>result,
    };
    let run_tcp = |obs, net, family| {
        let owners = owners.clone();
        let stop = &stop;
        async move {
            let result = super::tcp_family_probe::probe_tcp_family(
                candidate,
                net,
                family,
                Some(stop),
                owners,
                QuicEndpointCallerClass::BackgroundHealth,
            )
            .await?;
            let _ = group.commit_health(
                obs,
                net,
                result.health_state,
                result.latency_ms,
                unix_now_secs(),
                stop,
            );
            Ok::<(), HealthCheckRoundStatus>(())
        }
    };
    let [v4, v6] = tcp;
    if let Err(status) = tokio::try_join!(
        Box::pin(run_tcp(v4, NetworkType::TCP4, resolved.ipv4)),
        Box::pin(run_tcp(v6, NetworkType::TCP6, resolved.ipv6))
    ) {
        return status;
    }
    let udp =
        [NetworkType::DNS_UDP4, NetworkType::DNS_UDP6].map(|n| group.dispatch_health(candidate, n));
    let resolved = tokio::select! {
        _=wait_until_stopped_async(stop.clone())=>return HealthCheckRoundStatus::Cancelled,
        result=candidate.udp_check.resolver.resolve()=>result,
    };
    let run_udp = |obs, net, family| {
        let dns = dns.clone();
        let stop = &stop;
        async move {
            let result =
                super::udp_family_probe::probe_udp_family(candidate, net, family, Some(stop), dns)
                    .await?;
            let _ = group.commit_health(
                obs,
                net,
                result.health_state,
                result.latency_ms,
                unix_now_secs(),
                stop,
            );
            Ok::<(), HealthCheckRoundStatus>(())
        }
    };
    let [v4, v6] = udp;
    if let Err(status) = tokio::try_join!(
        Box::pin(run_udp(v4, NetworkType::DNS_UDP4, resolved.ipv4)),
        Box::pin(run_udp(v6, NetworkType::DNS_UDP6, resolved.ipv6))
    ) {
        return status;
    }
    HealthCheckRoundStatus::Completed
}
