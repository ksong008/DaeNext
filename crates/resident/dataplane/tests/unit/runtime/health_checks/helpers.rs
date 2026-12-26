use super::*;

pub(crate) async fn run_resident_group_health_checks_async(
    group: &plan::ResidentProxyGroupPlan,
    candidates: &[plan::ResidentProxyProbePlan],
) {
    let stop = ResidentStopSignal::shared();
    let admission = Arc::new(tokio::sync::Semaphore::new(candidates.len().max(1)));
    let dns = Arc::new(dns::ResidentDnsPlan::asis(0));
    let _ = run_resident_group_health_checks_until_stopped(
        group,
        candidates,
        stop,
        admission,
        dns,
        ResidentTransportOwnerRegistries::default(),
    )
    .await;
}

pub(super) async fn run_resident_group_health_checks_until_stopped(
    group: &plan::ResidentProxyGroupPlan,
    candidates: &[plan::ResidentProxyProbePlan],
    stop: SharedResidentStopSignal,
    candidate_admission: Arc<tokio::sync::Semaphore>,
    dns: Arc<dns::ResidentDnsPlan>,
    owners: ResidentTransportOwnerRegistries,
) -> HealthCheckRoundStatus {
    for candidate in candidates {
        if stop.load(Ordering::Relaxed) {
            return HealthCheckRoundStatus::Cancelled;
        }
        if run_resident_candidate_health_check_until_stopped(
            group,
            candidate,
            Arc::clone(&stop),
            Arc::clone(&candidate_admission),
            Arc::clone(&dns),
            owners.clone(),
        )
        .await
            == HealthCheckRoundStatus::Cancelled
        {
            return HealthCheckRoundStatus::Cancelled;
        }
    }
    HealthCheckRoundStatus::Completed
}

pub(super) fn record_resident_candidate_health_result(
    group: &plan::ResidentProxyGroupPlan,
    node_tag: &str,
    network_type: Option<NetworkType>,
    latency_ms: Option<i64>,
    checked_at_unix: i64,
) -> bool {
    let Some(network_type) = network_type else {
        return false;
    };
    let _ = group.record_check_result(node_tag, network_type, latency_ms, checked_at_unix);
    true
}

pub(crate) fn run_resident_group_health_checks(
    group: &plan::ResidentProxyGroupPlan,
    candidates: &[plan::ResidentProxyProbePlan],
) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return;
    };
    runtime.block_on(run_resident_group_health_checks_async(group, candidates));
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResidentTcpTargetProbeResult {
    pub(super) index: usize,
    pub(super) target: String,
    pub(super) network_type: Option<NetworkType>,
    pub(super) latency_ms: Option<i64>,
    pub(super) message: Option<String>,
}

pub(super) fn preferred_tcp_probe_result(
    results: &[ResidentTcpTargetProbeResult],
) -> Option<ResidentTcpProbeResult> {
    let preferred = results.iter().reduce(|current, next| {
        if prefer_tcp_probe_target(next, current) {
            next
        } else {
            current
        }
    })?;
    let message = if preferred.latency_ms.is_some() {
        None
    } else {
        tcp_probe_failure_message(results)
    };
    Some(ResidentTcpProbeResult {
        network_type: preferred.network_type,
        latency_ms: preferred.latency_ms,
        message,
        family_results: Vec::new(),
    })
}

pub(super) fn prefer_tcp_probe_target(
    next: &ResidentTcpTargetProbeResult,
    current: &ResidentTcpTargetProbeResult,
) -> bool {
    match (next.latency_ms, current.latency_ms) {
        (Some(next_latency), Some(current_latency)) => {
            next_latency < current_latency
                || (next_latency == current_latency && next.index < current.index)
        }
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => next.index < current.index,
    }
}

pub(super) fn tcp_probe_failure_message(
    results: &[ResidentTcpTargetProbeResult],
) -> Option<String> {
    let mut failures = results
        .iter()
        .filter_map(|result| {
            result
                .message
                .as_ref()
                .map(|message| format!("{}: {message}", result.target))
        })
        .collect::<Vec<_>>();
    failures.sort();
    match failures.len() {
        0 => None,
        1 => failures.pop(),
        _ => Some(format!(
            "all TCP check targets failed: {}",
            failures.join("; ")
        )),
    }
}
