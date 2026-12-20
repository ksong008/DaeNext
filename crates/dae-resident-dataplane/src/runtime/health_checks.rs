use super::tcp::{QuicEndpointCallerClass, scope_quic_endpoint_observation};
use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

#[path = "health_checks/family.rs"]
mod family;
use family::run_resident_candidate_family_health_checks;
#[path = "health_checks/tcp_family_probe.rs"]
mod tcp_family_probe;
use tcp_family_probe::{
    ResidentTcpFamilyProbeResult, preferred_tcp_family_probe_result,
    probe_resident_candidate_tcp_families,
};
#[path = "health_checks/udp_family_probe.rs"]
mod udp_family_probe;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HealthCheckRoundStatus {
    Completed,
    Cancelled,
}

impl HealthCheckRoundStatus {
    pub(super) fn is_cancelled(self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

pub(super) async fn run_resident_group_health_check_round_async(
    group: Arc<plan::ResidentProxyGroupPlan>,
    stop: SharedResidentStopSignal,
    concurrency: usize,
    candidate_admission: Arc<tokio::sync::Semaphore>,
    dns: Arc<dns::ResidentDnsPlan>,
    owners: ResidentTransportOwnerRegistries,
) -> HealthCheckRoundStatus {
    let _reclaim_busy = resident_allocator_enter_busy(ResidentAllocatorBusyKind::GroupHealth);
    if stop.load(Ordering::Relaxed) {
        return HealthCheckRoundStatus::Cancelled;
    }
    let candidates = group.probe_candidates();
    if candidates.is_empty() {
        return HealthCheckRoundStatus::Completed;
    }
    let status = run_resident_group_health_checks_concurrent_async(
        group,
        &candidates,
        concurrency.max(1),
        stop,
        candidate_admission,
        dns,
        owners,
    )
    .await;
    drop(candidates);
    resident_allocator_request_reclaim(ResidentAllocatorReclaimReason::GroupHealthProbe);
    status
}

async fn run_resident_group_health_checks_concurrent_async(
    group: Arc<plan::ResidentProxyGroupPlan>,
    candidates: &[plan::ResidentProxyProbePlan],
    concurrency: usize,
    stop: SharedResidentStopSignal,
    candidate_admission: Arc<tokio::sync::Semaphore>,
    dns: Arc<dns::ResidentDnsPlan>,
    owners: ResidentTransportOwnerRegistries,
) -> HealthCheckRoundStatus {
    if stop.load(Ordering::Relaxed) {
        return HealthCheckRoundStatus::Cancelled;
    }
    run_bounded_health_futures_continuously(
        candidates.iter().cloned(),
        concurrency,
        move |candidate| {
            let group = Arc::clone(&group);
            let stop = Arc::clone(&stop);
            let candidate_admission = Arc::clone(&candidate_admission);
            let dns = Arc::clone(&dns);
            let owners = owners.clone();
            async move {
                run_resident_candidate_health_check_until_stopped(
                    &group,
                    &candidate,
                    stop,
                    candidate_admission,
                    dns,
                    owners,
                )
                .await
            }
        },
    )
    .await
}

async fn run_bounded_health_futures_continuously<I, F, Fut>(
    mut pending: I,
    concurrency: usize,
    mut run: F,
) -> HealthCheckRoundStatus
where
    I: Iterator,
    F: FnMut(I::Item) -> Fut,
    Fut: std::future::Future<Output = HealthCheckRoundStatus>,
{
    let concurrency = concurrency.max(1);
    let mut active = FuturesUnordered::new();
    while active.len() < concurrency {
        let Some(item) = pending.next() else {
            break;
        };
        active.push(run(item));
    }
    while let Some(status) = active.next().await {
        if status.is_cancelled() {
            return HealthCheckRoundStatus::Cancelled;
        }
        if let Some(item) = pending.next() {
            active.push(run(item));
        }
    }
    HealthCheckRoundStatus::Completed
}

#[cfg(test)]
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

#[cfg(test)]
async fn run_resident_group_health_checks_until_stopped(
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

async fn run_resident_candidate_health_check_until_stopped(
    group: &plan::ResidentProxyGroupPlan,
    candidate: &plan::ResidentProxyProbePlan,
    stop: SharedResidentStopSignal,
    candidate_admission: Arc<tokio::sync::Semaphore>,
    dns: Arc<dns::ResidentDnsPlan>,
    owners: ResidentTransportOwnerRegistries,
) -> HealthCheckRoundStatus {
    if stop.load(Ordering::Relaxed) {
        return HealthCheckRoundStatus::Cancelled;
    }
    let permit =
        match acquire_health_candidate_permit_until_stopped(Arc::clone(&stop), candidate_admission)
            .await
        {
            Ok(permit) => permit,
            Err(status) => return status,
        };
    let status =
        run_resident_candidate_family_health_checks(group, candidate, stop, owners, dns).await;
    drop(permit);
    status
}

async fn acquire_health_candidate_permit_until_stopped(
    stop: SharedResidentStopSignal,
    candidate_admission: Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, HealthCheckRoundStatus> {
    tokio::select! {
        _ = wait_until_stopped_async(Arc::clone(&stop)) => {
            Err(HealthCheckRoundStatus::Cancelled)
        }
        permit = candidate_admission.acquire_owned() => match permit {
            Ok(permit) => Ok(permit),
            Err(_) => Err(HealthCheckRoundStatus::Cancelled),
        },
    }
}

#[cfg(test)]
fn record_resident_candidate_health_result(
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

async fn wait_until_stopped_async(stop: SharedResidentStopSignal) {
    while !stop.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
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

async fn probe_resident_candidate_tcp_latency_snapshot_scoped(
    candidate: plan::ResidentProxyProbePlan,
    reload_generation: u64,
    hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
) -> Value {
    let checked_at = unix_now_secs();
    let probe = probe_resident_candidate_tcp_endpoint_async(
        &candidate,
        ResidentTransportOwnerRegistries::new(
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
        )
        .with_anytls(anytls_owner_registry),
        QuicEndpointCallerClass::ManualProbe,
    )
    .await;
    let latency_ms = probe.latency_ms;
    let family_results = probe
        .family_results
        .iter()
        .map(ResidentTcpFamilyProbeResult::to_json)
        .collect::<Vec<_>>();
    let preferred_health_state = preferred_tcp_family_probe_result(&probe.family_results)
        .map(|result| result.health_state.as_str());
    let display_name = candidate.node_tag.as_str();
    let graph_id = candidate.binding.plan().graph_id.as_str();
    let link_hash = candidate.link_hash.as_str();
    let execution_identity = candidate.execution_identity.as_str();
    let redacted_source = candidate.redacted_link_source.as_str();
    let network_type = probe.network_type.map(NetworkType::string_without_dns);
    let network_dimension = probe.network_type.map(NetworkType::dimension_name);
    json!({
        "name": display_name,
        "displayName": display_name,
        "graphId": graph_id,
        "reloadGeneration": reload_generation,
        "linkHash": link_hash,
        "executionIdentity": execution_identity,
        "linkIdentity": latency_link_identity_value(display_name, link_hash, redacted_source),
        "probeExecutor": resident_probe_executor_value(graph_id, reload_generation),
        "runtimeComponents": candidate
            .binding
            .plan()
            .runtime_component_evidence_value_for_reload_generation(reload_generation),
        "latencyMs": latency_ms,
        "alive": latency_ms.is_some(),
        "healthState": preferred_health_state,
        "checkedAtUnix": checked_at,
        "message": probe.message,
        "networkType": network_type,
        "networkDimension": network_dimension,
        "familyResults": family_results,
        "scope": "proxy-tcp-check",
    })
}

pub(crate) async fn probe_resident_candidate_manual_latency_snapshot(
    candidate: plan::ResidentProxyProbePlan,
    reload_generation: u64,
    hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
) -> Value {
    scope_quic_endpoint_observation(
        QuicEndpointCallerClass::ManualProbe,
        Some(dae_runtime_control::OwnerGeneration::new(reload_generation)),
        probe_resident_candidate_tcp_latency_snapshot_scoped(
            candidate,
            reload_generation,
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
            anytls_owner_registry,
        ),
    )
    .await
}

pub(crate) fn manual_probe_unavailable_snapshot(
    link: &str,
    reason: &str,
    detail: &str,
    checked_at: i64,
    reload_generation: u64,
) -> Value {
    let display_name = display_name_from_link(link);
    let link_hash = link_hash(link);
    let execution_identity = execution_link_hash(link);
    let graph_id = graph_id_from_link_hash(&link_hash);
    let redacted_source = redacted_link_source(link);
    json!({
        "name": display_name,
        "displayName": display_name,
        "graphId": graph_id,
        "reloadGeneration": reload_generation,
        "linkHash": link_hash,
        "executionIdentity": execution_identity,
        "linkIdentity": latency_link_identity_value(&display_name, &link_hash, &redacted_source),
        "probeExecutor": resident_probe_executor_value(&graph_id, reload_generation),
        "admission": {
            "status": "fail-closed",
            "unsupportedReason": detail,
        },
        "latencyMs": Value::Null,
        "alive": false,
        "checkedAtUnix": checked_at,
        "message": format!("{reason}: {detail}"),
        "scope": "proxy-tcp-check",
    })
}

pub(crate) fn resident_latency_snapshot_json(
    snapshot: plan::ResidentProxyLatencySnapshot,
    reload_generation: u64,
) -> Value {
    let display_name = snapshot.node_tag.as_str();
    let graph_id = snapshot.graph_id.as_str();
    let link_hash = snapshot.link_hash.as_str();
    let execution_identity = snapshot.execution_identity.as_str();
    let redacted_source = snapshot.redacted_link_source.as_str();
    json!({
        "name": display_name,
        "displayName": display_name,
        "graphId": graph_id,
        "reloadGeneration": reload_generation,
        "linkHash": link_hash,
        "executionIdentity": execution_identity,
        "linkIdentity": latency_link_identity_value(display_name, link_hash, redacted_source),
        "probeExecutor": resident_probe_executor_value(graph_id, reload_generation),
        "networkType": snapshot.network_type.string_without_dns(),
        "networkDimension": snapshot.network_type.dimension_name(),
        "latencyMs": snapshot.latency_ms,
        "alive": snapshot.alive,
        "healthState": snapshot.health_state.as_str(),
        "checkedAtUnix": snapshot.checked_at_unix,
        "lastSuccessAtUnix": snapshot.last_success_at_unix,
        "lastFailureAtUnix": snapshot.last_failure_at_unix,
        "lastUnknownAtUnix": snapshot.last_unknown_at_unix,
        "targetIdentity": snapshot.target_identity,
        "message": snapshot.message,
    })
}

pub(crate) fn resident_probe_executor_value(graph_id: &str, reload_generation: u64) -> Value {
    json!({
        "schemaVersion": 1,
        "executor": "resident-executable-graph",
        "graphId": graph_id,
        "reloadGeneration": reload_generation,
        "sharesTrafficExecutor": true,
    })
}

pub(crate) fn preferred_latency_snapshots(values: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let mut by_link_hash = BTreeMap::<String, Value>::new();
    for value in values {
        let Some(link_hash) = latency_snapshot_link_hash(&value) else {
            continue;
        };
        if link_hash.is_empty() {
            continue;
        }
        let replace = by_link_hash
            .get(link_hash)
            .map(|current| prefer_latency_snapshot(&value, current))
            .unwrap_or(true);
        if replace {
            by_link_hash.insert(link_hash.to_owned(), value);
        }
    }
    by_link_hash.into_values().collect()
}

pub(crate) fn latency_snapshot_link_hash(value: &Value) -> Option<&str> {
    value.get("linkHash").and_then(Value::as_str).or_else(|| {
        value
            .pointer("/linkIdentity/linkHash")
            .and_then(Value::as_str)
    })
}

pub(crate) fn prefer_latency_snapshot(next: &Value, current: &Value) -> bool {
    let next_latency = next.get("latencyMs").and_then(Value::as_i64);
    let current_latency = current.get("latencyMs").and_then(Value::as_i64);
    let next_alive = next
        .get("alive")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| next_latency.is_some());
    let current_alive = current
        .get("alive")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| current_latency.is_some());
    match (next_alive, current_alive) {
        (true, false) => true,
        (false, true) => false,
        (true, true) => match (next_latency, current_latency) {
            (Some(next), Some(current)) => next < current,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => latency_snapshot_is_newer(next, current),
        },
        (false, false) => latency_snapshot_is_newer(next, current),
    }
}

fn latency_snapshot_is_newer(next: &Value, current: &Value) -> bool {
    next.get("checkedAtUnix")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > current
            .get("checkedAtUnix")
            .and_then(Value::as_i64)
            .unwrap_or(0)
}

pub(crate) fn latency_link_identity_value(
    display_name: &str,
    link_hash: &str,
    redacted_source: &str,
) -> Value {
    json!({
        "schemaVersion": 1,
        "displayName": display_name,
        "linkHash": link_hash,
        "redactedSource": redacted_source,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResidentTcpProbeResult {
    pub(crate) network_type: Option<NetworkType>,
    pub(crate) latency_ms: Option<i64>,
    pub(crate) message: Option<String>,
    family_results: Vec<ResidentTcpFamilyProbeResult>,
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ResidentTcpTargetProbeResult {
    index: usize,
    target: String,
    network_type: Option<NetworkType>,
    latency_ms: Option<i64>,
    message: Option<String>,
}

pub(crate) async fn probe_resident_candidate_tcp_endpoint_async(
    candidate: &plan::ResidentProxyProbePlan,
    owners: ResidentTransportOwnerRegistries,
    caller: QuicEndpointCallerClass,
) -> ResidentTcpProbeResult {
    let family_results = probe_resident_candidate_tcp_families(candidate, None, owners, caller)
        .await
        .unwrap_or_default();
    let preferred = preferred_tcp_family_probe_result(&family_results);
    ResidentTcpProbeResult {
        network_type: preferred.map(|result| result.network_type),
        latency_ms: preferred.and_then(|result| result.latency_ms),
        message: preferred
            .and_then(|result| result.message.clone())
            .or_else(|| {
                family_results
                    .is_empty()
                    .then(|| "all TCP health family probes were cancelled".to_owned())
            }),
        family_results,
    }
}

#[cfg(test)]
fn preferred_tcp_probe_result(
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

#[cfg(test)]
fn prefer_tcp_probe_target(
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

#[cfg(test)]
fn tcp_probe_failure_message(results: &[ResidentTcpTargetProbeResult]) -> Option<String> {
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

async fn probe_resident_candidate_tcp_target_endpoint_async(
    candidate: &plan::ResidentProxyProbePlan,
    target: &plan::ResidentTcpCheckTarget,
    owners: ResidentTransportOwnerRegistries,
    caller: QuicEndpointCallerClass,
) -> Result<i64, String> {
    let elapsed = probe_native_proxy_tcp_async(
        candidate.binding.clone(),
        &candidate.tcp_check.scheme,
        &target.target,
        &candidate.tcp_check.host,
        &candidate.tcp_check.path,
        &candidate.tcp_check.method,
        candidate.tcp_probe_timeout,
        owners.hysteria2(),
        owners.tuic(),
        owners.juicity(),
        owners.anytls(),
        caller,
    )
    .await?;
    Ok(elapsed_millis(elapsed))
}

pub(crate) fn elapsed_millis(elapsed: Duration) -> i64 {
    elapsed.as_millis().min(i64::MAX as u128) as i64
}

pub(crate) fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/health_checks/tests.rs"]
mod tests;
