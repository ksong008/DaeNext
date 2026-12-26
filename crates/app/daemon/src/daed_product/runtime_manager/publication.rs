use super::{
    Arc, Config, Mutex, NEXT_ALLOCATOR_PUBLICATION_ID, Ordering, PolicyError,
    PreparedProductRuntime, ProductRuntimeInstance, ProductRuntimeState, RuntimeStartOutcome,
    RuntimeTransitionClass, RuntimeTransitionIdentity, Value,
    ensure_cleanup_allows_start_for_inner, json, now_text, runtime_health_seed_snapshots,
    runtime_instance_health_states,
};

pub(super) fn process_baseline_after_physical_start(
    previous: Option<&Config>,
    desired: &Config,
) -> Arc<Config> {
    let Some(previous) = previous else {
        return Arc::new(desired.clone());
    };
    let mut baseline = previous.clone();
    baseline.global.resident_tcp_flow_stack_bytes = desired.global.resident_tcp_flow_stack_bytes;
    baseline.global.resident_tcp_runtime_workers = desired.global.resident_tcp_runtime_workers;
    baseline.global.resident_event_queue_depth = desired.global.resident_event_queue_depth;
    Arc::new(baseline)
}

pub(super) fn record_runtime_publication(state: &mut ProductRuntimeState) {
    state.reload_count = state.reload_count.saturating_add(1);
    state.allocator_publication_id = NEXT_ALLOCATOR_PUBLICATION_ID.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn same_dns_cache_policy(active: &Config, next: &Config) -> bool {
    active.routing == next.routing && same_dns_inputs(active, next)
}

fn same_dns_inputs(active: &Config, next: &Config) -> bool {
    active.dns == next.dns
        && active.global.emergency_resolver() == next.global.emergency_resolver()
        && (active.dns.bootstrap.is_some()
            || active.global.legacy_resolver() == next.global.legacy_resolver())
        && active.global.so_mark_from_dae == next.global.so_mark_from_dae
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_resident_runtime_generation(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    prepared: PreparedProductRuntime,
    config_content: Option<Arc<str>>,
    desired_identity: Option<RuntimeTransitionIdentity>,
    source: &str,
    latency_seed: &[Value],
) -> Result<RuntimeStartOutcome, PolicyError> {
    let config = Arc::clone(prepared.config());
    let resident = prepared.into_resident_generation()?;
    ensure_cleanup_allows_start_for_inner(inner)?;
    let (runtime, preserve_dns_cache, latency_seed) = {
        let state = inner
            .lock()
            .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
        // A new bitmap layout is rebuilt in a separate map before activation.
        let preserve_dns_cache = state
            .config
            .as_ref()
            .is_some_and(|active| same_dns_inputs(active, &config))
            && state
                .transition_identity
                .map(|identity| identity.geodata_input_version)
                == desired_identity.map(|identity| identity.geodata_input_version);
        let live_latency_seed = state
            .runtime
            .as_ref()
            .map(runtime_instance_health_states)
            .unwrap_or_default();
        let latency_seed =
            runtime_health_seed_snapshots(latency_seed.iter().cloned().chain(live_latency_seed));
        let runtime = match state.runtime.as_ref() {
            Some(ProductRuntimeInstance::Resident(runtime)) => Arc::clone(runtime),
            Some(ProductRuntimeInstance::Fake(_)) => {
                return Err("cannot publish a resident generation on a fake runtime".into());
            }
            None => {
                return Err("cannot publish a generation without an active runtime".into());
            }
        };
        (runtime, preserve_dns_cache, latency_seed)
    };

    // Generation construction can initialize protocol owners and migrate DNS
    // state. Keep it behind the resident runtime slot, but outside the product
    // state mutex so overview, SSE, and metadata readers remain responsive.
    let publication =
        runtime.publish_prepared_generation(resident, &latency_seed, preserve_dns_cache)?;
    let mut state = inner
        .lock()
        .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
    match state.runtime.as_ref() {
        Some(ProductRuntimeInstance::Resident(active)) if Arc::ptr_eq(active, &runtime) => {}
        _ => {
            return Err("resident runtime changed during generation publication".into());
        }
    }
    state.lifecycle_epoch = state.lifecycle_epoch.wrapping_add(1);
    state.config = Some(config);
    state.config_content = config_content;
    state.transition_identity = desired_identity;
    record_runtime_publication(&mut state);
    state.last_error = None;
    state.last_transition_at = Some(now_text());
    let report = json!({
        "status": "pass",
        "runtimeControl": "resident-production-runtime-manager",
        "source": source,
        "transition": RuntimeTransitionClass::GenerationSwap.name(),
        "publication": publication,
        "allocatorPublicationId": state.allocator_publication_id,
    });
    state.last_report = Some(Arc::new(report.clone()));
    Ok(RuntimeStartOutcome { report })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_runtime_metadata_transition(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    config: Arc<Config>,
    config_content: Option<Arc<str>>,
    desired_identity: Option<RuntimeTransitionIdentity>,
    transition: RuntimeTransitionClass,
    source: &str,
) -> Result<RuntimeStartOutcome, String> {
    ensure_cleanup_allows_start_for_inner(inner)?;
    let mut state = inner
        .lock()
        .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
    if state.runtime.is_none() {
        return Err("cannot publish runtime metadata without an active runtime".to_owned());
    }
    state.lifecycle_epoch = state.lifecycle_epoch.wrapping_add(1);
    state.config = Some(config);
    state.config_content = config_content;
    state.transition_identity = desired_identity;
    record_runtime_publication(&mut state);
    state.last_error = None;
    state.last_transition_at = Some(now_text());
    let report = json!({
        "status": "pass",
        "runtimeControl": "resident-production-runtime-manager",
        "source": source,
        "transition": transition.name(),
        "generationPublished": false,
        "physicalRuntimeReused": true,
        "processRestartPending": transition == RuntimeTransitionClass::ProcessRestart,
        "allocatorPublicationId": state.allocator_publication_id,
    });
    state.last_report = Some(Arc::new(report.clone()));
    Ok(RuntimeStartOutcome { report })
}
