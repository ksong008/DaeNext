use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn resident_health_scheduler_loop(
    groups: Vec<Arc<plan::ResidentProxyGroupPlan>>,
    proxy_groups: SharedResidentProxyGroupMap,
    resuscitation_rx: Receiver<ResidentHealthResuscitationRequest>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    metrics: Arc<ResidentDataplaneMetrics>,
    dns: Arc<dns::ResidentDnsPlan>,
    per_group_candidate_concurrency: usize,
    bootstrap_candidate_concurrency: usize,
    runtime_config: ResidentHealthRuntimeConfig,
    hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
) {
    let runtime = match build_resident_health_runtime(runtime_config) {
        Ok(runtime) => runtime,
        Err(err) => {
            append_event(
                &event_file,
                &event_lock,
                json!({"event": "resident_health_scheduler_runtime_failed", "error": err}),
            );
            return;
        }
    };
    runtime.block_on(resident_health_scheduler_async(
        groups,
        proxy_groups,
        resuscitation_rx,
        stop,
        event_file,
        event_lock,
        metrics,
        dns,
        per_group_candidate_concurrency,
        bootstrap_candidate_concurrency,
        runtime_config,
        None,
        hysteria2_owner_registry,
        tuic_owner_registry,
        juicity_owner_registry,
        anytls_owner_registry,
    ));
}
