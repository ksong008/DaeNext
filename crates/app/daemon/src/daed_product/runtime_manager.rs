use super::*;

mod publication;
use self::publication::{
    process_baseline_after_physical_start, publish_resident_runtime_generation,
    publish_runtime_metadata_transition, record_runtime_publication, same_dns_cache_policy,
};
mod replacement;
use self::replacement::replace_prepared_product_runtime_with_config_content;
use dataplane::facade::PolicyError;

static NEXT_ALLOCATOR_PUBLICATION_ID: AtomicU64 = AtomicU64::new(1);

pub(in crate::daed_product) mod activation_identity;
mod apply_state;
mod cleanup;
pub(in crate::daed_product) mod event_identity;
mod instance;
mod process_transition;
mod readiness;
mod recovery;
mod startup_recovery;
mod stop;
mod summary;
mod traffic;
pub(super) use control_api::runtime::{
    RuntimeCleanupState, RuntimeTrafficAvailability, RuntimeTrafficCarry, RuntimeTrafficRead,
};
use control_api::runtime::{cleanup_report_error, cleanup_start_blocker_from_report};
use traffic::runtime_traffic_counters;
type ProductRuntimeState = control_api::runtime::ProductRuntimeState<ProductRuntimeInstance>;
type ProductRuntimeDomain = control_api::runtime::ProductRuntimeDomain<
    ProductRuntimeInstance,
    AppliedRuntimeReload,
    CoordinatedRuntimeReloadError,
>;

pub(in crate::daed_product) use apply_state::ProductRuntimeApplySnapshot;
use cleanup::{
    cleanup_replacement_before_start, cleanup_runtime_instance_with_reclaim,
    ensure_cleanup_allows_start_for_inner, spawn_background_cleanup,
};
use control_api::runtime::RuntimeApplyState;
use control_api::runtime::runtime_health_seed_snapshots;
pub(in crate::daed_product) use instance::PreparedProductRuntime;
#[cfg(test)]
pub(super) use instance::resident_dataplane_admission_detail;
pub(super) use instance::{
    preflight_product_runtime_candidate, prepare_product_runtime_candidate,
    product_runtime_fake_start_enabled, runtime_started_at_after_success,
    start_prepared_product_runtime_instance,
    start_product_runtime_instance_with_dns_reload_snapshot,
};
#[cfg(test)]
pub(super) use instance::{
    start_product_runtime_instance, with_product_runtime_fake_start_override,
};
use recovery::ProductRuntimeInterfaceRecoverySupervisor;
#[cfg(test)]
pub(super) use recovery::resident_interface_recovery_request;
use startup_recovery::ProductRuntimeStartupRecoverySupervisor;
use summary::{runtime_instance_dns_reload_snapshot, runtime_instance_health_states};

#[derive(Debug)]
pub(super) struct ProductRuntimeManager {
    domain: ProductRuntimeDomain,
    interface_recovery: Mutex<ProductRuntimeInterfaceRecoverySupervisor>,
    startup_recovery: Mutex<ProductRuntimeStartupRecoverySupervisor>,
    process_http_config: Mutex<Option<ProductHttpWorkerConfig>>,
    pprof_runtime: Arc<ProductPprofRuntime>,
    pub(super) active_system_ca: Mutex<Option<tls::SystemCaIdentity>>,
    runtime_required_for_readiness: AtomicBool,
    #[cfg(test)]
    summary_render_barrier: Mutex<Option<Arc<std::sync::Barrier>>>,
}

// Runtime ownership keeps the resident instance inline under the manager mutex;
// boxing the large variant would change drop and replacement behavior here.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(super) enum ProductRuntimeInstance {
    Resident(Arc<ResidentProductRuntimeSlot>),
    Fake(FakeProductRuntime),
}

#[derive(Debug)]
pub(super) struct ResidentProductRuntimeSlot {
    runtime: Mutex<Option<ResidentProductionRuntime>>,
    read_handle: Arc<ResidentProductionRuntimeReadHandle>,
}

impl ResidentProductRuntimeSlot {
    fn new(runtime: ResidentProductionRuntime) -> Self {
        let read_handle = runtime.read_handle();
        Self {
            runtime: Mutex::new(Some(runtime)),
            read_handle,
        }
    }

    fn with_runtime<T>(&self, read: impl FnOnce(&ResidentProductionRuntime) -> T) -> Option<T> {
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.as_ref().map(read)
    }

    fn with_runtime_result<T, E: From<String>>(
        &self,
        operation: &str,
        mutate: impl FnOnce(&mut ResidentProductionRuntime) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| format!("resident runtime slot poisoned during {operation}"))?;
        mutate(
            runtime
                .as_mut()
                .ok_or_else(|| format!("resident runtime is unavailable during {operation}"))?,
        )
    }

    pub(super) fn active_generation_snapshot(&self) -> Option<ResidentActiveGenerationSnapshot> {
        self.with_runtime(ResidentProductionRuntime::active_generation_snapshot)
            .flatten()
    }

    pub(super) fn publish_prepared_generation(
        &self,
        prepared: ResidentPreparedGeneration,
        latency_seed: &[Value],
        preserve_dns_cache: bool,
    ) -> Result<Value, PolicyError> {
        self.with_runtime_result("generation publication", |runtime| {
            runtime.publish_prepared_generation(prepared, latency_seed, preserve_dns_cache)
        })
    }

    pub(super) fn restore_active_generation(
        &self,
        snapshot: &ResidentActiveGenerationSnapshot,
    ) -> Result<Value, String> {
        self.with_runtime_result("generation restore", |runtime| {
            runtime.restore_active_generation(snapshot)
        })
    }

    pub(super) fn commit_generation_publication(&self) {
        let _ = self.with_runtime_result("generation commit", |runtime| {
            runtime.commit_generation_publication();
            Ok::<_, String>(())
        });
    }

    pub(super) fn owns_generation_snapshot(
        &self,
        snapshot: &ResidentActiveGenerationSnapshot,
    ) -> bool {
        self.with_runtime(|runtime| runtime.owns_generation_snapshot(snapshot))
            .unwrap_or(false)
    }

    pub(super) fn read_handle(&self) -> Arc<ResidentProductionRuntimeReadHandle> {
        Arc::clone(&self.read_handle)
    }

    pub(super) fn resident_interface_recovery_revision(&self) -> Option<u64> {
        self.with_runtime(ResidentProductionRuntime::resident_interface_recovery_revision)
            .flatten()
    }

    pub(super) fn resident_dataplane_traffic_counters(&self) -> Option<ResidentTrafficCounters> {
        self.with_runtime(ResidentProductionRuntime::resident_dataplane_traffic_counters)
            .flatten()
    }

    pub(super) fn snapshot_health_states(&self) -> Vec<Value> {
        self.with_runtime(ResidentProductionRuntime::snapshot_health_states)
            .unwrap_or_default()
    }

    pub(super) fn dns_reload_snapshot(&self) -> Result<ResidentDnsReloadSnapshot, String> {
        self.with_runtime(ResidentProductionRuntime::dns_reload_snapshot)
            .unwrap_or_else(|| Ok(ResidentDnsReloadSnapshot::default()))
    }

    pub(super) fn manual_probe_handle(&self) -> Option<ResidentManualProbeHandle> {
        self.with_runtime(ResidentProductionRuntime::manual_probe_handle)
            .flatten()
    }

    pub(super) fn prune_event_log(&self) -> io::Result<()> {
        self.with_runtime(ResidentProductionRuntime::prune_event_log)
            .unwrap_or(Ok(()))
    }

    pub(super) fn clear_event_log(&self) -> io::Result<()> {
        self.with_runtime(ResidentProductionRuntime::clear_event_log)
            .unwrap_or(Ok(()))
    }

    pub(super) fn cleanup(&self) -> Option<Value> {
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()?;
        runtime.cleanup()
    }
}

impl ProductRuntimeInstance {
    fn resident(runtime: ResidentProductionRuntime) -> Self {
        Self::Resident(Arc::new(ResidentProductRuntimeSlot::new(runtime)))
    }
}

#[derive(Debug)]
pub(super) struct FakeProductRuntime {
    pub(super) started_at: String,
    pub(super) tproxy_port: u16,
}

pub(super) enum ProductRuntimeProbeHandle {
    Resident {
        handle: Box<ResidentManualProbeHandle>,
        config_content: Option<Arc<str>>,
    },
    Fake,
}

impl ProductRuntimeProbeHandle {
    pub(super) fn probe_node_latencies_streaming_without_group_update<F, C>(
        &self,
        control_runtime: &ProductControlRuntime,
        links: &[String],
        mut should_cancel: C,
        mut on_snapshots: F,
    ) -> bool
    where
        F: FnMut(&[Value]),
        C: FnMut() -> bool,
    {
        match self {
            Self::Resident {
                handle,
                config_content,
            } => {
                if let Some(config_content) = config_content.as_deref() {
                    match run_latency_probe_helper_streaming(
                        LatencyProbeHelperInput::active_runtime(config_content),
                        handle.reload_generation(),
                        handle.probe_concurrency(),
                        handle.probe_timeout(),
                        links,
                        &mut should_cancel,
                        |snapshot| on_snapshots(std::slice::from_ref(snapshot)),
                    ) {
                        Ok(LatencyProbeHelperStreamOutcome::Completed) => false,
                        Ok(LatencyProbeHelperStreamOutcome::Cancelled) => true,
                        Err(err) => {
                            let failures = latency_probe_failure_snapshots_for_unseen_links(
                                links,
                                handle.reload_generation(),
                                "manual latency probe helper failed",
                                &err.message,
                                &err.seen_links,
                            );
                            if !failures.is_empty() {
                                on_snapshots(&failures);
                            }
                            false
                        }
                    }
                } else {
                    if should_cancel() {
                        return true;
                    }
                    let snapshots = handle.probe_node_latencies_without_group_update(links);
                    if should_cancel() {
                        return true;
                    }
                    on_snapshots(&snapshots);
                    false
                }
            }
            Self::Fake => {
                if should_cancel() {
                    return true;
                }
                let snapshots = fake_runtime_probe_node_latencies(control_runtime, links);
                if should_cancel() {
                    return true;
                }
                on_snapshots(&snapshots);
                false
            }
        }
    }

    pub(super) fn apply_latency_probe_snapshots_to_groups(&self, snapshots: &[Value]) {
        if let Self::Resident { handle, .. } = self {
            handle.apply_latency_probe_snapshots_to_groups(snapshots);
        }
    }

    pub(super) fn probe_generation(&self) -> Option<u64> {
        match self {
            Self::Resident { handle, .. } => Some(handle.reload_generation()),
            Self::Fake => None,
        }
    }

    pub(super) fn probe_batch_size(&self, unique_link_count: usize) -> usize {
        match self {
            Self::Resident {
                handle,
                config_content: Some(_),
            } => latency_probe_helper_parent_chunk_size(
                handle.probe_concurrency(),
                unique_link_count,
            ),
            Self::Resident { handle, .. } => handle.probe_concurrency(),
            Self::Fake => 8,
        }
    }
}

pub(super) const PRODUCT_RUNTIME_FAKE_START_ENV: &str = "PRODUCT_RUNTIME_FAKE_START";
pub(super) const PRODUCT_RUNTIME_FAKE_START_LEGACY_ENV: &str = "DAED_PRODUCT_RUNTIME_FAKE_START";
const PRODUCT_RUNTIME_CLEANUP_INTERLOCK_WAIT: Duration = Duration::from_secs(5);
const PRODUCT_RUNTIME_INTERFACE_RECOVERY_POLL: Duration = Duration::from_millis(250);
const PRODUCT_RUNTIME_STARTUP_RECOVERY_POLL: Duration = Duration::from_secs(2);
const PRODUCT_RUNTIME_INTERFACE_RECOVERY_RETRY: Duration = Duration::from_secs(30);
const PRODUCT_RUNTIME_INTERFACE_RECOVERY_SOURCE: &str = "interface-monitor";

impl ProductRuntimeManager {
    pub(super) fn has_transition_identity(&self, identity: RuntimeTransitionIdentity) -> bool {
        self.inner()
            .lock()
            .is_ok_and(|state| state.transition_identity == Some(identity))
    }

    pub(super) fn initial_reload_transition(
        &self,
        prepared: &PreparedProductRuntime,
    ) -> Result<
        (
            RuntimeTransitionClass,
            Option<ResidentActiveGenerationSnapshot>,
        ),
        String,
    > {
        let (transition, source) = {
            let state = self
                .inner()
                .lock()
                .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
            let transition = prepared.transition_from(&state);
            let source = match &state.runtime {
                Some(ProductRuntimeInstance::Resident(runtime))
                    if transition == RuntimeTransitionClass::GenerationSwap
                        && prepared.can_reuse_transport() =>
                {
                    Some(Arc::clone(runtime))
                }
                _ => None,
            };
            (transition, source)
        };
        // Snapshot the selected slot after releasing the manager lock.
        Ok((
            transition,
            source.and_then(|runtime| runtime.active_generation_snapshot()),
        ))
    }

    pub(super) fn transition_for_reload(
        &self,
        prepared: &PreparedProductRuntime,
    ) -> Result<RuntimeTransitionClass, String> {
        self.inner()
            .lock()
            .map(|state| prepared.transition_from(&state))
            .map_err(|_| "product runtime manager lock poisoned".to_owned())
    }
    fn reconciler(&self) -> &RuntimeReconciler {
        self.domain.reconciler()
    }

    fn lifecycle(&self) -> &Arc<Mutex<()>> {
        self.domain.lifecycle()
    }

    pub(in crate::daed_product) fn inner(&self) -> &Arc<Mutex<ProductRuntimeState>> {
        self.domain.state()
    }

    pub(super) fn new_for_state(state: PathBuf) -> Self {
        Self::new_with_state(Some(state))
    }

    fn new_with_state(state: Option<PathBuf>) -> Self {
        let coordinator = RuntimeApplyCoordinator::new();
        let domain = ProductRuntimeDomain::with_gate_error(
            coordinator.clone(),
            CoordinatedRuntimeReloadError::Gate,
        );
        let interface_recovery = ProductRuntimeInterfaceRecoverySupervisor::start(
            coordinator.clone(),
            domain.lifecycle().clone(),
            domain.state().clone(),
            state,
        );
        Self {
            domain,
            interface_recovery: Mutex::new(interface_recovery),
            startup_recovery: Mutex::new(ProductRuntimeStartupRecoverySupervisor::default()),
            process_http_config: Mutex::new(None),
            pprof_runtime: Arc::new(ProductPprofRuntime::default()),
            active_system_ca: Mutex::new(None),
            runtime_required_for_readiness: AtomicBool::new(false),
            #[cfg(test)]
            summary_render_barrier: Mutex::new(None),
        }
    }

    pub(super) fn reload_prepared_with_config_content(
        &self,
        prepared: PreparedProductRuntime,
        config_content: Option<&str>,
        source: &str,
        latency_seed: &[Value],
        snapshot: Option<&ProductRuntimeApplySnapshot>,
    ) -> Result<RuntimeStartOutcome, PolicyError> {
        reload_prepared_product_runtime_with_config_content(
            self.domain.lifecycle(),
            self.domain.state(),
            prepared,
            config_content.map(Arc::<str>::from),
            source,
            latency_seed,
            snapshot,
        )
    }

    pub(super) fn reload_diagnostics(&self, candidate: &PreparedProductRuntime) -> Value {
        self.inner()
            .lock()
            .map_or(Value::Null, |state| candidate.reload_diagnostics(&state).1)
    }

    pub(super) fn reconciliation_required(&self) -> bool {
        self.inner()
            .lock()
            .map_or(true, |state| state.apply.reconciliation_required())
    }

    pub(super) fn policy_snapshot(&self) -> Option<((u64, u32), (usize, usize))> {
        let runtime = {
            let state = self.inner().try_lock().ok()?;
            if state.apply.reconciliation_required() {
                return None;
            }
            let ProductRuntimeInstance::Resident(runtime) = state.runtime.as_ref()? else {
                return None;
            };
            Arc::clone(runtime)
        };
        // Diagnostics must not wait behind a publication or extend its deadline.
        runtime.runtime.try_lock().ok()?.as_ref()?.policy_snapshot()
    }

    pub(super) fn is_running(&self) -> bool {
        self.inner()
            .lock()
            .map(|inner| inner.runtime.is_some())
            .unwrap_or(false)
    }

    pub(super) fn shutdown_recovery_supervisors(&self) -> Result<(), String> {
        self.interface_recovery
            .lock()
            .map_err(|_| "interface recovery supervisor lock poisoned".to_owned())?
            .shutdown();
        self.startup_recovery
            .lock()
            .map_err(|_| "startup recovery supervisor lock poisoned".to_owned())?
            .shutdown();
        Ok(())
    }

    pub(in crate::daed_product) fn begin_reconcile(
        &self,
        intent: RuntimeApplyIntent,
    ) -> RuntimeReconcileRequest {
        self.domain.reconciler().begin(intent)
    }
}

impl Drop for ProductRuntimeManager {
    fn drop(&mut self) {
        if let Ok(supervisor) = self.interface_recovery.get_mut() {
            supervisor.shutdown();
        }
        if let Ok(supervisor) = self.startup_recovery.get_mut() {
            supervisor.shutdown();
        }
    }
}

fn reload_prepared_product_runtime_with_config_content(
    lifecycle: &Arc<Mutex<()>>,
    inner: &Arc<Mutex<ProductRuntimeState>>,
    prepared: PreparedProductRuntime,
    config_content: Option<Arc<str>>,
    source: &str,
    latency_seed: &[Value],
    snapshot: Option<&ProductRuntimeApplySnapshot>,
) -> Result<RuntimeStartOutcome, PolicyError> {
    let _lifecycle = lifecycle
        .lock()
        .map_err(|_| "product runtime lifecycle lock poisoned".to_owned())?;
    let config = Arc::clone(prepared.config());
    let desired_identity = prepared.transition_identity();
    let transition = {
        let state = inner
            .lock()
            .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
        if let Some(snapshot) = snapshot {
            snapshot.transition_for_activation(&state)?
        } else {
            prepared.transition_from(&state)
        }
    };
    match transition {
        RuntimeTransitionClass::NoChange | RuntimeTransitionClass::ProcessRestart => {
            publish_runtime_metadata_transition(
                inner,
                config,
                config_content,
                desired_identity,
                transition,
                source,
            )
            .map_err(Into::into)
        }
        RuntimeTransitionClass::GenerationSwap if !product_runtime_fake_start_enabled() => {
            publish_resident_runtime_generation(
                inner,
                prepared,
                config_content,
                desired_identity,
                source,
                latency_seed,
            )
        }
        RuntimeTransitionClass::GenerationSwap | RuntimeTransitionClass::KernelRebind => {
            replace_prepared_product_runtime_with_config_content(
                inner,
                prepared,
                config_content,
                source,
                latency_seed,
                transition,
            )
            .map_err(Into::into)
        }
    }
}

impl ProductRuntimeManager {
    pub(super) fn summary(&self) -> Value {
        self.render_summary(false)
    }

    pub(super) fn telemetry_summary(&self) -> Value {
        self.render_summary(true)
    }

    fn render_summary(&self, telemetry: bool) -> Value {
        let coordinator = self.reconciler().summary();
        let fake_runtime_enabled = product_runtime_fake_start_enabled();
        #[cfg(test)]
        let render_barrier = self
            .summary_render_barrier
            .lock()
            .ok()
            .and_then(|barrier| barrier.clone());
        let Ok(inner) = self.inner().lock() else {
            return json!({
                "running": false,
                "state": "error",
                "attachBackend": "unavailable",
                "netnsLinkMode": "unavailable",
                "error": "product runtime manager lock poisoned",
            });
        };
        let backend = match inner.runtime.as_ref() {
            Some(ProductRuntimeInstance::Resident(runtime)) => {
                let handle = runtime.read_handle();
                control_api::runtime::RuntimeReadBackend::Resident(Box::new(move || {
                    if telemetry {
                        handle.product_telemetry_summary()
                    } else {
                        handle.product_state_summary()
                    }
                }))
            }
            Some(ProductRuntimeInstance::Fake(fake)) => {
                control_api::runtime::RuntimeReadBackend::Fake {
                    started_at: fake.started_at.clone(),
                    tproxy_port: fake.tproxy_port,
                }
            }
            None => control_api::runtime::RuntimeReadBackend::Stopped {
                fake_runtime_enabled,
            },
        };
        let snapshot =
            control_api::runtime::ProductRuntimeReadSnapshot::capture(&inner, coordinator, backend);
        drop(inner);
        #[cfg(test)]
        if let Some(barrier) = render_barrier {
            barrier.wait();
            barrier.wait();
        }
        if telemetry {
            return snapshot.render_telemetry();
        }
        let mut rendered = snapshot.render();
        if let Value::Object(object) = &mut rendered {
            object.insert("pprof".to_owned(), self.pprof_runtime.status());
        }
        rendered
    }

    pub(super) fn configure_pprof_port(&self, port: u16) -> Result<(), String> {
        self.pprof_runtime.apply_port(port)
    }

    pub(super) fn pprof_port(&self) -> u16 {
        self.pprof_runtime.port()
    }

    pub(super) fn runtime_overview_delta_state(&self) -> RuntimeOverviewDeltaState {
        let Ok(inner) = self.inner().lock() else {
            return RuntimeOverviewDeltaState::default();
        };
        RuntimeOverviewDeltaState {
            reload_count: inner.reload_count,
        }
    }

    pub(super) fn allocator_publication_id(&self) -> u64 {
        self.inner()
            .lock()
            .map(|inner| inner.allocator_publication_id)
            .unwrap_or(u64::MAX)
    }

    pub(super) fn sample_revision(&self) -> io::Result<(u64, u64, u64)> {
        let state = self
            .inner()
            .lock()
            .map_err(|_| io::Error::other("runtime state unavailable"))?;
        Ok((
            state.lifecycle_epoch,
            state.reload_count,
            state.allocator_publication_id,
        ))
    }

    // Drop the manager guard before walking health state or serializing.
    fn selector_reader(&self) -> Option<Arc<ResidentProductionRuntimeReadHandle>> {
        let inner = self.inner().lock().ok()?;
        match inner.runtime.as_ref()? {
            ProductRuntimeInstance::Resident(runtime) => Some(runtime.read_handle()),
            ProductRuntimeInstance::Fake(_) => None,
        }
    }

    pub(super) fn group_selector_snapshot_map(&self) -> BTreeMap<String, Value> {
        self.selector_reader()
            .map(|handle| handle.group_selector_snapshot_map())
            .unwrap_or_default()
    }

    pub(super) fn group_selector_digest(&self) -> serde_json::Result<[u8; 32]> {
        use sha2::Digest;
        Ok(self
            .selector_reader()
            .map(|handle| handle.group_selector_digest())
            .transpose()?
            .flatten()
            .unwrap_or_else(|| sha2::Sha256::digest([]).into()))
    }

    pub(super) fn current_config(&self) -> Option<Arc<Config>> {
        self.inner()
            .lock()
            .ok()
            .and_then(|inner| inner.config.clone())
    }

    pub(super) fn node_latency_probe_handle(&self) -> Option<ProductRuntimeProbeHandle> {
        let Ok(inner) = self.inner().lock() else {
            return None;
        };
        match inner.runtime.as_ref() {
            Some(ProductRuntimeInstance::Resident(runtime)) => {
                runtime
                    .manual_probe_handle()
                    .map(|handle| ProductRuntimeProbeHandle::Resident {
                        handle: Box::new(handle),
                        config_content: inner.config_content.clone(),
                    })
            }
            Some(ProductRuntimeInstance::Fake(_)) => Some(ProductRuntimeProbeHandle::Fake),
            None if product_runtime_fake_start_enabled() => Some(ProductRuntimeProbeHandle::Fake),
            None => None,
        }
    }

    pub(super) fn current_probe_generation(&self) -> Option<u64> {
        let Ok(inner) = self.inner().lock() else {
            return None;
        };
        match inner.runtime.as_ref() {
            Some(ProductRuntimeInstance::Resident(runtime)) => runtime
                .manual_probe_handle()
                .map(|handle| handle.reload_generation()),
            Some(ProductRuntimeInstance::Fake(_)) | None => None,
        }
    }

    pub(super) fn latency_probe_lifecycle_epoch(&self) -> u64 {
        self.inner()
            .lock()
            .map(|inner| inner.lifecycle_epoch)
            .unwrap_or(u64::MAX)
    }

    pub(super) fn active_generation(&self) -> Option<String> {
        self.inner()
            .lock()
            .ok()
            .and_then(|inner| inner.active_generation.clone())
    }

    pub(super) fn prune_resident_event_log(&self) -> io::Result<()> {
        let inner = self
            .inner()
            .lock()
            .map_err(|_| io::Error::other("product runtime manager lock poisoned"))?;
        if let Some(ProductRuntimeInstance::Resident(runtime)) = inner.runtime.as_ref() {
            runtime.prune_event_log()?;
        }
        Ok(())
    }

    pub(super) fn clear_resident_event_log(&self) -> io::Result<()> {
        let inner = self
            .inner()
            .lock()
            .map_err(|_| io::Error::other("product runtime manager lock poisoned"))?;
        if let Some(ProductRuntimeInstance::Resident(runtime)) = inner.runtime.as_ref() {
            runtime.clear_event_log()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/daed_product/runtime_manager/helpers.rs"]
mod test_helpers;
