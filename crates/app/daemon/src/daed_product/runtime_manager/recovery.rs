use super::{
    Arc, Instant, Mutex, PRODUCT_RUNTIME_INTERFACE_RECOVERY_POLL,
    PRODUCT_RUNTIME_INTERFACE_RECOVERY_RETRY, PRODUCT_RUNTIME_INTERFACE_RECOVERY_SOURCE, Path,
    PathBuf, PreparedProductRuntime, ProductRuntimeInstance, ProductRuntimeState,
    RuntimeApplyCoordinator, RuntimeApplyIntent, RuntimeTransitionClass,
    current_runtime_geodata_input_version, open_state_connection_read_only,
    prepare_product_runtime_candidate, replace_prepared_product_runtime_with_config_content,
    thread,
};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

#[derive(Debug)]
pub(super) struct ProductRuntimeInterfaceRecoverySupervisor {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InterfaceRecoveryIdentity {
    lifecycle_epoch: u64,
    active_generation: Option<String>,
    host_observation_revision: u64,
}

#[derive(Clone, Debug)]
struct FailedInterfaceRecoveryAttempt {
    identity: InterfaceRecoveryIdentity,
    failed_at: Instant,
}

impl ProductRuntimeInterfaceRecoverySupervisor {
    pub(super) fn start(
        coordinator: RuntimeApplyCoordinator,
        lifecycle: Arc<Mutex<()>>,
        inner: Arc<Mutex<ProductRuntimeState>>,
        state: Option<PathBuf>,
    ) -> ProductRuntimeInterfaceRecoverySupervisor {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("product-runtime-interface-recovery".to_owned())
            .spawn(move || {
                let mut last_failure = None::<FailedInterfaceRecoveryAttempt>;
                while !thread_stop.load(AtomicOrdering::Relaxed) {
                    if let Some(request) = resident_interface_recovery_request(&inner)
                        && interface_recovery_retry_ready(
                            last_failure.as_ref(),
                            &request,
                            Instant::now(),
                        )
                    {
                        let result = reload_resident_interface_if_current(
                            &coordinator,
                            &lifecycle,
                            &inner,
                            &request,
                            state.as_deref(),
                        );
                        last_failure = if result.is_ok() {
                            None
                        } else {
                            Some(FailedInterfaceRecoveryAttempt {
                                identity: request.identity(),
                                failed_at: Instant::now(),
                            })
                        };
                    }
                    sleep_interface_recovery_poll(&thread_stop);
                }
            })
            .ok();
        ProductRuntimeInterfaceRecoverySupervisor { stop, handle }
    }

    pub(super) fn shutdown(&mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

pub(in crate::daed_product) struct ResidentInterfaceRecoveryRequest {
    lifecycle_epoch: u64,
    active_generation: Option<String>,
    host_observation_revision: u64,
}

impl ResidentInterfaceRecoveryRequest {
    fn identity(&self) -> InterfaceRecoveryIdentity {
        InterfaceRecoveryIdentity {
            lifecycle_epoch: self.lifecycle_epoch,
            active_generation: self.active_generation.clone(),
            host_observation_revision: self.host_observation_revision,
        }
    }
}

pub(in crate::daed_product) fn resident_interface_recovery_request(
    inner: &Arc<Mutex<ProductRuntimeState>>,
) -> Option<ResidentInterfaceRecoveryRequest> {
    let inner = inner.lock().ok()?;
    if inner.cleanup.running {
        return None;
    }
    let ProductRuntimeInstance::Resident(runtime) = inner.runtime.as_ref()? else {
        return None;
    };
    let host_observation_revision = runtime.resident_interface_recovery_revision()?;
    Some(ResidentInterfaceRecoveryRequest {
        lifecycle_epoch: inner.lifecycle_epoch,
        active_generation: inner.active_generation.clone(),
        host_observation_revision,
    })
}

fn interface_recovery_retry_ready(
    last_failure: Option<&FailedInterfaceRecoveryAttempt>,
    request: &ResidentInterfaceRecoveryRequest,
    now: Instant,
) -> bool {
    let Some(last_failure) = last_failure else {
        return true;
    };
    last_failure.identity.lifecycle_epoch != request.lifecycle_epoch
        || last_failure.identity.active_generation != request.active_generation
        || last_failure.identity.host_observation_revision != request.host_observation_revision
        || now.saturating_duration_since(last_failure.failed_at)
            >= PRODUCT_RUNTIME_INTERFACE_RECOVERY_RETRY
}

fn reload_resident_interface_if_current(
    coordinator: &RuntimeApplyCoordinator,
    lifecycle: &Arc<Mutex<()>>,
    inner: &Arc<Mutex<ProductRuntimeState>>,
    request: &ResidentInterfaceRecoveryRequest,
    state: Option<&Path>,
) -> Result<(), String> {
    let _geodata = control_api::geodata::lock_geodata_snapshot().map_err(|err| err.to_string())?;
    let (config, config_content, transition_identity) = {
        let inner = inner
            .lock()
            .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
        validate_interface_recovery_request(&inner, request)?;
        (
            inner
                .config
                .clone()
                .ok_or_else(|| "interface recovery active config is missing".to_owned())?,
            inner.config_content.clone(),
            inner.transition_identity,
        )
    };
    let mut prepared = prepare_product_runtime_candidate(config)?;
    if let Some(mut identity) = transition_identity {
        if let Some(state) = state {
            let conn = open_state_connection_read_only(state).map_err(|err| err.to_string())?;
            identity.geodata_input_version =
                current_runtime_geodata_input_version(&conn).map_err(|err| err.to_string())?;
        }
        prepared = prepared.with_transition_identity(identity);
    }
    let permit = coordinator.begin_apply(RuntimeApplyIntent::InterfaceRecovery)?;
    permit.set_phase("revalidating-host");
    let result =
        activate_interface_recovery(lifecycle, inner, request, prepared, config_content, state);
    permit.finish(if result.is_ok() {
        "succeeded"
    } else {
        "failed"
    });
    result
}

fn activate_interface_recovery(
    lifecycle: &Mutex<()>,
    inner: &Arc<Mutex<ProductRuntimeState>>,
    request: &ResidentInterfaceRecoveryRequest,
    prepared: PreparedProductRuntime,
    config_content: Option<Arc<str>>,
    state: Option<&Path>,
) -> Result<(), String> {
    let _lifecycle = lifecycle
        .lock()
        .map_err(|_| "product runtime lifecycle lock poisoned".to_owned())?;
    {
        let inner = inner
            .lock()
            .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
        validate_interface_recovery_request(&inner, request)?;
    }
    // Interface recovery is a physical change even when the config is identical.
    replace_prepared_product_runtime_with_config_content(
        inner,
        prepared,
        config_content,
        PRODUCT_RUNTIME_INTERFACE_RECOVERY_SOURCE,
        &[],
        RuntimeTransitionClass::KernelRebind,
    )?;
    let identity = recovered_runtime_identity(inner, request)?;
    if let Some(state) = state {
        super::activation_identity::persist_recovered_runtime_identity(state, &identity)?;
    }
    Ok(())
}

fn validate_interface_recovery_request(
    state: &ProductRuntimeState,
    request: &ResidentInterfaceRecoveryRequest,
) -> Result<(), String> {
    if state.cleanup.running
        || state.lifecycle_epoch != request.lifecycle_epoch
        || state.active_generation != request.active_generation
    {
        return Err("interface recovery intent was superseded by a newer runtime".to_owned());
    }
    let Some(ProductRuntimeInstance::Resident(runtime)) = state.runtime.as_ref() else {
        return Err("interface recovery requires an active resident runtime".to_owned());
    };
    if runtime.resident_interface_recovery_revision() != Some(request.host_observation_revision) {
        return Err("interface recovery host observation was superseded".to_owned());
    }
    Ok(())
}

fn recovered_runtime_identity(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    request: &ResidentInterfaceRecoveryRequest,
) -> Result<super::activation_identity::RuntimeActivationIdentity, String> {
    let inner = inner
        .lock()
        .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
    if inner.active_generation != request.active_generation {
        return Err("interface recovery identity was superseded by a newer runtime".to_owned());
    }
    let product_generation = inner
        .active_generation
        .clone()
        .ok_or_else(|| "interface recovery active product generation is missing".to_owned())?;
    let ProductRuntimeInstance::Resident(runtime) = inner
        .runtime
        .as_ref()
        .ok_or_else(|| "interface recovery runtime is no longer active".to_owned())?
    else {
        return Err("interface recovery requires a resident runtime".to_owned());
    };
    let probe_generation = runtime
        .manual_probe_handle()
        .map(|handle| handle.reload_generation());
    Ok(super::activation_identity::RuntimeActivationIdentity {
        product_generation,
        probe_generation,
    })
}

fn sleep_interface_recovery_poll(stop: &AtomicBool) {
    let deadline = Instant::now() + PRODUCT_RUNTIME_INTERFACE_RECOVERY_POLL;
    while !stop.load(AtomicOrdering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        thread::park_timeout(deadline - now);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/recovery.rs"]
mod tests;
