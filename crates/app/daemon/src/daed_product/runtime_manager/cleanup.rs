use super::{
    AllocatorReclaimReason, Arc, Duration, Instant, Mutex, PRODUCT_RUNTIME_CLEANUP_INTERLOCK_WAIT,
    ProductRuntimeInstance, ProductRuntimeState, RuntimeCleanupState, Value,
    allocator_request_reclaim, json, thread,
};

pub(super) fn cleanup_runtime_instance(runtime: Option<ProductRuntimeInstance>) -> Option<Value> {
    match runtime? {
        ProductRuntimeInstance::Resident(runtime) => runtime.cleanup(),
        ProductRuntimeInstance::Fake(fake) => Some(json!({
            "status": "pass",
            "cleanupRuntime": "fake-resident-runtime-test-only",
            "fakeRuntime": true,
            "startedAt": fake.started_at,
            "tproxyPort": fake.tproxy_port,
        })),
    }
}

pub(super) fn cleanup_runtime_instance_with_reclaim(
    runtime: Option<ProductRuntimeInstance>,
    reason: AllocatorReclaimReason,
) -> Option<Value> {
    let mut cleanup_report = cleanup_runtime_instance(runtime);
    allocator_request_reclaim(reason);
    let reclaim = json!({
        "reason": reason.as_str(),
        "status": "requested",
        "scope": "global",
        "execution": "deferred-coordinator-evaluation",
    });
    match cleanup_report.as_mut() {
        Some(Value::Object(map)) => {
            map.insert("allocatorReclaim".to_owned(), reclaim);
        }
        Some(_) | None => {
            cleanup_report = Some(json!({
                "status": "pass",
                "cleanupRuntime": "background-stop",
                "allocatorReclaim": reclaim,
            }));
        }
    }
    cleanup_report
}

pub(super) fn spawn_background_cleanup(
    inner: Arc<Mutex<ProductRuntimeState>>,
    cleanup_epoch: u64,
    runtime: Option<ProductRuntimeInstance>,
) {
    spawn_background_cleanup_with_reason(
        inner,
        cleanup_epoch,
        runtime,
        AllocatorReclaimReason::StopRuntime,
    );
}

pub(super) fn cleanup_replacement_before_start(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    cleanup_epoch: u64,
    runtime: Option<ProductRuntimeInstance>,
) -> Result<Option<Value>, String> {
    // A physical replacement has no continuity contract: the old runtime must stop and
    // release every userspace owner before the replacement starts. Running this cleanup in
    // the background allowed the new runtime to overlap old Tokio workers, protocol owners,
    // DNS actors, and process-wide caches. Besides raising the peak working set, that made a
    // successful publication observable before the previous generation was actually gone.
    let cleanup_report = cleanup_runtime_instance(runtime);
    let mut state = inner.lock().map_err(|_| {
        "product runtime manager lock poisoned while finishing replacement cleanup".to_owned()
    })?;
    if state.cleanup.epoch != cleanup_epoch {
        return Err(
            "product runtime replacement cleanup was superseded by a newer lifecycle operation"
                .to_owned(),
        );
    }
    state.cleanup.finish(cleanup_report.clone());
    Ok(cleanup_report)
}

fn spawn_background_cleanup_with_reason(
    inner: Arc<Mutex<ProductRuntimeState>>,
    cleanup_epoch: u64,
    runtime: Option<ProductRuntimeInstance>,
    reclaim_reason: AllocatorReclaimReason,
) {
    let _ = thread::spawn(move || {
        let cleanup_report = cleanup_runtime_instance_with_reclaim(runtime, reclaim_reason);
        if let Ok(mut inner) = inner.lock()
            && inner.cleanup.epoch == cleanup_epoch
        {
            inner.cleanup.finish(cleanup_report);
        }
    });
}

pub(super) fn wait_for_cleanup_idle_for_inner(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    timeout: Duration,
) -> bool {
    let started = Instant::now();
    loop {
        let cleanup_running = inner
            .lock()
            .map(|inner| inner.cleanup.running)
            .unwrap_or(false);
        if !cleanup_running {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

pub(super) fn ensure_cleanup_allows_start_for_inner(
    inner: &Arc<Mutex<ProductRuntimeState>>,
) -> Result<(), String> {
    {
        let inner = inner.lock().map_err(|_| {
            "product runtime manager lock poisoned while checking cleanup".to_owned()
        })?;
        if inner.runtime.is_some() {
            return Ok(());
        }
    }
    if !wait_for_cleanup_idle_for_inner(inner, PRODUCT_RUNTIME_CLEANUP_INTERLOCK_WAIT) {
        return Err(cleanup_start_blocker_for_inner(inner).unwrap_or_else(|| {
            "product runtime cleanup is still running; retry after cleanup finishes".to_owned()
        }));
    }
    if let Some(blocker) = cleanup_start_blocker_for_inner(inner) {
        return Err(blocker);
    }
    Ok(())
}

fn cleanup_start_blocker_for_inner(inner: &Arc<Mutex<ProductRuntimeState>>) -> Option<String> {
    let Ok(inner) = inner.lock() else {
        return Some("product runtime manager lock poisoned while checking cleanup".to_owned());
    };
    if inner.runtime.is_some() {
        return None;
    }
    cleanup_start_blocker(&inner.cleanup)
}

fn cleanup_start_blocker(cleanup: &RuntimeCleanupState) -> Option<String> {
    if cleanup.running {
        return Some(format!(
            "product runtime cleanup is still running: epoch={}, mode={}",
            cleanup.epoch,
            cleanup.mode.as_deref().unwrap_or("unknown")
        ));
    }
    cleanup.last_start_blocker.as_ref().map(|err| {
        format!(
            "previous product runtime cleanup failed: epoch={}, mode={}, error={err}",
            cleanup.epoch,
            cleanup.mode.as_deref().unwrap_or("unknown")
        )
    })
}
