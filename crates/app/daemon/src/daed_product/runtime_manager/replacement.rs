use super::{
    AllocatorReclaimReason, Arc, Mutex, PreparedProductRuntime, ProductRuntimeInstance,
    ProductRuntimeState, ResidentDnsReloadSnapshot, RuntimeStartOutcome, RuntimeTransitionClass,
    Value, allocator_request_reclaim, cleanup_replacement_before_start, cleanup_report_error,
    cleanup_start_blocker_from_report, ensure_cleanup_allows_start_for_inner, json, now_text,
    process_baseline_after_physical_start, record_runtime_publication,
    runtime_health_seed_snapshots, runtime_instance_dns_reload_snapshot,
    runtime_instance_health_states, runtime_started_at_after_success, runtime_traffic_counters,
    same_dns_cache_policy, start_prepared_product_runtime_instance,
    start_product_runtime_instance_with_dns_reload_snapshot,
};
use dataplane::facade::{activate_daed_runtime_profile, daed_configured_runtime_profile};

// The lifecycle lock excludes concurrent starts. Install new limits only
// after cleanup and restore them on any exit before publication.
struct ProfileChange(Option<&'static str>);

impl ProfileChange {
    fn begin(desired: &str) -> Self {
        let previous = daed_configured_runtime_profile().filter(|name| *name != desired);
        if previous.is_some() {
            activate_daed_runtime_profile(desired);
        }
        Self(previous)
    }

    fn commit(mut self) {
        self.0 = None;
    }
}

impl Drop for ProfileChange {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            activate_daed_runtime_profile(previous);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replace_prepared_product_runtime_with_config_content(
    inner: &Arc<Mutex<ProductRuntimeState>>,
    prepared: PreparedProductRuntime,
    config_content: Option<Arc<str>>,
    source: &str,
    latency_seed: &[Value],
    transition: RuntimeTransitionClass,
) -> Result<RuntimeStartOutcome, String> {
    let config = Arc::clone(prepared.config());
    let desired_identity = prepared.transition_identity();
    ensure_cleanup_allows_start_for_inner(inner)?;
    let (
        previous_runtime,
        previous_config,
        previous_config_content,
        previous_transition_identity,
        previous_process_baseline_config,
        previous_runtime_started_at,
        previous_runtime_was_running,
        lifecycle_epoch,
    ) = {
        let mut inner = inner
            .lock()
            .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
        inner.lifecycle_epoch = inner.lifecycle_epoch.wrapping_add(1);
        let previous_runtime = inner.runtime.take();
        let previous_config = inner.config.clone();
        let previous_config_content = inner.config_content.clone();
        let previous_transition_identity = inner.transition_identity;
        let previous_process_baseline_config = inner.process_baseline_config.clone();
        let previous_runtime_started_at = inner.runtime_started_at.clone();
        let previous_runtime_was_running = previous_runtime.is_some();
        if let Some(runtime) = previous_runtime.as_ref()
            && let Some(counters) = runtime_traffic_counters(runtime)
        {
            inner.traffic_carry = inner.traffic_carry.absorb_counters(counters);
        }
        if previous_runtime_was_running {
            let cleanup_epoch = inner.lifecycle_epoch;
            inner.cleanup.begin(cleanup_epoch, "reload-replace");
        }
        (
            previous_runtime,
            previous_config,
            previous_config_content,
            previous_transition_identity,
            previous_process_baseline_config,
            previous_runtime_started_at,
            previous_runtime_was_running,
            inner.lifecycle_epoch,
        )
    };

    let live_latency_seed = previous_runtime
        .as_ref()
        .map(runtime_instance_health_states)
        .unwrap_or_default();
    let previous_dns_reload_snapshot = previous_runtime
        .as_ref()
        .and_then(|runtime| runtime_instance_dns_reload_snapshot(runtime).ok().flatten())
        .filter(|snapshot| !snapshot.is_empty());
    let dns_config_unchanged = previous_config
        .as_ref()
        .is_some_and(|previous| same_dns_cache_policy(previous, &config))
        && previous_transition_identity.map(|identity| identity.geodata_input_version)
            == desired_identity.map(|identity| identity.geodata_input_version);
    let dns_reload_plan = runtime_control::ReloadDnsCachePlan::decide(
        dns_config_unchanged,
        previous_dns_reload_snapshot.is_some(),
        previous_dns_reload_snapshot
            .as_ref()
            .map(ResidentDnsReloadSnapshot::entry_count)
            .unwrap_or(0),
    );
    let dns_reload_snapshot = dns_reload_plan
        .restore_cache
        .then(|| previous_dns_reload_snapshot.clone())
        .flatten();
    let latency_seed =
        runtime_health_seed_snapshots(latency_seed.iter().cloned().chain(live_latency_seed));
    let mut prepared = prepared;
    if let Some(ProductRuntimeInstance::Resident(old)) = previous_runtime.as_ref() {
        prepared.request_topology(old);
    }
    let previous_cleanup_report = if previous_runtime_was_running {
        cleanup_replacement_before_start(inner, lifecycle_epoch, previous_runtime)?
    } else {
        drop(previous_runtime);
        None
    };
    let previous_cleanup_error = cleanup_report_error(previous_cleanup_report.as_ref());
    let previous_cleanup_start_blocker =
        cleanup_start_blocker_from_report(previous_cleanup_report.as_ref());
    let profile_change = ProfileChange::begin(config.global.resident_runtime_profile());
    match start_prepared_product_runtime_instance(
        prepared,
        source,
        &latency_seed,
        dns_reload_snapshot.clone(),
    ) {
        Ok((runtime, mut report)) => {
            if let Value::Object(report) = &mut report {
                report.insert("transition".to_owned(), json!(transition.name()));
                report.insert(
                    "previousRuntimeCleanup".to_owned(),
                    previous_cleanup_report.clone().unwrap_or(Value::Null),
                );
                report.insert(
                    "previousRuntimeCleanupDegraded".to_owned(),
                    json!(previous_cleanup_error.is_some()),
                );
                report.insert(
                    "previousRuntimeCleanupExecution".to_owned(),
                    json!(if previous_runtime_was_running {
                        "synchronous-before-start"
                    } else {
                        "not-applicable"
                    }),
                );
            }
            let mut inner = inner
                .lock()
                .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
            if inner.lifecycle_epoch != lifecycle_epoch {
                drop(inner);
                drop(runtime);
                if previous_runtime_was_running {
                    allocator_request_reclaim(AllocatorReclaimReason::ReloadFailedAfterCleanup);
                }
                return Err(
                    "product runtime reload was superseded by a newer lifecycle operation"
                        .to_owned(),
                );
            }
            let transition_at = now_text();
            inner.runtime = Some(runtime);
            inner.config = Some(config);
            inner.config_content = config_content;
            inner.transition_identity = desired_identity;
            inner.process_baseline_config = Some(process_baseline_after_physical_start(
                previous_process_baseline_config.as_deref(),
                inner
                    .config
                    .as_deref()
                    .expect("committed runtime config is present"),
            ));
            record_runtime_publication(&mut inner);
            if let Value::Object(report) = &mut report {
                report.insert(
                    "allocatorPublicationId".to_owned(),
                    json!(inner.allocator_publication_id),
                );
            }
            inner.last_error = None;
            inner.cleanup.last_start_blocker = None;
            inner.last_transition_at = Some(transition_at.clone());
            inner.runtime_started_at = Some(runtime_started_at_after_success(
                previous_runtime_was_running,
                previous_runtime_started_at,
                transition_at,
            ));
            inner.last_report = Some(Arc::new(report.clone()));
            profile_change.commit();
            Ok(RuntimeStartOutcome { report })
        }
        Err(start_err) => {
            drop(profile_change);
            let restored_transition_identity = previous_transition_identity.map(|mut identity| {
                if let Some(desired) = desired_identity {
                    identity.geodata_input_version = desired.geodata_input_version;
                }
                identity
            });
            let geo_changed = restored_transition_identity != previous_transition_identity;
            let should_restore = inner
                .lock()
                .map(|inner| inner.lifecycle_epoch == lifecycle_epoch)
                .unwrap_or(false);
            let restore_result = if should_restore {
                previous_config.as_ref().map(|previous| {
                    start_product_runtime_instance_with_dns_reload_snapshot(
                        previous,
                        "restore",
                        &latency_seed,
                        if geo_changed {
                            None
                        } else {
                            previous_dns_reload_snapshot.clone()
                        },
                    )
                })
            } else {
                None
            };
            let mut inner = inner
                .lock()
                .map_err(|_| "product runtime manager lock poisoned".to_owned())?;
            if inner.lifecycle_epoch != lifecycle_epoch {
                let restored_runtime = match restore_result {
                    Some(Ok((runtime, _))) => Some(runtime),
                    _ => None,
                };
                drop(inner);
                drop(restored_runtime);
                if previous_runtime_was_running {
                    allocator_request_reclaim(AllocatorReclaimReason::ReloadFailedAfterCleanup);
                }
                return Err(format!(
                    "{start_err}\nrestore skipped because product runtime reload was superseded by a newer lifecycle operation"
                ));
            }
            let restored = restore_result.map(|result| match result {
                    Ok((runtime, report)) => {
                        inner.runtime = Some(runtime);
                        inner.config = previous_config.clone();
                        inner.config_content = previous_config_content.clone();
                        inner.transition_identity = restored_transition_identity;
                        inner.process_baseline_config = previous_process_baseline_config.clone();
                        inner.runtime_started_at = previous_runtime_started_at.clone();
                        inner.last_report = Some(Arc::new(report));
                        true
                    }
                    Err(restore_err) => {
                        inner.runtime = None;
                        inner.config = None;
                        inner.config_content = None;
                        inner.transition_identity = None;
                        inner.process_baseline_config = None;
                        inner.runtime_started_at = None;
                        inner.last_error = Some(format!(
                            "{start_err}\nrestore failed while restoring previous product runtime: {restore_err}"
                        ));
                        false
                    }
                });
            let mut message = match restored {
                Some(true) if geo_changed => {
                    format!(
                        "{start_err}\nrestore: rebuilt previous config against the current Geo assets"
                    )
                }
                Some(true) => {
                    format!("{start_err}\nrestore: restored previous product runtime")
                }
                Some(false) => inner
                    .last_error
                    .clone()
                    .unwrap_or_else(|| start_err.clone()),
                None => start_err,
            };
            if let Some(blocker) = previous_cleanup_start_blocker.as_deref() {
                message.push_str("\nprevious runtime conflict cleanup: ");
                message.push_str(blocker);
            } else if let Some(cleanup_error) = previous_cleanup_error.as_deref() {
                message.push_str("\nprevious runtime retirement degraded: ");
                message.push_str(cleanup_error);
            }
            inner.last_transition_at = Some(now_text());
            if restored != Some(true) {
                inner.runtime_started_at = None;
            }
            inner.last_error = Some(message.clone());
            drop(inner);
            if previous_runtime_was_running {
                allocator_request_reclaim(AllocatorReclaimReason::ReloadFailedAfterCleanup);
            }
            Err(message)
        }
    }
}
