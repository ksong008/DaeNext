use super::*;

mod activate;
mod commit;
mod journal;
mod reconcile;
mod rollback;

pub(super) use control_api::runtime::{
    PreparedRuntimeGeneration, RuntimeApplyCheckpoint, prepare_runtime_generation, sync_directory,
};

use self::activate::activate_runtime_generation;
use self::commit::commit_runtime_generation;
use self::reconcile::{record_apply_failure, record_apply_success};
use self::rollback::{RuntimeRollbackPaths, rollback_runtime_generation};

pub(in crate::daed_product) fn apply_runtime_generation(
    runtime: &ProductRuntimeManager,
    state: &Path,
    config_dir: Option<&Path>,
    source: &str,
    prepared: PreparedRuntimeReload,
    latency_seed: &[Value],
    checkpoints: &mut dyn FaultCheckpoints<RuntimeApplyCheckpoint>,
) -> Result<(Value, Value), dataplane::facade::PolicyError> {
    let _log_policy_change = LOG_POLICY_CHANGE
        .lock()
        .map_err(|_| "log policy unavailable".to_string())?;
    let runtime_log_level = runtime_log_level_for_config(&prepared.config);
    let process_transition = prepared.process_transition;
    let preflight_evidence = prepared.preflight_evidence;
    let reload_timings = json!({
        "snapshotNs": prepared.plan.timings.snapshot_ns,
        "dependencyResolutionNs": prepared.plan.timings.dependency_resolution_ns,
        "renderNs": prepared.plan.timings.render_ns,
        "compileNs": prepared.compile_elapsed_ns,
        "preflightNs": prepared.preflight_elapsed_ns,
    });
    let generation = runtime.begin_apply_generation();
    runtime.record_apply_identity(&generation, "before");
    let mut candidate = match prepare_runtime_generation(
        state,
        config_dir,
        &prepared.plan,
        &generation,
        checkpoints,
    ) {
        Ok(candidate) => candidate,
        Err(err) => {
            record_apply_failure(runtime, &generation, "prepare", &err, "not-required", false);
            return Err(err.into());
        }
    };
    let snapshot = match runtime.snapshot_for_apply(&prepared.runtime_candidate) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            record_apply_failure(
                runtime,
                &generation,
                "snapshot",
                &err,
                "not-required",
                false,
            );
            return Err(err.into());
        }
    };
    let mut runtime_report = match activate_runtime_generation(
        runtime,
        prepared.runtime_candidate,
        &snapshot,
        &prepared.plan.content,
        source,
        latency_seed,
        checkpoints,
    ) {
        Ok(report) => report,
        Err(err) => {
            let recovery = runtime.reconcile_failed_activation(state, &snapshot);
            let error = match &recovery {
                Ok(()) => err,
                Err(recovery_error) => err.reconciliation(recovery_error),
            };
            record_apply_failure(
                runtime,
                &generation,
                "activate",
                &error.message,
                if recovery.is_ok() {
                    "runtime-manager-restored-or-unchanged"
                } else {
                    "failed"
                },
                recovery.is_err(),
            );
            return Err(error);
        }
    };
    runtime.record_apply_identity(&generation, "activated");
    if let Value::Object(report) = &mut runtime_report {
        report.insert("reloadDecision".into(), snapshot.decision.clone());
        report.insert("candidatePreflight".to_owned(), preflight_evidence);
        report.insert("reloadTimings".to_owned(), reload_timings);
    }
    candidate.set_probe_generation(runtime.current_probe_generation());
    runtime.set_apply_generation_phase(&generation, "commit");
    let commit_result = checkpoints
        .checkpoint(RuntimeApplyCheckpoint::CommitPostStart)
        .map_err(|err| format!("post-start runtime commit checkpoint: {err}"))
        .and_then(|()| {
            commit_runtime_generation(
                state,
                config_dir,
                &prepared.plan,
                &runtime_log_level,
                process_transition.as_ref(),
                &mut candidate,
                checkpoints,
            )
            .and_then(|report| {
                checkpoints
                    .checkpoint(RuntimeApplyCheckpoint::PublishLogPolicy)
                    .map_err(|err| format!("publish runtime log policy checkpoint: {err}"))?;
                if let Some(config_dir) = config_dir {
                    refresh_log_policy_and_apply_log_limits(config_dir, state, Some(runtime))
                        .map_err(|err| format!("publish runtime log policy: {err}"))?;
                }
                Ok(report)
            })
        });
    match commit_result {
        Ok(materialized_report) => {
            drop(snapshot);
            candidate.discard_rollback_state();
            runtime.publish_process_transition(process_transition);
            runtime.commit_runtime_generation_publication();
            record_apply_success(runtime, &generation);
            Ok((runtime_report, materialized_report))
        }
        Err(commit_err) => {
            let rollback = rollback_runtime_generation(
                runtime,
                RuntimeRollbackPaths { state, config_dir },
                &snapshot,
                &mut candidate,
                latency_seed,
                prepared.plan.geodata_input_version,
                checkpoints,
            );
            match rollback {
                Ok(()) => {
                    record_apply_failure(
                        runtime,
                        &generation,
                        "rolled-back",
                        &commit_err,
                        "restored",
                        false,
                    );
                    Err(
                        format!("{commit_err}; rollback restored previous runtime generation")
                            .into(),
                    )
                }
                Err(rollback_err) => {
                    let message = format!(
                        "{commit_err}; rollback failed and runtime reconciliation is required: {rollback_err}"
                    );
                    record_apply_failure(
                        runtime,
                        &generation,
                        "reconcile",
                        &message,
                        "failed",
                        true,
                    );
                    Err(dataplane::facade::PolicyError::new(
                        dataplane::facade::PolicyErrorKind::Reconciliation,
                        message,
                    ))
                }
            }
        }
    }
}
