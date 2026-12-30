use super::super::*;
use super::*;
#[cfg(test)]
use control_api::subscription::parse_node_link;
#[cfg(test)]
use control_api::subscription::{NODE_LATENCY_DB_WRITE_BATCH_SIZE, write_node_latency_results};

pub(crate) fn enqueue_node_latency_job(
    state: &Path,
    config_dir: &Path,
    control_runtime: Arc<ProductControlRuntime>,
    runtime: Arc<ProductRuntimeManager>,
    jobs: Arc<LatencyJobManager>,
    caller: i64,
    request: control_api::subscription::LatencyRequest,
) -> io::Result<Value> {
    use control_api::subscription::LatencyAdmission;
    ensure_state_schema(state)?;
    let (job, nodes) = match jobs.admit(state, caller, request)? {
        LatencyAdmission::Start(job, nodes) => (*job, nodes),
        LatencyAdmission::Replay(job) => {
            return Ok(json!({"items":[],"admission":"existing","job":job}));
        }
        LatencyAdmission::Conflict(code, job) => {
            return Ok(json!({"error":code,"code":code,"errorCode":code,"job":job}));
        }
    };
    let value = json!({"items":[],"admission":"started","job":job.to_value()});
    {
        let job_id = job.id();
        let cancellation = job.cancellation();
        let context = LatencyJobRuntimeContext {
            state: state.to_path_buf(),
            config_dir: config_dir.to_path_buf(),
            control_runtime,
            runtime,
            jobs: Arc::clone(&jobs),
        };
        let spawn_result = thread::Builder::new()
            .name(format!("daed-latency-job-{job_id}"))
            .spawn(move || {
                run_node_latency_job(job_id, cancellation, context, nodes);
            });
        if let Err(err) = spawn_result {
            jobs.finish(
                job_id,
                state,
                Some(format!("spawn manual latency probe job: {err}")),
            );
            return Err(io::Error::other(format!(
                "spawn manual latency probe job: {err}"
            )));
        }
    }
    Ok(value)
}

struct LatencyJobRuntimeContext {
    state: PathBuf,
    config_dir: PathBuf,
    control_runtime: Arc<ProductControlRuntime>,
    runtime: Arc<ProductRuntimeManager>,
    jobs: Arc<LatencyJobManager>,
}

fn run_node_latency_job(
    job_id: u64,
    cancellation: LatencyJobCancellation,
    context: LatencyJobRuntimeContext,
    nodes: Vec<LatencyProbeNode>,
) {
    let _reclaim_busy = allocator_reclaim_busy(AllocatorReclaimBusyKind::ManualLatency);
    debug_assert_eq!(cancellation.job_id(), job_id);
    let state = context.state.clone();
    let log_state = state.clone();
    let config_dir = context.config_dir.clone();
    let jobs = Arc::clone(&context.jobs);
    control_api::subscription::run_latency_job(
        job_id,
        cancellation,
        jobs,
        state,
        nodes,
        move |cancellation, nodes| {
            run_node_latency_job_inner(job_id, cancellation, &context, nodes)
        },
        move || {
            let _ = operation_log(
                &config_dir,
                &log_state,
                "probe_summary",
                "info",
                "node latency probe updated by Rust daed",
                Default::default(),
            );
        },
    );
    allocator_request_reclaim(AllocatorReclaimReason::ManualLatencyProbe);
}

fn run_node_latency_job_inner(
    job_id: u64,
    cancellation: &LatencyJobCancellation,
    context: &LatencyJobRuntimeContext,
    nodes: &[LatencyProbeNode],
) -> io::Result<LatencyJobRunOutcome> {
    let LatencyJobRuntimeContext {
        state,
        control_runtime,
        runtime,
        jobs,
        ..
    } = context;
    let conn = open_state_connection(state)?;
    let mut outcome = LatencyJobRunOutcome {
        completed: 0,
        succeeded: 0,
        cancelled: false,
    };
    if cancellation.is_requested() {
        outcome.cancelled = true;
        return Ok(outcome);
    }
    let epoch = runtime.latency_probe_lifecycle_epoch();
    let handle = runtime.node_latency_probe_handle();
    let generation = handle.as_ref().and_then(|h| h.probe_generation());
    let config = if handle.is_none() {
        Some(ManualProbeConfigSnapshot::capture(state)?)
    } else {
        None
    };
    if runtime.latency_probe_lifecycle_epoch() != epoch
        || runtime.current_probe_generation() != generation
        || config.as_ref().map(|c| c.is_current(state)).transpose()? == Some(false)
    {
        return Err(io::Error::other(
            "manual latency probe configuration or runtime changed",
        ));
    }
    let current = current_latency_probe_nodes(&conn, nodes)?;
    let links = latency_probe_unique_links(&current);
    if links.is_empty() {
        return Err(io::Error::other("no current latency probe targets"));
    }
    let index = RuntimeNodeLatencyIndex::new(&current);
    let mut confirmed = std::collections::HashSet::new();
    thread::scope(|scope| -> io::Result<()> {
        let (tx, rx) = writer::channel();
        let sink = thread::Builder::new()
            .name("probe-db".into())
            .spawn_scoped(scope, move || {
                let result = writer::drain(rx, conn, jobs, job_id, || {
                    runtime.latency_probe_lifecycle_epoch() == epoch
                        && runtime.current_probe_generation() == generation
                });
                if result.is_err() {
                    cancellation.abort_execution();
                }
                result
            })?;
        let mut receive = |snapshot: &Value| {
            if runtime.latency_probe_lifecycle_epoch() != epoch
                || runtime.current_probe_generation() != generation
            {
                cancellation.abort_execution();
                return;
            }
            let mut rows = index
                .results_for_snapshots(std::slice::from_ref(snapshot))
                .0;
            rows.retain(|row| confirmed.insert(row.node_id));
            if let Some(config) = &config {
                config.apply_persistence_fence(&mut rows);
            }
            for mut row in rows {
                row.job_id = Some(job_id);
                outcome.completed += 1;
                outcome.succeeded += usize::from(row.alive);
                jobs.mark_progress(job_id, outcome.completed, outcome.succeeded);
                if tx.send(row).is_err() {
                    cancellation.abort_execution();
                    return;
                }
            }
        };
        // Exactly one dispatch for the deduplicated job. The bounded writer
        // also flushes on channel close after cancellation or helper failure.
        let exit = match &handle {
            Some(h) => h.probe_node_latencies_streaming_without_group_update(
                control_runtime,
                &links,
                cancellation,
                &mut receive,
            ),
            None => config
                .as_ref()
                .ok_or_else(|| io::Error::other("missing probe configuration"))?
                .probe_streaming(job_id, &links, cancellation, &mut receive)
                .map(|_| ()),
        };
        drop(tx);
        sink.join()
            .map_err(|_| io::Error::other("latency writer panicked"))??;
        exit
    })?;
    if confirmed.len() != current.len() && !cancellation.is_requested() {
        return Err(io::Error::other("incomplete latency probe results"));
    }
    outcome.cancelled = cancellation.is_requested();
    Ok(outcome)
}

#[cfg(test)]
pub(crate) fn current_node_latency_job_value(jobs: &LatencyJobManager) -> Value {
    json!({"job": jobs.current_value()})
}

pub(crate) fn add_node_latency_job_value(value: &mut Value, jobs: &LatencyJobManager) {
    value["job"] = jobs.current_value();
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/latency/jobs/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use self::test_helpers::node_latency_results_for_runtime_snapshots_only;

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/latency/jobs.rs"]
mod tests;
