use super::super::*;
use super::*;

mod process;
mod protocol;
mod stream;

use process::{
    LatencyProbeHelperProcess, spawn_bounded_stderr_reader, spawn_bounded_stdout_reader,
};
use protocol::encode_latency_probe_helper_request;
pub(crate) use protocol::{
    LatencyProbeConfigSource, latency_probe_helper_response_from_request,
    latency_probe_helper_response_lines_from_request,
};

pub(crate) const LATENCY_PROBE_HELPER_MAX_IO_BYTES: usize = 16 * 1024 * 1024;
const LATENCY_PROBE_HELPER_MAX_LINE_BYTES: usize = 1024 * 1024;
const LATENCY_PROBE_HELPER_MAX_STDERR_BYTES: usize = 64 * 1024;
const LATENCY_PROBE_HELPER_MAX_CHANNEL_CAPACITY: usize = 1024;
const LATENCY_PROBE_HELPER_TIMEOUT: Duration = Duration::from_secs(20);
const LATENCY_PROBE_HELPER_TIMEOUT_GRACE: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug)]
pub(crate) struct LatencyProbeHelperInput<'a> {
    pub(crate) content: &'a str,
    pub(crate) source: LatencyProbeConfigSource,
}

impl<'a> LatencyProbeHelperInput<'a> {
    pub(crate) fn active_runtime(content: &'a str) -> Self {
        Self {
            content,
            source: LatencyProbeConfigSource::ActiveRuntime,
        }
    }

    pub(crate) fn selected_state(content: &'a str) -> Self {
        Self {
            content,
            source: LatencyProbeConfigSource::SelectedState,
        }
    }
}

#[derive(Debug)]
pub(crate) struct LatencyProbeHelperStreamError {
    pub(crate) message: String,
}

#[derive(Debug)]
pub(crate) enum LatencyProbeHelperStreamOutcome {
    Completed,
    Cancelled,
}

pub(crate) fn run_latency_probe_helper_streaming<F>(
    config: LatencyProbeHelperInput<'_>,
    reload_generation: u64,
    concurrency: usize,
    tcp_probe_timeout: Duration,
    links: &[String],
    cancel: &LatencyJobCancellation,
    mut on_snapshot: F,
) -> Result<LatencyProbeHelperStreamOutcome, LatencyProbeHelperStreamError>
where
    F: FnMut(&Value),
{
    if cancel.is_requested() {
        return Ok(LatencyProbeHelperStreamOutcome::Cancelled);
    }
    let current_exe = std::env::current_exe().map_err(|err| LatencyProbeHelperStreamError {
        message: format!("resolve latency probe helper executable: {err}"),
    })?;
    let job_id = cancel.job_id();
    let request_json = encode_latency_probe_helper_request(
        job_id,
        config.content,
        config.source,
        reload_generation,
        concurrency,
        links,
    )
    .map_err(|err| LatencyProbeHelperStreamError {
        message: format!("encode latency probe helper request: {err}"),
    })?;
    if request_json.len() > LATENCY_PROBE_HELPER_MAX_IO_BYTES {
        return Err(LatencyProbeHelperStreamError {
            message: format!(
                "latency probe helper request exceeds {} bytes",
                LATENCY_PROBE_HELPER_MAX_IO_BYTES
            ),
        });
    }

    if cancel.is_requested() {
        return Ok(LatencyProbeHelperStreamOutcome::Cancelled);
    }
    let child = Command::new(current_exe)
        .args(["latency-probe-helper", "--stdin-json-lines"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| LatencyProbeHelperStreamError {
            message: format!("spawn latency probe helper: {err}"),
        })?;
    let mut process = LatencyProbeHelperProcess::new(child);
    let mut stdin =
        process
            .child_mut()
            .stdin
            .take()
            .ok_or_else(|| LatencyProbeHelperStreamError {
                message: "helper stdin unavailable".into(),
            })?;
    let stdout =
        process
            .child_mut()
            .stdout
            .take()
            .ok_or_else(|| LatencyProbeHelperStreamError {
                message: "helper stdout unavailable".into(),
            })?;
    let stderr =
        process
            .child_mut()
            .stderr
            .take()
            .ok_or_else(|| LatencyProbeHelperStreamError {
                message: "helper stderr unavailable".into(),
            })?;
    let timeout = latency_probe_helper_timeout(concurrency, links.len(), tcp_probe_timeout);
    let (tx, rx) = mpsc::sync_channel(
        concurrency
            .saturating_mul(2)
            .clamp(1, LATENCY_PROBE_HELPER_MAX_CHANNEL_CAPACITY),
    );
    let error = |message: String| LatencyProbeHelperStreamError { message };
    // The supervisor is the only owner of wait and signal delivery. A blocked
    // stdin write, full result channel or busy SQLite cannot delay escalation.
    let result = thread::scope(|scope| -> Result<(), String> {
        let monitor = scope.spawn(move || process.supervise(cancel, timeout));
        let mut frames = stream::Frames::new(links, job_id, reload_generation);
        let reader = spawn_bounded_stdout_reader(stdout, tx, LATENCY_PROBE_HELPER_MAX_LINE_BYTES);
        let errors = spawn_bounded_stderr_reader(stderr, LATENCY_PROBE_HELPER_MAX_STDERR_BYTES);
        let write = stdin.write_all(&request_json);
        drop(request_json);
        drop(stdin);
        let mut failure = write
            .err()
            .map(|_| "helper request write failed".to_owned());
        if failure.is_some() {
            cancel.abort_execution();
        }
        for line in rx {
            if failure.is_none() {
                failure = line
                    .and_then(|line| frames.consume(&line, &mut on_snapshot))
                    .err();
                if failure.is_some() {
                    cancel.abort_execution();
                }
            }
        }
        let status = monitor.join().map_err(|_| "helper supervision failed")?;
        reader.join().map_err(|_| "helper stdout reader failed")?;
        errors.join().map_err(|_| "helper stderr reader failed")?;
        if let Some(err) = failure {
            return Err(err);
        }
        if !status?.success() {
            return Err("helper exited abnormally".into());
        }
        frames.finish()
    });
    if cancel.is_requested() {
        return Ok(LatencyProbeHelperStreamOutcome::Cancelled);
    }
    result.map_err(error)?;
    Ok(LatencyProbeHelperStreamOutcome::Completed)
}

pub(crate) fn latency_probe_helper_timeout(
    concurrency: usize,
    link_count: usize,
    tcp_probe_timeout: Duration,
) -> Duration {
    let concurrency = concurrency.max(1);
    let link_count = link_count.max(1);
    let batches = link_count.div_ceil(concurrency).max(1);
    let task_budget = tcp_probe_timeout.saturating_mul(batches.try_into().unwrap_or(u32::MAX));
    LATENCY_PROBE_HELPER_TIMEOUT.max(task_budget.saturating_add(LATENCY_PROBE_HELPER_TIMEOUT_GRACE))
}
