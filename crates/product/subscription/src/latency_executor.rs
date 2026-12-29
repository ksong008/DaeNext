use std::io;
use std::path::Path;
use std::sync::Arc;

use crate::{LatencyJobCancellation, LatencyJobManager, LatencyProbeNode};

#[derive(Clone, Copy, Debug)]
pub struct LatencyJobRunOutcome {
    pub completed: usize,
    pub succeeded: usize,
    pub cancelled: bool,
}

impl LatencyJobRunOutcome {
    pub fn failed(self) -> usize {
        self.completed.saturating_sub(self.succeeded)
    }
}

pub fn run_latency_job<F, L>(
    job_id: u64,
    cancellation: LatencyJobCancellation,
    jobs: Arc<LatencyJobManager>,
    state: impl AsRef<Path>,
    nodes: Vec<LatencyProbeNode>,
    execute: F,
    on_success: L,
) where
    F: FnOnce(&LatencyJobCancellation, &[LatencyProbeNode]) -> io::Result<LatencyJobRunOutcome>,
    L: FnOnce(),
{
    debug_assert_eq!(cancellation.job_id(), job_id);
    jobs.mark_running(job_id);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        execute(&cancellation, &nodes)
    }));
    let error = match result {
        Ok(Ok(outcome)) => {
            jobs.mark_progress(job_id, outcome.completed, outcome.succeeded);
            None
        }
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("manual latency worker panicked".to_owned()),
    };
    if jobs.finish(job_id, state.as_ref(), error) {
        on_success();
    }
}
