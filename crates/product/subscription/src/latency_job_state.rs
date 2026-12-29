mod events;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use serde_json::{Value, json};
use service_base::product_now_text;

#[derive(Debug, Default)]
pub struct LatencyJobManager {
    pub(crate) admission: Mutex<()>,
    current: Mutex<Option<LatencyJobRecord>>,
}

#[derive(Clone, Debug)]
pub struct LatencyJobCancellation {
    job_id: u64,
    requested: Arc<AtomicBool>,
    forced: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
pub struct LatencyJobRecord {
    id: u64,
    status: &'static str,
    total: usize,
    completed: usize,
    succeeded: usize,
    failed: usize,
    queued_at: String,
    started_at: Option<String>,
    finished_at: Option<String>,
    message: Option<String>,
    caller: i64,
    key: String,
    saved: usize,
    feed: events::Feed,
    revision: u64,
    cancellation: LatencyJobCancellation,
}

#[derive(Debug, Eq, PartialEq)]
pub enum LatencyJobCancelError {
    NoCurrentJob,
    JobIdMismatch { expected: u64, current: u64 },
    ManagerUnavailable,
}

impl fmt::Display for LatencyJobCancelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCurrentJob => formatter.write_str("no manual latency probe job exists"),
            Self::JobIdMismatch { expected, current } => write!(
                formatter,
                "manual latency probe job {expected} does not match current job {current}"
            ),
            Self::ManagerUnavailable => formatter.write_str("latency job manager lock poisoned"),
        }
    }
}

impl std::error::Error for LatencyJobCancelError {}

impl LatencyJobCancellation {
    pub fn new(job_id: u64) -> Self {
        Self {
            job_id,
            requested: Arc::new(AtomicBool::new(false)),
            forced: Arc::default(),
            aborted: Arc::default(),
        }
    }

    pub fn job_id(&self) -> u64 {
        self.job_id
    }

    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    // A failed writer or stale generation must stop a long-lived helper
    // without changing the job's terminal reason to user cancellation.
    pub fn abort_execution(&self) {
        self.aborted.store(true, Ordering::Release);
    }
    pub fn should_stop(&self) -> bool {
        self.is_requested() || self.aborted.load(Ordering::Acquire)
    }
    pub fn mark_forced(&self) {
        self.forced.store(true, Ordering::Release);
    }
    fn request(&self) {
        self.requested.store(true, Ordering::Release);
    }
}

impl LatencyJobManager {
    pub(crate) fn install(&self, job: LatencyJobRecord) -> io::Result<()> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("job manager poisoned"))?;
        if current
            .as_ref()
            .is_some_and(LatencyJobRecord::blocks_new_job)
        {
            return Err(io::Error::other("job busy"));
        }
        *current = Some(job);
        Ok(())
    }
    pub(crate) fn matching(
        &self,
        caller: i64,
        key: Option<&str>,
        id: Option<u64>,
    ) -> io::Result<Option<Value>> {
        Ok(self
            .current
            .lock()
            .map_err(|_| io::Error::other("job manager poisoned"))?
            .as_ref()
            .filter(|j| {
                key.is_none_or(|k| j.caller == caller && j.key == k)
                    && id.is_none_or(|id| id == j.id)
            })
            .map(LatencyJobRecord::to_value))
    }
    pub(crate) fn busy(&self) -> io::Result<Option<Value>> {
        Ok(self
            .current
            .lock()
            .map_err(|_| io::Error::other("job manager poisoned"))?
            .as_ref()
            .filter(|j| j.blocks_new_job())
            .map(LatencyJobRecord::to_value))
    }
    pub fn current_value(&self) -> Value {
        let (current, poisoned) = match self.current.lock() {
            Ok(current) => (current, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        let mut value = current
            .as_ref()
            .map_or(Value::Null, LatencyJobRecord::to_value);
        if poisoned {
            if value.is_null() {
                value = json!({});
            }
            value["lockPoisoned"] = json!(true);
        }
        value
    }

    pub fn request_cancel(
        &self,
        expected_job_id: u64,
    ) -> Result<LatencyJobRecord, LatencyJobCancelError> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(job) = current.as_mut() else {
            return Err(LatencyJobCancelError::NoCurrentJob);
        };
        if job.id != expected_job_id {
            return Err(LatencyJobCancelError::JobIdMismatch {
                expected: expected_job_id,
                current: job.id,
            });
        }
        if matches!(job.status, "queued" | "running") {
            job.revision += 1;
            job.cancellation.request();
            job.status = "cancelling";
            job.message = Some("manual latency probe cancellation requested".to_owned());
            job.publish(true);
        }
        Ok(job.clone())
    }

    pub fn mark_running(&self, id: u64) {
        self.update_job(id, |job| {
            if job.status != "queued" || job.cancellation.is_requested() {
                return;
            }
            job.status = "running";
            job.started_at = Some(product_now_text());
            job.message = Some("manual latency probe running".to_owned());
            job.publish(true);
        });
    }

    pub fn mark_progress(&self, id: u64, completed: usize, succeeded: usize) {
        self.update_job(id, |job| {
            if !matches!(job.status, "running" | "cancelling") || completed <= job.completed {
                return;
            }
            job.completed = completed.min(job.total);
            job.succeeded = succeeded.min(job.completed);
            job.failed = job.completed - job.succeeded;
            job.feed.dirty = true;
        })
    }
    // The worker calls this once after all children and readers have joined.
    // Publish terminal state only after the SQLite connection has closed.
    pub fn finish(&self, id: u64, state: &Path, error: Option<String>) -> bool {
        let mut terminal = None;
        self.update_job(id, |job| {
            if !matches!(job.status, "queued" | "running" | "cancelling") {
                return;
            }
            let cancelled = job.cancellation.is_requested();
            job.status = "finalizing";
            job.publish(true);
            let mut t = job.clone();
            t.status = if cancelled {
                "cancelled"
            } else if error.is_some() || t.completed != t.total || t.saved != t.completed {
                "failed"
            } else {
                "completed"
            };
            t.message = error.or_else(|| {
                Some(
                    if t.saved < t.completed {
                        "persistence incomplete"
                    } else if t.completed < t.total && !cancelled {
                        "incomplete probe results"
                    } else {
                        t.status
                    }
                    .to_owned(),
                )
            });
            t.finished_at = Some(product_now_text());
            t.revision += 1;
            // Reserve the terminal sequence while the SQLite snapshot is written.
            t.feed.seq += 1;
            terminal = Some(t);
        });
        let Some(mut t) = terminal else { return false };
        if crate::latency_admission::persist_terminal(state, &t).is_err() {
            if t.status != "cancelled" {
                t.status = "failed";
            }
            t.message = Some("job snapshot persistence failed".to_owned());
        }
        let ok = t.status == "completed";
        t.enqueue_frame();
        self.update_job(id, |job| *job = t);
        ok
    }
    fn update_job(&self, id: u64, update: impl FnOnce(&mut LatencyJobRecord)) {
        // Keep the job/token identity for cancellation and terminal accounting.
        // Poison remains sticky so admission cannot launch a second worker.
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(job) = current.as_mut().filter(|job| job.id == id) else {
            return;
        };
        if job.blocks_new_job() {
            job.revision += 1;
            update(job);
        }
    }
}

impl LatencyJobRecord {
    pub(crate) fn queued(id: u64, total: usize, caller: i64, key: String) -> Self {
        Self {
            id,
            total,
            caller,
            key,
            status: "queued",
            completed: 0,
            succeeded: 0,
            failed: 0,
            saved: 0,
            feed: events::Feed::default(),
            revision: 1,
            queued_at: product_now_text(),
            started_at: None,
            finished_at: None,
            message: None,
            cancellation: LatencyJobCancellation::new(id),
        }
    }
    fn blocks_new_job(&self) -> bool {
        matches!(
            self.status,
            "queued" | "running" | "cancelling" | "finalizing"
        )
    }
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn cancellation(&self) -> LatencyJobCancellation {
        self.cancellation.clone()
    }

    pub fn to_value(&self) -> Value {
        let mut v = self.summary();
        v["unfinished_ids"] = json!(self.feed.unfinished);
        v["failed_ids"] = json!(self.feed.failed);
        v
    }
    fn summary(&self) -> Value {
        json!({
                          "id": self.id,"snapshot_seq":self.feed.seq,
               "partial":self.feed.partial,"timeouts":self.feed.timeouts,
                          "status": self.status,
        "result_transactions":self.feed.batch_count,"max_batch_us":self.feed.max_batch_us,
                          "total": self.total,
                          "completed": self.completed,
                          "succeeded": self.succeeded,
                          "failed": self.failed,
                          "queuedAt": self.queued_at,
                          "startedAt": self.started_at,
                          "finishedAt": self.finished_at,
                          "message": self.message,
                          "job_id":self.id.to_string(),"revision":self.revision,"retryWindowSeconds":86400,
                          "unfinished":self.total-self.completed,"saved":self.saved,"persistPending":self.completed.saturating_sub(self.saved),
                          "forced":self.cancellation.forced.load(Ordering::Acquire),
                      })
    }
}

pub fn cancel_node_latency_job_value(
    jobs: &LatencyJobManager,
    expected_job_id: u64,
) -> Result<Value, LatencyJobCancelError> {
    let job = jobs.request_cancel(expected_job_id)?;
    Ok(json!({"job": job.to_value()}))
}

#[cfg(test)]
#[path = "../tests/unit/latency_job_state/poison.rs"]
mod poison_tests;
