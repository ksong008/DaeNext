use super::*;
use std::{
    collections::{BTreeSet, VecDeque},
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub(super) struct Feed {
    pub(super) seq: u64,
    pub(super) unfinished: BTreeSet<i64>,
    pub(super) failed: Vec<i64>,
    pub(super) partial: usize,
    pub(super) timeouts: usize,
    pub(super) dirty: bool,
    pending: Vec<Value>,
    frames: VecDeque<Arc<Value>>,
    last: Instant,
    pub(super) batch_count: usize,
    pub(super) max_batch_us: u64,
}
impl Default for Feed {
    fn default() -> Self {
        Self {
            seq: 1,
            unfinished: Default::default(),
            failed: Vec::new(),
            partial: 0,
            timeouts: 0,
            dirty: false,
            pending: Vec::new(),
            frames: VecDeque::new(),
            last: Instant::now(),
            batch_count: 0,
            max_batch_us: 0,
        }
    }
}
impl LatencyJobRecord {
    pub(crate) fn set_members(&mut self, nodes: &[crate::LatencyProbeNode]) {
        self.feed.unfinished = nodes.iter().map(|n| n.id).collect();
    }
    // State transitions flush immediately. Readers can also flush the last quiet batch.
    pub(super) fn publish(&mut self, force: bool) {
        if !force && (!self.feed.dirty || self.feed.last.elapsed() < Duration::from_millis(300)) {
            return;
        }
        self.feed.seq += 1;
        self.enqueue_frame()
    }
    pub(super) fn enqueue_frame(&mut self) {
        let progress = if self.blocks_new_job() {
            self.summary()
        } else {
            self.to_value()
        };
        let mut frame = json!({
            "job_id":self.id.to_string(),
            "event_seq":self.feed.seq,
            "progress":progress,
            "server_now":service_base::unix_now(),
            "ttl_sec":crate::LATENCY_TTL_SEC,
        });
        frame["delta_results"] = Value::Array(std::mem::take(&mut self.feed.pending));
        self.feed.frames.push_back(Arc::new(frame));
        if self.feed.frames.len() > 32 {
            self.feed.frames.pop_front();
        }
        self.feed.dirty = false;
        self.feed.last = Instant::now();
    }
}
impl LatencyJobManager {
    pub fn persist_latency_batch(
        &self,
        id: u64,
        conn: &mut rusqlite::Connection,
        batch: &[crate::NodeLatencyWrite],
    ) -> io::Result<()> {
        let mut committed = Vec::new();
        let started = Instant::now();
        crate::latency_persistence::write_node_latency_results_chunk(
            conn,
            batch,
            Some(&mut committed),
        )?;
        let duration = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let stale = committed.len() != batch.len();
        self.update_job(id, |job| {
            if !matches!(job.status, "running" | "cancelling") {
                return;
            }
            job.feed.batch_count += 1;
            job.feed.max_batch_us = job.feed.max_batch_us.max(duration);
            for result in committed {
                let Some(node) = result["id"].as_i64() else {
                    continue;
                };
                if !job.feed.unfinished.remove(&node) {
                    continue;
                }
                let failed = result["alive"] != true;
                let mut issues = result["familyResults"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["status"] == "failed" || r["status"] == "timeout");
                if failed {
                    job.feed.failed.push(node);
                    if issues.any(|r| r["status"] == "timeout") {
                        job.feed.timeouts += 1;
                    }
                } else if issues.next().is_some() {
                    job.feed.partial += 1;
                }
                job.saved += 1;
                job.feed.pending.push(result);
                job.feed.dirty = true;
            }
            job.publish(false);
        });
        if stale {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "latency target or generation changed",
            ));
        }
        Ok(())
    }
    /// None asks a slow or obsolete subscriber to restart from a snapshot.
    pub fn latency_events(&self, id: u64, after: u64) -> Option<(Vec<Arc<Value>>, bool)> {
        let mut guard = self.current.lock().ok()?;
        let job = guard.as_mut().filter(|j| j.id == id)?;
        job.publish(false);
        if after > job.feed.seq || after < job.feed.seq.saturating_sub(job.feed.frames.len() as u64)
        {
            return None;
        }
        let skip = job.feed.frames.len() - (job.feed.seq - after) as usize;
        Some((
            job.feed.frames.iter().skip(skip).cloned().collect(),
            !job.blocks_new_job(),
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/latency_job_state/events.rs"]
mod tests;
