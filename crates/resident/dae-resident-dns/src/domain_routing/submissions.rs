//! One short-lived blocking drain per active generation. A burst can
//! hand off directly to the next operation without waking an async worker
//! and resubmitting to the blocking pool for each individual packet.
use super::ResidentDnsDomainRouting;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

type Job = Box<dyn FnOnce(&ResidentDnsDomainRouting) + Send>;

pub(super) struct Queue {
    slots: Arc<Semaphore>,
    jobs: Mutex<Jobs>,
}

#[derive(Default)]
struct Jobs {
    running: bool,
    pending: VecDeque<Job>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("available", &self.slots.available_permits())
            .finish()
    }
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(64)),
            jobs: Mutex::default(),
        }
    }
}

impl Queue {
    pub(super) fn idle(&self) -> bool {
        self.jobs.try_lock().is_ok_and(|jobs| !jobs.running)
    }

    pub(super) async fn reserve(&self) -> Result<OwnedSemaphorePermit, AcquireError> {
        self.slots.clone().acquire_owned().await
    }

    pub(super) fn push(&self, routing: &Arc<ResidentDnsDomainRouting>, job: Job) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        // Keep the bounded ring allocated across bursts. The idle
        // transition and inserting a job share the same short mutex.
        jobs.pending.push_back(job);
        if jobs.running {
            return;
        }
        jobs.running = true;
        drop(jobs);
        let drain = Drain {
            routing: Arc::clone(routing),
            active: true,
        };
        let start = std::time::Instant::now();
        tokio::task::spawn_blocking(move || {
            super::timings::Stage::BlockingQueue.record(start);
            drain.run()
        });
    }
}

struct Drain {
    routing: Arc<ResidentDnsDomainRouting>,
    active: bool,
}

impl Drain {
    fn run(mut self) {
        loop {
            let job = {
                let mut queue = self
                    .routing
                    .submissions
                    .jobs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some(job) = queue.pending.pop_front() else {
                    queue.running = false;
                    self.active = false;
                    return;
                };
                job
            };
            // Rejoin the maintenance FIFO between transactions. Never
            // wait for an upstream, a new job or an async task here.
            let _admission = self.routing.dispatch.blocking_lock();
            job(&self.routing);
        }
    }
}

impl Drop for Drain {
    fn drop(&mut self) {
        if self.active {
            // Runtime teardown or panic. Drop senders and return slots
            // outside the lock so the next producer can start a fresh drain.
            let mut jobs = self
                .routing
                .submissions
                .jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            jobs.running = false;
            let abandoned = std::mem::take(&mut jobs.pending);
            drop(jobs);
            drop(abandoned);
        }
    }
}
