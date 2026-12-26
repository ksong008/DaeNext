use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::task::{Wake, Waker};
use std::time::{Duration, Instant};

struct ProductHttpJobQueueState<T> {
    jobs: VecDeque<T>,
    closed: bool,
    worker_epoch: u64,
    maintenance: Option<Instant>,
}

pub struct ProductHttpJobQueue<T> {
    capacity: usize,
    state: Mutex<ProductHttpJobQueueState<T>>,
    not_empty: Condvar,
}

#[derive(Debug)]
pub enum ProductHttpQueueSendError<T> {
    Full(T),
    Closed(T),
}

#[derive(Debug)]
pub enum ProductHttpQueueReceiveError {
    Timeout,
    Closed,
}

impl<T> ProductHttpJobQueue<T> {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            state: Mutex::new(ProductHttpJobQueueState {
                jobs: VecDeque::with_capacity(capacity),
                closed: false,
                worker_epoch: 0,
                maintenance: None,
            }),
            not_empty: Condvar::new(),
        }
    }

    pub fn try_submit(
        &self,
        job: T,
        admitted: impl FnOnce(),
    ) -> Result<(), ProductHttpQueueSendError<T>> {
        let Ok(mut state) = self.state.lock() else {
            return Err(ProductHttpQueueSendError::Closed(job));
        };
        if state.closed {
            return Err(ProductHttpQueueSendError::Closed(job));
        }
        if state.jobs.len() >= self.capacity {
            return Err(ProductHttpQueueSendError::Full(job));
        }
        admitted();
        state.jobs.push_back(job);
        self.not_empty.notify_one();
        Ok(())
    }

    pub fn receive_timeout(&self, timeout: Duration) -> Result<T, ProductHttpQueueReceiveError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        self.receive(None, Some(deadline))
    }

    /// A shared deadline is claimed by one idle worker. A worker-specific
    /// deadline (e.g. retrying its own cache flush) stays local to the caller.
    pub fn receive_until(
        &self,
        observed: &mut u64,
        retry: Option<Instant>,
    ) -> Result<T, ProductHttpQueueReceiveError> {
        self.receive(Some(observed), retry)
    }

    fn receive(
        &self,
        mut observed: Option<&mut u64>,
        retry: Option<Instant>,
    ) -> Result<T, ProductHttpQueueReceiveError> {
        use ProductHttpQueueReceiveError::{Closed, Timeout};
        let mut state = self.state.lock().map_err(|_| Closed)?;
        loop {
            let mut deadline = retry;
            if let Some(epoch) = observed.as_deref_mut() {
                // Compare while holding the mutex used by the broadcaster.
                // Even a notification between poll and wait cannot be lost.
                if *epoch != state.worker_epoch {
                    *epoch = state.worker_epoch;
                    return Err(Timeout);
                }
                if let Some(at) = state.maintenance {
                    if at <= Instant::now() {
                        state.maintenance = None;
                        return Err(Timeout);
                    }
                    deadline = Some(deadline.map_or(at, |d| d.min(at)));
                }
                if retry.is_some_and(|at| at <= Instant::now()) {
                    return Err(Timeout);
                }
            }
            if let Some(job) = state.jobs.pop_front() {
                // Another waiter may need to take over a timer we just armed.
                if state.maintenance.is_some() && state.jobs.is_empty() {
                    self.not_empty.notify_one();
                }
                return Ok(job);
            }
            if state.closed {
                return Err(Closed);
            }
            state = if let Some(at) = deadline {
                let left = at.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    if observed.is_none() {
                        return Err(Timeout);
                    }
                    continue;
                }
                self.not_empty
                    .wait_timeout(state, left)
                    .map_err(|_| Closed)?
                    .0
            } else {
                self.not_empty.wait(state).map_err(|_| Closed)?
            };
        }
    }

    pub fn schedule_maintenance(&self, at: Instant) {
        if let Ok(mut state) = self.state.lock()
            && !state.closed
            && state.maintenance.is_none_or(|previous| at < previous)
        {
            state.maintenance = Some(at);
            self.not_empty.notify_one();
        }
    }

    pub fn maintenance_waker(self: &Arc<Self>) -> Waker
    where
        T: Send + 'static,
    {
        Waker::from(Arc::new(Maintenance(Arc::downgrade(self))))
    }

    pub fn close(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.closed = true;
        self.not_empty.notify_all();
    }
}

/// Wake every worker for per-thread cache acknowledgements.
impl<T: Send> Wake for ProductHttpJobQueue<T> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Ok(mut state) = self.state.lock()
            && !state.closed
        {
            state.worker_epoch = state.worker_epoch.wrapping_add(1);
            self.not_empty.notify_all();
        }
    }
}

/// In contrast, a change in UI ownership requires only one global sweep.
struct Maintenance<T>(Weak<ProductHttpJobQueue<T>>);

impl<T: Send> Wake for Maintenance<T> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(queue) = self.0.upgrade() {
            queue.schedule_maintenance(Instant::now());
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/job_queue.rs"]
mod tests;
