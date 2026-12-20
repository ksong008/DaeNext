use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

struct ProductHttpJobQueueState<T> {
    jobs: VecDeque<T>,
    closed: bool,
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
        let Ok(mut state) = self.state.lock() else {
            return Err(ProductHttpQueueReceiveError::Closed);
        };
        loop {
            if let Some(job) = state.jobs.pop_front() {
                return Ok(job);
            }
            if state.closed {
                return Err(ProductHttpQueueReceiveError::Closed);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ProductHttpQueueReceiveError::Timeout);
            }
            let Ok((next, wait)) = self.not_empty.wait_timeout(state, remaining) else {
                return Err(ProductHttpQueueReceiveError::Closed);
            };
            state = next;
            if wait.timed_out() && state.jobs.is_empty() {
                return Err(ProductHttpQueueReceiveError::Timeout);
            }
        }
    }

    pub fn close(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.closed = true;
        self.not_empty.notify_all();
    }
}

#[cfg(test)]
#[path = "../tests/unit/job_queue/tests.rs"]
mod tests;
