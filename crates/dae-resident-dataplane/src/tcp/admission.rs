use super::*;
use dae_resident_core::TcpAdmissionMemoryPressure;
use std::collections::VecDeque;
use tokio::sync::oneshot;

#[derive(Clone, Debug)]
pub(crate) struct ResidentTcpAdmission {
    budget: Arc<Mutex<Budget>>,
    metrics: Arc<ResidentDataplaneMetrics>,
}

#[derive(Debug)]
struct Budget {
    used: usize,
    limit: usize,
    configured_limit: usize,
    automatic: bool,
    automatic_ceiling: Option<usize>,
    memory_paused: bool,
    closed: bool,
    next_waiter: u64,
    waiters: VecDeque<(u64, oneshot::Sender<ResidentTcpPermit>)>,
}

impl Budget {
    // Pause only stops new grants. Held permits keep their original lifetime.
    fn policy_limit(&self) -> usize {
        if self.memory_paused {
            0
        } else if self.automatic {
            self.configured_limit
                .min(self.automatic_ceiling.unwrap_or(usize::MAX))
        } else {
            self.configured_limit
        }
    }

    fn automatic_limit(
        &self,
        sample_complete: bool,
        pressure: TcpAdmissionMemoryPressure,
    ) -> usize {
        let ceiling = self.automatic_ceiling;
        let floor = self.configured_limit;
        let step = (self.limit / 4).max(floor / 4).max(1);
        let maximum = if !sample_complete || ceiling.is_none() {
            floor
        } else if pressure == TcpAdmissionMemoryPressure::Hold {
            self.limit
        } else {
            usize::MAX
        };
        let proposed = if self.used >= self.limit {
            self.used.saturating_add(step)
        } else if self.used >= self.limit - self.limit / 4 {
            self.limit.saturating_add(step)
        } else if self.used < self.limit / 2 {
            self.used.saturating_add(step).max(floor)
        } else {
            self.limit
        };
        proposed
            .max(floor)
            .min(maximum)
            .min(ceiling.unwrap_or(usize::MAX))
    }
}

#[derive(Debug)]
pub(crate) struct ResidentTcpPermit {
    budget: Option<Arc<Mutex<Budget>>>,
}

type Grants = Vec<(oneshot::Sender<ResidentTcpPermit>, ResidentTcpPermit)>;

pub(crate) struct ResidentTcpAdmissionGuard {
    _permit: ResidentTcpPermit,
    metrics: Arc<ResidentDataplaneMetrics>,
}

struct Waiter {
    id: u64,
    budget: Arc<Mutex<Budget>>,
}

fn grant(budget: &Arc<Mutex<Budget>>, state: &mut Budget) -> Grants {
    let mut grants = Vec::new();
    while !state.closed && state.used < state.limit {
        let Some((_, sender)) = state.waiters.pop_front() else {
            break;
        };
        if sender.is_closed() {
            continue;
        }
        state.used += 1;
        grants.push((
            sender,
            ResidentTcpPermit {
                budget: Some(Arc::clone(budget)),
            },
        ));
    }
    grants
}

fn notify_grants(budget: &Arc<Mutex<Budget>>, mut grants: Grants) {
    // A receiver may disappear between grant and notification. Return all such
    // reservations in batches, outside the lock and without recursive Drop.
    loop {
        let mut cancelled = 0;
        for (sender, permit) in grants {
            if let Err(mut permit) = sender.send(permit) {
                permit.budget.take();
                cancelled += 1;
            }
        }
        if cancelled == 0 {
            break;
        }
        let mut state = budget.lock().unwrap_or_else(|error| error.into_inner());
        state.used -= cancelled;
        grants = grant(budget, &mut state);
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let grants = {
            let mut state = self
                .budget
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.waiters.retain(|(id, _)| *id != self.id);
            grant(&self.budget, &mut state)
        };
        notify_grants(&self.budget, grants);
    }
}

impl Drop for ResidentTcpPermit {
    fn drop(&mut self) {
        let Some(budget) = self.budget.take() else {
            return;
        };
        let grants = {
            let mut state = budget.lock().unwrap_or_else(|error| error.into_inner());
            state.used -= 1;
            grant(&budget, &mut state)
        };
        notify_grants(&budget, grants);
    }
}

impl ResidentTcpAdmission {
    pub(crate) fn new(limit: usize, metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        Self {
            budget: Arc::new(Mutex::new(Budget {
                used: 0,
                limit: limit.max(1),
                configured_limit: limit.max(1),
                automatic: false,
                automatic_ceiling: None,
                memory_paused: false,
                closed: false,
                next_waiter: 0,
                waiters: VecDeque::new(),
            })),
            metrics,
        }
    }

    pub(crate) async fn acquire(&self) -> Result<ResidentTcpPermit, String> {
        let (receiver, waiter) = {
            let mut state = self
                .budget
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.closed {
                return Err("resident TCP admission is closed".to_owned());
            }
            if state.used < state.limit && state.waiters.is_empty() {
                state.used += 1;
                return Ok(ResidentTcpPermit {
                    budget: Some(Arc::clone(&self.budget)),
                });
            }
            if state.waiters.len() >= state.configured_limit {
                return Err("resident TCP admission waiter limit reached".to_owned());
            }
            self.metrics.tcp_admission_waited();
            let (sender, receiver) = oneshot::channel();
            state.next_waiter = state.next_waiter.wrapping_add(1);
            let id = state.next_waiter;
            state.waiters.push_back((id, sender));
            (
                receiver,
                Waiter {
                    id,
                    budget: Arc::clone(&self.budget),
                },
            )
        };
        let result = receiver
            .await
            .map_err(|_| "resident TCP admission is closed".to_owned());
        drop(waiter);
        result
    }

    pub(crate) fn set_policy(&self, limit: usize, automatic: bool) {
        let grants = {
            let mut state = self
                .budget
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let limit = limit.max(1);
            if state.configured_limit == limit && state.automatic == automatic {
                return;
            }
            state.configured_limit = limit;
            state.automatic = automatic;
            state.limit = state.policy_limit();
            grant(&self.budget, &mut state)
        };
        notify_grants(&self.budget, grants);
    }

    pub(crate) fn refresh_limit(
        &self,
        ceiling: Option<usize>,
        sample_complete: bool,
        pressure: TcpAdmissionMemoryPressure,
    ) {
        let grants = {
            let mut state = self
                .budget
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match pressure {
                TcpAdmissionMemoryPressure::Clear => state.memory_paused = false,
                TcpAdmissionMemoryPressure::Hold => {}
                TcpAdmissionMemoryPressure::Pause => state.memory_paused = true,
            }
            state.automatic_ceiling = ceiling;
            if state.closed {
                return;
            }
            state.limit = if state.memory_paused || !state.automatic {
                state.policy_limit()
            } else {
                state.automatic_limit(sample_complete, pressure)
            };
            grant(&self.budget, &mut state)
        };
        notify_grants(&self.budget, grants);
    }

    pub(crate) fn demand(&self) -> (usize, bool) {
        let state = self
            .budget
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (state.used, state.automatic && !state.waiters.is_empty())
    }

    pub(crate) fn close(&self) {
        let waiters = {
            let mut state = self
                .budget
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            std::mem::take(&mut state.waiters)
        };
        drop(waiters);
    }

    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let state = self
            .budget
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json!({ "used": state.used, "limit": state.limit, "configuredLimit": state.configured_limit, "sampledCeiling": state.automatic_ceiling, "mode": if state.automatic { "automatic" } else { "fixed" }, "memoryPressure": state.memory_paused, "waiters": state.waiters.len(), "closed": state.closed, "scope": "physical-runtime-client-sockets" })
    }

    pub(crate) fn owns(&self, permit: &ResidentTcpPermit) -> bool {
        permit
            .budget
            .as_ref()
            .is_some_and(|budget| Arc::ptr_eq(&self.budget, budget))
    }

    pub(crate) fn admitted(&self, permit: ResidentTcpPermit) -> ResidentTcpAdmissionGuard {
        self.metrics.tcp_admitted();
        ResidentTcpAdmissionGuard {
            _permit: permit,
            metrics: Arc::clone(&self.metrics),
        }
    }
}

impl Drop for ResidentTcpAdmissionGuard {
    fn drop(&mut self) {
        self.metrics.tcp_admission_released();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/tcp/admission.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/tcp/automatic_admission.rs"]
mod dynamic_tests;
