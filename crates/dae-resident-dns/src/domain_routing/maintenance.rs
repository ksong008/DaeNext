use super::*;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const DOMAIN_ROUTING_MAINTENANCE_RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct ResidentDnsDomainRoutingMaintenanceState {
    generation: u64,
    started: bool,
    stopped: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ResidentDnsDomainRoutingMaintenanceSignal {
    shared: Arc<(Mutex<ResidentDnsDomainRoutingMaintenanceState>, Condvar)>,
}

#[derive(Debug)]
pub struct ResidentDnsDomainRoutingMaintenanceHandle {
    signal: ResidentDnsDomainRoutingMaintenanceSignal,
}

impl ResidentDnsDomainRoutingMaintenanceSignal {
    pub(super) fn notify_deadline_changed(&self) {
        let (state, wake) = &*self.shared;
        let mut state = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.generation = state.generation.wrapping_add(1);
        wake.notify_one();
    }

    fn begin(&self) -> Result<(), String> {
        let (state, _) = &*self.shared;
        let mut state = state
            .lock()
            .map_err(|_| "resident DNS domain routing maintenance lock poisoned".to_owned())?;
        if state.started {
            return Err("resident DNS domain routing maintenance already started".to_owned());
        }
        state.started = true;
        Ok(())
    }

    fn generation(&self) -> Option<u64> {
        let (state, _) = &*self.shared;
        let state = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (!state.stopped).then_some(state.generation)
    }

    fn wait_for_change(&self, generation: u64, timeout: Option<Duration>) -> bool {
        let (state, wake) = &*self.shared;
        let state = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.stopped || state.generation != generation {
            return state.stopped;
        }
        let state = match timeout {
            Some(timeout) if timeout.is_zero() => state,
            Some(timeout) => {
                let result = wake.wait_timeout_while(state, timeout, |state| {
                    !state.stopped && state.generation == generation
                });
                match result {
                    Ok((state, _)) => state,
                    Err(poisoned) => poisoned.into_inner().0,
                }
            }
            None => {
                let result = wake.wait_while(state, |state| {
                    !state.stopped && state.generation == generation
                });
                result.unwrap_or_else(|poisoned| poisoned.into_inner())
            }
        };
        state.stopped
    }

    fn stop(&self) {
        let (state, wake) = &*self.shared;
        let mut state = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stopped = true;
        wake.notify_all();
    }
}

impl ResidentDnsDomainRoutingMaintenanceHandle {
    pub fn stop(&self) {
        self.signal.stop();
    }
}

impl Drop for ResidentDnsDomainRoutingMaintenanceHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl ResidentDnsDomainRouting {
    pub fn start_maintenance(
        self: &Arc<Self>,
    ) -> Result<(ResidentDnsDomainRoutingMaintenanceHandle, JoinHandle<()>), String> {
        self.maintenance.begin()?;
        let signal = self.maintenance.clone();
        let domain_routing = Arc::clone(self);
        let handle = thread::spawn(move || run_domain_routing_maintenance(domain_routing, signal));
        Ok((
            ResidentDnsDomainRoutingMaintenanceHandle {
                signal: self.maintenance.clone(),
            },
            handle,
        ))
    }

    fn next_expiry_unix(&self) -> Result<Option<i64>, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "resident DNS domain routing state lock poisoned".to_owned())?;
        Ok(state.cache.next_expiry_unix())
    }

    fn sweep_expired(&self) -> Result<(), String> {
        // This function runs on the maintenance OS thread. FIFO admission is
        // shared with async commits; release it after each bounded batch.
        let _admission = self.dispatch.blocking_lock();
        self.sweep_expired_batch(unix_now())
    }
}

fn run_domain_routing_maintenance(
    domain_routing: Arc<ResidentDnsDomainRouting>,
    signal: ResidentDnsDomainRoutingMaintenanceSignal,
) {
    let mut last_error = None;
    loop {
        let Some(generation) = signal.generation() else {
            return;
        };
        let next_expiry = match domain_routing.next_expiry_unix() {
            Ok(next_expiry) => next_expiry,
            Err(error) => {
                report_maintenance_error(&mut last_error, error);
                if signal.wait_for_change(generation, Some(DOMAIN_ROUTING_MAINTENANCE_RETRY_DELAY))
                {
                    return;
                }
                continue;
            }
        };
        let now_unix = unix_now();
        if next_expiry.is_some_and(|deadline| deadline <= now_unix) {
            if let Err(error) = domain_routing.sweep_expired() {
                report_maintenance_error(&mut last_error, error);
                if signal.wait_for_change(generation, Some(DOMAIN_ROUTING_MAINTENANCE_RETRY_DELAY))
                {
                    return;
                }
            } else {
                last_error = None;
            }
            continue;
        }
        last_error = None;
        let timeout = next_expiry.map(|deadline| {
            Duration::from_secs(
                deadline
                    .saturating_sub(now_unix)
                    .try_into()
                    .unwrap_or(u64::MAX),
            )
        });
        if signal.wait_for_change(generation, timeout) {
            return;
        }
    }
}

fn report_maintenance_error(last_error: &mut Option<String>, error: String) {
    if last_error.as_ref() != Some(&error) {
        eprintln!("resident DNS domain routing maintenance failed: {error}");
        *last_error = Some(error);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/domain_routing/maintenance/tests.rs"]
mod tests;
