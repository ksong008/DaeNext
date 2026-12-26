use super::*;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const TRIM_IDLE_DELAY: Duration = Duration::from_secs(30);

const DOMAIN_ROUTING_MAINTENANCE_RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct ResidentDnsDomainRoutingMaintenanceState {
    generation: u64,
    trim_pending: bool,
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
        self.record_change(true);
    }

    pub(super) fn record_change(&self, earlier_deadline: bool) {
        let (state, wake) = &*self.shared;
        let mut state = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.generation = state.generation.wrapping_add(1);
        // Keep the idle generation accurate even when the existing timer
        // already covers this deadline. Re-arm after a completed idle trim.
        if earlier_deadline || !state.trim_pending {
            wake.notify_one();
        }
        state.trim_pending = true;
    }

    fn begin_trim(&self, generation: u64) -> bool {
        let (state, _) = &*self.shared;
        let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
        if state.stopped || state.generation != generation {
            return false;
        }
        state.trim_pending = false;
        true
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

impl ResidentDnsDomainRoutingState {
    pub(super) fn earliest(&self) -> Option<i64> {
        self.cache
            .next_expiry_unix()
            .into_iter()
            .chain(self.temporary.next())
            .min()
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

    pub(super) fn next_expiry_unix(&self) -> Result<Option<i64>, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "resident DNS domain routing state lock poisoned".to_owned())?;
        Ok(state.earliest())
    }

    fn trim_sparse_tables(&self, observed_generation: u64) -> Result<(), String> {
        let _admission = self.dispatch.blocking_lock();
        let _mutation = self.lock_mutation()?;
        // A writer ahead of us in the queue can end the quiet period.
        if !self.maintenance.begin_trim(observed_generation) {
            return Ok(());
        }
        {
            let mut state = self.lock_state()?;
            state.owner.trim_sparse_tables();
            state.cache.trim_sparse_entries();
            state.reserve_on_insert = true;
        }
        self.fence
            .inner
            .with_active(self.generation, |state| {
                let table = &mut state.published;
                if table.capacity() >= 256 && table.len() <= table.capacity() / 4 {
                    table.shrink_to(table.len() * 2);
                }
                Ok::<_, io::Error>(())
            })
            .map_err(|e| e.to_string())?;
        Ok(())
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
    let mut observed_generation = None;
    let mut next_trim = None;
    loop {
        let Some(generation) = signal.generation() else {
            return;
        };
        if observed_generation != Some(generation) {
            observed_generation = Some(generation);
            next_trim = Some(Instant::now() + TRIM_IDLE_DELAY);
        }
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
                next_trim = Some(Instant::now() + TRIM_IDLE_DELAY);
            }
            continue;
        }
        let repair = domain_routing.repair_wait();
        if repair.is_some_and(|delay| delay.is_zero()) {
            if let Err(error) = domain_routing.repair_batch() {
                report_maintenance_error(&mut last_error, error.message);
            }
            continue;
        }
        if repair.is_none() {
            last_error = None;
        }
        // Trim once after a quiet period. With no subsequent changes the
        // worker can sleep until the next expiry, notification or shutdown.
        if next_trim.is_some_and(|deadline| Instant::now() >= deadline) {
            if let Err(error) = domain_routing.trim_sparse_tables(generation) {
                report_maintenance_error(&mut last_error, error);
            }
            next_trim = None;
            continue;
        }
        let timeout = next_expiry.map(|deadline| {
            Duration::from_secs(
                deadline
                    .saturating_sub(now_unix)
                    .try_into()
                    .unwrap_or(u64::MAX),
            )
        });
        let trim_wait =
            next_trim.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if signal.wait_for_change(
            generation,
            timeout.into_iter().chain(trim_wait).chain(repair).min(),
        ) {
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
#[path = "../../tests/unit/domain_routing/maintenance.rs"]
mod tests;
