use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use service_base::product_now_text;

const APPLY_GATE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const APPLY_GATE_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeApplyIntent {
    ApiReload,
    LocalControlReload,
    SubscriptionRefresh,
    StartupRestore,
    InterfaceRecovery,
}

impl RuntimeApplyIntent {
    pub fn source(self) -> &'static str {
        match self {
            Self::ApiReload => "api-runtime-reload",
            Self::LocalControlReload => "local-control",
            Self::SubscriptionRefresh => "subscription-refresh",
            Self::StartupRestore => "startup-restore",
            Self::InterfaceRecovery => "interface-monitor",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeApplyCoordinator {
    gate: Arc<Mutex<()>>,
    next_intent: Arc<AtomicU64>,
    stop_epoch: Arc<AtomicU64>,
    stop_pending: Arc<AtomicU64>,
    state: Arc<Mutex<RuntimeApplyCoordinatorState>>,
    gate_wait_timeout: Duration,
}

#[derive(Clone, Debug, Default)]
struct RuntimeApplyCoordinatorState {
    active_intent: Option<u64>,
    active_source: Option<String>,
    phase: String,
    last_completed_intent: Option<u64>,
    last_result: Option<String>,
    coalesced_count: u64,
    superseded_count: u64,
    updated_at: Option<String>,
}

pub struct RuntimeApplyPermit<'a> {
    coordinator: &'a RuntimeApplyCoordinator,
    _gate: MutexGuard<'a, ()>,
    intent_id: u64,
    finished: bool,
}

pub struct RuntimeStopPermit<'a> {
    coordinator: &'a RuntimeApplyCoordinator,
    _gate: MutexGuard<'a, ()>,
    intent_id: u64,
    finished: bool,
    pending_released: bool,
}

impl Default for RuntimeApplyCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeApplyCoordinator {
    pub fn new() -> Self {
        Self {
            gate: Arc::new(Mutex::new(())),
            next_intent: Arc::new(AtomicU64::new(1)),
            stop_epoch: Arc::new(AtomicU64::new(0)),
            stop_pending: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(RuntimeApplyCoordinatorState {
                phase: "idle".to_owned(),
                ..RuntimeApplyCoordinatorState::default()
            })),
            gate_wait_timeout: APPLY_GATE_WAIT_TIMEOUT,
        }
    }

    pub fn begin_apply(
        &self,
        intent: RuntimeApplyIntent,
    ) -> Result<RuntimeApplyPermit<'_>, String> {
        self.begin_apply_until(intent, || None)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn begin_apply_until(
        &self,
        intent: RuntimeApplyIntent,
        interrupted: impl Fn() -> Option<ReloadGateError>,
    ) -> Result<RuntimeApplyPermit<'_>, ReloadGateError> {
        if let Some(reason) = interrupted() {
            return Err(reason);
        }
        let intent_id = self.next_intent.fetch_add(1, Ordering::Relaxed);
        if self.stop_pending.load(Ordering::Acquire) != 0 {
            self.record_superseded();
            return Err(ReloadGateError::Superseded(
                "runtime apply intent was superseded by stop",
            ));
        }
        let accepted_stop_epoch = self.stop_epoch.load(Ordering::Acquire);
        let gate = match self.gate.try_lock() {
            Ok(gate) => gate,
            Err(TryLockError::WouldBlock) => {
                lock_gate_with_timeout(&self.gate, self.gate_wait_timeout, interrupted)?
            }
            Err(TryLockError::Poisoned(_)) => {
                return Err("runtime apply coordinator lock poisoned".to_owned().into());
            }
        };
        if self.stop_epoch.load(Ordering::Acquire) != accepted_stop_epoch
            || self.stop_pending.load(Ordering::Acquire) != 0
        {
            self.record_superseded();
            drop(gate);
            return Err(ReloadGateError::Superseded(
                "runtime apply intent was superseded by stop",
            ));
        }
        if let Ok(mut state) = self.state.lock() {
            state.active_intent = Some(intent_id);
            state.active_source = Some(intent.source().to_owned());
            state.phase = "accepted".to_owned();
            state.updated_at = Some(product_now_text());
        }
        Ok(RuntimeApplyPermit {
            coordinator: self,
            _gate: gate,
            intent_id,
            finished: false,
        })
    }

    pub fn begin_stop(&self) -> Result<RuntimeStopPermit<'_>, String> {
        self.begin_stop_with(|| {})
    }

    pub(crate) fn stop_is_pending(&self) -> bool {
        self.stop_pending.load(Ordering::Acquire) != 0
    }

    pub(crate) fn begin_stop_with(
        &self,
        cancel_preparation: impl FnOnce(),
    ) -> Result<RuntimeStopPermit<'_>, String> {
        let intent_id = self.next_intent.fetch_add(1, Ordering::Relaxed);
        self.stop_pending.fetch_add(1, Ordering::AcqRel);
        self.stop_epoch.fetch_add(1, Ordering::AcqRel);
        cancel_preparation();
        let gate = match self.gate.lock() {
            Ok(gate) => gate,
            Err(_) => {
                self.stop_pending.fetch_sub(1, Ordering::AcqRel);
                return Err("runtime apply coordinator lock poisoned".to_owned());
            }
        };
        if let Ok(mut state) = self.state.lock() {
            state.active_intent = Some(intent_id);
            state.active_source = Some("stop".to_owned());
            state.phase = "stopping".to_owned();
            state.updated_at = Some(product_now_text());
        }
        Ok(RuntimeStopPermit {
            coordinator: self,
            _gate: gate,
            intent_id,
            finished: false,
            pending_released: false,
        })
    }

    fn record_superseded(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.superseded_count = state.superseded_count.saturating_add(1);
            state.updated_at = Some(product_now_text());
        }
    }

    pub(crate) fn event_identity(&self) -> crate::CoordinatorIdentity {
        match self.state.lock() {
            Ok(state) => crate::CoordinatorIdentity {
                phase: Some(state.phase.clone()),
                active: state.active_intent,
                completed: state.last_completed_intent,
                result: state.last_result.clone(),
            },
            Err(_) => crate::CoordinatorIdentity {
                phase: Some("error".into()),
                active: None,
                completed: None,
                result: None,
            },
        }
    }

    pub fn summary(&self) -> Value {
        let Ok(state) = self.state.lock() else {
            return json!({"state": "error", "error": "runtime apply coordinator state lock poisoned"});
        };
        json!({
            "state": state.phase,
            "activeIntent": state.active_intent,
            "activeSource": state.active_source,
            "lastCompletedIntent": state.last_completed_intent,
            "lastResult": state.last_result,
            "coalescedCount": state.coalesced_count,
            "supersededCount": state.superseded_count,
            "stopPending": self.stop_pending.load(Ordering::Acquire),
            "updatedAt": state.updated_at,
        })
    }
}

fn lock_gate_with_timeout(
    gate: &Mutex<()>,
    timeout: Duration,
    interrupted: impl Fn() -> Option<ReloadGateError>,
) -> Result<MutexGuard<'_, ()>, ReloadGateError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    loop {
        if let Some(reason) = interrupted() {
            return Err(reason);
        }
        match gate.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(ReloadGateError::Busy(format!(
                        "runtime apply gate busy; intent rejected after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(APPLY_GATE_POLL_INTERVAL);
            }
            Err(TryLockError::Poisoned(_)) => {
                return Err("runtime apply coordinator lock poisoned".to_owned().into());
            }
        }
    }
}

impl RuntimeApplyPermit<'_> {
    pub fn set_phase(&self, phase: &str) {
        if let Ok(mut state) = self.coordinator.state.lock()
            && state.active_intent == Some(self.intent_id)
        {
            state.phase = phase.to_owned();
            state.updated_at = Some(product_now_text());
        }
    }

    pub fn finish(mut self, result: &str) {
        self.record_finish(result);
        self.finished = true;
    }

    pub fn finish_coalesced(mut self) {
        if let Ok(mut state) = self.coordinator.state.lock() {
            state.coalesced_count = state.coalesced_count.saturating_add(1);
        }
        self.record_finish("coalesced");
        self.finished = true;
    }

    fn record_finish(&self, result: &str) {
        if let Ok(mut state) = self.coordinator.state.lock()
            && state.active_intent == Some(self.intent_id)
        {
            state.active_intent = None;
            state.active_source = None;
            state.phase = "idle".to_owned();
            state.last_completed_intent = Some(self.intent_id);
            state.last_result = Some(result.to_owned());
            state.updated_at = Some(product_now_text());
        }
    }
}

impl Drop for RuntimeApplyPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.record_finish("abandoned");
        }
    }
}

impl RuntimeStopPermit<'_> {
    pub fn finish(mut self, result: &str) {
        self.record_finish(result);
        self.finished = true;
        self.release_pending();
    }

    fn record_finish(&self, result: &str) {
        if let Ok(mut state) = self.coordinator.state.lock()
            && state.active_intent == Some(self.intent_id)
        {
            state.active_intent = None;
            state.active_source = None;
            state.phase = "idle".to_owned();
            state.last_completed_intent = Some(self.intent_id);
            state.last_result = Some(result.to_owned());
            state.updated_at = Some(product_now_text());
        }
    }

    fn release_pending(&mut self) {
        if self.pending_released {
            return;
        }
        let previous = self.coordinator.stop_pending.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "runtime stop pending counter underflow");
        self.pending_released = true;
    }
}

impl Drop for RuntimeStopPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.record_finish("abandoned");
        }
        self.release_pending();
    }
}

#[cfg(test)]
#[path = "../tests/unit/coordinator.rs"]
mod tests;

use crate::ReloadGateError;
