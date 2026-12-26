use serde_json::Value;

use crate::ProductRuntimeState;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductRuntimeEventIdentity {
    running: bool,
    runtime_state: &'static str,
    reload_count: u64,
    stop_count: u64,
    active_generation: Option<String>,
    pending_process_transition: Option<Value>,
    apply_generation: Option<String>,
    apply_phase: Option<String>,
    apply_rollback_result: Option<String>,
    reconciliation_required: bool,
    coordinator: CoordinatorIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinatorIdentity {
    pub(crate) phase: Option<String>,
    pub(crate) active: Option<u64>,
    pub(crate) completed: Option<u64>,
    pub(crate) result: Option<String>,
}

impl From<&Value> for CoordinatorIdentity {
    fn from(value: &Value) -> Self {
        Self {
            phase: optional_string(value, "state"),
            active: value["activeIntent"].as_u64(),
            completed: value["lastCompletedIntent"].as_u64(),
            result: optional_string(value, "lastResult"),
        }
    }
}

impl ProductRuntimeEventIdentity {
    pub fn from_state<R>(state: &ProductRuntimeState<R>, coordinator: &Value) -> Self {
        Self::from_snapshot(state, coordinator.into())
    }

    pub fn from_snapshot<R>(
        state: &ProductRuntimeState<R>,
        coordinator: CoordinatorIdentity,
    ) -> Self {
        let apply = &state.apply;
        let runtime_state = if state.runtime.is_some() {
            "running"
        } else if state.cleanup.running {
            "stopping"
        } else if state.last_error.is_some() {
            "error"
        } else {
            "stopped"
        };
        Self {
            running: state.runtime.is_some(),
            runtime_state,
            reload_count: state.reload_count,
            stop_count: state.stop_count,
            active_generation: state.active_generation.clone(),
            pending_process_transition: state.pending_process_transition.clone(),
            apply_generation: apply.generation.clone(),
            apply_phase: apply.phase.clone(),
            apply_rollback_result: apply.rollback_result.clone(),
            reconciliation_required: apply.reconciliation_required(),
            coordinator,
        }
    }

    pub fn lock_error(coordinator: &Value) -> Self {
        Self::snapshot_error(coordinator.into())
    }

    pub fn snapshot_error(coordinator: CoordinatorIdentity) -> Self {
        Self {
            running: false,
            runtime_state: "error",
            reload_count: 0,
            stop_count: 0,
            active_generation: None,
            pending_process_transition: None,
            apply_generation: None,
            apply_phase: None,
            apply_rollback_result: None,
            reconciliation_required: true,
            coordinator,
        }
    }

    pub fn coordinator_last_result(&self) -> Option<&str> {
        self.coordinator.result.as_deref()
    }
}

fn optional_string(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

#[cfg(test)]
#[path = "../tests/unit/event_identity.rs"]
mod tests;
