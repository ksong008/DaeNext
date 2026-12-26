use super::*;

const HEALTH_BOOTSTRAP_NOT_STARTED: &str = "not-started";
const HEALTH_BOOTSTRAP_PENDING: &str = "pending";
const HEALTH_BOOTSTRAP_HAS_ALIVE: &str = "has-alive";
const HEALTH_BOOTSTRAP_COMPLETED_NO_ALIVE: &str = "completed-no-alive";
const HEALTH_BOOTSTRAP_CANCELLED: &str = "cancelled";

#[derive(Clone, Debug)]
pub(crate) struct ResidentGroupHealthBootstrap {
    state: Arc<Mutex<ResidentGroupHealthBootstrapState>>,
}

#[derive(Debug)]
struct ResidentGroupHealthBootstrapState {
    observed_candidates: Vec<bool>,
    alive_candidates: Vec<bool>,
    started_at: Option<Instant>,
    first_alive_elapsed: Option<Duration>,
    completed: bool,
    cancelled: bool,
}

// Field order preserves the canonical selector generation on the wire.
#[derive(serde::Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub(crate) enum BootstrapSnapshot {
    Unavailable {
        state: &'static str,
    },
    Ready {
        alive_candidates: usize,
        completed: bool,
        first_alive_elapsed_millis: Option<String>,
        observed_candidates: usize,
        state: &'static str,
        total_candidates: usize,
    },
}

impl ResidentGroupHealthBootstrap {
    pub(super) fn new(candidate_count: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(ResidentGroupHealthBootstrapState {
                observed_candidates: vec![false; candidate_count],
                alive_candidates: vec![false; candidate_count],
                started_at: None,
                first_alive_elapsed: None,
                completed: false,
                cancelled: false,
            })),
        }
    }

    pub(super) fn begin(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.observed_candidates.fill(false);
        state.alive_candidates.fill(false);
        state.started_at = Some(Instant::now());
        state.first_alive_elapsed = None;
        state.completed = false;
        state.cancelled = false;
    }

    pub(super) fn observe(&self, candidate_index: usize, health_state: HealthState) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(observed) = state.observed_candidates.get_mut(candidate_index) else {
            return;
        };
        *observed = true;
        if health_state == HealthState::Alive {
            if let Some(alive) = state.alive_candidates.get_mut(candidate_index) {
                *alive = true;
            }
            if state.first_alive_elapsed.is_none() {
                state.first_alive_elapsed = state.started_at.map(|started| started.elapsed());
            }
        }
    }

    pub(super) fn complete(&self, cancelled: bool) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.completed = !cancelled;
        state.cancelled = cancelled;
    }

    #[cfg(test)]
    pub(super) fn snapshot_json(&self) -> Value {
        json!(self.snapshot())
    }

    pub(crate) fn snapshot(&self) -> BootstrapSnapshot {
        let Ok(state) = self.state.lock() else {
            return BootstrapSnapshot::Unavailable {
                state: "unavailable",
            };
        };
        let observed = state
            .observed_candidates
            .iter()
            .filter(|observed| **observed)
            .count();
        let alive = state
            .alive_candidates
            .iter()
            .filter(|alive| **alive)
            .count();
        let phase = if state.cancelled {
            HEALTH_BOOTSTRAP_CANCELLED
        } else if state.started_at.is_none() {
            HEALTH_BOOTSTRAP_NOT_STARTED
        } else if alive > 0 {
            HEALTH_BOOTSTRAP_HAS_ALIVE
        } else if state.completed {
            HEALTH_BOOTSTRAP_COMPLETED_NO_ALIVE
        } else {
            HEALTH_BOOTSTRAP_PENDING
        };
        let total_candidates = state.observed_candidates.len();
        let completed = state.completed;
        let elapsed = state.first_alive_elapsed;
        drop(state);
        BootstrapSnapshot::Ready {
            state: phase,
            completed,
            observed_candidates: observed,
            total_candidates,
            alive_candidates: alive,
            first_alive_elapsed_millis: elapsed.map(|t| t.as_millis().to_string()),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/plan/group_health_bootstrap.rs"]
mod tests;
