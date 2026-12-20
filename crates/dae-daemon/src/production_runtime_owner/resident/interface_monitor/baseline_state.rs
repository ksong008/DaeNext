use super::network_state::{WanMonitorPolicy, WanNetworkState};

#[derive(Debug)]
pub(super) struct WanBaselineTracker {
    baseline: WanNetworkState,
    candidate: Option<WanNetworkState>,
    stable_observations: u32,
}

impl WanBaselineTracker {
    pub(super) fn new(baseline: WanNetworkState) -> Self {
        Self {
            baseline,
            candidate: None,
            stable_observations: 0,
        }
    }

    pub(super) fn baseline(&self) -> &WanNetworkState {
        &self.baseline
    }

    pub(super) fn observe(
        &mut self,
        policy: &WanMonitorPolicy,
        current: &WanNetworkState,
        required_stable_observations: u32,
    ) {
        if self.baseline.verified() {
            return;
        }
        if !can_adopt_current_state(policy, current) {
            self.candidate = None;
            self.stable_observations = 0;
            return;
        }

        if self.candidate.as_ref() == Some(current) {
            self.stable_observations = self.stable_observations.saturating_add(1);
        } else {
            self.candidate = Some(current.clone());
            self.stable_observations = 1;
        }
        if self.stable_observations >= required_stable_observations.max(1) {
            self.baseline = current.clone();
            self.candidate = None;
            self.stable_observations = 0;
        }
    }
}

fn can_adopt_current_state(policy: &WanMonitorPolicy, current: &WanNetworkState) -> bool {
    if !current.verified() {
        return false;
    }
    if !policy.auto_enabled {
        return true;
    }
    let current_auto_ifaces = current.auto_route_ifaces.iter().cloned().collect();
    !policy.auto_route_set_changed_from_initial(&current_auto_ifaces)
}

#[cfg(test)]
#[path = "../../../../tests/unit/production_runtime_owner/resident/interface_monitor/baseline_state/tests.rs"]
mod tests;
