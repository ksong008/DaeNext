use std::collections::{BTreeMap, BTreeSet};

use super::InterfaceObservation;
use super::network_state::{WanMonitorPolicy, WanNetworkState};

pub(super) const REATTACH_REASON_WAN_ADDRESS_CHANGED: &str = "wan-address-changed";
pub(super) const REATTACH_REASON_WAN_DEFAULT_ROUTE_CHANGED: &str = "wan-default-route-changed";
pub(super) const REATTACH_REASON_WAN_INTERFACE_SET_CHANGED: &str = "wan-interface-set-changed";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RecoveryCandidate {
    pub(super) interfaces: BTreeMap<String, InterfaceObservation>,
    pub(super) wan: Option<WanNetworkState>,
}

#[derive(Debug, Default)]
pub(super) struct RecoveryDebounce {
    candidate: Option<RecoveryCandidate>,
    candidate_revision: u64,
    stable_observations: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RecoveryDebounceObservation {
    pub(super) candidate_revision: Option<u64>,
    pub(super) stable_observations: u32,
    pub(super) stable_ready: bool,
}

impl RecoveryDebounce {
    pub(super) fn observe(
        &mut self,
        candidate: Option<RecoveryCandidate>,
        required_stable_observations: u32,
    ) -> RecoveryDebounceObservation {
        let required_stable_observations = required_stable_observations.max(1);
        let Some(candidate) = candidate else {
            self.candidate = None;
            self.stable_observations = 0;
            return RecoveryDebounceObservation {
                candidate_revision: None,
                stable_observations: 0,
                stable_ready: false,
            };
        };
        if self.candidate.as_ref() == Some(&candidate) {
            self.stable_observations = self.stable_observations.saturating_add(1);
        } else {
            self.candidate = Some(candidate);
            self.candidate_revision = self.candidate_revision.wrapping_add(1).max(1);
            self.stable_observations = 1;
        }
        RecoveryDebounceObservation {
            candidate_revision: Some(self.candidate_revision),
            stable_observations: self.stable_observations,
            stable_ready: self.stable_observations >= required_stable_observations,
        }
    }
}

pub(super) fn wan_network_change_reasons(
    policy: &WanMonitorPolicy,
    baseline: &WanNetworkState,
    current: &WanNetworkState,
) -> Vec<&'static str> {
    if !current.verified() {
        return Vec::new();
    }
    let mut reasons = Vec::new();
    let current_auto_ifaces = current.auto_route_ifaces.iter().cloned().collect();
    let auto_route_set_changed = if baseline.verified() {
        let baseline_auto_ifaces = baseline
            .auto_route_ifaces
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        baseline_auto_ifaces != current_auto_ifaces
    } else {
        policy.auto_route_set_changed_from_initial(&current_auto_ifaces)
    };
    if policy.auto_enabled && auto_route_set_changed {
        reasons.push(REATTACH_REASON_WAN_INTERFACE_SET_CHANGED);
    }
    if baseline.verified() {
        if baseline.routes != current.routes {
            reasons.push(REATTACH_REASON_WAN_DEFAULT_ROUTE_CHANGED);
        }
        if baseline.addresses != current.addresses {
            reasons.push(REATTACH_REASON_WAN_ADDRESS_CHANGED);
        }
    }
    reasons
}

#[cfg(test)]
#[path = "../../../../tests/unit/production_runtime_owner/resident/interface_monitor/recovery_state/tests.rs"]
mod tests;
