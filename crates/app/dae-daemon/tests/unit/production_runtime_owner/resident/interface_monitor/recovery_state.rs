use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::production_runtime_owner::resident::interface_monitor::network_state::{
    DefaultRouteFingerprint, InterfaceAddressFingerprint, NetworkFamily,
};
use std::net::IpAddr;

fn state(address: &str, gateway: &str, iface: &str) -> WanNetworkState {
    WanNetworkState {
        routes: vec![DefaultRouteFingerprint {
            family: NetworkFamily::Ipv4,
            interface: iface.to_owned(),
            gateway: gateway.parse::<IpAddr>().unwrap(),
            metric: 0,
        }],
        addresses: BTreeMap::from([(
            iface.to_owned(),
            vec![InterfaceAddressFingerprint {
                family: NetworkFamily::Ipv4,
                address: address.parse::<IpAddr>().unwrap(),
                prefix_len: 32,
                peer: None,
                scope: 0,
            }],
        )]),
        auto_route_ifaces: vec![iface.to_owned()],
        errors: Vec::new(),
    }
}

#[test]
fn network_change_reasons_cover_same_interface_address_and_gateway_changes() {
    let policy = auto_policy("wan0");
    let baseline = state("192.0.2.10", "192.0.2.1", "wan0");
    let changed = state("192.0.2.20", "192.0.2.254", "wan0");
    let reasons = wan_network_change_reasons(&policy, &baseline, &changed);
    assert!(reasons.contains(&REATTACH_REASON_WAN_ADDRESS_CHANGED));
    assert!(reasons.contains(&REATTACH_REASON_WAN_DEFAULT_ROUTE_CHANGED));
    assert!(!reasons.contains(&REATTACH_REASON_WAN_INTERFACE_SET_CHANGED));
}

#[test]
fn network_change_reasons_cover_auto_interface_rename() {
    let policy = auto_policy("ppp0");
    let baseline = state("192.0.2.10", "192.0.2.1", "ppp0");
    let changed = state("198.51.100.20", "198.51.100.1", "ppp1");
    let reasons = wan_network_change_reasons(&policy, &baseline, &changed);
    assert!(reasons.contains(&REATTACH_REASON_WAN_INTERFACE_SET_CHANGED));
    assert!(reasons.contains(&REATTACH_REASON_WAN_ADDRESS_CHANGED));
    assert!(reasons.contains(&REATTACH_REASON_WAN_DEFAULT_ROUTE_CHANGED));
}

#[test]
fn recovery_candidate_must_be_stable_before_ready() {
    let candidate = RecoveryCandidate {
        interfaces: BTreeMap::new(),
        wan: Some(state("192.0.2.10", "192.0.2.1", "wan0")),
    };
    let mut debounce = RecoveryDebounce::default();
    let first = debounce.observe(Some(candidate.clone()), 2);
    let second = debounce.observe(Some(candidate), 2);
    let absent = debounce.observe(None, 2);

    assert_eq!(first.stable_observations, 1);
    assert!(!first.stable_ready);
    assert_eq!(second.candidate_revision, first.candidate_revision);
    assert_eq!(second.stable_observations, 2);
    assert!(second.stable_ready);
    assert_eq!(absent.candidate_revision, None);
    assert_eq!(absent.stable_observations, 0);
    assert!(!absent.stable_ready);
}

#[test]
fn candidate_change_restarts_the_stability_window() {
    let first = RecoveryCandidate {
        interfaces: BTreeMap::new(),
        wan: Some(state("192.0.2.10", "192.0.2.1", "wan0")),
    };
    let second = RecoveryCandidate {
        interfaces: BTreeMap::new(),
        wan: Some(state("192.0.2.20", "192.0.2.1", "wan0")),
    };
    let mut debounce = RecoveryDebounce::default();

    let first_observation = debounce.observe(Some(first), 2);
    let changed_observation = debounce.observe(Some(second.clone()), 2);
    let stable_observation = debounce.observe(Some(second), 2);

    assert_eq!(first_observation.stable_observations, 1);
    assert_eq!(changed_observation.stable_observations, 1);
    assert_ne!(
        changed_observation.candidate_revision,
        first_observation.candidate_revision
    );
    assert_eq!(
        stable_observation.candidate_revision,
        changed_observation.candidate_revision
    );
    assert_eq!(stable_observation.stable_observations, 2);
    assert!(stable_observation.stable_ready);
}

#[test]
fn verified_auto_state_can_recover_when_initial_proc_observation_failed() {
    let policy = auto_policy("ppp0");
    let mut baseline = state("192.0.2.10", "192.0.2.1", "ppp0");
    baseline.errors.push("temporary read failure".to_owned());
    let current = state("198.51.100.20", "198.51.100.1", "ppp1");

    let reasons = wan_network_change_reasons(&policy, &baseline, &current);

    assert_eq!(reasons, [REATTACH_REASON_WAN_INTERFACE_SET_CHANGED]);
}

#[test]
fn unverified_explicit_baseline_does_not_arm_a_periodic_reload() {
    let policy = WanMonitorPolicy {
        auto_enabled: false,
        explicit_ifaces: BTreeSet::from(["wan0".to_owned()]),
        initial_resolved_ifaces: BTreeSet::from(["wan0".to_owned()]),
    };
    let mut baseline = state("192.0.2.10", "192.0.2.1", "wan0");
    baseline.errors.push("temporary read failure".to_owned());
    let current = state("192.0.2.10", "192.0.2.1", "wan0");

    assert!(wan_network_change_reasons(&policy, &baseline, &current).is_empty());
}

fn auto_policy(initial_iface: &str) -> WanMonitorPolicy {
    WanMonitorPolicy {
        auto_enabled: true,
        explicit_ifaces: BTreeSet::new(),
        initial_resolved_ifaces: BTreeSet::from([initial_iface.to_owned()]),
    }
}
