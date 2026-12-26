use super::*;

pub(super) fn interface_monitor_snapshot(
    sys_class_net: &Path,
    specs: &[InterfaceMonitorSpec],
) -> Value {
    let interfaces = specs
        .iter()
        .map(|spec| {
            let current = observe_interface(sys_class_net, &spec.iface);
            let status = interface_monitor_status(&spec.initial, &current);
            json!({
                "interface": spec.iface,
                "roles": spec.roles,
                "exists": current.exists,
                "state": status.state,
                "reattachRequired": status.reattach_required,
                "reattachReady": status.reattach_ready,
                "reattachReasons": status.reasons,
                "initial": interface_observation_json(&spec.initial),
                "current": interface_observation_json(&current),
                "expectedIfindex": spec.initial.ifindex,
                "observedIfindex": current.ifindex,
                "expectedMtu": spec.initial.mtu,
                "observedMtu": current.mtu,
                "expectedArphrdType": spec.initial.arphrd,
                "observedArphrdType": current.arphrd,
                "expectedLinkLayer": spec.initial.link_layer,
                "observedLinkLayer": current.link_layer,
            })
        })
        .collect::<Vec<_>>();
    let reattach_required = interfaces
        .iter()
        .any(|iface| iface["reattachRequired"].as_bool().unwrap_or(false));
    let reattach_ready = reattach_required
        && interfaces
            .iter()
            .all(|iface| iface["reattachReady"].as_bool().unwrap_or(true));
    json!({
        "schemaVersion": 1,
        "status": if reattach_required { MONITOR_STATUS_DEGRADED } else { MONITOR_STATUS_PASS },
        "checkedAtUnix": unix_now_secs(),
        "pollIntervalMs": poll_policy::duration_millis(poll_policy::interval(
            reattach_required,
            reattach_ready,
            reattach_ready,
        )),
        "pollPolicy": poll_policy::report(),
        "reattachImplemented": true,
        "reattachRequired": reattach_required,
        "reattachReady": reattach_ready,
        "startupLazyBindAllowed": false,
        "interfaces": interfaces,
    })
}
