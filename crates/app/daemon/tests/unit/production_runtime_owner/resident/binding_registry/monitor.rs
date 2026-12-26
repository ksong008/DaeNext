use super::*;

fn registry() -> ResidentDatapathBindingRegistry {
    ResidentDatapathBindingRegistry {
        generation: 7,
        owner_process_id: 11,
        tc: vec![ResidentTcBinding {
            role: ResidentDatapathBindingRole::WanIngress,
            backend: ResidentTcBindingBackend::Tcx,
            interface: "wan-fixture0".to_owned(),
            ifindex: 17,
            netns: None,
            direction: dae_ebpf_support::TcAttachDirection::Ingress,
            program_id: 42,
            program_name: "fixture_ingress".to_owned(),
            program_tag: "0011223344556677".to_owned(),
            priority: 1,
            handle: 0x2023_0002,
            tcx_order: "first".to_owned(),
            tcx_anchor_relation: None,
            tcx_anchor_program_id: None,
            foreign_program_order_before: Vec::new(),
        }],
        cgroup: Vec::new(),
    }
}

fn interface_snapshot() -> Value {
    json!({
        "status": "pass",
        "reattachRequired": false,
        "reattachReady": false,
        "reattachReasons": [],
        "recoveryDebounce": { "structurallyReady": true },
        "interfaces": [],
    })
}

#[test]
fn failed_binding_postflight_arms_coordinated_recovery() {
    let report = json!({"status": "fail", "failedCount": 1});
    let monitor = ResidentDatapathBindingMonitor::new(&registry(), &report).unwrap();
    let mut snapshot = interface_snapshot();

    monitor.merge_snapshot(&mut snapshot);

    assert_eq!(snapshot["status"], "degraded");
    assert_eq!(snapshot["reattachRequired"], true);
    assert_eq!(snapshot["reattachReady"], true);
    assert_eq!(
        snapshot["reattachReasons"],
        json!([DATAPATH_BINDING_DRIFT_REASON])
    );
    assert_eq!(
        snapshot
            .pointer("/datapathBindingMonitor/status")
            .and_then(Value::as_str),
        Some("fail")
    );
}

#[test]
fn passing_binding_postflight_does_not_manufacture_interface_recovery() {
    let report = json!({"status": "pass", "failedCount": 0});
    let monitor = ResidentDatapathBindingMonitor::new(&registry(), &report).unwrap();
    let mut snapshot = interface_snapshot();

    monitor.merge_snapshot(&mut snapshot);

    assert_eq!(snapshot["status"], "pass");
    assert_eq!(snapshot["reattachRequired"], false);
    assert_eq!(snapshot["reattachReady"], false);
    assert_eq!(snapshot["reattachReasons"], json!([]));
}
