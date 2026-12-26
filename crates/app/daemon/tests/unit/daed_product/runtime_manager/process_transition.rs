use super::super::{Arc, json};
use super::*;

fn test_config() -> Config {
    Config {
        global: Default::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: Default::default(),
        dns: Default::default(),
    }
}

#[test]
fn pending_process_policy_is_compared_with_the_process_baseline() {
    let runtime = ProductRuntimeManager::new();
    let active = Arc::new(test_config());
    runtime.set_process_http_config(ProductHttpWorkerConfig::from_config(Some(&active)));
    runtime.inner().lock().unwrap().process_baseline_config = Some(Arc::clone(&active));

    let mut desired = active.as_ref().clone();
    desired.global.resident_tcp_runtime_workers = Some(3);
    let pending = runtime.process_transition_for_config(&desired).unwrap();
    assert_eq!(pending["state"], json!("pending-process-transition"));
    assert_eq!(
        pending["changedFields"],
        json!(["resident_tcp_runtime_workers"])
    );

    runtime.inner().lock().unwrap().config = Some(Arc::new(desired.clone()));
    assert!(runtime.process_transition_for_config(&desired).is_some());
    assert!(runtime.process_transition_for_config(&active).is_none());
}

#[test]
fn reload_owned_pprof_and_network_gate_do_not_report_pending_restart() {
    let runtime = ProductRuntimeManager::new();
    let active = Arc::new(test_config());
    runtime.set_process_http_config(ProductHttpWorkerConfig::from_config(Some(&active)));
    runtime.inner().lock().unwrap().process_baseline_config = Some(Arc::clone(&active));

    let mut desired = active.as_ref().clone();
    desired.global.pprof_port = 6060;
    desired.global.disable_waiting_network = true;
    assert!(runtime.process_transition_for_config(&desired).is_none());
}
