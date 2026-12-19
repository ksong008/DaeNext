use super::*;
use serde_json::json;

#[test]
fn read_snapshot_keeps_domain_state_until_render() {
    let report = Arc::new(json!({
        "status": "pass",
        "entries": vec!["entry"; 8],
    }));
    let state = ProductRuntimeState::<u8> {
        last_report: Some(Arc::clone(&report)),
        ..ProductRuntimeState::default()
    };
    let snapshot = ProductRuntimeReadSnapshot::capture(
        &state,
        json!({}),
        RuntimeReadBackend::Stopped {
            fake_runtime_enabled: false,
        },
    );
    assert!(Arc::ptr_eq(snapshot.last_report.as_ref().unwrap(), &report));
    assert_eq!(snapshot.render()["lastReport"], report.as_ref().clone());
}

#[test]
fn resident_backend_is_evaluated_after_capture() {
    let snapshot = ProductRuntimeReadSnapshot::capture(
        &ProductRuntimeState::<u8>::default(),
        json!({}),
        RuntimeReadBackend::Resident(Box::new(|| json!({"running": true}))),
    );
    assert_eq!(snapshot.render()["running"], json!(true));
}
