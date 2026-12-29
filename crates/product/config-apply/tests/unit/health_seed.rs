use super::*;
use serde_json::json;

#[test]
fn health_seed_merge_keys_execution_identity_and_exact_dimension() {
    let values = runtime_health_seed_snapshots([
        json!({
            "executionIdentity": "sha256:execution",
            "linkHash": "sha256:old-display",
            "networkDimension": "tcp4",
            "healthState": "alive",
            "latencyMs": 45,
            "checkedAtUnix": 10,"generation":1,"obsSeq":10,"probeType":"tcp","family":"ipv4","seedSource":"runtime","targetIdentity":"check","group":"g",
        }),
        json!({
            "executionIdentity": "sha256:execution",
            "linkHash": "sha256:new-display",
            "networkDimension": "tcp4",
            "healthState": "dead",
            "latencyMs": null,
            "checkedAtUnix": 11,"generation":1,"obsSeq":11,"probeType":"tcp","family":"ipv4","seedSource":"runtime","targetIdentity":"check","group":"g",
        }),
        json!({
            "executionIdentity": "sha256:execution",
            "linkHash": "sha256:new-display",
            "networkDimension": "tcp6",
            "healthState": "unavailable",
            "latencyMs": null,
            "checkedAtUnix": 12,"generation":1,"obsSeq":12,"probeType":"tcp","family":"ipv6","seedSource":"runtime","targetIdentity":"check","group":"g",
        }),
    ]);
    assert_eq!(values.len(), 2);
    assert!(values.iter().any(|value| {
        value["networkDimension"] == json!("tcp4")
            && value["healthState"] == json!("dead")
            && value["checkedAtUnix"] == json!(11)
    }));
    assert!(values.iter().any(|value| {
        value["networkDimension"] == json!("tcp6")
            && value["healthState"] == json!("unavailable")
            && value["checkedAtUnix"] == json!(12)
    }));
}

#[test]
fn health_seed_rejects_missing_execution_identity() {
    let values = runtime_health_seed_snapshots([json!({
        "linkIdentity": {"linkHash": "sha256:link"},
        "checkedAtUnix": 1,
    })]);
    assert!(values.is_empty());
}
