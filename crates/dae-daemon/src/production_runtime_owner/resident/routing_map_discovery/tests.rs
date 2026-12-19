use super::*;

#[test]
fn startup_attach_bindings_does_not_synthesize_missing_backend() {
    let program_name = "program_ingress";
    let interface = "if_test0";
    let start_report = json!({
        "executed_steps": [{
            "status": "pass",
            "role": "ingress",
            "link_layer": "l3",
            "native_attach": {
                "program_name": program_name,
                "iface": interface,
                "direction": "ingress",
                "priority": 1,
                "handle": 2
            }
        }]
    });

    let bindings = startup_attach_bindings(&start_report);

    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["programName"], json!(program_name));
    assert_eq!(bindings[0]["interface"], json!(interface));
    assert!(bindings[0].get("backend").is_none(), "{bindings:?}");
}
