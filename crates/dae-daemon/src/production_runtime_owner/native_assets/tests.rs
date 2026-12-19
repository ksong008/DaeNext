use super::*;

#[test]
fn summary_keeps_production_admission_boundaries_closed() {
    let summary = daemon_runtime_native_owner_summary_json();
    assert_eq!(
        summary["schema"].as_str().unwrap(),
        "daemon-runtime-native-owner"
    );
    assert_eq!(
        summary["accepted_native_group_count"].as_u64().unwrap(),
        RUNTIME_NATIVE_GROUPS.len() as u64
    );
    assert!(
        !summary["production_admission_allowed"].as_bool().unwrap(),
        "native owner report must not open the production daemon switch"
    );
    assert!(
        !summary["outbound_protocol_rewrite_claimed"]
            .as_bool()
            .unwrap()
    );
    assert!(summary["datapath_deep_area_recorded"].as_bool().unwrap());
    assert!(
        !summary["native_bpf_loader_product_ready_or_required_by_this_report"]
            .as_bool()
            .unwrap()
    );
}
