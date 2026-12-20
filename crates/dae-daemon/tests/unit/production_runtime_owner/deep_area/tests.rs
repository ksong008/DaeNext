use super::*;

#[test]
fn deep_area_summary_closes_fixed_queue_without_opening_production_admission() {
    let summary = datapath_outbound_ebpf_deep_area_summary_json();
    assert_eq!(
        summary["schema"].as_str().unwrap(),
        "datapath-outbound-ebpf-deep-area"
    );
    assert!(summary["fixed_queue_completed"].as_bool().unwrap());
    assert_eq!(
        summary["surface_count"].as_u64().unwrap(),
        DEEP_AREA_SURFACES.len() as u64
    );
    assert!(!summary["production_admission_allowed"].as_bool().unwrap());
    assert!(!summary["production_readiness_claimed"].as_bool().unwrap());
    assert!(!summary["native_bpf_loader_required"].as_bool().unwrap());
    assert!(
        !summary["native_bpf_loader_product_ready"]
            .as_bool()
            .unwrap()
    );
    assert!(summary["aya_loader_direction_preserved"].as_bool().unwrap());
}
