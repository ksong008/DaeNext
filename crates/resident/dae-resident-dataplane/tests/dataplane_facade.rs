use dae_resident_dataplane::facade::{
    ResidentNodeSourceAdmission, resident_manual_latency_probe_concurrency_from_config,
    resident_node_capabilities, resident_node_source_admissions,
    resident_runtime_defaults_contract,
};

#[test]
fn capabilities_match_admission_without_disclosing_links() {
    let rows = resident_node_capabilities(&[
        "socks://127.0.0.1:1080",
        "http://127.0.0.1:80",
        "masque://private@localhost:443",
        "",
    ]);
    assert_eq!(rows[0]["admitted"], true);
    assert!(rows[0]["udpReason"].is_null());
    assert!(rows[1]["udpReason"].is_string());
    assert_eq!(rows[2]["admitted"], false);
    assert!(!rows[2].to_string().contains("private"));
    assert_eq!(rows[3]["reason"], "invalid-link");
}

#[test]
fn source_admission_uses_the_real_resident_builder() {
    let links = vec![
        "socks://127.0.0.1:1080#valid".to_owned(),
        "missing-scheme".to_owned(),
        "unknown://127.0.0.1:1#unsupported".to_owned(),
        "vless://fixture@127.0.0.1:443?type=xdrive&service=local&remoteFolder=%2Ftmp%2Fdrive&mux=1&encryption=mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
    ];

    let results = resident_node_source_admissions(&links);

    assert_eq!(results[0], ResidentNodeSourceAdmission::Admitted);
    assert!(matches!(
        results[1],
        ResidentNodeSourceAdmission::Invalid { .. }
    ));
    assert!(matches!(
        results[2],
        ResidentNodeSourceAdmission::NotAdmitted { .. }
    ));
    assert!(matches!(
        &results[3],
        ResidentNodeSourceAdmission::NotAdmitted { reason }
            if reason == "XDrive local requires a locally configured storage directory"
    ));
}

#[test]
fn resident_manual_probe_config_value_is_clamped() {
    let sections = dae_config::parser::parse_config(
        "global {}\nnode {}\ngroup {}\nrouting { fallback: direct }\ndns {}",
    )
    .unwrap();
    let mut config = dae_config::schema::build_config(&sections).unwrap();
    let defaults = resident_runtime_defaults_contract();
    let concurrency = &defaults["manualProbe"]["concurrency"];
    assert_eq!(concurrency["min"], 1);
    assert_eq!(concurrency["max"], 128);
    assert_eq!(
        concurrency["default"],
        resident_manual_latency_probe_concurrency_from_config(&config)
    );
    config.global.resident_manual_probe_concurrency = Some(0);
    assert_eq!(
        resident_manual_latency_probe_concurrency_from_config(&config),
        1
    );
    config.global.resident_manual_probe_concurrency = Some(u64::MAX);
    assert_eq!(
        resident_manual_latency_probe_concurrency_from_config(&config),
        128
    );
}
