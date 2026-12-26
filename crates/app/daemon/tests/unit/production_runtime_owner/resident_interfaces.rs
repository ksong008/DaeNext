use super::*;

#[test]
fn link_layer_detection_matches_compatible_l2_l3_program_selection() {
    assert_eq!(link_layer_from_arphrd(ARPHRD_ETHER), TcAttachLayer::L2);
    assert_eq!(ARPHRD_SLIP, 256);
    assert_eq!(ARPHRD_TUNNEL, 768);
    assert_eq!(link_layer_from_arphrd(ARPHRD_SLIP), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_CSLIP), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_SLIP6), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_CSLIP6), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_PPP), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_TUNNEL), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_TUNNEL6), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_NONE), TcAttachLayer::L3);
    assert_eq!(link_layer_from_arphrd(ARPHRD_LOOPBACK), TcAttachLayer::L2);
}

#[test]
fn wan_interface_auto_expands_to_default_route_devices() {
    let configured = [
        "auto".to_owned(),
        "wan_manual".to_owned(),
        "wan_primary".to_owned(),
        "auto".to_owned(),
    ];
    let resolved = configured_wan_ifaces_from_values(configured.iter(), || {
        Ok(vec!["wan_primary".to_owned(), "wan_secondary".to_owned()])
    })
    .unwrap();
    assert_eq!(resolved, ["wan_primary", "wan_secondary", "wan_manual"]);
}

#[test]
fn explicit_wan_interface_names_pass_through_without_auto_resolution() {
    let configured = [
        "wan_manual".to_owned(),
        "wan_backup".to_owned(),
        "wan_manual".to_owned(),
    ];
    let resolved = configured_wan_ifaces_from_values(configured.iter(), || {
        panic!("explicit WAN interface names must not resolve auto")
    })
    .unwrap();
    assert_eq!(resolved, ["wan_manual", "wan_backup"]);
}

#[test]
fn wan_interface_auto_requires_a_default_route_device() {
    let configured = ["auto".to_owned()];
    let err = configured_wan_ifaces_from_values(configured.iter(), || Ok(Vec::new())).unwrap_err();
    assert!(err.contains("wan_interface auto"));
}

#[test]
fn resident_interface_validation_rejects_missing_lan() {
    let checks = resident_interface_validation_checks(&[], &[]);
    assert_eq!(checks[0]["status"], json!("fail"));
    assert_eq!(
        checks[0]["blocker"],
        json!("global.lan_interface must specify at least one existing LAN interface")
    );
}

#[test]
fn resident_interface_validation_rejects_lan_auto() {
    let checks = resident_interface_validation_checks(&["auto".to_owned()], &[]);
    assert!(checks.iter().any(|check| {
        check["name"].as_str() == Some("resident-lan-interface-valid-auto")
            && check["status"].as_str() == Some("fail")
    }));
}

#[test]
fn resident_interface_validation_rejects_wan_loopback() {
    let checks = resident_interface_validation_checks(&["lo".to_owned()], &["lo".to_owned()]);
    assert!(checks.iter().any(|check| {
        check["name"].as_str() == Some("resident-wan-interface-valid-lo")
            && check["status"].as_str() == Some("fail")
    }));
}
