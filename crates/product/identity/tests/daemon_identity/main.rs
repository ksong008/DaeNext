use ::identity::daemon_identity;

#[test]
fn identity_reports_the_requested_version_without_granting_production_access() {
    let version = "3.1.0-rc.1+local";
    let identity = daemon_identity(version);

    assert_eq!(identity["name"], "daed");
    assert_eq!(identity["crate"], "dae-daemon");
    assert_eq!(identity["productCrate"], "dae-product-identity");
    assert_eq!(identity["productIdentityCrate"], "dae-product-identity");
    assert_eq!(identity["version"], version);
    assert_eq!(identity["productSurface"], "native-product");
    assert_eq!(identity["identity_admission_allowed"], true);
    assert_eq!(identity["runtime_state_admission_allowed"], true);
    assert_eq!(identity["host_mutation_allowed"], false);
    assert_eq!(identity["production_admission_allowed"], false);
    assert_eq!(identity["final_state_admission_allowed"], false);
}
