use super::*;

#[test]
fn parse_kernel_release_extracts_numeric_prefix() {
    assert_eq!(
        Version::parse_release("6.8.12-300.fc40.x86_64").unwrap(),
        Version::new(6, 8, 12)
    );
    assert_eq!(
        Version::parse_release("5.15-generic").unwrap(),
        Version::new(5, 15, 0)
    );
}

#[test]
fn feature_gate_requires_lan_and_wan_specific_features_only_when_configured() {
    let base = Version::new(5, 14, 0);
    assert_eq!(
        FeatureGateReport::new(base, true, false).missing,
        vec!["bpf_loop"]
    );
    assert_eq!(
        FeatureGateReport::new(base, false, true).missing,
        vec!["bpf_timer_for_wan", "bpf_loop"]
    );
}
