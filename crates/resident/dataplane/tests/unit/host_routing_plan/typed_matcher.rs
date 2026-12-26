use super::*;

#[test]
fn matcher_shares_the_plan_prefixes_and_survives_its_retirement() {
    let plan = ResidentRoutingPlan {
        matches: vec![],
        lpm_sets: vec![
            vec![
                IpPrefix::parse("192.0.2.0/24").unwrap(),
                IpPrefix::parse("2001:db8::/32").unwrap(),
            ]
            .into(),
        ],
        domain_sets: vec![],
        geodata_report: GeodataResolutionReport::default(),
        skipped_rules: vec![],
    };
    let (_, sets, _) = userspace_matcher_typed_sets(&plan).unwrap();
    let prefixes = &sets[0].prefixes;
    assert!(std::ptr::eq(prefixes.as_slice(), plan.lpm_sets[0].as_ref()));
    drop(plan);
    assert!(prefixes.contains("192.0.2.23".parse().unwrap()));
    assert!(prefixes.contains("2001:db8::1".parse().unwrap()));
    assert!(!prefixes.contains("192.0.3.1".parse().unwrap()));
}
