use super::super::plan::build_routing_plan;
use super::*;
use dae_config::{parser::parse_config, schema::build_config};

fn plan(rules: &str) -> Arc<Plan> {
    let config = build_config(
        &parse_config(&format!(
            "global {{}}\nrouting {{\n{rules}\nfallback: direct\n}}"
        ))
        .unwrap(),
    )
    .unwrap();
    Arc::new(build_routing_plan(&config).unwrap())
}

#[test]
fn reuse_reordered_tries_without_recycling_live_or_quarantined_slots() {
    let original = plan("dip(198.51.100.1) -> block\nsip(198.51.100.2) -> direct");
    let current = Image {
        plan: original,
        slots: vec![1, 3],
        generation: 1,
        handle: None,
    };
    let desired = plan("sip(198.51.100.2) -> direct\ndip(203.0.113.9) -> block");
    let pending = BTreeSet::from([0]);
    assert!(allocate(&current, &desired, 2, &pending).is_err());
    let slots = allocate(&current, &desired, 4, &pending).unwrap();
    assert_eq!(slots.indices, vec![3, 2]);
    assert_eq!(slots.create, vec![(1, 2)]);
    let bytes = encode(&desired, &slots.indices, 91).unwrap();
    assert_eq!(&bytes[..4], &91_u32.to_ne_bytes());
    assert_eq!(&bytes[4..8], &3_u32.to_ne_bytes());
    assert_eq!(&bytes[24..28], &3_u32.to_ne_bytes());
    assert_eq!(&bytes[48..52], &2_u32.to_ne_bytes());
    assert!(encode(&desired, &[3], 91).is_err());
}

#[test]
fn domain_layout_ignores_unrelated_rules_but_compares_patterns() {
    let a = plan("domain(full: one.invalid) -> block");
    let b = plan("dip(203.0.113.9) -> block\ndomain(full: one.invalid) -> direct");
    let c = plan("domain(full: two.invalid) -> block");
    assert!(layout_matches(&a, &b));
    assert!(!layout_matches(&a, &c));
    assert!(!layout_matches(&a, &plan("")));
}
