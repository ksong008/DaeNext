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
        domain: DomainBank::default(),
    };
    let desired = plan("sip(198.51.100.2) -> direct\ndip(203.0.113.9) -> block");
    let pending = BTreeSet::from([0]);
    let demand = LpmDemand::compare(&current.plan, &desired);
    assert_eq!(demand.counts(), (1, 1));
    assert!(allocate(&current, &demand, 2, &pending).is_err());
    let slots = allocate(&current, &demand, 4, &pending).unwrap();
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

#[test]
fn identical_sets_share_an_index_but_different_sets_do_not() {
    let p = plan(
        "dip(192.0.2.1,192.0.2.2) -> block\nsip(192.0.2.2,192.0.2.1,192.0.2.1) -> direct\ndip(192.0.2.3) -> block",
    );
    assert_eq!(p.lpm_sets.len(), 2);
    let encoded = encode(&p, &[2055, 2048], 37).unwrap();
    for (n, slot) in [2055u32, 2055, 2048].into_iter().enumerate() {
        let offset = 24 * (1 + n);
        assert_eq!(encoded[offset..offset + 4], slot.to_ne_bytes());
    }
}

#[test]
fn consecutive_disjoint_policies_fit_while_retired_slots_are_excluded() {
    let make = |net| {
        plan(
            &(0..1023)
                .map(|n| {
                    format!(
                        "dip(198.{net}.{}.{}) -> {}",
                        n / 256,
                        n % 256,
                        if n % 2 == 0 { "block" } else { "direct" }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };
    let plans = [make(18), make(19)];
    let mut current = Image {
        plan: plans[0].clone(),
        slots: (10..1033).collect(),
        generation: 1,
        handle: None,
        domain: DomainBank::default(),
    };
    let pending = (0..10).collect();
    assert_eq!(plans[0].lpm_sets.len(), 1023);
    for i in 1..=4 {
        let next = plans[i % 2].clone();
        let slots = allocate(
            &current,
            &LpmDemand::compare(&current.plan, &next),
            MAX_LPM_NUM,
            &pending,
        )
        .unwrap();
        assert!(
            slots
                .indices
                .iter()
                .all(|slot| !current.slots.contains(slot) && !pending.contains(slot))
        );
        assert!(slots.indices.iter().all(|slot| *slot < MAX_LPM_NUM));
        current.plan = next;
        current.slots = slots.indices;
    }
    assert!(
        allocate(
            &current,
            &LpmDemand::compare(&current.plan, &plans[1]),
            1032,
            &BTreeSet::new()
        )
        .is_err()
    );
}

#[test]
fn static_and_union_limits_take_precedence_over_cleanup() {
    let current = Image {
        plan: plan("dip(192.0.2.1) -> block"),
        slots: vec![0],
        generation: 1,
        handle: None,
        domain: DomainBank::default(),
    };
    let two = plan(
        "dip(192.0.2.3) -> block
sip(192.0.2.4) -> direct",
    );
    let reserved = BTreeSet::from([1]);
    let demand = LpmDemand::compare(&current.plan, &two);
    assert_eq!(demand.counts(), (0, 2));
    for (cap, prefix) in [
        (1, "resident LPM set limit exceeded:"),
        (2, "insufficient LPM slots"),
        (3, "resident LPM cleanup pending:"),
    ] {
        assert!(
            allocate(&current, &demand, cap, &reserved)
                .unwrap_err()
                .message
                .starts_with(prefix)
        );
    }
    assert!(allocate(&current, &demand, 3, &BTreeSet::new()).is_ok());
}

#[test]
fn retired_outbound_numbers_cannot_alias_new_groups() {
    let config = |names: &[&str]| {
        let groups = names
            .iter()
            .map(|name| format!("{name} {{ policy: fixed }}"))
            .collect::<Vec<_>>()
            .join("\n");
        build_config(
            &parse_config(&format!(
                "global {{}}\ngroup {{\n{groups}\n}}\nrouting {{ fallback: direct }}"
            ))
            .unwrap(),
        )
        .unwrap()
    };
    let ab = config(&["a", "b"]);
    let first = Outbounds::default().extend(&ab).unwrap();
    let original = first.ids(&ab);
    let bc = config(&["b", "c"]);
    let next = first.extend(&bc).unwrap();
    let ids = next.ids(&bc);
    assert_eq!(ids[0], original[1]);
    assert!(!original.contains(&ids[1]));
    assert_eq!(next.ids(&ab), original);
}

#[test]
fn outbound_preflight_counts_only_unique_new_names_at_capacity() {
    let mut config = build_config(
        &parse_config("global {}\ngroup { a { policy: fixed } }\nrouting { fallback: direct }")
            .unwrap(),
    )
    .unwrap();
    let template = config.group[0].clone();
    config.group = (0..249)
        .map(|index| {
            let mut group = template.clone();
            group.name = format!("g{index}");
            group
        })
        .collect();
    let entries = maps::resident_outbound_connectivity_entries(&config);
    assert_eq!(entries.len(), 249 * CONNECTIVITY_KEYS_PER_OUTBOUND as usize);
    assert!(!Outbounds::default().accepts(&config, 1024));
    assert_eq!(
        Outbounds::default().capacity(&config, &config, 1024)["capacity"],
        170
    );
    let previous = Outbounds::default().extend(&config).unwrap();
    config.group.reverse();
    config.group.extend([template.clone(), template.clone()]);
    assert!(previous.accepts(&config, MAX_CONNECTIVITY_ENTRIES));
    let full = previous.extend(&config).unwrap();
    assert!(full.accepts(&config, MAX_CONNECTIVITY_ENTRIES));
    config.group = vec![template];
    config.group[0].name = "renamed".into();
    let mut active = config.clone();
    active.group[0].name = "g42".into();
    let counts = full.capacity(&active, &config, MAX_CONNECTIVITY_ENTRIES);
    assert_eq!(counts["capacity"], 250);
    assert_eq!(counts["remaining"], 0);
    assert_eq!(counts["retired"], 249);
    assert_eq!(counts["required"], 1);
    assert_eq!(
        full.capacity(&active, &active, MAX_CONNECTIVITY_ENTRIES)["required"],
        0
    );
    assert!(full.accepts(&active, MAX_CONNECTIVITY_ENTRIES));
    assert!(!full.accepts(&config, MAX_CONNECTIVITY_ENTRIES));
    assert!(full.extend(&config).is_none());
}

#[test]
fn large_reordered_sets_match_by_complete_contents_and_preserve_slot_ownership() {
    let rules = (0..160)
        .map(|i| {
            format!(
                "dip(10.0.0.1,10.0.1.{i},10.0.2.1) -> {}",
                if i % 2 == 0 { "direct" } else { "block" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let original = plan(&format!(
        "{rules}\nsip(10.0.2.1,10.0.0.1,10.0.1.42) -> block"
    ));
    assert_eq!(original.lpm_sets.len(), 160);
    assert_eq!(&original.matches[160].bytes[..4], &42u32.to_le_bytes());
    let current = Image {
        plan: original.clone(),
        slots: (2..162).collect(),
        generation: 1,
        handle: None,
        domain: DomainBank::default(),
    };
    let mut next = (*original).clone();
    next.lpm_sets.reverse();
    // Equal contents must match even when the interner is not shared.
    next.lpm_sets[0] = Arc::from(next.lpm_sets[0].as_ref());
    assert!(!Arc::ptr_eq(&next.lpm_sets[0], &original.lpm_sets[159]));
    next.lpm_sets[1] = plan("dip(10.0.0.1,10.0.1.200,10.0.2.1) -> block").lpm_sets[0].clone();
    let demand = LpmDemand::compare(&original, &next);
    assert_eq!(demand.counts(), (159, 1));
    let reserved = BTreeSet::from([0, 1]);
    assert!(
        allocate(&current, &demand, 162, &reserved)
            .unwrap_err()
            .message
            .starts_with("resident LPM cleanup pending:")
    );
    let result = allocate(&current, &demand, 162, &BTreeSet::from([0])).unwrap();
    assert_eq!(result.create, [(1, 1)]);
    let mut expected = current.slots.clone();
    expected.reverse();
    expected[1] = 1;
    assert_eq!(result.indices, expected);
    let same = LpmDemand::compare(&original, &original);
    assert_eq!(same.counts(), (160, 0));
    assert_eq!(
        allocate(&current, &same, 162, &reserved).unwrap().indices,
        current.slots
    );
}

#[test]
fn equivalent_policy_shares_the_new_matchers_sets_only_after_commit() {
    let rules = "domain(full: one.invalid) -> direct\ndip(192.0.2.1) -> block";
    let mut current = plan(rules);
    let mut pending = EquivalentPlan::default();
    for _ in 0..2 {
        let old = Arc::downgrade(&current);
        let mut candidate = plan(rules);
        // Literal prefix sets can already be interned. Model the duplicate
        // allocations of separately compiled, semantically identical plans.
        Arc::make_mut(&mut candidate).lpm_sets[0] = Arc::from(current.lpm_sets[0].as_ref());
        assert!(layout_matches(&current, &candidate));
        assert!(matches!(
            LpmDemand::compare(&current, &candidate),
            LpmDemand::Unchanged(1)
        ));
        assert!(!Arc::ptr_eq(&current.lpm_sets[0], &candidate.lpm_sets[0]));
        let staged = PreparedRouting(Preparation::Reuse {
            pending: &mut pending,
            plan: Arc::clone(&candidate),
            domain_id: 13,
        });
        assert_eq!(staged.domain_id(), 13);
        staged.publish().unwrap();
        assert!(!Arc::ptr_eq(&current, &candidate));
        pending.commit(&mut current);
        assert!(Arc::ptr_eq(&current, &candidate));
        assert!(old.upgrade().is_none());
        assert!(pending.0.is_none());
    }
}

#[test]
fn abandoned_or_rolled_back_equivalent_policy_releases_the_candidate() {
    let rules = "domain(suffix: example.org) -> block";
    let mut current = plan(rules);
    let original = Arc::clone(&current);
    let mut pending = EquivalentPlan::default();
    for publish in [false, true] {
        let candidate = plan(rules);
        let weak = Arc::downgrade(&candidate);
        let staged = PreparedRouting(Preparation::Reuse {
            pending: &mut pending,
            plan: candidate,
            domain_id: 7,
        });
        if publish {
            staged.publish().unwrap();
            assert!(weak.upgrade().is_some());
            pending.rollback();
        } else {
            drop(staged);
        }
        pending.commit(&mut current);
        assert!(Arc::ptr_eq(&current, &original));
        assert!(weak.upgrade().is_none());
    }
}
