use super::*;

#[test]
fn large_unordered_owner_snapshot_preserves_delta_membership() {
    let mut tracker = DomainRoutingTracker::default();
    let mut old = DomainRoutingOwnerSnapshot {
        bitmap: bitmap([1]),
        ips: Vec::new(),
    };
    let mut next = DomainRoutingOwnerSnapshot {
        bitmap: bitmap([2]),
        ips: Vec::new(),
    };
    for i in 1..=64 {
        old.ips.push(parse_ip_key(&format!("192.0.2.{i}")).unwrap());
    }
    next.ips.extend(old.ips[32..].iter().rev().copied());
    next.ips.push(next.ips[0]);
    tracker.sync_owner("owner-a", old);
    tracker.sync_owner(
        "owner-b",
        DomainRoutingOwnerSnapshot::new(&[4], &["192.0.2.1"]),
    );
    let plan = tracker.plan_owner_update("owner-a", &next);
    let mut expected = next.clone();
    expected.ips.sort_unstable();
    expected.ips.dedup();
    assert_eq!(plan, tracker.plan_owner_update("owner-a", &expected));
    assert_eq!(plan.deletes.len(), 31);
    assert_eq!(plan.updates.len(), 33);
    tracker.sync_owner("owner-a", next);
    assert_eq!(tracker.ip_count(), 33);
}
#[test]
pub(super) fn domain_routing_owner_tracker_matches_golden_fixture() {
    let fixture = load("control/domain_routing_tracker/basic.json");
    let mut tracker = DomainRoutingTracker::default();
    let steps = fixture["steps"].as_array().unwrap();

    tracker.sync_owner(
        "q=a.example|type=A|class=IN",
        DomainRoutingOwnerSnapshot::new(&[3], &["192.0.2.1", "2001:db8::1"]),
    );
    assert_domain_view(&tracker.view("after_owner_a"), &steps[0]);

    tracker.sync_owner(
        "q=b.example|type=A|class=IN",
        DomainRoutingOwnerSnapshot::new(&[4], &["192.0.2.1", "198.51.100.7"]),
    );
    assert_domain_view(&tracker.view("after_owner_b"), &steps[1]);

    tracker.sync_owner(
        "q=a.example|type=A|class=IN",
        DomainRoutingOwnerSnapshot::default(),
    );
    assert_domain_view(&tracker.view("after_remove_owner_a"), &steps[2]);

    tracker.sync_owner(
        "q=b.example|type=A|class=IN",
        DomainRoutingOwnerSnapshot::new(&[16], &["198.51.100.7", "2001:db8::2"]),
    );
    assert_domain_view(&tracker.view("after_replace_owner_b"), &steps[3]);
}

#[test]
pub(super) fn domain_routing_owner_plans_delta_and_replay_without_helper_boundary() {
    let mut owner = DomainRoutingOwner::default();
    let owner_a = DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1", "2001:db8::1"]);
    let owner_b = DomainRoutingOwnerSnapshot::new(&[0x2], &["192.0.2.1", "198.51.100.7"]);

    let first = owner.apply_owner_snapshot("owner-a", owner_a.clone());
    assert_eq!(first.map_id, None);
    assert!(!first.flush);
    assert_eq!(
        first.plan.updates,
        vec![
            DomainRoutingStateEntry {
                key: parse_ip_key("192.0.2.1").unwrap(),
                bitmap: bitmap([0x1]),
            },
            DomainRoutingStateEntry {
                key: parse_ip_key("2001:db8::1").unwrap(),
                bitmap: bitmap([0x1]),
            },
        ]
    );
    assert!(first.plan.deletes.is_empty());

    let replay = owner.install_map(77);
    assert!(replay.changed);
    assert_eq!(replay.map_id, 77);
    assert_eq!(replay.entries, first.plan.updates);

    let merged = owner.apply_owner_snapshot("owner-b", owner_b);
    assert_eq!(merged.map_id, Some(77));
    assert!(merged.flush);
    assert_eq!(
        merged.plan.updates,
        vec![
            DomainRoutingStateEntry {
                key: parse_ip_key("192.0.2.1").unwrap(),
                bitmap: bitmap([0x3]),
            },
            DomainRoutingStateEntry {
                key: parse_ip_key("198.51.100.7").unwrap(),
                bitmap: bitmap([0x2]),
            },
        ]
    );
    assert!(merged.plan.deletes.is_empty());

    let remove_a = owner.apply_owner_snapshot("owner-a", DomainRoutingOwnerSnapshot::default());
    assert_eq!(remove_a.map_id, Some(77));
    assert!(remove_a.flush);
    assert_eq!(
        remove_a.plan.updates,
        vec![DomainRoutingStateEntry {
            key: parse_ip_key("192.0.2.1").unwrap(),
            bitmap: bitmap([0x2]),
        }]
    );
    assert_eq!(
        remove_a.plan.deletes,
        vec![parse_ip_key("2001:db8::1").unwrap()]
    );

    let same_map = owner.install_map(77);
    assert!(!same_map.changed);
    assert!(same_map.entries.is_empty());

    let reload_map = owner.install_map(78);
    assert!(reload_map.changed);
    assert_eq!(
        reload_map.entries,
        vec![
            DomainRoutingStateEntry {
                key: parse_ip_key("192.0.2.1").unwrap(),
                bitmap: bitmap([0x2]),
            },
            DomainRoutingStateEntry {
                key: parse_ip_key("198.51.100.7").unwrap(),
                bitmap: bitmap([0x2]),
            },
        ]
    );
}

#[test]
pub(super) fn domain_routing_owner_clears_reused_map_before_reload_restore() {
    let mut owner = DomainRoutingOwner::default();
    owner.install_map(77);
    owner.apply_owner_snapshot(
        "old-cache",
        DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1", "2001:db8::1"]),
    );
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(owner.tracker().ip_count(), 2);

    let clear = owner.prepare_reload_map(
        77,
        [
            parse_ip_key("2001:db8::1").unwrap(),
            parse_ip_key("192.0.2.1").unwrap(),
            parse_ip_key("192.0.2.1").unwrap(),
        ],
    );
    assert_eq!(clear.map_id, 77);
    assert!(!clear.map_id_changed);
    assert_eq!(
        clear.deletes,
        vec![
            parse_ip_key("192.0.2.1").unwrap(),
            parse_ip_key("2001:db8::1").unwrap(),
        ]
    );
    assert_eq!(clear.owner_count, 0);
    assert_eq!(clear.ip_count, 0);
    assert_eq!(owner.tracker().owner_count(), 0);
    assert_eq!(owner.tracker().ip_count(), 0);

    let restored = owner.apply_owner_snapshot(
        "new-cache",
        DomainRoutingOwnerSnapshot::new(&[0x4], &["198.51.100.7"]),
    );
    assert_eq!(restored.map_id, Some(77));
    assert!(restored.flush);
    assert_eq!(
        restored.plan.updates,
        vec![DomainRoutingStateEntry {
            key: parse_ip_key("198.51.100.7").unwrap(),
            bitmap: bitmap([0x4]),
        }]
    );
    assert!(restored.plan.deletes.is_empty());

    let clear_next_map = owner.prepare_reload_map(78, [parse_ip_key("198.51.100.7").unwrap()]);
    assert_eq!(clear_next_map.map_id, 78);
    assert!(clear_next_map.map_id_changed);
    assert_eq!(
        clear_next_map.deletes,
        vec![parse_ip_key("198.51.100.7").unwrap()]
    );
}

#[test]
pub(super) fn domain_routing_owner_applies_after_map_write_and_skips_duplicate_snapshot() {
    let mut owner = DomainRoutingOwner::default();
    let owner_a = DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1", "2001:db8::1"]);
    let mut applied = Vec::new();

    let first = owner
        .apply_owner_snapshot_with(
            77,
            "owner-a",
            owner_a.clone(),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert!(!first.skipped);
    assert!(first.map_id_changed);
    assert_eq!(first.entries_updated, 2);
    assert_eq!(first.entries_deleted, 0);
    assert_eq!(owner.map_id(), Some(77));
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(applied.len(), 1);

    let duplicate = owner
        .apply_owner_snapshot_with(77, "owner-a", owner_a.clone(), |_, _, _| {
            panic!("duplicate snapshot must not rewrite domain_routing_map")
        })
        .unwrap();
    assert!(duplicate.skipped);
    assert!(!duplicate.map_id_changed);
    assert_eq!(duplicate.entries_updated, 0);
    assert_eq!(duplicate.entries_deleted, 0);
    assert_eq!(applied.len(), 1);

    let owner_b = DomainRoutingOwnerSnapshot::new(&[0x2], &["192.0.2.1"]);
    let second = owner
        .apply_owner_snapshot_with(77, "owner-b", owner_b, |map_id, updates, deletes| {
            applied.push((map_id, updates.to_vec(), deletes.to_vec()));
            Ok(())
        })
        .unwrap();
    assert!(!second.skipped);
    assert!(!second.map_id_changed);
    assert_eq!(second.entries_updated, 1);
    assert_eq!(second.entries_deleted, 0);
    assert_eq!(owner.tracker().ip_count(), 2);
    assert_eq!(applied[1].1[0].bitmap[0], 0x3);

    let replay = owner
        .apply_owner_snapshot_with(88, "owner-b", owner_a, |map_id, updates, deletes| {
            applied.push((map_id, updates.to_vec(), deletes.to_vec()));
            Ok(())
        })
        .unwrap();
    assert!(replay.map_id_changed);
    assert!(!replay.skipped);
    assert_eq!(replay.entries_updated, 2);
    assert_eq!(replay.entries_deleted, 0);
    assert_eq!(owner.map_id(), Some(88));
    assert_eq!(applied[2].0, 88);
    assert_eq!(applied[2].1.len(), 2);
}

#[test]
pub(super) fn domain_routing_dns_event_is_normalized_in_rust_and_preserves_multi_owner_delete() {
    let mut owner = DomainRoutingOwner::default();
    let ip = parse_ip_key("192.0.2.1").unwrap();
    let mut applied = Vec::new();

    let first = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-a", &[0x1], [ip, ip]),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert!(!first.skipped);
    assert_eq!(first.entries_updated, 1);
    assert_eq!(first.ip_count, 1);
    assert_eq!(applied[0].1[0].bitmap, bitmap([0x1]));

    let duplicate = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-a", &[0x1], [ip, ip]),
            |_, _, _| panic!("duplicate DNS cache event must not rewrite domain_routing_map"),
        )
        .unwrap();
    assert!(duplicate.skipped);

    let second_owner = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-b", &[0x2], [ip]),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(second_owner.entries_updated, 1);
    assert!(second_owner.entries_deleted == 0);
    assert_eq!(applied[1].1[0].bitmap, bitmap([0x3]));

    let remove_a = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::remove("owner-a"),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(remove_a.entries_updated, 1);
    assert_eq!(remove_a.entries_deleted, 0);
    assert_eq!(applied[2].1[0].bitmap, bitmap([0x2]));

    let remove_b = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::remove("owner-b"),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(remove_b.entries_updated, 0);
    assert_eq!(remove_b.entries_deleted, 1);
    assert_eq!(applied[3].2, vec![ip]);
}

#[test]
pub(super) fn domain_routing_owner_tracks_an_owner_when_the_kernel_delta_is_empty() {
    let mut owner = DomainRoutingOwner::default();
    let ip = parse_ip_key("192.0.2.90").unwrap();
    owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-a", &[0x1], [ip]),
            |_, _, _| Ok(()),
        )
        .unwrap();

    let second = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-b", &[0x1], [ip]),
            |_, updates, deletes| {
                assert!(updates.is_empty());
                assert!(deletes.is_empty());
                Ok(())
            },
        )
        .unwrap();

    assert!(second.skipped);
    assert_eq!(owner.tracker().owner_count(), 2);
    let remove_first = owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::remove("owner-a"),
            |_, updates, deletes| {
                assert!(updates.is_empty());
                assert!(deletes.is_empty());
                Ok(())
            },
        )
        .unwrap();
    assert!(remove_first.skipped);
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(owner.tracker().ip_count(), 1);
}

#[test]
pub(super) fn domain_routing_owner_batch_commits_all_events_or_none() {
    let mut owner = DomainRoutingOwner::default();
    let first_ip = parse_ip_key("192.0.2.91").unwrap();
    let second_ip = parse_ip_key("192.0.2.92").unwrap();
    owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-a", &[0x1], [first_ip]),
            |_, _, _| Ok(()),
        )
        .unwrap();

    let error = owner
        .apply_dns_events_with(
            77,
            [
                DomainRoutingDnsEvent::remove("owner-a"),
                DomainRoutingDnsEvent::from_keys("owner-b", &[0x2], [second_ip]),
            ],
            |_, updates, deletes| {
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].key, second_ip);
                assert_eq!(deletes, &[first_ip]);
                Err(std::io::Error::other("injected batch map failure"))
            },
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "injected batch map failure");
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(owner.tracker().view("failed").owners, vec!["owner-a"]);

    let report = owner
        .apply_dns_events_with(
            77,
            [
                DomainRoutingDnsEvent::remove("owner-a"),
                DomainRoutingDnsEvent::from_keys("owner-b", &[0x2], [second_ip]),
            ],
            |_, updates, deletes| {
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].key, second_ip);
                assert_eq!(deletes, &[first_ip]);
                Ok(())
            },
        )
        .unwrap();
    assert!(!report.skipped);
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(owner.tracker().view("committed").owners, vec!["owner-b"]);
}

#[test]
pub(super) fn domain_routing_owner_batch_tracks_no_delta_owner_replacement() {
    let mut owner = DomainRoutingOwner::default();
    let ip = parse_ip_key("192.0.2.93").unwrap();
    owner
        .apply_dns_event_with(
            77,
            DomainRoutingDnsEvent::from_keys("owner-a", &[0x1], [ip]),
            |_, _, _| Ok(()),
        )
        .unwrap();

    let report = owner
        .apply_dns_events_with(
            77,
            [
                DomainRoutingDnsEvent::remove("owner-a"),
                DomainRoutingDnsEvent::from_keys("owner-b", &[0x1], [ip]),
            ],
            |_, _, _| panic!("unchanged merged state must not rewrite the kernel map"),
        )
        .unwrap();

    assert!(report.skipped);
    assert_eq!(owner.tracker().owner_count(), 1);
    assert_eq!(owner.tracker().ip_count(), 1);
    assert_eq!(owner.tracker().view("replaced").owners, vec!["owner-b"]);
}

#[test]
pub(super) fn domain_routing_owner_removes_only_the_departing_owner_bitmap() {
    let mut owner = DomainRoutingOwner::default();
    let shared_ip = parse_ip_key("192.0.2.1").unwrap();
    let owner_a_only = parse_ip_key("198.51.100.7").unwrap();
    let mut applied = Vec::new();

    owner
        .apply_owner_snapshot_with(
            77,
            "owner-a",
            DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1", "198.51.100.7"]),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    owner
        .apply_owner_snapshot_with(
            77,
            "owner-b",
            DomainRoutingOwnerSnapshot::new(&[0x4], &["192.0.2.1"]),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(applied[1].1[0].key, shared_ip);
    assert_eq!(applied[1].1[0].bitmap, bitmap([0x5]));
    applied.clear();

    let remove_a = owner
        .apply_owner_snapshot_with(
            77,
            "owner-a",
            DomainRoutingOwnerSnapshot::default(),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert!(!remove_a.skipped);
    assert_eq!(remove_a.entries_updated, 1);
    assert_eq!(remove_a.entries_deleted, 1);
    assert_eq!(applied[0].1[0].key, shared_ip);
    assert_eq!(applied[0].1[0].bitmap, bitmap([0x4]));
    assert_eq!(applied[0].2, vec![owner_a_only]);

    let remove_b = owner
        .apply_owner_snapshot_with(
            77,
            "owner-b",
            DomainRoutingOwnerSnapshot::default(),
            |map_id, updates, deletes| {
                applied.push((map_id, updates.to_vec(), deletes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(remove_b.entries_updated, 0);
    assert_eq!(remove_b.entries_deleted, 1);
    assert_eq!(applied[1].2, vec![shared_ip]);
}

#[test]
pub(super) fn domain_routing_owner_does_not_commit_when_map_apply_fails() {
    let mut owner = DomainRoutingOwner::default();
    let snapshot = DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1"]);
    let err = owner
        .apply_owner_snapshot_with(77, "owner-a", snapshot, |_, _, _| {
            Err(std::io::Error::other("map write failed"))
        })
        .unwrap_err();
    assert!(err.to_string().contains("map write failed"));
    assert_eq!(owner.map_id(), None);
    assert_eq!(owner.tracker().owner_count(), 0);
    assert_eq!(owner.tracker().ip_count(), 0);
}

#[test]
pub(super) fn domain_routing_owner_reload_clear_applies_before_state_reset() {
    let mut owner = DomainRoutingOwner::default();
    owner
        .apply_owner_snapshot_with(
            77,
            "owner-a",
            DomainRoutingOwnerSnapshot::new(&[0x1], &["192.0.2.1"]),
            |_, _, _| Ok(()),
        )
        .unwrap();
    assert_eq!(owner.tracker().owner_count(), 1);
    let key = parse_ip_key("192.0.2.1").unwrap();
    let mut applied = Vec::new();
    let clear = owner
        .prepare_reload_map_with(77, [key], |map_id, deletes| {
            applied.push((map_id, deletes.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(clear.deletes, vec![key]);
    assert_eq!(clear.owner_count, 0);
    assert_eq!(clear.ip_count, 0);
    assert_eq!(owner.map_id(), Some(77));
    assert_eq!(owner.tracker().owner_count(), 0);
    assert_eq!(applied, vec![(77, vec![key])]);
}

#[test]
fn partial_bitmap_delta_still_records_shared_ip_membership() {
    let mut owner = DomainRoutingOwner::default();
    owner
        .apply_owner_snapshot_with(
            1,
            "a",
            DomainRoutingOwnerSnapshot::new(&[1], &["192.0.2.1"]),
            |_, _, _| Ok(()),
        )
        .unwrap();
    let report = owner
        .apply_owner_snapshot_with(
            1,
            "b",
            DomainRoutingOwnerSnapshot::new(&[1], &["192.0.2.1", "192.0.2.2"]),
            |_, _, _| Ok(()),
        )
        .unwrap();
    assert_eq!(report.entries_updated, 1);
    assert!(report.owner_snapshot_changed);
    owner
        .apply_owner_snapshot_with(
            1,
            "a",
            DomainRoutingOwnerSnapshot::default(),
            |_, updates, deletes| {
                assert!(updates.is_empty());
                assert!(deletes.is_empty());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(owner.tracker().ip_count(), 2);
    assert_eq!(owner.tracker().view("b remains").ips[0].owners, ["b"]);
}

#[test]
fn failed_batch_leaves_owner_membership_and_map_id_unchanged() {
    let mut owner = DomainRoutingOwner::default();
    owner
        .apply_owner_snapshot_with(
            1,
            "a",
            DomainRoutingOwnerSnapshot::new(&[1], &["192.0.2.1"]),
            |_, _, _| Ok(()),
        )
        .unwrap();
    let before = owner.clone();
    let events = [
        DomainRoutingDnsEvent::remove("a"),
        DomainRoutingDnsEvent::from_keys("b", &[2], [parse_ip_key("192.0.2.1").unwrap()]),
        DomainRoutingDnsEvent::from_keys("c", &[4], [parse_ip_key("192.0.2.3").unwrap()]),
    ];
    assert!(
        owner
            .apply_dns_events_with(1, events.clone(), |_, _, _| Err(std::io::Error::other(
                "injected"
            )))
            .is_err()
    );
    assert_eq!(owner, before);
    assert!(
        owner
            .apply_dns_events_with(2, events, |_, _, _| Err(std::io::Error::other(
                "new map failure"
            )))
            .is_err()
    );
    assert_eq!(owner, before);
}

#[test]
fn coalesced_batch_preserves_shared_owner_changes_without_bpf_writes() {
    let mut owner = DomainRoutingOwner::default();
    owner
        .apply_owner_snapshot_with(
            1,
            "a",
            DomainRoutingOwnerSnapshot::new(&[1], &["192.0.2.1"]),
            |_, _, _| Ok(()),
        )
        .unwrap();
    let ip = parse_ip_key("192.0.2.1").unwrap();
    let report = owner
        .apply_dns_events_with(
            1,
            [
                DomainRoutingDnsEvent::from_keys("b", &[2], [ip]),
                DomainRoutingDnsEvent::from_keys("b", &[1], [ip]),
            ],
            |_, _, _| panic!("same bitmap does not write BPF"),
        )
        .unwrap();
    assert!(report.skipped);
    assert!(report.owner_snapshot_changed);
    assert_eq!(report.affected_keys, 1);
    let report = owner
        .apply_dns_event_with(
            1,
            DomainRoutingDnsEvent::from_keys("b", &[1], [ip]),
            |_, _, _| panic!("no-op"),
        )
        .unwrap();
    assert!(!report.owner_snapshot_changed);
    assert_eq!(report.affected_keys, 0);
    owner
        .apply_dns_event_with(1, DomainRoutingDnsEvent::remove("a"), |_, _, _| {
            panic!("b still owns IP")
        })
        .unwrap();
    assert_eq!(owner.tracker().ip_count(), 1);
}

#[test]
fn shared_ip_counts_survive_mixed_batches_duplicates_and_rollback() {
    let mut owner = DomainRoutingOwner::default();
    let ip = parse_ip_key("198.51.100.10").unwrap();
    let keys: Vec<_> = (0..512).map(|i| format!("name-{i}")).collect();
    let event = |i: usize, bits: u32| DomainRoutingDnsEvent::from_keys(&keys[i], &[bits], [ip, ip]);
    let mut commits = Vec::new();
    let mut record = |_: u32, adds: &[DomainRoutingStateEntry], deletes: &[DomainRoutingIpKey]| {
        commits.push((adds.first().map(|e| e.bitmap[0]), deletes.len()));
        Ok(())
    };
    owner
        .apply_dns_events_with(7, (0..512).map(|i| event(i, 1)), &mut record)
        .unwrap();
    owner
        .apply_dns_events_with(7, [event(0, 3), event(1, 2)], &mut record)
        .unwrap();
    owner
        .apply_dns_events_with(7, [event(0, 1), event(2, 2)], &mut record)
        .unwrap();
    let before = owner.tracker().clone();
    assert!(
        owner
            .apply_dns_events_with(7, [event(1, 1), event(2, 1)], |_, _, _| Err(
                std::io::Error::other("inject")
            ))
            .is_err()
    );
    assert_eq!(&before, owner.tracker());
    owner
        .apply_dns_events_with(7, [event(1, 1), event(2, 1)], &mut record)
        .unwrap();
    owner
        .apply_dns_events_with(
            7,
            keys.iter().map(|k| DomainRoutingDnsEvent::remove(k)),
            &mut record,
        )
        .unwrap();
    assert_eq!(
        commits,
        [(Some(1), 0), (Some(3), 0), (Some(1), 0), (None, 1)]
    );
    assert_eq!(owner.tracker().ip_count(), 0);
}

#[test]
fn independent_owner_eviction_is_atomic_and_falls_back_for_shared_addresses() {
    let mut owner = DomainRoutingOwner::default();
    owner.install_map(7);
    owner.reserve_route_capacity(usize::MAX);
    let a = parse_ip_key("192.0.2.10").unwrap();
    let b = parse_ip_key("2001:db8::1").unwrap();
    let add = |name, ip| DomainRoutingDnsEvent::from_keys(name, &[2], [ip]);
    owner
        .apply_dns_events_with(7, [add("a", a)], |_, _, _| Ok(()))
        .unwrap();
    let before = owner.clone();
    let batch = [DomainRoutingDnsEvent::remove("a"), add("b", b)];
    owner
        .apply_dns_events_with(7, batch.clone(), |_, u, d| {
            assert_eq!(u.len(), 1);
            assert_eq!(u[0].key, b);
            assert_eq!(d, &[a]);
            Err(std::io::Error::other("injected"))
        })
        .unwrap_err();
    assert_eq!(owner, before);
    let report = owner
        .apply_dns_events_with(7, batch, |_, _, _| Ok(()))
        .unwrap();
    assert_eq!(
        (
            report.affected_keys,
            report.entries_updated,
            report.entries_deleted
        ),
        (2, 1, 1)
    );
    assert_eq!(owner.tracker().entries()[0].key, b);
    owner
        .apply_dns_events_with(7, [add("also-b", b)], |_, _, _| panic!("redundant write"))
        .unwrap();
    let report = owner
        .apply_dns_events_with(
            7,
            [DomainRoutingDnsEvent::remove("b"), add("c", a)],
            |_, u, d| {
                assert!(d.is_empty());
                assert_eq!(u.len(), 1);
                assert_eq!(u[0].key, a);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!((report.ip_count, report.owner_count), (2, 2));
}

#[test]
fn same_ip_rotation_and_delete_only_failure_preserve_exact_membership() {
    let mut owner = DomainRoutingOwner::default();
    owner.install_map(7);
    let ip = parse_ip_key("192.0.2.1").unwrap();
    let other = parse_ip_key("192.0.2.2").unwrap();
    let add = |key, addr| DomainRoutingDnsEvent::from_keys(key, &[1], [addr]);
    let remove = DomainRoutingDnsEvent::remove;
    owner
        .apply_dns_events_with(7, [add("a", ip), add("old", other)], |_, _, _| Ok(()))
        .unwrap();
    let report = owner
        .apply_dns_events_with(7, [remove("a"), add("b", ip)], |_, _, _| {
            panic!("same policy")
        })
        .unwrap();
    assert!(report.skipped && report.owner_snapshot_changed);
    assert_eq!(report.affected_keys, 1);
    let before = owner.clone();
    let move_owner = [remove("old"), add("c", ip)];
    owner
        .apply_dns_events_with(7, move_owner.clone(), |_, u, d| {
            assert!(u.is_empty());
            assert_eq!(d, &[other]);
            Err(std::io::Error::other("injected delete failure"))
        })
        .unwrap_err();
    assert_eq!(owner, before);
    let report = owner
        .apply_dns_events_with(7, move_owner, |_, _, _| Ok(()))
        .unwrap();
    assert_eq!((report.entries_updated, report.entries_deleted), (0, 1));
    assert_eq!(owner.tracker().view("joined").ips[0].owners, ["b", "c"]);
    owner
        .apply_dns_events_with(7, [remove("c"), add("d", ip)], |_, _, _| {
            panic!("shared rotation")
        })
        .unwrap();
    owner
        .apply_dns_events_with(7, [remove("b")], |_, _, _| panic!("d remains"))
        .unwrap();
    assert_eq!(owner.tracker().view("last").ips[0].owners, ["d"]);
    let report = owner
        .apply_dns_events_with(7, [remove("d")], |_, u, d| {
            assert!(u.is_empty());
            assert_eq!(d, &[ip]);
            Ok(())
        })
        .unwrap();
    assert_eq!((report.ip_count, report.owner_count), (0, 0));
}

#[test]
fn repeated_addresses_contribute_once_across_snapshot_and_batch_updates() {
    let mut owner = DomainRoutingOwner::default();
    owner.install_map(3);
    let a = parse_ip_key("192.0.2.1").unwrap();
    let b = parse_ip_key("192.0.2.2").unwrap();
    let shared = DomainRoutingOwnerSnapshot {
        bitmap: bitmap([1]),
        ips: vec![b, a, b, a],
    };
    owner.apply_owner_snapshot_ref("permanent", &shared);
    let mixed = DomainRoutingDnsEvent {
        owner_key: "mixed",
        bitmap: bitmap([2]),
        ips: vec![b, b, a, b],
    };
    owner
        .apply_dns_events_with(3, [mixed], |_, u, _| {
            assert_eq!(u.len(), 2);
            assert!(u.iter().all(|row| row.bitmap[0] == 3));
            Ok(())
        })
        .unwrap();
    for row in owner.tracker().view("mixed").ips {
        assert_eq!(row.owners, ["mixed", "permanent"]);
    }
    let next = DomainRoutingDnsEvent::from_keys("new", &[3], [a]);
    owner
        .apply_dns_events_with(
            3,
            [DomainRoutingDnsEvent::remove("mixed"), next],
            |_, u, d| {
                assert_eq!(u.len(), 1);
                assert_eq!(u[0].key, b);
                assert_eq!(u[0].bitmap[0], 1);
                assert!(d.is_empty());
                Ok(())
            },
        )
        .unwrap();
    owner.apply_owner_snapshot("permanent", DomainRoutingOwnerSnapshot::default());
    assert_eq!(owner.tracker().ip_count(), 1);
    assert_eq!(owner.tracker().view("remaining").ips[0].owners, ["new"]);
    owner
        .apply_dns_events_with(3, [DomainRoutingDnsEvent::remove("new")], |_, _, d| {
            assert_eq!(d, &[a]);
            Ok(())
        })
        .unwrap();
    assert_eq!(owner.tracker().ip_count(), 0);
}
