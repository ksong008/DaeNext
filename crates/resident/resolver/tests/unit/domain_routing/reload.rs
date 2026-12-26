use super::*;

#[test]
fn restore_snapshot_skips_entries_that_expired_while_reloading() {
    let matcher = RoutingMatcher::from_typed_sets(Vec::new(), Vec::new(), Vec::new()).unwrap();
    let mut domain_routing = ResidentDnsDomainRouting::new(1, matcher);
    domain_routing.test_apply_map = Some(apply_resident_domain_routing_event_in_memory);
    let now_unix = unix_now();
    let key = DnsCacheKey::new("expired.example", 1, 1);
    let mut entry = DnsCacheEntry::new(now_unix, now_unix);
    entry.route_owner_key = key.to_string();
    entry.ips.push("192.0.2.40".parse().unwrap());
    let snapshot = ResidentDnsDomainRoutingReloadSnapshot {
        accepted_responses: vec![(key, Arc::new(entry))],
        epoch: Some(crate::clock::cache_epoch()),
    };

    let report = domain_routing.restore_reload_snapshot(&snapshot).unwrap();
    assert_eq!(report.skipped_expired_entries, 1);
    assert_eq!(report.accepted_response_entries, 0);
    assert_eq!(report.sniffed_domain_entries, 0);
    let state = domain_routing.state.lock().unwrap();
    assert!(state.cache.is_empty());
    assert_eq!(state.owner.tracker().owner_count(), 0);
}

#[test]
fn layout_changes_replay_only_unambiguous_unowned_answers() {
    let key = DnsCacheKey::new("new.example", 1, 1);
    let active = DnsCacheKey::new("existing.example", 1, 1);
    let conflict = DnsCacheKey::new("split.example", 1, 1);
    let answer = |ip: &str| {
        let mut entry = DnsCacheEntry::new(unix_now() + 90, unix_now() + 90);
        entry.ips.push(ip.parse().unwrap());
        Arc::new(entry)
    };
    let a = answer("192.0.2.1");
    let b = answer("192.0.2.2");
    let mut snapshot = ResidentDnsDomainRoutingReloadSnapshot {
        accepted_responses: vec![(active.clone(), a.clone())],
        epoch: Some(crate::clock::cache_epoch()),
    };
    snapshot.include_unmatched(
        [(&active, &b), (&conflict, &a), (&conflict, &b), (&key, &b)].into_iter(),
    );
    assert_eq!(snapshot.accepted_responses, vec![(active, a), (key, b)]);
}
