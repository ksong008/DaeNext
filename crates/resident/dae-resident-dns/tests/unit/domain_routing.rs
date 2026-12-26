use super::*;

#[path = "domain_routing/commit.rs"]
mod commit_tests;
#[path = "domain_routing/dispatch.rs"]
mod dispatch_tests;

#[test]
fn expired_response_cannot_install_a_routing_owner() {
    let routing = matching_domain_routing();
    routing
        .record_accepted_response(&response_plan("zero.example.test", "192.0.2.1", unix_now()))
        .unwrap();
    let state = routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 0);
    assert_eq!(state.owner.tracker().owner_count(), 0);
}

#[test]
fn insert_after_sweep_gap_keeps_expired_owner_reachable_by_maintenance() {
    let routing = matching_domain_routing();
    let mut state = routing.state.lock().unwrap();
    state.cache = DnsCacheStore::new(4096);
    // Replay a response committed between another request's sweep and lock.
    let expired = response_plan("old.example.test", "192.0.2.1", unix_now() - 1);
    let old = build_resident_dns_domain_routing_update_plan(
        &routing.routing_matcher,
        &mut state.domain_bitmap,
        &expired,
    )
    .unwrap()
    .unwrap();
    routing
        .apply_event(
            &mut state.owner,
            DomainRoutingDnsEvent::from_keys(
                &old.entry.route_owner_key,
                &old.entry.domain_bitmap,
                old.ips,
            ),
        )
        .unwrap();
    state
        .cache
        .insert_without_route_owner_key(unix_now() - 10, old.key, old.entry);
    let live = response_plan("new.example.test", "192.0.2.2", unix_now() + 300);
    let plan = build_resident_dns_domain_routing_update_plan(
        &routing.routing_matcher,
        &mut state.domain_bitmap,
        &live,
    )
    .unwrap()
    .unwrap();
    drop(state);
    let revision = routing.response_revisions.begin(&plan.key).unwrap();
    routing
        .commit_response(Some(plan), &revision, || Ok(()))
        .unwrap();
    let state = routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 2);
    assert_eq!(
        state.cache.snapshot_live_entries_shared(unix_now()).len(),
        1
    );
    assert_eq!(
        state.cache.len(),
        2,
        "snapshot must not orphan expired owners"
    );
    drop(state);
    routing.sweep_expired_batch(unix_now()).unwrap();
    let state = routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.owner.tracker().owner_count(), 1);
    assert_eq!(state.owner.tracker().ip_count(), 1);
}

#[test]
fn restoring_into_smaller_cache_removes_evicted_owners() {
    let old = matching_domain_routing();
    old.state.lock().unwrap().cache = DnsCacheStore::new(32);
    for id in 1..=20 {
        old.record_accepted_response(&response_plan(
            &format!("{id}.example.test"),
            &format!("192.0.2.{id}"),
            unix_now() + 300 + id,
        ))
        .unwrap();
    }
    let snapshot = old.snapshot_for_reload().unwrap();
    let new = matching_domain_routing();
    new.state.lock().unwrap().cache = DnsCacheStore::new(17);
    new.restore_reload_snapshot(&snapshot).unwrap();
    let state = new.state.lock().unwrap();
    assert_eq!(state.cache.len(), 17);
    assert_eq!(state.owner.tracker().owner_count(), 17);
    assert_eq!(state.owner.tracker().ip_count(), 17);
}

#[test]
fn expired_batches_release_state_lock_between_transactions() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    static APPLIED_BATCHES: AtomicUsize = AtomicUsize::new(0);
    fn slow_map_apply(
        _: u32,
        _: &[DomainRoutingStateEntry],
        _: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        APPLIED_BATCHES.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        Ok(())
    }

    APPLIED_BATCHES.store(0, Ordering::SeqCst);
    let mut domain_routing = matching_domain_routing();
    domain_routing.test_apply_map = Some(slow_map_apply);
    {
        let mut state = domain_routing.state.lock().unwrap();
        state.cache = DnsCacheStore::new(1_024);
        let now = unix_now();
        for id in 0..512 {
            let key = DnsCacheKey::new(format!("expired-{id}.example.test."), 1, 1);
            let owner_key = key.to_string();
            let ip = ip_to_key(format!("192.0.{}.{}", id / 256, id % 256).parse().unwrap());
            state
                .owner
                .apply_dns_event_with(
                    domain_routing.map_id,
                    DomainRoutingDnsEvent::from_keys(&owner_key, &[1], [ip]),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let mut entry = DnsCacheEntry::new(now - 1, now - 1);
            entry.route_owner_key = owner_key;
            state
                .cache
                .insert_without_route_owner_key(now - 3_600, key, entry);
        }
        assert_eq!(state.cache.len(), 512);
    }
    let domain_routing = Arc::new(domain_routing);
    let worker = {
        let domain_routing = Arc::clone(&domain_routing);
        std::thread::spawn(move || {
            domain_routing.sweep_expired_until(unix_now()).unwrap();
            domain_routing.cache_entry_count().unwrap()
        })
    };
    let started = Instant::now();
    while APPLIED_BATCHES.load(Ordering::SeqCst) == 0 {
        assert!(started.elapsed() < Duration::from_secs(2));
        std::thread::yield_now();
    }
    let started = Instant::now();
    let acquired_between_batches = loop {
        if domain_routing.state.try_lock().is_ok() {
            break true;
        }
        if started.elapsed() >= Duration::from_millis(200) {
            break false;
        }
        std::thread::yield_now();
    };
    assert!(
        acquired_between_batches,
        "state lock held across all expiry batches"
    );
    assert_eq!(worker.join().unwrap(), 0);
}

fn generation(logical: u64) -> GenerationToken {
    generation_for(9, logical)
}

fn generation_for(physical: u64, logical: u64) -> GenerationToken {
    GenerationToken::new(
        PhysicalRuntimeId::new(physical),
        LogicalGenerationId::new(logical),
    )
}

pub(super) fn matching_domain_routing() -> ResidentDnsDomainRouting {
    let matcher = RoutingMatcher::from_fixture_value(&serde_json::json!({
        "domain_sets": [
            {"bit": 0, "key": "suffix", "patterns": ["example.test"]}
        ],
        "matches": [
            {"type": "domain_set", "outbound": "direct"},
            {"type": "fallback", "outbound": "block"}
        ]
    }))
    .unwrap();
    let mut domain_routing = ResidentDnsDomainRouting::new(1, matcher);
    domain_routing.test_apply_map = Some(apply_resident_domain_routing_event_in_memory);
    domain_routing.state.lock().unwrap().cache = DnsCacheStore::new(1);
    domain_routing
}

pub(super) fn response_plan(name: &str, ip: &str, deadline_unix: i64) -> DnsResponseCachePlan {
    let key = DnsCacheKey::new(name, 1, 1);
    let mut entry = DnsCacheEntry::new(deadline_unix, deadline_unix);
    entry.route_owner_key = key.to_string();
    entry.ips.push(ip.parse().unwrap());
    entry.has_any_ip = true;
    DnsResponseCachePlan {
        key,
        entry,
        min_ttl: 60,
        answer_count: 1,
        ip_count: 1,
        client_ttl_zeroed: false,
    }
}

#[test]
fn update_plan_records_accepted_response_ips() {
    let matcher = matching_domain_routing().routing_matcher.clone();
    let mut bitmap_buffer = Vec::new();
    let cache_plan = response_plan(
        "example.test.",
        "203.0.113.42",
        unix_now().saturating_add(300),
    );
    let plan =
        build_resident_dns_domain_routing_update_plan(&matcher, &mut bitmap_buffer, &cache_plan)
            .unwrap()
            .unwrap();

    assert_eq!(plan.key.qname, "example.test.");
    assert_eq!(plan.entry.route_owner_key, "example.test.|1|1");
    assert_eq!(plan.ips, vec![ip_to_key("203.0.113.42".parse().unwrap())]);
    assert_eq!(plan.entry.domain_bitmap, vec![0x1]);
}

#[test]
fn reload_plan_recomputes_bitmap_from_new_matcher() {
    let old_matcher = RoutingMatcher::from_fixture_value(&serde_json::json!({
        "domain_sets": [
            {"bit": 3, "key": "suffix", "patterns": ["example.test"]}
        ],
        "matches": [
            {"type": "domain_set", "outbound": "direct"},
            {"type": "fallback", "outbound": "block"}
        ]
    }))
    .unwrap();
    let new_matcher = matching_domain_routing().routing_matcher.clone();
    let mut bitmap_buffer = Vec::new();
    let cache_plan = response_plan(
        "example.test.",
        "203.0.113.42",
        unix_now().saturating_add(300),
    );
    let old_plan = build_resident_dns_domain_routing_update_plan(
        &old_matcher,
        &mut bitmap_buffer,
        &cache_plan,
    )
    .unwrap()
    .unwrap();
    assert_eq!(old_plan.entry.domain_bitmap, vec![0x8]);

    let reloaded = build_resident_dns_domain_routing_update_plan_from_entry(
        &new_matcher,
        &mut bitmap_buffer,
        &old_plan.key,
        &old_plan.entry,
    )
    .unwrap()
    .unwrap();

    assert_eq!(reloaded.entry.route_owner_key, "example.test.|1|1");
    assert_eq!(reloaded.entry.domain_bitmap, vec![0x1]);
    assert_eq!(
        reloaded.ips,
        vec![ip_to_key("203.0.113.42".parse().unwrap())]
    );
}

#[test]
fn update_plan_skips_unmatched_domain() {
    let matcher = matching_domain_routing().routing_matcher.clone();
    let mut bitmap_buffer = Vec::new();
    let cache_plan = response_plan(
        "invalid.test.",
        "203.0.113.42",
        unix_now().saturating_add(300),
    );

    let plan =
        build_resident_dns_domain_routing_update_plan(&matcher, &mut bitmap_buffer, &cache_plan)
            .unwrap();

    assert_eq!(plan, None);
}

#[test]
fn capacity_eviction_removes_the_domain_routing_owner_with_its_cache_entry() {
    let domain_routing = matching_domain_routing();
    let deadline = unix_now().saturating_add(300);
    domain_routing
        .record_accepted_response(&response_plan(
            "first.example.test.",
            "192.0.2.10",
            deadline,
        ))
        .unwrap();
    domain_routing
        .record_accepted_response(&response_plan(
            "second.example.test.",
            "192.0.2.20",
            deadline.saturating_add(1),
        ))
        .unwrap();

    let state = domain_routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.owner.tracker().owner_count(), 1);
    assert_eq!(state.owner.tracker().ip_count(), 1);
    assert!(
        !state
            .cache
            .contains_key(&DnsCacheKey::new("first.example.test.", 1, 1))
    );
    assert!(
        state
            .cache
            .contains_key(&DnsCacheKey::new("second.example.test.", 1, 1))
    );
}

#[test]
fn failed_capacity_replacement_restores_the_previous_cache_and_owner() {
    fn reject_map_update(
        _: u32,
        _: &[DomainRoutingStateEntry],
        _: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        Err(io::Error::other("injected capacity replacement failure"))
    }

    let mut domain_routing = matching_domain_routing();
    let deadline = unix_now().saturating_add(300);
    let first = response_plan("first.example.test.", "192.0.2.10", deadline);
    domain_routing.record_accepted_response(&first).unwrap();
    domain_routing.test_apply_map = Some(reject_map_update);

    let error = domain_routing
        .record_accepted_response(&response_plan(
            "second.example.test.",
            "192.0.2.20",
            deadline.saturating_add(1),
        ))
        .unwrap_err();
    assert!(error.contains("injected capacity replacement failure"));

    let state = domain_routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert!(state.cache.contains_key(&first.key));
    assert_eq!(state.owner.tracker().owner_count(), 1);
    assert_eq!(state.owner.tracker().ip_count(), 1);
    assert_eq!(state.cache.stats().remove_callback_total, 0);
}

#[test]
fn published_generation_fences_late_writes_from_retired_generation() {
    let fence = ResidentDomainRoutingMapOwner::default();
    let old_ip = ip_to_key("192.0.2.10".parse().unwrap());
    let new_ip = ip_to_key("192.0.2.20".parse().unwrap());
    let stale_ip = ip_to_key("192.0.2.30".parse().unwrap());
    let mut old_owner = DomainRoutingOwner::default();
    let mut new_owner = DomainRoutingOwner::default();

    fence
        .apply_event_with(
            generation(1),
            7,
            &mut old_owner,
            DomainRoutingDnsEvent::from_keys("old", &[1], [old_ip]),
            |_, _, _| panic!("an unpublished generation must not write the map"),
        )
        .unwrap();
    let mut activation_updates = Vec::new();
    fence
        .activate_with(generation(1), 7, &old_owner, |_, updates, deletes| {
            activation_updates.extend_from_slice(updates);
            assert!(deletes.is_empty());
            Ok(())
        })
        .unwrap();
    assert_eq!(activation_updates.len(), 1);

    fence
        .apply_event_with(
            generation(2),
            7,
            &mut new_owner,
            DomainRoutingDnsEvent::from_keys("new", &[2], [new_ip]),
            |_, _, _| panic!("the candidate generation must remain private"),
        )
        .unwrap();
    let mut transition_updates = Vec::new();
    let mut transition_deletes = Vec::new();
    fence
        .activate_with(generation(2), 7, &new_owner, |_, updates, deletes| {
            transition_updates.extend_from_slice(updates);
            transition_deletes.extend_from_slice(deletes);
            Ok(())
        })
        .unwrap();
    assert_eq!(transition_updates.len(), 1);
    assert_eq!(transition_updates[0].key, new_ip);
    assert_eq!(transition_deletes, vec![old_ip]);

    fence
        .apply_event_with(
            generation(1),
            7,
            &mut old_owner,
            DomainRoutingDnsEvent::from_keys("stale", &[4], [stale_ip]),
            |_, _, _| panic!("a retired generation must not write the map"),
        )
        .unwrap();
    assert_eq!(fence.gate().active(), Some(generation(2)));
    let entries = fence
        .inner
        .with_active(generation(2), |state| {
            Ok::<_, io::Error>(published_entries(state))
        })
        .unwrap()
        .unwrap();
    assert_eq!(entries, new_owner.tracker().entries());
}

#[test]
fn domain_routing_fence_rejects_a_generation_bound_to_another_map() {
    let fence = ResidentDomainRoutingMapOwner::default();
    let mut owner = DomainRoutingOwner::default();

    fence
        .activate_with(generation(1), 7, &owner, |_, _, _| Ok(()))
        .unwrap();
    fence
        .apply_event_with(
            generation(1),
            8,
            &mut owner,
            DomainRoutingDnsEvent::from_keys(
                "wrong-map",
                &[1],
                [ip_to_key("192.0.2.55".parse().unwrap())],
            ),
            |_, _, _| panic!("a generation must not write through another map identity"),
        )
        .unwrap();

    let entries = fence
        .inner
        .with_active(generation(1), |state| {
            Ok::<_, io::Error>(published_entries(state))
        })
        .unwrap()
        .unwrap();
    assert!(entries.is_empty());
}

#[test]
fn activation_serializes_with_an_in_flight_old_generation_write() {
    let fence = Arc::new(ResidentDomainRoutingMapOwner::default());
    let old_ip = ip_to_key("192.0.2.40".parse().unwrap());
    let in_flight_ip = ip_to_key("192.0.2.41".parse().unwrap());
    let candidate_ip = ip_to_key("192.0.2.42".parse().unwrap());
    let stale_ip = ip_to_key("192.0.2.43".parse().unwrap());
    let mut old_owner = DomainRoutingOwner::default();
    old_owner
        .apply_dns_event_with(
            7,
            DomainRoutingDnsEvent::from_keys("old", &[1], [old_ip]),
            apply_resident_domain_routing_event_in_memory,
        )
        .unwrap();
    fence
        .activate_with(generation(1), 7, &old_owner, |_, _, _| Ok(()))
        .unwrap();

    let mut candidate_owner = DomainRoutingOwner::default();
    candidate_owner
        .apply_dns_event_with(
            7,
            DomainRoutingDnsEvent::from_keys("candidate", &[2], [candidate_ip]),
            apply_resident_domain_routing_event_in_memory,
        )
        .unwrap();

    let entered_apply = Arc::new(std::sync::Barrier::new(2));
    let release_apply = Arc::new(std::sync::Barrier::new(2));
    let writer_fence = Arc::clone(&fence);
    let writer_entered = Arc::clone(&entered_apply);
    let writer_release = Arc::clone(&release_apply);
    let writer = std::thread::spawn(move || {
        writer_fence
            .apply_event_with(
                generation(1),
                7,
                &mut old_owner,
                DomainRoutingDnsEvent::from_keys("in-flight", &[4], [in_flight_ip]),
                |_, _, _| {
                    writer_entered.wait();
                    writer_release.wait();
                    Ok(())
                },
            )
            .unwrap();
        old_owner
    });

    entered_apply.wait();
    let (activation_started_tx, activation_started_rx) = std::sync::mpsc::channel();
    let (activation_done_tx, activation_done_rx) = std::sync::mpsc::channel();
    let activation_fence = Arc::clone(&fence);
    let activation = std::thread::spawn(move || {
        activation_started_tx.send(()).unwrap();
        activation_fence
            .activate_with(generation(2), 7, &candidate_owner, |_, _, _| Ok(()))
            .unwrap();
        activation_done_tx.send(()).unwrap();
        candidate_owner
    });
    activation_started_rx.recv().unwrap();
    assert!(matches!(
        activation_done_rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));

    release_apply.wait();
    let mut old_owner = writer.join().unwrap();
    let candidate_owner = activation.join().unwrap();
    activation_done_rx.recv().unwrap();

    fence
        .apply_event_with(
            generation(1),
            7,
            &mut old_owner,
            DomainRoutingDnsEvent::from_keys("stale", &[8], [stale_ip]),
            |_, _, _| panic!("a retired generation must not write after activation"),
        )
        .unwrap();
    assert_eq!(fence.gate().active(), Some(generation(2)));
    let entries = fence
        .inner
        .with_active(generation(2), |state| {
            Ok::<_, io::Error>(published_entries(state))
        })
        .unwrap()
        .unwrap();
    assert_eq!(entries, candidate_owner.tracker().entries());
}

#[test]
fn same_logical_id_from_another_physical_runtime_cannot_write() {
    let fence = ResidentDomainRoutingMapOwner::default();
    let mut active_owner = DomainRoutingOwner::default();
    fence
        .activate_with(generation_for(9, 1), 7, &active_owner, |_, _, _| Ok(()))
        .unwrap();

    let foreign_ip = ip_to_key("192.0.2.50".parse().unwrap());
    fence
        .apply_event_with(
            generation_for(10, 1),
            7,
            &mut active_owner,
            DomainRoutingDnsEvent::from_keys("foreign", &[1], [foreign_ip]),
            |_, _, _| panic!("another physical runtime must not write the active map"),
        )
        .unwrap();

    assert_eq!(fence.gate().active(), Some(generation_for(9, 1)));
    let entries = fence
        .inner
        .with_active(generation_for(9, 1), |state| {
            Ok::<_, io::Error>(published_entries(state))
        })
        .unwrap()
        .unwrap();
    assert!(entries.is_empty());
}

#[test]
fn bpf_commit_keeps_committed_cache_readable_and_releases_state_lock() {
    static ROUTING: std::sync::OnceLock<Arc<ResidentDnsDomainRouting>> = std::sync::OnceLock::new();
    fn check_state(
        _: u32,
        _: &[DomainRoutingStateEntry],
        _: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        let state = ROUTING
            .get()
            .unwrap()
            .state
            .try_lock()
            .expect("BPF holds DNS state lock");
        assert_eq!(
            state.cache.len(),
            0,
            "uncommitted cache entry was published"
        );
        assert!(state.owner_checked_out);
        Ok(())
    }
    let mut routing = matching_domain_routing();
    routing.test_apply_map = Some(check_state);
    let routing = Arc::new(routing);
    assert!(ROUTING.set(Arc::clone(&routing)).is_ok());
    routing
        .record_accepted_response(&response_plan(
            "outside.example.test",
            "192.0.2.1",
            unix_now() + 300,
        ))
        .unwrap();
    let state = routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.owner.tracker().owner_count(), 1);
    assert!(!state.owner_checked_out);
}

fn published_entries(state: &ResidentDomainRoutingMapState) -> Vec<DomainRoutingStateEntry> {
    let mut entries = state
        .published
        .iter()
        .map(|(&key, &bitmap)| DomainRoutingStateEntry { key, bitmap })
        .collect::<Vec<_>>();
    entries.sort_unstable_by_key(|e| e.key);
    entries
}

#[test]
fn shared_address_mirror_preserves_other_owners_on_failure_and_removal() {
    let token = GenerationToken::new(PhysicalRuntimeId::new(0), LogicalGenerationId::new(0));
    let fence = ResidentDomainRoutingMapOwner::with_gate_and_map(
        Arc::new(GenerationGate::new(Some(token))),
        1,
    );
    let mut owner = DomainRoutingOwner::default();
    let ip = [0, 0, 65535, 1];
    let view = || {
        fence
            .inner
            .with_active(token, |s| Ok::<_, io::Error>(published_entries(s)))
            .unwrap()
            .unwrap()
    };
    fence
        .apply_events_with(
            token,
            1,
            &mut owner,
            [
                DomainRoutingDnsEvent::from_keys("first", &[1], [ip]),
                DomainRoutingDnsEvent::from_keys("second", &[2], [ip]),
            ],
            |_, _, _| Ok(()),
        )
        .unwrap();
    assert_eq!(view()[0].bitmap[0], 3);
    assert!(
        fence
            .apply_event_with(
                token,
                1,
                &mut owner,
                DomainRoutingDnsEvent::remove("second"),
                |_, _, _| Err(io::Error::other("injected failure"))
            )
            .is_err()
    );
    assert_eq!(view()[0].bitmap[0], 3);
    assert_eq!(view(), owner.tracker().entries());
    for key in ["second", "first"] {
        fence
            .apply_event_with(
                token,
                1,
                &mut owner,
                DomainRoutingDnsEvent::remove(key),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(view(), owner.tracker().entries());
    }
    assert!(view().is_empty());
}

#[test]
fn rollback_deletes_ips_removed_while_the_previous_bank_was_inactive() {
    let fence = ResidentDomainRoutingMapOwner::default();
    let mut old = DomainRoutingOwner::default();
    let mut candidate = DomainRoutingOwner::default();
    let removed = ip_to_key("192.0.2.11".parse().unwrap());
    let shared = ip_to_key("192.0.2.12".parse().unwrap());
    let candidate_only = ip_to_key("192.0.2.13".parse().unwrap());
    let mut banks = HashMap::new();
    let mut write =
        |id: u32, updates: &[DomainRoutingStateEntry], deletes: &[DomainRoutingIpKey]| {
            let bank = banks.entry(id).or_insert_with(HashMap::new);
            for entry in updates {
                bank.insert(entry.key, entry.bitmap);
            }
            for key in deletes {
                assert!(
                    bank.remove(key).is_some(),
                    "deleted a key from the wrong bank"
                );
            }
            Ok(())
        };
    fence
        .activate_with(generation(1), 7, &old, &mut write)
        .unwrap();
    for event in [
        DomainRoutingDnsEvent::from_keys("expires", &[1], [removed, shared]),
        DomainRoutingDnsEvent::from_keys("kept", &[2], [shared]),
    ] {
        fence
            .apply_event_with(generation(1), 7, &mut old, event, &mut write)
            .unwrap();
    }
    fence
        .apply_event_with(
            generation(2),
            8,
            &mut candidate,
            DomainRoutingDnsEvent::from_keys("new", &[4], [candidate_only, removed]),
            |_, _, _| panic!("candidate must remain private"),
        )
        .unwrap();
    fence
        .activate_with(generation(2), 8, &candidate, &mut write)
        .unwrap();
    fence
        .apply_event_with(
            generation(1),
            7,
            &mut old,
            DomainRoutingDnsEvent::remove("expires"),
            |_, _, _| panic!("inactive generation wrote to a map"),
        )
        .unwrap();

    // A failed rollback must leave B2 active and B1's pending deletes retryable.
    let failed = fence.activate_with(generation(1), 7, &old, |_, _, _| {
        Err(io::Error::other("injected write failure"))
    });
    assert!(failed.is_err());
    assert_eq!(fence.gate().active(), Some(generation(2)));
    fence
        .activate_with(generation(1), 7, &old, &mut write)
        .unwrap();
    assert_eq!(fence.gate().active(), Some(generation(1)));
    assert!(!banks[&7].contains_key(&removed));
    assert_eq!(banks[&7][&shared][0], 2);
    assert_eq!(banks[&8][&removed][0], 4);
    assert_eq!(banks[&8][&candidate_only][0], 4);
    fence
        .activate_with(generation(1), 7, &old, |_, _, _| {
            panic!("rollback did not synchronize the published bitmap")
        })
        .unwrap();
}

#[test]
fn newly_matched_response_restores_only_routing_fields() {
    let matcher = matching_domain_routing().routing_matcher.clone();
    let mut plan = response_plan("example.test.", "203.0.113.42", unix_now() + 60);
    plan.entry.route_owner_key.clear();
    plan.entry.packed_response = vec![0xab; 4096];
    plan.entry.original_deadline_unix += 300;
    let original = plan.entry.clone();
    let restored = build_resident_dns_domain_routing_update_plan_from_entry(
        &matcher,
        &mut Vec::new(),
        &plan.key,
        &plan.entry,
    )
    .unwrap()
    .unwrap();
    assert!(restored.restore_only);
    assert_eq!(restored.entry.route_owner_key, plan.key.to_string());
    assert!(restored.entry.packed_response.is_empty());
    assert_eq!(restored.entry.domain_bitmap, vec![1]);
    assert_eq!(restored.entry.ips, original.ips);
    assert_eq!(restored.entry.has_any_ip, original.has_any_ip);
    assert_eq!(restored.entry.deadline_unix, original.deadline_unix);
    assert_eq!(
        restored.entry.original_deadline_unix,
        original.original_deadline_unix
    );
    let live = build_resident_dns_domain_routing_update_plan(&matcher, &mut Vec::new(), &plan)
        .unwrap()
        .unwrap();
    assert!(!live.restore_only);
    assert!(live.entry.route_owner_key.is_empty());
    assert!(live.entry.packed_response.is_empty());
    assert_eq!(plan.entry, original);
}

#[path = "domain_routing/recovery.rs"]
mod recovery;

#[path = "domain_routing/dependencies.rs"]
mod dependencies_tests;
