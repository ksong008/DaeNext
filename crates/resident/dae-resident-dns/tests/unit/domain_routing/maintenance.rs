use super::*;
use dae_routing::RoutingMatcher;
use std::time::Instant;

const TEST_WAIT_LIMIT: Duration = Duration::from_secs(3);
const TEST_POLL_INTERVAL: Duration = Duration::from_millis(10);
const TEST_STOP_LIMIT: Duration = Duration::from_millis(500);

fn test_domain_routing_with_apply(
    apply_event: ResidentDomainRoutingMapApply,
) -> Arc<ResidentDnsDomainRouting> {
    let matcher = RoutingMatcher::from_typed_sets(Vec::new(), Vec::new(), Vec::new()).unwrap();
    let mut domain_routing = ResidentDnsDomainRouting::new(1, matcher);
    domain_routing.test_apply_map = Some(apply_event);
    Arc::new(domain_routing)
}

fn test_domain_routing() -> Arc<ResidentDnsDomainRouting> {
    test_domain_routing_with_apply(apply_resident_domain_routing_event_in_memory)
}

fn insert_test_owner(domain_routing: &ResidentDnsDomainRouting, name: &str, deadline_unix: i64) {
    let key = DnsCacheKey::new(name, 1, 1);
    let owner_key = key.to_string();
    let ip = ip_to_key("192.0.2.30".parse().unwrap());
    let mut state = domain_routing.state.lock().unwrap();
    state
        .owner
        .apply_dns_event_with(
            domain_routing.map_id,
            DomainRoutingDnsEvent::from_keys(&owner_key, &[1], [ip]),
            |_, _, _| Ok(()),
        )
        .map(|_| ())
        .unwrap();
    let mut entry = DnsCacheEntry::new(deadline_unix, deadline_unix);
    entry.route_owner_key = owner_key;
    entry.ips.push("192.0.2.30".parse().unwrap());
    state
        .cache
        .insert_without_route_owner_key(unix_now(), key, entry);
    drop(state);
    domain_routing.maintenance.notify_deadline_changed();
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < TEST_WAIT_LIMIT, "condition timed out");
        thread::sleep(TEST_POLL_INTERVAL);
    }
}

#[test]
fn quiet_period_expiry_removes_cache_and_owner() {
    let domain_routing = test_domain_routing();
    insert_test_owner(
        &domain_routing,
        "quiet.example",
        unix_now().saturating_add(1),
    );
    let (maintenance, thread) = domain_routing.start_maintenance().unwrap();

    wait_until(|| {
        let state = domain_routing.state.lock().unwrap();
        state.cache.is_empty() && state.owner.tracker().owner_count() == 0
    });

    maintenance.stop();
    thread.join().unwrap();
}

#[test]
fn earlier_deadline_wakes_existing_wait() {
    let domain_routing = test_domain_routing();
    insert_test_owner(
        &domain_routing,
        "later.example",
        unix_now().saturating_add(3600),
    );
    let (maintenance, thread) = domain_routing.start_maintenance().unwrap();
    thread::sleep(TEST_POLL_INTERVAL);
    insert_test_owner(
        &domain_routing,
        "earlier.example",
        unix_now().saturating_add(1),
    );

    wait_until(|| {
        let state = domain_routing.state.lock().unwrap();
        state.cache.len() == 1 && state.owner.tracker().owner_count() == 1
    });

    maintenance.stop();
    thread.join().unwrap();
}

#[test]
fn stop_interrupts_long_deadline_wait() {
    let domain_routing = test_domain_routing();
    insert_test_owner(
        &domain_routing,
        "long.example",
        unix_now().saturating_add(3600),
    );
    let (maintenance, thread) = domain_routing.start_maintenance().unwrap();
    thread::sleep(TEST_POLL_INTERVAL);

    let started = Instant::now();
    maintenance.stop();
    thread.join().unwrap();
    assert!(started.elapsed() < TEST_STOP_LIMIT);
}

#[test]
fn failed_expiry_removal_keeps_cache_and_owner_for_retry() {
    fn reject_map_update(
        _: u32,
        _: &[DomainRoutingStateEntry],
        _: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        Err(io::Error::other("injected domain routing map failure"))
    }

    let domain_routing = test_domain_routing_with_apply(reject_map_update);
    insert_test_owner(
        &domain_routing,
        "retry.example",
        unix_now().saturating_sub(1),
    );

    let err = domain_routing.sweep_expired().unwrap_err();
    assert!(err.contains("injected domain routing map failure"));
    let state = domain_routing.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.owner.tracker().owner_count(), 1);
}

#[test]
fn idle_trim_rechecks_writers_and_preserves_live_routes() {
    let routing = test_domain_routing();
    let token = routing.generation;
    let capacity = || {
        routing
            .fence
            .inner
            .with_active(token, |state| {
                Ok::<_, io::Error>(state.published.capacity())
            })
            .unwrap()
            .unwrap()
    };
    let apply = |event| {
        let mut state = routing.state.lock().unwrap();
        routing.apply_event(&mut state.owner, event).unwrap();
    };
    let ip = [0, 0, 65535, 1];
    apply(DomainRoutingDnsEvent::from_keys("keep", &[2], [ip]));
    apply(DomainRoutingDnsEvent::from_keys(
        "burst",
        &[1],
        (1..=512).map(|i| [0, 0, 65535, i]),
    ));
    let generation = routing.maintenance.generation().unwrap();
    apply(DomainRoutingDnsEvent::remove("burst"));
    routing.maintenance.notify_deadline_changed();
    let before = capacity();
    assert!(before >= 256);
    routing.trim_sparse_tables(generation).unwrap();
    assert_eq!(capacity(), before);
    routing
        .trim_sparse_tables(routing.maintenance.generation().unwrap())
        .unwrap();
    assert!(capacity() < before);
    let entries = routing.state.lock().unwrap().owner.tracker().entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].bitmap[0], 2);
    routing
        .fence
        .inner
        .with_active(token, |state| {
            assert_eq!(state.published.len(), 1);
            assert_eq!(state.published.get(&ip), Some(&entries[0].bitmap));
            Ok::<_, io::Error>(())
        })
        .unwrap()
        .unwrap();
    apply(DomainRoutingDnsEvent::remove("keep"));
    assert_eq!(routing.state.lock().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn coalesced_deadlines_still_restart_the_idle_period() {
    let signal = ResidentDnsDomainRoutingMaintenanceSignal::default();
    signal.record_change(true);
    let observed = signal.generation().unwrap();
    signal.record_change(false);
    assert!(!signal.begin_trim(observed));
    assert!(signal.begin_trim(signal.generation().unwrap()));
    assert!(!signal.shared.0.lock().unwrap().trim_pending);
    signal.record_change(false);
    assert!(signal.shared.0.lock().unwrap().trim_pending);
}

#[test]
fn route_reservation_follows_the_profile_and_rearms_after_quiet_trim() {
    use super::super::tests::{matching_domain_routing, response_plan};
    for limit in [1024, 4096] {
        let route = matching_domain_routing();
        route.lock_state().unwrap().cache = DnsCacheStore::new(limit);
        let capacity = || {
            route
                .fence
                .inner
                .with_active(route.generation, |s| {
                    Ok::<_, io::Error>(s.published.capacity())
                })
                .unwrap()
                .unwrap()
        };
        let submit = |n| {
            let plan = response_plan(
                &format!("n{n}.example.test"),
                &format!("192.0.2.{n}"),
                unix_now() + 60,
            );
            route
                .commit_live(
                    &plan,
                    route.prepare_response(&plan).unwrap(),
                    None,
                    &route.lock_mutation().unwrap(),
                    None,
                )
                .unwrap()
        };
        assert_eq!(capacity(), 0);
        assert!(submit(1));
        assert!(capacity() >= limit);
        assert!(!route.lock_state().unwrap().reserve_on_insert);
        route
            .trim_sparse_tables(route.maintenance.generation().unwrap())
            .unwrap();
        assert!(capacity() < limit);
        assert!(route.lock_state().unwrap().reserve_on_insert);
        assert!(submit(2));
        assert!(capacity() >= limit);
        assert_eq!(route.lock_state().unwrap().owner.tracker().ip_count(), 2);
    }
}
