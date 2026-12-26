use super::*;

fn routing() -> ResidentDnsDomainRouting {
    let r = matching_domain_routing();
    r.lock_state().unwrap().cache = DnsCacheStore::new(32);
    r
}

fn plan(name: &str, kind: u16, ip: Option<&str>) -> DnsResponseCachePlan {
    let mut p = response_plan(name, ip.unwrap_or("192.0.2.8"), unix_now() + 60);
    p.key.qtype = kind;
    p.entry.route_owner_key = p.key.to_string();
    if ip.is_none() {
        p.entry.ips.clear();
        p.entry.has_any_ip = false;
    }
    p
}

fn apply(r: &ResidentDnsDomainRouting, p: &DnsResponseCachePlan) {
    assert!(
        r.commit_live(
            p,
            r.prepare_response(p).unwrap(),
            None,
            &r.lock_mutation().unwrap(),
            None,
        )
        .unwrap()
    );
}

#[test]
fn same_ip_two_targets_independent_denials_and_view_isolation() {
    let r = routing();
    let mut h = plan("app.example.test", 65, Some("192.0.2.1"));
    h.entry.ips.push(h.entry.ips[0]);
    h.entry.hint_targets = Some(Box::new(["x.other.".into(), "y.other.".into()]));
    apply(&r, &h);
    let mut denial = plan("x.other", 1, None);
    denial.key.view_id = 2;
    apply(&r, &denial);
    apply(&r, &plan("x.other", 28, None));
    assert!(
        r.lock_state()
            .unwrap()
            .temporary
            .covers(&h.key, &h.entry, unix_now())
    );
    denial.key.view_id = 0;
    apply(&r, &denial);
    assert!(
        !r.lock_state()
            .unwrap()
            .temporary
            .covers(&h.key, &h.entry, unix_now())
    );
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 1);
    apply(&r, &plan("y.other", 1, None));
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn foreign_formal_preserves_policy_until_grace_and_does_not_extend_hint() {
    let r = routing();
    let mut h = plan("app.example.test", 64, Some("192.0.2.1"));
    h.entry.hint_targets = Some(Box::new(["x.other.".into()]));
    apply(&r, &h);
    apply(&r, &plan("app.example.test", 1, Some("192.0.2.2")));
    let now = unix_now();
    assert!(r.lock_state().unwrap().temporary.next().unwrap() > now + 6);
    apply(&r, &plan("x.other", 1, Some("192.0.2.3")));
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 3);
    r.sweep_expired_until(now + 6).unwrap();
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 2);
    r.sweep_expired_until(now + 16).unwrap();
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 1);
}

#[test]
fn chain_invalidation_survives_restore_and_replacement_unlinks_old_intermediates() {
    let r = routing();
    let mut p = plan("source.example.test", 1, Some("192.0.2.4"));
    p.entry.aliases = Some(Arc::from(["via.other.".into(), "edge.other.".into()]));
    apply(&r, &p);
    let restored = routing();
    restored
        .restore_reload_snapshot(&r.snapshot_for_reload().unwrap())
        .unwrap();
    let mid = plan("via.other", 1, None);
    apply(&restored, &mid);
    assert_eq!(restored.lock_state().unwrap().owner.tracker().ip_count(), 0);
    p.entry.aliases = Some(Arc::from(["new.other.".into()]));
    apply(&r, &p);
    apply(&r, &mid);
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 1);
    apply(&r, &plan("new.other", 1, None));
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn earlier_alias_and_hint_are_fenced_by_later_target_denial() {
    let r = routing();
    let cache = Arc::new(crate::ResidentDnsRuntimeCache::default());
    let mut p = plan("app.example.test", 65, Some("192.0.2.1"));
    p.entry.hint_targets = Some(Box::new(["edge.other.".into()]));
    let earlier = cache.start(&p.key);
    let target = plan("edge.other", 1, None);
    let change = Change {
        version: cache.start(&target.key),
        cache: cache.clone(),
        source: None,
        whole: false,
        negative: true,
        nx: false,
        refresh: None,
    };
    r.commit_live(
        &target,
        r.prepare_response(&target).unwrap(),
        Some(&change),
        &r.lock_mutation().unwrap(),
        None,
    )
    .unwrap();
    assert!(earlier.superseded(&p.key, &p.entry));
    assert!(!cache.start(&p.key).superseded(&p.key, &p.entry));
    p.key.qtype = 1;
    p.entry.hint_targets = None;
    p.entry.aliases = Some(Arc::from(["edge.other.".into()]));
    assert!(earlier.superseded(&p.key, &p.entry));
}

#[test]
fn formal_first_requires_a_live_compatible_target_and_is_released_on_denial() {
    let r = routing();
    let now = unix_now();
    let cache = Arc::new(crate::ResidentDnsRuntimeCache::default());
    let mut service = plan("app.example.test", 65, Some("192.0.2.1"));
    service.entry.hint_targets = Some(Box::new(["edge.other.".into()]));
    let target = plan("edge.other", 1, Some("192.0.2.2"));
    let source = crate::ResidentDnsResponseCacheKey::new(
        service.key.clone(),
        crate::ResidentDnsResponseCacheScope::upstream(0, "udp", "local", ""),
    );
    let target_key = source.with_base(target.key.clone());
    cache
        .insert_response(now, target_key, target.entry)
        .unwrap();
    let change = Change {
        source: Some(source),
        cache: cache.clone(),
        version: cache.start(&service.key),
        whole: false,
        negative: false,
        nx: false,
        refresh: None,
    };
    assert!(
        r.commit_live(
            &service,
            r.prepare_response(&service).unwrap(),
            Some(&change),
            &r.lock_mutation().unwrap(),
            None,
        )
        .unwrap()
    );
    let ip = ip_to_key("192.0.2.2".parse().unwrap());
    assert_eq!(
        r.lock_state()
            .unwrap()
            .owner
            .tracker()
            .merged_bitmap(&ip)
            .unwrap()[0],
        1
    );
    apply(&r, &plan("edge.other", 28, None));
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 2);
    apply(&r, &plan("edge.other", 1, None));
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn unmatched_admission_cannot_consume_an_unrelated_eviction() {
    let r = matching_domain_routing();
    let old = plan("old.example.test", 1, Some("192.0.2.1"));
    let new = plan("new.other.test", 1, Some("192.0.2.2"));
    apply(&r, &old);
    let guard = r.lock_mutation().unwrap();
    let slot = r
        .lock_state()
        .unwrap()
        .cache
        .single_address_slot(&new.key)
        .unwrap();
    assert!(matches!(slot, dae_dns::cache::SingleAddressSlot::Evict(..)));
    assert!(r.prepare_response(&new).unwrap().is_none());
    assert!(
        r.commit_live(&new, None, None, &guard, Some(&slot))
            .unwrap()
    );
    let state = r.lock_state().unwrap();
    assert!(state.cache.contains_key(&old.key));
    assert_eq!(state.owner.tracker().ip_count(), 1);
}
