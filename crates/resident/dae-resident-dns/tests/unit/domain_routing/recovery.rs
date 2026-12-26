use super::*;
use dae_resident_transport::ProxyDnsRequestContext;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[tokio::test]
async fn failed_add_and_delete_are_reconciled_even_without_a_new_query() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn apply(_: u32, u: &[DomainRoutingStateEntry], d: &[DomainRoutingIpKey]) -> io::Result<()> {
        let n = CALLS.fetch_add(1, Ordering::SeqCst);
        assert_eq!((u.len(), d.len()), if n < 2 { (1, 0) } else { (0, 1) });
        if n.is_multiple_of(2) {
            Err(io::Error::other("transaction and rollback failed"))
        } else {
            Ok(())
        }
    }
    let mut r = matching_domain_routing();
    r.test_apply_map = Some(apply);
    let r = Arc::new(r);
    let (stop, worker) = r.start_maintenance().unwrap();
    let mut plan = response_plan("retry.example.test", "192.0.2.11", unix_now() + 60);
    for expected in [2, 4] {
        let start = Instant::now();
        assert!(
            !r.record_accepted_response_async(
                plan.clone(),
                ProxyDnsRequestContext::from_timeout(Duration::from_secs(2)),
                None,
                |_| panic!("published failed transaction")
            )
            .await
            .unwrap()
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while CALLS.load(Ordering::SeqCst) != expected || r.repair_wait().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(95));
        plan.entry.ips.clear();
    }
    stop.stop();
    worker.join().unwrap();
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn retry_uses_latest_intent_and_cannot_cross_a_bank_switch() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let mut r = matching_domain_routing();
    r.test_apply_map = Some(|_, _, _| {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("failed"))
    });
    let mut p = response_plan("retry.example.test", "203.0.113.4", unix_now() + 60);
    for _ in 0..3 {
        assert!(
            !r.commit_live(
                &p,
                r.prepare_response(&p).unwrap(),
                None,
                &r.lock_mutation().unwrap(),
                None,
            )
            .unwrap()
        );
    }
    p.entry.ips.clear();
    assert!(
        !r.commit_live(
            &p,
            r.prepare_response(&p).unwrap(),
            None,
            &r.lock_mutation().unwrap(),
            None,
        )
        .unwrap()
    );
    let newer = GenerationToken::new(PhysicalRuntimeId::new(0), LogicalGenerationId::new(1));
    r.fence
        .activate_with(newer, 2, &DomainRoutingOwner::default(), |_, _, _| Ok(()))
        .unwrap();
    r.repair_batch().unwrap();
    assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    let state = r.lock_state().unwrap();
    r.fence
        .activate_with(r.generation, 1, &state.owner, |id, adds, deletes| {
            assert_eq!(id, 1);
            assert!(adds.is_empty());
            assert_eq!(deletes.len(), 1);
            Ok(())
        })
        .unwrap();
    drop(state);
    assert!(r.repair_wait().is_none());
}

#[test]
fn late_name_denial_and_late_address_cannot_reverse_newer_commits() {
    let cache = Arc::new(crate::ResidentDnsRuntimeCache::default());
    let a = DnsCacheKey::new("roll.test", 1, 1);
    let aaaa = DnsCacheKey {
        qtype: 28,
        ..a.clone()
    };
    for whole in [true, false] {
        let old = cache.start(&a);
        cache.start(&aaaa).commit(whole, || Ok(())).unwrap();
        assert!(old.commit(!whole, || Ok(())).is_err());
    }
    let old = cache.start(&a);
    cache.start(&aaaa).commit(false, || Ok(())).unwrap();
    old.commit(false, || Ok(())).unwrap();
}

#[test]
fn rotating_zero_ttl_owners_are_bounded_and_never_restored() {
    let r = matching_domain_routing();
    r.lock_state().unwrap().cache = DnsCacheStore::new(64);
    let now = unix_now();
    for i in 1..=12 {
        let mut p = response_plan("rotate.example.test", &format!("192.0.2.{i}"), now);
        p.min_ttl = 0;
        r.commit_live(
            &p,
            r.prepare_response(&p).unwrap(),
            None,
            &r.lock_mutation().unwrap(),
            None,
        )
        .unwrap();
    }
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 8);
    assert_eq!(r.snapshot_for_reload().unwrap().entry_count(), 0);
    r.sweep_expired_until(now + 16).unwrap();
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}

#[test]
fn full_dirty_set_reconciles_latest_additions_and_deletions_in_bounded_batches() {
    static ADDED: AtomicUsize = AtomicUsize::new(0);
    static DELETED: AtomicUsize = AtomicUsize::new(0);
    let mut r = matching_domain_routing();
    r.test_apply_map = Some(|_, updates, deletes| {
        assert!(updates.len() + deletes.len() <= 128);
        ADDED.fetch_add(updates.len(), Ordering::SeqCst);
        DELETED.fetch_add(deletes.len(), Ordering::SeqCst);
        Ok(())
    });
    // Force a delta larger than the retry set without relying on a wire
    // packet or filling the machine's kernel maps.
    let mut p = response_plan("overflow.example.test", "192.0.2.1", unix_now() + 600);
    p.entry
        .ips
        .extend((0..8192u32).map(|n| std::net::IpAddr::V4((0xc6120000 + n).into())));
    for deleting in [false, true] {
        if deleting {
            p.entry.ips.clear();
        }
        assert!(
            !r.commit_live(
                &p,
                r.prepare_response(&p).unwrap(),
                None,
                &r.lock_mutation().unwrap(),
                None,
            )
            .unwrap()
        );
        let mut batches = 0;
        while r.repair_wait().is_some() {
            r.repair_batch().unwrap();
            batches += 1;
            assert!(batches <= 66);
        }
        assert_eq!(ADDED.load(Ordering::SeqCst), 8193);
        assert_eq!(
            DELETED.load(Ordering::SeqCst),
            if deleting { 8193 } else { 0 }
        );
    }
}

#[test]
fn failed_replacement_and_failed_retry_keep_both_intents_until_convergence() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn write(_: u32, u: &[DomainRoutingStateEntry], d: &[DomainRoutingIpKey]) -> io::Result<()> {
        let call = CALLS.fetch_add(1, Ordering::SeqCst);
        let ip = |i| ip_to_key(std::net::Ipv4Addr::new(192, 0, 2, i).into());
        match call {
            0 => {
                assert_eq!(u[0].key, ip(1));
                assert!(d.is_empty());
            }
            1 | 2 => {
                assert_eq!(u.len(), 1);
                assert_eq!(u[0].key, ip(2));
                assert_eq!(d, &[ip(1)]);
                return Err(io::Error::other("retire and compensation both failed"));
            }
            3 => {
                assert_eq!(u[0].key, ip(3));
                assert_eq!(d, &[ip(2)]);
            }
            4 => {
                assert!(u.is_empty());
                assert_eq!(d, &[ip(1)]);
            }
            _ => panic!("unexpected extra repair"),
        }
        Ok(())
    }
    let mut route = matching_domain_routing();
    route.test_apply_map = Some(write);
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
    assert!(submit(1));
    assert!(!submit(2));
    assert!(route.repair_wait().is_some());
    assert!(route.repair_batch().is_err());
    assert!(route.repair_wait().is_some());
    assert!(submit(3));
    route.repair_batch().unwrap();
    assert!(route.repair_wait().is_none());
    assert_eq!(CALLS.load(Ordering::SeqCst), 5);
    route
        .fence
        .inner
        .with_active(route.generation, |s| {
            assert_eq!(s.published.len(), 1);
            assert!(
                s.published
                    .contains_key(&ip_to_key("192.0.2.3".parse().unwrap()))
            );
            Ok::<_, io::Error>(())
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn inline_eviction_fences_the_old_revision_and_repairs_both_ips_before_reuse() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let mut r = matching_domain_routing();
    r.test_apply_map = Some(|_, adds, deletes| {
        let call = CALLS.fetch_add(1, Ordering::SeqCst);
        assert_eq!(adds.len(), 1);
        if call == 0 {
            assert!(deletes.is_empty());
            return Ok(());
        }
        assert_eq!(adds[0].key, ip_to_key("192.0.2.2".parse().unwrap()));
        assert_eq!(deletes, &[ip_to_key("192.0.2.1".parse().unwrap())]);
        if call == 1 {
            Err(io::Error::other("failed replacement"))
        } else {
            Ok(())
        }
    });
    let r = Arc::new(r);
    let cache = Arc::new(crate::ResidentDnsRuntimeCache::default());
    let old = response_plan("old.example.test", "192.0.2.1", unix_now() + 60);
    let new = response_plan("new.example.test", "192.0.2.2", unix_now() + 60);
    let submit = |p: DnsResponseCachePlan, expected: bool| {
        let change = Change {
            version: cache.start(&p.key),
            cache: Arc::clone(&cache),
            whole: false,
            source: None,
            negative: false,
            nx: false,
            refresh: None,
        };
        r.record_accepted_response_async(
            p,
            ProxyDnsRequestContext::from_timeout(Duration::from_secs(2)),
            Some(change),
            move |_| {
                assert!(expected);
                Ok(())
            },
        )
    };
    assert!(submit(old.clone(), true).await.unwrap());
    let revision = r.response_revisions.begin(&old.key).unwrap();
    assert!(!submit(new.clone(), false).await.unwrap());
    assert!(!revision.can_commit().unwrap());
    assert!(r.repair_wait().is_some());
    {
        let state = r.lock_state().unwrap();
        assert!(!state.cache.contains_key(&old.key));
        assert!(state.cache.contains_key(&new.key));
        assert_eq!(state.owner.tracker().ip_count(), 1);
    }
    tokio::task::spawn_blocking(move || {
        r.repair_batch().unwrap();
        assert!(r.repair_wait().is_none());
    })
    .await
    .unwrap();
    assert_eq!(CALLS.load(Ordering::SeqCst), 3);
}
