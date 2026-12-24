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
            !r.commit_live(&p, false, &r.lock_mutation().unwrap())
                .unwrap()
        );
    }
    p.entry.ips.clear();
    assert!(
        !r.commit_live(&p, false, &r.lock_mutation().unwrap())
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
        r.commit_live(&p, false, &r.lock_mutation().unwrap())
            .unwrap();
    }
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 8);
    assert_eq!(r.snapshot_for_reload().unwrap().entry_count(), 0);
    r.sweep_expired_until(now + 16).unwrap();
    assert_eq!(r.lock_state().unwrap().owner.tracker().ip_count(), 0);
}
