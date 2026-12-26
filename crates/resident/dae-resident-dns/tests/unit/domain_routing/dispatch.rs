use super::*;
use dae_resident_transport::ProxyDnsRequestContext;
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn context() -> ProxyDnsRequestContext {
    ProxyDnsRequestContext::from_timeout(Duration::from_secs(3))
}

fn seed_expired_owners(routing: &ResidentDnsDomainRouting, count: usize) {
    let mut state = routing.state.lock().unwrap();
    state.cache = DnsCacheStore::new(count + 16);
    let now = unix_now();
    for id in 0..count {
        let key = DnsCacheKey::new(format!("expired-{id}.example.test"), 1, 1);
        let owner_key = key.to_string();
        let ip = ip_to_key(format!("192.0.{}.{}", id / 256, id % 256).parse().unwrap());
        state
            .owner
            .apply_dns_event_with(
                routing.map_id,
                DomainRoutingDnsEvent::from_keys(&owner_key, &[1], [ip]),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let mut entry = DnsCacheEntry::new(now - 1, now - 1);
        entry.route_owner_key = owner_key;
        state
            .cache
            .insert_without_route_owner_key(now - 10, key, entry);
    }
}

#[test]
fn accepting_response_and_reading_metrics_leave_expiry_to_maintenance() {
    fn fail_expiry(
        _: u32,
        _: &[DomainRoutingStateEntry],
        deletes: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        if deletes.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other("injected expiry removal failure"))
        }
    }
    let mut routing = matching_domain_routing();
    seed_expired_owners(&routing, 256);
    routing.test_apply_map = Some(fail_expiry);
    assert_eq!(routing.cache_entry_count().unwrap(), 0);
    assert_eq!(routing.state.lock().unwrap().cache.len(), 256);
    routing
        .record_accepted_response(&response_plan(
            "live.example.test",
            "203.0.113.1",
            unix_now() + 300,
        ))
        .unwrap();
    assert_eq!(routing.cache_entry_count().unwrap(), 1);
    assert_eq!(routing.state.lock().unwrap().cache.len(), 257);
    assert!(routing.sweep_expired_batch(unix_now()).is_err());
    assert_eq!(
        routing.state.lock().unwrap().owner.tracker().owner_count(),
        257
    );
}

#[derive(Default)]
struct ApplyGate {
    entered: AtomicBool,
    released: Mutex<bool>,
    wake: Condvar,
}

impl ApplyGate {
    fn wait(&self) -> io::Result<()> {
        self.entered.store(true, Ordering::Release);
        let (guard, timeout) = self
            .wake
            .wait_timeout_while(
                self.released.lock().unwrap(),
                Duration::from_secs(2),
                |released| !*released,
            )
            .unwrap();
        drop(guard);
        if timeout.timed_out() {
            return Err(io::Error::other("test did not release blocking apply gate"));
        }
        Ok(())
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

struct ReleaseOnDrop(Arc<ApplyGate>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn slow_maintenance_keeps_runtime_and_metrics_responsive_and_yields_to_commits() {
    static GATE: Mutex<Option<Arc<ApplyGate>>> = Mutex::new(None);
    fn gated_apply(
        _: u32,
        _: &[DomainRoutingStateEntry],
        _: &[DomainRoutingIpKey],
    ) -> io::Result<()> {
        let gate = GATE.lock().unwrap().as_ref().unwrap().clone();
        gate.wait()
    }
    let gate = Arc::new(ApplyGate::default());
    let _release = ReleaseOnDrop(Arc::clone(&gate));
    *GATE.lock().unwrap() = Some(Arc::clone(&gate));
    let mut routing = matching_domain_routing();
    seed_expired_owners(&routing, 512);
    routing.test_apply_map = Some(gated_apply);
    let routing = Arc::new(routing);
    let (maintenance, thread) = routing.start_maintenance().unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !gate.entered.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();

    let unpublished_expired = Arc::new(AtomicUsize::new(0));
    let accepted = {
        let routing = Arc::clone(&routing);
        let observed = Arc::clone(&unpublished_expired);
        tokio::spawn(async move {
            let cache = Arc::clone(&routing);
            routing
                .record_accepted_response_async(
                    response_plan("live.example.test", "203.0.113.1", unix_now() + 300),
                    context(),
                    None,
                    move |_| {
                        observed.store(
                            cache.state.lock().unwrap().cache.len() - 1,
                            Ordering::Release,
                        );
                        Ok(())
                    },
                )
                .await
        })
    };
    let rejected = {
        let routing = Arc::clone(&routing);
        tokio::spawn(async move {
            routing
                .remove_key_async(
                    DnsCacheKey::new("absent.example.test", 1, 1),
                    context(),
                    || Ok(()),
                )
                .await
        })
    };
    let heartbeat = Instant::now();
    assert_eq!(routing.cache_entry_count().unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(heartbeat.elapsed() < Duration::from_millis(500));
    assert!(!accepted.is_finished());
    assert!(!rejected.is_finished());
    gate.release();
    tokio::time::timeout(Duration::from_secs(1), accepted)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), rejected)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        unpublished_expired.load(Ordering::Acquire) > 0,
        "foreground commit drained expiry backlog"
    );
    maintenance.stop();
    tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn admission_timeout_and_cancellation_do_not_commit_or_leak_a_slot() {
    let routing = Arc::new(matching_domain_routing());
    let admission = Arc::clone(&routing.dispatch).lock_owned().await;
    let published = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&published);
    assert!(
        routing
            .record_accepted_response_async(
                response_plan("expired-wait.example.test", "203.0.113.1", unix_now() + 300),
                ProxyDnsRequestContext::from_timeout(Duration::from_millis(20)),
                None,
                move |_| {
                    flag.store(true, Ordering::Release);
                    Ok(())
                },
            )
            .await
            .is_err()
    );
    let cancelled = {
        let routing = Arc::clone(&routing);
        tokio::spawn(async move {
            routing
                .record_accepted_response_async(
                    response_plan("cancelled.example.test", "203.0.113.2", unix_now() + 300),
                    context(),
                    None,
                    |_| panic!("cancelled transaction published"),
                )
                .await
        })
    };
    tokio::task::yield_now().await;
    assert!(!cancelled.is_finished());
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    drop(admission);
    routing
        .record_accepted_response_async(
            response_plan("live.example.test", "203.0.113.3", unix_now() + 300),
            context(),
            None,
            |_| Ok(()),
        )
        .await
        .unwrap();
    assert!(!published.load(Ordering::Acquire));
    assert_eq!(
        routing.state.lock().unwrap().owner.tracker().owner_count(),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reject_invalidates_an_accepted_response_waiting_for_admission() {
    let routing = Arc::new(matching_domain_routing());
    let admission = Arc::clone(&routing.dispatch).lock_owned().await;
    let plan = response_plan("rejected.example.test", "203.0.113.1", unix_now() + 300);
    let key = plan.key.clone();
    let mut queued = Box::pin(routing.record_accepted_response_async(
        plan,
        context(),
        None,
        |_| panic!("rejected response published"),
    ));
    tokio::select! {
        biased;
        result = &mut queued => panic!("transaction bypassed admission: {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    // Model a synchronous control-plane invalidation while the async response
    // is queued. Its revision must have been registered before admission.
    {
        let mutation = routing.lock_mutation().unwrap();
        routing
            .remove_key_locked(&key, || Ok(()), &mutation)
            .unwrap();
    }
    drop(admission);
    queued.await.unwrap();
    assert_eq!(
        routing.state.lock().unwrap().owner.tracker().owner_count(),
        0
    );
}

#[test]
fn timed_out_blocking_job_keeps_admission_until_it_exits_without_publishing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let gate = Arc::new(ApplyGate::default());
    let _release = ReleaseOnDrop(Arc::clone(&gate));
    runtime.block_on(async {
        let blocker = {
            let gate = Arc::clone(&gate);
            tokio::task::spawn_blocking(move || gate.wait().unwrap())
        };
        while !gate.entered.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let routing = Arc::new(matching_domain_routing());
        // Queue slots bound pending work. Maintenance admission is taken
        // separately, only when the worker is actually running.
        let mut held = Vec::new();
        for _ in 0..62 {
            held.push(routing.submissions.reserve().await.unwrap());
        }
        for _ in 0..2 {
            assert!(
                routing
                    .record_accepted_response_async(
                        response_plan("timeout.example.test", "203.0.113.1", unix_now() + 300),
                        ProxyDnsRequestContext::from_timeout(Duration::from_millis(20)),
                        None,
                        |_| panic!("timed out blocking transaction published"),
                    )
                    .await
                    .is_err()
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), routing.submissions.reserve())
                .await
                .is_err(),
            "timed out caller released a queued blocking job's slot"
        );
        gate.release();
        blocker.await.unwrap();
        routing
            .record_accepted_response_async(
                response_plan("live.example.test", "203.0.113.2", unix_now() + 300),
                context(),
                None,
                |_| Ok(()),
            )
            .await
            .unwrap();
        assert_eq!(
            routing.state.lock().unwrap().owner.tracker().owner_count(),
            1
        );
    });
}

#[tokio::test]
async fn cache_hit_repairs_only_a_missing_owner_and_never_extends_its_lifetime() {
    use crate::{
        ResidentDnsResponseCacheKey, ResidentDnsResponseCacheScope, ResidentDnsRuntimeCache,
    };
    let now = unix_now();
    let route = Arc::new(matching_domain_routing());
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let first = response_plan("first.example.test", "192.0.2.1", now + 60);
    let key = ResidentDnsResponseCacheKey::new(
        first.key.clone(),
        ResidentDnsResponseCacheScope::upstream(1, "udp", "example", ""),
    );
    let payload = crate::runtime::build_dns_query_packet(7, "first.example.test", 1).unwrap();
    let mut response = payload.clone();
    response[2] = 0x81;
    let mut entry = first.entry.clone();
    entry.packed_response = response;
    cache.insert_response(now, key.clone(), entry).unwrap();
    let request = DnsPacketView::parse(&payload).unwrap();
    let hit = cache
        .lookup_for_current_request(&key, &request, false, false, &mut Vec::new())
        .unwrap()
        .unwrap();
    route.record_accepted_response(&first).unwrap();
    assert!(
        route
            .ensure_cached_route(&cache, &key, &hit.entry, context())
            .await
            .unwrap()
    );
    let warmed = cache
        .lookup_for_current_request(&key, &request, false, false, &mut Vec::new())
        .unwrap()
        .unwrap();
    assert_eq!(warmed.owner_epoch, route.owner_epoch());
    let other = response_plan("second.example.test", "192.0.2.2", now + 300);
    route.record_accepted_response(&other).unwrap();
    assert_ne!(warmed.owner_epoch, route.owner_epoch());
    assert!(!route.lock_state().unwrap().cache.contains_key(&first.key));
    for _ in 0..2 {
        assert!(
            route
                .ensure_cached_route(&cache, &key, &hit.entry, context())
                .await
                .unwrap()
        );
    }
    assert_eq!(cache.cache_metrics()["routeRepairs"], 1);
    let restored = route
        .lock_state()
        .unwrap()
        .cache
        .shared_entry(&first.key)
        .unwrap();
    assert_eq!(restored.deadline_unix, now + 60);
    assert_eq!(restored.ips, first.entry.ips);
    assert_eq!(restored.domain_bitmap[0], 1);
    let newer = response_plan("first.example.test", "192.0.2.3", now + 20);
    route.record_accepted_response(&newer).unwrap();
    assert!(
        !route
            .ensure_cached_route(&cache, &key, &hit.entry, context())
            .await
            .unwrap()
    );
    assert_eq!(
        route
            .lock_state()
            .unwrap()
            .cache
            .shared_entry(&first.key)
            .unwrap()
            .ips,
        newer.entry.ips
    );

    // A Reject can finish after the cache read but before dispatch admission.
    route.record_accepted_response(&other).unwrap();
    let admission = route.dispatch.lock().await;
    let repair = route.ensure_cached_route(&cache, &key, &hit.entry, context());
    tokio::pin!(repair);
    assert!(futures_util::poll!(repair.as_mut()).is_pending());
    route
        .remove_request_with(&request, || cache.discard_base_key(&first.key).map(|_| ()))
        .unwrap();
    drop(admission);
    assert!(!repair.await.unwrap());
    assert!(!route.lock_state().unwrap().cache.contains_key(&first.key));
}

#[tokio::test]
async fn failed_cache_hit_repair_keeps_the_eviction_victim_and_propagates_failure() {
    let mut route = matching_domain_routing();
    let now = unix_now();
    let victim = response_plan("victim.example.test", "192.0.2.5", now + 200);
    route.record_accepted_response(&victim).unwrap();
    route.test_apply_map = Some(|_, _, _| Err(io::Error::other("repair rejected")));
    let plan = crate::ResidentDnsPlan::asis(0).with_domain_routing(Some(Arc::new(route)));
    let query = crate::runtime::build_dns_query_packet(7, "first.example.test", 1).unwrap();
    let target = "127.0.0.1:53".parse().unwrap();
    let first = response_plan("first.example.test", "192.0.2.1", now + 60);
    let mut entry = first.entry;
    entry.packed_response = query.clone();
    entry.packed_response[2] = 0x81;
    let key = crate::ResidentDnsResponseCacheKey::new(
        first.key,
        crate::ResidentDnsResponseCacheScope::AsIs {
            original_dst: target,
        },
    );
    plan.cache.insert_response(now, key, entry).unwrap();
    let error = crate::runtime::handle_resident_dns_udp_async(&plan, target, &query)
        .await
        .unwrap_err();
    assert!(error.contains("repair rejected"), "{error}");
    let state = plan.domain_routing.as_ref().unwrap().lock_state().unwrap();
    assert!(state.cache.contains_key(&victim.key));
    assert_eq!(state.owner.tracker().ip_count(), 1);
    assert_eq!(plan.cache.cache_metrics()["routeRepairs"], 0);
}

#[tokio::test]
async fn map_failure_returns_valid_wire_to_waiters_without_publishing_an_answer() {
    use crate::runtime::{ResidentDnsPlan, build_dns_query_packet, handle_resident_dns_tcp_async};
    fn fail(_: u32, _: &[DomainRoutingStateEntry], _: &[DomainRoutingIpKey]) -> io::Result<()> {
        Err(io::Error::other("injected map failure"))
    }
    // ASIS TCP queries share the accepted wire response even if the map
    // transaction fails. The next independent request must visit the server.
    let mut routing = matching_domain_routing();
    routing.test_apply_map = Some(fail);
    let mut plan = ResidentDnsPlan::asis(0);
    plan.domain_routing = Some(Arc::new(routing));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..2 {
            let (mut tcp, _) = socket.accept().await.unwrap();
            let mut query = vec![0; tcp.read_u16().await.unwrap() as usize];
            tcp.read_exact(&mut query).await.unwrap();
            query[2] = 0x81;
            query[3] = 0x80;
            query[7] = 1;
            query.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 33]);
            tcp.write_u16(query.len() as u16).await.unwrap();
            tcp.write_all(&query).await.unwrap();
        }
    };
    let client = async {
        let a = build_dns_query_packet(1, "fail.example.test", 1).unwrap();
        let b = build_dns_query_packet(2, "fail.example.test", 1).unwrap();
        let (x, y) = tokio::join!(
            handle_resident_dns_tcp_async(&plan, addr, &a),
            handle_resident_dns_tcp_async(&plan, addr, &b)
        );
        let x = x.unwrap();
        let y = y.unwrap();
        assert_eq!(x[1], 1);
        assert_eq!(y[1], 2);
        assert_eq!(x[2..], y[2..]);
        assert!(x.ends_with(&[192, 0, 2, 33]));
        assert_eq!(plan.cache.cache_metrics()["routeWriteFailures"], 1);
        handle_resident_dns_tcp_async(&plan, addr, &b)
            .await
            .unwrap();
        assert_eq!(plan.cache.cache_metrics()["routeWriteFailures"], 2);
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn burst_beyond_queue_capacity_releases_abandoned_jobs_and_restarts() {
    let routing = Arc::new(matching_domain_routing());
    routing.state.lock().unwrap().cache = DnsCacheStore::new(128);
    let guard = routing.dispatch.lock().await;
    let count = Arc::new(AtomicUsize::new(0));
    let mut pending = Vec::new();
    for id in 0..96 {
        let r = Arc::clone(&routing);
        let calls = Arc::clone(&count);
        pending.push(tokio::spawn(async move {
            r.record_accepted_response_async(
                response_plan(
                    &format!("queued-{id}.example.test"),
                    "203.0.113.1",
                    unix_now() + 60,
                ),
                context(),
                None,
                move |_| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    for job in pending.iter().step_by(2) {
        job.abort();
    }
    let mut remaining = Vec::new();
    for (id, job) in pending.into_iter().enumerate() {
        if id % 2 == 0 {
            assert!(job.await.unwrap_err().is_cancelled());
        } else {
            remaining.push(job);
        }
    }
    drop(guard);
    for job in remaining {
        assert!(job.await.unwrap().unwrap());
    }
    assert_eq!(count.load(Ordering::Relaxed), 48);
    assert_eq!(routing.cache_entry_count().unwrap(), 48);
    assert!(
        routing
            .record_accepted_response_async(
                response_plan("after.example.test", "203.0.113.2", unix_now() + 60),
                context(),
                None,
                |_| Ok(())
            )
            .await
            .unwrap()
    );
}

fn address_change(plan: &DnsResponseCachePlan) -> Change {
    let cache = crate::ResidentDnsPlan::asis(0).cache;
    Change {
        version: cache.start(&plan.key),
        cache,
        whole: false,
        source: None,
        negative: false,
        nx: false,
        refresh: None,
    }
}

#[tokio::test]
async fn simple_addresses_finish_inline_and_publish_only_after_projection() {
    let routing = Arc::new(matching_domain_routing());
    for (name, matched) in [
        ("unmatched.other.test", false),
        ("matched.example.test", true),
        ("victim.example.test", true),
    ] {
        // An unrouted publication may proceed even with FIFO admission
        // unavailable. It must still exclude concurrent owner mutations.
        let _busy = (!matched).then(|| routing.dispatch.try_lock().unwrap());
        let plan = response_plan(name, "203.0.113.1", unix_now() + 300);
        let change = address_change(&plan);
        let inspect = routing.clone();
        let published = Arc::new(AtomicBool::new(false));
        let flag = published.clone();
        let commit =
            routing.record_accepted_response_async(plan, context(), Some(change), move |answer| {
                assert_eq!(
                    inspect.lock_state()?.cache.contains_key(&answer.key),
                    matched
                );
                assert!(inspect.mutation.try_write().is_err());
                assert_eq!(inspect.mutation.try_read().is_ok(), !matched);
                flag.store(true, Ordering::Release);
                Ok(())
            });
        assert!(matches!(
            futures_util::poll!(Box::pin(commit)),
            std::task::Poll::Ready(Ok(true))
        ));
        assert!(published.load(Ordering::Acquire));
    }
}

#[tokio::test]
async fn simple_address_respects_expiry_and_cancelled_fallback() {
    let routing = Arc::new(matching_domain_routing());
    let plan = || response_plan("no-write.example.test", "203.0.113.2", unix_now() + 300);
    let change = address_change(&plan());
    assert!(
        routing
            .record_accepted_response_async(
                plan(),
                ProxyDnsRequestContext::from_timeout(Duration::ZERO),
                Some(change),
                |_| panic!("expired publication")
            )
            .await
            .is_err()
    );
    let gate = routing.dispatch.lock().await;
    let change = address_change(&plan());
    let mut pending = Box::pin(routing.record_accepted_response_async(
        plan(),
        context(),
        Some(change),
        |_| panic!("cancelled publication"),
    ));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(pending);
    drop(gate);
    routing
        .record_accepted_response_async(plan(), context(), None, |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(routing.cache_entry_count().unwrap(), 1);
}
