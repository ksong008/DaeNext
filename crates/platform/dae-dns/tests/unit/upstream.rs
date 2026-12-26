use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use super::*;

#[test]
fn upstream_resolver_refresh_matches_golden_fixture() {
    let fixture = dae_golden::load_json("dns/upstream/resolver_refresh.json").unwrap();
    let base_now = fixture["cache_before_refresh"]["now"].as_i64().unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = UpstreamResolver::new({
        let calls = Arc::clone(&calls);
        move || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            Ok(upstream(if n == 0 { "1.1.1.1" } else { "1.1.1.2" }))
        }
    });
    let first = resolver.get_upstream(base_now).unwrap();
    let cached = resolver.get_upstream(base_now + 1).unwrap();
    assert!(Arc::ptr_eq(&first, &cached));
    assert_eq!(
        resolver.next_refresh_unix(),
        fixture["cache_before_refresh"]["refresh_after"]
            .as_i64()
            .unwrap()
    );
    assert_eq!(
        calls.load(Ordering::SeqCst) as u64,
        fixture["cache_before_refresh"]["resolve_calls"]
            .as_u64()
            .unwrap()
    );

    let refreshed = resolver.get_upstream(base_now + 700).unwrap();
    assert!(!Arc::ptr_eq(&first, &refreshed));
    assert_eq!(
        refreshed.ip4.as_deref(),
        fixture["refresh_after_interval"]["second_ip"].as_str()
    );
    assert_eq!(
        calls.load(Ordering::SeqCst) as u64,
        fixture["refresh_after_interval"]["resolve_calls"]
            .as_u64()
            .unwrap()
    );

    let stale_calls = Arc::new(AtomicUsize::new(0));
    let stale_resolver = UpstreamResolver::new({
        let stale_calls = Arc::clone(&stale_calls);
        move || {
            let n = stale_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(upstream("1.1.1.1"))
            } else {
                Err(DnsError::Resolve("boom".to_owned()))
            }
        }
    })
    .with_intervals(120, 30);
    let first = stale_resolver.get_upstream(base_now).unwrap();
    let stale = stale_resolver.get_upstream(base_now + 120).unwrap();
    assert!(Arc::ptr_eq(&first, &stale));
    assert_eq!(
        stale_resolver.next_refresh_unix(),
        fixture["stale_on_failure"]["retry_deadline"]
            .as_i64()
            .unwrap()
    );
    let stats = stale_resolver.stats();
    assert_eq!(
        stats.refresh_success_total,
        fixture["stale_on_failure"]["refresh_success_delta"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        stats.refresh_failure_total,
        fixture["stale_on_failure"]["refresh_failure_delta"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        stats.stale_reuse_total,
        fixture["stale_on_failure"]["stale_reuse_delta"]
            .as_u64()
            .unwrap()
    );
}

#[test]
fn upstream_resolver_deduplicates_concurrent_refresh() {
    let fixture = dae_golden::load_json("dns/upstream/resolver_refresh.json").unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(2));
    let resolver = Arc::new(UpstreamResolver::new({
        let calls = Arc::clone(&calls);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(25));
            Ok(upstream("1.1.1.1"))
        }
    }));

    let mut handles = Vec::new();
    for _ in 0..fixture["dedupe_concurrent_refresh"]["callers"]
        .as_u64()
        .unwrap()
    {
        let resolver = Arc::clone(&resolver);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            resolver.get_upstream(100).unwrap()
        }));
    }

    let first = handles.remove(0).join().unwrap();
    let second = handles.remove(0).join().unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(
        calls.load(Ordering::SeqCst) as u64,
        fixture["dedupe_concurrent_refresh"]["resolve_calls"]
            .as_u64()
            .unwrap()
    );
}

fn upstream(ip: &str) -> Upstream {
    Upstream {
        scheme: "udp".to_owned(),
        hostname: "dns.example.com".to_owned(),
        port: 53,
        path: String::new(),
        ip4: Some(ip.to_owned()),
        ip6: None,
    }
}
