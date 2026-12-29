use super::response_cache::plan_dns_response_cache;
use super::tests::a_response_for_query;
use super::*;
use dns::{DnsCacheEntry, build_response_cache_plan_from_packet};
use std::time::Duration;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

fn loopback_a_key(name: impl AsRef<str>) -> ResidentDnsResponseCacheKey {
    ResidentDnsResponseCacheKey::new(
        DnsCacheKey::new(name, DNS_QTYPE_A, 1),
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "127.0.0.1:53".parse().unwrap(),
        },
    )
}

fn test_asis_cache_key(request: &DnsPacketView<'_>) -> ResidentDnsResponseCacheKey {
    ResidentDnsResponseCacheKey::new(
        dns_cache_key_for_request(request).unwrap(),
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "127.0.0.1:53".parse().unwrap(),
        },
    )
}

fn test_scoped_cache_key(
    request: &DnsPacketView<'_>,
    scope: ResidentDnsResponseCacheScope,
) -> ResidentDnsResponseCacheKey {
    ResidentDnsResponseCacheKey::new(dns_cache_key_for_request(request).unwrap(), scope)
}

fn a_response(address: [u8; 4]) -> Vec<u8> {
    a_response_for_query(QUERY, address)
}

fn cache_plan_at(received_at: i64, response: &[u8], ttl: Option<i64>) -> DnsResponseCachePlan {
    build_response_cache_plan_from_packet(received_at, response, ttl)
        .unwrap()
        .unwrap()
}

fn seed_cache(
    cache: &ResidentDnsRuntimeCache,
    key: &ResidentDnsResponseCacheKey,
    received_at: i64,
    response: &[u8],
    ttl: Option<i64>,
) {
    let entry = cache_plan_at(received_at, response, ttl).entry;
    cache
        .insert_response(received_at, key.clone(), entry)
        .unwrap();
}

#[test]
fn resident_dns_response_cache_honors_fixed_domain_ttl() {
    let request = DnsPacketView::parse(QUERY).unwrap();
    let cache_key = test_asis_cache_key(&request);
    let mut plan = ResidentDnsPlan::asis(0);
    plan.fixed_domain_ttl = Arc::new(BTreeMap::from([("example.com".to_owned(), 0)]));

    record_accepted_dns_response(&plan, &cache_key, &a_response([203, 0, 113, 42])).unwrap();

    let mut cached_response = Vec::new();
    assert!(
        !plan
            .cache
            .lookup_response_into(&cache_key, &request, false, &mut cached_response)
            .unwrap()
    );
    assert!(cached_response.is_empty());
    assert!(
        plan.cache
            .lookup_response_into(&cache_key, &request, true, &mut cached_response)
            .unwrap()
    );
    assert!(!cached_response.is_empty());
}

fn required_cache_plan(plan: &ResidentDnsPlan, now: i64, answer: &[u8]) -> DnsResponseCachePlan {
    plan_dns_response_cache(plan, now, answer).unwrap().unwrap()
}

#[test]
fn global_positive_cache_ttl_preserves_upstream_and_domain_ttl_precedence() {
    let mut plan = ResidentDnsPlan::asis(0);
    let mut answer = a_response([203, 0, 113, 42]);
    let now = 1_000;

    let cache_plan = required_cache_plan(&plan, now, &answer);
    assert_eq!(cache_plan.entry.deadline_unix, now + 60);

    plan.cache_ttl = 300;
    let cache_plan = required_cache_plan(&plan, now, &answer);
    assert_eq!(cache_plan.entry.deadline_unix, now + 300);
    assert_eq!(cache_plan.entry.original_deadline_unix, now + 60);

    plan.cache_ttl = 20;
    let cache_plan = required_cache_plan(&plan, now, &answer);
    assert_eq!(cache_plan.entry.deadline_unix, now + 20);

    for ttl in [0, 10] {
        plan.fixed_domain_ttl = Arc::new(BTreeMap::from([("example.com".to_owned(), ttl)]));
        let cache_plan = required_cache_plan(&plan, now, &answer);
        assert_eq!(cache_plan.entry.deadline_unix, now + ttl);
    }

    plan.fixed_domain_ttl = Arc::default();
    let ttl_offset = QUERY.len() + 6;
    answer[ttl_offset..ttl_offset + 4].copy_from_slice(&0_u32.to_be_bytes());
    let cache_plan = required_cache_plan(&plan, now, &answer);
    assert_eq!(cache_plan.entry.deadline_unix, now);
}

#[test]
fn global_positive_cache_ttl_preserves_negative_ttl() {
    let mut plan = ResidentDnsPlan::asis(0);
    plan.cache_ttl = 300;
    let now = 1_000;
    let mut answer = QUERY.to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x83]);
    answer[9] = 1;
    // A single authority SOA with record TTL 120 and MINIMUM 30.
    answer.extend([0xc0, 0x0c, 0, 6, 0, 1]);
    answer.extend(120_u32.to_be_bytes());
    answer.extend([0, 22, 0, 0]);
    for field in [1_u32, 2, 3, 4, 30] {
        answer.extend(field.to_be_bytes());
    }

    let cache_plan = required_cache_plan(&plan, now, &answer);
    assert_eq!(cache_plan.entry.deadline_unix, now + 30);
}

fn assert_separate_scopes(
    first: ResidentDnsResponseCacheScope,
    second: ResidentDnsResponseCacheScope,
) {
    let cache = ResidentDnsRuntimeCache::default();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 42]);
    let now = unix_now();
    let cache_plan = cache_plan_at(now, &response, None);
    let first = test_scoped_cache_key(&request, first);
    let second = test_scoped_cache_key(&request, second);
    cache
        .insert_response(now, first.with_base(cache_plan.key), cache_plan.entry)
        .unwrap();

    let mut cached_response = Vec::new();
    assert!(
        !cache
            .lookup_response_into(&second, &request, false, &mut cached_response)
            .unwrap()
    );
    assert!(
        cache
            .lookup_response_into(&first, &request, false, &mut cached_response)
            .unwrap()
    );
}

#[test]
fn resident_dns_response_cache_is_scoped_by_asis_destination() {
    let scope = |address: &str| ResidentDnsResponseCacheScope::AsIs {
        original_dst: address.parse().unwrap(),
    };
    assert_separate_scopes(scope("192.0.2.1:53"), scope("192.0.2.2:53"));
}

#[test]
fn resident_dns_response_cache_is_scoped_by_upstream_identity() {
    let scope = |index, authority: &str| ResidentDnsResponseCacheScope::Upstream {
        index,
        scheme: ResidentDnsUpstreamScheme::TcpUdp.as_str(),
        authority: authority.into(),
        path: "".into(),
    };
    assert_separate_scopes(
        scope(1, "resolver-a.fixture.invalid:53"),
        scope(2, "resolver-b.fixture.invalid:53"),
    );
}

#[test]
fn resident_dns_response_cache_serves_concurrent_readers_and_accounts_hits() {
    const READERS: usize = 8;
    const LOOKUPS_PER_READER: usize = 256;

    let cache = ResidentDnsRuntimeCache::default();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 43]);
    let now = unix_now();
    let cache_plan = cache_plan_at(now, &response, None);
    let key = test_asis_cache_key(&request);
    cache
        .insert_response(now, key.with_base(cache_plan.key), cache_plan.entry)
        .unwrap();

    std::thread::scope(|scope| {
        for _ in 0..READERS {
            scope.spawn(|| {
                let request = DnsPacketView::parse(QUERY).unwrap();
                let mut cached_response = Vec::new();
                for _ in 0..LOOKUPS_PER_READER {
                    assert!(
                        cache
                            .lookup_response_into(&key, &request, false, &mut cached_response)
                            .unwrap()
                    );
                    assert_eq!(&cached_response[..2], &QUERY[..2]);
                    assert_eq!(
                        &cached_response[cached_response.len() - 4..],
                        &[203, 0, 113, 43]
                    );
                }
            });
        }
    });

    assert_eq!(
        cache.stats().hit_total,
        (READERS * LOOKUPS_PER_READER) as u64
    );
}

#[test]
fn resident_dns_response_cache_reload_snapshot_restores_live_entries() {
    let cache = ResidentDnsRuntimeCache::default();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 42]);
    let now = unix_now();
    let cache_plan = cache_plan_at(now, &response, None);
    let cache_key = test_asis_cache_key(&request);
    cache
        .insert_response(
            now,
            cache_key.with_base(cache_plan.key.clone()),
            cache_plan.entry,
        )
        .unwrap();
    let snapshot = cache.snapshot_for_reload().unwrap();
    let restored = ResidentDnsRuntimeCache::default();

    assert_eq!(restored.restore_reload_snapshot(&snapshot).unwrap(), 1);

    let mut cached_response = Vec::new();
    assert!(
        restored
            .lookup_response_into(&cache_key, &request, false, &mut cached_response)
            .unwrap()
    );
    assert!(!cached_response.is_empty());
}

#[test]
fn resident_dns_response_cache_removes_all_scoped_siblings_for_base_key() {
    let cache = ResidentDnsRuntimeCache::default();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 42]);
    let now = unix_now();
    let cache_plan = cache_plan_at(now, &response, None);
    let base = cache_plan.key.clone();
    for original_dst in ["192.0.2.1:53", "192.0.2.2:53"] {
        let key = test_scoped_cache_key(
            &request,
            ResidentDnsResponseCacheScope::AsIs {
                original_dst: original_dst.parse().unwrap(),
            },
        );
        cache
            .insert_response(
                now,
                key.with_base(cache_plan.key.clone()),
                cache_plan.entry.clone(),
            )
            .unwrap();
    }
    assert_eq!(cache.entry_len(), 2);
    assert_eq!(cache.deadline_len(), 2);
    let removed = cache.remove_base_key(&base).unwrap();
    assert_eq!(removed.len(), 2);
    assert_eq!(cache.entry_len(), 0);
    assert_eq!(cache.deadline_len(), 0);
}

#[test]
fn resident_dns_response_cache_base_lookup_is_limited_to_scoped_siblings() {
    let cache = ResidentDnsRuntimeCache::default();
    let response = a_response([203, 0, 113, 42]);
    let now = unix_now();
    let cache_plan = cache_plan_at(now, &response, None);
    for qname in ["before.invalid", "target.invalid", "z-after.invalid"] {
        let scope = if qname == "target.invalid" {
            ResidentDnsResponseCacheScope::AsIs {
                original_dst: "192.0.2.53:53".parse().unwrap(),
            }
        } else {
            ResidentDnsResponseCacheScope::Reject
        };
        cache
            .insert_response(
                now,
                ResidentDnsResponseCacheKey::new(DnsCacheKey::new(qname, 1, 1), scope),
                cache_plan.entry.clone(),
            )
            .unwrap();
    }

    assert!(
        cache
            .lookup_key_has_any_ip(&DnsCacheKey::new("target.invalid", 1, 1), false)
            .unwrap()
    );
    assert!(
        !cache
            .lookup_key_has_any_ip(&DnsCacheKey::new("missing.invalid", 1, 1), false)
            .unwrap()
    );
}

#[tokio::test]
async fn resident_dns_flight_broadcasts_one_response_without_serial_locking() {
    let cache = ResidentDnsRuntimeCache::default();
    let key = loopback_a_key("example.com.");
    let mut leader = cache.begin_flight(key.clone()).unwrap();
    let follower = cache.begin_flight(key).unwrap();
    assert!(leader.is_leader());
    assert!(!follower.is_leader());

    let wait = follower.wait(
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        0xabcd,
    );
    let response = [0x12, 0x34, 0x81, 0x80];
    leader.publish(Ok(&response)).unwrap();
    assert_eq!(wait.await.unwrap(), [0xab, 0xcd, 0x81, 0x80]);
    assert_eq!(cache.inflight_len(), 0);
}

#[tokio::test]
async fn resident_dns_same_key_burst_wakes_all_followers_with_their_request_ids() {
    const FOLLOWERS: usize = 128;
    let cache = ResidentDnsRuntimeCache::default();
    let key = loopback_a_key("burst.example.");
    let mut leader = cache.begin_flight(key.clone()).unwrap();
    let followers = (0..FOLLOWERS)
        .map(|_| cache.begin_flight(key.clone()).unwrap())
        .collect::<Vec<_>>();
    assert!(leader.is_leader());
    assert!(followers.iter().all(|follower| !follower.is_leader()));
    assert_eq!(cache.inflight_len(), 1);

    leader.publish(Ok(&[0x12, 0x34, 0x81, 0x80])).unwrap();
    let waits = followers
        .into_iter()
        .enumerate()
        .map(|(index, follower)| async move {
            let request_id = u16::try_from(index + 1).unwrap();
            let response = follower
                .wait(
                    ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
                    request_id,
                )
                .await
                .unwrap();
            assert_eq!(&response[0..2], &request_id.to_be_bytes());
        });
    futures_util::future::join_all(waits).await;
    assert_eq!(cache.inflight_len(), 0);
}

#[test]
fn resident_dns_unique_key_burst_uses_independent_bounded_entries() {
    const FLIGHTS: usize = 64;
    let cache = ResidentDnsRuntimeCache::with_flight_entry_limit(FLIGHTS);
    let mut leaders = (0..FLIGHTS)
        .map(|index| {
            let key = loopback_a_key(format!("unique-{index}.example."));
            cache.begin_flight(key).unwrap()
        })
        .collect::<Vec<_>>();
    assert!(leaders.iter().all(|leader| leader.is_leader()));
    assert_eq!(cache.inflight_len(), FLIGHTS);

    for (index, leader) in leaders.iter_mut().enumerate() {
        let id = u16::try_from(index).unwrap().to_be_bytes();
        leader.publish(Ok(&[id[0], id[1], 0x81, 0x80])).unwrap();
    }
    assert_eq!(cache.inflight_len(), 0);
}

#[tokio::test]
async fn resident_dns_flight_bounds_followers_and_retained_response_bytes() {
    let cache = ResidentDnsRuntimeCache::with_flight_limits(2, 1, 4);
    let key = loopback_a_key("bounded-flight.example.");
    let mut leader = cache.begin_flight(key.clone()).unwrap();
    let follower = cache.begin_flight(key.clone()).unwrap();
    let follower_error = cache.begin_flight(key).err().unwrap();
    assert!(follower_error.contains("follower limit reached"));

    leader
        .publish(Ok(&[0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0]))
        .unwrap();
    assert_eq!(cache.flight_retained_bytes(), 0);
    let error = follower
        .wait(
            ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
            0x7171,
        )
        .await
        .unwrap_err();
    assert!(error.contains("retained response byte limit reached"));

    let retained_key = loopback_a_key("retained-flight.example.");
    let mut retained_leader = cache.begin_flight(retained_key.clone()).unwrap();
    let retained_follower = cache.begin_flight(retained_key).unwrap();
    retained_leader
        .publish(Ok(&[0x12, 0x34, 0x81, 0x80]))
        .unwrap();
    assert_eq!(cache.flight_retained_bytes(), 4);
    assert_eq!(
        retained_follower
            .wait(
                ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
                0x7272,
            )
            .await
            .unwrap(),
        [0x72, 0x72, 0x81, 0x80]
    );
    drop(retained_follower);
    drop(retained_leader);
    assert_eq!(cache.flight_retained_bytes(), 0);
}

#[test]
fn resident_dns_flight_limit_detaches_new_leaders_without_capacity_failure() {
    let cache = ResidentDnsRuntimeCache::with_flight_entry_limit(1);
    let first_key = loopback_a_key("first.example.");
    let second_key = loopback_a_key("second.example.");
    let mut registered = cache.begin_flight(first_key).unwrap();
    let mut detached = cache.begin_flight(second_key.clone()).unwrap();
    let independent = cache.begin_flight(second_key).unwrap();

    assert!(registered.is_leader());
    assert!(detached.is_leader());
    assert!(independent.is_leader());
    assert_eq!(cache.inflight_len(), 1);
    registered.publish(Ok(&[0, 1, 0x81, 0x80])).unwrap();
    detached.publish(Ok(&[0, 2, 0x81, 0x80])).unwrap();
    assert_eq!(cache.inflight_len(), 0);
}

#[test]
fn resident_dns_runtime_cache_sweeps_expired_entries_on_write_window() {
    let cache = ResidentDnsRuntimeCache::default();
    let now = 1_700_000_000_i64;
    cache
        .insert_response(
            now,
            loopback_a_key("expired.example."),
            DnsCacheEntry::new(now - 1, now - 1),
        )
        .unwrap();
    assert_eq!(cache.entry_len(), 1);

    cache
        .insert_response(
            now + 120,
            loopback_a_key("live.example."),
            DnsCacheEntry::new(now + 180, now + 180),
        )
        .unwrap();

    assert_eq!(cache.entry_len(), 1);
    assert_eq!(cache.deadline_len(), 1);
    assert_eq!(cache.stats().expired_removal_total, 1);
}

#[test]
fn resident_dns_runtime_cache_replacement_updates_deadline_index() {
    let cache = ResidentDnsRuntimeCache::default();
    let now = 1_700_000_000_i64;
    let key = loopback_a_key("replacement.example.");
    cache
        .insert_response(now, key.clone(), DnsCacheEntry::new(now + 1, now + 1))
        .unwrap();
    cache
        .insert_response(now, key, DnsCacheEntry::new(now + 300, now + 300))
        .unwrap();

    assert_eq!(cache.entry_len(), 1);
    assert_eq!(cache.deadline_len(), 1);
    cache
        .insert_response(
            now + 120,
            loopback_a_key("second.example."),
            DnsCacheEntry::new(now + 300, now + 300),
        )
        .unwrap();

    assert_eq!(cache.entry_len(), 2);
    assert_eq!(cache.deadline_len(), 2);
}

#[test]
fn escaped_labels_stay_separate_in_cache_flights_reload_and_owner_removal() {
    let mut dotted = QUERY[..12].to_vec();
    dotted.extend_from_slice(b"\x03a.b\x04test\0\0\x01\0\x01");
    let mut split = QUERY[..12].to_vec();
    split.extend_from_slice(b"\x01a\x01b\x04test\0\0\x01\0\x01");
    let requests = [
        DnsPacketView::parse(&dotted).unwrap(),
        DnsPacketView::parse(&split).unwrap(),
    ];
    let keys = requests.map(|r| test_asis_cache_key(&r));
    assert_ne!(keys[0], keys[1]);
    let cache = ResidentDnsRuntimeCache::with_cache_entry_limit(8);
    let first = cache.begin_flight(keys[0].clone()).unwrap();
    let second = cache.begin_flight(keys[1].clone()).unwrap();
    assert!(first.is_leader() && second.is_leader());
    for (i, query) in [&dotted, &split].into_iter().enumerate() {
        let plan = build_response_cache_plan_from_packet(
            unix_now(),
            &a_response_for_query(query, [203, 0, 113, i as u8 + 1]),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan.entry.route_owner_key,
            dns_cache_key_for_request(&requests[i]).unwrap().to_string()
        );
        cache
            .insert_response(unix_now(), keys[i].clone(), plan.entry)
            .unwrap();
    }
    let restored = ResidentDnsRuntimeCache::with_cache_entry_limit(8);
    restored
        .restore_reload_snapshot(&cache.snapshot_for_reload().unwrap())
        .unwrap();
    for (i, request) in requests.iter().enumerate() {
        let mut response = Vec::new();
        assert!(
            restored
                .lookup_response_into(&keys[i], request, false, &mut response)
                .unwrap()
        );
        assert_eq!(response.last().copied(), Some(i as u8 + 1));
    }
    let base = dns_cache_key_for_request(&requests[0]).unwrap();
    assert_eq!(restored.remove_base_key(&base).unwrap().len(), 1);
    assert_eq!(restored.entry_count().unwrap(), 1);
}

#[tokio::test]
async fn tc_udp_then_tcp_and_edns_retry_reach_the_upstream() {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    let udp_server = tokio::spawn(async move {
        let mut packet = [0; 512];
        for _ in 0..2 {
            let (n, peer) = udp.recv_from(&mut packet).await.unwrap();
            let mut response = a_response_for_query(&packet[..n], [203, 0, 113, 1]);
            response[2] |= 2;
            udp.send_to(&response, peer).await.unwrap();
        }
    });
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let n = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; n];
        stream.read_exact(&mut query).await.unwrap();
        let response = a_response_for_query(&query, [203, 0, 113, 2]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let plan = ResidentDnsPlan::asis(0);
    let first = handle_resident_dns_udp_async(&plan, address, QUERY)
        .await
        .unwrap();
    assert_ne!(first[2] & 2, 0);
    assert_eq!(plan.cache.entry_count().unwrap(), 0);
    let second = handle_resident_dns_tcp_async(&plan, address, QUERY)
        .await
        .unwrap();
    assert_eq!(second.last(), Some(&2));
    let mut edns = QUERY.to_vec();
    edns[11] = 1;
    edns.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let third = handle_resident_dns_udp_async(&plan, address, &edns)
        .await
        .unwrap();
    assert_ne!(third[2] & 2, 0);
    time::timeout(Duration::from_secs(2), udp_server)
        .await
        .unwrap()
        .unwrap();
    time::timeout(Duration::from_secs(2), tcp_server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn truncated_udp_uses_stale_when_tcp_connect_or_read_fails() {
    for stall_tcp in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(target).await.unwrap();
        let udp_server = tokio::spawn(async move {
            let mut query = [0; 512];
            let (len, peer) = udp.recv_from(&mut query).await.unwrap();
            let mut truncated = a_response_for_query(&query[..len], [203, 0, 113, 2]);
            truncated[2] |= 2;
            udp.send_to(&truncated, peer).await.unwrap();
        });
        let tcp_server = if stall_tcp {
            let (queried, observed_query) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let len = stream.read_u16().await.unwrap();
                let mut query = vec![0; usize::from(len)];
                stream.read_exact(&mut query).await.unwrap();
                queried.send(()).unwrap();
                // Leave the connection open until the request's read deadline.
                std::future::pending::<()>().await;
            });
            Some((server, observed_query))
        } else {
            drop(listener);
            None
        };

        let mut plan = ResidentDnsPlan::asis(0);
        plan.cache = Arc::new(ResidentDnsRuntimeCache::with_stale_retention(30));
        let upstream =
            routing::parse_dns_upstream(0, "fixture", &format!("tcp+udp://{target}"), target, 0)
                .unwrap();
        let request = DnsPacketView::parse(QUERY).unwrap();
        let key = dns_response_cache_key_for_request_action(
            &request,
            &ResidentDnsRequestAction::Upstream(upstream.clone()),
            target,
        )
        .unwrap();
        seed_cache(
            &plan.cache,
            &key,
            unix_now() - 61,
            &a_response([203, 0, 113, 1]),
            None,
        );

        let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(2));
        let outcome = time::timeout(Duration::from_secs(3), async {
            response_routing::Query {
                view_ecs: None,
                plan: &plan,
                request: &request,
                original_dst: target,
                asis_transport: None,
                key: &key,
                context,
            }
            .resolve(&ResidentDnsRequestAction::Upstream(upstream), None, None)
            .await
            .map(|v| v.wire)
        })
        .await;
        time::timeout(Duration::from_secs(1), udp_server)
            .await
            .unwrap()
            .unwrap();
        if let Some((server, mut observed_query)) = tcp_server {
            observed_query.try_recv().unwrap();
            server.abort();
            let _ = server.await;
        }
        let response = outcome.unwrap().unwrap();
        assert_eq!(response[2] & 2, 0);
        assert!(response.ends_with(&[203, 0, 113, 1]));
        assert_eq!(plan.cache.cache_metrics()["staleHits"], 1);
    }
}

#[tokio::test]
async fn cache_and_flight_share_only_compatible_requests_and_restore_case() {
    let cache = ResidentDnsRuntimeCache::default();
    let view = DnsPacketView::parse(QUERY).unwrap();
    let key = test_asis_cache_key(&view).with_request(&view);
    let plan =
        build_response_cache_plan_from_packet(unix_now(), &a_response([203, 0, 113, 5]), None)
            .unwrap()
            .unwrap();
    cache
        .insert_response(unix_now(), key.clone(), plan.entry)
        .unwrap();
    let mut leader = cache.begin_flight(key.clone()).unwrap();
    let mut mixed = QUERY.to_vec();
    mixed[0] = 0xab;
    mixed[13] = b'E';
    let mixed_view = DnsPacketView::parse(&mixed).unwrap();
    let follower = cache
        .begin_flight(key.clone().with_request(&mixed_view))
        .unwrap();
    assert!(!follower.is_leader());
    let mut hit = Vec::new();
    assert!(
        cache
            .lookup_response_into(&key, &mixed_view, false, &mut hit)
            .unwrap()
    );
    assert_eq!(&hit[12..view.answer_offset()], &mixed[12..]);
    leader.publish(Ok(&a_response([203, 0, 113, 5]))).unwrap();
    let mut shared = follower
        .wait(
            ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
            mixed_view.id(),
        )
        .await
        .unwrap();
    dns::restore_dns_response_for_request(&mixed_view, &mut shared).unwrap();
    assert_eq!(&shared[..2], &mixed[..2]);
    assert_eq!(&shared[12..view.answer_offset()], &mixed[12..]);
    for flags in [0, 0x0110, 0x0120, 0x0130] {
        let mut changed = QUERY.to_vec();
        changed[2..4].copy_from_slice(&u16::to_be_bytes(flags));
        let request = DnsPacketView::parse(&changed).unwrap();
        let other = key.clone().with_request(&request);
        assert!(
            !cache
                .lookup_response_into(&other, &request, false, &mut hit)
                .unwrap()
        );
    }
    let mut option = QUERY.to_vec();
    option[11] = 1;
    option.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 10, 0, 0]);
    let request = DnsPacketView::parse(&option).unwrap();
    let bypass = key.with_request(&request);
    let first = cache.begin_flight(bypass.clone()).unwrap();
    let second = cache.begin_flight(bypass).unwrap();
    assert!(first.is_leader() && second.is_leader());
    assert_eq!(cache.inflight_len(), 0);
}

#[path = "cache/stale.rs"]
mod stale;

#[test]
fn policy_clones_share_matchers_and_edits_do_not_modify_the_published_view() {
    let original = ResidentDnsPlan::asis(1);
    let mut clone = original.clone();
    assert!(Arc::ptr_eq(&original.policy, &clone.policy));
    clone.cache_ttl = 60;
    assert!(!Arc::ptr_eq(&original.policy, &clone.policy));
    assert_eq!(original.cache_ttl, 0);
    assert!(Arc::ptr_eq(&original.cache, &clone.cache));
    let independent = ResidentDnsPlan::asis(1);
    assert!(!Arc::ptr_eq(&original.cache, &independent.cache));
    assert!(!Arc::ptr_eq(&original.forwarders, &independent.forwarders));
}

#[tokio::test]
async fn hot_positive_prefetch_is_bounded_and_discards_superseded_work() {
    let mut plan = ResidentDnsPlan::asis(0);
    assert!(plan.prefetch.is_none());
    plan.prefetch = Some(Arc::new(prefetch::Prefetch::new()));
    let target = "127.0.0.1:53".parse().unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let key = test_asis_cache_key(&request);
    seed_cache(
        &plan.cache,
        &key,
        unix_now() - 52,
        &a_response([192, 0, 2, 1]),
        None,
    );
    for _ in 0..10 {
        let result = handle_resident_dns_udp_async(&plan, target, QUERY)
            .await
            .unwrap();
        assert!(result.ends_with(&[192, 0, 2, 1]));
    }
    assert_eq!(plan.cache.cache_metrics()["prefetchQueued"], 1);
    plan.cache.discard_response(&key);
    let plan = Arc::new(plan);
    let stop = ::lifecycle::ResidentStopSignal::shared();
    let (lease, owner) = plan.resource_owner(stop).unwrap();
    let task = tokio::spawn(owner);
    time::timeout(Duration::from_secs(2), async {
        while plan.cache.cache_metrics()["prefetchSkipped"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 0);
    drop(lease);
    task.await.unwrap();
}

#[test]
fn cached_ttl_offsets_preserve_opt_flags_and_restore_a_mixed_case_question() {
    let cache = ResidentDnsRuntimeCache::default();
    let mut packet = QUERY.to_vec();
    packet[13] = b'E';
    packet[0] = 0xf0;
    packet[3] = 16;
    let request = DnsPacketView::parse(&packet).unwrap();
    let key = test_asis_cache_key(&request).with_request(&request);
    let mut answer = a_response([192, 0, 2, 1]);
    answer[11] = 1;
    let opt = [0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0];
    answer.extend(opt);
    let now = unix_now();
    let mut entry = DnsCacheEntry::new(now + 12, now + 12);
    entry.packed_response = answer;
    cache.insert_response(now, key.clone(), entry).unwrap();
    let mut out = vec![];
    assert!(
        cache
            .lookup_response_into(&key, &request, false, &mut out)
            .unwrap()
    );
    assert_eq!(&out[..2], &packet[..2]);
    assert_eq!(&out[12..packet.len()], &packet[12..]);
    assert_eq!(out[3] & 16, 16);
    assert!(out.ends_with(&opt));
    assert!(
        (1..=12).contains(
            &DnsPacketView::parse(&out)
                .unwrap()
                .answers()
                .next()
                .unwrap()
                .unwrap()
                .ttl()
        )
    );
}

#[tokio::test]
async fn protocol_replies_bypass_routing_cache_and_upstream_for_udp_and_tcp() {
    let plan = ResidentDnsPlan::asis(0);
    let addr = "127.0.0.1:53".parse().unwrap();
    let mut query = QUERY.to_vec();
    query[11] = 1;
    let opt = [0, 0, 41, 1, 255, 0, 1, 128, 0, 0, 0];
    query.extend(opt);
    for version in [1, 255] {
        query[QUERY.len() + 6] = version;
        let udp = handle_resident_dns_local_udp_trace_async(&plan, addr, &query)
            .await
            .unwrap();
        let tcp = handle_resident_dns_local_trace_async(&plan, addr, &query)
            .await
            .unwrap();
        for result in [udp, tcp] {
            assert_eq!(result.trace.rcode, Some(16));
            assert_eq!(&result.response[2..12], &[129, 128, 0, 1, 0, 0, 0, 0, 0, 1]);
            assert_eq!(
                &result.response[QUERY.len()..],
                &[0, 0, 41, 4, 208, 1, 0, 128, 0, 0, 0]
            );
        }
    }
    query[11] = 2;
    query.extend(opt);
    let mut multiple = QUERY.to_vec();
    multiple[5] = 2;
    multiple.extend_from_slice(&QUERY[12..]);
    let mut zero = QUERY[..12].to_vec();
    zero[5] = 0;
    let mut unsupported = QUERY.to_vec();
    unsupported[2] |= 16;
    for (request, rcode) in [(multiple, 1), (query, 1), (unsupported, 4), (zero, 4)] {
        let result = handle_resident_dns_local_udp_trace_async(&plan, addr, &request)
            .await
            .unwrap();
        assert_eq!(result.trace.rcode, Some(rcode));
        assert_eq!(result.response[2] & 0x78, request[2] & 0x78);
    }
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 0);
    assert_eq!(plan.cache.cache_metrics()["misses"], 0);
}

#[tokio::test]
async fn nonrecursive_probe_does_not_claim_hot_entry_prefetch() {
    let mut plan = ResidentDnsPlan::asis(0);
    plan.prefetch = Some(Arc::new(prefetch::Prefetch::new()));
    let target = "127.0.0.1:53".parse().unwrap();
    plan.request_default_action = ResidentDnsRequestAction::Upstream(
        routing::parse_dns_upstream(0, "fixture", "udp://127.0.0.1:53", target, 0).unwrap(),
    );
    let key = dns_response_cache_key_for_request_action(
        &DnsPacketView::parse(QUERY).unwrap(),
        &plan.request_default_action,
        target,
    )
    .unwrap();
    seed_cache(
        &plan.cache,
        &key,
        unix_now() - 52,
        &a_response([192, 0, 2, 8]),
        None,
    );
    for rd in [0, 0, 0, 0, 1, 1] {
        let mut query = QUERY.to_vec();
        query[2] = rd;
        let answer = handle_resident_dns_udp_async(&plan, target, &query)
            .await
            .unwrap();
        assert!(answer.ends_with(&[192, 0, 2, 8]));
        assert_eq!(answer[2] & 1, rd);
        assert_eq!(plan.cache.cache_metrics()["prefetchQueued"], rd);
    }
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 0);
}

#[tokio::test]
async fn local_publication_losing_a_race_keeps_its_answer_and_newer_entry() {
    let plan = ResidentDnsPlan::asis(0);
    let target = "127.0.0.1:53".parse().unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let mut base = dns_cache_key_for_request(&request).unwrap();
    base.view_id = 1;
    let key = response_cache::scoped_key(base, &request, &ResidentDnsRequestAction::Reject, target);
    let ips = ["192.0.2.25".parse().unwrap()];
    let answer = views::synthesize(&request, 1, &ips, 60).unwrap();
    let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(1));
    let first = plan.cache.start(&key.base);
    let second = plan.cache.start(&key.base);
    response_cache::publish_local_answer(&plan, &key, &answer, context, second)
        .await
        .unwrap();
    let winner = plan
        .cache
        .lookup_for_current_request(&key, &request, false, false, &mut Vec::new())
        .unwrap()
        .unwrap();
    response_cache::publish_local_answer(&plan, &key, &answer, context, first)
        .await
        .unwrap();
    assert!(plan.cache.is_current(&key, &winner.entry));
    assert_eq!(answer[..2], QUERY[..2]);
    assert!(
        response_cache::publish_local_answer(
            &plan,
            &key,
            &[],
            context,
            plan.cache.start(&key.base)
        )
        .await
        .is_err()
    );
}
